//! サービス XTraceSvc とドライバ XTrace を「普通には止められない」ようにする (案 1)。
//!
//! - サービスとドライバのサービスの権限 (SCM の DACL) を、止める・設定を変える・削除する・権限を変えるは SYSTEM だけにする
//! - レジストリのサービスのキー (`\REGISTRY\MACHINE\SYSTEM\CurrentControlSet\Services\XTraceSvc` と `...\XTrace`) も
//!   書き込みを SYSTEM だけにする (Start を書き換えて無効にされないように)
//!
//! 管理者は所有権を取って戻せるので、誤操作やいたずらを防ぐためのもの。強制終了は SCM の回復動作で 5 秒後に戻る。

use std::io;

use windows_sys::Win32::{
    Foundation::{CloseHandle, HANDLE, HLOCAL, LUID, LocalFree},
    Security::{
        ACL, AdjustTokenPrivileges,
        Authorization::{
            ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1, SE_REGISTRY_KEY,
            SetNamedSecurityInfoW,
        },
        DACL_SECURITY_INFORMATION, GetSecurityDescriptorDacl, GetSecurityDescriptorOwner,
        InitializeAcl, LUID_AND_ATTRIBUTES, LookupPrivilegeValueW, OWNER_SECURITY_INFORMATION,
        PROTECTED_DACL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID, SE_PRIVILEGE_ENABLED,
        TOKEN_ADJUST_PRIVILEGES, TOKEN_PRIVILEGES, UNPROTECTED_DACL_SECURITY_INFORMATION,
    },
    System::{
        Services::{
            CloseServiceHandle, OpenSCManagerW, OpenServiceW, SC_MANAGER_CONNECT,
            SetServiceObjectSecurity,
        },
        Threading::{GetCurrentProcess, OpenProcessToken},
    },
};

use crate::log;

const SERVICES: [&str; 2] = [crate::service::SERVICE_NAME, "XTrace"];

/// 守った状態: SYSTEM はすべて、Administrators は見る・開始する・状態を聞くだけ (止める WP・設定 DC・削除 SD・権限 WD/WO なし)
const LOCKED_SERVICE_SDDL: &str = "O:SYD:(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;SY)(A;;CCLCSWRPLOCRRC;;;BA)(A;;CCLCSWLOCRRC;;;IU)(A;;CCLCSWLOCRRC;;;SU)";
/// Windows の既定 (sc create で作った時と同じ)
const DEFAULT_SERVICE_SDDL: &str = "D:(A;;CCLCSWRPWPDTLOCRRC;;;SY)(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;BA)(A;;CCLCSWLOCRRC;;;IU)(A;;CCLCSWLOCRRC;;;SU)";
/// レジストリのキー: 継承を切り、SYSTEM はすべて、Administrators と Users は読むだけ (下のキーにも継承させる)
const LOCKED_KEY_SDDL: &str = "O:SYD:P(A;CI;KA;;;SY)(A;CI;KR;;;BA)(A;CI;KR;;;BU)";

const SERVICE_WRITE_DAC: u32 = 0x0004_0000;
const SERVICE_WRITE_OWNER: u32 = 0x0008_0000;

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain([0]).collect()
}

/// SDDL から作ったセキュリティ記述子 (LocalFree で解放する)
struct Sd(PSECURITY_DESCRIPTOR);

impl Sd {
    fn new(sddl: &str) -> io::Result<Self> {
        let mut sd: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
        let s = wide(sddl);
        if unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                s.as_ptr(),
                SDDL_REVISION_1,
                &mut sd,
                std::ptr::null_mut(),
            )
        } == 0
        {
            return Err(io::Error::last_os_error());
        }
        Ok(Self(sd))
    }

    fn dacl(&self) -> *mut ACL {
        let (mut present, mut defaulted, mut acl) = (0, 0, std::ptr::null_mut());
        unsafe { GetSecurityDescriptorDacl(self.0, &mut present, &mut acl, &mut defaulted) };
        acl
    }

    fn owner(&self) -> PSID {
        let (mut defaulted, mut owner) = (0, std::ptr::null_mut());
        unsafe { GetSecurityDescriptorOwner(self.0, &mut owner, &mut defaulted) };
        owner
    }
}

impl Drop for Sd {
    fn drop(&mut self) {
        unsafe { LocalFree(self.0 as HLOCAL) };
    }
}

/// 特権を有効にする (例: SeRestorePrivilege は所有者を自分以外に変えるのに要る)
pub fn enable_privilege(name: &str) -> io::Result<()> {
    unsafe {
        let mut token: HANDLE = std::ptr::null_mut();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES, &mut token) == 0 {
            return Err(io::Error::last_os_error());
        }
        let name = wide(name);
        let mut luid = LUID {
            LowPart: 0,
            HighPart: 0,
        };
        let mut result = Ok(());
        if LookupPrivilegeValueW(std::ptr::null(), name.as_ptr(), &mut luid) == 0 {
            result = Err(io::Error::last_os_error());
        } else {
            let tp = TOKEN_PRIVILEGES {
                PrivilegeCount: 1,
                Privileges: [LUID_AND_ATTRIBUTES {
                    Luid: luid,
                    Attributes: SE_PRIVILEGE_ENABLED,
                }],
            };
            // 一部しか付けられなくても成功が返るので、GetLastError で確かめる
            if AdjustTokenPrivileges(token, 0, &tp, 0, std::ptr::null_mut(), std::ptr::null_mut())
                == 0
                || io::Error::last_os_error().raw_os_error() != Some(0)
            {
                result = Err(io::Error::last_os_error());
            }
        }
        CloseHandle(token);
        result
    }
}

fn set_service_sd(name: &str, sddl: &str, info: u32) -> io::Result<()> {
    let sd = Sd::new(sddl)?;
    unsafe {
        let scm = OpenSCManagerW(std::ptr::null(), std::ptr::null(), SC_MANAGER_CONNECT);
        if scm.is_null() {
            return Err(io::Error::last_os_error());
        }
        let n = wide(name);
        // 要る権利だけで開く (所有者を取る時は SeTakeOwnershipPrivilege で WRITE_OWNER だけが許される)
        let mut access = 0;
        if info & DACL_SECURITY_INFORMATION != 0 {
            access |= SERVICE_WRITE_DAC;
        }
        if info & OWNER_SECURITY_INFORMATION != 0 {
            access |= SERVICE_WRITE_OWNER;
        }
        let svc = OpenServiceW(scm, n.as_ptr(), access);
        let result = if svc.is_null() {
            Err(io::Error::last_os_error())
        } else {
            let r = if SetServiceObjectSecurity(svc, info, sd.0) == 0 {
                Err(io::Error::last_os_error())
            } else {
                Ok(())
            };
            CloseServiceHandle(svc);
            r
        };
        CloseServiceHandle(scm);
        result
    }
}

fn key_path(service: &str) -> Vec<u16> {
    wide(&format!(
        r"MACHINE\SYSTEM\CurrentControlSet\Services\{service}"
    ))
}

fn lock_key(service: &str) -> io::Result<()> {
    let sd = Sd::new(LOCKED_KEY_SDDL)?;
    let path = key_path(service);
    let err = unsafe {
        SetNamedSecurityInfoW(
            path.as_ptr(),
            SE_REGISTRY_KEY,
            OWNER_SECURITY_INFORMATION
                | DACL_SECURITY_INFORMATION
                | PROTECTED_DACL_SECURITY_INFORMATION,
            sd.owner(),
            std::ptr::null_mut(),
            sd.dacl(),
            std::ptr::null(),
        )
    };
    if err != 0 {
        return Err(io::Error::from_raw_os_error(err as i32));
    }
    Ok(())
}

/// 継承を戻し、自分の ACE を消す (親の Services キーと同じになる)
fn unlock_key(service: &str) -> io::Result<()> {
    let mut acl = [0u64; 4]; // ACE の無い ACL (8 バイト)
    let pacl = acl.as_mut_ptr().cast::<ACL>();
    if unsafe { InitializeAcl(pacl, size_of_val(&acl) as u32, 2) } == 0 {
        return Err(io::Error::last_os_error());
    }
    let path = key_path(service);
    let err = unsafe {
        SetNamedSecurityInfoW(
            path.as_ptr(),
            SE_REGISTRY_KEY,
            DACL_SECURITY_INFORMATION | UNPROTECTED_DACL_SECURITY_INFORMATION,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            pacl,
            std::ptr::null(),
        )
    };
    if err != 0 {
        return Err(io::Error::from_raw_os_error(err as i32));
    }
    Ok(())
}

/// サービスとドライバを守る (install の最後に管理者として呼ぶ)
pub fn lock() -> io::Result<()> {
    // 所有者を SYSTEM にする (所有者は権限を戻せるので、管理者のままにしない)
    enable_privilege("SeRestorePrivilege")?;
    enable_privilege("SeTakeOwnershipPrivilege")?;
    for s in SERVICES {
        set_service_sd(
            s,
            LOCKED_SERVICE_SDDL,
            OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
        )
        .map_err(|e| io::Error::new(e.kind(), format!("service {s}: {e}")))?;
        lock_key(s).map_err(|e| io::Error::new(e.kind(), format!("registry key of {s}: {e}")))?;
    }
    log!("locked services {SERVICES:?}: only SYSTEM can stop, reconfigure or delete them");
    Ok(())
}

/// 守りを外す (Windows の既定の権限に戻す)。普段はインストーラが一時的なタスクで SYSTEM として呼ぶ。
/// 管理者として実行した時は所有権を取ってから戻す (タスク スケジューラの動かないセーフモードでの復旧用)。
/// この後は管理者が今までどおり止めて入れ替えられる
pub fn unlock() -> io::Result<()> {
    let denied = |e: &io::Error| e.raw_os_error() == Some(5);
    let mut first_err = None;
    for s in SERVICES {
        let service =
            set_service_sd(s, DEFAULT_SERVICE_SDDL, DACL_SECURITY_INFORMATION).or_else(|e| {
                if !denied(&e) {
                    return Err(e);
                }
                take_ownership()?;
                set_service_sd(s, "O:BA", OWNER_SECURITY_INFORMATION)?;
                set_service_sd(s, DEFAULT_SERVICE_SDDL, DACL_SECURITY_INFORMATION)
            });
        let key = unlock_key(s).or_else(|e| {
            if !denied(&e) {
                return Err(e);
            }
            take_ownership()?;
            set_key_owner(s, "O:BA")?;
            unlock_key(s)
        });
        for r in [service, key] {
            match r {
                // 無い (ドライバだけ外れている等) のは構わない
                Ok(()) => {}
                Err(e) if e.raw_os_error() == Some(1060) || e.raw_os_error() == Some(2) => {}
                Err(e) => {
                    log!("unlock {s}: {e}");
                    first_err.get_or_insert(e);
                }
            }
        }
    }
    match first_err {
        Some(e) => Err(e),
        None => {
            log!("unlocked services {SERVICES:?}");
            Ok(())
        }
    }
}

fn take_ownership() -> io::Result<()> {
    enable_privilege("SeTakeOwnershipPrivilege")?;
    enable_privilege("SeRestorePrivilege")
}

fn set_key_owner(service: &str, sddl: &str) -> io::Result<()> {
    let sd = Sd::new(sddl)?;
    let path = key_path(service);
    let err = unsafe {
        SetNamedSecurityInfoW(
            path.as_ptr(),
            SE_REGISTRY_KEY,
            OWNER_SECURITY_INFORMATION,
            sd.owner(),
            std::ptr::null_mut(),
            std::ptr::null(),
            std::ptr::null(),
        )
    };
    if err != 0 {
        return Err(io::Error::from_raw_os_error(err as i32));
    }
    Ok(())
}
