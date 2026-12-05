//! ドライバの守り (案 2) を外す・戻すコマンドと、ホストでの署名。
//!
//! 守りを外す手順 (ホストの `scripts\unlock-vm.ps1` が行う):
//! 1. VM で `xtrace-svc challenge` → ドライバが作った nonce (16 進) を表示する
//! 2. ホストで `xtrace-svc sign-unlock <nonce>` → 秘密鍵 (`%USERPROFILE%\.xtrace\unlock.key`) で署名を表示する
//! 3. VM で `xtrace-svc unlock <署名>` → ドライバが公開鍵で確かめて 30 分だけ守りを外し、続けて SCM・レジストリの権限も戻す

use std::{fs, io, mem::size_of, path::PathBuf, ptr};

use windows_sys::Win32::{
    Foundation::{CloseHandle, GENERIC_READ, GENERIC_WRITE, HANDLE, INVALID_HANDLE_VALUE},
    Security::Cryptography::{BCRYPT_USE_SYSTEM_PREFERRED_RNG, BCryptGenRandom},
    Storage::FileSystem::{CreateFileW, OPEN_EXISTING},
    System::IO::DeviceIoControl,
};
use xtrace_common::{
    IOCTL_XTRACE_GET_CHALLENGE, IOCTL_XTRACE_GET_LOCK_STATE, IOCTL_XTRACE_LOCK,
    IOCTL_XTRACE_UNLOCK, USER_DEVICE_PATH,
    protect::{
        LOCK_ARMED, LOCK_ENFORCING, NONCE_LEN, SIGNATURE_LEN, UNLOCK_PUBLIC_KEY, UnlockState,
        public_key_of, sign_unlock,
    },
};

use crate::guard;

/// イベントを受け取らずに IOCTL だけ送るためのデバイスのハンドル
struct Control(HANDLE);

impl Drop for Control {
    fn drop(&mut self) {
        unsafe { CloseHandle(self.0) };
    }
}

impl Control {
    /// ドライバが無い (読み込まれていない) なら None
    fn open() -> io::Result<Option<Self>> {
        let path: Vec<u16> = USER_DEVICE_PATH.encode_utf16().chain([0]).collect();
        let h = unsafe {
            CreateFileW(
                path.as_ptr(),
                GENERIC_READ | GENERIC_WRITE,
                0,
                ptr::null(),
                OPEN_EXISTING,
                0,
                ptr::null_mut(),
            )
        };
        if h == INVALID_HANDLE_VALUE {
            let e = io::Error::last_os_error();
            // ERROR_FILE_NOT_FOUND: ドライバが無い
            return if e.raw_os_error() == Some(2) {
                Ok(None)
            } else {
                Err(e)
            };
        }
        Ok(Some(Self(h)))
    }

    fn ioctl(&self, code: u32, input: &[u8], output: &mut [u8]) -> io::Result<usize> {
        let mut returned = 0u32;
        let ok = unsafe {
            DeviceIoControl(
                self.0,
                code,
                input.as_ptr().cast(),
                input.len() as u32,
                output.as_mut_ptr().cast(),
                output.len() as u32,
                &mut returned,
                ptr::null_mut(),
            )
        };
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(returned as usize)
    }

    /// 守りの状態と新しい nonce。古いドライバ (v9 まで) は ERROR_INVALID_FUNCTION (1) を返す
    fn challenge(&self) -> io::Result<UnlockState> {
        let mut st = UnlockState::default();
        let out = unsafe {
            std::slice::from_raw_parts_mut((&raw mut st).cast::<u8>(), size_of::<UnlockState>())
        };
        let n = self.ioctl(IOCTL_XTRACE_GET_CHALLENGE, &[], out)?;
        if n != size_of::<UnlockState>() {
            return Err(io::Error::other(format!("short challenge ({n} bytes)")));
        }
        Ok(st)
    }
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn parse_hex<const N: usize>(s: &str) -> Option<[u8; N]> {
    let s = s.trim();
    if s.len() != N * 2 || !s.is_ascii() {
        return None;
    }
    let mut out = [0u8; N];
    for (i, o) in out.iter_mut().enumerate() {
        *o = u8::from_str_radix(&s[i * 2..i * 2 + 2], 16).ok()?;
    }
    Some(out)
}

fn describe(st: &UnlockState) -> String {
    if st.flags & LOCK_ARMED == 0 {
        "driver protection: not armed (the service has not connected since the driver was loaded)"
            .into()
    } else if st.flags & LOCK_ENFORCING != 0 {
        "driver protection: on".into()
    } else {
        format!(
            "driver protection: off for {} more seconds",
            st.unlocked_seconds
        )
    }
}

/// `challenge`: nonce を標準出力に、状態を標準エラーに出す
pub fn challenge() -> io::Result<()> {
    let dev = Control::open()?.ok_or_else(|| io::Error::other("driver is not loaded"))?;
    let st = dev.challenge()?;
    eprintln!("{}", describe(&st));
    println!("{}", hex(&st.nonce));
    Ok(())
}

/// `unlock [SIGNATURE]`: 署名があればドライバの守りを外してから、SCM・レジストリの権限を既定に戻す。
/// 署名が無い時は、ドライバが守っていなければ (無い・古い・解除中・まだ有効でない) 権限だけ戻す
pub fn unlock(signature: Option<&str>) -> io::Result<()> {
    if let Some(dev) = Control::open()? {
        match signature {
            Some(s) => {
                let sig = parse_hex::<SIGNATURE_LEN>(s).ok_or_else(|| {
                    io::Error::new(
                        io::ErrorKind::InvalidInput,
                        format!("signature must be {} hex digits", SIGNATURE_LEN * 2),
                    )
                })?;
                dev.ioctl(IOCTL_XTRACE_UNLOCK, &sig, &mut []).map_err(|e| {
                    io::Error::new(
                        e.kind(),
                        format!("driver refused the signature: {e} (challenge からやり直す)"),
                    )
                })?;
                eprintln!("driver protection is off for 30 minutes");
            }
            None => match dev.challenge() {
                Ok(st) if st.flags & LOCK_ENFORCING != 0 => {
                    return Err(io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        "the driver is protecting the service; unlock it with a signature from the host \
                         (scripts\\unlock-vm.ps1)",
                    ));
                }
                Ok(_) => {}
                // v9 までのドライバには守りが無い
                Err(e) if e.raw_os_error() == Some(1) => {}
                Err(e) => return Err(e),
            },
        }
    } else if signature.is_some() {
        return Err(io::Error::other("driver is not loaded"));
    }
    guard::unlock()?;
    // 守っている間、サービスは STOP を受け付けると報告しない。続けて止められるよう、報告し直すのを待つ
    match crate::service::wait_until_stoppable(std::time::Duration::from_secs(10)) {
        Ok(true) => Ok(()),
        Ok(false) => {
            eprintln!("warning: XTraceSvc does not accept a stop request yet");
            Ok(())
        }
        Err(e) => {
            eprintln!("warning: could not query XTraceSvc: {e}");
            Ok(())
        }
    }
}

/// `lock`: SCM・レジストリの権限を戻してから、ドライバの守りをすぐに戻す
pub fn lock() -> io::Result<()> {
    // 既にドライバが守っていれば、レジストリの権限は書き換えられない (書き換える必要もない)
    if let Some(dev) = Control::open()?
        && let Ok(st) = dev.challenge()
        && st.flags & LOCK_ENFORCING != 0
    {
        eprintln!("{}", describe(&st));
        return Ok(());
    }
    guard::lock()?;
    relock_driver()
}

/// ドライバがいま守っているか (nonce は作り直さない)。分からなければ false
pub fn driver_enforcing() -> bool {
    let Ok(Some(dev)) = Control::open() else {
        return false;
    };
    let mut st = UnlockState::default();
    let out = unsafe {
        std::slice::from_raw_parts_mut((&raw mut st).cast::<u8>(), size_of::<UnlockState>())
    };
    matches!(dev.ioctl(IOCTL_XTRACE_GET_LOCK_STATE, &[], out), Ok(n) if n == out.len())
        && st.flags & LOCK_ENFORCING != 0
}

/// ドライバの守りをすぐに戻す (ドライバが無い・古いなら何もしない)
pub fn relock_driver() -> io::Result<()> {
    if let Some(dev) = Control::open()? {
        match dev.ioctl(IOCTL_XTRACE_LOCK, &[], &mut []) {
            Ok(_) => eprintln!("driver protection is on"),
            Err(e) if e.raw_os_error() == Some(1) => {}
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

/// LSA の設定のキー (ログに出す NT パス)
const LSA_KEY_NT: &str = r"\REGISTRY\MACHINE\SYSTEM\CurrentControlSet\Control\Lsa";

/// LSA の保護 (lsass を PPL で動かす RunAsPPL) が有効か。読めなければ None
pub fn lsa_protected() -> Option<bool> {
    use windows_sys::Win32::System::Registry::{
        HKEY_LOCAL_MACHINE, RRF_RT_REG_DWORD, RegGetValueW,
    };
    let key: Vec<u16> = r"SYSTEM\CurrentControlSet\Control\Lsa"
        .encode_utf16()
        .chain([0])
        .collect();
    let name: Vec<u16> = "RunAsPPL".encode_utf16().chain([0]).collect();
    let mut value = 0u32;
    let mut size = size_of::<u32>() as u32;
    let rc = unsafe {
        RegGetValueW(
            HKEY_LOCAL_MACHINE,
            key.as_ptr(),
            name.as_ptr(),
            RRF_RT_REG_DWORD,
            ptr::null_mut(),
            (&raw mut value).cast(),
            &mut size,
        )
    };
    match rc {
        0 => Some(value != 0),
        2 => Some(false), // 値が無い = 既定 (無効)
        _ => None,
    }
}

/// サービスの起動時: LSA の保護が無いと、ドライバが守っている間 lsass はサービスのメモリに書けず、
/// サービスの HTTPS (RDAP) が失敗するので知らせる
pub fn warn_if_lsa_unprotected() {
    if lsa_protected() == Some(false) {
        crate::log!(
            "warning: LSA protection is off ({LSA_KEY_NT} RunAsPPL); while the driver protects the service, \
             HTTPS lookups (RDAP) fail. Set RunAsPPL = 1 and restart"
        );
    }
}

// ---- ホスト側 ------------------------------------------------------------------

/// 秘密鍵の置き場所 (`%USERPROFILE%\.xtrace\unlock.key`、種 32 バイトの 16 進)
fn key_path() -> io::Result<PathBuf> {
    let home = std::env::var_os("USERPROFILE")
        .ok_or_else(|| io::Error::other("USERPROFILE is not set"))?;
    Ok(PathBuf::from(home).join(".xtrace").join("unlock.key"))
}

fn read_seed() -> io::Result<[u8; 32]> {
    let path = key_path()?;
    let text = fs::read_to_string(&path).map_err(|e| {
        io::Error::new(
            e.kind(),
            format!("{}: {e} (xtrace-svc keygen で作る)", path.display()),
        )
    })?;
    parse_hex::<32>(&text)
        .ok_or_else(|| io::Error::other(format!("{}: not 64 hex digits", path.display())))
}

/// `keygen`: 秘密鍵が無ければ作り、公開鍵 (unlock.pub に書く値) を表示する。あれば作り直さない
pub fn keygen() -> io::Result<()> {
    let path = key_path()?;
    if !path.exists() {
        let mut seed = [0u8; 32];
        let status = unsafe {
            BCryptGenRandom(
                ptr::null_mut(),
                seed.as_mut_ptr(),
                seed.len() as u32,
                BCRYPT_USE_SYSTEM_PREFERRED_RNG,
            )
        };
        if status != 0 {
            return Err(io::Error::other(format!(
                "BCryptGenRandom failed 0x{status:08x}"
            )));
        }
        if let Some(dir) = path.parent() {
            fs::create_dir_all(dir)?;
        }
        fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&path)
            .and_then(|mut f| {
                io::Write::write_all(&mut f, format!("{}\n", hex(&seed)).as_bytes())
            })?;
        eprintln!("created {}", path.display());
    } else {
        eprintln!("using {}", path.display());
    }
    let pk = public_key_of(&read_seed()?);
    if pk != UNLOCK_PUBLIC_KEY {
        eprintln!(
            "this build has a different public key; write the line below to crates\\xtrace-common\\unlock.pub and rebuild"
        );
    }
    println!("{}", hex(&pk));
    Ok(())
}

/// `sign-unlock NONCE`: nonce への署名を表示する
pub fn sign(nonce: &str) -> io::Result<()> {
    let nonce = parse_hex::<NONCE_LEN>(nonce).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("nonce must be {} hex digits", NONCE_LEN * 2),
        )
    })?;
    let seed = read_seed()?;
    if public_key_of(&seed) != UNLOCK_PUBLIC_KEY {
        eprintln!("warning: the key does not match this build's public key (unlock.pub)");
    }
    println!("{}", hex(&sign_unlock(&seed, &nonce)));
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_hex_of_fixed_length() {
        assert_eq!(parse_hex::<2>("0aFF"), Some([0x0a, 0xff]));
        assert_eq!(parse_hex::<2>(" 0aff\n"), Some([0x0a, 0xff]));
        assert_eq!(parse_hex::<2>("0aff00"), None);
        assert_eq!(parse_hex::<2>("0afg"), None);
        assert_eq!(hex(&[1, 0xab]), "01ab");
    }
}
