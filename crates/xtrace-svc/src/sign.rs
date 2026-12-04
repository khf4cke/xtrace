//! イメージのデジタル署名を調べて、署名者 (証明書のサブジェクト名) を返す。
//! 埋め込みの署名 (Authenticode) を先に見て、無ければ Windows のカタログ (.cat) から探す
//! (Windows 付属の DLL の多くはカタログ署名)。失効の確認はしない (ネットワークに出ないため)。

use std::{
    collections::HashMap,
    ptr,
    time::{Duration, Instant},
};

use windows_sys::{
    Win32::{
        Foundation::{
            CloseHandle, ERROR_NOT_FOUND, GENERIC_READ, GetLastError, HANDLE, INVALID_HANDLE_VALUE,
        },
        Security::{
            Cryptography::{
                CERT_NAME_SIMPLE_DISPLAY_TYPE,
                Catalog::{
                    CATALOG_INFO, CryptCATAdminAcquireContext2,
                    CryptCATAdminCalcHashFromFileHandle2, CryptCATAdminEnumCatalogFromHash,
                    CryptCATAdminReleaseCatalogContext, CryptCATAdminReleaseContext,
                    CryptCATCatalogInfoFromContext,
                },
                CertGetNameStringW,
            },
            WinTrust::{
                WINTRUST_ACTION_GENERIC_VERIFY_V2, WINTRUST_CATALOG_INFO, WINTRUST_DATA,
                WINTRUST_FILE_INFO, WTD_CACHE_ONLY_URL_RETRIEVAL, WTD_CHOICE_CATALOG,
                WTD_CHOICE_FILE, WTD_REVOKE_NONE, WTD_STATEACTION_CLOSE, WTD_STATEACTION_VERIFY,
                WTD_UI_NONE, WTHelperGetProvCertFromChain, WTHelperGetProvSignerFromChain,
                WTHelperProvDataFromStateData, WinVerifyTrust,
            },
        },
        Storage::FileSystem::{
            CreateFileW, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING,
        },
    },
    core::PCWSTR,
};

/// 署名の状態 (images.sign_status)
pub const SIGN_NONE: i64 = 0;
pub const SIGN_VALID: i64 = 1;
/// 署名はあるが信頼できない (信頼されていないルート・改ざん・期限切れなど)。`error` に理由
pub const SIGN_UNTRUSTED: i64 = 2;
/// ファイルを開けなかった
pub const SIGN_UNREADABLE: i64 = -1;

/// 署名の置き場所 (images.sign_kind)
pub const KIND_EMBEDDED: i64 = 1;
pub const KIND_CATALOG: i64 = 2;

const TRUST_E_NOSIGNATURE: i32 = 0x800B_0100_u32 as i32;
const TRUST_E_SUBJECT_FORM_UNKNOWN: i32 = 0x800B_0003_u32 as i32;
const TRUST_E_PROVIDER_UNKNOWN: i32 = 0x800B_0001_u32 as i32;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignInfo {
    pub status: i64,
    /// KIND_EMBEDDED / KIND_CATALOG (署名なしなら None)
    pub kind: Option<i64>,
    /// 署名者 (証明書のサブジェクトの表示名)
    pub signer: Option<String>,
    /// WinVerifyTrust の結果 (HRESULT、0 は成功)
    pub error: i32,
}

impl SignInfo {
    fn none(error: i32) -> Self {
        Self {
            status: SIGN_NONE,
            kind: None,
            signer: None,
            error,
        }
    }
}

/// 「今は分からない」をキャッシュしておく時間。過ぎたらまた調べる
const UNKNOWN_TTL: Duration = Duration::from_secs(60);

/// SHA-256 (空ならパス) → 結果のキャッシュ
#[derive(Default)]
pub struct SignCache {
    map: HashMap<String, SignInfo>,
    /// カタログを引けずに決められなかったもの (いつ調べたか)
    unknown: HashMap<String, Instant>,
    pub checked: u64,
    /// カタログを引けずに決められなかった数
    pub unknown_count: u64,
}

/// キャッシュの結果
pub enum Cached {
    Known(SignInfo),
    /// 少し前に調べて決められなかった
    Unknown,
    Miss,
}

impl SignCache {
    pub fn get(&self, key: &str) -> Cached {
        if let Some(s) = self.map.get(key) {
            return Cached::Known(s.clone());
        }
        match self.unknown.get(key) {
            Some(t) if t.elapsed() < UNKNOWN_TTL => Cached::Unknown,
            _ => Cached::Miss,
        }
    }

    /// 結果を覚える。None (決められなかった) は少しの間だけ覚える
    pub fn insert(&mut self, key: String, info: Option<SignInfo>) {
        if self.map.len() >= 50_000 {
            self.map.clear();
        }
        if self.unknown.len() >= 10_000 {
            self.unknown.clear();
        }
        match info {
            Some(info) => {
                self.unknown.remove(&key);
                self.map.insert(key, info);
            }
            None => {
                self.unknown.insert(key, Instant::now());
            }
        }
    }

    /// NT パスのファイルを調べる (キャッシュは見ない)。None は今は決められない
    pub fn check(&mut self, nt_path: &str) -> Option<SignInfo> {
        self.checked += 1;
        let r = check_file(nt_path);
        if r.is_none() {
            self.unknown_count += 1;
        }
        r
    }
}

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain([0]).collect()
}

struct File(HANDLE);

impl Drop for File {
    fn drop(&mut self) {
        unsafe { CloseHandle(self.0) };
    }
}

/// NT パスのファイルの署名を調べる。
/// None は今は決められない (埋め込みの署名が無く、カタログも引けなかった。
/// OS の終了中や起動直後でカタログのサービスが止まっている時など)。後でまた調べること
pub fn check_file(nt_path: &str) -> Option<SignInfo> {
    if nt_path.is_empty() {
        return Some(SignInfo {
            status: SIGN_UNREADABLE,
            kind: None,
            signer: None,
            error: 0,
        });
    }
    // \\?\GLOBALROOT + NT パスで、\Device\... や \SystemRoot\... をそのまま開ける
    let path = wide(&format!(r"\\?\GLOBALROOT{nt_path}"));
    let h = unsafe {
        CreateFileW(
            path.as_ptr(),
            GENERIC_READ,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            ptr::null(),
            OPEN_EXISTING,
            0,
            ptr::null_mut(),
        )
    };
    if h == INVALID_HANDLE_VALUE {
        return Some(SignInfo {
            status: SIGN_UNREADABLE,
            kind: None,
            signer: None,
            error: std::io::Error::last_os_error().raw_os_error().unwrap_or(0),
        });
    }
    let file = File(h);
    let embedded = verify_embedded(&path, file.0);
    match embedded.error {
        TRUST_E_NOSIGNATURE | TRUST_E_SUBJECT_FORM_UNKNOWN | TRUST_E_PROVIDER_UNKNOWN => {
            match verify_catalog(&path, file.0) {
                Catalog::Found(r) => Some(r),
                Catalog::NotFound => Some(embedded),
                Catalog::Unavailable => None,
            }
        }
        _ => Some(embedded),
    }
}

enum Catalog {
    Found(SignInfo),
    /// どのカタログにも無い
    NotFound,
    /// カタログを引けなかった (カタログのサービスが動いていないなど)
    Unavailable,
}

/// WinVerifyTrust を呼んで、結果と署名者を返す
unsafe fn verify(data: &mut WINTRUST_DATA, kind: i64) -> SignInfo {
    let mut action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
    let result =
        unsafe { WinVerifyTrust(ptr::null_mut(), &mut action, ptr::from_mut(data).cast()) };
    let signer = unsafe { signer_name(data.hWVTStateData) };
    data.dwStateAction = WTD_STATEACTION_CLOSE;
    unsafe { WinVerifyTrust(ptr::null_mut(), &mut action, ptr::from_mut(data).cast()) };
    match result {
        0 => SignInfo {
            status: SIGN_VALID,
            kind: Some(kind),
            signer,
            error: 0,
        },
        TRUST_E_NOSIGNATURE | TRUST_E_SUBJECT_FORM_UNKNOWN | TRUST_E_PROVIDER_UNKNOWN => {
            SignInfo::none(result)
        }
        e => SignInfo {
            status: SIGN_UNTRUSTED,
            kind: Some(kind),
            signer,
            error: e,
        },
    }
}

fn trust_data() -> WINTRUST_DATA {
    let mut d: WINTRUST_DATA = unsafe { std::mem::zeroed() };
    d.cbStruct = size_of::<WINTRUST_DATA>() as u32;
    d.dwUIChoice = WTD_UI_NONE;
    d.fdwRevocationChecks = WTD_REVOKE_NONE;
    d.dwStateAction = WTD_STATEACTION_VERIFY;
    d.dwProvFlags = WTD_CACHE_ONLY_URL_RETRIEVAL;
    d
}

fn verify_embedded(path: &[u16], file: HANDLE) -> SignInfo {
    let mut info = WINTRUST_FILE_INFO {
        cbStruct: size_of::<WINTRUST_FILE_INFO>() as u32,
        pcwszFilePath: path.as_ptr(),
        hFile: file,
        pgKnownSubject: ptr::null_mut(),
    };
    let mut d = trust_data();
    d.dwUnionChoice = WTD_CHOICE_FILE;
    d.Anonymous.pFile = &mut info;
    unsafe { verify(&mut d, KIND_EMBEDDED) }
}

/// カタログから探す。SHA-256 のカタログを先に、無ければ SHA-1 (古いカタログ) を見る。
/// 片方でも引けなければ Unavailable
fn verify_catalog(path: &[u16], file: HANDLE) -> Catalog {
    let sha256 = wide("SHA256");
    let mut unavailable = false;
    for alg in [sha256.as_ptr(), ptr::null()] {
        match unsafe { verify_catalog_with(path, file, alg) } {
            Catalog::Found(r) => return Catalog::Found(r),
            Catalog::NotFound => {}
            Catalog::Unavailable => unavailable = true,
        }
    }
    if unavailable {
        Catalog::Unavailable
    } else {
        Catalog::NotFound
    }
}

unsafe fn verify_catalog_with(path: &[u16], file: HANDLE, alg: PCWSTR) -> Catalog {
    let mut admin: isize = 0;
    if unsafe { CryptCATAdminAcquireContext2(&mut admin, ptr::null(), alg, ptr::null(), 0) } == 0 {
        return Catalog::Unavailable;
    }
    let result = (|| {
        let mut hash = [0u8; 64];
        let mut len = hash.len() as u32;
        if unsafe {
            CryptCATAdminCalcHashFromFileHandle2(admin, file, &mut len, hash.as_mut_ptr(), 0)
        } == 0
        {
            // 中身からハッシュを作れない形式。カタログには載りようがない
            return Catalog::NotFound;
        }
        let cat = unsafe {
            CryptCATAdminEnumCatalogFromHash(admin, hash.as_ptr(), len, 0, ptr::null_mut())
        };
        if cat == 0 {
            // 載っていなければ ERROR_NOT_FOUND。それ以外はカタログのデータベースを引けていない
            return match unsafe { GetLastError() } {
                ERROR_NOT_FOUND => Catalog::NotFound,
                _ => Catalog::Unavailable,
            };
        }
        let mut ci: CATALOG_INFO = unsafe { std::mem::zeroed() };
        ci.cbStruct = size_of::<CATALOG_INFO>() as u32;
        let r = if unsafe { CryptCATCatalogInfoFromContext(cat, &mut ci, 0) } != 0 {
            let tag: String = hash[..len as usize]
                .iter()
                .map(|b| format!("{b:02X}"))
                .collect();
            let tag = wide(&tag);
            let mut info: WINTRUST_CATALOG_INFO = unsafe { std::mem::zeroed() };
            info.cbStruct = size_of::<WINTRUST_CATALOG_INFO>() as u32;
            info.pcwszCatalogFilePath = ci.wszCatalogFile.as_ptr();
            info.pcwszMemberTag = tag.as_ptr();
            info.pcwszMemberFilePath = path.as_ptr();
            info.hMemberFile = file;
            info.pbCalculatedFileHash = hash.as_mut_ptr();
            info.cbCalculatedFileHash = len;
            info.hCatAdmin = admin;
            let mut d = trust_data();
            d.dwUnionChoice = WTD_CHOICE_CATALOG;
            d.Anonymous.pCatalog = &mut info;
            Catalog::Found(unsafe { verify(&mut d, KIND_CATALOG) })
        } else {
            Catalog::Unavailable
        };
        unsafe { CryptCATAdminReleaseCatalogContext(admin, cat, 0) };
        r
    })();
    unsafe { CryptCATAdminReleaseContext(admin, 0) };
    result
}

/// 検証の状態から、最初の署名者の証明書の表示名を取る
unsafe fn signer_name(state: HANDLE) -> Option<String> {
    if state.is_null() {
        return None;
    }
    unsafe {
        let prov = WTHelperProvDataFromStateData(state);
        if prov.is_null() {
            return None;
        }
        let sgnr = WTHelperGetProvSignerFromChain(prov, 0, 0, 0);
        if sgnr.is_null() {
            return None;
        }
        let cert = WTHelperGetProvCertFromChain(sgnr, 0);
        if cert.is_null() || (*cert).pCert.is_null() {
            return None;
        }
        let mut buf = [0u16; 512];
        let n = CertGetNameStringW(
            (*cert).pCert,
            CERT_NAME_SIMPLE_DISPLAY_TYPE,
            0,
            ptr::null(),
            buf.as_mut_ptr(),
            buf.len() as u32,
        );
        // n は終端の NUL を含む文字数 (名前が無ければ 1)
        (n > 1).then(|| String::from_utf16_lossy(&buf[..n as usize - 1]))
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// システムの NT パス (\Device\HarddiskVolumeN\Windows\...) を作る
    pub(crate) fn nt(path: &str) -> String {
        let drive = &path[..2];
        let mut buf = [0u16; 512];
        let n = unsafe {
            windows_sys::Win32::Storage::FileSystem::QueryDosDeviceW(
                wide(drive).as_ptr(),
                buf.as_mut_ptr(),
                buf.len() as u32,
            )
        };
        assert!(n > 0);
        let end = buf.iter().position(|&c| c == 0).unwrap();
        format!("{}{}", String::from_utf16_lossy(&buf[..end]), &path[2..])
    }

    #[test]
    fn windows_files_are_signed_by_microsoft() {
        let windir = std::env::var("SystemRoot").unwrap();
        // カタログ署名 (kernel32.dll) と埋め込み署名 (ntoskrnl.exe) の両方
        for f in [r"System32\kernel32.dll", r"System32\ntoskrnl.exe"] {
            let r = check_file(&nt(&format!(r"{windir}\{f}"))).unwrap();
            assert_eq!(r.status, SIGN_VALID, "{f}: {r:?}");
            assert!(
                r.signer.as_deref().unwrap_or("").contains("Microsoft"),
                "{f}: {r:?}"
            );
        }
        // \SystemRoot\ の形 (ドライバの読み込みで届く) でも開ける
        let r = check_file(r"\SystemRoot\System32\drivers\tcpip.sys").unwrap();
        assert_eq!(r.status, SIGN_VALID, "{r:?}");
    }

    #[test]
    fn unsigned_and_missing_files() {
        let dir = std::env::temp_dir().join(format!("xtrace-sign-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let p = dir.join("plain.dll");
        std::fs::write(&p, b"MZ not really a dll").unwrap();
        let r = check_file(&nt(p.to_str().unwrap())).unwrap();
        assert_eq!((r.status, r.signer), (SIGN_NONE, None));
        let r = check_file(&nt(dir.join("missing.dll").to_str().unwrap())).unwrap();
        assert_eq!(r.status, SIGN_UNREADABLE);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
