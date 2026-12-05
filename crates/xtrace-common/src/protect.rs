//! 自己防衛 (ドライバがサービス・ドライバ自身を守る) の共有部分。
//!
//! - 守りを外す (解除する) には、ドライバが出す使い捨ての乱数 (nonce) に、ホストだけが持つ秘密鍵で
//!   Ed25519 の署名を付けて渡す。ドライバは埋め込んだ公開鍵 (`unlock.pub`) で確かめる
//! - 守る対象の名前の判定 (ファイルはボリュームの中のパス、レジストリは NT パス)。大文字小文字は区別しない

/// nonce のバイト数
pub const NONCE_LEN: usize = 32;
/// 署名のバイト数
pub const SIGNATURE_LEN: usize = 64;
/// 署名する内容の頭に付ける文字列 (ほかの用途の署名を流用されないように)
pub const UNLOCK_CONTEXT: &[u8; 16] = b"xtrace-unlock-v1";
/// 解除が続く時間 (秒)。過ぎると自動で守りに戻る
pub const UNLOCK_SECONDS: u32 = 30 * 60;

/// ドライバに埋め込む公開鍵 (`crates/xtrace-common/unlock.pub` の 16 進 64 文字)。
/// 秘密鍵はホストの `%USERPROFILE%\.xtrace\unlock.key` にだけ置く (`xtrace-svc keygen`)
pub const UNLOCK_PUBLIC_KEY: [u8; 32] = parse_hex32(include_str!("../unlock.pub"));

/// 署名する内容: `UNLOCK_CONTEXT` + nonce
pub fn unlock_message(nonce: &[u8; NONCE_LEN]) -> [u8; UNLOCK_CONTEXT.len() + NONCE_LEN] {
    let mut m = [0u8; UNLOCK_CONTEXT.len() + NONCE_LEN];
    m[..UNLOCK_CONTEXT.len()].copy_from_slice(UNLOCK_CONTEXT);
    m[UNLOCK_CONTEXT.len()..].copy_from_slice(nonce);
    m
}

/// nonce への署名が `public_key` の持ち主のものか
pub fn verify_unlock(
    public_key: &[u8; 32],
    nonce: &[u8; NONCE_LEN],
    signature: &[u8; SIGNATURE_LEN],
) -> bool {
    let pk = ed25519_compact::PublicKey::new(*public_key);
    let sig = ed25519_compact::Signature::new(*signature);
    pk.verify(unlock_message(nonce), &sig).is_ok()
}

/// 秘密鍵の種 (32 バイト) で nonce に署名する (ホスト側)
pub fn sign_unlock(seed: &[u8; 32], nonce: &[u8; NONCE_LEN]) -> [u8; SIGNATURE_LEN] {
    let kp = ed25519_compact::KeyPair::from_seed(ed25519_compact::Seed::new(*seed));
    *kp.sk.sign(unlock_message(nonce), None)
}

/// 秘密鍵の種から公開鍵を作る
pub fn public_key_of(seed: &[u8; 32]) -> [u8; 32] {
    let kp = ed25519_compact::KeyPair::from_seed(ed25519_compact::Seed::new(*seed));
    *kp.pk
}

/// 16 進 64 文字 (前後の空白・改行は無視) を 32 バイトにする。コンパイル時に使う
pub const fn parse_hex32(s: &str) -> [u8; 32] {
    let b = s.as_bytes();
    let mut out = [0u8; 32];
    let mut n = 0; // 読んだ 16 進の桁数
    let mut i = 0;
    while i < b.len() {
        let c = b[i];
        i += 1;
        let v = match c {
            b'0'..=b'9' => c - b'0',
            b'a'..=b'f' => c - b'a' + 10,
            b'A'..=b'F' => c - b'A' + 10,
            b' ' | b'\t' | b'\r' | b'\n' => continue,
            _ => panic!("unlock.pub: 16 進以外の文字"),
        };
        assert!(n < 64, "unlock.pub: 64 桁より長い");
        out[n / 2] |= if n % 2 == 0 { v << 4 } else { v };
        n += 1;
    }
    assert!(n == 64, "unlock.pub: 64 桁ではない");
    out
}

// ---- IOCTL の受け渡し --------------------------------------------------------

/// `UnlockState::flags`: 守っている (いま拒否している)
pub const LOCK_ENFORCING: u32 = 1 << 0;
/// `UnlockState::flags`: 守りが有効 (解除中でも、時間が来れば守りに戻る)
pub const LOCK_ARMED: u32 = 1 << 1;

/// `IOCTL_XTRACE_GET_CHALLENGE` の出力
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct UnlockState {
    pub flags: u32,
    /// 解除の残り秒数 (解除中でなければ 0)
    pub unlocked_seconds: u32,
    /// 署名する nonce (1 回だけ使える。次の GET_CHALLENGE か UNLOCK で捨てられる)
    pub nonce: [u8; NONCE_LEN],
}

// ---- 名前の判定 ---------------------------------------------------------------

/// 守るファイル・フォルダ (ボリュームの中のパス)。この下もすべて
const PROTECTED_DIRS: &[&str] = &[r"\Program Files\xtrace", DATA_DIR];
/// DB とログのフォルダ。ここはサービスのプロセスだけは書いてよい (`is_data_path`)
const DATA_DIR: &str = r"\ProgramData\xtrace";
/// 守るフォルダの名前の頭 (この親フォルダの直下で、名前がこれで始まるもの)。Driver Store のドライバ
const PROTECTED_PREFIXED: &[(&str, &str)] = &[(
    r"\Windows\System32\DriverStore\FileRepository",
    "xtrace_driver.inf_",
)];
/// サービスの exe (ドライバにつないでよいのはこれだけ)
const SERVICE_IMAGE: &str = r"\Program Files\xtrace\xtrace-svc.exe";
/// LSA (TLS などのセキュリティパッケージ)。クライアントのメモリに結果を書くので、サービスのプロセスへの書き込みの権限が要る
const LSASS_IMAGE: &str = r"\Windows\System32\lsass.exe";

/// 守るサービスのキー (`\REGISTRY\MACHINE\SYSTEM\<制御セット>\Services\` の下の名前)
const PROTECTED_SERVICES: &[&str] = &["XTraceSvc", "XTrace"];
const SYSTEM_KEY: &str = r"\REGISTRY\MACHINE\SYSTEM";
/// ブート構成 (BCD) のハイブ
const BCD_KEY: &str = r"\REGISTRY\MACHINE\BCD00000000";

const BACKSLASH: u16 = b'\\' as u16;

#[inline]
fn lower(c: u16) -> u16 {
    if (b'A' as u16..=b'Z' as u16).contains(&c) {
        c + 32
    } else {
        c
    }
}

/// `name` が ASCII の `s` と (大文字小文字を無視して) 等しいか
fn eq_ascii(name: &[u16], s: &str) -> bool {
    name.len() == s.len()
        && name
            .iter()
            .zip(s.bytes())
            .all(|(&a, b)| lower(a) == lower(b as u16))
}

/// `name` が `s` で始まるか (大文字小文字を無視)
fn starts_ascii(name: &[u16], s: &str) -> bool {
    name.len() >= s.len() && eq_ascii(&name[..s.len()], s)
}

/// `name` が `dir` そのものか、その下か
fn at_or_under(name: &[u16], dir: &str) -> bool {
    starts_ascii(name, dir) && (name.len() == dir.len() || name[dir.len()] == BACKSLASH)
}

/// 末尾の `\` を除く (ルート `\` はそのまま)
fn trim_end(name: &[u16]) -> &[u16] {
    match name {
        [rest @ .., BACKSLASH] if !rest.is_empty() => rest,
        _ => name,
    }
}

/// `\Device\HarddiskVolume3\Program Files\...` からボリュームの中のパス (`\Program Files\...`) を取り出す。
/// ボリュームのルートそのものなら `\`
pub fn volume_relative(name: &[u16]) -> Option<&[u16]> {
    if !starts_ascii(name, r"\Device\") {
        return None;
    }
    let rest = &name[r"\Device\".len()..];
    match rest.iter().position(|&c| c == BACKSLASH) {
        Some(i) => Some(&rest[i..]),
        None => Some(&[BACKSLASH][..]),
    }
}

/// 書き込み・削除・名前変更から守るファイルか (ボリュームの中のパス)
pub fn is_protected_path(rel: &[u16]) -> bool {
    let rel = trim_end(rel);
    if PROTECTED_DIRS.iter().any(|d| at_or_under(rel, d)) {
        return true;
    }
    PROTECTED_PREFIXED.iter().any(|(parent, prefix)| {
        at_or_under(rel, parent)
            && rel.len() > parent.len()
            && starts_ascii(&rel[parent.len() + 1..], prefix)
    })
}

/// DB とログのフォルダ (`\ProgramData\xtrace`) かその下か。サービス自身の書き込みは許す
pub fn is_data_path(rel: &[u16]) -> bool {
    at_or_under(trim_end(rel), DATA_DIR)
}

/// DB とログのフォルダにある SQLite の WAL の索引 (`*-shm`) か。読むだけの接続 (ビューア・sql.exe) も
/// 書き込みで開くので、削除・名前変更・権限の変更でなければ開くのを許す (DB 本体と `-wal` は守ったまま)
pub fn is_wal_index(rel: &[u16]) -> bool {
    const SHM: &str = "-shm";
    let rel = trim_end(rel);
    is_data_path(rel) && rel.len() > SHM.len() && eq_ascii(&rel[rel.len() - SHM.len()..], SHM)
}

/// 守るフォルダの親 (名前変更・削除させない)。例: `\Program Files`
pub fn is_protected_ancestor(rel: &[u16]) -> bool {
    let rel = trim_end(rel);
    let is_parent_of = |root: &str| {
        // root が rel の下にある (rel + `\` で始まる)。ルート `\` は何もしない
        rel.len() > 1
            && root.len() > rel.len()
            && starts_ascii(rel, &root[..rel.len()])
            && root.as_bytes()[rel.len()] == b'\\'
    };
    PROTECTED_DIRS.iter().any(|d| is_parent_of(d))
        || PROTECTED_PREFIXED
            .iter()
            .any(|(parent, _)| eq_ascii(rel, parent) || is_parent_of(parent))
}

/// サービスの exe か (`SeLocateProcessImageName` のデバイス形式のパス)
pub fn is_service_image(name: &[u16]) -> bool {
    volume_relative(name).is_some_and(|rel| eq_ascii(rel, SERVICE_IMAGE))
}

/// lsass.exe か (`SeLocateProcessImageName` のデバイス形式のパス)
pub fn is_lsass_image(name: &[u16]) -> bool {
    volume_relative(name).is_some_and(|rel| eq_ascii(rel, LSASS_IMAGE))
}

/// 開く時の名前 (呼び出し元が渡したまま) が守るファイルかもしれないか。
/// 守るファイルの名前はすべて "xtrace" を含み、短い名前 (8.3) なら "~" を含む
pub fn may_be_protected_raw(raw: &[u16]) -> bool {
    const KEY: &[u8] = b"xtrace";
    raw.contains(&(b'~' as u16))
        || raw
            .windows(KEY.len())
            .any(|w| w.iter().zip(KEY).all(|(&a, &b)| lower(a) == b as u16))
}

/// `\REGISTRY\MACHINE\SYSTEM\<制御セット>\Services\` の後ろ (制御セットは ControlSet00N か CurrentControlSet)
fn services_rest(key: &[u16]) -> Option<&[u16]> {
    if !starts_ascii(key, SYSTEM_KEY) || key.get(SYSTEM_KEY.len()) != Some(&BACKSLASH) {
        return None;
    }
    let rest = &key[SYSTEM_KEY.len() + 1..];
    let end = rest.iter().position(|&c| c == BACKSLASH)?;
    let set = &rest[..end];
    if !(starts_ascii(set, "ControlSet") || eq_ascii(set, "CurrentControlSet")) {
        return None;
    }
    let rest = &rest[end..];
    let services = r"\Services\";
    starts_ascii(rest, services).then(|| &rest[services.len()..])
}

/// 守るレジストリのキーか (サービスとドライバのキーとその下)
pub fn is_protected_key(key: &[u16]) -> bool {
    let key = trim_end(key);
    services_rest(key).is_some_and(|rest| {
        PROTECTED_SERVICES
            .iter()
            .any(|s| starts_ascii(rest, s) && (rest.len() == s.len() || rest[s.len()] == BACKSLASH))
    })
}

/// 守るキーの親 (`SYSTEM`・制御セット・`Services`)。復元 (RestoreKey) や名前変更で丸ごと差し替えさせない
pub fn is_protected_key_ancestor(key: &[u16]) -> bool {
    let key = trim_end(key);
    if eq_ascii(key, SYSTEM_KEY) {
        return true;
    }
    if !starts_ascii(key, SYSTEM_KEY) || key.get(SYSTEM_KEY.len()) != Some(&BACKSLASH) {
        return false;
    }
    let rest = &key[SYSTEM_KEY.len() + 1..];
    match rest.iter().position(|&c| c == BACKSLASH) {
        // 制御セットそのもの
        None => starts_ascii(rest, "ControlSet") || eq_ascii(rest, "CurrentControlSet"),
        Some(end) => {
            let set = &rest[..end];
            (starts_ascii(set, "ControlSet") || eq_ascii(set, "CurrentControlSet"))
                && eq_ascii(&rest[end..], r"\Services")
        }
    }
}

/// ブート構成 (BCD) のキーか
pub fn is_bcd_key(key: &[u16]) -> bool {
    at_or_under(key, BCD_KEY)
}

#[cfg(test)]
mod tests {
    extern crate std;
    use super::*;
    use std::vec::Vec;

    fn w(s: &str) -> Vec<u16> {
        s.encode_utf16().collect()
    }

    #[test]
    fn signatures_round_trip() {
        let seed = [7u8; 32];
        let pk = public_key_of(&seed);
        let nonce = [3u8; NONCE_LEN];
        let sig = sign_unlock(&seed, &nonce);
        assert!(verify_unlock(&pk, &nonce, &sig));
        let mut other = nonce;
        other[0] ^= 1;
        assert!(!verify_unlock(&pk, &other, &sig));
        let mut bad = sig;
        bad[10] ^= 1;
        assert!(!verify_unlock(&pk, &nonce, &bad));
        assert!(!verify_unlock(&public_key_of(&[8u8; 32]), &nonce, &sig));
        // 鍵が全部 0 (未設定) なら何も通らない
        assert!(!verify_unlock(&[0u8; 32], &nonce, &sig));
    }

    #[test]
    fn parses_hex_keys() {
        let k =
            parse_hex32(" 00112233445566778899aabbccddeeff00112233445566778899AABBCCDDEEFF\r\n");
        assert_eq!(k[0], 0x00);
        assert_eq!(k[1], 0x11);
        assert_eq!(k[15], 0xff);
        assert_eq!(k[31], 0xff);
    }

    #[test]
    fn matches_protected_files() {
        let rel = |s: &str| {
            let full = w(&std::format!(r"\Device\HarddiskVolume3{s}"));
            volume_relative(&full).unwrap().to_vec()
        };
        assert!(is_protected_path(&rel(r"\Program Files\xtrace")));
        assert!(is_protected_path(&rel(
            r"\program files\XTRACE\xtrace-svc.exe"
        )));
        assert!(is_protected_path(&rel(
            r"\Program Files\xtrace\driver\x.sys"
        )));
        assert!(is_protected_path(&rel(r"\Program Files\xtrace\")));
        assert!(!is_protected_path(&rel(r"\Program Files\xtrace2\a.exe")));
        assert!(!is_protected_path(&rel(r"\Program Files")));
        assert!(is_protected_path(&rel(
            r"\Windows\System32\DriverStore\FileRepository\xtrace_driver.inf_amd64_0123\xtrace_driver.sys"
        )));
        assert!(is_protected_path(&rel(
            r"\Windows\System32\DriverStore\FileRepository\XTRACE_DRIVER.INF_amd64_0123"
        )));
        assert!(!is_protected_path(&rel(
            r"\Windows\System32\DriverStore\FileRepository\other.inf_amd64_0123\xtrace_driver.sys"
        )));
        assert!(!is_protected_path(&rel(
            r"\Windows\System32\DriverStore\FileRepository"
        )));

        assert!(is_protected_path(&rel(
            r"\ProgramData\xtrace\process.db-wal"
        )));
        assert!(is_data_path(&rel(r"\programdata\XTRACE\xtrace-svc.log")));
        assert!(is_data_path(&rel(r"\ProgramData\xtrace")));
        assert!(!is_data_path(&rel(r"\Program Files\xtrace\xtrace-svc.exe")));
        assert!(is_wal_index(&rel(r"\ProgramData\xtrace\process.db-SHM")));
        assert!(!is_wal_index(&rel(r"\ProgramData\xtrace\process.db-wal")));
        assert!(!is_wal_index(&rel(r"\ProgramData\xtrace\process.db")));
        assert!(!is_wal_index(&rel(r"\Program Files\xtrace\a.db-shm")));
        assert!(!is_protected_path(&rel(r"\ProgramData\xtrace2\a")));
        assert!(is_protected_ancestor(&rel(r"\ProgramData")));
        assert!(is_protected_ancestor(&rel(r"\Program Files")));
        assert!(is_protected_ancestor(&rel(r"\Program Files\")));
        assert!(is_protected_ancestor(&rel(r"\Windows\System32")));
        assert!(is_protected_ancestor(&rel(
            r"\Windows\System32\DriverStore\FileRepository"
        )));
        assert!(!is_protected_ancestor(&rel(r"\")));
        assert!(!is_protected_ancestor(&rel(r"\Program Files\xtrace")));
        assert!(!is_protected_ancestor(&rel(r"\Program")));
        assert!(!is_protected_ancestor(&rel(r"\Users")));

        assert_eq!(
            volume_relative(&w(r"\Device\HarddiskVolume3")).unwrap(),
            &w(r"\")[..]
        );
        assert!(volume_relative(&w(r"C:\x")).is_none());
        assert!(is_service_image(&w(
            r"\Device\HarddiskVolume2\Program Files\xtrace\xtrace-svc.exe"
        )));
        assert!(!is_service_image(&w(
            r"\Device\HarddiskVolume2\Temp\xtrace-svc.exe"
        )));
        assert!(is_lsass_image(&w(
            r"\Device\HarddiskVolume2\Windows\System32\LSASS.EXE"
        )));
        assert!(!is_lsass_image(&w(
            r"\Device\HarddiskVolume2\Temp\lsass.exe"
        )));
    }

    #[test]
    fn raw_names_that_may_be_protected() {
        assert!(may_be_protected_raw(&w(
            r"\??\C:\Program Files\XTrace\a.dll"
        )));
        assert!(may_be_protected_raw(&w(r"\??\C:\PROGRA~1\foo")));
        assert!(may_be_protected_raw(&w("xtrace-svc.exe")));
        assert!(!may_be_protected_raw(&w(r"\??\C:\Users\a\b.txt")));
    }

    #[test]
    fn matches_protected_keys() {
        let k = |s: &str| w(s);
        assert!(is_protected_key(&k(
            r"\REGISTRY\MACHINE\SYSTEM\ControlSet001\Services\XTraceSvc"
        )));
        assert!(is_protected_key(&k(
            r"\Registry\Machine\System\ControlSet002\Services\xtrace"
        )));
        assert!(is_protected_key(&k(
            r"\REGISTRY\MACHINE\SYSTEM\CurrentControlSet\Services\XTrace\Instances\XTrace Instance"
        )));
        assert!(!is_protected_key(&k(
            r"\REGISTRY\MACHINE\SYSTEM\ControlSet001\Services\XTraceX"
        )));
        assert!(!is_protected_key(&k(
            r"\REGISTRY\MACHINE\SYSTEM\ControlSet001\Services"
        )));
        assert!(!is_protected_key(&k(
            r"\REGISTRY\MACHINE\SOFTWARE\Services\XTrace"
        )));
        assert!(!is_protected_key(&k(
            r"\REGISTRY\MACHINE\SYSTEM\Setup\Services\XTrace"
        )));

        assert!(is_protected_key_ancestor(&k(r"\REGISTRY\MACHINE\SYSTEM")));
        assert!(is_protected_key_ancestor(&k(
            r"\REGISTRY\MACHINE\SYSTEM\ControlSet001"
        )));
        assert!(is_protected_key_ancestor(&k(
            r"\REGISTRY\MACHINE\SYSTEM\ControlSet001\Services"
        )));
        assert!(!is_protected_key_ancestor(&k(
            r"\REGISTRY\MACHINE\SYSTEM\ControlSet001\Control"
        )));
        assert!(!is_protected_key_ancestor(&k(
            r"\REGISTRY\MACHINE\SYSTEM\Setup"
        )));
        assert!(!is_protected_key_ancestor(&k(r"\REGISTRY\MACHINE")));

        assert!(is_bcd_key(&k(
            r"\REGISTRY\MACHINE\BCD00000000\Objects\{x}\Elements"
        )));
        assert!(!is_bcd_key(&k(r"\REGISTRY\MACHINE\BCD000000001")));
    }
}
