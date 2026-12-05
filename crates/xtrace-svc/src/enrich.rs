//! ユーザーモードで付け足す情報 (SID の文字列化・アカウント名, 実行ファイルの SHA-256)。

use std::{
    collections::HashMap,
    fs::File,
    io::{self, Read},
    path::Path,
    time::{SystemTime, UNIX_EPOCH},
};

use rusqlite::{Connection, OpenFlags, OptionalExtension};

use sha2::{Digest, Sha256};
use windows_sys::Win32::Security::{LookupAccountSidW, SID_NAME_USE};

/// バイナリ SID を `S-1-5-21-...` 形式にする
pub fn sid_to_string(sid: &[u8]) -> Option<String> {
    // Revision(1) SubAuthorityCount(1) IdentifierAuthority(6, BE) SubAuthority(4 * n, LE)
    if sid.len() < 8 {
        return None;
    }
    let count = sid[1] as usize;
    if sid.len() < 8 + 4 * count {
        return None;
    }
    let authority = sid[2..8].iter().fold(0u64, |acc, b| (acc << 8) | *b as u64);
    let mut s = if authority >> 32 == 0 {
        format!("S-{}-{}", sid[0], authority)
    } else {
        format!("S-{}-0x{:012X}", sid[0], authority)
    };
    for i in 0..count {
        let o = 8 + 4 * i;
        let sub = u32::from_le_bytes([sid[o], sid[o + 1], sid[o + 2], sid[o + 3]]);
        s.push_str(&format!("-{sub}"));
    }
    Some(s)
}

/// 整合性レベル RID の表示名
pub fn integrity_label(rid: u32) -> &'static str {
    match rid {
        0 => "Untrusted",
        0x1..=0x1FFF => "Low",
        0x2000..=0x20FF => "Medium",
        0x2100..=0x2FFF => "Medium+",
        0x3000..=0x3FFF => "High",
        0x4000..=0x4FFF => "System",
        _ => "Protected",
    }
}

/// SID → (文字列 SID, `DOMAIN\user`) のキャッシュ
#[derive(Default)]
pub struct SidCache {
    map: HashMap<Vec<u8>, (String, Option<String>)>,
}

impl SidCache {
    pub fn resolve(&mut self, sid: &[u8]) -> Option<(String, Option<String>)> {
        if sid.is_empty() {
            return None;
        }
        if let Some(v) = self.map.get(sid) {
            return Some(v.clone());
        }
        let text = sid_to_string(sid)?;
        let entry = (text, lookup_account(sid));
        self.map.insert(sid.to_vec(), entry.clone());
        Some(entry)
    }
}

fn lookup_account(sid: &[u8]) -> Option<String> {
    let mut name = [0u16; 256];
    let mut domain = [0u16; 256];
    let mut name_len = name.len() as u32;
    let mut domain_len = domain.len() as u32;
    let mut use_: SID_NAME_USE = 0;
    let ok = unsafe {
        LookupAccountSidW(
            std::ptr::null(),
            sid.as_ptr().cast_mut().cast(),
            name.as_mut_ptr(),
            &mut name_len,
            domain.as_mut_ptr(),
            &mut domain_len,
            &mut use_,
        )
    };
    if ok == 0 {
        return None;
    }
    let name = String::from_utf16_lossy(&name[..name_len as usize]);
    let domain = String::from_utf16_lossy(&domain[..domain_len as usize]);
    Some(if domain.is_empty() {
        name
    } else {
        format!("{domain}\\{name}")
    })
}

/// 実行ファイルの SHA-256 キャッシュ (NT パス → サイズ・更新時刻・ハッシュ)。
/// 無ければ hash.db の今のファイルの表 (全ファイルの SHA-256) を引き、それにも無ければ計算する
#[derive(Default)]
pub struct HashCache {
    map: HashMap<String, (u64, Option<SystemTime>, String)>,
    /// hash.db (読み取り専用)。サービスを起動し直すたびに読み込み済みの DLL をすべて計算し直さないため
    known: Option<Connection>,
    /// hash.db にあった数
    pub reused: u64,
    pub computed: u64,
    pub hits: u64,
    pub failed: u64,
}

impl HashCache {
    /// hash.db も引くキャッシュ。開けなければ (まだ無い・別の場所など) 引かずに計算する
    pub fn with_hash_db(path: Option<&Path>) -> Self {
        let known = path.and_then(|p| {
            Connection::open_with_flags(
                p,
                OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
            )
            .ok()
        });
        Self {
            known,
            ..Default::default()
        }
    }

    /// hash.db で、同じサイズ・更新時刻 (FILETIME) で計算済みのハッシュ
    fn lookup_known(&self, nt_path: &str, size: u64, mtime: Option<SystemTime>) -> Option<String> {
        let conn = self.known.as_ref()?;
        let mtime = filetime(mtime?)?;
        conn.query_row(
            "SELECT c.sha256 FROM paths p JOIN current_files c ON c.path_id = p.id
             WHERE p.path = ?1 AND c.size = ?2 AND c.mtime = ?3 AND c.sha256 IS NOT NULL",
            rusqlite::params![nt_path, size as i64, mtime],
            |r| r.get(0),
        )
        .optional()
        .ok()
        .flatten()
    }

    /// NT パスのファイルをハッシュする。サイズと更新時刻が同じならキャッシュを返す。
    pub fn sha256(&mut self, nt_path: &str) -> Option<String> {
        if nt_path.is_empty() {
            return None;
        }
        // \\?\GLOBALROOT + NT パスで、Win32 パスに変換せずにそのまま開ける
        let path = format!(r"\\?\GLOBALROOT{nt_path}");
        let meta = match std::fs::metadata(&path) {
            Ok(m) => m,
            Err(_) => {
                self.failed += 1;
                return None;
            }
        };
        let size = meta.len();
        let mtime = meta.modified().ok();
        if let Some((s, m, h)) = self.map.get(nt_path)
            && *s == size
            && *m == mtime
        {
            self.hits += 1;
            return Some(h.clone());
        }
        if let Some(h) = self.lookup_known(nt_path, size, mtime) {
            self.reused += 1;
            self.map
                .insert(nt_path.to_string(), (size, mtime, h.clone()));
            return Some(h);
        }
        match hash_file(&path) {
            Ok(h) => {
                self.computed += 1;
                self.map
                    .insert(nt_path.to_string(), (size, mtime, h.clone()));
                Some(h)
            }
            Err(_) => {
                self.failed += 1;
                None
            }
        }
    }
}

/// SystemTime を FILETIME (1601 年からの 100ns) にする
fn filetime(t: SystemTime) -> Option<i64> {
    let d = t.duration_since(UNIX_EPOCH).ok()?;
    i64::try_from(d.as_nanos() / 100)
        .ok()?
        .checked_add(116_444_736_000_000_000)
}

fn hash_file(path: &str) -> io::Result<String> {
    let mut f = File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; 256 * 1024];
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    let digest = hasher.finalize();
    Ok(digest.iter().map(|b| format!("{b:02x}")).collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sid_strings() {
        // S-1-5-18 (LocalSystem)
        let system = [1u8, 1, 0, 0, 0, 0, 0, 5, 18, 0, 0, 0];
        assert_eq!(sid_to_string(&system).unwrap(), "S-1-5-18");
        // S-1-5-21-1-2-3-1001
        let mut user = vec![1u8, 5, 0, 0, 0, 0, 0, 5];
        for v in [21u32, 1, 2, 3, 1001] {
            user.extend_from_slice(&v.to_le_bytes());
        }
        assert_eq!(sid_to_string(&user).unwrap(), "S-1-5-21-1-2-3-1001");
        assert!(sid_to_string(&user[..10]).is_none());
    }

    #[test]
    fn labels() {
        assert_eq!(integrity_label(0x2000), "Medium");
        assert_eq!(integrity_label(0x3000), "High");
        assert_eq!(integrity_label(0x4000), "System");
    }

    #[test]
    fn reuses_hashes_from_hash_db() {
        let dir = std::env::temp_dir().join(format!("xtrace-enrich-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("a.dll");
        std::fs::write(&file, b"hello").unwrap();
        let nt = crate::sign::tests::nt(file.to_str().unwrap());
        let meta = std::fs::metadata(&file).unwrap();
        let mtime = filetime(meta.modified().unwrap()).unwrap();

        let db = dir.join("hash.db");
        let c = Connection::open(&db).unwrap();
        c.execute_batch(
            "CREATE TABLE paths (id INTEGER PRIMARY KEY, path TEXT NOT NULL UNIQUE COLLATE NOCASE);
             CREATE TABLE current_files (path_id INTEGER PRIMARY KEY, size INTEGER NOT NULL,
                 mtime INTEGER NOT NULL, sha256 TEXT);",
        )
        .unwrap();
        c.execute("INSERT INTO paths VALUES (1, ?1)", [&nt])
            .unwrap();
        c.execute(
            "INSERT INTO current_files VALUES (1, 5, ?1, 'from-hash-db')",
            [mtime],
        )
        .unwrap();

        // サイズと更新時刻が同じなら hash.db の値を使う
        let mut cache = HashCache::with_hash_db(Some(&db));
        assert_eq!(cache.sha256(&nt).as_deref(), Some("from-hash-db"));
        assert_eq!((cache.reused, cache.computed), (1, 0));

        // 更新時刻が違えば計算する
        c.execute("UPDATE current_files SET mtime = mtime + 1", [])
            .unwrap();
        let mut cache = HashCache::with_hash_db(Some(&db));
        let h = cache.sha256(&nt).unwrap();
        assert!(h.starts_with("2cf24dba"), "{h}"); // SHA-256("hello")
        assert_eq!((cache.reused, cache.computed), (0, 1));
        drop(c);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
