//! 5 つの DB をまとめて検索する (横断検索)。
//! ファイルのパス、レジストリのキー・値の名前・値、DLL などのパス・SHA-256・署名者、
//! 通信の相手の名前 (DNS / SNI / Host)・IP、
//! プロセスの実行ファイル・コマンドライン・SHA-256 から、部分一致 (大文字小文字は区別しない) で探す。
//! 結果はプロセスと対象ごとにまとめる。

use std::{
    collections::HashMap,
    path::Path,
    time::{Duration, Instant},
};

use rusqlite::{Connection, params};

use crate::data::{self, Snapshot};

/// 種類ごとの結果の上限 (多すぎる時は回数の多い順に切る)
pub const HIT_LIMIT: usize = 2000;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum HitKind {
    Process,
    File,
    Registry,
    Image,
    Network,
}

impl HitKind {
    pub fn label(self) -> &'static str {
        match self {
            HitKind::Process => "プロセス",
            HitKind::File => "ファイル",
            HitKind::Registry => "レジストリ",
            HitKind::Image => "DLL",
            HitKind::Network => "通信",
        }
    }
}

/// プロセスと対象ごとにまとめた 1 行
#[derive(Clone, Debug)]
pub struct Hit {
    pub kind: HitKind,
    /// Snapshot.procs の番号 (表示中の一覧に無ければ None)
    pub proc_: Option<usize>,
    /// プロセスの表示名 (名前 (pid))
    pub process: String,
    /// ファイルのパス / キー / イメージのパス / 実行ファイル
    pub target: String,
    /// 操作の種類、一致した値、署名者など
    pub what: String,
    pub count: u64,
    pub first: String,
    pub last: String,
    pub failed: bool,
}

#[derive(Default)]
pub struct Results {
    pub query: String,
    pub hits: Vec<Hit>,
    /// 上限で切った種類
    pub truncated: Vec<HitKind>,
    pub warnings: Vec<String>,
    pub elapsed: Duration,
}

/// どの DB を探すか
#[derive(Clone, Copy)]
pub struct Scope {
    pub processes: bool,
    pub files: bool,
    pub registry: bool,
    pub images: bool,
    pub network: bool,
}

impl Default for Scope {
    fn default() -> Self {
        Self {
            processes: true,
            files: true,
            registry: true,
            images: true,
            network: true,
        }
    }
}

/// LIKE の部分一致のパターン (% と _ と \ はそのままの文字として扱う)
fn like(q: &str) -> String {
    let mut s = String::from("%");
    for c in q.chars() {
        if matches!(c, '%' | '_' | '\\') {
            s.push('\\');
        }
        s.push(c);
    }
    s.push('%');
    s
}

/// 表示中のプロセス一覧で、各 DB の processes.id → Snapshot.procs の番号
struct ProcMap<'a> {
    snap: &'a Snapshot,
    files: HashMap<i64, usize>,
    regs: HashMap<i64, usize>,
    images: HashMap<i64, usize>,
    nets: HashMap<i64, usize>,
}

impl<'a> ProcMap<'a> {
    fn new(snap: &'a Snapshot) -> Self {
        let mut m = Self {
            snap,
            files: HashMap::new(),
            regs: HashMap::new(),
            images: HashMap::new(),
            nets: HashMap::new(),
        };
        for (i, p) in snap.procs.iter().enumerate() {
            m.files.extend(p.file_ids.iter().map(|&id| (id, i)));
            m.regs.extend(p.reg_ids.iter().map(|&id| (id, i)));
            m.images.extend(p.image_ids.iter().map(|&id| (id, i)));
            m.nets.extend(p.net_ids.iter().map(|&id| (id, i)));
        }
        m
    }

    /// (番号, 表示名)。一覧に無ければ DB の pid と実行ファイルから作る
    fn get(
        &self,
        kind: HitKind,
        id: i64,
        pid: u32,
        image: Option<&str>,
    ) -> (Option<usize>, String) {
        let map = match kind {
            HitKind::File => &self.files,
            HitKind::Registry => &self.regs,
            HitKind::Network => &self.nets,
            _ => &self.images,
        };
        match map.get(&id) {
            Some(&i) => (Some(i), self.snap.procs[i].label()),
            None => (
                None,
                format!("{} ({pid})", data::file_name(image.unwrap_or_default())),
            ),
        }
    }
}

/// ボリュームのデバイス名 → ドライブ文字 (長いものを先に)
fn volumes(c: &Connection) -> Vec<(String, String)> {
    let mut v: Vec<(String, String)> = c
        .prepare("SELECT device, dos FROM volumes")
        .and_then(|mut s| {
            s.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?
                .collect::<Result<_, _>>()
        })
        .unwrap_or_default();
    v.sort_by_key(|(d, _)| std::cmp::Reverse(d.len()));
    v
}

/// NT パス → ドライブ文字のパス (対応が無ければそのまま)
fn to_dos(vols: &[(String, String)], path: &str) -> String {
    for (dev, dos) in vols {
        if let Some(rest) = path.strip_prefix(dev.as_str())
            && (rest.is_empty() || rest.starts_with('\\'))
        {
            return format!("{dos}{rest}");
        }
    }
    path.to_owned()
}

/// パスを探すパターン。`C:\...` の形はデバイス名 (\Device\HarddiskVolume2\...) にも直して探す
fn path_patterns(vols: &[(String, String)], q: &str) -> Vec<String> {
    let mut v = vec![like(q)];
    for (dev, dos) in vols {
        if dos.len() >= 2
            && q.len() >= dos.len()
            && q.is_char_boundary(dos.len())
            && q[..dos.len()].eq_ignore_ascii_case(dos)
        {
            // 先頭から一致させる
            let mut p = like(&format!("{dev}{}", &q[dos.len()..]));
            p.remove(0);
            v.push(p);
        }
    }
    v
}

fn file_op(op: i64, flags: i64) -> &'static str {
    match op {
        1 => "create",
        2 => "write",
        3 if flags & 32 != 0 => "undelete",
        3 => "delete",
        4 => "rename",
        5 => "set_basic",
        6 => "set_size",
        7 => "hardlink",
        8 => "set_security",
        _ => "?",
    }
}

fn reg_op(op: i64) -> &'static str {
    match op {
        1 => "create_key",
        2 => "set_value",
        3 => "delete_key",
        4 => "delete_value",
        5 => "rename_key",
        _ => "?",
    }
}

/// 操作の番号の一覧 ("1,2,2,3") を名前の一覧にする (重複なし、出てきた順)
fn op_names(list: &str, name: impl Fn(i64) -> &'static str) -> String {
    let mut out: Vec<&str> = Vec::new();
    for n in list.split(',').filter_map(|s| s.trim().parse::<i64>().ok()) {
        let s = name(n);
        if !out.contains(&s) {
            out.push(s);
        }
    }
    out.join(",")
}

pub fn search(dir: &Path, snap: &Snapshot, query: &str, scope: Scope) -> Results {
    let t = Instant::now();
    let q = query.trim();
    let mut res = Results {
        query: q.to_owned(),
        ..Default::default()
    };
    if q.is_empty() {
        return res;
    }
    let map = ProcMap::new(snap);
    let from = snap.from;
    let mut run = |file: &str, f: &dyn Fn(&Connection, &mut Results) -> rusqlite::Result<()>| {
        let path = dir.join(file);
        if !path.exists() {
            return;
        }
        if let Err(e) = data::open(&path).and_then(|c| f(&c, &mut res)) {
            res.warnings.push(format!("{file}: {e}"));
        }
    };
    if scope.processes {
        run("process.db", &|c, r| processes(c, snap, from, q, r));
    }
    if scope.files {
        run("fileops.db", &|c, r| files(c, &map, from, q, r));
    }
    if scope.registry {
        run("registry.db", &|c, r| registry(c, &map, from, q, r));
    }
    if scope.images {
        run("images.db", &|c, r| images(c, &map, from, q, r));
    }
    if scope.network {
        run("network.db", &|c, r| network(c, &map, from, q, r));
    }
    res.elapsed = t.elapsed();
    res
}

/// 時刻の列 (FILETIME) をローカル時刻の文字列にする SQL 式
fn local(col: &str) -> String {
    format!(
        "strftime('%Y-%m-%d %H:%M:%f', ({col} - 116444736000000000) / 10000000.0, 'unixepoch', 'localtime')"
    )
}

fn push_limited(res: &mut Results, kind: HitKind, mut hits: Vec<Hit>) {
    if hits.len() > HIT_LIMIT {
        hits.truncate(HIT_LIMIT);
        res.truncated.push(kind);
    }
    res.hits.extend(hits);
}

/// プロセス: 実行ファイル・コマンドライン・SHA-256
fn processes(
    c: &Connection,
    snap: &Snapshot,
    from: i64,
    q: &str,
    res: &mut Results,
) -> rusqlite::Result<()> {
    let sql = format!(
        "SELECT pid, timestamp, image_path, command_line, sha256, {}
         FROM process_events
         WHERE kind = 1 AND timestamp >= ?1
           AND (image_path LIKE ?2 ESCAPE '\\' OR command_line LIKE ?2 ESCAPE '\\'
                OR sha256 LIKE ?2 ESCAPE '\\')
         ORDER BY timestamp LIMIT {}",
        local("timestamp"),
        HIT_LIMIT + 1
    );
    let index: HashMap<(u32, i64), usize> = snap
        .procs
        .iter()
        .enumerate()
        .map(|(i, p)| ((p.pid, p.start), i))
        .collect();
    let ql = q.to_lowercase();
    let hits = c
        .prepare(&sql)?
        .query_map(params![from, like(q)], |r| {
            let pid: u32 = r.get(0)?;
            let start: i64 = r.get(1)?;
            let image: Option<String> = r.get(2)?;
            let cmd: Option<String> = r.get(3)?;
            let sha: Option<String> = r.get(4)?;
            let time: String = r.get(5)?;
            let i = index.get(&(pid, start)).copied();
            // どこに一致したか
            let what = if sha
                .as_deref()
                .is_some_and(|s| s.to_lowercase().contains(&ql))
            {
                format!("SHA-256 {}", sha.unwrap_or_default())
            } else if let Some(c) = cmd.filter(|c| c.to_lowercase().contains(&ql)) {
                c
            } else {
                "実行ファイル".into()
            };
            let image = image.unwrap_or_default();
            Ok(Hit {
                kind: HitKind::Process,
                proc_: i,
                process: i.map_or_else(
                    || format!("{} ({pid})", data::file_name(&image)),
                    |i| snap.procs[i].label(),
                ),
                target: image,
                what,
                count: 1,
                first: time.clone(),
                last: time,
                failed: false,
            })
        })?
        .collect::<Result<Vec<_>, _>>()?;
    push_limited(res, HitKind::Process, hits);
    Ok(())
}

/// ファイル: パス (名前変更の行き先も)
fn files(
    c: &Connection,
    map: &ProcMap<'_>,
    from: i64,
    q: &str,
    res: &mut Results,
) -> rusqlite::Result<()> {
    let vols = volumes(c);
    let pats = path_patterns(&vols, q);
    let cond = (0..pats.len())
        .map(|i| format!("path LIKE ?{} ESCAPE '\\'", i + 2))
        .collect::<Vec<_>>()
        .join(" OR ");
    let sql = format!(
        "WITH m AS (SELECT id FROM paths WHERE {cond})
         SELECT f.process_id, p.pid, p.image_path, a.path, count(*),
                group_concat(DISTINCT f.op * 2 + (f.op = 3 AND f.flags & 32 != 0)), {}, {},
                sum(f.status < 0)
         FROM file_events f
         JOIN processes p ON p.id = f.process_id
         JOIN paths a ON a.id = f.path_id
         WHERE f.timestamp >= ?1
           AND (f.path_id IN m OR f.new_path_id IN m)
         GROUP BY f.process_id, f.path_id
         ORDER BY count(*) DESC LIMIT {}",
        local("min(f.timestamp)"),
        local("max(f.timestamp)"),
        HIT_LIMIT + 1
    );
    let mut args: Vec<rusqlite::types::Value> = vec![from.into()];
    args.extend(pats.into_iter().map(Into::into));
    let hits = c
        .prepare(&sql)?
        .query_map(rusqlite::params_from_iter(args), |r| {
            let (i, process) = map.get(
                HitKind::File,
                r.get(0)?,
                r.get(1)?,
                r.get::<_, Option<String>>(2)?.as_deref(),
            );
            // 操作 * 2 + 削除の取り消しか
            let ops = op_names(&r.get::<_, String>(5)?, |n| file_op(n / 2, (n & 1) * 32));
            Ok(Hit {
                kind: HitKind::File,
                proc_: i,
                process,
                target: to_dos(&vols, &r.get::<_, String>(3)?),
                what: ops,
                count: r.get::<_, i64>(4)? as u64,
                first: r.get(6)?,
                last: r.get(7)?,
                failed: r.get::<_, i64>(8)? > 0,
            })
        })?
        .collect::<Result<Vec<_>, _>>()?;
    push_limited(res, HitKind::File, hits);
    Ok(())
}

/// レジストリ: キー、値の名前、値 (書き込んだ値と、上書き・削除される前の値)
fn registry(
    c: &Connection,
    map: &ProcMap<'_>,
    from: i64,
    q: &str,
    res: &mut Results,
) -> rusqlite::Result<()> {
    let sql = format!(
        "WITH m AS (SELECT id FROM keys WHERE path LIKE ?2 ESCAPE '\\')
         SELECT r.process_id, p.pid, p.image_path, k.path, count(*), group_concat(DISTINCT r.op), {}, {},
                sum(r.status < 0),
                max(CASE WHEN r.key_id IN m OR r.new_key_id IN m THEN NULL
                         WHEN r.value_name LIKE ?2 ESCAPE '\\' THEN 'name:' || r.value_name
                         WHEN r.value LIKE ?2 ESCAPE '\\' THEN 'value:' || r.value_name || '=' || r.value
                         WHEN r.old_value LIKE ?2 ESCAPE '\\'
                              THEN 'old:' || r.value_name || '=' || r.old_value END)
         FROM reg_events r
         JOIN processes p ON p.id = r.process_id
         JOIN keys k ON k.id = r.key_id
         WHERE r.timestamp >= ?1
           AND (r.key_id IN m OR r.new_key_id IN m OR r.value_name LIKE ?2 ESCAPE '\\'
                OR r.value LIKE ?2 ESCAPE '\\' OR r.old_value LIKE ?2 ESCAPE '\\')
         GROUP BY r.process_id, r.key_id
         ORDER BY count(*) DESC LIMIT {}",
        local("min(r.timestamp)"),
        local("max(r.timestamp)"),
        HIT_LIMIT + 1
    );
    let hits = c
        .prepare(&sql)?
        .query_map(params![from, like(q)], |r| {
            let (i, process) = map.get(
                HitKind::Registry,
                r.get(0)?,
                r.get(1)?,
                r.get::<_, Option<String>>(2)?.as_deref(),
            );
            let ops = op_names(&r.get::<_, String>(5)?, reg_op);
            // キーでなく値に一致した時は、どの値かを添える
            let what = match r.get::<_, Option<String>>(9)? {
                Some(m) => {
                    let (tag, rest) = m.split_once(':').unwrap_or(("", &m));
                    let rest = one_line(rest);
                    match tag {
                        "name" => format!("{ops}  値の名前: {rest}"),
                        "value" => format!("{ops}  値: {rest}"),
                        _ => format!("{ops}  前の値: {rest}"),
                    }
                }
                None => ops,
            };
            Ok(Hit {
                kind: HitKind::Registry,
                proc_: i,
                process,
                target: r.get(3)?,
                what,
                count: r.get::<_, i64>(4)? as u64,
                first: r.get(6)?,
                last: r.get(7)?,
                failed: r.get::<_, i64>(8)? > 0,
            })
        })?
        .collect::<Result<Vec<_>, _>>()?;
    push_limited(res, HitKind::Registry, hits);
    Ok(())
}

/// DLL など: パス、SHA-256、署名者
fn images(
    c: &Connection,
    map: &ProcMap<'_>,
    from: i64,
    q: &str,
    res: &mut Results,
) -> rusqlite::Result<()> {
    let version: i64 = c.pragma_query_value(None, "user_version", |r| r.get(0))?;
    let (signer, signer_cond) = if version >= 2 {
        ("i.signer, i.sign_status", "OR signer LIKE ?2 ESCAPE '\\'")
    } else {
        ("NULL, NULL", "")
    };
    let vols = volumes(c);
    let sql = format!(
        "WITH m AS (SELECT id FROM images
                    WHERE path LIKE ?2 ESCAPE '\\' OR sha256 LIKE ?2 ESCAPE '\\' {signer_cond})
         SELECT l.process_id, p.pid, p.image_path, i.path, count(*), {signer}, i.sha256, {}, {}
         FROM image_loads l
         JOIN processes p ON p.id = l.process_id
         JOIN images i ON i.id = l.image_id
         WHERE l.timestamp >= ?1 AND l.image_id IN m
         GROUP BY l.process_id, l.image_id
         ORDER BY min(l.timestamp) LIMIT {}",
        local("min(l.timestamp)"),
        local("max(l.timestamp)"),
        HIT_LIMIT + 1
    );
    let ql = q.to_lowercase();
    let hits = c
        .prepare(&sql)?
        .query_map(params![from, like(q)], |r| {
            let (i, process) = map.get(
                HitKind::Image,
                r.get(0)?,
                r.get(1)?,
                r.get::<_, Option<String>>(2)?.as_deref(),
            );
            let signer: Option<String> = r.get(5)?;
            let status: Option<i64> = r.get(6)?;
            let sha: String = r.get(7)?;
            let what = if !sha.is_empty() && sha.to_lowercase().contains(&ql) {
                format!("SHA-256 {sha}")
            } else {
                format!("署名者: {}", signer_text(status, signer.as_deref()))
            };
            Ok(Hit {
                kind: HitKind::Image,
                proc_: i,
                process,
                target: to_dos(&vols, &r.get::<_, String>(3)?),
                what,
                count: r.get::<_, i64>(4)? as u64,
                first: r.get(8)?,
                last: r.get(9)?,
                failed: false,
            })
        })?
        .collect::<Result<Vec<_>, _>>()?;
    push_limited(res, HitKind::Image, hits);
    Ok(())
}

/// 通信: 相手の名前 (DNS / SNI / Host) と IP。プロセスと相手 (名前、無ければ IP) ごとにまとめる
fn network(
    c: &Connection,
    map: &ProcMap<'_>,
    from: i64,
    q: &str,
    res: &mut Results,
) -> rusqlite::Result<()> {
    let sql = format!(
        "SELECT f.process_id, p.pid, p.image_path,
                coalesce(f.server_name, f.remote_name, f.remote_addr) AS host, count(*),
                group_concat(DISTINCT f.remote_addr), group_concat(DISTINCT f.remote_port), {}, {}
         FROM flows f JOIN processes p ON p.id = f.process_id
         WHERE f.timestamp >= ?1
           AND (f.server_name LIKE ?2 ESCAPE '\\' OR f.remote_name LIKE ?2 ESCAPE '\\'
                OR f.remote_addr LIKE ?2 ESCAPE '\\')
         GROUP BY f.process_id, host
         ORDER BY count(*) DESC LIMIT {}",
        local("min(f.timestamp)"),
        local("max(f.timestamp)"),
        HIT_LIMIT + 1
    );
    let hits = c
        .prepare(&sql)?
        .query_map(params![from, like(q)], |r| {
            let (i, process) = map.get(
                HitKind::Network,
                r.get(0)?,
                r.get(1)?,
                r.get::<_, Option<String>>(2)?.as_deref(),
            );
            let addrs: String = r.get(5)?;
            let ports: String = r.get::<_, Option<String>>(6)?.unwrap_or_default();
            Ok(Hit {
                kind: HitKind::Network,
                proc_: i,
                process,
                target: r.get(3)?,
                what: one_line(&format!("{addrs}  ポート {ports}")),
                count: r.get::<_, i64>(4)? as u64,
                first: r.get(7)?,
                last: r.get(8)?,
                failed: false,
            })
        })?
        .collect::<Result<Vec<_>, _>>()?;
    push_limited(res, HitKind::Network, hits);
    Ok(())
}

/// images.sign_status と署名者 → 表示 (ビューアの DLL タブと同じ言い方)
fn signer_text(status: Option<i64>, signer: Option<&str>) -> String {
    match status {
        Some(1) => signer.unwrap_or("(名前なし)").to_owned(),
        Some(2) => format!("{} (信頼されていない)", signer.unwrap_or("?")),
        Some(0) => "なし".into(),
        Some(-1) => "(ファイルを開けない)".into(),
        _ => "(未確認)".into(),
    }
}

fn one_line(s: &str) -> String {
    let s = s.replace(['\r', '\n'], " ");
    if s.chars().count() > 120 {
        s.chars().take(120).collect::<String>() + "…"
    } else {
        s
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn patterns() {
        assert_eq!(like(r"a_b%c\d"), r"%a\_b\%c\\d%");
        let vols = vec![(r"\Device\HarddiskVolume2".to_owned(), "C:".to_owned())];
        assert_eq!(
            path_patterns(&vols, r"c:\Users"),
            vec![
                r"%c:\\Users%".to_owned(),
                r"\\Device\\HarddiskVolume2\\Users%".to_owned()
            ]
        );
        assert_eq!(
            to_dos(&vols, r"\Device\HarddiskVolume2\Windows\a.dll"),
            r"C:\Windows\a.dll"
        );
        assert_eq!(
            to_dos(&vols, r"\Device\HarddiskVolume22\x"),
            r"\Device\HarddiskVolume22\x"
        );
        assert_eq!(op_names("2,2,1,9", reg_op), "set_value,create_key,?");
    }

    /// VM から持ってきた DB があれば検索してみる (XTRACE_TEST_DB=フォルダ, XTRACE_TEST_Q=検索語)
    #[test]
    fn real_db() {
        let Ok(dir) = std::env::var("XTRACE_TEST_DB") else {
            return;
        };
        let q = std::env::var("XTRACE_TEST_Q").unwrap_or_else(|_| "kernel32".into());
        let dir = std::path::PathBuf::from(dir);
        let snap = data::load(&dir, None);
        let res = search(&dir, &snap, &q, Scope::default());
        println!(
            "{q}: {} hits in {:?}, truncated {:?}, warnings {:?}",
            res.hits.len(),
            res.elapsed,
            res.truncated,
            res.warnings
        );
        for k in [
            HitKind::Process,
            HitKind::File,
            HitKind::Registry,
            HitKind::Image,
            HitKind::Network,
        ] {
            let v: Vec<&Hit> = res.hits.iter().filter(|h| h.kind == k).collect();
            println!(
                "  {}: {} (in list {})",
                k.label(),
                v.len(),
                v.iter().filter(|h| h.proc_.is_some()).count()
            );
            for h in v.iter().take(3) {
                println!(
                    "    {} | {} | {} | {}",
                    h.process, h.target, h.what, h.count
                );
            }
        }
        assert!(res.warnings.is_empty(), "{:?}", res.warnings);
    }
}
