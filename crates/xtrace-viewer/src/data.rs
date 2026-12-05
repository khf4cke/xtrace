//! 4 つの DB (process.db / file.db / registry.db / image.db) を読み取り専用で開いて、
//! プロセスの親子ツリーと、各プロセスが操作したファイル・レジストリ、読み込んだ DLL をまとめる。
//!
//! プロセスは (pid, 開始時刻 FILETIME) で一意。file.db / registry.db の `processes.start_time` は
//! process.db の create 行の `timestamp` と同じ値なので、これで 3 つをつなぐ。

use std::{
    collections::HashMap,
    path::{Path, PathBuf},
    time::{Duration, Instant},
};

use rusqlite::{Connection, OpenFlags, OptionalExtension, params};

/// FILETIME (1601 年起点, 100ns) → UNIX 秒にする SQL の式の一部
const FT_TO_UNIX: &str = "(? - 116444736000000000) / 10000000.0";
pub const FILETIME_SEC: i64 = 10_000_000;

pub fn filetime_now() -> i64 {
    let unix = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default();
    116_444_736_000_000_000 + (unix.as_nanos() / 100) as i64
}

pub fn open(path: &Path) -> rusqlite::Result<Connection> {
    let c = Connection::open_with_flags(
        path,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )?;
    c.busy_timeout(Duration::from_secs(5))?;
    check_schema(&c)?;
    Ok(c)
}

/// xtrace の初版 (v1) の DB か確かめる。試作の DB や新しい版の DB は、表の形が違うので読まない
fn check_schema(c: &Connection) -> rusqlite::Result<()> {
    use xtrace_common::{DB_APPLICATION_ID, DB_SCHEMA_VERSION};
    let app: i32 = c.pragma_query_value(None, "application_id", |r| r.get(0))?;
    let version: i64 = c.pragma_query_value(None, "user_version", |r| r.get(0))?;
    let msg = if app != DB_APPLICATION_ID {
        "xtrace の初版より前の試作で作った DB か、xtrace の DB ではないので読みません".to_owned()
    } else if version != DB_SCHEMA_VERSION {
        format!("スキーマ v{version} の DB は読めません (このビューアは v{DB_SCHEMA_VERSION})")
    } else {
        return Ok(());
    };
    Err(rusqlite::Error::SqliteFailure(
        rusqlite::ffi::Error::new(rusqlite::ffi::SQLITE_NOTADB),
        Some(msg),
    ))
}

/// FILETIME の列をローカル時刻の文字列にする SQL 式
fn local_time(col: &str, with_ms: bool) -> String {
    let fmt = if with_ms {
        "%Y-%m-%d %H:%M:%f"
    } else {
        "%Y-%m-%d %H:%M:%S"
    };
    format!(
        "strftime('{fmt}', {}, 'unixepoch', 'localtime')",
        FT_TO_UNIX.replace('?', col)
    )
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(u8)]
pub enum Origin {
    /// process.db に起動の記録がある
    Logged,
    /// サービスより前から動いていた (fileops/registry 側で OS に照会した)
    Earlier,
    /// 開始時刻が分からない
    Unknown,
}

#[derive(Debug)]
pub struct Proc {
    pub pid: u32,
    pub parent_pid: Option<u32>,
    pub start: i64,
    pub end: Option<i64>,
    pub start_text: String,
    pub end_text: Option<String>,
    /// NT パス
    pub image: String,
    /// 実行ファイル名だけ
    pub name: String,
    pub cmdline: Option<String>,
    pub user: Option<String>,
    pub integrity: Option<&'static str>,
    pub elevated: bool,
    pub exit_status: Option<i64>,
    pub origin: Origin,
    /// 表示期間の外にいた親 (子をつなぐために読み足した)
    pub context: bool,
    /// process.db の sessions.id (起動の記録を書いたセッション)。記録が無ければ 0
    pub session: i64,
    /// まだ動いている (終了の記録が無く、今の起動以降 / 最新のセッションで起動した)
    pub alive: bool,
    /// file.db / registry.db の processes.id
    pub file_ids: Vec<i64>,
    pub reg_ids: Vec<i64>,
    /// image.db の processes.id
    pub image_ids: Vec<i64>,
    /// network.db の processes.id
    pub net_ids: Vec<i64>,
    /// 表示期間内の操作数
    pub files: u64,
    pub regs: u64,
    /// 表示期間内のイメージの読み込み数 (操作数には数えない)
    pub images: u64,
    /// 表示期間内の通信の数 (操作数には数えない)
    pub nets: u64,
    pub parent: Option<usize>,
    pub children: Vec<usize>,
    /// 子孫を含めた数
    pub subtree: u64,
    pub subtree_files: u64,
    pub subtree_regs: u64,
}

impl Proc {
    pub(crate) fn new(pid: u32, start: i64, image: Option<String>, origin: Origin) -> Self {
        let image = image.unwrap_or_default();
        Self {
            pid,
            parent_pid: None,
            start,
            end: None,
            start_text: String::new(),
            end_text: None,
            name: file_name(&image),
            image,
            cmdline: None,
            user: None,
            integrity: None,
            elevated: false,
            exit_status: None,
            origin,
            context: false,
            session: 0,
            alive: false,
            file_ids: Vec::new(),
            reg_ids: Vec::new(),
            image_ids: Vec::new(),
            net_ids: Vec::new(),
            files: 0,
            regs: 0,
            images: 0,
            nets: 0,
            parent: None,
            children: Vec::new(),
            subtree: 1,
            subtree_files: 0,
            subtree_regs: 0,
        }
    }

    pub fn label(&self) -> String {
        format!("{} ({})", self.name, self.pid)
    }
}

pub fn file_name(path: &str) -> String {
    match path.rsplit(['\\', '/']).next() {
        Some(n) if !n.is_empty() => n.to_owned(),
        _ if path.is_empty() => "(不明)".to_owned(),
        _ => path.to_owned(),
    }
}

fn integrity_name(rid: i64) -> &'static str {
    match rid {
        ..4096 => "Untrusted",
        4096..8192 => "Low",
        8192..8448 => "Medium",
        8448..12288 => "Medium+",
        12288..16384 => "High",
        16384..20480 => "System",
        _ => "Protected",
    }
}

pub struct Snapshot {
    pub dir: PathBuf,
    /// この時刻 (FILETIME) 以降の操作を数える。0 = 全期間
    pub from: i64,
    pub procs: Vec<Proc>,
    pub roots: Vec<usize>,
    /// 開けなかった DB など
    pub warnings: Vec<String>,
    pub elapsed: Duration,
    /// 「実行中」の判定に使ったもの (画面に出す説明)
    pub alive_basis: &'static str,
    /// 読み込んだ時刻 (FILETIME)
    pub now: i64,
}

/// 「実行中」の判定のもと
struct AliveRule {
    /// 最後の OS 起動の時刻 (FILETIME)
    boot: Option<i64>,
    /// `boot` が OS から取ったもの (この PC の DB)
    local: bool,
    /// process.db の最新のセッション
    latest_session: i64,
}

impl AliveRule {
    fn read(c: &Connection) -> rusqlite::Result<Self> {
        let (latest_session, host): (i64, Option<String>) = c
            .query_row(
                "SELECT id, host FROM sessions ORDER BY id DESC LIMIT 1",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?
            .unwrap_or((0, None));
        let here = std::env::var("COMPUTERNAME").unwrap_or_default();
        let local = host.is_some_and(|h| !here.is_empty() && h.eq_ignore_ascii_case(&here));
        let boot = if local {
            // SAFETY: 引数なしの読み取りだけ
            let uptime_ms =
                unsafe { windows_sys::Win32::System::SystemInformation::GetTickCount64() };
            Some(filetime_now() - uptime_ms as i64 * 10_000)
        } else {
            // 別の PC の DB: smss.exe は OS の起動ごとに System (pid 4) から 1 回だけ起動される。
            // ドライバが起動時から動いていれば、その記録が最後の起動の時刻になる
            c.query_row(
                "SELECT max(timestamp) FROM process_events
                 WHERE kind = 1 AND parent_pid = 4 AND lower(image_path) LIKE '%\\smss.exe'",
                [],
                |r| r.get::<_, Option<i64>>(0),
            )?
        };
        Ok(Self {
            boot,
            local,
            latest_session,
        })
    }

    fn basis(&self) -> &'static str {
        match (self.local, self.boot) {
            (true, _) => "終了の記録が無く、この PC の起動以降に始まったもの",
            (false, Some(_)) => {
                "終了の記録が無く、記録上の最後の OS 起動 (smss.exe) 以降に始まったもの"
            }
            (false, None) => "終了の記録が無く、最新のセッションで記録したもの",
        }
    }

    fn alive(&self, p: &Proc) -> bool {
        match (p.origin, self.boot) {
            (Origin::Logged, Some(boot)) => p.end.is_none() && p.start >= boot,
            (Origin::Logged, None) => p.end.is_none() && p.session == self.latest_session,
            // サービスより前から動いていたもの: この起動の中で OS に照会したものなら生きているとみなす
            (Origin::Earlier, Some(boot)) => p.start >= boot || p.pid == 4,
            _ => false,
        }
    }
}

/// 同じ pid で後から起動したプロセスがあれば、前のものは終わっている (終了の記録を取りこぼしていても)
fn drop_reused_pids(procs: &mut [Proc]) {
    let mut latest: HashMap<u32, i64> = HashMap::new();
    for p in procs.iter().filter(|p| p.origin == Origin::Logged) {
        let e = latest.entry(p.pid).or_insert(p.start);
        *e = (*e).max(p.start);
    }
    for p in procs.iter_mut() {
        if p.alive && latest.get(&p.pid).is_some_and(|&s| s > p.start) {
            p.alive = false;
        }
    }
}

/// 表示期間の開始 (FILETIME)。`None` = 全期間
pub fn load(dir: &Path, from: Option<i64>) -> Snapshot {
    let t = Instant::now();
    let from = from.unwrap_or(0);
    let mut snap = Snapshot {
        dir: dir.to_owned(),
        from,
        procs: Vec::new(),
        roots: Vec::new(),
        warnings: Vec::new(),
        elapsed: Duration::ZERO,
        alive_basis: "",
        now: filetime_now(),
    };
    let mut index: HashMap<(u32, i64), usize> = HashMap::new();

    let mut rule = AliveRule {
        boot: None,
        local: false,
        latest_session: 0,
    };
    match open(&dir.join("process.db")).and_then(|c| {
        rule = AliveRule::read(&c)?;
        load_processes(&c, from, rule.boot, &mut snap, &mut index)
    }) {
        Ok(()) => {}
        Err(e) => snap.warnings.push(format!("process.db: {e}")),
    }
    snap.alive_basis = rule.basis();
    for (file, kind) in [
        ("file.db", Kind::File),
        ("registry.db", Kind::Reg),
        ("image.db", Kind::Image),
        ("network.db", Kind::Net),
    ] {
        // image.db / network.db は記録しない設定 (--no-image-db など) なら無いので、何も言わない
        if matches!(kind, Kind::Image | Kind::Net) && !dir.join(file).exists() {
            continue;
        }
        if let Err(e) =
            open(&dir.join(file)).and_then(|c| load_activity(&c, kind, from, &mut snap, &mut index))
        {
            snap.warnings.push(format!("{file}: {e}"));
        }
    }
    // 親が表示期間より前に起動していた場合、親を読み足す (ツリーが途切れないように)
    if let Ok(c) = open(&dir.join("process.db")) {
        link(&mut snap.procs);
        for _ in 0..16 {
            if add_missing_parents(&c, &mut snap, &mut index).unwrap_or(0) == 0 {
                break;
            }
            link(&mut snap.procs);
        }
    }
    link(&mut snap.procs);
    for p in &mut snap.procs {
        p.alive = rule.alive(p);
    }
    drop_reused_pids(&mut snap.procs);
    finish(&mut snap);
    snap.elapsed = t.elapsed();
    snap
}

const PROC_COLUMNS: &str =
    "c.pid, c.parent_pid, c.timestamp, e.timestamp, c.image_path, c.command_line,
    c.user_name, c.integrity, c.elevated, e.exit_status";

fn proc_from_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<Proc> {
    let mut p = Proc::new(r.get(0)?, r.get(2)?, r.get(4)?, Origin::Logged);
    p.parent_pid = r.get(1)?;
    p.end = r.get(3)?;
    p.cmdline = r.get(5)?;
    p.user = r.get(6)?;
    p.integrity = r.get::<_, Option<i64>>(7)?.map(integrity_name);
    p.elevated = r.get::<_, Option<i64>>(8)?.unwrap_or(0) != 0;
    p.exit_status = r.get(9)?;
    p.start_text = r.get(10)?;
    p.end_text = r.get(11)?;
    p.session = r.get(12)?;
    Ok(p)
}

fn proc_select(filter: &str) -> String {
    format!(
        "SELECT {PROC_COLUMNS}, {}, {}, c.session_id
         FROM process_events c
         LEFT JOIN process_events e ON e.kind = 2 AND e.start_id = c.id
         WHERE c.kind = 1 AND {filter}",
        local_time("c.timestamp", true),
        local_time("e.timestamp", true)
    )
}

/// 表示期間に起動・終了したプロセスと、まだ動いているプロセス (最新のセッション、またはこの PC の起動以降)
fn load_processes(
    c: &Connection,
    from: i64,
    boot: Option<i64>,
    snap: &mut Snapshot,
    index: &mut HashMap<(u32, i64), usize>,
) -> rusqlite::Result<()> {
    let sql = proc_select(
        "(c.timestamp >= ?1 OR e.timestamp >= ?1
          OR (e.id IS NULL AND (c.session_id = (SELECT max(id) FROM sessions) OR c.timestamp >= ?2)))
         ORDER BY c.timestamp",
    );
    let mut stmt = c.prepare(&sql)?;
    let rows = stmt.query_map(params![from, boot.unwrap_or(i64::MAX)], proc_from_row)?;
    for p in rows {
        let p = p?;
        index.insert((p.pid, p.start), snap.procs.len());
        snap.procs.push(p);
    }
    Ok(())
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    File,
    Reg,
    Image,
    Net,
}

/// OS に照会した開始時刻と起動通知の時刻を同じプロセスとみなす差 (1 秒)
const SAME_START: i64 = FILETIME_SEC;

/// 表示期間に操作したプロセスごとの件数。process.db に無いプロセス (サービスより前から動いていた) も足す
fn load_activity(
    c: &Connection,
    kind: Kind,
    from: i64,
    snap: &mut Snapshot,
    index: &mut HashMap<(u32, i64), usize>,
) -> rusqlite::Result<()> {
    let table = match kind {
        Kind::File => "file_events",
        Kind::Reg => "reg_events",
        Kind::Image => "image_loads",
        Kind::Net => "flows",
    };
    let sql = format!(
        "SELECT p.id, p.pid, p.start_time, p.image_path, p.source, count(*), {},
                min(x.timestamp)
         FROM {table} x JOIN processes p ON p.id = x.process_id
         WHERE x.timestamp >= ?1
         GROUP BY p.id",
        local_time("p.start_time", true)
    );
    // 開始時刻の分からないプロセスは、最初の操作の時刻に生きていた同じ pid のプロセスに寄せる
    let mut logged: HashMap<u32, Vec<usize>> = HashMap::new();
    for (i, p) in snap.procs.iter().enumerate() {
        if p.origin == Origin::Logged {
            logged.entry(p.pid).or_default().push(i);
        }
    }
    let mut stmt = c.prepare(&sql)?;
    let mut rows = stmt.query([from])?;
    while let Some(r) = rows.next()? {
        let id: i64 = r.get(0)?;
        let pid: u32 = r.get(1)?;
        let start: i64 = r.get(2)?;
        let source: i64 = r.get(4)?;
        let n: i64 = r.get(5)?;
        let first: i64 = r.get(7)?;
        let candidates = logged.get(&pid).map(Vec::as_slice).unwrap_or_default();
        let alive = if start == 0 {
            candidates
                .iter()
                .copied()
                .filter(|&i| {
                    let p = &snap.procs[i];
                    p.start <= first && p.end.is_none_or(|e| e >= first)
                })
                .max_by_key(|&i| snap.procs[i].start)
        } else {
            // OS に照会した開始時刻 (source 2) は、起動通知の時刻と数ミリ秒ずれる
            candidates
                .iter()
                .copied()
                .filter(|&i| (snap.procs[i].start - start).abs() <= SAME_START)
                .min_by_key(|&i| (snap.procs[i].start - start).abs())
        };
        let key = alive.map_or((pid, start), |i| (pid, snap.procs[i].start));
        let i = *index.entry(key).or_insert_with(|| {
            let origin = match source {
                1 | 2 if start != 0 => Origin::Earlier,
                _ => Origin::Unknown,
            };
            let mut p = Proc::new(pid, start, r.get(3).ok().flatten(), origin);
            p.start_text = if start == 0 {
                "(不明)".into()
            } else {
                r.get(6).unwrap_or_default()
            };
            snap.procs.push(p);
            snap.procs.len() - 1
        });
        let p = &mut snap.procs[i];
        if p.image.is_empty()
            && let Ok(Some(img)) = r.get::<_, Option<String>>(3)
        {
            p.name = file_name(&img);
            p.image = img;
        }
        match kind {
            Kind::File => {
                p.file_ids.push(id);
                p.files += n as u64;
            }
            Kind::Reg => {
                p.reg_ids.push(id);
                p.regs += n as u64;
            }
            Kind::Image => {
                p.image_ids.push(id);
                p.images += n as u64;
            }
            Kind::Net => {
                p.net_ids.push(id);
                p.nets += n as u64;
            }
        }
    }
    Ok(())
}

/// parent_pid から親を探す: 同じ pid で、子より前に起動し、子の起動時にまだ終わっていなかったもの
fn find_parent(procs: &[Proc], by_pid: &HashMap<u32, Vec<usize>>, child: usize) -> Option<usize> {
    let c = &procs[child];
    let ppid = c.parent_pid?;
    by_pid
        .get(&ppid)?
        .iter()
        .copied()
        .filter(|&i| {
            let p = &procs[i];
            i != child
                && p.origin != Origin::Unknown
                && p.start < c.start
                && p.end.is_none_or(|e| e >= c.start)
        })
        .max_by_key(|&i| procs[i].start)
}

fn link(procs: &mut [Proc]) {
    let mut by_pid: HashMap<u32, Vec<usize>> = HashMap::new();
    for (i, p) in procs.iter().enumerate() {
        by_pid.entry(p.pid).or_default().push(i);
    }
    let parents: Vec<Option<usize>> = (0..procs.len())
        .map(|i| find_parent(procs, &by_pid, i))
        .collect();
    for p in procs.iter_mut() {
        p.children.clear();
    }
    for (i, parent) in parents.into_iter().enumerate() {
        procs[i].parent = parent;
        if let Some(pi) = parent {
            procs[pi].children.push(i);
        }
    }
}

/// 親の見つからないプロセスについて、process.db から親の起動記録を読み足す。足した数を返す
fn add_missing_parents(
    c: &Connection,
    snap: &mut Snapshot,
    index: &mut HashMap<(u32, i64), usize>,
) -> rusqlite::Result<usize> {
    let wanted: Vec<(u32, i64)> = snap
        .procs
        .iter()
        .filter(|p| p.parent.is_none() && p.origin == Origin::Logged)
        .filter_map(|p| p.parent_pid.map(|pp| (pp, p.start)))
        .collect();
    let sql = proc_select(
        "c.pid = ?1 AND c.timestamp < ?2 AND (e.id IS NULL OR e.timestamp >= ?2)
         ORDER BY c.timestamp DESC LIMIT 1",
    );
    let mut stmt = c.prepare_cached(&sql)?;
    let mut added = 0;
    for (ppid, child_start) in wanted {
        let Some(mut p) = stmt
            .query_row(params![ppid, child_start], proc_from_row)
            .optional()?
        else {
            continue;
        };
        if index.contains_key(&(p.pid, p.start)) {
            continue;
        }
        p.context = true;
        index.insert((p.pid, p.start), snap.procs.len());
        snap.procs.push(p);
        added += 1;
    }
    Ok(added)
}

/// 子の並べ替え、根の一覧、子孫を含めた件数
fn finish(snap: &mut Snapshot) {
    let starts: Vec<i64> = snap.procs.iter().map(|p| p.start).collect();
    for p in &mut snap.procs {
        p.children.sort_by_key(|&i| starts[i]);
    }
    snap.roots = (0..snap.procs.len())
        .filter(|&i| snap.procs[i].parent.is_none())
        .collect();
    // 起動の記録があるものを先に、サービスより前から / 開始時刻不明のものは後ろに
    let origins: Vec<Origin> = snap.procs.iter().map(|p| p.origin).collect();
    snap.roots.sort_by_key(|&i| (origins[i] as u8, starts[i]));
    // 帰りがけ順で子孫の件数を足す
    let mut order = Vec::with_capacity(snap.procs.len());
    let mut stack: Vec<usize> = snap.roots.clone();
    while let Some(i) = stack.pop() {
        order.push(i);
        stack.extend(snap.procs[i].children.iter().copied());
    }
    for &i in order.iter().rev() {
        let (mut n, mut f, mut r) = (1, snap.procs[i].files, snap.procs[i].regs);
        for &ch in &snap.procs[i].children {
            let c = &snap.procs[ch];
            n += c.subtree;
            f += c.subtree_files;
            r += c.subtree_regs;
        }
        let p = &mut snap.procs[i];
        (p.subtree, p.subtree_files, p.subtree_regs) = (n, f, r);
    }
}

// ---- 選んだプロセスの詳細 ----------------------------------------------------

/// ファイル / キーごとにまとめた 1 行
#[derive(Debug, Clone)]
pub struct Target {
    pub name: String,
    /// ファイルだけ: 最後の操作の後の中身 (hash.db)
    pub hash: Option<FileHash>,
    /// hash.db を引くための NT パスと時刻 (最後の操作 / 最後の書き換え)
    pub(crate) key: Option<(String, i64, Option<i64>)>,
    pub count: u64,
    /// 操作の種類 (重複なし、カンマ区切り)
    pub ops: String,
    pub first: String,
    pub last: String,
    pub failed: u64,
}

/// 時系列の 1 行
#[derive(Debug, Clone)]
pub struct Op {
    pub time: String,
    /// ファイルだけ: その操作の後の中身 (hash.db)
    pub hash: Option<FileHash>,
    /// hash.db を引くための NT パス・時刻・中身を変える操作か
    pub(crate) key: Option<(String, i64, bool)>,
    pub op: String,
    pub target: String,
    pub detail: String,
    pub failed: bool,
}

#[derive(Default)]
pub struct Detail {
    pub files: Vec<Target>,
    pub file_ops: Vec<Op>,
    pub file_counts: Vec<(String, u64)>,
    pub regs: Vec<Target>,
    pub reg_ops: Vec<Op>,
    pub reg_counts: Vec<(String, u64)>,
    /// 読み込んだイメージ (最初の読み込みの順)
    pub modules: Vec<Module>,
    /// 通信 (始まりの順)
    pub flows: Vec<NetFlow>,
    /// 通信を相手 (名前、無ければ IP) ごとにまとめたもの (通信の多い順)
    pub hosts: Vec<Host>,
    pub warnings: Vec<String>,
    /// 一覧の上限で切った
    pub truncated: bool,
}

/// 読み込んだイメージ (exe / DLL / ドライバ) の 1 行。同じイメージの読み込みはまとめる
#[derive(Debug, Clone)]
pub struct Module {
    pub path: String,
    pub first: String,
    pub count: u64,
    /// デジタル署名の署名者 (署名が無ければ「なし」)
    pub signer: String,
    /// 署名が無い・信頼できない
    pub sign_warn: bool,
    /// OS が読み込み時に確かめた署名レベルの表示名
    pub signature: &'static str,
    pub kernel: bool,
    pub sha256: Option<String>,
    /// 読み込んだ時のディスク上のファイルの記録 (hash.db)
    pub disk: Option<FileHash>,
    pub(crate) key: Option<(String, i64)>,
}

/// 通信の 1 行 (network.db の flows)
#[derive(Debug, Clone)]
pub struct NetFlow {
    /// flows.id (pcapng の書き出しに使う)
    pub id: i64,
    /// network.db の processes.id
    pub process_id: i64,
    /// 同じイメージのプロセスをまとめて見るときの「名前 (PID)」
    pub process: Option<String>,
    pub time: String,
    pub protocol: String,
    /// IP のプロトコル番号
    pub protocol_no: u8,
    /// ICMP / ICMPv6 の種類の名前 (echo request など)
    pub icmp: Option<String>,
    /// この通信に返ってきた ICMP のエラー ("192.168.1.1: time exceeded (TTL)" など)
    pub icmp_errors: Vec<String>,
    /// このマシンから始めた
    pub outbound: bool,
    pub loopback: bool,
    pub local: String,
    pub remote_addr: String,
    pub remote_port: u16,
    /// DNS の応答から付けた名前
    pub dns_name: Option<String>,
    /// TLS の SNI / HTTP の Host
    pub server_name: Option<String>,
    /// 終わっていれば送受信のバイト数
    pub bytes_out: Option<i64>,
    pub bytes_in: Option<i64>,
    /// 保存した中身のバイト数
    pub captured: i64,
    pub ended: Option<String>,
}

impl NetFlow {
    /// 相手の名前 (SNI / Host を優先、無ければ DNS、どちらも無ければ空)
    pub fn name(&self) -> Option<&str> {
        self.server_name.as_deref().or(self.dns_name.as_deref())
    }

    /// 相手の IP:ポート (ポートの無いプロトコルは IP だけ。ICMP は種類を後ろに付ける)
    pub fn remote(&self) -> String {
        if !xtrace_pcap::has_ports(self.protocol_no) {
            match &self.icmp {
                Some(k) => format!("{}  {k}", self.remote_addr),
                None => self.remote_addr.clone(),
            }
        } else if self.remote_addr.contains(':') {
            format!("[{}]:{}", self.remote_addr, self.remote_port)
        } else {
            format!("{}:{}", self.remote_addr, self.remote_port)
        }
    }
}

/// 相手ごとにまとめた通信
#[derive(Debug, Clone)]
pub struct Host {
    /// 名前 (無ければ IP)
    pub name: String,
    /// 名前が分からず IP だけ
    pub unnamed: bool,
    /// 相手の IP (重複なし、出てきた順)
    pub addrs: Vec<String>,
    /// "TCP 443" のような宛先 (重複なし)
    pub ports: Vec<String>,
    pub count: u64,
    pub bytes_out: i64,
    pub bytes_in: i64,
    pub captured: i64,
    pub first: String,
    pub last: String,
    pub flow_ids: Vec<i64>,
    /// 通信したプロセス (同じイメージをまとめて見るときだけ。重複なし、出てきた順)
    pub processes: Vec<String>,
}

pub fn protocol_name(p: i64) -> String {
    xtrace_pcap::protocol_name(p as u8)
}

/// 通信を相手ごとにまとめる (通信の多い順)
pub fn group_hosts(flows: &[NetFlow]) -> Vec<Host> {
    let mut index: HashMap<String, usize> = HashMap::new();
    let mut hosts: Vec<Host> = Vec::new();
    for f in flows {
        let (key, unnamed) = match f.name() {
            Some(n) => (n.to_owned(), false),
            None => (f.remote_addr.clone(), true),
        };
        let i = *index.entry(key.clone()).or_insert_with(|| {
            hosts.push(Host {
                name: key,
                unnamed,
                addrs: Vec::new(),
                ports: Vec::new(),
                count: 0,
                bytes_out: 0,
                bytes_in: 0,
                captured: 0,
                first: f.time.clone(),
                last: f.time.clone(),
                flow_ids: Vec::new(),
                processes: Vec::new(),
            });
            hosts.len() - 1
        });
        let h = &mut hosts[i];
        if !h.addrs.contains(&f.remote_addr) {
            h.addrs.push(f.remote_addr.clone());
        }
        // ポートの無いプロトコルはプロトコル (ICMP は種類も)
        let port = if !xtrace_pcap::has_ports(f.protocol_no) {
            let k = match &f.icmp {
                Some(k) => format!("{} {k}", f.protocol),
                None => f.protocol.clone(),
            };
            if f.outbound {
                k
            } else {
                format!("{k} (受信)")
            }
        } else if f.outbound {
            format!("{} {}", f.protocol, f.remote_port)
        } else {
            // 相手から来た通信は、こちらの待ち受けポート
            format!(
                "{} {} (受信)",
                f.protocol,
                f.local.rsplit(':').next().unwrap_or("")
            )
        };
        if !h.ports.contains(&port) {
            h.ports.push(port);
        }
        h.count += 1;
        h.bytes_out += f.bytes_out.unwrap_or(0);
        h.bytes_in += f.bytes_in.unwrap_or(0);
        h.captured += f.captured;
        h.last.clone_from(&f.time);
        h.flow_ids.push(f.id);
        if let Some(p) = &f.process
            && !h.processes.contains(p)
        {
            h.processes.push(p.clone());
        }
    }
    hosts.sort_by(|a, b| b.count.cmp(&a.count).then_with(|| a.name.cmp(&b.name)));
    hosts
}

/// 署名レベル (SE_SIGNING_LEVEL_*) の表示名
pub fn signature_name(level: i64) -> &'static str {
    match level {
        0 => "未確認",
        1 => "署名なし",
        2 => "エンタープライズ",
        4 => "Authenticode",
        6 => "ストア",
        7 => "マルウェア対策",
        8 => "Microsoft",
        11 => "動的コード",
        12 => "Windows",
        14 => "Windows TCB",
        _ => "カスタム",
    }
}

pub const DETAIL_LIMIT: usize = 20_000;

fn id_list(ids: &[i64]) -> String {
    ids.iter().map(i64::to_string).collect::<Vec<_>>().join(",")
}

pub fn load_detail(
    dir: &Path,
    from: i64,
    file_ids: &[i64],
    reg_ids: &[i64],
    image_ids: &[i64],
    net_ids: &[i64],
) -> Detail {
    let mut d = Detail::default();
    if !net_ids.is_empty()
        && let Err(e) =
            open(&dir.join("network.db")).and_then(|c| net_detail(&c, from, net_ids, &mut d))
    {
        d.warnings.push(format!("network.db: {e}"));
    }
    if !image_ids.is_empty()
        && let Err(e) =
            open(&dir.join("image.db")).and_then(|c| image_detail(&c, from, image_ids, &mut d))
    {
        d.warnings.push(format!("image.db: {e}"));
    }
    if !file_ids.is_empty()
        && let Err(e) =
            open(&dir.join("file.db")).and_then(|c| file_detail(&c, from, file_ids, &mut d))
    {
        d.warnings.push(format!("file.db: {e}"));
    }
    if !reg_ids.is_empty()
        && let Err(e) =
            open(&dir.join("registry.db")).and_then(|c| reg_detail(&c, from, reg_ids, &mut d))
    {
        d.warnings.push(format!("registry.db: {e}"));
    }
    let hash_db = dir.join("hash.db");
    // hash.db は記録しない設定 (--no-hash-db) なら無いので、何も言わない
    if (!d.files.is_empty() || !d.file_ops.is_empty() || !d.modules.is_empty())
        && hash_db.exists()
        && let Err(e) = open(&hash_db).and_then(|c| attach_hashes(&c, &mut d))
    {
        d.warnings.push(format!("hash.db: {e}"));
    }
    d
}

// ---- ファイルの中身のハッシュ (hash.db) --------------------------------------------

/// ファイル操作のうち中身を変えるもの (file_ops の列で書く)
const MODIFIES: &str =
    "(op IN ('write', 'set_size') OR create_result IN ('created', 'overwritten', 'superseded'))";

/// 中身を変える操作の後、この時間までに記録されたハッシュをその操作の結果とみなす
/// (サービスは操作が止まって 2 秒後、続いていても 60 秒で計算する)
const HASH_WINDOW: i64 = 120 * 10_000_000;

/// hash.db の履歴の 1 行
#[derive(Debug, Clone)]
pub struct FileHash {
    pub sha256: Option<String>,
    /// 読めなかった時の Win32 エラー (-1 はクラウドのファイル、-3 はアプリ実行エイリアスなので読まなかった)
    pub error: Option<i64>,
    pub size: Option<i64>,
    /// 記録した時刻 (ローカル)
    pub time: String,
    pub kind: &'static str,
    /// きっかけの操作をしたプロセス
    pub pid: Option<i64>,
    /// 削除・消えていた (中身は消える前のもの)
    pub gone: bool,
    timestamp: i64,
}

impl FileHash {
    /// 一覧に出す短い文字
    pub fn text(&self) -> String {
        match (&self.sha256, self.error) {
            _ if self.gone => "(削除済み)".into(),
            (Some(s), _) => s.clone(),
            (None, Some(-1)) => "(クラウドのファイル: 読んでいない)".into(),
            (None, Some(-3)) => "(アプリ実行エイリアスなど: 読んでいない)".into(),
            (None, Some(32)) => "(使用中で読めない)".into(),
            (None, Some(e)) => format!("(読めない: エラー {e})"),
            (None, None) => "-".into(),
        }
    }

    /// マウスを載せた時の説明
    pub fn describe(&self) -> String {
        let mut s = format!("{}\n{} の記録 ({})", self.text(), self.time, self.kind);
        if let Some(size) = self.size {
            s.push_str(&format!("\nサイズ {}", bytes(size)));
        }
        if let Some(pid) = self.pid {
            s.push_str(&format!("\nきっかけ: PID {pid}"));
        }
        s
    }
}

fn hash_kind(kind: i64) -> (&'static str, bool) {
    match kind {
        1 => ("初回のスキャン", false),
        2 => ("起動時の差分", false),
        3 => ("作成・書き換え", false),
        4 => ("名前の変更", false),
        5 => ("ハードリンク", false),
        6 => ("削除", true),
        7 => ("起動時に無くなっていた", true),
        8 => ("別名からの書き換え", false),
        _ => ("?", false),
    }
}

/// `t` の時点の中身 (それより前の最後の記録)
fn hash_at(rows: &[FileHash], t: i64) -> Option<&FileHash> {
    rows.iter().rev().find(|h| h.timestamp <= t)
}

/// `t` の操作で中身を変えた後の中身 (少し後までの最初の記録。無ければ同じ中身で書き直しただけとみなす)
fn hash_after(rows: &[FileHash], t: i64) -> Option<&FileHash> {
    rows.iter()
        .find(|h| h.timestamp >= t && h.timestamp <= t + HASH_WINDOW)
        .or_else(|| hash_at(rows, t))
}

/// 読み込んだ時のイメージの中身 (前の記録が無ければ後のスキャンなど、最初の記録)
fn hash_for_load(rows: &[FileHash], t: i64) -> Option<&FileHash> {
    hash_at(rows, t).or_else(|| rows.iter().find(|h| !h.gone))
}

/// 1 つのファイルの中身の履歴の 1 行
#[derive(Debug, Clone)]
pub struct HashHistoryRow {
    pub hash: FileHash,
    /// 名前の変更・ハードリンクの元のパス (このパスへ来た)
    pub from: Option<String>,
    /// このパスから名前を変えた・リンクを作った先
    pub to: Option<String>,
    /// from / to の NT パス (クリックでその履歴へ移る)
    pub other_nt: Option<String>,
}

/// 1 つのファイルの中身の履歴 (hash.db の file_hashes を古い順に)
#[derive(Debug, Clone)]
pub struct HashHistory {
    /// 表示用のパス (ドライブ文字があればそれ)
    pub path: String,
    /// NT パス
    pub nt_path: String,
    pub rows: Vec<HashHistoryRow>,
    pub error: Option<String>,
}

/// NT パスの列をドライブ文字のパスにする式 (hash.db の volumes から。無ければ NT パスのまま)
fn dos_of(col: &str) -> String {
    format!(
        "coalesce((SELECT v.dos || substr({col}, length(v.device) + 1) FROM volumes v
           WHERE substr({col}, 1, length(v.device) + 1) = v.device || '\\'
           ORDER BY length(v.device) DESC LIMIT 1), {col})"
    )
}

/// `nt_path` の中身の履歴。そのパスの行と、そのパスから名前を変えた・リンクを作った行
pub fn load_hash_history(dir: &Path, nt_path: &str) -> HashHistory {
    let mut h = HashHistory {
        path: nt_path.to_owned(),
        nt_path: nt_path.to_owned(),
        rows: Vec::new(),
        error: None,
    };
    let db = dir.join("hash.db");
    if !db.exists() {
        h.error = Some("hash.db がありません (ハッシュを記録しない版のサービス)".into());
        return h;
    }
    let r = open(&db).and_then(|c| {
        h.path = c.query_row(&format!("SELECT {}", dos_of("?1")), [nt_path], |r| r.get(0))?;
        let sql = format!(
            "SELECT h.timestamp, {}, h.kind, h.size, h.sha256, h.error, h.pid,
                    h.path_id = me.id, {}, {}, a.path, b.path
               FROM file_hashes h
               JOIN paths a ON a.id = h.path_id
               LEFT JOIN paths b ON b.id = h.old_path_id,
               (SELECT id FROM paths WHERE path = ?1) me
              WHERE h.path_id = me.id OR h.old_path_id = me.id
              ORDER BY h.id",
            local_time("h.timestamp", true),
            dos_of("a.path"),
            dos_of("b.path"),
        );
        let mut stmt = c.prepare(&sql)?;
        h.rows = stmt
            .query_map([nt_path], |r| {
                let (kind, gone) = hash_kind(r.get(2)?);
                let here: bool = r.get(7)?;
                let path: String = r.get(8)?;
                let old: Option<String> = r.get(9)?;
                Ok(HashHistoryRow {
                    hash: FileHash {
                        timestamp: r.get(0)?,
                        time: r.get(1)?,
                        kind,
                        gone,
                        size: r.get(3)?,
                        sha256: r.get(4)?,
                        error: r.get(5)?,
                        pid: r.get(6)?,
                    },
                    from: if here { old } else { None },
                    to: (!here).then_some(path),
                    other_nt: if here { r.get(11)? } else { Some(r.get(10)?) },
                })
            })?
            .collect::<Result<_, _>>()?;
        Ok(())
    });
    if let Err(e) = r {
        h.error = Some(format!("hash.db: {e}"));
    }
    h
}

/// 一覧のファイル・イメージに hash.db の記録を付ける
fn attach_hashes(c: &Connection, d: &mut Detail) -> rusqlite::Result<()> {
    let mut stmt = c.prepare(&format!(
        "SELECT h.timestamp, {}, h.kind, h.size, h.sha256, h.error, h.pid
           FROM file_hashes h JOIN paths p ON p.id = h.path_id
          WHERE p.path = ?1 ORDER BY h.id",
        local_time("h.timestamp", false)
    ))?;
    // NT パス (小文字) → 履歴
    let mut cache: HashMap<String, Vec<FileHash>> = HashMap::new();
    let mut rows_of = |path: &str| -> rusqlite::Result<Vec<FileHash>> {
        let key = path.to_lowercase();
        if let Some(v) = cache.get(&key) {
            return Ok(v.clone());
        }
        let v: Vec<FileHash> = stmt
            .query_map([path], |r| {
                let (kind, gone) = hash_kind(r.get(2)?);
                Ok(FileHash {
                    timestamp: r.get(0)?,
                    time: r.get(1)?,
                    kind,
                    gone,
                    size: r.get(3)?,
                    sha256: r.get(4)?,
                    error: r.get(5)?,
                    pid: r.get(6)?,
                })
            })?
            .collect::<Result<_, _>>()?;
        cache.insert(key, v.clone());
        Ok(v)
    };
    for t in &mut d.files {
        if let Some((path, last, last_change)) = &t.key {
            let rows = rows_of(path)?;
            // 最後の操作が書き換えならその後、そうでなければ最後の操作の時点
            t.hash = match last_change {
                Some(ch) if ch >= last => hash_after(&rows, *ch),
                _ => hash_at(&rows, *last),
            }
            .cloned();
        }
    }
    for o in &mut d.file_ops {
        if let Some((path, at, modifies)) = &o.key {
            let rows = rows_of(path)?;
            o.hash = if *modifies {
                hash_after(&rows, *at)
            } else {
                hash_at(&rows, *at)
            }
            .cloned();
        }
    }
    for m in &mut d.modules {
        if let Some((path, at)) = &m.key {
            m.disk = hash_for_load(&rows_of(path)?, *at).cloned();
        }
    }
    Ok(())
}

// ---- 時間軸の図: 時間ごとの操作数 ----------------------------------------------

/// [from, to) を `files.len()` 個に区切った、ファイル / レジストリ操作の数 (全プロセス)
pub struct Histogram {
    pub from: i64,
    pub to: i64,
    pub files: Vec<u64>,
    pub regs: Vec<u64>,
    pub warnings: Vec<String>,
}

impl Histogram {
    pub fn bucket(&self) -> i64 {
        ((self.to - self.from) / self.files.len().max(1) as i64).max(1)
    }
}

pub fn load_histogram(dir: &Path, from: i64, to: i64, buckets: usize) -> Histogram {
    let mut h = Histogram {
        from,
        to,
        files: vec![0; buckets],
        regs: vec![0; buckets],
        warnings: Vec::new(),
    };
    let size = h.bucket();
    for (file, table, kind) in [
        ("file.db", "file_events", Kind::File),
        ("registry.db", "reg_events", Kind::Reg),
    ] {
        let r = open(&dir.join(file)).and_then(|c| {
            let sql = format!(
                "SELECT (timestamp - ?1) / ?2, count(*) FROM {table}
                 WHERE timestamp >= ?1 AND timestamp < ?3 GROUP BY 1"
            );
            let mut stmt = c.prepare(&sql)?;
            let mut rows = stmt.query(params![from, size, to])?;
            let out = if kind == Kind::File {
                &mut h.files
            } else {
                &mut h.regs
            };
            while let Some(r) = rows.next()? {
                let i: i64 = r.get(0)?;
                if let Some(slot) = out.get_mut(i as usize) {
                    *slot += r.get::<_, i64>(1)? as u64;
                }
            }
            Ok(())
        });
        if let Err(e) = r {
            h.warnings.push(format!("{file}: {e}"));
        }
    }
    h
}

fn counts(c: &Connection, sql: &str, from: i64) -> rusqlite::Result<Vec<(String, u64)>> {
    let mut stmt = c.prepare(sql)?;
    let v = stmt
        .query_map([from], |r| {
            Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)? as u64))
        })?
        .collect::<Result<Vec<_>, _>>()?;
    Ok(v)
}

fn file_detail(c: &Connection, from: i64, ids: &[i64], d: &mut Detail) -> rusqlite::Result<()> {
    let ids = id_list(ids);
    let t = local_time("timestamp", true);
    let path = "coalesce(dos_path, path)";
    // ファイルごと (操作の多い順)
    let sql = format!(
        "SELECT {path}, count(*), group_concat(DISTINCT op), min({t}), max({t}), sum(status < 0),
                path, max(timestamp), max(CASE WHEN {MODIFIES} THEN timestamp END)
         FROM file_ops WHERE process_id IN ({ids}) AND timestamp >= ?1
         GROUP BY path ORDER BY count(*) DESC LIMIT {DETAIL_LIMIT}"
    );
    d.files = c
        .prepare(&sql)?
        .query_map([from], |r| {
            Ok(Target {
                name: r.get(0)?,
                count: r.get::<_, i64>(1)? as u64,
                ops: r.get(2)?,
                first: r.get(3)?,
                last: r.get(4)?,
                failed: r.get::<_, i64>(5)? as u64,
                hash: None,
                key: Some((r.get(6)?, r.get(7)?, r.get(8)?)),
            })
        })?
        .collect::<Result<_, _>>()?;
    // 時系列
    let sql = format!(
        "SELECT {t}, op, status, {path}, coalesce(dos_new_path, new_path), create_result,
                write_count, write_bytes, mapped_write, is_dir, info,
                coalesce(new_path, path), timestamp, coalesce({MODIFIES} OR new_path IS NOT NULL, 0)
         FROM file_ops WHERE process_id IN ({ids}) AND timestamp >= ?1
         ORDER BY id LIMIT {}",
        DETAIL_LIMIT + 1
    );
    d.file_ops = c
        .prepare(&sql)?
        .query_map([from], |r| {
            let op: String = r.get(1)?;
            let status: i64 = r.get(2)?;
            let new_path: Option<String> = r.get(4)?;
            let mut detail = Vec::new();
            if let Some(n) = new_path {
                detail.push(format!("→ {n}"));
            }
            if let Some(cr) = r.get::<_, Option<String>>(5)? {
                detail.push(cr);
            }
            if op == "write" {
                let n: i64 = r.get::<_, Option<i64>>(6)?.unwrap_or(0);
                let b: i64 = r.get::<_, Option<i64>>(7)?.unwrap_or(0);
                if n > 0 {
                    detail.push(format!("{n} 回 {}", bytes(b)));
                }
                if r.get::<_, i64>(8)? != 0 {
                    detail.push("メモリマップ経由".into());
                }
            }
            if op == "set_size"
                && let Some(i) = r.get::<_, Option<i64>>(10)?
            {
                detail.push(format!("サイズ {}", bytes(i)));
            }
            if r.get::<_, i64>(9)? != 0 {
                detail.push("フォルダ".into());
            }
            if status < 0 {
                detail.push(status_text(status));
            }
            Ok(Op {
                time: r.get(0)?,
                op,
                target: r.get(3)?,
                detail: detail.join(" / "),
                failed: status < 0,
                hash: None,
                key: Some((r.get(11)?, r.get(12)?, r.get(13)?)),
            })
        })?
        .collect::<Result<_, _>>()?;
    if d.file_ops.len() > DETAIL_LIMIT {
        d.file_ops.truncate(DETAIL_LIMIT);
        d.truncated = true;
    }
    d.file_counts = counts(
        c,
        &format!(
            "SELECT op, count(*) FROM file_ops WHERE process_id IN ({ids}) AND timestamp >= ?1
             GROUP BY op ORDER BY count(*) DESC"
        ),
        from,
    )?;
    Ok(())
}

fn reg_detail(c: &Connection, from: i64, ids: &[i64], d: &mut Detail) -> rusqlite::Result<()> {
    let ids = id_list(ids);
    let t = local_time("timestamp", true);
    let sql = format!(
        "SELECT key, count(*), group_concat(DISTINCT op), min({t}), max({t}), sum(status < 0)
         FROM reg_ops WHERE process_id IN ({ids}) AND timestamp >= ?1
         GROUP BY key ORDER BY count(*) DESC LIMIT {DETAIL_LIMIT}"
    );
    d.regs = c
        .prepare(&sql)?
        .query_map([from], |r| {
            Ok(Target {
                name: r.get(0)?,
                count: r.get::<_, i64>(1)? as u64,
                ops: r.get(2)?,
                first: r.get(3)?,
                last: r.get(4)?,
                failed: r.get::<_, i64>(5)? as u64,
                hash: None,
                key: None,
            })
        })?
        .collect::<Result<_, _>>()?;
    let sql = format!(
        "SELECT {t}, op, status, key, new_key, value_name, value_type, value, old_value, unchanged
         FROM reg_ops WHERE process_id IN ({ids}) AND timestamp >= ?1
         ORDER BY id LIMIT {}",
        DETAIL_LIMIT + 1
    );
    d.reg_ops = c
        .prepare(&sql)?
        .query_map([from], |r| {
            let status: i64 = r.get(2)?;
            let mut target: String = r.get(3)?;
            let mut detail = Vec::new();
            if let Some(name) = r.get::<_, Option<String>>(5)? {
                target.push_str(" : ");
                target.push_str(if name.is_empty() { "(既定)" } else { &name });
            }
            if let Some(nk) = r.get::<_, Option<String>>(4)? {
                detail.push(format!("→ {nk}"));
            }
            if let Some(ty) = r.get::<_, Option<String>>(6)? {
                let v: Option<String> = r.get(7)?;
                detail.push(format!(
                    "{ty} = {}",
                    short(v.as_deref().unwrap_or("(バイナリ)"))
                ));
            }
            if let Some(old) = r.get::<_, Option<String>>(8)? {
                detail.push(format!("(前: {})", short(&old)));
            }
            if r.get::<_, i64>(9)? != 0 {
                detail.push("(同じ値)".into());
            }
            if status < 0 {
                detail.push(status_text(status));
            }
            Ok(Op {
                time: r.get(0)?,
                op: r.get(1)?,
                target,
                detail: detail.join(" "),
                failed: status < 0,
                hash: None,
                key: None,
            })
        })?
        .collect::<Result<_, _>>()?;
    if d.reg_ops.len() > DETAIL_LIMIT {
        d.reg_ops.truncate(DETAIL_LIMIT);
        d.truncated = true;
    }
    d.reg_counts = counts(
        c,
        &format!(
            "SELECT op, count(*) FROM reg_ops WHERE process_id IN ({ids}) AND timestamp >= ?1
             GROUP BY op ORDER BY count(*) DESC"
        ),
        from,
    )?;
    Ok(())
}

fn image_detail(c: &Connection, from: i64, ids: &[i64], d: &mut Detail) -> rusqlite::Result<()> {
    let ids = id_list(ids);
    let t = local_time("min(timestamp)", true);
    let sql = format!(
        "SELECT coalesce(dos_path, path), {t}, count(*), max(signature_level), max(kernel), sha256,
                signer, sign_status, path, min(timestamp)
         FROM image_ops WHERE process_id IN ({ids}) AND timestamp >= ?1
         GROUP BY image_id ORDER BY min(timestamp) LIMIT {DETAIL_LIMIT}"
    );
    d.modules = c
        .prepare(&sql)?
        .query_map([from], |r| {
            let level: i64 = r.get(3)?;
            let who: Option<String> = r.get(6)?;
            let status: Option<String> = r.get(7)?;
            let (signer, sign_warn) = match status.as_deref() {
                Some("valid") => (who.unwrap_or_else(|| "(名前なし)".into()), false),
                Some("untrusted") => (
                    format!("{} (信頼されていない)", who.as_deref().unwrap_or("?")),
                    true,
                ),
                Some("none") => ("なし".into(), true),
                Some("unreadable") => ("(ファイルを開けない)".into(), false),
                _ => ("(未確認)".into(), false),
            };
            Ok(Module {
                signer,
                sign_warn,
                path: r.get(0)?,
                first: r.get(1)?,
                count: r.get::<_, i64>(2)? as u64,
                signature: signature_name(level),
                kernel: r.get::<_, i64>(4)? != 0,
                sha256: r.get(5)?,
                disk: None,
                key: Some((r.get(8)?, r.get(9)?)),
            })
        })?
        .collect::<Result<_, _>>()?;
    Ok(())
}

fn net_detail(c: &Connection, from: i64, ids: &[i64], d: &mut Detail) -> rusqlite::Result<()> {
    let ids = id_list(ids);
    // length() は BLOB の中身を読まずに長さを返す
    let sql = format!(
        "SELECT f.id, {}, f.protocol, f.direction, f.flags, f.local_addr, f.local_port,
                f.remote_addr, f.remote_port, f.remote_name, f.server_name,
                e.bytes_out, e.bytes_in, {},
                (SELECT coalesce(sum(length(x.data)), 0) FROM flow_data x WHERE x.flow_ref = f.id),
                f.process_id
         FROM flows f LEFT JOIN flow_ends e ON e.flow_ref = f.id
         WHERE f.process_id IN ({ids}) AND f.timestamp >= ?1
         ORDER BY f.timestamp LIMIT {}",
        local_time("f.timestamp", true),
        local_time("e.timestamp", true),
        DETAIL_LIMIT + 1
    );
    d.flows = c
        .prepare(&sql)?
        .query_map([from], |r| {
            let local_addr: String = r.get(5)?;
            let local_port: i64 = r.get(6)?;
            let proto: i64 = r.get(2)?;
            let remote_port: i64 = r.get(8)?;
            let ports = xtrace_pcap::has_ports(proto as u8);
            Ok(NetFlow {
                id: r.get(0)?,
                process_id: r.get(15)?,
                process: None,
                time: r.get(1)?,
                protocol: protocol_name(proto),
                protocol_no: proto as u8,
                // WFP は ICMP の種類をローカルのポート、コードを相手のポートの欄に入れる
                icmp: matches!(proto, 1 | 58).then(|| {
                    xtrace_pcap::icmp_name(proto == 58, local_port as u8, remote_port as u8)
                }),
                icmp_errors: Vec::new(),
                outbound: r.get::<_, i64>(3)? == 0,
                loopback: r.get::<_, i64>(4)? & 1 != 0,
                local: if !ports {
                    local_addr.clone()
                } else if local_addr.contains(':') {
                    format!("[{local_addr}]:{local_port}")
                } else {
                    format!("{local_addr}:{local_port}")
                },
                remote_addr: r.get(7)?,
                remote_port: r.get::<_, i64>(8)? as u16,
                dns_name: r.get(9)?,
                server_name: r.get(10)?,
                bytes_out: r.get(11)?,
                bytes_in: r.get(12)?,
                ended: r.get(13)?,
                captured: r.get(14)?,
            })
        })?
        .collect::<Result<_, _>>()?;
    if d.flows.len() > DETAIL_LIMIT {
        d.flows.truncate(DETAIL_LIMIT);
        d.truncated = true;
    }
    icmp_errors(c, &mut d.flows);
    d.hosts = group_hosts(&d.flows);
    Ok(())
}

/// 通信に返ってきた ICMP のエラー (サービスが中の元のパケットから紐付けたもの) を読む
fn icmp_errors(c: &Connection, flows: &mut [NetFlow]) {
    if flows.is_empty() {
        return;
    }
    let ids: Vec<i64> = flows.iter().map(|f| f.id).collect();
    let sql = format!(
        "SELECT flow_ref, remote_addr, data FROM packets WHERE flags & {} != 0 AND flow_ref IN ({}) ORDER BY id",
        xtrace_pcap::ICMP_ERROR_FLAG,
        id_list(&ids)
    );
    // 読めなければ ICMP のエラーを付けないだけにする
    let Ok(mut stmt) = c.prepare(&sql) else {
        return;
    };
    let Ok(rows) = stmt.query_map([], |r| {
        Ok((
            r.get::<_, i64>(0)?,
            r.get::<_, String>(1)?,
            r.get::<_, Vec<u8>>(2)?,
        ))
    }) else {
        return;
    };
    let index: HashMap<i64, usize> = flows.iter().enumerate().map(|(i, f)| (f.id, i)).collect();
    for (flow, from, data) in rows.flatten() {
        let Some(&i) = index.get(&flow) else { continue };
        let Some(info) = xtrace_pcap::parse_ip(&data) else {
            continue;
        };
        let Some((t, code)) = xtrace_pcap::icmp_type(&data, &info) else {
            continue;
        };
        let s = format!(
            "{from}: {}",
            xtrace_pcap::icmp_name(info.protocol == 58, t, code)
        );
        let e = &mut flows[i].icmp_errors;
        if !e.contains(&s) {
            e.push(s);
        }
    }
}

fn short(s: &str) -> String {
    let one_line = s.replace(['\r', '\n'], " ");
    if one_line.chars().count() > 80 {
        one_line.chars().take(80).collect::<String>() + "…"
    } else {
        one_line
    }
}

fn status_text(status: i64) -> String {
    let s = status as i32 as u32;
    match s {
        0xC000_0022 => "アクセス拒否".into(),
        _ => format!("失敗 0x{s:08X}"),
    }
}

pub fn bytes(b: i64) -> String {
    let b = b as f64;
    if b >= 1024.0 * 1024.0 * 1024.0 {
        format!("{:.1} GB", b / 1024.0 / 1024.0 / 1024.0)
    } else if b >= 1024.0 * 1024.0 {
        format!("{:.1} MB", b / 1024.0 / 1024.0)
    } else if b >= 1024.0 {
        format!("{:.1} KB", b / 1024.0)
    } else {
        format!("{b} B")
    }
}

/// 通信の相手 (名前か IP) について network.db に分かっていることを dig のような文章にする
pub fn peer_report(db: &Path, target: &str) -> Result<xtrace_pcap::peer::Report, String> {
    let c = open(db).map_err(|e| format!("network.db: {e}"))?;
    let sql = format!("SELECT {}", local_time("?1", false));
    let time = |ft: i64| -> String {
        c.query_row(&sql, [ft], |r| r.get(0))
            .unwrap_or_else(|_| ft.to_string())
    };
    xtrace_pcap::peer::report(&c, target, &time).map_err(|e| e.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn picks_hash_for_operation() {
        let h = |ts: i64, sha: &str, kind: i64| {
            let (kind, gone) = hash_kind(kind);
            FileHash {
                sha256: Some(sha.into()),
                error: None,
                size: None,
                time: String::new(),
                kind,
                pid: None,
                gone,
                timestamp: ts,
            }
        };
        let s = 10_000_000; // 1 秒
        let rows = vec![h(0, "scan", 1), h(100 * s, "w1", 3), h(500 * s, "w2", 3)];
        let sha = |x: Option<&FileHash>| x.and_then(|h| h.sha256.clone());
        // 読んだだけ: その時点の中身
        assert_eq!(sha(hash_at(&rows, 99 * s)), Some("scan".into()));
        // 書き込み: 少し後の記録
        assert_eq!(sha(hash_after(&rows, 98 * s)), Some("w1".into()));
        // 後の記録が遠い (同じ中身で書き直した): その時点の中身
        assert_eq!(sha(hash_after(&rows, 200 * s)), Some("w1".into()));
        // 最初の記録より前に読み込んだイメージ: 最初の記録
        assert_eq!(sha(hash_for_load(&rows, -5)), Some("scan".into()));
        let deleted = vec![h(0, "a", 1), h(10 * s, "a", 6)];
        assert!(hash_at(&deleted, 20 * s).unwrap().gone);
    }

    fn p(pid: u32, ppid: Option<u32>, start: i64, end: Option<i64>) -> Proc {
        let mut p = Proc::new(
            pid,
            start,
            Some(format!(r"\Device\X\p{pid}.exe")),
            Origin::Logged,
        );
        p.parent_pid = ppid;
        p.end = end;
        p
    }

    #[test]
    fn links_parent_by_pid_and_lifetime() {
        // pid 10 が 2 回使われる: 1 回目 (0..50) と 2 回目 (100..)
        let mut procs = vec![
            p(10, None, 0, Some(50)),
            p(20, Some(10), 10, None), // 1 回目の子
            p(10, None, 100, None),
            p(30, Some(10), 120, None), // 2 回目の子
            p(40, Some(10), 60, None),  // どちらも動いていない時刻 → 親なし
            p(50, Some(30), 130, None),
        ];
        link(&mut procs);
        let mut snap = Snapshot {
            dir: PathBuf::new(),
            from: 0,
            procs,
            roots: vec![],
            warnings: vec![],
            elapsed: Duration::ZERO,
            alive_basis: "",
            now: 0,
        };
        finish(&mut snap);
        let pr = &snap.procs;
        assert_eq!(
            pr.iter().map(|p| p.parent).collect::<Vec<_>>(),
            [None, Some(0), None, Some(2), None, Some(3)]
        );
        assert_eq!(snap.roots, [0, 4, 2]);
        assert_eq!((pr[2].subtree, pr[0].subtree), (3, 2));
    }

    #[test]
    fn groups_flows_by_name() {
        let f = |id, addr: &str, port, dns: Option<&str>, sni: Option<&str>| NetFlow {
            id,
            process_id: id % 2,
            process: Some(format!("a.exe ({})", id % 2)),
            time: format!("t{id}"),
            protocol: "TCP".into(),
            outbound: true,
            loopback: false,
            local: "10.0.0.2:50000".into(),
            remote_addr: addr.into(),
            remote_port: port,
            dns_name: dns.map(Into::into),
            server_name: sni.map(Into::into),
            bytes_out: Some(10),
            bytes_in: Some(20),
            captured: 30,
            ended: None,
            protocol_no: 6,
            icmp: None,
            icmp_errors: Vec::new(),
        };
        let flows = [
            f(1, "1.2.3.4", 443, Some("example.com"), Some("example.com")),
            f(2, "9.9.9.9", 443, None, None),
            f(3, "1.2.3.5", 443, Some("cdn.example"), Some("example.com")),
            f(4, "1.2.3.4", 80, Some("example.com"), None),
        ];
        let h = group_hosts(&flows);
        assert_eq!(h.len(), 2);
        assert_eq!(
            (h[0].name.as_str(), h[0].count, &h[0].addrs, &h[0].ports),
            (
                "example.com",
                3,
                &vec!["1.2.3.4".to_owned(), "1.2.3.5".to_owned()],
                &vec!["TCP 443".to_owned(), "TCP 80".to_owned()]
            )
        );
        assert_eq!(
            (h[0].bytes_in, h[0].flow_ids.len(), h[0].last.as_str()),
            (60, 3, "t4")
        );
        assert!(h[1].unnamed && h[1].name == "9.9.9.9");
        // 同じイメージをまとめて見るときは、相手ごとに通信したプロセスを並べる
        assert_eq!(h[0].processes, ["a.exe (1)", "a.exe (0)"]);
        assert_eq!(h[1].processes, ["a.exe (0)"]);
    }

    /// 実 DB で読み込みを試す: `XTRACE_DB_DIR=<フォルダ> cargo test -p xtrace-viewer real_db -- --ignored --nocapture`
    #[test]
    #[ignore]
    fn real_db() {
        let dir = PathBuf::from(std::env::var("XTRACE_DB_DIR").expect("XTRACE_DB_DIR"));
        for from in [None, Some(filetime_now() - 86_400 * FILETIME_SEC)] {
            let s = load(&dir, from);
            let linked = s.procs.iter().filter(|p| p.parent.is_some()).count();
            let ctx = s.procs.iter().filter(|p| p.context).count();
            let earlier = s
                .procs
                .iter()
                .filter(|p| p.origin != Origin::Logged)
                .count();
            println!(
                "from={from:?}: {} procs, {} roots, {linked} linked, {ctx} context, {earlier} earlier/unknown, {:?}, warnings {:?}",
                s.procs.len(),
                s.roots.len(),
                s.elapsed,
                s.warnings
            );
            // 一番ファイル操作の多いプロセスの詳細
            if let Some(p) = s.procs.iter().max_by_key(|p| p.files + p.regs) {
                let t = Instant::now();
                let d = load_detail(
                    &dir,
                    s.from,
                    &p.file_ids,
                    &p.reg_ids,
                    &p.image_ids,
                    &p.net_ids,
                );
                println!(
                    "  busiest {} files={} regs={}: {} targets, {} ops, {} keys, {} reg ops, {:?}, {:?}",
                    p.label(),
                    p.files,
                    p.regs,
                    d.files.len(),
                    d.file_ops.len(),
                    d.regs.len(),
                    d.reg_ops.len(),
                    t.elapsed(),
                    d.warnings
                );
                if let Some(f) = d.files.first() {
                    println!("  top file: {f:?}");
                }
                if let Some(o) = d.reg_ops.first() {
                    println!("  first reg op: {o:?}");
                }
            }
            // 一番 DLL を読み込んだプロセス
            if let Some(p) = s.procs.iter().max_by_key(|p| p.images) {
                let d = load_detail(&dir, s.from, &[], &[], &p.image_ids, &[]);
                let unsigned = d.modules.iter().filter(|m| m.sign_warn).count();
                println!(
                    "  most images {} loads={}: {} modules, {unsigned} unsigned or untrusted, {:?}",
                    p.label(),
                    p.images,
                    d.modules.len(),
                    d.warnings
                );
                if let Some(m) = d.modules.first() {
                    println!("  first module: {m:?}");
                }
            }
            let net_procs: Vec<&Proc> = s.procs.iter().filter(|p| p.nets > 0).collect();
            println!("  processes with network flows: {}", net_procs.len());
            for p in net_procs.iter().take(8) {
                let d = load_detail(&dir, s.from, &[], &[], &[], &p.net_ids);
                println!(
                    "  {} flows={}: {} hosts {:?}",
                    p.label(),
                    p.nets,
                    d.hosts.len(),
                    d.warnings
                );
                for h in d.hosts.iter().take(4) {
                    println!(
                        "    {} {:?} {:?} n={} in={} saved={}",
                        h.name, h.addrs, h.ports, h.count, h.bytes_in, h.captured
                    );
                }
            }
        }
    }

    #[test]
    fn alive_rule() {
        let mut a = p(1, None, 100, None);
        a.session = 2;
        let mut ended = p(2, None, 100, Some(150));
        ended.session = 2;
        let mut old = p(3, None, 10, None); // 前の起動 / 前のセッションで終了の記録が無いまま
        old.session = 1;
        let local = AliveRule {
            boot: Some(50),
            local: true,
            latest_session: 2,
        };
        let copied = AliveRule {
            boot: None,
            local: false,
            latest_session: 2,
        };
        for rule in [&local, &copied] {
            assert!(rule.alive(&a));
            assert!(!rule.alive(&ended));
            assert!(!rule.alive(&old));
        }
        // サービスより前から動いていたものは、起動時刻が分かるときだけ
        let mut earlier = p(4, None, 60, None);
        earlier.origin = Origin::Earlier;
        assert!(local.alive(&earlier));
        assert!(!copied.alive(&earlier));

        // 同じ pid が後で使われていれば、終了の記録が無くても終わっている
        let mut procs = vec![p(7, None, 60, None), p(7, None, 80, None)];
        for q in &mut procs {
            q.alive = local.alive(q);
        }
        drop_reused_pids(&mut procs);
        assert_eq!((procs[0].alive, procs[1].alive), (false, true));
    }

    #[test]
    fn names() {
        assert_eq!(file_name(r"\Device\HarddiskVolume3\Windows\a.exe"), "a.exe");
        assert_eq!(file_name(""), "(不明)");
        assert_eq!(bytes(1536), "1.5 KB");
    }
}
