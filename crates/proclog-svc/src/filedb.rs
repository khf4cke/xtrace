//! ファイル操作の保存先 (fileops.db)。プロセス用 DB とは別ファイル・別スレッド。
//! 各行は `processes` (pid + 開始時刻) に紐付け、古い行は保持期間を過ぎたら消す。

use std::{
    collections::HashMap,
    path::Path,
    sync::mpsc::{Receiver, RecvTimeoutError, Sender, SyncSender, TrySendError, channel, sync_channel},
    thread::JoinHandle,
    time::{Duration, Instant},
};

use proclog_common::{EventKind, FileEvent, ProcessEvent};
use rusqlite::{Connection, params};
use windows_sys::Win32::{
    Foundation::{CloseHandle, FILETIME},
    Storage::FileSystem::{GetLogicalDrives, QueryDosDeviceW},
    System::Threading::{
        GetCurrentThread, GetProcessTimes, SetThreadPriority, THREAD_PRIORITY_ABOVE_NORMAL, OpenProcess, PROCESS_NAME_NATIVE, PROCESS_QUERY_LIMITED_INFORMATION,
        QueryFullProcessImageNameW,
    },
};

use crate::device::{filetime_now, format_filetime};

const BATCH_MAX: usize = 1000;
const BATCH_INTERVAL: Duration = Duration::from_secs(1);
/// 書き込みが追いつかない時に溜めておく最大件数 (超えた分は捨てて数える)
const QUEUE_MAX: usize = 50_000;
const RETENTION_CHECK: Duration = Duration::from_secs(3600);
const CHECKPOINT_INTERVAL: Duration = Duration::from_secs(10);
/// 1 回の DELETE で消す最大行数 (ロックを長く握らないため)
const DELETE_CHUNK: i64 = 20_000;
/// 終了したプロセスの対応表を残しておく時間 (終了後に届くファイルイベント用)
const EXITED_GRACE: i64 = 60 * 10_000_000;
pub(crate) const FILETIME_DAY: i64 = 86_400 * 10_000_000;

/// 1: 初版 (F5) / 2: パスを paths に分離、time_utc 列をビューへ / 3: パスを NT 形式のまま保存、volumes を追加
/// (v1, v2 は検証環境でしか使っていないので作り直す)
pub const SCHEMA_VERSION: i64 = 3;

const SCHEMA: &str = r#"
CREATE TABLE IF NOT EXISTS sessions (
    id                INTEGER PRIMARY KEY,
    started_at        INTEGER NOT NULL,   -- FILETIME (UTC, 100ns)
    started_at_utc    TEXT    NOT NULL,
    ended_at          INTEGER,
    ended_at_utc      TEXT,
    host              TEXT,
    app_version       TEXT,
    protocol_version  INTEGER NOT NULL,
    events_received   INTEGER NOT NULL DEFAULT 0,
    dropped_total     INTEGER NOT NULL DEFAULT 0, -- ドライバ側で捨てた累計
    app_dropped       INTEGER NOT NULL DEFAULT 0  -- 書き込みが追いつかずアプリ側で捨てた数
);

-- ファイルを操作したプロセス。pid + start_time で一意 (proclog.db の process_events と結合できる)
CREATE TABLE IF NOT EXISTS processes (
    id          INTEGER PRIMARY KEY,
    pid         INTEGER NOT NULL,
    start_time  INTEGER NOT NULL,   -- source=1: proclog.db の create.timestamp と同じ値
    start_utc   TEXT    NOT NULL,
    image_path  TEXT,               -- NT パス
    source      INTEGER NOT NULL,   -- 1 = ドライバの起動通知, 2 = 起動済みプロセスを照会, 0 = 不明
    last_seen   INTEGER NOT NULL,   -- 最後のファイルイベントの時刻 (保持期間の判定用)
    UNIQUE (pid, start_time)
);

-- パスは 1 回だけ保存して id で参照する (同じファイルへの操作が多く、DB が小さくなる)
CREATE TABLE IF NOT EXISTS paths (
    id    INTEGER PRIMARY KEY,
    path  TEXT NOT NULL UNIQUE      -- NT パス (\Device\HarddiskVolume2\... / \Device\Mup\srv\share\...)
);

-- ボリュームのデバイス名とドライブ文字の対応 (起動時と 1 時間ごとに記録)。file_ops.dos_path に使う
CREATE TABLE IF NOT EXISTS volumes (
    device      TEXT PRIMARY KEY,   -- \Device\HarddiskVolume2
    dos         TEXT NOT NULL,      -- C:  (\Device\Mup は '\' にして UNC パスにする)
    updated_at  INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS file_events (
    id              INTEGER PRIMARY KEY,
    session_id      INTEGER NOT NULL REFERENCES sessions(id),
    timestamp       INTEGER NOT NULL,   -- FILETIME (UTC, 100ns)。文字列は file_ops ビューの time_utc
    op              INTEGER NOT NULL,   -- 1 create / 2 write / 3 delete / 4 rename
    process_id      INTEGER NOT NULL REFERENCES processes(id),
    path_id         INTEGER NOT NULL REFERENCES paths(id),
    new_path_id     INTEGER REFERENCES paths(id), -- rename の変更後
    status          INTEGER NOT NULL,
    flags           INTEGER NOT NULL,   -- bit0 dir / bit1,2 切り詰め / bit3 delete-on-close
    desired_access  INTEGER,            -- create のみ
    create_options  INTEGER,            -- create のみ (上位 8 ビットが disposition)
    create_result   INTEGER,            -- create のみ (0 置換 / 1 オープン / 2 作成 / 3 上書き)
    write_count     INTEGER,            -- write のみ
    write_bytes     INTEGER             -- write のみ
);
CREATE INDEX IF NOT EXISTS idx_fe_time ON file_events(timestamp);
CREATE INDEX IF NOT EXISTS idx_fe_path ON file_events(path_id);
CREATE INDEX IF NOT EXISTS idx_fe_new_path ON file_events(new_path_id) WHERE new_path_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_fe_proc ON file_events(process_id);

CREATE TABLE IF NOT EXISTS drop_stats (
    id             INTEGER PRIMARY KEY,
    session_id     INTEGER NOT NULL REFERENCES sessions(id),
    observed_at    INTEGER NOT NULL,
    dropped_total  INTEGER NOT NULL
);
"#;

const VIEWS: &str = r#"
DROP VIEW IF EXISTS file_ops;
CREATE VIEW file_ops AS
SELECT
    f.id, f.timestamp,
    strftime('%Y-%m-%d %H:%M:%f', (f.timestamp - 116444736000000000) / 10000000.0, 'unixepoch')
        || 'Z' AS time_utc,
    CASE f.op WHEN 1 THEN 'create' WHEN 2 THEN 'write' WHEN 3 THEN 'delete'
              WHEN 4 THEN 'rename' ELSE f.op END AS op,
    p.pid, p.image_path AS process, p.start_utc AS process_start, f.process_id,
    a.path, b.path AS new_path,
    (SELECT v.dos || substr(a.path, length(v.device) + 1) FROM volumes v
      WHERE substr(a.path, 1, length(v.device) + 1) = v.device || '\'
      ORDER BY length(v.device) DESC LIMIT 1) AS dos_path,
    (SELECT v.dos || substr(b.path, length(v.device) + 1) FROM volumes v
      WHERE substr(b.path, 1, length(v.device) + 1) = v.device || '\'
      ORDER BY length(v.device) DESC LIMIT 1) AS dos_new_path,
    CASE WHEN f.op = 1 THEN
        CASE f.create_result WHEN 0 THEN 'superseded' WHEN 1 THEN 'opened'
                             WHEN 2 THEN 'created' WHEN 3 THEN 'overwritten' END
    END AS create_result,
    f.desired_access, f.write_count, f.write_bytes,
    (f.flags & 1) != 0 AS is_dir,
    (f.flags & 8) != 0 AS delete_on_close
FROM file_events f
JOIN processes p ON p.id = f.process_id
JOIN paths a ON a.id = f.path_id
LEFT JOIN paths b ON b.id = f.new_path_id;
"#;

/// DB に書く 1 ファイルイベント (パスは受信スレッドで文字列にしておく)
struct FileRecord {
    op: u32,
    pid: u32,
    status: i32,
    flags: u32,
    timestamp: i64,
    desired_access: u32,
    create_options: u32,
    create_result: u32,
    write_count: u32,
    write_bytes: u64,
    path: String,
    new_path: Option<String>,
}

impl From<&FileEvent> for FileRecord {
    fn from(ev: &FileEvent) -> Self {
        Self {
            op: ev.op,
            pid: ev.pid,
            status: ev.status,
            flags: ev.flags,
            timestamp: ev.timestamp,
            desired_access: ev.desired_access,
            create_options: ev.create_options,
            create_result: ev.create_result,
            write_count: ev.write_count,
            write_bytes: ev.write_bytes,
            path: String::from_utf16_lossy(ev.path()),
            new_path: (ev.new_path_len > 0).then(|| String::from_utf16_lossy(ev.new_path())),
        }
    }
}

enum Msg {
    File(FileRecord),
    ProcessStart { pid: u32, time: i64, image: String },
    ProcessExit { pid: u32, time: i64 },
    Dropped(u64),
}

#[derive(Debug, Default)]
pub struct FileDbStats {
    pub session_id: i64,
    pub inserted: u64,
    pub batches: u64,
    pub app_dropped: u64,
    pub retention_deleted: u64,
    /// flush にかかった合計と最大 (ミリ秒)
    pub flush_ms: u64,
    pub max_flush_ms: u64,
    /// WAL チェックポイントにかかった合計と最大 (ミリ秒)
    pub checkpoint_ms: u64,
    pub max_checkpoint_ms: u64,
}

/// チェックポイントスレッドの停止用 Sender と JoinHandle (合計 ms, 最大 ms)
pub(crate) type Checkpointer = (Sender<()>, JoinHandle<(u64, u64)>);

/// 書き込みスレッドへのハンドル
pub struct FileDbWriter {
    tx: Option<SyncSender<Msg>>,
    thread: Option<JoinHandle<rusqlite::Result<FileDbStats>>>,
    checkpointer: Option<Checkpointer>,
    app_dropped: u64,
}

impl FileDbWriter {
    pub fn start(path: &Path, retention_days: u32) -> rusqlite::Result<Self> {
        let conn = open(path)?;
        let now = filetime_now();
        conn.execute(
            "INSERT INTO sessions (started_at, started_at_utc, host, app_version, protocol_version)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            params![
                now,
                format_filetime(now),
                std::env::var("COMPUTERNAME").ok(),
                env!("CARGO_PKG_VERSION"),
                proclog_common::PROTOCOL_VERSION,
            ],
        )?;
        let session_id = conn.last_insert_rowid();
        let (tx, rx) = sync_channel(QUEUE_MAX);
        let thread = std::thread::Builder::new()
            .name("filedb-writer".into())
            .spawn(move || writer_loop(conn, session_id, retention_days, rx))
            .expect("spawn filedb-writer");
        let (stop_tx, stop_rx) = channel();
        let ckpt_conn = Connection::open(path)?;
        ckpt_conn.busy_timeout(Duration::from_secs(5))?;
        let ckpt = std::thread::Builder::new()
            .name("filedb-checkpoint".into())
            .spawn(move || checkpoint_loop(ckpt_conn, stop_rx, "fileops"))
            .expect("spawn filedb-checkpoint");
        Ok(Self {
            tx: Some(tx),
            thread: Some(thread),
            checkpointer: Some((stop_tx, ckpt)),
            app_dropped: 0,
        })
    }

    fn send(&mut self, msg: Msg) {
        if let Some(tx) = &self.tx
            && let Err(TrySendError::Full(_)) = tx.try_send(msg)
        {
            self.app_dropped += 1;
        }
    }

    pub fn push_file(&mut self, ev: &FileEvent) {
        self.send(Msg::File(FileRecord::from(ev)));
    }

    /// プロセスの起動/終了も流して、ファイルイベントを正しいプロセスに紐付ける
    pub fn push_process(&mut self, ev: &ProcessEvent) {
        let msg = if ev.kind == EventKind::Create as u32 {
            Msg::ProcessStart {
                pid: ev.pid,
                time: ev.timestamp,
                image: String::from_utf16_lossy(ev.image_path()),
            }
        } else {
            Msg::ProcessExit { pid: ev.pid, time: ev.timestamp }
        };
        // 満杯で捨てた場合は、後でファイルイベントが来た時に OS へ照会して補う
        self.send(msg);
    }

    pub fn dropped(&mut self, total: u64) {
        self.send(Msg::Dropped(total));
    }

    pub fn finish(mut self) -> rusqlite::Result<FileDbStats> {
        let app_dropped = self.app_dropped;
        self.tx.take();
        let mut stats = self
            .thread
            .take()
            .expect("thread")
            .join()
            .expect("filedb-writer panicked")?;
        stats.app_dropped = app_dropped;
        if let Some((stop, t)) = self.checkpointer.take() {
            drop(stop);
            (stats.checkpoint_ms, stats.max_checkpoint_ms) = t.join().unwrap_or_default();
        }
        Ok(stats)
    }
}

impl Drop for FileDbWriter {
    fn drop(&mut self) {
        self.tx.take();
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
        if let Some((stop, t)) = self.checkpointer.take() {
            drop(stop);
            let _ = t.join();
        }
    }
}

pub fn open(path: &Path) -> rusqlite::Result<Connection> {
    let conn = open_configured(path)?;
    let version: i64 = conn.pragma_query_value(None, "user_version", |r| r.get(0))?;
    if version > SCHEMA_VERSION {
        return Err(rusqlite::Error::InvalidParameterName(format!(
            "fileops schema v{version} is newer than this app (v{SCHEMA_VERSION})"
        )));
    }
    let old = (1..SCHEMA_VERSION).contains(&version);
    let reset = if old {
        crate::log!("fileops: schema v{version} is replaced by v{SCHEMA_VERSION} (old file events are discarded)");
        "DROP VIEW IF EXISTS file_ops; DROP TABLE IF EXISTS file_events; DROP TABLE IF EXISTS paths;
         DROP TABLE IF EXISTS volumes; DROP TABLE IF EXISTS drop_stats; DROP TABLE IF EXISTS processes; DROP TABLE IF EXISTS sessions;"
    } else {
        ""
    };
    conn.execute_batch(&format!(
        "BEGIN; {reset} {SCHEMA} {VIEWS} PRAGMA user_version = {SCHEMA_VERSION}; COMMIT;"
    ))?;
    if old {
        conn.execute_batch("VACUUM")?;
    }
    Ok(conn)
}

/// DB を開いて共通の設定をする (registry.db と共用)
pub(crate) fn open_configured(path: &Path) -> rusqlite::Result<Connection> {
    if let Some(dir) = path.parent() {
        let _ = std::fs::create_dir_all(dir);
    }
    let conn = Connection::open(path)?;
    // 新規 DB の時だけ効く (テーブル作成前に設定する必要がある)
    conn.pragma_update(None, "auto_vacuum", "INCREMENTAL")?;
    conn.pragma_update(None, "journal_mode", "WAL")?;
    conn.pragma_update(None, "synchronous", "NORMAL")?;
    // インデックス更新のページを多めにキャッシュする (既定は 2MB)
    conn.pragma_update(None, "cache_size", -32768)?;
    // チェックポイントは別スレッド (checkpoint_loop) で行う。遅いディスクでも書き込みを止めないため
    conn.pragma_update(None, "wal_autocheckpoint", 0)?;
    // 全部書き戻した後の WAL ファイルは 64MB まで切り詰める
    conn.pragma_update(None, "journal_size_limit", 64 * 1024 * 1024)?;
    conn.pragma_update(None, "foreign_keys", "ON")?;
    conn.busy_timeout(Duration::from_secs(5))?;
    Ok(conn)
}

// ---- プロセスの対応表 ------------------------------------------------------------

pub(crate) struct ProcEntry {
    pub(crate) start: i64,
    end: Option<i64>,
    pub(crate) image: Option<String>,
    pub(crate) source: u8,
    /// processes.id (まだ DB に入れていなければ None)
    pub(crate) row: Option<i64>,
}

/// PID → そのPIDを使った (使っている) プロセスの一覧
#[derive(Default)]
pub(crate) struct ProcTable {
    map: HashMap<u32, Vec<ProcEntry>>,
}

impl ProcTable {
    pub(crate) fn start(&mut self, pid: u32, time: i64, image: String) {
        let list = self.map.entry(pid).or_default();
        // 同じ PID の前のプロセスがまだ終了扱いでなければ、ここで終わったことにする
        if let Some(prev) = list.last_mut()
            && prev.end.is_none()
        {
            prev.end = Some(time);
        }
        list.push(ProcEntry { start: time, end: None, image: Some(image), source: 1, row: None });
    }

    pub(crate) fn exit(&mut self, pid: u32, time: i64) {
        if let Some(e) = self.map.get_mut(&pid).and_then(|l| l.last_mut())
            && e.end.is_none()
        {
            e.end = Some(time);
        }
    }

    /// `ts` の時点で `pid` だったプロセス。知らなければ OS に問い合わせて登録する。
    pub(crate) fn lookup(&mut self, pid: u32, ts: i64) -> &mut ProcEntry {
        let list = self.map.entry(pid).or_default();
        let found = list.iter().rposition(|e| e.start <= ts);
        let idx = match found {
            Some(i) => i,
            None => {
                let (start, image, source) = match query_process(pid) {
                    Some((start, image)) if start <= ts => (start, image, 2),
                    // 照会できない/既に別プロセス: 時刻 0 の「不明」として扱う
                    _ => (0, None, 0),
                };
                list.insert(0, ProcEntry { start, end: None, image, source, row: None });
                0
            }
        };
        &mut list[idx]
    }

    /// 終了から一定時間たったものを捨てる
    pub(crate) fn prune(&mut self, now: i64) {
        self.map.retain(|_, list| {
            list.retain(|e| e.end.is_none_or(|end| now - end < EXITED_GRACE));
            !list.is_empty()
        });
    }
}

/// 起動済みプロセスの開始時刻と NT 形式のイメージパス
fn query_process(pid: u32) -> Option<(i64, Option<String>)> {
    if pid == 0 || pid == 4 {
        return Some((0, Some(if pid == 4 { "System" } else { "Idle" }.into())));
    }
    unsafe {
        let h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if h.is_null() {
            return None;
        }
        let mut times: [FILETIME; 4] = std::mem::zeroed();
        let [c, e, k, u] = &mut times;
        let ok = GetProcessTimes(h, c, e, k, u);
        let mut buf = [0u16; 1024];
        let mut len = buf.len() as u32;
        let image = (QueryFullProcessImageNameW(h, PROCESS_NAME_NATIVE, buf.as_mut_ptr(), &mut len)
            != 0)
            .then(|| String::from_utf16_lossy(&buf[..len as usize]));
        CloseHandle(h);
        if ok == 0 {
            return None;
        }
        let start = ((times[0].dwHighDateTime as i64) << 32) | times[0].dwLowDateTime as i64;
        Some((start, image))
    }
}

// ---- ボリュームとドライブ文字の対応 --------------------------------------------------

/// 今のドライブ文字ごとのデバイス名 ("\Device\HarddiskVolume2", "C:")。UNC 用に \Device\Mup も入れる
fn current_volumes() -> Vec<(String, String)> {
    let mut list = vec![(r"\Device\Mup".to_owned(), r"\".to_owned())];
    let drives = unsafe { GetLogicalDrives() };
    for i in 0..26u8 {
        if drives & (1 << i) == 0 {
            continue;
        }
        let letter = format!("{}:", (b'A' + i) as char);
        let name: Vec<u16> = letter.encode_utf16().chain([0]).collect();
        let mut buf = [0u16; 512];
        let n = unsafe { QueryDosDeviceW(name.as_ptr(), buf.as_mut_ptr(), buf.len() as u32) };
        if n == 0 {
            continue;
        }
        // 複数返ることがあるが先頭だけ使う
        let end = buf.iter().position(|&c| c == 0).unwrap_or(0);
        let device = String::from_utf16_lossy(&buf[..end]);
        if !device.is_empty() {
            list.push((device, letter));
        }
    }
    list
}

/// volumes 表を今の対応で更新する (無くなったドライブの行は残す)
fn record_volumes(conn: &Connection) -> rusqlite::Result<()> {
    let now = filetime_now();
    let mut stmt = conn.prepare_cached(
        "INSERT INTO volumes (device, dos, updated_at) VALUES (?1, ?2, ?3)
         ON CONFLICT (device) DO UPDATE SET dos = excluded.dos, updated_at = excluded.updated_at",
    )?;
    for (device, dos) in current_volumes() {
        stmt.execute(params![device, dos, now])?;
    }
    Ok(())
}

/// パス文字列 → paths.id
#[derive(Default)]
struct PathStore {
    /// ドライバが渡した生のパス → paths.id
    cache: HashMap<String, i64>,
}

const PATH_CACHE_MAX: usize = 50_000;

impl PathStore {
    fn id(&mut self, stmt: &mut rusqlite::CachedStatement<'_>, raw: &str) -> rusqlite::Result<i64> {
        if let Some(&id) = self.cache.get(raw) {
            return Ok(id);
        }
        let id: i64 = stmt.query_row([raw], |r| r.get(0))?;
        if self.cache.len() >= PATH_CACHE_MAX {
            self.cache.clear();
        }
        self.cache.insert(raw.to_owned(), id);
        Ok(id)
    }
}

// ---- 書き込みスレッド --------------------------------------------------------------

fn writer_loop(
    mut conn: Connection,
    session_id: i64,
    retention_days: u32,
    rx: Receiver<Msg>,
) -> rusqlite::Result<FileDbStats> {
    unsafe { SetThreadPriority(GetCurrentThread(), THREAD_PRIORITY_ABOVE_NORMAL) };
    let mut stats = FileDbStats { session_id, ..Default::default() };
    let mut procs = ProcTable::default();
    let mut paths = PathStore::default();
    let mut batch: Vec<Msg> = Vec::with_capacity(BATCH_MAX);
    let mut deadline: Option<Instant> = None;
    let mut last_dropped = 0u64;
    let mut next_retention = Instant::now();

    loop {
        if Instant::now() >= next_retention {
            if let Err(e) = record_volumes(&conn) {
                crate::log!("fileops: recording volumes failed: {e}");
            }
            match apply_retention(&conn, retention_days) {
                Ok(n) => {
                    stats.retention_deleted += n;
                    if n > 0 {
                        paths.cache.clear(); // 消えた paths.id を使わないように
                    }
                }
                Err(e) => crate::log!("fileops: retention failed: {e}"),
            }
            next_retention = Instant::now() + RETENTION_CHECK;
        }

        let msg = match deadline {
            Some(d) => rx.recv_timeout(d.saturating_duration_since(Instant::now())),
            None => rx.recv_timeout(RETENTION_CHECK),
        };
        let closed = match msg {
            Ok(m) => {
                if let Msg::Dropped(t) = m {
                    last_dropped = t;
                }
                batch.push(m);
                deadline.get_or_insert_with(|| Instant::now() + BATCH_INTERVAL);
                false
            }
            Err(RecvTimeoutError::Timeout) => false,
            Err(RecvTimeoutError::Disconnected) => true,
        };

        let due = deadline.is_some_and(|d| Instant::now() >= d);
        if !batch.is_empty() && (batch.len() >= BATCH_MAX || due || closed) {
            let t = Instant::now();
            let r = flush(&mut conn, session_id, &mut procs, &mut paths, &batch);
            let ms = t.elapsed().as_millis() as u64;
            stats.flush_ms += ms;
            stats.max_flush_ms = stats.max_flush_ms.max(ms);
            match r {
                Ok(n) => {
                    stats.inserted += n;
                    stats.batches += 1;
                }
                Err(e) => crate::log!("fileops: batch of {} failed: {e}", batch.len()),
            }
            batch.clear();
            deadline = None;
            procs.prune(filetime_now());
        }
        if closed {
            break;
        }
    }

    let now = filetime_now();
    conn.execute(
        "UPDATE sessions SET ended_at = ?1, ended_at_utc = ?2, events_received = ?3,
                dropped_total = ?4 WHERE id = ?5",
        params![now, format_filetime(now), stats.inserted as i64, last_dropped as i64, session_id],
    )?;
    Ok(stats)
}

fn flush(
    conn: &mut Connection,
    session_id: i64,
    procs: &mut ProcTable,
    paths: &mut PathStore,
    batch: &[Msg],
) -> rusqlite::Result<u64> {
    let tx = conn.transaction()?;
    let mut inserted = 0;
    {
        let mut insert = tx.prepare_cached(
            "INSERT INTO file_events
               (session_id, timestamp, op, process_id, path_id, new_path_id, status, flags,
                desired_access, create_options, create_result, write_count, write_bytes)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)",
        )?;
        let mut path_stmt = tx.prepare_cached(
            "INSERT INTO paths (path) VALUES (?1)
             ON CONFLICT (path) DO UPDATE SET path = excluded.path RETURNING id",
        )?;
        let mut upsert_proc = tx.prepare_cached(
            "INSERT INTO processes (pid, start_time, start_utc, image_path, source, last_seen)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)
             ON CONFLICT (pid, start_time) DO UPDATE SET last_seen = max(last_seen, excluded.last_seen)
             RETURNING id",
        )?;
        let mut touch_proc =
            tx.prepare_cached("UPDATE processes SET last_seen = max(last_seen, ?1) WHERE id = ?2")?;
        let mut drop_stmt = tx.prepare_cached(
            "INSERT INTO drop_stats (session_id, observed_at, dropped_total) VALUES (?1, ?2, ?3)",
        )?;
        // このバッチで last_seen を更新済みの processes.id
        let mut touched: HashMap<i64, i64> = HashMap::new();

        for msg in batch {
            match msg {
                Msg::ProcessStart { pid, time, image } => procs.start(*pid, *time, image.clone()),
                Msg::ProcessExit { pid, time } => procs.exit(*pid, *time),
                Msg::Dropped(total) => {
                    drop_stmt.execute(params![session_id, filetime_now(), *total as i64])?;
                }
                Msg::File(r) => {
                    let p = procs.lookup(r.pid, r.timestamp);
                    let row = match p.row {
                        Some(id) => {
                            let seen = touched.entry(id).or_insert(i64::MIN);
                            *seen = (*seen).max(r.timestamp);
                            id
                        }
                        None => {
                            let id: i64 = upsert_proc.query_row(
                                params![
                                    r.pid,
                                    p.start,
                                    format_filetime(p.start),
                                    p.image,
                                    p.source,
                                    r.timestamp
                                ],
                                |row| row.get(0),
                            )?;
                            p.row = Some(id);
                            id
                        }
                    };
                    let path_id = paths.id(&mut path_stmt, &r.path)?;
                    let new_path_id = match &r.new_path {
                        Some(p) => Some(paths.id(&mut path_stmt, p)?),
                        None => None,
                    };
                    let is = |op: u32| r.op == op;
                    insert.execute(params![
                        session_id,
                        r.timestamp,
                        r.op,
                        row,
                        path_id,
                        new_path_id,
                        r.status,
                        r.flags,
                        is(1).then_some(r.desired_access),
                        is(1).then_some(r.create_options),
                        is(1).then_some(r.create_result),
                        is(2).then_some(r.write_count),
                        is(2).then_some(r.write_bytes as i64),
                    ])?;
                    inserted += 1;
                }
            }
        }
        for (id, seen) in touched {
            touch_proc.execute(params![seen, id])?;
        }
    }
    tx.commit()?;
    Ok(inserted)
}

/// WAL の内容を DB 本体へ書き戻す (PASSIVE なので書き込みスレッドを止めない)。
/// `stop` が閉じられたら終了し、(合計 ms, 最大 ms) を返す。
pub(crate) fn checkpoint_loop(conn: Connection, stop: Receiver<()>, tag: &str) -> (u64, u64) {
    let (mut total, mut max) = (0u64, 0u64);
    while let Err(RecvTimeoutError::Timeout) = stop.recv_timeout(CHECKPOINT_INTERVAL) {
        let t = Instant::now();
        if let Err(e) = conn.execute_batch("PRAGMA wal_checkpoint(PASSIVE)") {
            crate::log!("{tag}: checkpoint failed: {e}");
        }
        let ms = t.elapsed().as_millis() as u64;
        total += ms;
        max = max.max(ms);
    }
    (total, max)
}

/// 保持期間を過ぎた行を少しずつ消す。消した file_events の行数を返す。
fn apply_retention(conn: &Connection, days: u32) -> rusqlite::Result<u64> {
    if days == 0 {
        return Ok(0);
    }
    let cutoff = filetime_now() - days as i64 * FILETIME_DAY;
    let mut total = 0u64;
    loop {
        let n = conn.execute(
            "DELETE FROM file_events WHERE id IN
               (SELECT id FROM file_events WHERE timestamp < ?1 ORDER BY timestamp LIMIT ?2)",
            params![cutoff, DELETE_CHUNK],
        )?;
        total += n as u64;
        if (n as i64) < DELETE_CHUNK {
            break;
        }
    }
    conn.execute(
        "DELETE FROM processes WHERE last_seen < ?1
           AND NOT EXISTS (SELECT 1 FROM file_events f WHERE f.process_id = processes.id)",
        [cutoff],
    )?;
    if total > 0 {
        conn.execute(
            "DELETE FROM paths WHERE NOT EXISTS (SELECT 1 FROM file_events f WHERE f.path_id = paths.id)
               AND NOT EXISTS (SELECT 1 FROM file_events f WHERE f.new_path_id = paths.id)",
            [],
        )?;
    }
    conn.execute("DELETE FROM drop_stats WHERE observed_at < ?1", [cutoff])?;
    conn.execute(
        "DELETE FROM sessions WHERE ended_at < ?1
           AND NOT EXISTS (SELECT 1 FROM file_events f WHERE f.session_id = sessions.id)
           AND NOT EXISTS (SELECT 1 FROM drop_stats d WHERE d.session_id = sessions.id)",
        [cutoff],
    )?;
    if total > 0 {
        // 1 回の step で 1 ページずつ返すので、行がなくなるまで回す (execute_batch だと途中で止まる)
        let mut stmt = conn.prepare("PRAGMA incremental_vacuum")?;
        let mut rows = stmt.query([])?;
        while rows.next()?.is_some() {}
        crate::log!("fileops: retention removed {total} rows older than {days} days");
    }
    Ok(total)
}

/// `--show-files N`: 直近 N 件を表示する
pub fn show_recent(path: &Path, n: u32) -> rusqlite::Result<()> {
    let conn = Connection::open_with_flags(path, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)?;
    let (events, procs): (i64, i64) = conn.query_row(
        "SELECT (SELECT count(*) FROM file_events), (SELECT count(*) FROM processes)",
        [],
        |r| Ok((r.get(0)?, r.get(1)?)),
    )?;
    println!("{}: file_events={events} processes={procs}", path.display());
    let mut stmt = conn.prepare(
        "SELECT time_utc, op, pid, process, path, new_path, create_result || CASE WHEN delete_on_close THEN ' delete-on-close' ELSE '' END, write_count, write_bytes
         FROM file_ops ORDER BY id DESC LIMIT ?1",
    )?;
    type Row = (
        String,
        String,
        i64,
        Option<String>,
        String,
        Option<String>,
        Option<String>,
        Option<i64>,
        Option<i64>,
    );
    let rows = stmt.query_map([n], |r| {
        Ok((
            r.get(0)?,
            r.get(1)?,
            r.get(2)?,
            r.get(3)?,
            r.get(4)?,
            r.get(5)?,
            r.get(6)?,
            r.get(7)?,
            r.get(8)?,
        ))
    })?;
    let mut list: Vec<Row> = rows.collect::<Result<_, _>>()?;
    list.reverse();
    for (time, op, pid, process, path, new_path, result, count, bytes) in list {
        let exe = process
            .as_deref()
            .and_then(|p| p.rsplit('\\').next())
            .unwrap_or("?");
        let detail = match op.as_str() {
            "create" => result.unwrap_or_default(),
            "write" => format!("{}x {}B", count.unwrap_or(0), bytes.unwrap_or(0)),
            "rename" => format!("-> {}", new_path.unwrap_or_default()),
            _ => String::new(),
        };
        println!("{time} {op:<6} pid={pid:<6} {exe:<20} {path} {detail}");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn proc_table_picks_process_by_time() {
        let mut t = ProcTable::default();
        t.start(100, 10, "a.exe".into());
        t.exit(100, 20);
        t.start(100, 30, "b.exe".into());
        assert_eq!(t.lookup(100, 15).image.as_deref(), Some("a.exe"));
        assert_eq!(t.lookup(100, 25).image.as_deref(), Some("a.exe")); // 終了直後の遅れて届いた分
        assert_eq!(t.lookup(100, 35).image.as_deref(), Some("b.exe"));
        // 終了から猶予期間を過ぎた古いほうだけ消える
        t.prune(30 + EXITED_GRACE);
        assert_eq!(t.map[&100].len(), 1);
        assert_eq!(t.lookup(100, 40).image.as_deref(), Some("b.exe"));
    }

    /// 書き込み速度の計測 (cargo test --release -- --ignored --nocapture bench_flush)
    #[test]
    #[ignore]
    fn bench_flush() {
        let dir = std::env::temp_dir().join(format!("proclog-filedb-bench-{}", std::process::id()));
        let path = dir.join("fileops.db");
        let _ = std::fs::remove_dir_all(&dir);
        let mut conn = open(&path).unwrap();
        conn.execute(
            "INSERT INTO sessions (id, started_at, started_at_utc, protocol_version) VALUES (1, 0, '', 3)",
            [],
        )
        .unwrap();
        let mut procs = ProcTable::default();
        let mut paths = PathStore::default();
        let base = filetime_now();
        let total = 200_000u32;
        let t = Instant::now();
        let mut batch = Vec::with_capacity(BATCH_MAX);
        for i in 0..total {
            // robocopy 風: ファイルごとに create ×4 + write ×1、パスはファイルごとに違う
            let file = i / 5;
            batch.push(Msg::File(FileRecord {
                op: if i % 5 == 4 { 2 } else { 1 },
                pid: 1000 + (i % 8),
                status: 0,
                flags: 0,
                timestamp: base + i as i64,
                desired_access: 0x0012_019F,
                create_options: 0x0100_0060,
                create_result: 1,
                write_count: 1,
                write_bytes: 4096,
                path: format!(
                    r"\Device\HarddiskVolume2\Windows\WinSxS\Manifests\amd64_microsoft-windows-component-{file:06}_31bf3856ad364e35_10.0.19041.1_none_{file:016x}.manifest"
                ),
                new_path: None,
            }));
            if batch.len() == BATCH_MAX {
                flush(&mut conn, 1, &mut procs, &mut paths, &batch).unwrap();
                batch.clear();
            }
        }
        let secs = t.elapsed().as_secs_f64();
        drop(conn);
        let size: u64 = std::fs::read_dir(&dir)
            .unwrap()
            .map(|e| e.unwrap().metadata().unwrap().len())
            .sum();
        println!(
            "{total} rows in {secs:.2}s = {:.0} rows/s, {:.0} bytes/row",
            total as f64 / secs,
            size as f64 / total as f64
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn writes_and_links_processes() {
        let dir = std::env::temp_dir().join(format!("proclog-filedb-test-{}", std::process::id()));
        let path = dir.join("fileops.db");
        let _ = std::fs::remove_dir_all(&dir);
        let mut conn = open(&path).unwrap();
        conn.execute(
            "INSERT INTO sessions (id, started_at, started_at_utc, protocol_version) VALUES (1, 0, '', 3)",
            [],
        )
        .unwrap();
        let mut procs = ProcTable::default();
        let mut paths = PathStore::default();
        let rec = |op, pid, ts, path: &str| {
            Msg::File(FileRecord {
                op,
                pid,
                status: 0,
                flags: 0,
                timestamp: ts,
                desired_access: 0,
                create_options: 0,
                create_result: 2,
                write_count: 1,
                write_bytes: 5,
                path: path.into(),
                new_path: None,
            })
        };
        let batch = vec![
            Msg::ProcessStart { pid: 7, time: 100, image: "x.exe".into() },
            rec(1, 7, 110, r"\Device\Nowhere\a.txt"),
            rec(2, 7, 120, r"\Device\Mup\srv\share\b.txt"),
        ];
        assert_eq!(flush(&mut conn, 1, &mut procs, &mut paths, &batch).unwrap(), 2);
        let (n, img, last): (i64, String, i64) = conn
            .query_row(
                "SELECT count(*), max(p.image_path), max(p.last_seen)
                 FROM file_events f JOIN processes p ON p.id = f.process_id",
                [],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .unwrap();
        assert_eq!((n, img.as_str(), last), (2, "x.exe", 120));
        // パスは NT 形式のまま保存し、DOS 形式はビューで volumes から作る
        record_volumes(&conn).unwrap();
        conn.execute(
            r"INSERT INTO volumes (device, dos, updated_at) VALUES ('\Device\TestVol1', 'T:', 0)",
            [],
        )
        .unwrap();
        let row = |op: &str| -> (String, Option<String>) {
            conn.query_row("SELECT path, dos_path FROM file_ops WHERE op = ?1", [op], |r| {
                Ok((r.get(0)?, r.get(1)?))
            })
            .unwrap()
        };
        assert_eq!(
            row("write"),
            (r"\Device\Mup\srv\share\b.txt".into(), Some(r"\\srv\share\b.txt".into()))
        );
        // 対応が無いボリュームは dos_path が NULL
        assert_eq!(row("create"), (r"\Device\Nowhere\a.txt".into(), None));
        conn.execute(r"UPDATE paths SET path = '\Device\TestVol1\x\a.txt' WHERE path LIKE '%Nowhere%'", [])
            .unwrap();
        assert_eq!(row("create").1.as_deref(), Some(r"T:\x\a.txt"));
        // 名前が前方一致するだけの別ボリューム (TestVol10) は対応させない
        conn.execute(r"UPDATE paths SET path = '\Device\TestVol10\a.txt' WHERE path LIKE '%TestVol1\x%'", [])
            .unwrap();
        assert_eq!(row("create").1, None);

        // timestamp 110/120 は 1601 年なので保持期間 7 日で全部消え、参照のなくなったプロセスも消える
        assert_eq!(apply_retention(&conn, 7).unwrap(), 2);
        let left: i64 = conn
            .query_row("SELECT (SELECT count(*) FROM file_events) + (SELECT count(*) FROM processes) + (SELECT count(*) FROM paths)", [], |r| r.get(0))
            .unwrap();
        assert_eq!(left, 0);
        let free: i64 = conn.pragma_query_value(None, "freelist_count", |r| r.get(0)).unwrap();
        assert_eq!(free, 0, "incremental_vacuum should return all free pages");
        drop(conn);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
