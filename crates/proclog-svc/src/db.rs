//! SQLite への保存
//!
//! - WAL + synchronous=NORMAL
//! - 受信スレッドとは別の書き込みスレッドで、100 件または 1 秒ごとに 1 トランザクションで INSERT
//! - EXIT イベントは同じ PID の直近の CREATE 行に `start_id` で紐付ける (このプロセスが見た範囲のみ)

use std::{
    collections::HashMap,
    path::{Path, PathBuf},
    sync::mpsc::{Receiver, RecvTimeoutError, Sender, channel},
    thread::JoinHandle,
    time::{Duration, Instant},
};

use proclog_common::{EventKind, ProcessEvent};
use rusqlite::{Connection, OptionalExtension, params};

use crate::device::{filetime_now, format_filetime};

const BATCH_MAX: usize = 100;
const BATCH_INTERVAL: Duration = Duration::from_secs(1);

pub const SCHEMA_VERSION: i64 = 1;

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
    dropped_total     INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS process_events (
    id               INTEGER PRIMARY KEY,
    session_id       INTEGER NOT NULL REFERENCES sessions(id),
    kind             INTEGER NOT NULL,    -- 1 = create, 2 = exit
    timestamp        INTEGER NOT NULL,    -- FILETIME (UTC, 100ns), カーネルで取得
    time_utc         TEXT    NOT NULL,    -- 人間向け 'YYYY-MM-DD HH:MM:SS.mmmZ'
    pid              INTEGER NOT NULL,
    parent_pid       INTEGER,             -- create のみ
    creator_pid      INTEGER,             -- create のみ
    creator_tid      INTEGER,             -- create のみ
    creation_status  INTEGER,             -- create のみ (NTSTATUS)
    image_path       TEXT,                -- create のみ (NT パス)
    command_line     TEXT,                -- create のみ
    truncated        INTEGER NOT NULL DEFAULT 0, -- bit0 = image, bit1 = cmdline
    exit_status      INTEGER,             -- exit のみ
    start_id         INTEGER REFERENCES process_events(id) -- exit → 対応する create
);
CREATE INDEX IF NOT EXISTS idx_pe_time ON process_events(timestamp);
CREATE INDEX IF NOT EXISTS idx_pe_pid  ON process_events(pid, timestamp);
CREATE INDEX IF NOT EXISTS idx_pe_start ON process_events(start_id);

CREATE TABLE IF NOT EXISTS drop_stats (
    id             INTEGER PRIMARY KEY,
    session_id     INTEGER NOT NULL REFERENCES sessions(id),
    observed_at    INTEGER NOT NULL,
    dropped_total  INTEGER NOT NULL      -- ドライバ起動以降の累計
);

-- 1 プロセス = 1 行 (終了していなければ end_* は NULL)
CREATE VIEW IF NOT EXISTS processes AS
SELECT
    c.id               AS id,
    c.session_id       AS session_id,
    c.pid              AS pid,
    c.parent_pid       AS parent_pid,
    c.creator_pid      AS creator_pid,
    c.time_utc         AS start_utc,
    e.time_utc         AS end_utc,
    CASE WHEN e.id IS NULL THEN NULL
         ELSE (e.timestamp - c.timestamp) / 10000 END AS duration_ms,
    e.exit_status      AS exit_status,
    c.image_path       AS image_path,
    c.command_line     AS command_line
FROM process_events c
LEFT JOIN process_events e ON e.kind = 2 AND e.start_id = c.id
WHERE c.kind = 1;
"#;

/// DB に書く 1 イベント (`ProcessEvent` から文字列を取り出したもの)
pub struct Record {
    kind: u32,
    timestamp: i64,
    pid: u32,
    parent_pid: u32,
    creator_pid: u32,
    creator_tid: u32,
    creation_status: i32,
    exit_status: i32,
    truncated: u32,
    image_path: String,
    command_line: String,
}

impl From<&ProcessEvent> for Record {
    fn from(ev: &ProcessEvent) -> Self {
        Self {
            kind: ev.kind,
            timestamp: ev.timestamp,
            pid: ev.pid,
            parent_pid: ev.parent_pid,
            creator_pid: ev.creator_pid,
            creator_tid: ev.creator_tid,
            creation_status: ev.creation_status,
            exit_status: ev.exit_status,
            truncated: ev.truncated,
            image_path: String::from_utf16_lossy(ev.image_path()),
            command_line: String::from_utf16_lossy(ev.command_line()),
        }
    }
}

enum Msg {
    Event(Record),
    Dropped(u64),
}

/// 書き込みスレッドへのハンドル。drop / `finish` でキューを流し切ってセッションを閉じる。
pub struct DbWriter {
    tx: Option<Sender<Msg>>,
    thread: Option<JoinHandle<rusqlite::Result<WriterStats>>>,
}

#[derive(Debug, Default)]
pub struct WriterStats {
    pub session_id: i64,
    pub inserted: u64,
    pub batches: u64,
}

impl DbWriter {
    /// DB を開いてスキーマを作り、セッション行を追加して書き込みスレッドを起動する
    pub fn start(path: &Path) -> rusqlite::Result<Self> {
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

        let (tx, rx) = channel();
        let thread = std::thread::Builder::new()
            .name("db-writer".into())
            .spawn(move || writer_loop(conn, session_id, rx))
            .expect("spawn db-writer");
        Ok(Self {
            tx: Some(tx),
            thread: Some(thread),
        })
    }

    pub fn push(&self, ev: &ProcessEvent) {
        if let Some(tx) = &self.tx {
            let _ = tx.send(Msg::Event(Record::from(ev)));
        }
    }

    pub fn dropped(&self, total: u64) {
        if let Some(tx) = &self.tx {
            let _ = tx.send(Msg::Dropped(total));
        }
    }

    /// 残りを書き出してセッションを閉じる
    pub fn finish(mut self) -> rusqlite::Result<WriterStats> {
        self.tx.take(); // チャネルを閉じる → writer_loop が終了処理
        self.thread
            .take()
            .expect("thread")
            .join()
            .expect("db-writer panicked")
    }
}

impl Drop for DbWriter {
    fn drop(&mut self) {
        self.tx.take();
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

pub fn open(path: &Path) -> rusqlite::Result<Connection> {
    if let Some(dir) = path.parent() {
        let _ = std::fs::create_dir_all(dir);
    }
    let conn = Connection::open(path)?;
    conn.pragma_update(None, "journal_mode", "WAL")?;
    conn.pragma_update(None, "synchronous", "NORMAL")?;
    conn.pragma_update(None, "foreign_keys", "ON")?;
    conn.busy_timeout(Duration::from_secs(5))?;
    conn.execute_batch(SCHEMA)?;
    conn.pragma_update(None, "user_version", SCHEMA_VERSION)?;
    Ok(conn)
}

fn writer_loop(
    mut conn: Connection,
    session_id: i64,
    rx: Receiver<Msg>,
) -> rusqlite::Result<WriterStats> {
    let mut stats = WriterStats {
        session_id,
        ..Default::default()
    };
    // PID → 実行中プロセスの CREATE 行 id
    let mut live: HashMap<u32, i64> = HashMap::new();
    let mut batch: Vec<Msg> = Vec::with_capacity(BATCH_MAX);
    let mut deadline: Option<Instant> = None;
    let mut last_dropped = 0u64;

    loop {
        let msg = match deadline {
            Some(d) => rx.recv_timeout(d.saturating_duration_since(Instant::now())),
            None => rx.recv().map_err(|_| RecvTimeoutError::Disconnected),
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
            match flush(&mut conn, session_id, &mut live, &batch) {
                Ok(n) => {
                    stats.inserted += n;
                    stats.batches += 1;
                }
                // DB エラーでも受信は止めない (このバッチは失われる)
                Err(e) => eprintln!("db: batch of {} failed: {e}", batch.len()),
            }
            batch.clear();
            deadline = None;
        }
        if closed {
            break;
        }
    }

    let now = filetime_now();
    conn.execute(
        "UPDATE sessions SET ended_at = ?1, ended_at_utc = ?2, events_received = ?3, dropped_total = ?4
         WHERE id = ?5",
        params![
            now,
            format_filetime(now),
            stats.inserted as i64,
            last_dropped as i64,
            session_id
        ],
    )?;
    Ok(stats)
}

fn flush(
    conn: &mut Connection,
    session_id: i64,
    live: &mut HashMap<u32, i64>,
    batch: &[Msg],
) -> rusqlite::Result<u64> {
    let tx = conn.transaction()?;
    let mut inserted = 0;
    {
        let mut insert = tx.prepare_cached(
            "INSERT INTO process_events
               (session_id, kind, timestamp, time_utc, pid, parent_pid, creator_pid, creator_tid,
                creation_status, image_path, command_line, truncated, exit_status, start_id)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14)",
        )?;
        let mut drop_stmt = tx.prepare_cached(
            "INSERT INTO drop_stats (session_id, observed_at, dropped_total) VALUES (?1, ?2, ?3)",
        )?;

        for msg in batch {
            match msg {
                Msg::Event(r) if r.kind == EventKind::Create as u32 => {
                    insert.execute(params![
                        session_id,
                        r.kind,
                        r.timestamp,
                        format_filetime(r.timestamp),
                        r.pid,
                        r.parent_pid,
                        r.creator_pid,
                        r.creator_tid,
                        r.creation_status,
                        r.image_path,
                        r.command_line,
                        r.truncated,
                        None::<i32>,
                        None::<i64>,
                    ])?;
                    // PID 再利用に備えて上書き
                    live.insert(r.pid, tx.last_insert_rowid());
                    inserted += 1;
                }
                Msg::Event(r) => {
                    let start_id = live.remove(&r.pid);
                    insert.execute(params![
                        session_id,
                        r.kind,
                        r.timestamp,
                        format_filetime(r.timestamp),
                        r.pid,
                        None::<u32>,
                        None::<u32>,
                        None::<u32>,
                        None::<i32>,
                        None::<String>,
                        None::<String>,
                        0,
                        r.exit_status,
                        start_id,
                    ])?;
                    inserted += 1;
                }
                Msg::Dropped(total) => {
                    drop_stmt.execute(params![session_id, filetime_now(), *total as i64])?;
                }
            }
        }
    }
    tx.commit()?;
    Ok(inserted)
}

/// `--show N`: 直近 N プロセスを表示する
pub fn show_recent(path: &PathBuf, n: u32) -> rusqlite::Result<()> {
    let conn = Connection::open_with_flags(path, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)?;
    let sessions: i64 = conn.query_row("SELECT count(*) FROM sessions", [], |r| r.get(0))?;
    let events: i64 = conn.query_row("SELECT count(*) FROM process_events", [], |r| r.get(0))?;
    let dropped: Option<i64> = conn
        .query_row(
            "SELECT dropped_total FROM drop_stats ORDER BY id DESC LIMIT 1",
            [],
            |r| r.get(0),
        )
        .optional()?;
    println!(
        "{}: sessions={sessions} events={events} last_dropped_total={}",
        path.display(),
        dropped.unwrap_or(0)
    );

    let mut stmt = conn.prepare(
        "SELECT start_utc, pid, parent_pid, duration_ms, exit_status, image_path, command_line
         FROM processes ORDER BY id DESC LIMIT ?1",
    )?;
    let rows = stmt.query_map([n], |r| {
        Ok((
            r.get::<_, String>(0)?,
            r.get::<_, i64>(1)?,
            r.get::<_, Option<i64>>(2)?,
            r.get::<_, Option<i64>>(3)?,
            r.get::<_, Option<i64>>(4)?,
            r.get::<_, Option<String>>(5)?,
            r.get::<_, Option<String>>(6)?,
        ))
    })?;
    let mut list: Vec<_> = rows.collect::<Result<_, _>>()?;
    list.reverse();
    for (start, pid, ppid, dur, exit, image, cmd) in list {
        let dur = dur.map(|d| format!("{d}ms")).unwrap_or_else(|| "running".into());
        let exit = exit
            .map(|e| format!("0x{:08X}", e as u32))
            .unwrap_or_else(|| "-".into());
        println!(
            "{start} pid={pid:<6} ppid={:<6} {dur:>9} exit={exit} {}",
            ppid.unwrap_or(0),
            image.unwrap_or_default()
        );
        if let Some(cmd) = cmd.filter(|c| !c.is_empty()) {
            println!("{:>27} {cmd}", "");
        }
    }
    Ok(())
}
