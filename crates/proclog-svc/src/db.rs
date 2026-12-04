//! SQLite への保存。別スレッドで 100 件または 1 秒ごとにまとめて INSERT する (WAL)。
//! EXIT 行は同じ PID の直近の CREATE 行に `start_id` で紐付ける。

use std::{
    collections::HashMap,
    path::{Path, PathBuf},
    sync::mpsc::{Receiver, RecvTimeoutError, Sender, channel},
    thread::JoinHandle,
    time::{Duration, Instant},
};

use proclog_common::{EventKind, ProcessEvent, TOKEN_ELEVATED, TOKEN_INFO_VALID};
use rusqlite::{Connection, OptionalExtension, params, types::Value};

use crate::{
    chain,
    device::{filetime_now, format_filetime},
    enrich::{HashCache, SidCache},
};

const BATCH_MAX: usize = 100;
const BATCH_INTERVAL: Duration = Duration::from_secs(1);
const HEAD_LOG_INTERVAL: Duration = Duration::from_secs(3600);

/// 1: 初版 / 2: user_sid, user_name, integrity, elevated, win_session, sha256 を追加 / 3: chain_hash を追加
pub const SCHEMA_VERSION: i64 = 3;

/// v1 → v2 で追加した列
const V2_COLUMNS: &[&str] = &[
    "user_sid TEXT",
    "user_name TEXT",
    "integrity INTEGER",
    "elevated INTEGER",
    "win_session INTEGER",
    "sha256 TEXT",
];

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
    start_id         INTEGER REFERENCES process_events(id), -- exit → 対応する create
    -- v2 (create のみ)
    user_sid         TEXT,                -- 'S-1-5-21-...'
    user_name        TEXT,                -- 'DOMAIN\user' (解決できなければ NULL)
    integrity        INTEGER,             -- 整合性レベル RID (0x2000 = Medium など)
    elevated         INTEGER,             -- 1 = 管理者として昇格済み
    win_session      INTEGER,             -- Windows セッション ID
    sha256           TEXT,                -- 実行ファイルのハッシュ (取得できなければ NULL)
    -- v3
    chain_hash       BLOB                 -- 改ざん検出用 (chain.rs)。v3 より前の行は NULL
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
"#;

/// ビューはスキーマ更新のたびに作り直す
const VIEWS: &str = r#"
DROP VIEW IF EXISTS processes;
-- 1 プロセス = 1 行 (終了していなければ end_* は NULL)
CREATE VIEW processes AS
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
    c.user_name        AS user_name,
    c.user_sid         AS user_sid,
    CASE WHEN c.integrity IS NULL THEN NULL
         WHEN c.integrity < 4096  THEN 'Untrusted'
         WHEN c.integrity < 8192  THEN 'Low'
         WHEN c.integrity < 8448  THEN 'Medium'
         WHEN c.integrity < 12288 THEN 'Medium+'
         WHEN c.integrity < 16384 THEN 'High'
         WHEN c.integrity < 20480 THEN 'System'
         ELSE 'Protected' END AS integrity,
    c.elevated         AS elevated,
    c.win_session      AS win_session,
    c.image_path       AS image_path,
    c.command_line     AS command_line,
    c.sha256           AS sha256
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
    token_flags: u32,
    integrity_rid: u32,
    win_session_id: u32,
    user_sid: Vec<u8>,
}

impl From<&ProcessEvent> for Record {
    fn from(ev: &ProcessEvent) -> Self {
        Self {
            token_flags: ev.token_flags,
            integrity_rid: ev.integrity_rid,
            win_session_id: ev.win_session_id,
            user_sid: ev.user_sid().to_vec(),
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
    pub hashes_computed: u64,
    pub hash_cache_hits: u64,
    pub hash_failed: u64,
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
    migrate(&conn)?;
    Ok(conn)
}

/// 新規 DB は最新スキーマで作り、古い DB には足りない列を追加する
fn migrate(conn: &Connection) -> rusqlite::Result<()> {
    let version: i64 = conn.pragma_query_value(None, "user_version", |r| r.get(0))?;
    if version > SCHEMA_VERSION {
        return Err(rusqlite::Error::InvalidParameterName(format!(
            "database schema v{version} is newer than this app (v{SCHEMA_VERSION})"
        )));
    }
    conn.execute_batch("BEGIN")?;
    let result = (|| {
        // 既存テーブルには何もしない (列の追加は下で行う)
        conn.execute_batch(SCHEMA)?;
        if version == 1 {
            for col in V2_COLUMNS {
                conn.execute_batch(&format!("ALTER TABLE process_events ADD COLUMN {col}"))?;
            }
        }
        if (1..3).contains(&version) {
            conn.execute_batch("ALTER TABLE process_events ADD COLUMN chain_hash BLOB")?;
        }
        crate::chain::load(conn, "process_events")?;
        conn.execute_batch(VIEWS)?;
        conn.pragma_update(None, "user_version", SCHEMA_VERSION)
    })();
    match result {
        Ok(()) => conn.execute_batch("COMMIT"),
        Err(e) => {
            let _ = conn.execute_batch("ROLLBACK");
            Err(e)
        }
    }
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
    let mut enricher = Enricher::default();
    let mut batch: Vec<Msg> = Vec::with_capacity(BATCH_MAX);
    let mut deadline: Option<Instant> = None;
    let mut chain_prev = chain::load(&conn, "process_events")?;
    let mut last_dropped = 0u64;
    let mut next_head_log = Instant::now() + HEAD_LOG_INTERVAL;

    loop {
        // 1 時間ごとにチェーンの先頭をログに残す (末尾を消された時の照合用)
        if Instant::now() >= next_head_log {
            chain::log_head(&conn, "process_events", "process", &chain_prev);
            next_head_log = Instant::now() + HEAD_LOG_INTERVAL;
        }
        let msg = match deadline {
            Some(d) => rx.recv_timeout(d.saturating_duration_since(Instant::now())),
            None => rx.recv_timeout(HEAD_LOG_INTERVAL),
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
            match flush(
                &mut conn,
                session_id,
                &mut live,
                &mut enricher,
                &batch,
                &mut chain_prev,
            ) {
                Ok(n) => {
                    stats.inserted += n;
                    stats.batches += 1;
                }
                // DB エラーでも受信は止めない (このバッチは失われる)
                // (サービスにはコンソールが無いので eprintln ではなくログへ)
                Err(e) => {
                    crate::log!("process: batch of {} failed: {e}", batch.len());
                    // ロールバックで消えた CREATE 行の id を start_id に使わないように
                    live.clear();
                }
            }
            batch.clear();
            deadline = None;
        }
        if closed {
            break;
        }
    }

    chain::log_head(&conn, "process_events", "process", &chain_prev);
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
    stats.hashes_computed = enricher.hashes.computed;
    stats.hash_cache_hits = enricher.hashes.hits;
    stats.hash_failed = enricher.hashes.failed;
    Ok(stats)
}

/// 書き込みスレッドが持つキャッシュ
#[derive(Default)]
struct Enricher {
    sids: SidCache,
    hashes: HashCache,
}

/// CREATE イベントに付け足す情報
struct Extra {
    user_sid: Option<String>,
    user_name: Option<String>,
    sha256: Option<String>,
}

impl Enricher {
    fn extra(&mut self, r: &Record) -> Extra {
        let (user_sid, user_name) = if r.token_flags & TOKEN_INFO_VALID != 0 {
            match self.sids.resolve(&r.user_sid) {
                Some((s, n)) => (Some(s), n),
                None => (None, None),
            }
        } else {
            (None, None)
        };
        Extra {
            user_sid,
            user_name,
            sha256: self.hashes.sha256(&r.image_path),
        }
    }
}

fn flush(
    conn: &mut Connection,
    session_id: i64,
    live: &mut HashMap<u32, i64>,
    enricher: &mut Enricher,
    batch: &[Msg],
    chain: &mut chain::Hash,
) -> rusqlite::Result<u64> {
    // ハッシュ計算などはトランザクションの外で済ませておく
    let extras: Vec<Option<Extra>> = batch
        .iter()
        .map(|m| match m {
            Msg::Event(r) if r.kind == EventKind::Create as u32 => Some(enricher.extra(r)),
            _ => None,
        })
        .collect();

    let tx = conn.transaction()?;
    let mut inserted = 0;
    let mut prev = *chain;
    {
        let mut insert = tx.prepare_cached(
            "INSERT INTO process_events
               (kind, timestamp, time_utc, pid, parent_pid, creator_pid, creator_tid,
                creation_status, image_path, command_line, truncated, exit_status,
                user_sid, user_name, integrity, elevated, win_session, sha256,
                session_id, start_id, chain_hash)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14,
                     ?15, ?16, ?17, ?18, ?19, ?20, ?21)",
        )?;
        let mut drop_stmt = tx.prepare_cached(
            "INSERT INTO drop_stats (session_id, observed_at, dropped_total) VALUES (?1, ?2, ?3)",
        )?;

        for (msg, extra) in batch.iter().zip(&extras) {
            match msg {
                Msg::Event(r) => {
                    let is_create = r.kind == EventKind::Create as u32;
                    let start_id = if is_create { None } else { live.remove(&r.pid) };
                    let mut values = canonical(r, extra.as_ref());
                    let hash = chain::link(&prev, &values);
                    values.push(Value::Integer(session_id));
                    values.push(start_id.map_or(Value::Null, Value::Integer));
                    values.push(Value::Blob(hash.to_vec()));
                    insert.execute(rusqlite::params_from_iter(values))?;
                    prev = hash;
                    if is_create {
                        // PID 再利用に備えて上書き
                        live.insert(r.pid, tx.last_insert_rowid());
                    }
                    inserted += 1;
                }
                Msg::Dropped(total) => {
                    drop_stmt.execute(params![session_id, filetime_now(), *total as i64])?;
                }
            }
        }
    }
    tx.commit()?;
    *chain = prev;
    Ok(inserted)
}

/// ハッシュチェーンに入れる値の並び。`VERIFY_SELECT` の 3 列目以降と同じ順・同じ型にすること。
fn canonical(r: &Record, x: Option<&Extra>) -> Vec<Value> {
    let int = |v: i64| Value::Integer(v);
    let opt_int = |v: Option<i64>| v.map_or(Value::Null, Value::Integer);
    let opt_text = |v: Option<&String>| v.map_or(Value::Null, |s| Value::Text(s.clone()));
    let create = r.kind == EventKind::Create as u32;
    let token_valid = create && r.token_flags & TOKEN_INFO_VALID != 0;
    let c = |v: i64| {
        if create {
            Value::Integer(v)
        } else {
            Value::Null
        }
    };
    vec![
        int(r.kind as i64),
        int(r.timestamp),
        Value::Text(format_filetime(r.timestamp)),
        int(r.pid as i64),
        c(r.parent_pid as i64),
        c(r.creator_pid as i64),
        c(r.creator_tid as i64),
        c(r.creation_status as i64),
        if create {
            Value::Text(r.image_path.clone())
        } else {
            Value::Null
        },
        if create {
            Value::Text(r.command_line.clone())
        } else {
            Value::Null
        },
        int(if create { r.truncated as i64 } else { 0 }),
        if create {
            Value::Null
        } else {
            int(r.exit_status as i64)
        },
        opt_text(x.and_then(|x| x.user_sid.as_ref())),
        opt_text(x.and_then(|x| x.user_name.as_ref())),
        opt_int(token_valid.then_some(r.integrity_rid as i64)),
        opt_int(token_valid.then_some((r.token_flags & TOKEN_ELEVATED != 0) as i64)),
        opt_int(token_valid.then_some(r.win_session_id as i64)),
        opt_text(x.and_then(|x| x.sha256.as_ref())),
    ]
}

/// 検証用: `SELECT id, chain_hash, <canonical と同じ列>` (chain::verify に渡す)
pub const VERIFY_SELECT: &str = "SELECT id, chain_hash, kind, timestamp, time_utc, pid, parent_pid,
    creator_pid, creator_tid, creation_status, image_path, command_line, truncated, exit_status,
    user_sid, user_name, integrity, elevated, win_session, sha256
    FROM process_events WHERE id > ?1 ORDER BY id";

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

    struct Row {
        start: String,
        pid: i64,
        ppid: Option<i64>,
        dur: Option<i64>,
        exit: Option<i64>,
        user: Option<String>,
        integrity: Option<String>,
        elevated: Option<i64>,
        session: Option<i64>,
        image: Option<String>,
        cmd: Option<String>,
        sha256: Option<String>,
    }
    let mut stmt = conn.prepare(
        "SELECT start_utc, pid, parent_pid, duration_ms, exit_status,
                coalesce(user_name, user_sid), integrity, elevated, win_session,
                image_path, command_line, sha256
         FROM processes ORDER BY id DESC LIMIT ?1",
    )?;
    let rows = stmt.query_map([n], |r| {
        Ok(Row {
            start: r.get(0)?,
            pid: r.get(1)?,
            ppid: r.get(2)?,
            dur: r.get(3)?,
            exit: r.get(4)?,
            user: r.get(5)?,
            integrity: r.get(6)?,
            elevated: r.get(7)?,
            session: r.get(8)?,
            image: r.get(9)?,
            cmd: r.get(10)?,
            sha256: r.get(11)?,
        })
    })?;
    let mut list: Vec<Row> = rows.collect::<Result<_, _>>()?;
    list.reverse();
    let indent = " ".repeat(25);
    for r in list {
        let dur = r
            .dur
            .map(|d| format!("{d}ms"))
            .unwrap_or_else(|| "running".into());
        let exit = r
            .exit
            .map(|e| format!("0x{:08X}", e as u32))
            .unwrap_or_else(|| "-".into());
        println!(
            "{} pid={:<6} ppid={:<6} {dur:>9} exit={exit} {}",
            r.start,
            r.pid,
            r.ppid.unwrap_or(0),
            r.image.unwrap_or_default()
        );
        println!(
            "{indent}user={} integrity={}{} session={}",
            r.user.as_deref().unwrap_or("?"),
            r.integrity.as_deref().unwrap_or("?"),
            if r.elevated == Some(1) {
                " (elevated)"
            } else {
                ""
            },
            r.session
                .map(|s| s.to_string())
                .unwrap_or_else(|| "?".into()),
        );
        if let Some(cmd) = r.cmd.filter(|c| !c.is_empty()) {
            println!("{indent}cmd={cmd}");
        }
        println!("{indent}sha256={}", r.sha256.as_deref().unwrap_or("-"));
    }
    Ok(())
}
