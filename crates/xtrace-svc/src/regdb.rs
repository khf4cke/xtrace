//! レジストリ操作の保存先 (registry.db)。fileops.db と同じく別ファイル・別スレッド。
//! キーパスは NT 形式 (`\REGISTRY\MACHINE\...`) のまま `keys` に 1 回だけ保存して id で参照する。
//! 値のデータは生のバイト列 (BLOB) と、文字列・数値に直せる型は `value` 列にも入れる。

use std::{
    collections::HashMap,
    path::Path,
    sync::mpsc::{Receiver, RecvTimeoutError, SyncSender, TrySendError, channel, sync_channel},
    thread::JoinHandle,
    time::{Duration, Instant},
};

use rusqlite::{Connection, params, types::Value};
use windows_sys::Win32::System::Threading::{
    GetCurrentThread, SetThreadPriority, THREAD_PRIORITY_ABOVE_NORMAL,
};
use xtrace_common::{
    EventKind, ProcessEvent, REG_FLAG_DATA_TRUNCATED, REG_FLAG_HAS_OLD, REG_FLAG_OLD_TRUNCATED,
    REG_FLAG_UNREADABLE, RegOp,
};

use crate::{
    device::{RegRecord, filetime_now, format_filetime},
    filedb::{Checkpointer, FILETIME_DAY, ProcTable, checkpoint_loop, open_configured},
    regval,
};

const BATCH_MAX: usize = 1000;
const BATCH_INTERVAL: Duration = Duration::from_secs(1);
/// 書き込みが追いつかない時に溜めておく最大件数 (超えた分は捨てて数える)
const QUEUE_MAX: usize = 50_000;
/// 溜めておくデータの合計バイト数の上限 (大きい値が続いた時にメモリを使い過ぎないため)
const QUEUE_DATA_MAX: usize = 64 << 20;
const RETENTION_CHECK: Duration = Duration::from_secs(3600);
const DELETE_CHUNK: i64 = 20_000;
const KEY_CACHE_MAX: usize = 50_000;

/// 1: 最初の版
/// 2: 変更前の値 (old_*)、キー名変更の新しいキー (new_key_id)、chain_hash を追加
pub const SCHEMA_VERSION: i64 = 2;

/// v1 → v2 で足す列
const V2_COLUMNS: &[&str] = &[
    "new_key_id INTEGER REFERENCES keys(id)",
    "old_value_type INTEGER",
    "old_data BLOB",
    "old_data_size INTEGER",
    "old_value TEXT",
    "chain_hash BLOB",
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
    dropped_total     INTEGER NOT NULL DEFAULT 0, -- ドライバ側で捨てた累計
    app_dropped       INTEGER NOT NULL DEFAULT 0  -- 書き込みが追いつかずアプリ側で捨てた数
);

-- レジストリを操作したプロセス。pid + start_time で一意 (process.db の process_events と結合できる)
CREATE TABLE IF NOT EXISTS processes (
    id          INTEGER PRIMARY KEY,
    pid         INTEGER NOT NULL,
    start_time  INTEGER NOT NULL,   -- source=1: process.db の create.timestamp と同じ値
    start_utc   TEXT    NOT NULL,
    image_path  TEXT,               -- NT パス
    source      INTEGER NOT NULL,   -- 1 = ドライバの起動通知, 2 = 起動済みプロセスを照会, 0 = 不明
    last_seen   INTEGER NOT NULL,
    UNIQUE (pid, start_time)
);

-- キーは 1 回だけ保存して id で参照する
CREATE TABLE IF NOT EXISTS keys (
    id    INTEGER PRIMARY KEY,
    path  TEXT NOT NULL UNIQUE      -- NT パス (\REGISTRY\MACHINE\SOFTWARE\... / \REGISTRY\USER\<SID>\...)
);

CREATE TABLE IF NOT EXISTS reg_events (
    id          INTEGER PRIMARY KEY,
    session_id  INTEGER NOT NULL REFERENCES sessions(id),
    timestamp   INTEGER NOT NULL,   -- FILETIME (UTC, 100ns)。文字列は reg_ops ビューの time_utc
    op          INTEGER NOT NULL,   -- 1 create_key / 2 set_value / 3 delete_key / 4 delete_value / 5 rename_key
    process_id  INTEGER NOT NULL REFERENCES processes(id),
    key_id      INTEGER NOT NULL REFERENCES keys(id),
    value_name  TEXT,               -- set_value / delete_value のみ ('' は既定値)
    value_type  INTEGER,            -- set_value のみ (REG_SZ = 1 など)
    data        BLOB,               -- set_value のみ。1MB を超えた分は切り詰め
    data_size   INTEGER,            -- set_value のみ。元のサイズ
    value       TEXT,               -- set_value のみ。文字列型はそのまま (MULTI_SZ は改行区切り)、数値型は 10 進
    status      INTEGER NOT NULL,   -- 0 = 成功、負 = 失敗 (アクセス拒否 0xC0000022 など)
    flags       INTEGER NOT NULL,   -- bit0 キー切り詰め / bit1 名前切り詰め / bit2 データ切り詰め / bit3 読めない
                                    -- bit4 キー名なし / bit5 変更前の値あり / bit6 変更前の値を切り詰め
                                    -- bit7 キー削除に伴う値の記録 / bit8 キー削除時の値の記録が上限で途中まで
                                    -- bit9 前と同じ値の書き直し (old_* は空)
    new_key_id      INTEGER REFERENCES keys(id), -- rename_key のみ。変更後のキー
    old_value_type  INTEGER,        -- 上書き・削除される前の値 (flags bit5 のとき)
    old_data        BLOB,
    old_data_size   INTEGER,
    old_value       TEXT,
    chain_hash      BLOB            -- 改ざん検出用 (chain.rs)
);
CREATE INDEX IF NOT EXISTS idx_re_time ON reg_events(timestamp);
CREATE INDEX IF NOT EXISTS idx_re_key ON reg_events(key_id);
CREATE INDEX IF NOT EXISTS idx_re_proc ON reg_events(process_id);

CREATE TABLE IF NOT EXISTS drop_stats (
    id             INTEGER PRIMARY KEY,
    session_id     INTEGER NOT NULL REFERENCES sessions(id),
    observed_at    INTEGER NOT NULL,
    dropped_total  INTEGER NOT NULL
);
"#;

const VIEWS: &str = r#"
DROP VIEW IF EXISTS reg_ops;
CREATE VIEW reg_ops AS
SELECT
    r.id, r.timestamp,
    strftime('%Y-%m-%d %H:%M:%f', (r.timestamp - 116444736000000000) / 10000000.0, 'unixepoch')
        || 'Z' AS time_utc,
    CASE r.op WHEN 1 THEN 'create_key' WHEN 2 THEN 'set_value' WHEN 3 THEN 'delete_key'
              WHEN 4 THEN 'delete_value' WHEN 5 THEN 'rename_key' ELSE r.op END AS op,
    r.status, r.status < 0 AS failed,
    p.pid, p.image_path AS process, p.start_utc AS process_start, r.process_id,
    k.path AS key, nk.path AS new_key, r.value_name,
    CASE r.value_type WHEN 0 THEN 'REG_NONE' WHEN 1 THEN 'REG_SZ' WHEN 2 THEN 'REG_EXPAND_SZ'
        WHEN 3 THEN 'REG_BINARY' WHEN 4 THEN 'REG_DWORD' WHEN 5 THEN 'REG_DWORD_BIG_ENDIAN'
        WHEN 6 THEN 'REG_LINK' WHEN 7 THEN 'REG_MULTI_SZ' WHEN 8 THEN 'REG_RESOURCE_LIST'
        WHEN 9 THEN 'REG_FULL_RESOURCE_DESCRIPTOR' WHEN 10 THEN 'REG_RESOURCE_REQUIREMENTS_LIST'
        WHEN 11 THEN 'REG_QWORD' ELSE r.value_type END AS value_type,
    r.value, r.data, r.data_size,
    (r.flags & 4) != 0 AS data_truncated,
    CASE r.old_value_type WHEN 0 THEN 'REG_NONE' WHEN 1 THEN 'REG_SZ' WHEN 2 THEN 'REG_EXPAND_SZ'
        WHEN 3 THEN 'REG_BINARY' WHEN 4 THEN 'REG_DWORD' WHEN 5 THEN 'REG_DWORD_BIG_ENDIAN'
        WHEN 6 THEN 'REG_LINK' WHEN 7 THEN 'REG_MULTI_SZ' WHEN 8 THEN 'REG_RESOURCE_LIST'
        WHEN 9 THEN 'REG_FULL_RESOURCE_DESCRIPTOR' WHEN 10 THEN 'REG_RESOURCE_REQUIREMENTS_LIST'
        WHEN 11 THEN 'REG_QWORD' ELSE r.old_value_type END AS old_value_type,
    r.old_value, r.old_data, r.old_data_size,
    (r.flags & 64) != 0 AS old_truncated,
    (r.flags & 128) != 0 AS with_key_delete,
    (r.flags & 512) != 0 AS unchanged,
    r.flags
FROM reg_events r
JOIN processes p ON p.id = r.process_id
JOIN keys k ON k.id = r.key_id
LEFT JOIN keys nk ON nk.id = r.new_key_id;
"#;

/// DB に書く 1 レジストリ操作 (文字列化は受信スレッドで済ませる)
struct RegRow {
    op: u32,
    pid: u32,
    status: i32,
    flags: u32,
    timestamp: i64,
    key: String,
    value_name: Option<String>,
    value_type: Option<u32>,
    data: Option<Vec<u8>>,
    data_size: Option<u32>,
    /// rename_key のみ: 変更後のキーのフルパス
    new_key: Option<String>,
    old_type: Option<u32>,
    old_data: Option<Vec<u8>>,
    old_size: Option<u32>,
}

/// アプリ側で付ける flags: set_value で前の値と型・データがまったく同じだった (old_* は保存しない)
const FLAG_UNCHANGED: u32 = 1 << 9;

impl RegRow {
    fn data_bytes(&self) -> usize {
        self.data.as_ref().map_or(0, Vec::len) + self.old_data.as_ref().map_or(0, Vec::len)
    }
}

impl From<&RegRecord<'_>> for RegRow {
    fn from(r: &RegRecord) -> Self {
        let h = &r.header;
        let has_name = h.op == RegOp::SetValue as u32 || h.op == RegOp::DeleteValue as u32;
        let set = h.op == RegOp::SetValue as u32;
        let mut flags = h.flags;
        let mut has_old = h.flags & REG_FLAG_HAS_OLD != 0;
        // 同じ値の書き直し (常駐サービスが多い) は前の値を重ねて保存しない。切り詰めた値は全体を比べられないので対象外
        let partial = REG_FLAG_DATA_TRUNCATED | REG_FLAG_OLD_TRUNCATED | REG_FLAG_UNREADABLE;
        if set
            && has_old
            && h.flags & partial == 0
            && h.old_value_type == h.value_type
            && h.old_data_original_len == h.data_original_len
            && r.old_data == r.data
        {
            has_old = false;
            flags = (flags & !REG_FLAG_HAS_OLD) | FLAG_UNCHANGED;
        }
        let key = String::from_utf16_lossy(r.key);
        // キー名変更: value_name に新しい名前 (最後の要素だけ) が入っている
        let new_key = (h.op == RegOp::RenameKey as u32).then(|| {
            let leaf = String::from_utf16_lossy(r.value_name);
            match key.rfind('\\') {
                Some(i) => format!("{}\\{leaf}", &key[..i]),
                None => leaf,
            }
        });
        Self {
            op: h.op,
            pid: h.pid,
            status: h.status,
            flags,
            timestamp: h.timestamp,
            key,
            value_name: has_name.then(|| String::from_utf16_lossy(r.value_name)),
            value_type: set.then_some(h.value_type),
            data: set.then(|| r.data.to_vec()),
            data_size: set.then_some(h.data_original_len),
            new_key,
            old_type: has_old.then_some(h.old_value_type),
            old_data: has_old.then(|| r.old_data.to_vec()),
            old_size: has_old.then_some(h.old_data_original_len),
        }
    }
}

enum Msg {
    Reg(RegRow),
    ProcessStart { pid: u32, time: i64, image: String },
    ProcessExit { pid: u32, time: i64 },
    Dropped(u64),
}

#[derive(Debug, Default)]
pub struct RegDbStats {
    pub session_id: i64,
    pub inserted: u64,
    pub batches: u64,
    pub app_dropped: u64,
    pub retention_deleted: u64,
    pub flush_ms: u64,
    pub max_flush_ms: u64,
    pub checkpoint_ms: u64,
    pub max_checkpoint_ms: u64,
}

/// 書き込みスレッドへのハンドル
pub struct RegDbWriter {
    tx: Option<SyncSender<Msg>>,
    thread: Option<JoinHandle<rusqlite::Result<RegDbStats>>>,
    checkpointer: Option<Checkpointer>,
    app_dropped: u64,
    /// キューに入っているデータの合計バイト数 (書き込みスレッドが減らす)
    queued_data: std::sync::Arc<std::sync::atomic::AtomicUsize>,
}

impl RegDbWriter {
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
                xtrace_common::PROTOCOL_VERSION,
            ],
        )?;
        let session_id = conn.last_insert_rowid();
        let queued_data = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let (tx, rx) = sync_channel(QUEUE_MAX);
        let q = queued_data.clone();
        let thread = std::thread::Builder::new()
            .name("regdb-writer".into())
            .spawn(move || writer_loop(conn, session_id, retention_days, rx, &q))
            .expect("spawn regdb-writer");
        let (stop_tx, stop_rx) = channel();
        let ckpt_conn = Connection::open(path)?;
        ckpt_conn.busy_timeout(Duration::from_secs(5))?;
        let ckpt = std::thread::Builder::new()
            .name("regdb-checkpoint".into())
            .spawn(move || checkpoint_loop(ckpt_conn, stop_rx, "registry"))
            .expect("spawn regdb-checkpoint");
        Ok(Self {
            tx: Some(tx),
            thread: Some(thread),
            checkpointer: Some((stop_tx, ckpt)),
            app_dropped: 0,
            queued_data,
        })
    }

    fn send(&mut self, msg: Msg) {
        use std::sync::atomic::Ordering;
        let bytes = match &msg {
            Msg::Reg(r) => r.data_bytes(),
            _ => 0,
        };
        if bytes > 0 && self.queued_data.load(Ordering::Relaxed) + bytes > QUEUE_DATA_MAX {
            self.app_dropped += 1;
            return;
        }
        if let Some(tx) = &self.tx {
            self.queued_data.fetch_add(bytes, Ordering::Relaxed);
            if let Err(TrySendError::Full(_)) = tx.try_send(msg) {
                self.queued_data.fetch_sub(bytes, Ordering::Relaxed);
                self.app_dropped += 1;
            }
        }
    }

    pub fn push_reg(&mut self, rec: &RegRecord) {
        self.send(Msg::Reg(RegRow::from(rec)));
    }

    /// プロセスの起動/終了も流して、操作を正しいプロセスに紐付ける
    pub fn push_process(&mut self, ev: &ProcessEvent) {
        let msg = if ev.kind == EventKind::Create as u32 {
            Msg::ProcessStart {
                pid: ev.pid,
                time: ev.timestamp,
                image: String::from_utf16_lossy(ev.image_path()),
            }
        } else {
            Msg::ProcessExit {
                pid: ev.pid,
                time: ev.timestamp,
            }
        };
        self.send(msg);
    }

    pub fn dropped(&mut self, total: u64) {
        self.send(Msg::Dropped(total));
    }

    pub fn finish(mut self) -> rusqlite::Result<RegDbStats> {
        let app_dropped = self.app_dropped;
        self.tx.take();
        let mut stats = self
            .thread
            .take()
            .expect("thread")
            .join()
            .expect("regdb-writer panicked")?;
        stats.app_dropped = app_dropped;
        if let Some((stop, t)) = self.checkpointer.take() {
            drop(stop);
            (stats.checkpoint_ms, stats.max_checkpoint_ms) = t.join().unwrap_or_default();
        }
        Ok(stats)
    }
}

impl Drop for RegDbWriter {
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
            "registry schema v{version} is newer than this app (v{SCHEMA_VERSION})"
        )));
    }
    // v1: 列を足す (CREATE TABLE IF NOT EXISTS は既存の表を変えないため)
    let add_columns: String = if version == 1 {
        crate::log!("registry: schema v1 is upgraded to v{SCHEMA_VERSION}");
        V2_COLUMNS
            .iter()
            .map(|c| format!("ALTER TABLE reg_events ADD COLUMN {c};"))
            .collect()
    } else {
        String::new()
    };
    conn.execute_batch(&format!(
        "BEGIN; {add_columns} {SCHEMA} {VIEWS} PRAGMA user_version = {SCHEMA_VERSION}; COMMIT;"
    ))?;
    crate::chain::load(&conn, "reg_events")?;
    Ok(conn)
}

/// キーパス → keys.id
#[derive(Default)]
struct KeyStore {
    cache: HashMap<String, i64>,
}

impl KeyStore {
    fn id(&mut self, stmt: &mut rusqlite::CachedStatement<'_>, key: &str) -> rusqlite::Result<i64> {
        if let Some(&id) = self.cache.get(key) {
            return Ok(id);
        }
        let id: i64 = stmt.query_row([key], |r| r.get(0))?;
        if self.cache.len() >= KEY_CACHE_MAX {
            self.cache.clear();
        }
        self.cache.insert(key.to_owned(), id);
        Ok(id)
    }
}

// ---- 書き込みスレッド --------------------------------------------------------------

fn writer_loop(
    mut conn: Connection,
    session_id: i64,
    retention_days: u32,
    rx: Receiver<Msg>,
    queued_data: &std::sync::atomic::AtomicUsize,
) -> rusqlite::Result<RegDbStats> {
    unsafe { SetThreadPriority(GetCurrentThread(), THREAD_PRIORITY_ABOVE_NORMAL) };
    let mut stats = RegDbStats {
        session_id,
        ..Default::default()
    };
    let mut procs = ProcTable::default();
    let mut keys = KeyStore::default();
    let mut batch: Vec<Msg> = Vec::with_capacity(BATCH_MAX);
    let mut deadline: Option<Instant> = None;
    let mut last_dropped = 0u64;
    let mut next_retention = Instant::now();
    let mut chain_prev = crate::chain::load(&conn, "reg_events")?;

    loop {
        if Instant::now() >= next_retention {
            let started = Instant::now();
            crate::slow::begin();
            match apply_retention(&conn, retention_days) {
                Ok(n) => {
                    stats.retention_deleted += n;
                    if n > 0 {
                        keys.cache.clear(); // 消えた keys.id を使わないように
                    }
                }
                Err(e) => crate::log!("registry: retention failed: {e}"),
            }
            // 長く操作のなかったプロセスの行は events が無くても消えるので、毎回忘れる
            procs.forget_rows();
            crate::chain::log_head(&conn, "reg_events", "registry", &chain_prev);
            let ms = started.elapsed().as_millis() as u64;
            crate::slow::end("registry", "retention", 0, ms);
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
            crate::slow::begin();
            let r = flush(
                &mut conn,
                session_id,
                &mut procs,
                &mut keys,
                &batch,
                &mut chain_prev,
            );
            let ms = t.elapsed().as_millis() as u64;
            crate::slow::end("registry", "batch", batch.len(), ms);
            stats.flush_ms += ms;
            stats.max_flush_ms = stats.max_flush_ms.max(ms);
            match r {
                Ok(n) => {
                    stats.inserted += n;
                    stats.batches += 1;
                }
                Err(e) => {
                    crate::log!("registry: batch of {} failed: {e}", batch.len());
                    // ロールバックで消えた id を覚えたままにしない
                    procs.forget_rows();
                    keys.cache.clear();
                }
            }
            let bytes: usize = batch
                .iter()
                .map(|m| match m {
                    Msg::Reg(r) => r.data_bytes(),
                    _ => 0,
                })
                .sum();
            queued_data.fetch_sub(bytes, std::sync::atomic::Ordering::Relaxed);
            batch.clear();
            deadline = None;
            procs.prune(filetime_now());
        }
        if closed {
            break;
        }
    }

    crate::chain::log_head(&conn, "reg_events", "registry", &chain_prev);
    let now = filetime_now();
    conn.execute(
        "UPDATE sessions SET ended_at = ?1, ended_at_utc = ?2, events_received = ?3,
                dropped_total = ?4 WHERE id = ?5",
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
    procs: &mut ProcTable,
    keys: &mut KeyStore,
    batch: &[Msg],
    chain: &mut crate::chain::Hash,
) -> rusqlite::Result<u64> {
    crate::slow::mark("prepare");
    let tx = conn.transaction()?;
    let mut inserted = 0;
    let mut prev = *chain;
    {
        let mut insert = tx.prepare_cached(
            "INSERT INTO reg_events
               (timestamp, op, status, flags, value_name, value_type, data, data_size, value,
                old_value_type, old_data, old_data_size, old_value,
                session_id, process_id, key_id, new_key_id, chain_hash)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13,
                     ?14, ?15, ?16, ?17, ?18)",
        )?;
        let mut key_stmt = tx.prepare_cached(
            "INSERT INTO keys (path) VALUES (?1)
             ON CONFLICT (path) DO UPDATE SET path = excluded.path RETURNING id",
        )?;
        let mut upsert_proc = tx.prepare_cached(
            "INSERT INTO processes (pid, start_time, start_utc, image_path, source, last_seen)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)
             ON CONFLICT (pid, start_time) DO UPDATE SET last_seen = max(last_seen, excluded.last_seen)
             RETURNING id, image_path",
        )?;
        let mut touch_proc =
            tx.prepare_cached("UPDATE processes SET last_seen = max(last_seen, ?1) WHERE id = ?2")?;
        let mut drop_stmt = tx.prepare_cached(
            "INSERT INTO drop_stats (session_id, observed_at, dropped_total) VALUES (?1, ?2, ?3)",
        )?;
        let mut touched: HashMap<i64, i64> = HashMap::new();

        for msg in batch {
            match msg {
                Msg::ProcessStart { pid, time, image } => procs.start(*pid, *time, image.clone()),
                Msg::ProcessExit { pid, time } => procs.exit(*pid, *time),
                Msg::Dropped(total) => {
                    drop_stmt.execute(params![session_id, filetime_now(), *total as i64])?;
                }
                Msg::Reg(r) => {
                    let p = procs.lookup(r.pid, r.timestamp);
                    let row = match p.row {
                        Some(id) => {
                            let seen = touched.entry(id).or_insert(i64::MIN);
                            *seen = (*seen).max(r.timestamp);
                            id
                        }
                        None => {
                            let (id, image): (i64, Option<String>) = upsert_proc.query_row(
                                params![
                                    r.pid,
                                    p.start,
                                    format_filetime(p.start),
                                    p.image,
                                    p.source,
                                    r.timestamp
                                ],
                                |row| Ok((row.get(0)?, row.get(1)?)),
                            )?;
                            p.row = Some(id);
                            p.image = image;
                            id
                        }
                    };
                    let process = (r.pid, p.start, p.image.clone());
                    let key_id = keys.id(&mut key_stmt, &r.key)?;
                    let new_key_id = match &r.new_key {
                        Some(k) => Some(keys.id(&mut key_stmt, k)?),
                        None => None,
                    };
                    let mut values = canonical(r, &process);
                    let hash = crate::chain::link(&prev, &values);
                    values.truncate(CANONICAL_OWN);
                    values.extend([
                        Value::Integer(session_id),
                        Value::Integer(row),
                        Value::Integer(key_id),
                        new_key_id.map_or(Value::Null, Value::Integer),
                        Value::Blob(hash.to_vec()),
                    ]);
                    insert.execute(rusqlite::params_from_iter(values))?;
                    prev = hash;
                    inserted += 1;
                }
            }
        }
        for (id, seen) in touched {
            touch_proc.execute(params![seen, id])?;
        }
    }
    crate::slow::mark("insert");
    tx.commit()?;
    crate::slow::mark("commit");
    *chain = prev;
    Ok(inserted)
}

/// canonical のうち reg_events 自身の列の数 (残りは参照先を解決した値)
const CANONICAL_OWN: usize = 13;

/// ハッシュチェーンに入れる値の並び。`VERIFY_SELECT` の 3 列目以降と同じ順・同じ型にすること。
/// 先頭 `CANONICAL_OWN` 個はそのまま reg_events の列として INSERT する。
fn canonical(r: &RegRow, process: &(u32, i64, Option<String>)) -> Vec<Value> {
    let opt_int = |v: Option<u32>| v.map_or(Value::Null, |v| Value::Integer(v as i64));
    let opt_blob = |v: &Option<Vec<u8>>| v.clone().map_or(Value::Null, Value::Blob);
    let opt_text = |v: Option<String>| v.map_or(Value::Null, Value::Text);
    let text_of = |t: Option<u32>, d: &Option<Vec<u8>>| match (t, d) {
        (Some(t), Some(d)) => regval::decode_text(t, d),
        _ => None,
    };
    vec![
        Value::Integer(r.timestamp),
        Value::Integer(r.op as i64),
        Value::Integer(r.status as i64),
        Value::Integer(r.flags as i64),
        opt_text(r.value_name.clone()),
        opt_int(r.value_type),
        opt_blob(&r.data),
        opt_int(r.data_size),
        opt_text(text_of(r.value_type, &r.data)),
        opt_int(r.old_type),
        opt_blob(&r.old_data),
        opt_int(r.old_size),
        opt_text(text_of(r.old_type, &r.old_data)),
        // ここから参照先 (processes, keys) を解決した値
        Value::Integer(process.0 as i64),
        Value::Integer(process.1),
        opt_text(process.2.clone()),
        Value::Text(r.key.clone()),
        opt_text(r.new_key.clone()),
    ]
}

/// 検証用: `SELECT id, chain_hash, <canonical と同じ列>` (chain::verify に渡す)
pub const VERIFY_SELECT: &str = "SELECT r.id, r.chain_hash,
    r.timestamp, r.op, r.status, r.flags, r.value_name, r.value_type, r.data, r.data_size, r.value,
    r.old_value_type, r.old_data, r.old_data_size, r.old_value,
    p.pid, p.start_time, p.image_path, k.path, nk.path
    FROM reg_events r
    JOIN processes p ON p.id = r.process_id
    JOIN keys k ON k.id = r.key_id
    LEFT JOIN keys nk ON nk.id = r.new_key_id
    WHERE r.id > ?1 ORDER BY r.id";

/// 保持期間を過ぎた行を少しずつ消す。消した reg_events の行数を返す。
fn apply_retention(conn: &Connection, days: u32) -> rusqlite::Result<u64> {
    if days == 0 {
        return Ok(0);
    }
    let cutoff = filetime_now() - days as i64 * FILETIME_DAY;
    let total = crate::chain::delete_expired_prefix(conn, "reg_events", cutoff, DELETE_CHUNK)?;
    conn.execute(
        "DELETE FROM processes WHERE last_seen < ?1
           AND NOT EXISTS (SELECT 1 FROM reg_events r WHERE r.process_id = processes.id)",
        [cutoff],
    )?;
    if total > 0 {
        conn.execute(
            "DELETE FROM keys WHERE NOT EXISTS (SELECT 1 FROM reg_events r WHERE r.key_id = keys.id)
               AND NOT EXISTS (SELECT 1 FROM reg_events r WHERE r.new_key_id = keys.id)",
            [],
        )?;
    }
    conn.execute("DELETE FROM drop_stats WHERE observed_at < ?1", [cutoff])?;
    conn.execute(
        "DELETE FROM sessions WHERE ended_at < ?1
           AND NOT EXISTS (SELECT 1 FROM reg_events r WHERE r.session_id = sessions.id)
           AND NOT EXISTS (SELECT 1 FROM drop_stats d WHERE d.session_id = sessions.id)",
        [cutoff],
    )?;
    if total > 0 {
        let mut stmt = conn.prepare("PRAGMA incremental_vacuum")?;
        let mut rows = stmt.query([])?;
        while rows.next()?.is_some() {}
        crate::log!("registry: retention removed {total} rows older than {days} days");
    }
    Ok(total)
}

/// `--show-reg N`: 直近 N 件を表示する
pub fn show_recent(path: &Path, n: u32) -> rusqlite::Result<()> {
    let conn = Connection::open_with_flags(path, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)?;
    let (events, procs): (i64, i64) = conn.query_row(
        "SELECT (SELECT count(*) FROM reg_events), (SELECT count(*) FROM processes)",
        [],
        |r| Ok((r.get(0)?, r.get(1)?)),
    )?;
    println!("{}: reg_events={events} processes={procs}", path.display());
    let mut stmt = conn.prepare(
        "SELECT r.time_utc, r.op, r.pid, r.process, r.key, r.value_name, e.value_type, e.data,
                r.data_size, r.data_truncated, r.new_key, e.old_value_type, e.old_data,
                r.old_truncated, r.with_key_delete, r.status, r.unchanged
         FROM reg_ops r JOIN reg_events e ON e.id = r.id ORDER BY r.id DESC LIMIT ?1",
    )?;
    struct Row {
        time: String,
        op: String,
        pid: i64,
        process: Option<String>,
        key: String,
        name: Option<String>,
        vtype: Option<u32>,
        data: Option<Vec<u8>>,
        size: Option<i64>,
        truncated: bool,
        new_key: Option<String>,
        old_type: Option<u32>,
        old_data: Option<Vec<u8>>,
        old_truncated: bool,
        with_key: bool,
        status: i32,
        unchanged: bool,
    }
    let rows = stmt.query_map([n], |r| {
        Ok(Row {
            time: r.get(0)?,
            op: r.get(1)?,
            pid: r.get(2)?,
            process: r.get(3)?,
            key: r.get(4)?,
            name: r.get(5)?,
            vtype: r.get(6)?,
            data: r.get(7)?,
            size: r.get(8)?,
            truncated: r.get(9)?,
            new_key: r.get(10)?,
            old_type: r.get(11)?,
            old_data: r.get(12)?,
            old_truncated: r.get(13)?,
            with_key: r.get(14)?,
            status: r.get(15)?,
            unchanged: r.get(16)?,
        })
    })?;
    let mut list: Vec<Row> = rows.collect::<Result<_, _>>()?;
    list.reverse();
    for r in list {
        let exe = r
            .process
            .as_deref()
            .and_then(|p| p.rsplit('\\').next())
            .unwrap_or("?");
        let name = r.name.map(|n| {
            if n.is_empty() {
                "(default)".to_owned()
            } else {
                n
            }
        });
        let mut detail = match (r.op.as_str(), name, r.vtype, r.data) {
            ("set_value", Some(n), Some(t), Some(d)) => format!(
                " : {n} = {} {}{}",
                regval::type_name(t),
                regval::format_value(t, &d, 32),
                if r.truncated {
                    format!(" (truncated, original {} bytes)", r.size.unwrap_or(0))
                } else {
                    String::new()
                }
            ),
            ("rename_key", ..) => format!(" -> {}", r.new_key.unwrap_or_default()),
            (_, Some(n), _, _) => format!(" : {n}"),
            _ => String::new(),
        };
        if let (Some(t), Some(d)) = (r.old_type, r.old_data) {
            detail += &format!(
                " (was {} {}{})",
                regval::type_name(t),
                regval::format_value(t, &d, 32),
                if r.old_truncated { ", truncated" } else { "" }
            );
        }
        if r.unchanged {
            detail += " (unchanged)";
        }
        if r.with_key {
            detail += " (with key)";
        }
        if r.status < 0 {
            detail += &format!(" [status 0x{:08X}]", r.status as u32);
        }
        println!(
            "{} {:<12} pid={:<6} {exe:<20} {}{detail}",
            r.time, r.op, r.pid, r.key
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use xtrace_common::RegEventHeader;

    fn row(
        op: RegOp,
        pid: u32,
        ts: i64,
        key: &str,
        name: Option<&str>,
        t: u32,
        data: &[u8],
    ) -> Msg {
        let set = op == RegOp::SetValue;
        Msg::Reg(RegRow {
            op: op as u32,
            pid,
            status: 0,
            flags: 0,
            timestamp: ts,
            key: key.into(),
            value_name: name.map(Into::into),
            value_type: set.then_some(t),
            data: set.then(|| data.to_vec()),
            data_size: set.then_some(data.len() as u32),
            new_key: None,
            old_type: None,
            old_data: None,
            old_size: None,
        })
    }

    fn verify(conn: &Connection) -> crate::chain::VerifyReport {
        crate::chain::verify(conn, "reg_events", VERIFY_SELECT).unwrap()
    }

    #[test]
    fn row_from_record_keeps_only_relevant_fields() {
        let key: Vec<u16> = r"\REGISTRY\MACHINE\SOFTWARE\X".encode_utf16().collect();
        let name: Vec<u16> = "v".encode_utf16().collect();
        let mut header = RegEventHeader {
            op: RegOp::DeleteKey as u32,
            pid: 5,
            ..Default::default()
        };
        let rec = RegRecord {
            header,
            key: &key,
            value_name: &[],
            data: &[],
            old_data: &[],
        };
        let r = RegRow::from(&rec);
        assert_eq!(
            (r.key.as_str(), r.value_name, r.data),
            (r"\REGISTRY\MACHINE\SOFTWARE\X", None, None)
        );
        header.op = RegOp::SetValue as u32;
        header.value_type = 4;
        header.data_original_len = 4;
        header.flags = REG_FLAG_HAS_OLD;
        header.old_value_type = 4;
        header.old_data_original_len = 4;
        let rec = RegRecord {
            header,
            key: &key,
            value_name: &name,
            data: &[7, 0, 0, 0],
            old_data: &[1, 0, 0, 0],
        };
        let r = RegRow::from(&rec);
        assert_eq!(
            (r.value_name.as_deref(), r.value_type, r.data_size),
            (Some("v"), Some(4), Some(4))
        );
        assert_eq!(
            (r.old_type, r.old_data.as_deref(), r.old_size),
            (Some(4), Some(&[1u8, 0, 0, 0][..]), Some(4))
        );
        assert_eq!(r.flags & FLAG_UNCHANGED, 0);
        // 同じ値の書き直し: 前の値は持たず、印だけ付ける
        let rec = RegRecord {
            header,
            key: &key,
            value_name: &name,
            data: &[7, 0, 0, 0],
            old_data: &[7, 0, 0, 0],
        };
        let r = RegRow::from(&rec);
        assert_eq!(
            (
                r.old_type,
                r.old_data,
                r.flags & (FLAG_UNCHANGED | REG_FLAG_HAS_OLD)
            ),
            (None, None, FLAG_UNCHANGED)
        );
        // 型が違えば変化あり
        let rec = RegRecord {
            header: RegEventHeader {
                old_value_type: 3,
                ..header
            },
            key: &key,
            value_name: &name,
            data: &[7, 0, 0, 0],
            old_data: &[7, 0, 0, 0],
        };
        assert_eq!(RegRow::from(&rec).old_type, Some(3));
        // キー名変更: value_name の新しい名前を親キーにつなげる
        let new: Vec<u16> = "Y".encode_utf16().collect();
        let header = RegEventHeader {
            op: RegOp::RenameKey as u32,
            ..Default::default()
        };
        let rec = RegRecord {
            header,
            key: &key,
            value_name: &new,
            data: &[],
            old_data: &[],
        };
        let r = RegRow::from(&rec);
        assert_eq!(
            (r.new_key.as_deref(), r.value_name),
            (Some(r"\REGISTRY\MACHINE\SOFTWARE\Y"), None)
        );
    }

    #[test]
    fn writes_values_and_applies_retention() {
        let dir = std::env::temp_dir().join(format!("xtrace-regdb-test-{}", std::process::id()));
        let path = dir.join("registry.db");
        let _ = std::fs::remove_dir_all(&dir);
        let mut conn = open(&path).unwrap();
        conn.execute(
            "INSERT INTO sessions (id, started_at, started_at_utc, protocol_version) VALUES (1, 0, '', 4)",
            [],
        )
        .unwrap();
        let mut procs = ProcTable::default();
        let mut keys = KeyStore::default();
        let k = r"\REGISTRY\USER\S-1-5-21-1\SOFTWARE\T";
        let sz: Vec<u8> = "hi\0".encode_utf16().flat_map(u16::to_le_bytes).collect();
        let batch = vec![
            Msg::ProcessStart {
                pid: 9,
                time: 100,
                image: "reg.exe".into(),
            },
            row(RegOp::CreateKey, 9, 110, k, None, 0, &[]),
            row(RegOp::SetValue, 9, 120, k, Some("s"), 1, &sz),
            row(
                RegOp::SetValue,
                9,
                130,
                k,
                Some(""),
                4,
                &42u32.to_le_bytes(),
            ),
            row(RegOp::SetValue, 9, 140, k, Some("b"), 3, &[1, 2, 3]),
            row(RegOp::DeleteValue, 9, 150, k, Some("s"), 0, &[]),
            row(RegOp::DeleteKey, 9, 160, k, None, 0, &[]),
        ];
        let mut chain = crate::chain::load(&conn, "reg_events").unwrap();
        assert_eq!(
            flush(&mut conn, 1, &mut procs, &mut keys, &batch, &mut chain).unwrap(),
            6
        );
        let v = verify(&conn);
        assert_eq!((v.checked, v.broken.is_none(), v.head), (6, true, chain));
        type Op = (
            String,
            String,
            Option<String>,
            Option<String>,
            Option<String>,
            Option<Vec<u8>>,
        );
        let ops: Vec<Op> = conn
            .prepare("SELECT op, key, value_name, value_type, value, data FROM reg_ops ORDER BY id")
            .unwrap()
            .query_map([], |r| {
                Ok((
                    r.get(0)?,
                    r.get(1)?,
                    r.get(2)?,
                    r.get(3)?,
                    r.get(4)?,
                    r.get(5)?,
                ))
            })
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap();
        assert_eq!(ops.len(), 6);
        assert!(ops.iter().all(|o| o.1 == k));
        assert_eq!(ops[0].0, "create_key");
        assert_eq!(
            (
                ops[1].3.as_deref(),
                ops[1].4.as_deref(),
                ops[1].5.as_deref()
            ),
            (Some("REG_SZ"), Some("hi"), Some(&sz[..]))
        );
        assert_eq!(
            (ops[2].2.as_deref(), ops[2].4.as_deref()),
            (Some(""), Some("42"))
        );
        assert_eq!(
            (ops[3].3.as_deref(), ops[3].4.as_deref()),
            (Some("REG_BINARY"), None)
        );
        assert_eq!(
            (ops[4].0.as_str(), ops[4].2.as_deref(), ops[4].5.as_ref()),
            ("delete_value", Some("s"), None)
        );
        assert_eq!(ops[5].0, "delete_key");
        let keys_n: i64 = conn
            .query_row("SELECT count(*) FROM keys", [], |r| r.get(0))
            .unwrap();
        assert_eq!(keys_n, 1);

        // 変更前の値とキー名変更 (次のバッチ、チェーンは続く)
        let Msg::Reg(mut over) = row(
            RegOp::SetValue,
            9,
            170,
            k,
            Some("n"),
            4,
            &2u32.to_le_bytes(),
        ) else {
            unreachable!()
        };
        over.flags = REG_FLAG_HAS_OLD;
        (over.old_type, over.old_data, over.old_size) =
            (Some(4), Some(1u32.to_le_bytes().to_vec()), Some(4));
        let Msg::Reg(mut ren) = row(RegOp::RenameKey, 9, 180, k, None, 0, &[]) else {
            unreachable!()
        };
        ren.new_key = Some(format!("{k}2"));
        assert_eq!(
            flush(
                &mut conn,
                1,
                &mut procs,
                &mut keys,
                &[Msg::Reg(over), Msg::Reg(ren)],
                &mut chain
            )
            .unwrap(),
            2
        );
        let (old_value, new_key): (Option<String>, Option<String>) = conn
            .query_row(
                "SELECT (SELECT old_value FROM reg_ops WHERE id = 7), (SELECT new_key FROM reg_ops WHERE id = 8)",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap();
        assert_eq!(
            (old_value.as_deref(), new_key),
            (Some("1"), Some(format!("{k}2")))
        );
        let v = verify(&conn);
        assert_eq!((v.checked, v.broken.is_none(), v.head), (8, true, chain));

        // 改ざん: 値・参照先のキー名・行の削除をそれぞれ検出する
        conn.execute("UPDATE reg_events SET value = '43' WHERE id = 3", [])
            .unwrap();
        assert_eq!(verify(&conn).broken.map(|b| b.0), Some(3));
        conn.execute("UPDATE reg_events SET value = '42' WHERE id = 3", [])
            .unwrap();
        assert!(verify(&conn).broken.is_none());
        conn.execute("UPDATE keys SET path = path || 'x' WHERE id = (SELECT new_key_id FROM reg_events WHERE id = 8)", [])
            .unwrap();
        assert_eq!(verify(&conn).broken.map(|b| b.0), Some(8));
        conn.execute("UPDATE keys SET path = substr(path, 1, length(path) - 1) WHERE id = (SELECT new_key_id FROM reg_events WHERE id = 8)", [])
            .unwrap();
        conn.execute("DELETE FROM reg_events WHERE id = 4", [])
            .unwrap();
        assert_eq!(verify(&conn).broken.map(|b| b.0), Some(5));

        // 別のプロセスの行を 1 つ足す (id 9、これが最新の行)
        let batch = [
            Msg::ProcessStart {
                pid: 11,
                time: 185,
                image: "other.exe".into(),
            },
            row(RegOp::SetValue, 11, 190, k, Some("o"), 4, &[0; 4]),
        ];
        assert_eq!(
            flush(&mut conn, 1, &mut procs, &mut keys, &batch, &mut chain).unwrap(),
            1
        );

        // timestamp は 1601 年なので保持期間 7 日で消え、アンカーが進む。
        // ただし最新の行 (id 9) は id が 1 に巻き戻らないよう残す
        assert_eq!(apply_retention(&conn, 7).unwrap(), 7);
        let v = verify(&conn);
        assert_eq!(
            (v.checked, v.anchor_id, v.broken.is_none(), v.head),
            (1, 8, true, chain)
        );
        // 残るのは id 9 とその参照先だけ (pid 9 のプロセスと新しいキー名は消える)
        let left: (String, String, i64) = conn
            .query_row(
                "SELECT (SELECT group_concat(id) FROM reg_events),
                        (SELECT group_concat(pid) FROM processes),
                        (SELECT count(*) FROM keys)",
                [],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .unwrap();
        assert_eq!(left, ("9".into(), "11".into(), 1));

        // 保持期間でプロセスの行が消えた後も同じプロセスが書き込む: 覚えていた id を忘れて入れ直す
        // (忘れないと外部キー違反でバッチごと失敗し続ける)
        procs.forget_rows();
        keys.cache.clear();
        let batch = [row(RegOp::SetValue, 9, 200, k, Some("x"), 4, &[0; 4])];
        assert_eq!(
            flush(&mut conn, 1, &mut procs, &mut keys, &batch, &mut chain).unwrap(),
            1
        );
        let v = verify(&conn);
        assert_eq!(
            (v.checked, v.head_id, v.broken.is_none(), v.head),
            (2, 10, true, chain)
        );
        drop(conn);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
