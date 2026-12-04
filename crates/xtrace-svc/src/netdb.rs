//! ネットワーク通信の保存先 (network.db)。別ファイル・別スレッド。
//! 通信の始まり (WFP の ALE_FLOW_ESTABLISHED) を 1 行ずつ `flows` に入れ、
//! `processes` (pid + 開始時刻) に紐付ける (images.db などと同じ作り)。

use std::{
    collections::HashMap,
    path::Path,
    sync::mpsc::{Receiver, RecvTimeoutError, SyncSender, TrySendError, channel, sync_channel},
    thread::JoinHandle,
    time::{Duration, Instant},
};

use rusqlite::{Connection, params, types::Value};
use xtrace_common::{EventKind, NetEvent, ProcessEvent};

use crate::{
    device::{filetime_now, format_filetime},
    filedb::{Checkpointer, FILETIME_DAY, ProcTable, checkpoint_loop, open_configured},
    recorder::format_addr,
};

const BATCH_MAX: usize = 1000;
const BATCH_INTERVAL: Duration = Duration::from_secs(1);
const QUEUE_MAX: usize = 50_000;
const RETENTION_CHECK: Duration = Duration::from_secs(3600);
const DELETE_CHUNK: i64 = 20_000;

/// 1: 初版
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
    dropped_total     INTEGER NOT NULL DEFAULT 0, -- ドライバ側で捨てた累計
    app_dropped       INTEGER NOT NULL DEFAULT 0  -- 書き込みが追いつかずアプリ側で捨てた数
);

-- 通信したプロセス。pid + start_time で一意 (fileops.db の processes と同じ作り)
CREATE TABLE IF NOT EXISTS processes (
    id          INTEGER PRIMARY KEY,
    pid         INTEGER NOT NULL,
    start_time  INTEGER NOT NULL,   -- source=1: proclog.db の create.timestamp と同じ値
    start_utc   TEXT    NOT NULL,
    image_path  TEXT,               -- NT パス
    source      INTEGER NOT NULL,   -- 1 = ドライバの起動通知, 2 = 起動済みプロセスを照会, 0 = 不明
    last_seen   INTEGER NOT NULL,   -- 最後の通信の時刻 (保持期間の判定用)
    UNIQUE (pid, start_time)
);

-- 通信の始まり (TCP は接続の確立、UDP などは最初のパケット)
CREATE TABLE IF NOT EXISTS flows (
    id           INTEGER PRIMARY KEY,
    session_id   INTEGER NOT NULL REFERENCES sessions(id),
    timestamp    INTEGER NOT NULL,   -- FILETIME (UTC, 100ns)
    process_id   INTEGER NOT NULL REFERENCES processes(id),
    flow_id      INTEGER NOT NULL,   -- WFP のフローハンドル (このセッションの中で一意)
    ip_version   INTEGER NOT NULL,   -- 4 / 6
    protocol     INTEGER NOT NULL,   -- IP のプロトコル番号 (6 TCP / 17 UDP / 1 ICMP / 58 ICMPv6)
    direction    INTEGER NOT NULL,   -- 0 外向き (このマシンから) / 1 内向き (相手から)
    flags        INTEGER NOT NULL,   -- bit0 ループバック / bit1 PID なし
    local_addr   TEXT    NOT NULL,
    local_port   INTEGER NOT NULL,
    remote_addr  TEXT    NOT NULL,
    remote_port  INTEGER NOT NULL,
    remote_name  TEXT,               -- 相手の名前 (DNS の応答などから。分からなければ NULL)
    chain_hash   BLOB                -- 改ざん検出用 (chain.rs)
);
CREATE INDEX IF NOT EXISTS idx_flows_time ON flows(timestamp);
CREATE INDEX IF NOT EXISTS idx_flows_proc ON flows(process_id);
CREATE INDEX IF NOT EXISTS idx_flows_remote ON flows(remote_addr);

CREATE TABLE IF NOT EXISTS drop_stats (
    id             INTEGER PRIMARY KEY,
    session_id     INTEGER NOT NULL REFERENCES sessions(id),
    observed_at    INTEGER NOT NULL,
    dropped_total  INTEGER NOT NULL
);
"#;

const VIEWS: &str = r#"
DROP VIEW IF EXISTS net_flows;
CREATE VIEW net_flows AS
SELECT
    f.id, f.timestamp,
    strftime('%Y-%m-%d %H:%M:%f', (f.timestamp - 116444736000000000) / 10000000.0, 'unixepoch')
        || 'Z' AS time_utc,
    p.pid, p.image_path AS process, p.start_utc AS process_start, f.process_id,
    CASE f.protocol WHEN 6 THEN 'TCP' WHEN 17 THEN 'UDP' WHEN 1 THEN 'ICMP' WHEN 58 THEN 'ICMPv6'
                    ELSE 'proto' || f.protocol END AS protocol,
    CASE f.direction WHEN 1 THEN 'in' ELSE 'out' END AS direction,
    f.local_addr, f.local_port, f.remote_addr, f.remote_port, f.remote_name,
    (f.flags & 1) != 0 AS loopback,
    f.ip_version, f.flow_id, f.session_id
FROM flows f
JOIN processes p ON p.id = f.process_id;
"#;

/// DB に書く 1 件
struct FlowRecord {
    pid: u32,
    timestamp: i64,
    flow_id: u64,
    ip_version: u8,
    protocol: u8,
    direction: u8,
    flags: u32,
    local_addr: String,
    local_port: u16,
    remote_addr: String,
    remote_port: u16,
    remote_name: Option<String>,
}

impl From<&NetEvent> for FlowRecord {
    fn from(ev: &NetEvent) -> Self {
        Self {
            pid: ev.pid,
            timestamp: ev.timestamp,
            flow_id: ev.flow_id,
            ip_version: ev.ip_version,
            protocol: ev.protocol,
            direction: ev.direction,
            flags: ev.flags,
            local_addr: format_addr(ev.ip_version, &ev.local_addr),
            local_port: ev.local_port,
            remote_addr: format_addr(ev.ip_version, &ev.remote_addr),
            remote_port: ev.remote_port,
            remote_name: None,
        }
    }
}

enum Msg {
    Flow(FlowRecord),
    ProcessStart { pid: u32, time: i64, image: String },
    ProcessExit { pid: u32, time: i64 },
    Dropped(u64),
}

#[derive(Debug, Default)]
pub struct NetDbStats {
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

pub struct NetDbWriter {
    tx: Option<SyncSender<Msg>>,
    thread: Option<JoinHandle<rusqlite::Result<NetDbStats>>>,
    checkpointer: Option<Checkpointer>,
    app_dropped: u64,
}

impl NetDbWriter {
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
        let (tx, rx) = sync_channel(QUEUE_MAX);
        let thread = std::thread::Builder::new()
            .name("netdb-writer".into())
            .spawn(move || writer_loop(conn, session_id, retention_days, rx))
            .expect("spawn netdb-writer");
        let (stop_tx, stop_rx) = channel();
        let ckpt_conn = Connection::open(path)?;
        ckpt_conn.busy_timeout(Duration::from_secs(5))?;
        let ckpt = std::thread::Builder::new()
            .name("netdb-checkpoint".into())
            .spawn(move || checkpoint_loop(ckpt_conn, stop_rx, "network"))
            .expect("spawn netdb-checkpoint");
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

    pub fn push_flow(&mut self, ev: &NetEvent) {
        self.send(Msg::Flow(FlowRecord::from(ev)));
    }

    /// プロセスの起動/終了も流して、通信を正しいプロセスに紐付ける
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

    pub fn finish(mut self) -> rusqlite::Result<NetDbStats> {
        let app_dropped = self.app_dropped;
        self.tx.take();
        let mut stats = self
            .thread
            .take()
            .expect("thread")
            .join()
            .expect("netdb-writer panicked")?;
        stats.app_dropped = app_dropped;
        if let Some((stop, t)) = self.checkpointer.take() {
            drop(stop);
            (stats.checkpoint_ms, stats.max_checkpoint_ms) = t.join().unwrap_or_default();
        }
        Ok(stats)
    }
}

impl Drop for NetDbWriter {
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
            "network schema v{version} is newer than this app (v{SCHEMA_VERSION})"
        )));
    }
    conn.execute_batch(&format!(
        "BEGIN; {SCHEMA} {VIEWS} PRAGMA user_version = {SCHEMA_VERSION}; COMMIT;"
    ))?;
    crate::chain::load(&conn, "flows")?;
    Ok(conn)
}

fn writer_loop(
    mut conn: Connection,
    session_id: i64,
    retention_days: u32,
    rx: Receiver<Msg>,
) -> rusqlite::Result<NetDbStats> {
    let mut stats = NetDbStats {
        session_id,
        ..Default::default()
    };
    let mut chain_prev = crate::chain::load(&conn, "flows")?;
    let mut procs = ProcTable::default();
    let mut batch: Vec<Msg> = Vec::with_capacity(BATCH_MAX);
    let mut deadline: Option<Instant> = None;
    let mut last_dropped = 0u64;
    let mut next_retention = Instant::now();

    loop {
        if Instant::now() >= next_retention {
            let started = Instant::now();
            crate::slow::begin();
            match apply_retention(&conn, retention_days) {
                Ok(n) => stats.retention_deleted += n,
                Err(e) => crate::log!("network: retention failed: {e}"),
            }
            procs.forget_rows();
            crate::chain::log_head(&conn, "flows", "network", &chain_prev);
            let ms = started.elapsed().as_millis() as u64;
            crate::slow::end("network", "retention", 0, ms);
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
            let r = flush(&mut conn, session_id, &mut procs, &batch, &mut chain_prev);
            let ms = t.elapsed().as_millis() as u64;
            crate::slow::end("network", "batch", batch.len(), ms);
            stats.flush_ms += ms;
            stats.max_flush_ms = stats.max_flush_ms.max(ms);
            match r {
                Ok(n) => {
                    stats.inserted += n;
                    stats.batches += 1;
                }
                Err(e) => {
                    crate::log!("network: batch of {} failed: {e}", batch.len());
                    procs.forget_rows();
                }
            }
            batch.clear();
            deadline = None;
            procs.prune(filetime_now());
        }
        if closed {
            break;
        }
    }

    crate::chain::log_head(&conn, "flows", "network", &chain_prev);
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

/// 1 バッチを書く。書いた行数を返す
fn flush(
    conn: &mut Connection,
    session_id: i64,
    procs: &mut ProcTable,
    batch: &[Msg],
    chain: &mut crate::chain::Hash,
) -> rusqlite::Result<u64> {
    crate::slow::mark("prepare");
    let tx = conn.transaction()?;
    let mut inserted = 0;
    let mut prev = *chain;
    {
        let mut insert = tx.prepare_cached(
            "INSERT INTO flows
               (timestamp, flow_id, ip_version, protocol, direction, flags,
                local_addr, local_port, remote_addr, remote_port, remote_name,
                session_id, process_id, chain_hash)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14)",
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
                Msg::Flow(r) => {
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
                    let mut values = canonical(r, &process);
                    let hash = crate::chain::link(&prev, &values);
                    values.truncate(CANONICAL_OWN);
                    values.extend([
                        Value::Integer(session_id),
                        Value::Integer(row),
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

/// canonical のうち flows の列そのもの (先頭から INSERT の ?1..?11 と同じ順)
const CANONICAL_OWN: usize = 11;

/// ハッシュチェーンに入れる値の並び。`VERIFY_SELECT` の 3 列目以降と同じ順・同じ型にすること。
fn canonical(r: &FlowRecord, process: &(u32, i64, Option<String>)) -> Vec<Value> {
    vec![
        Value::Integer(r.timestamp),
        Value::Integer(r.flow_id as i64),
        Value::Integer(r.ip_version as i64),
        Value::Integer(r.protocol as i64),
        Value::Integer(r.direction as i64),
        Value::Integer(r.flags as i64),
        Value::Text(r.local_addr.clone()),
        Value::Integer(r.local_port as i64),
        Value::Text(r.remote_addr.clone()),
        Value::Integer(r.remote_port as i64),
        r.remote_name.clone().map_or(Value::Null, Value::Text),
        Value::Integer(process.0 as i64),
        Value::Integer(process.1),
        process.2.clone().map_or(Value::Null, Value::Text),
    ]
}

/// 検証用: `SELECT id, chain_hash, <canonical と同じ列>` (chain::verify に渡す)
pub const VERIFY_SELECT: &str = "SELECT f.id, f.chain_hash,
    f.timestamp, f.flow_id, f.ip_version, f.protocol, f.direction, f.flags,
    f.local_addr, f.local_port, f.remote_addr, f.remote_port, f.remote_name,
    p.pid, p.start_time, p.image_path
    FROM flows f
    JOIN processes p ON p.id = f.process_id
    WHERE f.id > ?1 ORDER BY f.id";

/// 保持期間を過ぎた行を少しずつ消す。消した flows の行数を返す。
fn apply_retention(conn: &Connection, days: u32) -> rusqlite::Result<u64> {
    if days == 0 {
        return Ok(0);
    }
    let cutoff = filetime_now() - days as i64 * FILETIME_DAY;
    let total = crate::chain::delete_expired_prefix(conn, "flows", cutoff, DELETE_CHUNK)?;
    conn.execute(
        "DELETE FROM processes WHERE last_seen < ?1
           AND NOT EXISTS (SELECT 1 FROM flows f WHERE f.process_id = processes.id)",
        [cutoff],
    )?;
    conn.execute("DELETE FROM drop_stats WHERE observed_at < ?1", [cutoff])?;
    conn.execute(
        "DELETE FROM sessions WHERE ended_at < ?1
           AND NOT EXISTS (SELECT 1 FROM flows f WHERE f.session_id = sessions.id)
           AND NOT EXISTS (SELECT 1 FROM drop_stats d WHERE d.session_id = sessions.id)",
        [cutoff],
    )?;
    if total > 0 {
        let mut stmt = conn.prepare("PRAGMA incremental_vacuum")?;
        let mut rows = stmt.query([])?;
        while rows.next()?.is_some() {}
        crate::log!("network: retention removed {total} rows older than {days} days");
    }
    Ok(total)
}

/// `--show-net N`: 直近 N 件を表示する
pub fn show_recent(path: &Path, n: u32) -> rusqlite::Result<()> {
    let conn = Connection::open_with_flags(path, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)?;
    let (flows, procs): (i64, i64) = conn.query_row(
        "SELECT (SELECT count(*) FROM flows), (SELECT count(*) FROM processes)",
        [],
        |r| Ok((r.get(0)?, r.get(1)?)),
    )?;
    println!("{}: flows={flows} processes={procs}", path.display());
    let mut stmt = conn.prepare(
        "SELECT time_utc, pid, process, protocol, direction, ip_version,
                local_addr, local_port, remote_addr, remote_port, remote_name, loopback
         FROM net_flows ORDER BY id DESC LIMIT ?1",
    )?;
    let rows = stmt.query_map([n], |r| {
        let v6 = r.get::<_, i64>(5)? == 6;
        let ep = |a: String, p: i64| {
            if v6 {
                format!("[{a}]:{p}")
            } else {
                format!("{a}:{p}")
            }
        };
        Ok(format!(
            "{} pid={:<6} {:<20} {:<6} {} {} {}{}{}",
            r.get::<_, String>(0)?,
            r.get::<_, i64>(1)?,
            r.get::<_, Option<String>>(2)?
                .as_deref()
                .and_then(|p| p.rsplit('\\').next())
                .unwrap_or("?")
                .to_owned(),
            r.get::<_, String>(3)?,
            ep(r.get(6)?, r.get(7)?),
            if r.get::<_, String>(4)? == "in" {
                "<-"
            } else {
                "->"
            },
            ep(r.get(8)?, r.get(9)?),
            r.get::<_, Option<String>>(10)?
                .map(|n| format!(" ({n})"))
                .unwrap_or_default(),
            if r.get::<_, bool>(11)? {
                " loopback"
            } else {
                ""
            },
        ))
    })?;
    let mut list: Vec<String> = rows.collect::<Result<_, _>>()?;
    list.reverse();
    for line in list {
        println!("{line}");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn flow(pid: u32, ts: i64, remote: [u8; 4], port: u16) -> Msg {
        let mut ev = NetEvent {
            timestamp: ts,
            flow_id: ts as u64,
            pid,
            kind: xtrace_common::NET_KIND_FLOW,
            ip_version: 4,
            protocol: 6,
            local_port: 50000,
            remote_port: port,
            ..Default::default()
        };
        ev.local_addr[..4].copy_from_slice(&[10, 0, 0, 2]);
        ev.remote_addr[..4].copy_from_slice(&remote);
        Msg::Flow(FlowRecord::from(&ev))
    }

    #[test]
    fn writes_links_and_verifies() {
        let dir = std::env::temp_dir().join(format!("xtrace-netdb-test-{}", std::process::id()));
        let path = dir.join("network.db");
        let _ = std::fs::remove_dir_all(&dir);
        let mut conn = open(&path).unwrap();
        conn.execute(
            "INSERT INTO sessions (id, started_at, started_at_utc, protocol_version) VALUES (1, 0, '', 7)",
            [],
        )
        .unwrap();
        let mut procs = ProcTable::default();
        let mut v6 = NetEvent {
            timestamp: 140,
            pid: 7,
            ip_version: 6,
            protocol: 17,
            direction: xtrace_common::NET_DIR_INBOUND,
            local_port: 5353,
            remote_port: 5353,
            ..Default::default()
        };
        v6.remote_addr = [0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
        let batch = vec![
            Msg::ProcessStart {
                pid: 7,
                time: 100,
                image: "x.exe".into(),
            },
            flow(7, 110, [93, 184, 215, 14], 443),
            flow(7, 120, [1, 1, 1, 1], 53),
            Msg::Flow(FlowRecord::from(&v6)),
        ];
        let mut chain = crate::chain::load(&conn, "flows").unwrap();
        assert_eq!(
            flush(&mut conn, 1, &mut procs, &batch, &mut chain).unwrap(),
            3
        );
        let v = crate::chain::verify(&conn, "flows", VERIFY_SELECT).unwrap();
        assert_eq!((v.checked, v.broken.is_none(), v.head), (3, true, chain));
        let (n, first, last): (i64, String, String) = conn
            .query_row(
                "SELECT count(*),
                        (SELECT remote_addr || ':' || remote_port || ' ' || protocol FROM net_flows ORDER BY id LIMIT 1),
                        (SELECT remote_addr || ' ' || protocol || ' ' || direction FROM net_flows ORDER BY id DESC LIMIT 1)
                 FROM net_flows WHERE process = 'x.exe'",
                [],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .unwrap();
        assert_eq!(
            (n, first.as_str(), last.as_str()),
            (3, "93.184.215.14:443 TCP", "fe80::1 UDP in")
        );
        // 書き換えると検証で見つかる
        conn.execute("UPDATE flows SET remote_port = 80 WHERE id = 1", [])
            .unwrap();
        let v = crate::chain::verify(&conn, "flows", VERIFY_SELECT).unwrap();
        assert_eq!(v.broken.map(|b| b.0), Some(1));
        drop(conn);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
