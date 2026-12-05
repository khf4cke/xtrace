//! イメージ (exe / DLL / ドライバ) の読み込みの保存先 (image.db)。別ファイル・別スレッド。
//! 各行は `processes` (pid + 開始時刻) に紐付け、イメージはパスと SHA-256 の組で 1 回だけ保存する。

use std::{
    collections::HashMap,
    path::Path,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
        mpsc::{Receiver, RecvTimeoutError, SyncSender, TrySendError, channel, sync_channel},
    },
    thread::JoinHandle,
    time::{Duration, Instant},
};

use rusqlite::{Connection, OptionalExtension, params, types::Value};
use xtrace_common::{EventKind, IMAGE_PROP_SYSTEM_MODE, ImageEvent, ProcessEvent};

use crate::{
    device::{filetime_now, format_filetime},
    enrich::HashCache,
    filedb::{
        Checkpointer, FILETIME_DAY, ProcTable, checkpoint_loop, open_configured, record_volumes,
    },
    sign::{Cached, SignCache, SignInfo},
};

const BATCH_MAX: usize = 1000;
const BATCH_INTERVAL: Duration = Duration::from_secs(1);
const QUEUE_MAX: usize = 50_000;
const RETENTION_CHECK: Duration = Duration::from_secs(3600);
const DELETE_CHUNK: i64 = 20_000;
/// カーネルのイメージ (ドライバ) を紐付けるプロセス
const SYSTEM_PID: u32 = 4;

/// 1: 初版 / 2: images にデジタル署名 (signer, sign_status, sign_kind, sign_error) を追加 /
/// 3: 列は同じ。v2 で「なし」とした行を調べ直す (カタログを引けない時に「なし」としていたため)
pub const SCHEMA_VERSION: i64 = 3;

/// v1 → v2 で images に足す列
const V2_COLUMNS: &[&str] = &[
    "signer TEXT",
    "sign_status INTEGER",
    "sign_kind INTEGER",
    "sign_error INTEGER",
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

-- 読み込んだプロセス。pid + start_time で一意 (file.db の processes と同じ作り)
CREATE TABLE IF NOT EXISTS processes (
    id          INTEGER PRIMARY KEY,
    pid         INTEGER NOT NULL,
    start_time  INTEGER NOT NULL,   -- source=1: process.db の create.timestamp と同じ値
    start_utc   TEXT    NOT NULL,
    image_path  TEXT,               -- NT パス
    source      INTEGER NOT NULL,   -- 1 = ドライバの起動通知, 2 = 起動済みプロセスを照会, 0 = 不明
    last_seen   INTEGER NOT NULL,   -- 最後の読み込みの時刻 (保持期間の判定用)
    UNIQUE (pid, start_time)
);

-- イメージ。同じパスでも中身 (SHA-256) が変われば別の行
CREATE TABLE IF NOT EXISTS images (
    id      INTEGER PRIMARY KEY,
    path    TEXT NOT NULL,          -- OS が渡した名前 (\Device\HarddiskVolume3\... / \SystemRoot\...)
    sha256  TEXT NOT NULL,          -- 読めなかった時は ''
    -- v2: デジタル署名 (サービスが WinVerifyTrust で調べる。失効は確認しない)
    signer       TEXT,              -- 署名者 (証明書のサブジェクトの表示名)。署名なしは NULL
    sign_status  INTEGER,           -- 1 有効 / 2 署名はあるが信頼できない / 0 なし / -1 ファイルを開けない / NULL 未確認
    sign_kind    INTEGER,           -- 1 埋め込み / 2 カタログ
    sign_error   INTEGER,           -- WinVerifyTrust の結果 (HRESULT)
    UNIQUE (path, sha256)
);
CREATE INDEX IF NOT EXISTS idx_images_sha ON images(sha256);

-- ボリュームのデバイス名とドライブ文字の対応 (file.db と同じ)
CREATE TABLE IF NOT EXISTS volumes (
    device      TEXT PRIMARY KEY,
    dos         TEXT NOT NULL,
    updated_at  INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS image_loads (
    id          INTEGER PRIMARY KEY,
    session_id  INTEGER NOT NULL REFERENCES sessions(id),
    timestamp   INTEGER NOT NULL,   -- FILETIME (UTC, 100ns)
    process_id  INTEGER NOT NULL REFERENCES processes(id),
    image_id    INTEGER NOT NULL REFERENCES images(id),
    base        INTEGER NOT NULL,   -- 読み込んだアドレス
    size        INTEGER NOT NULL,
    properties  INTEGER NOT NULL,   -- IMAGE_INFO.Properties (bit8 カーネル / bit11 別アーキテクチャ /
                                    -- bit12-15 署名レベル / bit16-18 署名の種類 / bit19 一部だけ)
    flags       INTEGER NOT NULL,   -- bit0 パスの切り詰め / bit1 名前なし
    chain_hash  BLOB                -- 改ざん検出用 (chain.rs)
);
CREATE INDEX IF NOT EXISTS idx_il_time ON image_loads(timestamp);
CREATE INDEX IF NOT EXISTS idx_il_proc ON image_loads(process_id);
CREATE INDEX IF NOT EXISTS idx_il_image ON image_loads(image_id);

CREATE TABLE IF NOT EXISTS drop_stats (
    id             INTEGER PRIMARY KEY,
    session_id     INTEGER NOT NULL REFERENCES sessions(id),
    observed_at    INTEGER NOT NULL,
    dropped_total  INTEGER NOT NULL
);
"#;

const VIEWS: &str = r#"
DROP VIEW IF EXISTS image_ops;
CREATE VIEW image_ops AS
SELECT
    l.id, l.timestamp,
    strftime('%Y-%m-%d %H:%M:%f', (l.timestamp - 116444736000000000) / 10000000.0, 'unixepoch')
        || 'Z' AS time_utc,
    p.pid, p.image_path AS process, p.start_utc AS process_start, l.process_id,
    i.path,
    (SELECT v.dos || substr(i.path, length(v.device) + 1) FROM volumes v
      WHERE substr(i.path, 1, length(v.device) + 1) = v.device || '\'
      ORDER BY length(v.device) DESC LIMIT 1) AS dos_path,
    nullif(i.sha256, '') AS sha256,
    i.signer,
    CASE i.sign_status WHEN 1 THEN 'valid' WHEN 2 THEN 'untrusted' WHEN 0 THEN 'none'
                       WHEN -1 THEN 'unreadable' END AS sign_status,
    CASE i.sign_kind WHEN 1 THEN 'embedded' WHEN 2 THEN 'catalog' END AS sign_kind,
    i.sign_error,
    printf('0x%X', l.base) AS base, l.size,
    (l.properties & 256) != 0 AS kernel,
    (l.properties >> 12) & 15 AS signature_level,
    CASE (l.properties >> 12) & 15
        WHEN 0 THEN 'unchecked' WHEN 1 THEN 'unsigned' WHEN 2 THEN 'enterprise'
        WHEN 3 THEN 'custom1' WHEN 4 THEN 'authenticode' WHEN 5 THEN 'custom2'
        WHEN 6 THEN 'store' WHEN 7 THEN 'antimalware' WHEN 8 THEN 'microsoft'
        WHEN 9 THEN 'custom4' WHEN 10 THEN 'custom5' WHEN 11 THEN 'dynamic_codegen'
        WHEN 12 THEN 'windows' WHEN 13 THEN 'custom7' WHEN 14 THEN 'windows_tcb'
        ELSE 'custom6' END AS signature,
    (l.properties >> 16) & 7 AS signature_type,
    l.image_id
FROM image_loads l
JOIN processes p ON p.id = l.process_id
JOIN images i ON i.id = l.image_id;
"#;

/// DB に書く 1 件
struct ImageRecord {
    pid: u32,
    timestamp: i64,
    base: u64,
    size: u64,
    properties: u32,
    flags: u32,
    path: String,
}

impl From<&ImageEvent> for ImageRecord {
    fn from(ev: &ImageEvent) -> Self {
        // ドライバは pid 0 で届くので System に紐付ける
        let pid = if ev.properties & IMAGE_PROP_SYSTEM_MODE != 0 && ev.pid == 0 {
            SYSTEM_PID
        } else {
            ev.pid
        };
        Self {
            pid,
            timestamp: ev.timestamp,
            base: ev.image_base,
            size: ev.image_size,
            properties: ev.properties,
            flags: ev.flags,
            path: String::from_utf16_lossy(ev.path()),
        }
    }
}

enum Msg {
    Image(ImageRecord),
    ProcessStart { pid: u32, time: i64, image: String },
    ProcessExit { pid: u32, time: i64 },
    Dropped(u64),
}

#[derive(Debug, Default)]
pub struct ImageDbStats {
    pub session_id: i64,
    pub inserted: u64,
    pub batches: u64,
    pub app_dropped: u64,
    pub retention_deleted: u64,
    pub flush_ms: u64,
    pub max_flush_ms: u64,
    pub hashes_computed: u64,
    /// hash.db の値を使えた数
    pub hashes_reused: u64,
    pub hash_failed: u64,
    /// デジタル署名を調べたファイルの数
    pub signatures_checked: u64,
    /// カタログを引けずに決められなかった数 (後で調べ直す)
    pub signatures_unknown: u64,
    pub checkpoint_ms: u64,
    pub max_checkpoint_ms: u64,
}

pub struct ImageDbWriter {
    tx: Option<SyncSender<Msg>>,
    thread: Option<JoinHandle<rusqlite::Result<ImageDbStats>>>,
    checkpointer: Option<Checkpointer>,
    signer: Option<Signer>,
    app_dropped: u64,
}

/// 署名を調べるスレッド (止める旗と、調べた数・決められなかった数を返すハンドル)
type Signer = (Arc<AtomicBool>, JoinHandle<(u64, u64)>);

/// 署名を調べるスレッドが、起こされなくても未確認の行を見直す間隔 (決められなかった行の再確認)
const SIGN_RECHECK: Duration = Duration::from_secs(600);
/// 署名の結果をまとめて書く件数 (書き込みスレッドを長く待たせないため小さめ)
const SIGN_CHUNK: usize = 32;

impl ImageDbWriter {
    /// `hash_db` があれば、読み込んだイメージの SHA-256 をそこから引く (無ければ計算する)
    pub fn start(
        path: &Path,
        retention_days: u32,
        hash_db: Option<&Path>,
    ) -> rusqlite::Result<Self> {
        let hash_db = hash_db.map(Path::to_path_buf);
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
        // 署名の確認 (WinVerifyTrust) は時間がかかることがある (OS の起動直後に 1 回の書き込みが
        // 40 秒止まった) ので別スレッドで行う。書き込みスレッドは未確認 (NULL) で入れて起こすだけ
        let sign_conn = open_configured(path)?;
        let (wake_tx, wake_rx) = sync_channel(1);
        let stop = Arc::new(AtomicBool::new(false));
        let signer_stop = stop.clone();
        let signer = std::thread::Builder::new()
            .name("imagedb-signer".into())
            .spawn(move || signer_loop(sign_conn, wake_rx, &signer_stop))
            .expect("spawn imagedb-signer");
        let (tx, rx) = sync_channel(QUEUE_MAX);
        let thread = std::thread::Builder::new()
            .name("imagedb-writer".into())
            .spawn(move || {
                writer_loop(
                    conn,
                    session_id,
                    retention_days,
                    rx,
                    wake_tx,
                    hash_db.as_deref(),
                )
            })
            .expect("spawn imagedb-writer");
        let (stop_tx, stop_rx) = channel();
        let ckpt_conn = Connection::open(path)?;
        ckpt_conn.busy_timeout(Duration::from_secs(5))?;
        let ckpt = std::thread::Builder::new()
            .name("imagedb-checkpoint".into())
            .spawn(move || checkpoint_loop(ckpt_conn, stop_rx, "image"))
            .expect("spawn imagedb-checkpoint");
        Ok(Self {
            tx: Some(tx),
            thread: Some(thread),
            checkpointer: Some((stop_tx, ckpt)),
            signer: Some((stop, signer)),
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

    pub fn push_image(&mut self, ev: &ImageEvent) {
        self.send(Msg::Image(ImageRecord::from(ev)));
    }

    /// プロセスの起動/終了も流して、読み込みを正しいプロセスに紐付ける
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

    pub fn finish(mut self) -> rusqlite::Result<ImageDbStats> {
        let app_dropped = self.app_dropped;
        self.tx.take();
        let mut stats = self
            .thread
            .take()
            .expect("thread")
            .join()
            .expect("imagedb-writer panicked")?;
        stats.app_dropped = app_dropped;
        // 調べ残しは次の起動時に調べる
        if let Some((stop, t)) = self.signer.take() {
            stop.store(true, Ordering::Relaxed);
            (stats.signatures_checked, stats.signatures_unknown) = t.join().unwrap_or_default();
        }
        if let Some((stop, t)) = self.checkpointer.take() {
            drop(stop);
            (stats.checkpoint_ms, stats.max_checkpoint_ms) = t.join().unwrap_or_default();
        }
        Ok(stats)
    }
}

impl Drop for ImageDbWriter {
    fn drop(&mut self) {
        self.tx.take();
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
        if let Some((stop, t)) = self.signer.take() {
            stop.store(true, Ordering::Relaxed);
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
            "image schema v{version} is newer than this app (v{SCHEMA_VERSION})"
        )));
    }
    // v1: 列を足す (SCHEMA の新しいインデックスより先に)
    if (1..SCHEMA_VERSION).contains(&version) {
        crate::log!("image: schema v{version} is upgraded to v{SCHEMA_VERSION}");
    }
    let add_columns: String = if version == 1 {
        V2_COLUMNS
            .iter()
            .map(|c| format!("ALTER TABLE images ADD COLUMN {c};"))
            .collect()
    } else {
        String::new()
    };
    // v2 以前: 「なし」は OS の終了中などカタログを引けない時の誤りがあり得るので、未確認に戻して調べ直す
    let recheck = if (1..3).contains(&version) {
        // v1 の行は元から NULL なので何もしない
        "UPDATE images SET signer = NULL, sign_status = NULL, sign_kind = NULL, sign_error = NULL
         WHERE sign_status = 0;"
    } else {
        ""
    };
    conn.execute_batch(&format!(
        "BEGIN; {add_columns} {recheck} {SCHEMA} {VIEWS} PRAGMA user_version = {SCHEMA_VERSION}; COMMIT;"
    ))?;
    crate::chain::load(&conn, "image_loads")?;
    Ok(conn)
}

/// (パス, SHA-256) → images.id
#[derive(Default)]
struct ImageStore {
    cache: HashMap<(String, String), i64>,
}

const IMAGE_CACHE_MAX: usize = 50_000;

impl ImageStore {
    fn id(
        &mut self,
        stmt: &mut rusqlite::CachedStatement<'_>,
        path: &str,
        sha256: &str,
        sign: Option<&SignInfo>,
    ) -> rusqlite::Result<i64> {
        let key = (path.to_owned(), sha256.to_owned());
        if let Some(&id) = self.cache.get(&key) {
            return Ok(id);
        }
        let id: i64 = stmt.query_row(
            params![
                path,
                sha256,
                sign.and_then(|s| s.signer.as_deref()),
                sign.map(|s| s.status),
                sign.and_then(|s| s.kind),
                sign.map(|s| s.error),
            ],
            |r| r.get(0),
        )?;
        if self.cache.len() >= IMAGE_CACHE_MAX {
            self.cache.clear();
        }
        self.cache.insert(key, id);
        Ok(id)
    }
}

fn writer_loop(
    mut conn: Connection,
    session_id: i64,
    retention_days: u32,
    rx: Receiver<Msg>,
    wake_signer: SyncSender<()>,
    hash_db: Option<&Path>,
) -> rusqlite::Result<ImageDbStats> {
    let mut stats = ImageDbStats {
        session_id,
        ..Default::default()
    };
    let mut chain_prev = crate::chain::load(&conn, "image_loads")?;
    let mut procs = ProcTable::default();
    let mut images = ImageStore::default();
    let mut hashes = HashCache::with_hash_db(hash_db);
    let mut batch: Vec<Msg> = Vec::with_capacity(BATCH_MAX);
    let mut deadline: Option<Instant> = None;
    let mut last_dropped = 0u64;
    let mut next_retention = Instant::now();

    loop {
        if Instant::now() >= next_retention {
            let started = Instant::now();
            crate::slow::begin();
            if let Err(e) = record_volumes(&conn) {
                crate::log!("image: recording volumes failed: {e}");
            }
            match apply_retention(&conn, retention_days) {
                Ok(n) => {
                    stats.retention_deleted += n;
                    if n > 0 {
                        images.cache.clear();
                    }
                }
                Err(e) => crate::log!("image: retention failed: {e}"),
            }
            procs.forget_rows();
            crate::chain::log_head(&conn, "image_loads", "image", &chain_prev);
            let ms = started.elapsed().as_millis() as u64;
            crate::slow::end("image", "retention", 0, ms);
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
                &mut images,
                &mut hashes,
                &batch,
                &mut chain_prev,
            );
            let ms = t.elapsed().as_millis() as u64;
            crate::slow::end("image", "batch", batch.len(), ms);
            stats.flush_ms += ms;
            stats.max_flush_ms = stats.max_flush_ms.max(ms);
            match r {
                Ok((n, unsigned)) => {
                    stats.inserted += n;
                    stats.batches += 1;
                    if unsigned {
                        // 既に起こしてあれば (Full) それでよい
                        let _ = wake_signer.try_send(());
                    }
                }
                Err(e) => {
                    crate::log!("image: batch of {} failed: {e}", batch.len());
                    procs.forget_rows();
                    images.cache.clear();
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

    crate::chain::log_head(&conn, "image_loads", "image", &chain_prev);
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
    stats.hashes_computed = hashes.computed;
    stats.hashes_reused = hashes.reused;
    stats.hash_failed = hashes.failed;
    Ok(stats)
}

/// 1 バッチを書く。書いた行数と、署名が未確認のイメージを入れたかを返す
fn flush(
    conn: &mut Connection,
    session_id: i64,
    procs: &mut ProcTable,
    images: &mut ImageStore,
    hashes: &mut HashCache,
    batch: &[Msg],
    chain: &mut crate::chain::Hash,
) -> rusqlite::Result<(u64, bool)> {
    // ハッシュ計算はトランザクションの外で済ませておく
    let sums: Vec<String> = batch
        .iter()
        .map(|m| match m {
            Msg::Image(r) => hashes.sha256(&r.path).unwrap_or_default(),
            _ => String::new(),
        })
        .collect();
    crate::slow::mark("sha256");
    // 署名は、同じ中身を前に調べた結果が DB にあればそれを使う。無ければ NULL で入れて
    // 署名のスレッドに任せる (ファイルはここでは調べない)
    let mut unsigned = false;
    let sign_infos: Vec<Option<SignInfo>> = batch
        .iter()
        .zip(&sums)
        .map(|(m, sha)| match m {
            Msg::Image(r) if !images.cache.contains_key(&(r.path.clone(), sha.clone())) => {
                let s = known_signature(conn, sha)?;
                unsigned |= s.is_none();
                Ok(s)
            }
            _ => Ok(None),
        })
        .collect::<rusqlite::Result<_>>()?;

    crate::slow::mark("prepare");
    let tx = conn.transaction()?;
    let mut inserted = 0;
    let mut prev = *chain;
    {
        let mut insert = tx.prepare_cached(
            "INSERT INTO image_loads
               (timestamp, base, size, properties, flags,
                session_id, process_id, image_id, chain_hash)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
        )?;
        // 署名は前の版 (v1) で入れた行には無いので、あれば埋める
        let mut image_stmt = tx.prepare_cached(
            "INSERT INTO images (path, sha256, signer, sign_status, sign_kind, sign_error)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)
             ON CONFLICT (path, sha256) DO UPDATE SET
                signer = CASE WHEN images.sign_status IS NULL THEN excluded.signer ELSE images.signer END,
                sign_kind = CASE WHEN images.sign_status IS NULL THEN excluded.sign_kind ELSE images.sign_kind END,
                sign_error = CASE WHEN images.sign_status IS NULL THEN excluded.sign_error ELSE images.sign_error END,
                sign_status = coalesce(images.sign_status, excluded.sign_status)
             RETURNING id",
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

        for ((msg, sha256), sign) in batch.iter().zip(&sums).zip(&sign_infos) {
            match msg {
                Msg::ProcessStart { pid, time, image } => procs.start(*pid, *time, image.clone()),
                Msg::ProcessExit { pid, time } => procs.exit(*pid, *time),
                Msg::Dropped(total) => {
                    drop_stmt.execute(params![session_id, filetime_now(), *total as i64])?;
                }
                Msg::Image(r) => {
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
                    let image_id = images.id(&mut image_stmt, &r.path, sha256, sign.as_ref())?;
                    let mut values = canonical(r, &process, sha256);
                    let hash = crate::chain::link(&prev, &values);
                    values.truncate(CANONICAL_OWN);
                    values.extend([
                        Value::Integer(session_id),
                        Value::Integer(row),
                        Value::Integer(image_id),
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
    Ok((inserted, unsigned))
}

/// 同じ中身 (SHA-256) を前に調べた結果 (DB の記録)。中身が分からない・まだ調べていなければ None
fn known_signature(conn: &Connection, sha256: &str) -> rusqlite::Result<Option<SignInfo>> {
    if sha256.is_empty() {
        return Ok(None);
    }
    conn.prepare_cached(
        "SELECT sign_status, sign_kind, signer, sign_error FROM images
         WHERE sha256 = ?1 AND sign_status IS NOT NULL AND sign_status != -1 LIMIT 1",
    )?
    .query_row([sha256], |r| {
        Ok(SignInfo {
            status: r.get(0)?,
            kind: r.get(1)?,
            signer: r.get(2)?,
            error: r.get::<_, Option<i32>>(3)?.unwrap_or(0),
        })
    })
    .optional()
}

/// イメージのデジタル署名。同じ中身 (SHA-256) はキャッシュか DB の記録を使い、無ければファイルを調べる。
/// None は今は決められない (NULL のままにして、後でまた調べる)
fn signature(
    conn: &Connection,
    signs: &mut SignCache,
    path: &str,
    sha256: &str,
) -> rusqlite::Result<Option<SignInfo>> {
    // 中身が分からない (読めなかった) ものはパスで覚える
    let key = if sha256.is_empty() { path } else { sha256 };
    match signs.get(key) {
        Cached::Known(s) => return Ok(Some(s)),
        Cached::Unknown => return Ok(None),
        Cached::Miss => {}
    }
    let info = match known_signature(conn, sha256)? {
        Some(s) => Some(s),
        None => signs.check(path),
    };
    signs.insert(key.to_owned(), info.clone());
    Ok(info)
}

/// 署名が未確認 (NULL) のイメージを調べて埋める。埋めた数を返す。
/// ファイルを調べる間は DB をロックせず、SIGN_CHUNK 件ずつ短いトランザクションで書く。
/// `stop` が立ったら途中でやめる (残りは次に調べる)
fn backfill_signatures(
    conn: &mut Connection,
    signs: &mut SignCache,
    stop: &AtomicBool,
) -> rusqlite::Result<u64> {
    let rows: Vec<(i64, String, String)> = conn
        .prepare("SELECT id, path, sha256 FROM images WHERE sign_status IS NULL")?
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?
        .collect::<Result<_, _>>()?;
    let mut filled = 0;
    for chunk in rows.chunks(SIGN_CHUNK) {
        let mut results = Vec::with_capacity(chunk.len());
        for (id, path, sha256) in chunk {
            if stop.load(Ordering::Relaxed) {
                break;
            }
            if let Some(s) = signature(conn, signs, path, sha256)? {
                results.push((*id, s));
            }
        }
        if !results.is_empty() {
            let tx = conn.transaction()?;
            {
                // 書き込みスレッドが先に埋めていれば (同じ中身の記録から) そのままにする
                let mut update = tx.prepare_cached(
                    "UPDATE images SET signer = ?2, sign_status = ?3, sign_kind = ?4, sign_error = ?5
                     WHERE id = ?1 AND sign_status IS NULL",
                )?;
                for (id, s) in &results {
                    update.execute(params![id, s.signer, s.status, s.kind, s.error])?;
                }
            }
            tx.commit()?;
            filled += results.len() as u64;
        }
        if stop.load(Ordering::Relaxed) {
            break;
        }
    }
    Ok(filled)
}

/// 署名を調べるスレッド。起動時と、書き込みスレッドに起こされた時と、SIGN_RECHECK ごとに
/// 未確認の行を調べる。調べたファイルの数と決められなかった数を返す
fn signer_loop(mut conn: Connection, wake: Receiver<()>, stop: &AtomicBool) -> (u64, u64) {
    let mut signs = SignCache::default();
    let mut first = true;
    loop {
        match backfill_signatures(&mut conn, &mut signs, stop) {
            Ok(n) if first && n > 0 => {
                crate::log!("image: checked signatures of {n} earlier images");
            }
            Ok(_) => {}
            Err(e) => crate::log!("image: checking signatures failed: {e}"),
        }
        first = false;
        if stop.load(Ordering::Relaxed) {
            break;
        }
        match wake.recv_timeout(SIGN_RECHECK) {
            Ok(()) | Err(RecvTimeoutError::Timeout) => {}
            Err(RecvTimeoutError::Disconnected) => break,
        }
    }
    (signs.checked, signs.unknown_count)
}

/// canonical のうち image_loads 自身の列の数 (残りは参照先を解決した値)
const CANONICAL_OWN: usize = 5;

/// ハッシュチェーンに入れる値の並び。`VERIFY_SELECT` の 3 列目以降と同じ順・同じ型にすること。
fn canonical(r: &ImageRecord, process: &(u32, i64, Option<String>), sha256: &str) -> Vec<Value> {
    vec![
        Value::Integer(r.timestamp),
        Value::Integer(r.base as i64),
        Value::Integer(r.size as i64),
        Value::Integer(r.properties as i64),
        Value::Integer(r.flags as i64),
        Value::Integer(process.0 as i64),
        Value::Integer(process.1),
        process.2.clone().map_or(Value::Null, Value::Text),
        Value::Text(r.path.clone()),
        Value::Text(sha256.to_owned()),
    ]
}

/// 検証用: `SELECT id, chain_hash, <canonical と同じ列>` (chain::verify に渡す)
pub const VERIFY_SELECT: &str = "SELECT l.id, l.chain_hash,
    l.timestamp, l.base, l.size, l.properties, l.flags,
    p.pid, p.start_time, p.image_path, i.path, i.sha256
    FROM image_loads l
    JOIN processes p ON p.id = l.process_id
    JOIN images i ON i.id = l.image_id
    WHERE l.id > ?1 ORDER BY l.id";

/// 保持期間を過ぎた行を少しずつ消す。消した image_loads の行数を返す。
fn apply_retention(conn: &Connection, days: u32) -> rusqlite::Result<u64> {
    if days == 0 {
        return Ok(0);
    }
    let cutoff = filetime_now() - days as i64 * FILETIME_DAY;
    let total = crate::chain::delete_expired_prefix(conn, "image_loads", cutoff, DELETE_CHUNK)?;
    conn.execute(
        "DELETE FROM processes WHERE last_seen < ?1
           AND NOT EXISTS (SELECT 1 FROM image_loads l WHERE l.process_id = processes.id)",
        [cutoff],
    )?;
    if total > 0 {
        conn.execute(
            "DELETE FROM images WHERE NOT EXISTS (SELECT 1 FROM image_loads l WHERE l.image_id = images.id)",
            [],
        )?;
    }
    conn.execute("DELETE FROM drop_stats WHERE observed_at < ?1", [cutoff])?;
    conn.execute(
        "DELETE FROM sessions WHERE ended_at < ?1
           AND NOT EXISTS (SELECT 1 FROM image_loads l WHERE l.session_id = sessions.id)
           AND NOT EXISTS (SELECT 1 FROM drop_stats d WHERE d.session_id = sessions.id)",
        [cutoff],
    )?;
    if total > 0 {
        let mut stmt = conn.prepare("PRAGMA incremental_vacuum")?;
        let mut rows = stmt.query([])?;
        while rows.next()?.is_some() {}
        crate::log!("image: retention removed {total} rows older than {days} days");
    }
    Ok(total)
}

/// `--show-images N`: 直近 N 件を表示する
pub fn show_recent(path: &Path, n: u32) -> rusqlite::Result<()> {
    let conn = Connection::open_with_flags(path, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)?;
    let (loads, images, procs): (i64, i64, i64) = conn.query_row(
        "SELECT (SELECT count(*) FROM image_loads), (SELECT count(*) FROM images),
                (SELECT count(*) FROM processes)",
        [],
        |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
    )?;
    println!(
        "{}: image_loads={loads} images={images} processes={procs}",
        path.display()
    );
    let mut stmt = conn.prepare(
        "SELECT time_utc, pid, process, coalesce(dos_path, path),
                CASE sign_status WHEN 'valid' THEN signer
                                 WHEN 'untrusted' THEN coalesce(signer, '?') || ' (untrusted)'
                                 WHEN 'none' THEN 'unsigned' ELSE coalesce(sign_status, '-') END,
                kernel, sha256
         FROM image_ops ORDER BY id DESC LIMIT ?1",
    )?;
    type Row = (
        String,
        i64,
        Option<String>,
        String,
        String,
        bool,
        Option<String>,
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
        ))
    })?;
    let mut list: Vec<Row> = rows.collect::<Result<_, _>>()?;
    list.reverse();
    for (time, pid, process, path, sig, kernel, sha) in list {
        let exe = process
            .as_deref()
            .and_then(|p| p.rsplit('\\').next())
            .unwrap_or("?");
        let sha = sha.map(|s| s[..16.min(s.len())].to_owned());
        println!(
            "{time} pid={pid:<6} {exe:<20} {}{path} [{sig}] {}",
            if kernel { "(kernel) " } else { "" },
            sha.as_deref().unwrap_or("-")
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rec(pid: u32, ts: i64, path: &str, properties: u32) -> Msg {
        Msg::Image(ImageRecord {
            pid,
            timestamp: ts,
            base: 0x7ff0_0000_0000,
            size: 0x1000,
            properties,
            flags: 0,
            path: path.into(),
        })
    }

    #[test]
    fn writes_links_and_verifies() {
        let dir = std::env::temp_dir().join(format!("xtrace-imagedb-test-{}", std::process::id()));
        let path = dir.join("image.db");
        let _ = std::fs::remove_dir_all(&dir);
        let mut conn = open(&path).unwrap();
        conn.execute(
            "INSERT INTO sessions (id, started_at, started_at_utc, protocol_version) VALUES (1, 0, '', 6)",
            [],
        )
        .unwrap();
        let mut procs = ProcTable::default();
        let mut images = ImageStore::default();
        let mut hashes = HashCache::default();
        // 本物の DLL (署名者が取れる) を 1 つ混ぜる
        let real = crate::sign::tests::nt(&format!(
            r"{}\System32\kernel32.dll",
            std::env::var("SystemRoot").unwrap()
        ));
        // 署名レベル 12 (windows), 種類 2 (カタログ)
        let props = (12 << 12) | (2 << 16);
        let batch = vec![
            Msg::ProcessStart {
                pid: 7,
                time: 100,
                image: "x.exe".into(),
            },
            rec(7, 110, r"\Device\Nowhere\a.dll", props),
            rec(7, 120, r"\Device\Nowhere\a.dll", props),
            rec(7, 130, r"\Device\Nowhere\b.dll", 1 << 12),
            rec(7, 140, &real, props),
        ];
        let mut chain = crate::chain::load(&conn, "image_loads").unwrap();
        // 書き込みはファイルの署名を調べず、未確認 (NULL) で入れて「調べて」と返す
        assert_eq!(
            flush(
                &mut conn,
                1,
                &mut procs,
                &mut images,
                &mut hashes,
                &batch,
                &mut chain
            )
            .unwrap(),
            (4, true)
        );
        let v = crate::chain::verify(&conn, "image_loads", VERIFY_SELECT).unwrap();
        assert_eq!((v.checked, v.broken.is_none(), v.head), (4, true, chain));
        let (n, imgs, sig, unchecked): (i64, i64, String, i64) = conn
            .query_row(
                "SELECT count(*), count(DISTINCT image_id),
                        (SELECT signature FROM image_ops WHERE path LIKE '%b.dll'),
                        (SELECT count(*) FROM images WHERE sign_status IS NULL)
                 FROM image_ops WHERE process = 'x.exe'",
                [],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
            )
            .unwrap();
        assert_eq!((n, imgs, sig.as_str(), unchecked), (4, 3, "unsigned", 3));
        // 署名のスレッドが埋める: 本物の DLL は Microsoft のカタログ署名、存在しないファイルは開けない
        let stop = AtomicBool::new(false);
        let mut signs = SignCache::default();
        assert_eq!(
            backfill_signatures(&mut conn, &mut signs, &stop).unwrap(),
            3
        );
        assert_eq!(
            backfill_signatures(&mut conn, &mut signs, &stop).unwrap(),
            0
        );
        let rows: Vec<(String, Option<String>, Option<String>)> = conn
            .prepare("SELECT path, sign_status, signer FROM image_ops ORDER BY id")
            .unwrap()
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap();
        assert_eq!(rows[0].1.as_deref(), Some("unreadable"));
        assert_eq!(rows[3].1.as_deref(), Some("valid"), "{rows:?}");
        assert!(rows[3].2.as_deref().unwrap_or("").contains("Microsoft"));
        // 同じ中身を別の名前で読み込んだら、書き込みの時に DB の記録から埋める
        let again = vec![rec(7, 150, r"\SystemRoot\System32\kernel32.dll", props)];
        assert_eq!(
            flush(
                &mut conn,
                1,
                &mut procs,
                &mut images,
                &mut hashes,
                &again,
                &mut chain,
            )
            .unwrap(),
            (1, false)
        );
        let st: (Option<String>, i64) = conn
            .query_row(
                "SELECT sign_status, (SELECT count(*) FROM images) FROM image_ops WHERE id = 5",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap();
        assert_eq!(st, (Some("valid".into()), 4));
        // 止める旗が立っていれば調べない (存在しないファイルは「開けない」として埋め、二度と調べない)
        conn.execute("UPDATE images SET sign_status = NULL", [])
            .unwrap();
        let mut signs = SignCache::default();
        assert_eq!(
            backfill_signatures(&mut conn, &mut signs, &AtomicBool::new(true)).unwrap(),
            0
        );
        assert_eq!(
            backfill_signatures(&mut conn, &mut signs, &stop).unwrap(),
            4
        );
        assert_eq!(
            backfill_signatures(&mut conn, &mut signs, &stop).unwrap(),
            0
        );
        let valid: i64 = conn
            .query_row(
                "SELECT count(*) FROM images WHERE sign_status = 1",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(valid, 2);
        // 1601 年の時刻なので保持期間で消える (最新の 1 行は残す)
        assert_eq!(apply_retention(&conn, 7).unwrap(), 4);
        let left: i64 = conn
            .query_row("SELECT count(*) FROM images", [], |r| r.get(0))
            .unwrap();
        assert_eq!(left, 1);
        drop(conn);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn kernel_images_belong_to_system() {
        let mut ev: ImageEvent = unsafe { std::mem::zeroed() };
        ev.properties = IMAGE_PROP_SYSTEM_MODE;
        assert_eq!(ImageRecord::from(&ev).pid, SYSTEM_PID);
        ev.properties = 0;
        ev.pid = 0;
        assert_eq!(ImageRecord::from(&ev).pid, 0);
    }
}
