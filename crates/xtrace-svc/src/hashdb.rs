//! ファイルの中身のハッシュ (hash.db)。他の DB とは別ファイル・別スレッド。
//!
//! - 起動して少し経ったら、固定ドライブのファイルをすべて歩いて SHA-256 を計算する (スキャン)。
//!   2 回目以降はサイズと最終書き込み時刻が記録と違うものだけ計算し直す (止まっていた間の変化を拾う)。
//! - その後はドライバのファイル操作 (作成・書き込み・サイズ変更・削除・名前の変更・ハードリンク) を
//!   きっかけに計算し直す。同じファイルへの続けての操作は少し待ってまとめる。
//! - `file_hashes` は履歴 (行は書き換えない、ハッシュチェーン付き)、`current_files` は今の状態。
//!   名前の変更は新しいパスの行を別に足し、古いパスの行はそのまま残す。
//!
//! スレッド: スキャン / リアルタイムの計算 / 書き込み / チェックポイント。計算するスレッドは
//! 結果を書き込みスレッドへ送るだけで、DB に書くのは書き込みスレッドだけ。

use std::{
    collections::{HashMap, VecDeque},
    fs::{File, OpenOptions},
    io::{ErrorKind, Read},
    os::windows::{
        fs::{MetadataExt, OpenOptionsExt},
        io::AsRawHandle,
    },
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU64, Ordering},
        mpsc::{Receiver, RecvTimeoutError, SyncSender, TrySendError, channel, sync_channel},
    },
    thread::JoinHandle,
    time::{Duration, Instant},
};

use rusqlite::{Connection, OpenFlags, OptionalExtension, params, types::Value};
use sha2::{Digest, Sha256};
use windows_sys::Win32::{
    Foundation::HANDLE,
    Storage::FileSystem::{BY_HANDLE_FILE_INFORMATION, GetDriveTypeW, GetFileInformationByHandle},
    System::Threading::{GetCurrentThread, SetThreadPriority, THREAD_MODE_BACKGROUND_BEGIN},
};
use xtrace_common::{FILE_FLAG_DELETE_CLEARED, FILE_FLAG_DIRECTORY, FileEvent};

use crate::{
    device::{filetime_now, format_filetime},
    filedb::{Checkpointer, FILETIME_DAY, checkpoint_loop, open_configured},
    usn,
};

/// 起動してからスキャンを始めるまで (起動直後の負荷を避ける)
const SCAN_DELAY: Duration = Duration::from_secs(60);
/// 同じファイルへの操作がこの時間止まったら計算する
const DEBOUNCE: Duration = Duration::from_secs(2);
/// 操作が続いていても、最初の操作からこの時間が経ったら計算する (ログのように書き続けるファイル)
const MAX_DELAY: Duration = Duration::from_secs(60);
/// ドライバのイベントから計算スレッドへの送り口の大きさ (超えた分は捨てて数える)
const TRIGGER_QUEUE: usize = 50_000;
/// 計算スレッドから書き込みスレッドへの送り口 (満杯なら計算スレッドが待つ)
const WRITE_QUEUE: usize = 10_000;
const BATCH_MAX: usize = 1000;
const BATCH_INTERVAL: Duration = Duration::from_secs(1);
const RETENTION_CHECK: Duration = Duration::from_secs(3600);
/// 対象のボリュームを調べ直す間隔 (ドライブの追加・取り外し)
const VOLUME_REFRESH: Duration = Duration::from_secs(600);
const DELETE_CHUNK: i64 = 20_000;
const READ_BUF: usize = 1 << 20;

/// クラウドのプレースホルダーなど、読むとダウンロードが始まるファイル (読まずに記録だけする)
const FILE_ATTRIBUTE_OFFLINE: u32 = 0x1000;
const FILE_ATTRIBUTE_RECALL_ON_OPEN: u32 = 0x4_0000;
const FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS: u32 = 0x40_0000;
/// `error` 列: 読まなかった (クラウドのファイルなど)
const ERROR_SKIPPED: i32 = -1;
/// 開けない再解析ポイント (アプリ実行エイリアスなど。開くと ERROR_CANT_ACCESS_FILE 1920)。中身は無いので読まなかった扱い
const ERROR_REPARSE: i32 = -3;
const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;
const ERROR_CANT_ACCESS_FILE: i32 = 1920;

const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000;
const FILE_FLAG_SEQUENTIAL_SCAN: u32 = 0x0800_0000;
const DRIVE_FIXED: u32 = 3;

/// 1: 初版 / 2: current_files にファイル ID とリンクの数 (ハードリンクを 1 回だけ読み、書き込みを他の名前にも反映する)
/// / 3: journals (変更ジャーナルをどこまで読んだか)
pub const SCHEMA_VERSION: i64 = 3;

/// v1 → v2 で current_files に足す列
const V2_COLUMNS: &[&str] = &[
    "volume_serial INTEGER",
    "file_index INTEGER",
    "links INTEGER",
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
    rows_inserted     INTEGER NOT NULL DEFAULT 0,
    triggers_dropped  INTEGER NOT NULL DEFAULT 0  -- 計算が追いつかず捨てたファイル操作の数
);

-- パスは 1 回だけ保存して id で参照する。NTFS に合わせて大文字小文字を区別しない
CREATE TABLE IF NOT EXISTS paths (
    id    INTEGER PRIMARY KEY,
    path  TEXT NOT NULL UNIQUE COLLATE NOCASE   -- NT パス (\Device\HarddiskVolume2\...)
);

-- ボリュームのデバイス名とドライブ文字の対応 (file.db と同じ)。dos_path に使う
CREATE TABLE IF NOT EXISTS volumes (
    device      TEXT PRIMARY KEY,
    dos         TEXT NOT NULL,
    updated_at  INTEGER NOT NULL
);

-- ハッシュの履歴。中身・サイズが変わった時だけ行を足す (同じ中身で書き直しただけなら足さない)
CREATE TABLE IF NOT EXISTS file_hashes (
    id           INTEGER PRIMARY KEY,
    session_id   INTEGER NOT NULL REFERENCES sessions(id),
    timestamp    INTEGER NOT NULL,   -- 記録した時刻 (FILETIME)
    kind         INTEGER NOT NULL,   -- 1 scan 初回の全件 / 2 offline 起動時に見つけた変化・新しいファイル
                                     -- / 3 write 作成・書き換え / 4 rename / 5 link (ハードリンク)
                                     -- / 6 delete / 7 missing 起動時に無くなっていた
                                     -- / 8 linked 同じ実体 (ハードリンク) の別の名前から書き換えられた
    path_id      INTEGER NOT NULL REFERENCES paths(id),
    old_path_id  INTEGER REFERENCES paths(id),   -- rename / link の元のパス (linked は書き込んだ名前)
    size         INTEGER,            -- バイト数
    mtime        INTEGER,            -- 最終書き込み時刻 (FILETIME)
    sha256       TEXT,               -- 小文字の 16 進。計算できなかったら NULL
    error        INTEGER,            -- 計算できなかった理由 (Win32 エラー、-1 = クラウドのファイルなので読まなかった、-3 = 開けない再解析ポイント (アプリ実行エイリアスなど))
    pid          INTEGER,            -- きっかけの操作をしたプロセス (3〜6 のみ)
    event_time   INTEGER,            -- きっかけの操作の時刻 (file.db の file_events.timestamp)
    chain_hash   BLOB                -- 改ざん検出用 (chain.rs)
);
CREATE INDEX IF NOT EXISTS idx_fh_time ON file_hashes(timestamp);
CREATE INDEX IF NOT EXISTS idx_fh_path ON file_hashes(path_id);
CREATE INDEX IF NOT EXISTS idx_fh_old_path ON file_hashes(old_path_id) WHERE old_path_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_fh_sha ON file_hashes(sha256);

-- 今あるファイルの最新の状態 (起動時の差分の確認に使う)。削除・名前の変更で行が消える
CREATE TABLE IF NOT EXISTS current_files (
    path_id     INTEGER PRIMARY KEY REFERENCES paths(id),
    size        INTEGER NOT NULL,
    mtime       INTEGER NOT NULL,
    sha256      TEXT,
    error       INTEGER,
    updated_at  INTEGER NOT NULL,    -- この値を確かめた時刻 (FILETIME)
    hash_ref    INTEGER,             -- 最後に足した file_hashes.id (保持期間で消えていることがある)
    -- v2: ファイルの実体 (GetFileInformationByHandle)。ハードリンクの名前どうしは同じ値になる
    volume_serial INTEGER,
    file_index    INTEGER,
    links         INTEGER            -- ハードリンクの数 (2 以上なら起動時の差分の確認でディレクトリの情報を信じない)
);
CREATE INDEX IF NOT EXISTS idx_cf_sha ON current_files(sha256);
CREATE INDEX IF NOT EXISTS idx_cf_file ON current_files(volume_serial, file_index) WHERE file_index IS NOT NULL;

-- スキャンの記録 (ボリュームごと)。completed = 1 のスキャンが無いボリュームは次も「初回」
CREATE TABLE IF NOT EXISTS scans (
    id          INTEGER PRIMARY KEY,
    session_id  INTEGER NOT NULL REFERENCES sessions(id),
    device      TEXT NOT NULL,
    dos         TEXT NOT NULL,
    started_at  INTEGER NOT NULL,
    ended_at    INTEGER,
    files       INTEGER NOT NULL DEFAULT 0,   -- 見たファイル
    hashed      INTEGER NOT NULL DEFAULT 0,   -- 計算したファイル (記録と同じだったものは数えない)
    failed      INTEGER NOT NULL DEFAULT 0,   -- 読めなかったファイル
    missing     INTEGER NOT NULL DEFAULT 0,   -- 記録にあって無くなっていたファイル
    completed   INTEGER NOT NULL DEFAULT 0
);

-- v3: ボリュームごとの変更ジャーナル (USN ジャーナル) をどこまで反映したか。次の起動ではここから読む
CREATE TABLE IF NOT EXISTS journals (
    device      TEXT PRIMARY KEY,
    journal_id  INTEGER NOT NULL,   -- ジャーナルを作り直すと変わる (変わっていたら読めない)
    next_usn    INTEGER NOT NULL,   -- ここより前の変更は DB に反映済み
    updated_at  INTEGER NOT NULL
);
"#;

const VIEWS: &str = r#"
DROP VIEW IF EXISTS hashes;
CREATE VIEW hashes AS
SELECT
    h.id, h.timestamp,
    strftime('%Y-%m-%d %H:%M:%f', (h.timestamp - 116444736000000000) / 10000000.0, 'unixepoch')
        || 'Z' AS time_utc,
    CASE h.kind WHEN 1 THEN 'scan' WHEN 2 THEN 'offline' WHEN 3 THEN 'write' WHEN 4 THEN 'rename'
                WHEN 5 THEN 'link' WHEN 6 THEN 'delete' WHEN 7 THEN 'missing' WHEN 8 THEN 'linked'
                ELSE h.kind END AS kind,
    a.path,
    (SELECT v.dos || substr(a.path, length(v.device) + 1) FROM volumes v
      WHERE substr(a.path, 1, length(v.device) + 1) = v.device || '\'
      ORDER BY length(v.device) DESC LIMIT 1) AS dos_path,
    b.path AS old_path,
    (SELECT v.dos || substr(b.path, length(v.device) + 1) FROM volumes v
      WHERE substr(b.path, 1, length(v.device) + 1) = v.device || '\'
      ORDER BY length(v.device) DESC LIMIT 1) AS dos_old_path,
    h.size, h.mtime, h.sha256, h.error, h.pid, h.event_time
FROM file_hashes h
JOIN paths a ON a.id = h.path_id
LEFT JOIN paths b ON b.id = h.old_path_id;

DROP VIEW IF EXISTS current_hashes;
CREATE VIEW current_hashes AS
SELECT
    p.path,
    (SELECT v.dos || substr(p.path, length(v.device) + 1) FROM volumes v
      WHERE substr(p.path, 1, length(v.device) + 1) = v.device || '\'
      ORDER BY length(v.device) DESC LIMIT 1) AS dos_path,
    c.size, c.mtime, c.sha256, c.error, c.updated_at, c.links
FROM current_files c
JOIN paths p ON p.id = c.path_id;
"#;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Kind {
    Scan = 1,
    Offline = 2,
    Write = 3,
    Rename = 4,
    Link = 5,
    Delete = 6,
    Missing = 7,
    Linked = 8,
}

/// ドライバのファイル操作から作る、計算スレッドへの依頼
enum Trigger {
    /// 中身が変わったかもしれない (作成・書き込み・サイズ変更)
    Changed { path: String, pid: u32, time: i64 },
    /// 削除の指定 (実際に消えたかは後で確かめる)
    Deleted { path: String, pid: u32, time: i64 },
    /// 名前の変更 / ハードリンク
    Moved {
        old: String,
        new: String,
        dir: bool,
        link: bool,
        pid: u32,
        time: i64,
    },
}

/// 計算した結果
struct Hashed {
    path: String,
    kind: Kind,
    old: Option<String>,
    /// 確かめ始めた時刻。これより新しい記録が既にあれば捨てる (スキャンとリアルタイムの競合)
    observed: i64,
    size: i64,
    mtime: i64,
    sha256: Option<String>,
    error: Option<i32>,
    pid: Option<u32>,
    event_time: Option<i64>,
    /// 開けた時のファイルの実体
    file: Option<FileId>,
    /// ハードリンクの別の名前で読んだ結果を使った (数えるだけ)
    reused: bool,
}

/// ファイルの実体 (ボリュームのシリアル番号・ファイル番号) とハードリンクの数
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct FileId {
    serial: u32,
    index: u64,
    links: u32,
}

/// 書き込みスレッドへの依頼
enum Msg {
    Hashed(Hashed),
    /// パス (とその下) が無くなった
    Gone {
        path: String,
        kind: Kind,
        observed: i64,
        pid: Option<u32>,
        event_time: Option<i64>,
    },
    /// 名前の変更 / ハードリンク: 記録を新しいパスへ写す
    Moved {
        old: String,
        new: String,
        link: bool,
        observed: i64,
        pid: Option<u32>,
        event_time: Option<i64>,
    },
    /// 中身は変わっていないが、実体 (v1 で記録した行には無い) が分かった
    Identity {
        path: String,
        file: FileId,
    },
    /// 変更ジャーナルのこの位置より前は DB に反映した
    Journal {
        device: String,
        id: u64,
        next_usn: i64,
    },
    ScanStart {
        device: String,
        dos: String,
    },
    ScanEnd {
        device: String,
        stats: ScanStats,
    },
}

#[derive(Clone, Copy, Debug, Default)]
struct ScanStats {
    files: u64,
    hashed: u64,
    /// ハードリンクの別の名前で読んだので読まずに済んだ
    reused: u64,
    failed: u64,
    missing: u64,
    completed: bool,
}

#[derive(Debug, Default)]
pub struct HashDbStats {
    pub session_id: i64,
    pub inserted: u64,
    pub hashed: u64,
    pub failed: u64,
    pub triggers_dropped: u64,
    pub retention_deleted: u64,
    pub checkpoint_ms: u64,
    pub max_checkpoint_ms: u64,
}

/// 計算スレッド・スキャンスレッドと共有する数
#[derive(Default)]
struct Counters {
    hashed: AtomicU64,
    failed: AtomicU64,
    reused: AtomicU64,
}

/// 書き込みスレッドへのハンドル
pub struct HashDbWriter {
    triggers: Option<SyncSender<Trigger>>,
    stop: Arc<AtomicBool>,
    /// ファイル操作を取りこぼした: 変更ジャーナルを読み直す
    resync: Arc<AtomicBool>,
    counters: Arc<Counters>,
    realtime: Option<JoinHandle<()>>,
    scanner: Option<JoinHandle<()>>,
    journal: Option<JoinHandle<()>>,
    writer: Option<JoinHandle<rusqlite::Result<HashDbStats>>>,
    checkpointer: Option<Checkpointer>,
    dropped: u64,
}

impl HashDbWriter {
    pub fn start(path: &Path, retention_days: u32) -> rusqlite::Result<Self> {
        let conn = open(path)?;
        let now = filetime_now();
        conn.execute(
            "INSERT INTO sessions (started_at, started_at_utc, host, app_version) VALUES (?1, ?2, ?3, ?4)",
            params![
                now,
                format_filetime(now),
                std::env::var("COMPUTERNAME").ok(),
                env!("CARGO_PKG_VERSION"),
            ],
        )?;
        let session_id = conn.last_insert_rowid();
        if let Err(e) = enable_backup_privilege() {
            crate::log!(
                "hash: cannot enable SeBackupPrivilege ({e}); files denied to SYSTEM are not hashed"
            );
        }
        // DB 自身のフォルダは常に書き換わるので対象から外す
        let exclude: Vec<String> = path
            .parent()
            .and_then(|d| nt_path_of(&d.to_string_lossy()))
            .map(|d| d.to_lowercase())
            .into_iter()
            .collect();

        let stop = Arc::new(AtomicBool::new(false));
        let resync = Arc::new(AtomicBool::new(false));
        let counters = Arc::new(Counters::default());
        let (wtx, wrx) = sync_channel(WRITE_QUEUE);
        let writer = std::thread::Builder::new()
            .name("hashdb-writer".into())
            .spawn(move || writer_loop(conn, session_id, retention_days, wrx))
            .expect("spawn hashdb-writer");

        let (ttx, trx) = sync_channel(TRIGGER_QUEUE);
        let realtime = {
            let (db, wtx, stop, counters, exclude) = (
                path.to_path_buf(),
                wtx.clone(),
                stop.clone(),
                counters.clone(),
                exclude.clone(),
            );
            std::thread::Builder::new()
                .name("hashdb-realtime".into())
                .spawn(move || realtime_loop(&db, trx, wtx, &stop, &counters, &exclude))
                .expect("spawn hashdb-realtime")
        };
        let journal = {
            let (db, wtx, stop, resync, counters, exclude) = (
                path.to_path_buf(),
                wtx.clone(),
                stop.clone(),
                resync.clone(),
                counters.clone(),
                exclude.clone(),
            );
            std::thread::Builder::new()
                .name("hashdb-journal".into())
                .spawn(move || journal_loop(&db, wtx, &stop, &resync, &counters, &exclude))
                .expect("spawn hashdb-journal")
        };
        let scanner = {
            let (db, stop, counters) = (path.to_path_buf(), stop.clone(), counters.clone());
            std::thread::Builder::new()
                .name("hashdb-scan".into())
                .spawn(move || scan_all(&db, wtx, &stop, &counters, &exclude))
                .expect("spawn hashdb-scan")
        };

        let (stop_tx, stop_rx) = channel();
        let ckpt_conn = Connection::open(path)?;
        ckpt_conn.busy_timeout(Duration::from_secs(5))?;
        let ckpt = std::thread::Builder::new()
            .name("hashdb-checkpoint".into())
            .spawn(move || checkpoint_loop(ckpt_conn, stop_rx, "hash"))
            .expect("spawn hashdb-checkpoint");
        Ok(Self {
            triggers: Some(ttx),
            stop,
            resync,
            counters,
            realtime: Some(realtime),
            scanner: Some(scanner),
            journal: Some(journal),
            writer: Some(writer),
            checkpointer: Some((stop_tx, ckpt)),
            dropped: 0,
        })
    }

    /// ドライバがファイル操作を落とした (リングがあふれた)。次の確認で変更ジャーナルから拾い直す
    pub fn missed(&self) {
        self.resync.store(true, Ordering::Relaxed);
    }

    /// ドライバのファイル操作を受け取る (受信スレッドから呼ぶので、絞り込んで送るだけ)
    pub fn push_file(&mut self, ev: &FileEvent) {
        let Some(t) = trigger(ev) else { return };
        if let Some(tx) = &self.triggers
            && let Err(TrySendError::Full(_)) = tx.try_send(t)
        {
            self.dropped += 1;
            self.missed();
        }
    }

    pub fn finish(mut self) -> rusqlite::Result<HashDbStats> {
        let mut stats = self.shutdown().expect("finish once")?;
        stats.triggers_dropped = self.dropped;
        stats.hashed = self.counters.hashed.load(Ordering::Relaxed);
        stats.failed = self.counters.failed.load(Ordering::Relaxed);
        Ok(stats)
    }

    /// 計算を止め、書き込みスレッドが残りを書き終えるのを待つ
    fn shutdown(&mut self) -> Option<rusqlite::Result<HashDbStats>> {
        self.stop.store(true, Ordering::Relaxed);
        self.triggers.take();
        for t in [
            self.realtime.take(),
            self.scanner.take(),
            self.journal.take(),
        ]
        .into_iter()
        .flatten()
        {
            let _ = t.join();
        }
        // 計算スレッドが送り口を閉じたので、書き込みスレッドは残りを書いて終わる
        let result = self
            .writer
            .take()
            .map(|t| t.join().expect("hashdb-writer panicked"));
        let ckpt = self.checkpointer.take().map(|(stop, t)| {
            drop(stop);
            t.join().unwrap_or_default()
        });
        result.map(|r| {
            r.map(|mut s| {
                if let Some((total, max)) = ckpt {
                    (s.checkpoint_ms, s.max_checkpoint_ms) = (total, max);
                }
                s
            })
        })
    }
}

impl Drop for HashDbWriter {
    fn drop(&mut self) {
        let _ = self.shutdown();
    }
}

/// ハッシュに関係するファイル操作だけを依頼にする
fn trigger(ev: &FileEvent) -> Option<Trigger> {
    if ev.status < 0 {
        return None;
    }
    let dir = ev.flags & FILE_FLAG_DIRECTORY != 0;
    let path = || String::from_utf16_lossy(ev.path());
    let (pid, time) = (ev.pid, ev.timestamp);
    match ev.op {
        // 作成: 新しく作った・上書きした (開いただけは除く)
        1 if !dir && matches!(ev.create_result, 0 | 2 | 3) => Some(Trigger::Changed {
            path: path(),
            pid,
            time,
        }),
        2 | 6 if !dir => Some(Trigger::Changed {
            path: path(),
            pid,
            time,
        }),
        3 if ev.flags & FILE_FLAG_DELETE_CLEARED == 0 => Some(Trigger::Deleted {
            path: path(),
            pid,
            time,
        }),
        4 | 7 if ev.new_path_len > 0 => Some(Trigger::Moved {
            old: path(),
            new: String::from_utf16_lossy(ev.new_path()),
            dir,
            link: ev.op == 7,
            pid,
            time,
        }),
        _ => None,
    }
}

pub fn open(path: &Path) -> rusqlite::Result<Connection> {
    let conn = open_configured(path)?;
    let version: i64 = conn.pragma_query_value(None, "user_version", |r| r.get(0))?;
    if version > SCHEMA_VERSION {
        return Err(rusqlite::Error::InvalidParameterName(format!(
            "hash schema v{version} is newer than this app (v{SCHEMA_VERSION})"
        )));
    }
    // v1: 列を足す (SCHEMA の新しいインデックスより先に)
    if (1..SCHEMA_VERSION).contains(&version) {
        crate::log!("hash: schema v{version} is upgraded to v{SCHEMA_VERSION}");
    }
    let add_columns: String = if version == 1 {
        V2_COLUMNS
            .iter()
            .map(|c| format!("ALTER TABLE current_files ADD COLUMN {c};"))
            .collect()
    } else {
        String::new()
    };
    conn.execute_batch(&format!(
        "BEGIN; {add_columns} {SCHEMA} {VIEWS} PRAGMA user_version = {SCHEMA_VERSION}; COMMIT;"
    ))?;
    // 開けない再解析ポイント (アプリ実行エイリアス) を失敗 (1920) から読まなかった扱い (-3) にした。
    // 今の状態の表だけ直す (履歴の file_hashes はチェーンに入っているので書き換えない)
    let n = conn.execute(
        "UPDATE current_files SET error = ?1 WHERE error = ?2",
        params![ERROR_REPARSE, ERROR_CANT_ACCESS_FILE],
    )?;
    if n > 0 {
        crate::log!("hash: {n} unopenable reparse points are marked as not read");
    }
    crate::chain::load(&conn, "file_hashes")?;
    Ok(conn)
}

fn open_read(path: &Path) -> rusqlite::Result<Connection> {
    let conn = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_ONLY)?;
    conn.busy_timeout(Duration::from_secs(5))?;
    Ok(conn)
}

// ---- ボリュームとパス ---------------------------------------------------------------

/// 固定ドライブの (デバイス名, ドライブ文字)。例: (\Device\HarddiskVolume3, C:)
fn fixed_volumes() -> Vec<(String, String)> {
    crate::filedb::current_volumes()
        .into_iter()
        .filter(|(_, dos)| {
            let root: Vec<u16> = format!("{dos}\\").encode_utf16().chain([0]).collect();
            dos.len() == 2 && unsafe { GetDriveTypeW(root.as_ptr()) } == DRIVE_FIXED
        })
        .collect()
}

/// `C:\foo` → `\Device\HarddiskVolume3\foo`
fn nt_path_of(dos_path: &str) -> Option<String> {
    let (drive, rest) = dos_path.split_at_checked(2)?;
    crate::filedb::current_volumes()
        .into_iter()
        .find(|(_, dos)| dos.eq_ignore_ascii_case(drive))
        .map(|(device, _)| format!("{device}{rest}"))
}

/// NT パスのまま開ける Win32 パス
fn win32_path(nt_path: &str) -> String {
    format!(r"\\?\GLOBALROOT{nt_path}")
}

/// `path` が `prefix` そのものか、その下にあるか (どちらも小文字)
fn is_under(path: &str, prefix: &str) -> bool {
    path.strip_prefix(prefix)
        .is_some_and(|rest| rest.is_empty() || rest.starts_with('\\'))
}

/// 対象のボリューム (小文字のデバイス名) と除外するフォルダで絞る
struct Scope {
    devices: Vec<String>,
    exclude: Vec<String>,
    refreshed: Instant,
}

impl Scope {
    fn new(exclude: &[String]) -> Self {
        Self {
            devices: fixed_volumes()
                .into_iter()
                .map(|(d, _)| d.to_lowercase())
                .collect(),
            exclude: exclude.to_vec(),
            refreshed: Instant::now(),
        }
    }

    fn contains(&mut self, path: &str) -> bool {
        if self.refreshed.elapsed() >= VOLUME_REFRESH {
            *self = Self::new(&self.exclude);
        }
        let lower = path.to_lowercase();
        self.devices.iter().any(|d| is_under(&lower, d))
            && !self.exclude.iter().any(|e| is_under(&lower, e))
    }
}

// ---- 計算 -----------------------------------------------------------------------------

/// SeBackupPrivilege を有効にする (FILE_FLAG_BACKUP_SEMANTICS で ACL に関係なく読めるように)
fn enable_backup_privilege() -> std::io::Result<()> {
    crate::guard::enable_privilege("SeBackupPrivilege")
}

/// 開いたファイルの実体・サイズ・最終書き込み時刻 (ディレクトリの情報はハードリンクだと古いことがあるので、ハンドルから取る)
fn identity(f: &File) -> Option<(FileId, i64, i64)> {
    let mut info: BY_HANDLE_FILE_INFORMATION = unsafe { std::mem::zeroed() };
    if unsafe { GetFileInformationByHandle(f.as_raw_handle() as HANDLE, &mut info) } == 0 {
        return None;
    }
    let id = FileId {
        serial: info.dwVolumeSerialNumber,
        index: ((info.nFileIndexHigh as u64) << 32) | info.nFileIndexLow as u64,
        links: info.nNumberOfLinks,
    };
    let size = (((info.nFileSizeHigh as u64) << 32) | info.nFileSizeLow as u64) as i64;
    let w = info.ftLastWriteTime;
    let mtime = (((w.dwHighDateTime as u64) << 32) | w.dwLowDateTime as u64) as i64;
    Some((id, size, mtime))
}

/// 属性を読む権利だけで開いて実体を聞く (中身は読まない)
fn identity_of(path: &Path) -> Option<(FileId, i64, i64)> {
    const FILE_READ_ATTRIBUTES: u32 = 0x80;
    let f = OpenOptions::new()
        .access_mode(FILE_READ_ATTRIBUTES)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
        .open(path)
        .ok()?;
    identity(&f)
}

/// ハードリンクの実体 (シリアル, ファイル番号) → (サイズ, 最終書き込み時刻, SHA-256)。
/// 同じ実体に別の名前で出会ったら、サイズと時刻が同じなら読まずにこれを使う
#[derive(Default)]
struct LinkCache(HashMap<(u32, u64), (i64, i64, String)>);

/// 読み終えた結果: SHA-256・実体・サイズ・時刻・読まずに済んだか
struct HashRead {
    sha256: String,
    file: Option<FileId>,
    size: Option<(i64, i64)>,
    reused: bool,
}

/// 読めなかった時の Win32 エラー。止めるよう言われたら None
fn hash_file(
    path: &str,
    stop: &AtomicBool,
    links: &mut LinkCache,
) -> Result<HashRead, Option<i32>> {
    let os_err = |e: std::io::Error| Some(e.raw_os_error().unwrap_or(-2));
    let mut f: File = OpenOptions::new()
        .read(true)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_SEQUENTIAL_SCAN)
        .open(path)
        .map_err(os_err)?;
    let ident = identity(&f);
    let linked = ident.filter(|(id, _, _)| id.links > 1);
    if let Some((id, size, mtime)) = linked
        && let Some((s, m, sha)) = links.0.get(&(id.serial, id.index))
        && *s == size
        && *m == mtime
    {
        return Ok(HashRead {
            sha256: sha.clone(),
            file: Some(id),
            size: Some((size, mtime)),
            reused: true,
        });
    }
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; READ_BUF];
    loop {
        if stop.load(Ordering::Relaxed) {
            return Err(None);
        }
        let n = match f.read(&mut buf) {
            Ok(n) => n,
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(e) => return Err(os_err(e)),
        };
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    let sha256 = hex(&hasher.finalize());
    if let Some((id, size, mtime)) = linked {
        links
            .0
            .insert((id.serial, id.index), (size, mtime, sha256.clone()));
    }
    Ok(HashRead {
        sha256,
        file: ident.map(|i| i.0),
        size: ident.map(|i| (i.1, i.2)),
        reused: false,
    })
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn skipped(attributes: u32) -> bool {
    attributes
        & (FILE_ATTRIBUTE_OFFLINE
            | FILE_ATTRIBUTE_RECALL_ON_OPEN
            | FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS)
        != 0
}

/// 1 ファイルを計算した結果を作る。止めるよう言われたら None
#[allow(clippy::too_many_arguments)]
fn compute(
    nt_path: &str,
    meta: &std::fs::Metadata,
    kind: Kind,
    old: Option<String>,
    observed: i64,
    origin: Option<(u32, i64)>,
    stop: &AtomicBool,
    counters: &Counters,
    links: &mut LinkCache,
) -> Option<Hashed> {
    let (mut size, mut mtime) = (meta.len() as i64, meta.last_write_time() as i64);
    let mut file = None;
    let mut reused = false;
    let (sha256, error) = if skipped(meta.file_attributes()) {
        (None, Some(ERROR_SKIPPED))
    } else {
        match hash_file(&win32_path(nt_path), stop, links) {
            Ok(r) => {
                let n = if r.reused {
                    &counters.reused
                } else {
                    &counters.hashed
                };
                n.fetch_add(1, Ordering::Relaxed);
                if let Some(s) = r.size {
                    (size, mtime) = s;
                }
                file = r.file;
                reused = r.reused;
                (Some(r.sha256), None)
            }
            Err(None) => return None,
            Err(Some(ERROR_CANT_ACCESS_FILE))
                if meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 =>
            {
                (None, Some(ERROR_REPARSE))
            }
            Err(Some(e)) => {
                counters.failed.fetch_add(1, Ordering::Relaxed);
                (None, Some(e))
            }
        }
    };
    Some(Hashed {
        path: nt_path.to_owned(),
        kind,
        old,
        observed,
        size,
        mtime,
        sha256,
        error,
        pid: origin.map(|o| o.0),
        event_time: origin.map(|o| o.1),
        file,
        reused,
    })
}

// ---- リアルタイム ---------------------------------------------------------------------

struct Pending {
    path: String,
    kind: Kind,
    old: Option<String>,
    /// 中身が変わったはず (サイズと時刻が記録と同じでも計算する)
    changed: bool,
    pid: u32,
    time: i64,
    first: Instant,
    last: Instant,
}

impl Pending {
    fn due(&self) -> Instant {
        (self.last + DEBOUNCE).min(self.first + MAX_DELAY)
    }
}

/// 小文字のパス → 待っている計算
type PendingMap = HashMap<String, Pending>;

fn realtime_loop(
    db: &Path,
    rx: Receiver<Trigger>,
    tx: SyncSender<Msg>,
    stop: &AtomicBool,
    counters: &Counters,
    exclude: &[String],
) {
    let conn = match open_read(db) {
        Ok(c) => c,
        Err(e) => {
            crate::log!("hash: realtime hashing disabled: {e}");
            return;
        }
    };
    let mut scope = Scope::new(exclude);
    let mut pending = PendingMap::new();
    let mut links = LinkCache::default();
    loop {
        if links.0.len() > 100_000 {
            links.0.clear();
        }
        let wait = pending
            .values()
            .map(Pending::due)
            .min()
            .map_or(Duration::from_secs(3600), |d| {
                d.saturating_duration_since(Instant::now())
            });
        match rx.recv_timeout(wait) {
            Ok(t) => {
                accept(t, &mut pending, &mut scope, &tx);
                // 溜まっている分をまとめて受け取ってから計算する
                for _ in 0..TRIGGER_QUEUE {
                    match rx.try_recv() {
                        Ok(t) => accept(t, &mut pending, &mut scope, &tx),
                        Err(_) => break,
                    }
                }
            }
            Err(RecvTimeoutError::Timeout) => {}
            Err(RecvTimeoutError::Disconnected) => break,
        }
        let now = Instant::now();
        let due: Vec<String> = pending
            .iter()
            .filter(|(_, p)| p.due() <= now)
            .map(|(k, _)| k.clone())
            .collect();
        for key in due {
            if stop.load(Ordering::Relaxed) {
                return;
            }
            if let Some(p) = pending.remove(&key)
                && let Some(msg) = check(&conn, p, stop, counters, &mut links)
                && tx.send(msg).is_err()
            {
                return;
            }
        }
    }
}

/// 待ちに足す (既に待っていれば時刻を延ばして中身の変更の印を足す)
fn add(
    pending: &mut PendingMap,
    path: String,
    kind: Kind,
    old: Option<String>,
    changed: bool,
    (pid, time): (u32, i64),
) {
    let now = Instant::now();
    pending
        .entry(path.to_lowercase())
        .and_modify(|p| {
            p.last = now;
            p.changed |= changed;
            p.pid = pid;
            p.time = time;
        })
        .or_insert(Pending {
            path,
            kind,
            old,
            changed,
            pid,
            time,
            first: now,
            last: now,
        });
}

fn accept(t: Trigger, pending: &mut PendingMap, scope: &mut Scope, tx: &SyncSender<Msg>) {
    match t {
        Trigger::Changed { path, pid, time } if scope.contains(&path) => {
            add(pending, path, Kind::Write, None, true, (pid, time))
        }
        // 実際に消えたかは待ってから確かめる (削除の指定は取り消せる)
        Trigger::Deleted { path, pid, time } if scope.contains(&path) => {
            add(pending, path, Kind::Delete, None, false, (pid, time))
        }
        Trigger::Moved {
            old,
            new,
            dir,
            link,
            pid,
            time,
        } => {
            let kind = if link { Kind::Link } else { Kind::Rename };
            match (scope.contains(&old), scope.contains(&new)) {
                (true, true) => {
                    if !link {
                        rekey(pending, &old, &new);
                    }
                    let _ = tx.send(Msg::Moved {
                        old: old.clone(),
                        new: new.clone(),
                        link,
                        observed: filetime_now(),
                        pid: Some(pid),
                        event_time: Some(time),
                    });
                    // 写した記録が今の中身と合っているか確かめる (記録が無ければここで計算する)
                    if !dir {
                        add(pending, new, kind, Some(old), false, (pid, time));
                    }
                }
                // 対象外の場所へ移した: 元のパスからは無くなった
                (true, false) if !link => add(pending, old, Kind::Delete, None, false, (pid, time)),
                // 対象外の場所から移してきた
                (false, true) if !dir => add(pending, new, kind, Some(old), true, (pid, time)),
                _ => {}
            }
        }
        _ => {}
    }
}

/// 名前の変更の前に待っていた計算を新しいパスへ付け替える
fn rekey(pending: &mut PendingMap, old: &str, new: &str) {
    let old_lower = old.to_lowercase();
    let keys: Vec<String> = pending
        .keys()
        .filter(|k| is_under(k, &old_lower))
        .cloned()
        .collect();
    for k in keys {
        if let Some(mut p) = pending.remove(&k) {
            p.path = format!("{new}{}", &p.path[old.len().min(p.path.len())..]);
            pending.insert(p.path.to_lowercase(), p);
        }
    }
}

/// 待っていたパスを確かめる: 無くなっていれば Gone、変わっていれば計算する
fn check(
    conn: &Connection,
    p: Pending,
    stop: &AtomicBool,
    counters: &Counters,
    links: &mut LinkCache,
) -> Option<Msg> {
    let observed = filetime_now();
    let origin = Some((p.pid, p.time));
    let meta = match std::fs::metadata(win32_path(&p.path)) {
        Ok(m) => m,
        Err(e) if e.kind() == ErrorKind::NotFound || e.raw_os_error() == Some(3) => {
            return Some(Msg::Gone {
                path: p.path,
                kind: Kind::Delete,
                observed,
                pid: origin.map(|o| o.0),
                event_time: origin.map(|o| o.1),
            });
        }
        Err(_) => return None,
    };
    if meta.is_dir() {
        return None;
    }
    if !p.changed
        && current(conn, &p.path).is_some_and(|(size, mtime)| {
            size == meta.len() as i64 && mtime == meta.last_write_time() as i64
        })
    {
        return None;
    }
    let kind = if p.kind == Kind::Delete {
        Kind::Write // 削除が取り消された・作り直された
    } else {
        p.kind
    };
    compute(
        &p.path, &meta, kind, p.old, observed, origin, stop, counters, links,
    )
    .map(Msg::Hashed)
}

/// current_files にある (サイズ, 最終書き込み時刻)
fn current(conn: &Connection, path: &str) -> Option<(i64, i64)> {
    conn.prepare_cached(
        "SELECT c.size, c.mtime FROM current_files c JOIN paths p ON p.id = c.path_id WHERE p.path = ?1",
    )
    .and_then(|mut s| s.query_row([path], |r| Ok((r.get(0)?, r.get(1)?))).optional())
    .ok()
    .flatten()
}

// ---- スキャン -------------------------------------------------------------------------

fn scan_all(
    db: &Path,
    tx: SyncSender<Msg>,
    stop: &AtomicBool,
    counters: &Counters,
    exclude: &[String],
) {
    let started = Instant::now();
    while started.elapsed() < SCAN_DELAY {
        if stop.load(Ordering::Relaxed) {
            return;
        }
        std::thread::sleep(Duration::from_millis(500));
    }
    // CPU と I/O の優先度を下げる
    unsafe { SetThreadPriority(GetCurrentThread(), THREAD_MODE_BACKGROUND_BEGIN) };
    let conn = match open_read(db) {
        Ok(c) => c,
        Err(e) => {
            crate::log!("hash: scan disabled: {e}");
            return;
        }
    };
    // ハードリンクの実体ごとの結果は、ボリュームをまたいで使わないが 1 回のスキャンの間は覚えておく
    let mut links = LinkCache::default();
    for (device, dos) in fixed_volumes() {
        if stop.load(Ordering::Relaxed) {
            return;
        }
        let t = Instant::now();
        match scan_volume(
            &conn, &device, &dos, &tx, stop, counters, exclude, &mut links,
        ) {
            Ok(s) => crate::log!(
                "hash: scan of {dos} ({device}) {} in {}s: files={} hashed={} hard links read once={} failed={} missing={}",
                if s.completed { "finished" } else { "stopped" },
                t.elapsed().as_secs(),
                s.files,
                s.hashed,
                s.reused,
                s.failed,
                s.missing
            ),
            Err(e) => crate::log!("hash: scan of {dos} failed: {e}"),
        }
    }
}

/// 小文字のパス → (パス, サイズ, 時刻, ハードリンクの数。実体がまだ分からない (v1 の行・読めなかった行) なら None)
type Snapshot = HashMap<String, (String, i64, i64, Option<i64>)>;

fn snapshot(conn: &Connection, device: &str) -> rusqlite::Result<Snapshot> {
    let mut stmt = conn.prepare(
        "SELECT p.path, c.size, c.mtime, c.links FROM current_files c JOIN paths p ON p.id = c.path_id
          WHERE p.path >= ?1 AND p.path < ?2",
    )?;
    let rows = stmt.query_map(params![format!("{device}\\"), format!("{device}]")], |r| {
        Ok((r.get::<_, String>(0)?, r.get(1)?, r.get(2)?, r.get(3)?))
    })?;
    let mut map = Snapshot::new();
    for row in rows {
        let (path, size, mtime, links) = row?;
        map.insert(path.to_lowercase(), (path, size, mtime, links));
    }
    Ok(map)
}

#[allow(clippy::too_many_arguments)]
fn scan_volume(
    conn: &Connection,
    device: &str,
    dos: &str,
    tx: &SyncSender<Msg>,
    stop: &AtomicBool,
    counters: &Counters,
    exclude: &[String],
    links: &mut LinkCache,
) -> Result<ScanStats, String> {
    let first: bool = conn
        .query_row(
            "SELECT NOT EXISTS (SELECT 1 FROM scans WHERE device = ?1 AND completed = 1)",
            [device],
            |r| r.get(0),
        )
        .map_err(|e| e.to_string())?;
    let mut known = snapshot(conn, device).map_err(|e| e.to_string())?;
    let kind = if first { Kind::Scan } else { Kind::Offline };
    let send = |m: Msg| tx.send(m).map_err(|_| "writer stopped".to_owned());
    send(Msg::ScanStart {
        device: device.to_owned(),
        dos: dos.to_owned(),
    })?;
    let mut stats = ScanStats::default();
    let root = format!(r"\\?\{dos}");
    let device_lower = device.to_lowercase();
    let mut dirs = vec![PathBuf::from(format!(r"{root}\"))];
    'walk: while let Some(dir) = dirs.pop() {
        let Ok(entries) = std::fs::read_dir(&dir) else {
            continue; // System Volume Information など
        };
        for entry in entries.flatten() {
            if stop.load(Ordering::Relaxed) {
                break 'walk;
            }
            let Ok(ft) = entry.file_type() else { continue };
            // ジャンクション・シンボリックリンクはたどらない (同じファイルを 2 回見たり、ループしたりする)
            if ft.is_symlink() {
                continue;
            }
            let full = entry.path();
            let full_str = full.to_string_lossy();
            let Some(rest) = full_str.strip_prefix(&root) else {
                continue;
            };
            let nt = format!("{device}{rest}");
            let lower = nt.to_lowercase();
            if exclude.iter().any(|e| is_under(&lower, e)) {
                continue;
            }
            if ft.is_dir() {
                dirs.push(full);
                continue;
            }
            let Ok(meta) = entry.metadata() else { continue };
            stats.files += 1;
            let mut size = meta.len() as i64;
            let mut mtime = meta.last_write_time() as i64;
            if let Some((_, s, m, l)) = known.remove(&lower) {
                // ハードリンクのディレクトリの情報は、別の名前から書き換えると古いままになる。ファイル自身に聞く。
                // 実体がまだ分からない行 (v1 で記録したもの) は、開いて実体だけ聞き、中身が同じなら読まずに埋める
                let mut found = None;
                match l {
                    Some(l) if l > 1 => {
                        if let Ok(m2) = std::fs::metadata(&full) {
                            (size, mtime) = (m2.len() as i64, m2.last_write_time() as i64);
                        }
                    }
                    Some(_) => {}
                    None => {
                        if let Some((id, s2, m2)) = identity_of(&full) {
                            (size, mtime) = (s2, m2);
                            found = Some(id);
                        }
                    }
                }
                if s == size && m == mtime {
                    if let Some(file) = found {
                        send(Msg::Identity {
                            path: nt.clone(),
                            file,
                        })?;
                    }
                    continue;
                }
            }
            let Some(h) = compute(
                &nt,
                &meta,
                kind,
                None,
                filetime_now(),
                None,
                stop,
                counters,
                links,
            ) else {
                break 'walk;
            };
            match h.error {
                None if h.reused => stats.reused += 1,
                None => stats.hashed += 1,
                Some(ERROR_SKIPPED | ERROR_REPARSE) => {}
                Some(_) => stats.failed += 1,
            }
            send(Msg::Hashed(h))?;
        }
    }
    stats.completed = !stop.load(Ordering::Relaxed);
    if stats.completed {
        // 記録にあって見つからなかったファイル (除外したフォルダの下のものは除く)
        for (lower, (path, ..)) in known {
            if !is_under(&lower, &device_lower) || exclude.iter().any(|e| is_under(&lower, e)) {
                continue;
            }
            if let Err(e) = std::fs::symlink_metadata(win32_path(&path))
                && (e.kind() == ErrorKind::NotFound || e.raw_os_error() == Some(3))
            {
                stats.missing += 1;
                send(Msg::Gone {
                    path,
                    kind: Kind::Missing,
                    observed: filetime_now(),
                    pid: None,
                    event_time: None,
                })?;
            }
        }
    }
    send(Msg::ScanEnd {
        device: device.to_owned(),
        stats,
    })?;
    Ok(stats)
}

// ---- 変更ジャーナル -------------------------------------------------------------------

/// 動いている間に読んだ位置を進める間隔。保存するのは 2 回前に聞いた位置
/// (リアルタイムの計算が待っている分 (最大 60 秒) を飛ばさないため)
const JOURNAL_SAVE: Duration = Duration::from_secs(60);

#[derive(Debug, Default)]
struct CatchUp {
    records: u64,
    files: u64,
    hashed: u64,
    renamed: u64,
    missing: u64,
    completed: bool,
}

/// 起動時に、止まっていた間の変更をジャーナルから拾う。その後は読んだ位置を進め続ける
fn journal_loop(
    db: &Path,
    tx: SyncSender<Msg>,
    stop: &AtomicBool,
    resync: &AtomicBool,
    counters: &Counters,
    exclude: &[String],
) {
    unsafe { SetThreadPriority(GetCurrentThread(), THREAD_MODE_BACKGROUND_BEGIN) };
    let conn = match open_read(db) {
        Ok(c) => c,
        Err(e) => {
            crate::log!("hash: change journal disabled: {e}");
            return;
        }
    };
    let mut volumes: Vec<(String, usn::Volume)> = Vec::new();
    // 最後に保存した位置 (取りこぼした時にここから読み直す)
    let mut positions: HashMap<String, (u64, i64)> = HashMap::new();
    for (device, dos) in fixed_volumes() {
        if stop.load(Ordering::Relaxed) {
            return;
        }
        let (vol, j) = match usn::Volume::open(&dos).and_then(|v| v.query().map(|j| (v, j))) {
            Ok(x) => x,
            Err(e) => {
                crate::log!(
                    "hash: no change journal on {dos} ({e}); changes made while stopped are found by the full scan only"
                );
                continue;
            }
        };
        let saved: Option<(i64, i64)> = conn
            .query_row(
                "SELECT journal_id, next_usn FROM journals WHERE device = ?1",
                [&device],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()
            .unwrap_or(None);
        let gap = |why: &str| {
            crate::log!(
                "hash: change journal of {dos} {why}; changes made while stopped are found by the full scan"
            )
        };
        match saved {
            None => crate::log!(
                "hash: change journal of {dos} is followed from usn {}",
                j.next
            ),
            Some((id, _)) if id as u64 != j.id => gap("was recreated"),
            Some((_, usn)) if usn < j.first => gap(&format!(
                "no longer has the changes since usn {usn} (oldest {})",
                j.first
            )),
            Some((_, usn)) => {
                let t = Instant::now();
                match catch_up(&conn, &vol, &device, j, usn, &tx, stop, counters, exclude) {
                    Ok(s) if !s.completed => return, // 止められた: 位置は進めない
                    Ok(s) => crate::log!(
                        "hash: change journal of {dos} read from usn {usn} to {} in {}ms: records={} files={} hashed={} renamed={} missing={}",
                        j.next,
                        t.elapsed().as_millis(),
                        s.records,
                        s.files,
                        s.hashed,
                        s.renamed,
                        s.missing
                    ),
                    Err(e) => gap(&format!("could not be read ({e})")),
                }
            }
        }
        if tx
            .send(Msg::Journal {
                device: device.clone(),
                id: j.id,
                next_usn: j.next,
            })
            .is_err()
        {
            return;
        }
        positions.insert(device.clone(), (j.id, j.next));
        volumes.push((device, vol));
    }
    if volumes.is_empty() {
        return;
    }
    // 動いている間の変更はリアルタイムで反映するので、読んだ位置を少し遅れて進めておく
    let mut seen: VecDeque<Vec<(String, u64, i64)>> = VecDeque::new();
    let save = |at: Vec<(String, u64, i64)>, positions: &mut HashMap<String, (u64, i64)>| {
        for (device, id, next_usn) in at {
            positions.insert(device.clone(), (id, next_usn));
            let _ = tx.send(Msg::Journal {
                device,
                id,
                next_usn,
            });
        }
    };
    let mut next = Instant::now() + JOURNAL_SAVE;
    loop {
        while Instant::now() < next {
            if stop.load(Ordering::Relaxed) {
                if let Some(at) = seen.pop_front() {
                    save(at, &mut positions);
                }
                return;
            }
            std::thread::sleep(Duration::from_millis(500));
        }
        next += JOURNAL_SAVE;
        // ドライバやこちらの受け取り口があふれて操作を落とした: 保存した位置 (1〜3 分前) から読み直す
        if resync.swap(false, Ordering::Relaxed) {
            for (device, vol) in &volumes {
                let (Some(&(id, from)), Ok(j)) = (positions.get(device), vol.query()) else {
                    continue;
                };
                let dos = device_dos(device).unwrap_or_else(|| device.clone());
                if id != j.id || from < j.first {
                    crate::log!(
                        "hash: dropped file events, but the change journal of {dos} cannot be re-read; the next full scan finds them"
                    );
                    continue;
                }
                let t = Instant::now();
                match catch_up(&conn, vol, device, j, from, &tx, stop, counters, exclude) {
                    Ok(s) => crate::log!(
                        "hash: dropped file events; change journal of {dos} re-read from usn {from} to {} in {}ms: records={} files={} hashed={} renamed={} missing={}",
                        j.next,
                        t.elapsed().as_millis(),
                        s.records,
                        s.files,
                        s.hashed,
                        s.renamed,
                        s.missing
                    ),
                    Err(e) => {
                        crate::log!("hash: re-reading the change journal of {dos} failed: {e}")
                    }
                }
            }
        }
        seen.push_back(
            volumes
                .iter()
                .filter_map(|(d, v)| v.query().ok().map(|j| (d.clone(), j.id, j.next)))
                .collect(),
        );
        if seen.len() > 2
            && let Some(at) = seen.pop_front()
        {
            save(at, &mut positions);
        }
    }
}

/// 今のパスを、`subs` (後から起きたフォルダの名前の変更: 今のパス → 当時のパス) を新しい順に戻して当時のパスにする
fn undo_renames(path: &str, subs: &[(String, String)]) -> String {
    let mut p = path.to_owned();
    for (now, then) in subs {
        if is_under(&p.to_lowercase(), &now.to_lowercase()) {
            p = format!("{then}{}", &p[now.len()..]);
        }
    }
    p
}

/// 記録のパスに、フォルダの名前の変更 (元のパス → 新しいパス、古い順) を当てる
fn redo_renames(path: &str, moves: &[(String, String)]) -> String {
    let mut p = path.to_owned();
    for (old, new) in moves {
        if is_under(&p.to_lowercase(), &old.to_lowercase()) {
            p = format!("{new}{}", &p[old.len()..]);
        }
    }
    p
}

/// フォルダの名前の変更 (古い名前の記録:フォルダ, 元の親, 元の名前, 時刻) を、古い順の (元のパス, 新しいパス, 時刻) にする。
/// ファイル番号からは今のパスしか分からないので、新しい変更から順に当時のパスへ戻して求める
fn dir_moves(
    dirs: Vec<(u64, u64, String, i64)>,
    path_of: &mut impl FnMut(u64) -> Option<String>,
) -> Vec<(String, String, i64)> {
    let mut subs: Vec<(String, String)> = Vec::new();
    let mut moves = Vec::new();
    for (frn, parent, name, time) in dirs.into_iter().rev() {
        let (Some(now), Some(parent_now)) = (path_of(frn), path_of(parent)) else {
            continue; // その後で消えた: 全件スキャンに任せる
        };
        let new = undo_renames(&now, &subs);
        let old = format!(
            "{}\\{name}",
            undo_renames(&parent_now, &subs).trim_end_matches('\\')
        );
        if !old.eq_ignore_ascii_case(&new) {
            subs.push((new.clone(), old.clone()));
            moves.push((old, new, time));
        }
    }
    moves.reverse();
    moves
}

/// ジャーナルの `from` から今までの変更を DB に反映する
#[allow(clippy::too_many_arguments)]
fn catch_up(
    conn: &Connection,
    vol: &usn::Volume,
    device: &str,
    j: usn::Journal,
    from: i64,
    tx: &SyncSender<Msg>,
    stop: &AtomicBool,
    counters: &Counters,
    exclude: &[String],
) -> Result<CatchUp, String> {
    let mut s = CatchUp::default();
    // ファイル番号 → 最後に変わった時刻
    let mut files: HashMap<u64, i64> = HashMap::new();
    // フォルダの名前の変更 (古い名前の記録): (フォルダ, 元の親, 元の名前, 時刻)
    let mut dirs: Vec<(u64, u64, String, i64)> = Vec::new();
    let completed = vol
        .read(
            j.id,
            from,
            j.next,
            |c| {
                s.records += 1;
                if !c.dir {
                    let t = files.entry(c.frn).or_insert(c.time);
                    *t = (*t).max(c.time);
                } else if c.reason & usn::RENAME_OLD_NAME != 0 {
                    dirs.push((c.frn, c.parent, c.name, c.time));
                }
            },
            || stop.load(Ordering::Relaxed),
        )
        .map_err(|e| e.to_string())?;
    if !completed {
        return Ok(s);
    }
    let send = |m: Msg| tx.send(m).map_err(|_| "writer stopped".to_owned());
    let device_lower = device.to_lowercase();
    let in_scope = |p: &str| {
        let l = p.to_lowercase();
        is_under(&l, &device_lower) && !exclude.iter().any(|e| is_under(&l, e))
    };
    let mut paths: HashMap<u64, Option<String>> = HashMap::new();
    let mut path_of = |frn: u64| {
        paths
            .entry(frn)
            .or_insert_with(|| vol.open_by_id(frn).map(|(p, _)| p))
            .clone()
    };

    // 書き込みスレッドへ送ったフォルダの名前の変更は、こちらで読む DB にはまだ入っていないので、DB のパスに当てて使う
    let mut applied: Vec<(String, String)> = Vec::new();
    for (old, new, time) in dir_moves(dirs, &mut path_of) {
        if !in_scope(&old) {
            continue;
        }
        s.renamed += 1;
        applied.push((old.clone(), new.clone()));
        if in_scope(&new) {
            send(Msg::Moved {
                old,
                new,
                link: false,
                observed: filetime_now(),
                pid: None,
                event_time: Some(time),
            })?;
        } else {
            send(Msg::Gone {
                path: old,
                kind: Kind::Missing,
                observed: filetime_now(),
                pid: None,
                event_time: Some(time),
            })?;
        }
    }

    // ファイル: 今の名前と DB にある名前 (ハードリンクならすべて) を確かめる
    let serial = usn::Volume::serial(&device_dos(device).unwrap_or_default());
    let mut names_of = conn
        .prepare(
            "SELECT p.path FROM current_files c JOIN paths p ON p.id = c.path_id
              WHERE c.volume_serial = ?1 AND c.file_index = ?2",
        )
        .map_err(|e| e.to_string())?;
    let mut links = LinkCache::default();
    let mut hash = |path: &str, time: i64, s: &mut CatchUp| -> Result<bool, String> {
        let Ok(meta) = std::fs::metadata(win32_path(path)) else {
            return Ok(true);
        };
        if meta.is_dir() {
            return Ok(true);
        }
        let Some(mut h) = compute(
            path,
            &meta,
            Kind::Offline,
            None,
            filetime_now(),
            None,
            stop,
            counters,
            &mut links,
        ) else {
            return Ok(false);
        };
        h.event_time = Some(time);
        s.hashed += 1;
        send(Msg::Hashed(h))?;
        Ok(true)
    };
    for (frn, time) in files {
        if stop.load(Ordering::Relaxed) {
            s.completed = false;
            return Ok(s);
        }
        s.files += 1;
        let names: Vec<String> = match serial {
            Some(serial) => names_of
                .query_map(params![serial, frn as i64], |r| r.get::<_, String>(0))
                .and_then(|rows| rows.collect::<rusqlite::Result<Vec<_>>>())
                .map_err(|e| e.to_string())?
                .into_iter()
                .map(|n| redo_renames(&n, &applied))
                .collect(),
            None => Vec::new(),
        };
        let now = vol.open_by_id(frn).map(|(p, _)| p).filter(|p| in_scope(p));
        // 記録にある名前で見つかったか
        let known = now.as_ref().is_some_and(|p| {
            names.iter().any(|n| n.eq_ignore_ascii_case(p)) || current(conn, p).is_some()
        });
        let (mut vanished, mut others) = (Vec::new(), Vec::new());
        for n in names {
            if now.as_ref().is_some_and(|p| p.eq_ignore_ascii_case(&n)) || !in_scope(&n) {
                continue;
            }
            match std::fs::symlink_metadata(win32_path(&n)) {
                Err(e) if e.kind() == ErrorKind::NotFound || e.raw_os_error() == Some(3) => {
                    vanished.push(n)
                }
                _ => others.push(n),
            }
        }
        if let Some(p) = &now {
            // 記録に無い名前で見つかり、記録の名前が消えていれば名前の変更
            if !known && !vanished.is_empty() {
                s.renamed += 1;
                send(Msg::Moved {
                    old: vanished.remove(0),
                    new: p.clone(),
                    link: false,
                    observed: filetime_now(),
                    pid: None,
                    event_time: Some(time),
                })?;
            }
            if !hash(p, time, &mut s)? {
                s.completed = false;
                return Ok(s);
            }
        }
        // ハードリンクの他の名前 (消えた後に同じ名前で作り直されたものも)
        for n in others {
            if !hash(&n, time, &mut s)? {
                s.completed = false;
                return Ok(s);
            }
        }
        for n in vanished {
            s.missing += 1;
            send(Msg::Gone {
                path: n,
                kind: Kind::Missing,
                observed: filetime_now(),
                pid: None,
                event_time: Some(time),
            })?;
        }
    }
    s.completed = true;
    Ok(s)
}

/// `\Device\HarddiskVolume2` → `C:`
fn device_dos(device: &str) -> Option<String> {
    crate::filedb::current_volumes()
        .into_iter()
        .find(|(d, _)| d.eq_ignore_ascii_case(device))
        .map(|(_, dos)| dos)
}

// ---- 書き込みスレッド ----------------------------------------------------------------

fn writer_loop(
    mut conn: Connection,
    session_id: i64,
    retention_days: u32,
    rx: Receiver<Msg>,
) -> rusqlite::Result<HashDbStats> {
    let mut stats = HashDbStats {
        session_id,
        ..Default::default()
    };
    let mut chain = crate::chain::load(&conn, "file_hashes")?;
    let mut scans: HashMap<String, i64> = HashMap::new();
    let mut batch: Vec<Msg> = Vec::with_capacity(BATCH_MAX);
    let mut deadline: Option<Instant> = None;
    let mut next_retention = Instant::now();
    loop {
        if Instant::now() >= next_retention {
            if let Err(e) = crate::filedb::record_volumes(&conn) {
                crate::log!("hash: recording volumes failed: {e}");
            }
            match apply_retention(&conn, retention_days) {
                Ok(n) => stats.retention_deleted += n,
                Err(e) => crate::log!("hash: retention failed: {e}"),
            }
            crate::chain::log_head(&conn, "file_hashes", "hash", &chain);
            next_retention = Instant::now() + RETENTION_CHECK;
        }
        let msg = rx.recv_timeout(match deadline {
            Some(d) => d.saturating_duration_since(Instant::now()),
            None => RETENTION_CHECK,
        });
        let closed = match msg {
            Ok(m) => {
                batch.push(m);
                deadline.get_or_insert_with(|| Instant::now() + BATCH_INTERVAL);
                false
            }
            Err(RecvTimeoutError::Timeout) => false,
            Err(RecvTimeoutError::Disconnected) => true,
        };
        let due = deadline.is_some_and(|d| Instant::now() >= d);
        if !batch.is_empty() && (batch.len() >= BATCH_MAX || due || closed) {
            match flush(&mut conn, session_id, &batch, &mut chain, &mut scans) {
                Ok(n) => stats.inserted += n,
                Err(e) => {
                    crate::log!("hash: batch of {} failed: {e}", batch.len());
                    scans.clear();
                }
            }
            batch.clear();
            deadline = None;
        }
        if closed {
            break;
        }
    }
    crate::chain::log_head(&conn, "file_hashes", "hash", &chain);
    let now = filetime_now();
    conn.execute(
        "UPDATE sessions SET ended_at = ?1, ended_at_utc = ?2, rows_inserted = ?3 WHERE id = ?4",
        params![now, format_filetime(now), stats.inserted as i64, session_id],
    )?;
    Ok(stats)
}

/// current_files の 1 行
struct Current {
    path_id: i64,
    path: String,
    size: i64,
    mtime: i64,
    sha256: Option<String>,
    error: Option<i32>,
    updated_at: i64,
    file: Option<FileId>,
}

/// current_files の volume_serial, file_index, links (`at` 列から) を FileId にする
fn file_id(r: &rusqlite::Row<'_>, at: usize) -> rusqlite::Result<Option<FileId>> {
    let (serial, index, links): (Option<i64>, Option<i64>, Option<i64>) =
        (r.get(at)?, r.get(at + 1)?, r.get(at + 2)?);
    Ok(match (serial, index) {
        (Some(s), Some(i)) => Some(FileId {
            serial: s as u32,
            index: i as u64,
            links: links.unwrap_or(1) as u32,
        }),
        _ => None,
    })
}

/// file_hashes に足す 1 行 (パスは DB に入っている文字列)
struct Row<'a> {
    kind: Kind,
    path: (i64, &'a str),
    old: Option<(i64, &'a str)>,
    size: Option<i64>,
    mtime: Option<i64>,
    sha256: Option<&'a str>,
    error: Option<i32>,
    pid: Option<u32>,
    event_time: Option<i64>,
}

struct Tx<'c> {
    tx: rusqlite::Transaction<'c>,
    session_id: i64,
    prev: crate::chain::Hash,
    inserted: u64,
}

impl Tx<'_> {
    /// パス → (paths.id, DB に入っている文字列)
    fn path(&self, path: &str) -> rusqlite::Result<(i64, String)> {
        self.tx
            .prepare_cached(
                "INSERT INTO paths (path) VALUES (?1)
                 ON CONFLICT (path) DO UPDATE SET path = path RETURNING id, path",
            )?
            .query_row([path], |r| Ok((r.get(0)?, r.get(1)?)))
    }

    /// `path` と、その下にあるファイルの current_files
    fn currents(&self, path: &str) -> rusqlite::Result<Vec<Current>> {
        let mut stmt = self.tx.prepare_cached(
            "SELECT c.path_id, p.path, c.size, c.mtime, c.sha256, c.error, c.updated_at,
                    c.volume_serial, c.file_index, c.links
               FROM current_files c JOIN paths p ON p.id = c.path_id
              WHERE p.path = ?1 OR (p.path >= ?1 || '\' AND p.path < ?1 || ']')",
        )?;
        stmt.query_map([path], |r| {
            Ok(Current {
                path_id: r.get(0)?,
                path: r.get(1)?,
                size: r.get(2)?,
                mtime: r.get(3)?,
                sha256: r.get(4)?,
                error: r.get(5)?,
                updated_at: r.get(6)?,
                file: file_id(r, 7)?,
            })
        })?
        .collect()
    }

    fn insert(&mut self, row: Row<'_>) -> rusqlite::Result<i64> {
        let opt_int = |v: Option<i64>| v.map_or(Value::Null, Value::Integer);
        let mut values = vec![
            Value::Integer(filetime_now()),
            Value::Integer(row.kind as i64),
            opt_int(row.size),
            opt_int(row.mtime),
            row.sha256
                .map_or(Value::Null, |s| Value::Text(s.to_owned())),
            opt_int(row.error.map(i64::from)),
            opt_int(row.pid.map(i64::from)),
            opt_int(row.event_time),
            // ここから参照先 (paths) を解決した値
            Value::Text(row.path.1.to_owned()),
            row.old
                .map_or(Value::Null, |(_, p)| Value::Text(p.to_owned())),
        ];
        let hash = crate::chain::link(&self.prev, &values);
        values.truncate(CANONICAL_OWN);
        values.extend([
            Value::Integer(self.session_id),
            Value::Integer(row.path.0),
            opt_int(row.old.map(|o| o.0)),
            Value::Blob(hash.to_vec()),
        ]);
        self.tx
            .prepare_cached(
                "INSERT INTO file_hashes
                   (timestamp, kind, size, mtime, sha256, error, pid, event_time,
                    session_id, path_id, old_path_id, chain_hash)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)",
            )?
            .execute(rusqlite::params_from_iter(values))?;
        self.prev = hash;
        self.inserted += 1;
        Ok(self.tx.last_insert_rowid())
    }

    #[allow(clippy::too_many_arguments)]
    fn set_current(
        &self,
        path_id: i64,
        size: i64,
        mtime: i64,
        sha256: Option<&str>,
        error: Option<i32>,
        updated_at: i64,
        hash_ref: Option<i64>,
        file: Option<FileId>,
    ) -> rusqlite::Result<()> {
        self.tx
            .prepare_cached(
                "INSERT INTO current_files
                   (path_id, size, mtime, sha256, error, updated_at, hash_ref, volume_serial, file_index, links)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)
                 ON CONFLICT (path_id) DO UPDATE SET size = excluded.size, mtime = excluded.mtime,
                   sha256 = excluded.sha256, error = excluded.error, updated_at = excluded.updated_at,
                   hash_ref = coalesce(excluded.hash_ref, hash_ref),
                   volume_serial = coalesce(excluded.volume_serial, volume_serial),
                   file_index = coalesce(excluded.file_index, file_index),
                   links = coalesce(excluded.links, links)",
            )?
            .execute(params![
                path_id,
                size,
                mtime,
                sha256,
                error,
                updated_at,
                hash_ref,
                file.map(|f| f.serial),
                file.map(|f| f.index as i64),
                file.map(|f| f.links),
            ])?;
        Ok(())
    }

    fn remove_current(&self, path_id: i64) -> rusqlite::Result<()> {
        self.tx
            .prepare_cached("DELETE FROM current_files WHERE path_id = ?1")?
            .execute([path_id])?;
        Ok(())
    }

    fn hashed(&mut self, h: &Hashed) -> rusqlite::Result<()> {
        let (path_id, path) = self.path(&h.path)?;
        let cur: Option<(i64, i64, Option<String>, Option<i32>)> = self
            .tx
            .prepare_cached(
                "SELECT size, updated_at, sha256, error FROM current_files WHERE path_id = ?1",
            )?
            .query_row([path_id], |r| {
                Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?))
            })
            .optional()?;
        if let Some((size, updated_at, sha256, error)) = &cur {
            if *updated_at > h.observed {
                return Ok(()); // もっと新しい記録がある
            }
            if *size == h.size && *sha256 == h.sha256 && *error == h.error {
                // 中身は同じ: 確かめた時刻だけ進める
                return self.set_current(
                    path_id,
                    h.size,
                    h.mtime,
                    h.sha256.as_deref(),
                    h.error,
                    h.observed,
                    None,
                    h.file,
                );
            }
        }
        let old = match &h.old {
            Some(o) => Some(self.path(o)?),
            None => None,
        };
        let id = self.insert(Row {
            kind: h.kind,
            path: (path_id, &path),
            old: old.as_ref().map(|(id, p)| (*id, p.as_str())),
            size: Some(h.size),
            mtime: Some(h.mtime),
            sha256: h.sha256.as_deref(),
            error: h.error,
            pid: h.pid,
            event_time: h.event_time,
        })?;
        self.set_current(
            path_id,
            h.size,
            h.mtime,
            h.sha256.as_deref(),
            h.error,
            h.observed,
            Some(id),
            h.file,
        )?;
        // ハードリンク: 同じ実体の他の名前も中身が変わっている (書き込みは 1 つの名前にしか来ない)
        if h.kind == Kind::Write
            && let Some(f) = h.file.filter(|f| f.links > 1)
        {
            self.linked(h, f, (path_id, &path))?;
        }
        Ok(())
    }

    /// 書き込んだ名前と同じ実体を持つ他の名前に、新しい中身の行を足す
    fn linked(&mut self, h: &Hashed, f: FileId, written: (i64, &str)) -> rusqlite::Result<()> {
        let others: Vec<Current> = self
            .tx
            .prepare_cached(
                "SELECT c.path_id, p.path, c.size, c.mtime, c.sha256, c.error, c.updated_at,
                        c.volume_serial, c.file_index, c.links
                   FROM current_files c JOIN paths p ON p.id = c.path_id
                  WHERE c.volume_serial = ?1 AND c.file_index = ?2 AND c.path_id != ?3",
            )?
            .query_map(params![f.serial, f.index as i64, written.0], |r| {
                Ok(Current {
                    path_id: r.get(0)?,
                    path: r.get(1)?,
                    size: r.get(2)?,
                    mtime: r.get(3)?,
                    sha256: r.get(4)?,
                    error: r.get(5)?,
                    updated_at: r.get(6)?,
                    file: file_id(r, 7)?,
                })
            })?
            .collect::<Result<_, _>>()?;
        for c in others {
            if c.updated_at > h.observed
                || (c.size == h.size && c.sha256 == h.sha256 && c.error == h.error)
            {
                continue;
            }
            let id = self.insert(Row {
                kind: Kind::Linked,
                path: (c.path_id, &c.path),
                old: Some(written),
                size: Some(h.size),
                mtime: Some(h.mtime),
                sha256: h.sha256.as_deref(),
                error: h.error,
                pid: h.pid,
                event_time: h.event_time,
            })?;
            self.set_current(
                c.path_id,
                h.size,
                h.mtime,
                h.sha256.as_deref(),
                h.error,
                h.observed,
                Some(id),
                Some(f),
            )?;
        }
        Ok(())
    }

    fn gone(
        &mut self,
        path: &str,
        kind: Kind,
        observed: i64,
        pid: Option<u32>,
        event_time: Option<i64>,
    ) -> rusqlite::Result<()> {
        for c in self.currents(path)? {
            if c.updated_at > observed {
                continue; // 作り直された
            }
            self.insert(Row {
                kind,
                path: (c.path_id, &c.path),
                old: None,
                size: Some(c.size),
                mtime: Some(c.mtime),
                sha256: c.sha256.as_deref(),
                error: c.error,
                pid,
                event_time,
            })?;
            self.remove_current(c.path_id)?;
        }
        Ok(())
    }

    /// 元のパス (とその下) の記録を新しいパスへ写す。元の行は file_hashes に残る
    fn moved(
        &mut self,
        old: &str,
        new: &str,
        link: bool,
        observed: i64,
        pid: Option<u32>,
        event_time: Option<i64>,
    ) -> rusqlite::Result<()> {
        let kind = if link { Kind::Link } else { Kind::Rename };
        for c in self.currents(old)? {
            let target = format!("{new}{}", &c.path[old.len().min(c.path.len())..]);
            let (new_id, new_path) = self.path(&target)?;
            if new_id == c.path_id {
                continue; // 大文字小文字だけの変更
            }
            let id = self.insert(Row {
                kind,
                path: (new_id, &new_path),
                old: Some((c.path_id, &c.path)),
                size: Some(c.size),
                mtime: Some(c.mtime),
                sha256: c.sha256.as_deref(),
                error: c.error,
                pid,
                event_time,
            })?;
            // ハードリンクを作ったら、どちらの名前もリンクが 1 つ増えている
            let file = c.file.map(|f| FileId {
                links: if link { f.links.max(1) + 1 } else { f.links },
                ..f
            });
            self.set_current(
                new_id,
                c.size,
                c.mtime,
                c.sha256.as_deref(),
                c.error,
                observed,
                Some(id),
                file,
            )?;
            if link {
                if let Some(f) = file {
                    self.tx
                        .prepare_cached(
                            "UPDATE current_files SET links = ?3
                              WHERE volume_serial = ?1 AND file_index = ?2",
                        )?
                        .execute(params![f.serial, f.index as i64, f.links])?;
                }
            } else {
                self.remove_current(c.path_id)?;
            }
        }
        Ok(())
    }
}

fn flush(
    conn: &mut Connection,
    session_id: i64,
    batch: &[Msg],
    chain: &mut crate::chain::Hash,
    scans: &mut HashMap<String, i64>,
) -> rusqlite::Result<u64> {
    let mut t = Tx {
        tx: conn.transaction()?,
        session_id,
        prev: *chain,
        inserted: 0,
    };
    for msg in batch {
        match msg {
            Msg::Hashed(h) => t.hashed(h)?,
            Msg::Gone {
                path,
                kind,
                observed,
                pid,
                event_time,
            } => t.gone(path, *kind, *observed, *pid, *event_time)?,
            Msg::Moved {
                old,
                new,
                link,
                observed,
                pid,
                event_time,
            } => t.moved(old, new, *link, *observed, *pid, *event_time)?,
            Msg::Identity { path, file } => {
                t.tx.execute(
                    "UPDATE current_files SET volume_serial = ?2, file_index = ?3, links = ?4
                      WHERE path_id = (SELECT id FROM paths WHERE path = ?1)",
                    params![path, file.serial, file.index as i64, file.links],
                )?;
            }
            Msg::Journal {
                device,
                id,
                next_usn,
            } => {
                t.tx.execute(
                    "INSERT INTO journals (device, journal_id, next_usn, updated_at) VALUES (?1, ?2, ?3, ?4)
                     ON CONFLICT(device) DO UPDATE SET journal_id = excluded.journal_id,
                        next_usn = excluded.next_usn, updated_at = excluded.updated_at",
                    params![device, *id as i64, next_usn, filetime_now()],
                )?;
            }
            Msg::ScanStart { device, dos } => {
                t.tx.execute(
                    "INSERT INTO scans (session_id, device, dos, started_at) VALUES (?1, ?2, ?3, ?4)",
                    params![session_id, device, dos, filetime_now()],
                )?;
                scans.insert(device.clone(), t.tx.last_insert_rowid());
            }
            Msg::ScanEnd { device, stats } => {
                if let Some(id) = scans.remove(device) {
                    t.tx.execute(
                        "UPDATE scans SET ended_at = ?2, files = ?3, hashed = ?4, failed = ?5,
                                missing = ?6, completed = ?7 WHERE id = ?1",
                        params![
                            id,
                            filetime_now(),
                            stats.files as i64,
                            stats.hashed as i64,
                            stats.failed as i64,
                            stats.missing as i64,
                            stats.completed
                        ],
                    )?;
                }
            }
        }
    }
    let (prev, inserted) = (t.prev, t.inserted);
    t.tx.commit()?;
    *chain = prev;
    Ok(inserted)
}

/// canonical のうち file_hashes 自身の列の数 (残りは参照先を解決した値)
const CANONICAL_OWN: usize = 8;

/// 検証用: `SELECT id, chain_hash, <Tx::insert の値と同じ並び>` (chain::verify に渡す)
pub const VERIFY_SELECT: &str = "SELECT h.id, h.chain_hash,
    h.timestamp, h.kind, h.size, h.mtime, h.sha256, h.error, h.pid, h.event_time, a.path, b.path
    FROM file_hashes h
    JOIN paths a ON a.id = h.path_id
    LEFT JOIN paths b ON b.id = h.old_path_id
    WHERE h.id > ?1 ORDER BY h.id";

/// 保持期間を過ぎた履歴を消す (current_files は消さない)。消した行数を返す。
fn apply_retention(conn: &Connection, days: u32) -> rusqlite::Result<u64> {
    if days == 0 {
        return Ok(0);
    }
    let cutoff = filetime_now() - days as i64 * FILETIME_DAY;
    let total = crate::chain::delete_expired_prefix(conn, "file_hashes", cutoff, DELETE_CHUNK)?;
    if total > 0 {
        conn.execute(
            "DELETE FROM paths WHERE NOT EXISTS (SELECT 1 FROM file_hashes h WHERE h.path_id = paths.id)
               AND NOT EXISTS (SELECT 1 FROM file_hashes h WHERE h.old_path_id = paths.id)
               AND NOT EXISTS (SELECT 1 FROM current_files c WHERE c.path_id = paths.id)",
            [],
        )?;
        conn.execute(
            "DELETE FROM sessions WHERE ended_at < ?1
               AND NOT EXISTS (SELECT 1 FROM file_hashes h WHERE h.session_id = sessions.id)
               AND NOT EXISTS (SELECT 1 FROM scans s WHERE s.session_id = sessions.id)",
            [cutoff],
        )?;
        let mut stmt = conn.prepare("PRAGMA incremental_vacuum")?;
        let mut rows = stmt.query([])?;
        while rows.next()?.is_some() {}
        crate::log!("hash: retention removed {total} rows older than {days} days");
    }
    Ok(total)
}

/// `--show-hashes N`: 直近 N 件の履歴と、スキャンの状況を表示する
pub fn show_recent(path: &Path, n: u32) -> rusqlite::Result<()> {
    let conn = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_ONLY)?;
    let (rows, files): (i64, i64) = conn.query_row(
        "SELECT (SELECT count(*) FROM file_hashes), (SELECT count(*) FROM current_files)",
        [],
        |r| Ok((r.get(0)?, r.get(1)?)),
    )?;
    println!(
        "{}: file_hashes={rows} current_files={files}",
        path.display()
    );
    let mut scans = conn.prepare(
        "SELECT dos, device, started_at, ended_at, files, hashed, failed, missing, completed
           FROM scans ORDER BY id DESC LIMIT 5",
    )?;
    let list = scans.query_map([], |r| {
        Ok((
            r.get::<_, String>(0)?,
            r.get::<_, String>(1)?,
            r.get::<_, i64>(2)?,
            r.get::<_, Option<i64>>(3)?,
            r.get::<_, i64>(4)?,
            r.get::<_, i64>(5)?,
            r.get::<_, i64>(6)?,
            r.get::<_, i64>(7)?,
            r.get::<_, bool>(8)?,
        ))
    })?;
    for s in list {
        let (dos, device, start, end, files, hashed, failed, missing, completed) = s?;
        let state = match (end, completed) {
            (None, _) => "running".to_owned(),
            (Some(e), true) => format!("finished {}", format_filetime(e)),
            (Some(e), false) => format!("stopped {}", format_filetime(e)),
        };
        println!(
            "scan {dos} ({device}) started {} {state}: files={files} hashed={hashed} failed={failed} missing={missing}",
            format_filetime(start)
        );
    }
    let mut stmt = conn.prepare(
        "SELECT time_utc, kind, coalesce(dos_path, path), coalesce(dos_old_path, old_path), size, sha256, error, pid
           FROM hashes ORDER BY id DESC LIMIT ?1",
    )?;
    let rows = stmt.query_map([n], |r| {
        Ok((
            r.get::<_, String>(0)?,
            r.get::<_, String>(1)?,
            r.get::<_, String>(2)?,
            r.get::<_, Option<String>>(3)?,
            r.get::<_, Option<i64>>(4)?,
            r.get::<_, Option<String>>(5)?,
            r.get::<_, Option<i64>>(6)?,
            r.get::<_, Option<i64>>(7)?,
        ))
    })?;
    let mut list: Vec<_> = rows.collect::<Result<_, _>>()?;
    list.reverse();
    for (time, kind, path, old, size, sha, error, pid) in list {
        let hash = match (sha, error) {
            (Some(s), _) => s,
            (None, Some(-1)) => "(not read: cloud file)".to_owned(),
            (None, Some(-3)) => {
                "(not read: reparse point such as an app execution alias)".to_owned()
            }
            (None, Some(e)) => format!("(error {e})"),
            (None, None) => "-".to_owned(),
        };
        let pid = pid.map(|p| format!(" pid={p}")).unwrap_or_default();
        let old = old.map(|o| format!(" <- {o}")).unwrap_or_default();
        println!(
            "{time} {kind:<7} {hash} {:>12} {path}{old}{pid}",
            size.map(|s| s.to_string()).unwrap_or_default()
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_db(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("xtrace-hash-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir.join("hash.db")
    }

    fn hashed(path: &str, kind: Kind, observed: i64, sha: &str, size: i64) -> Msg {
        Msg::Hashed(Hashed {
            path: path.to_owned(),
            kind,
            old: None,
            observed,
            size,
            mtime: observed,
            sha256: Some(sha.to_owned()),
            error: None,
            pid: Some(4),
            event_time: Some(observed),
            file: None,
            reused: false,
        })
    }

    fn history(conn: &Connection) -> Vec<(String, String, Option<String>, Option<String>)> {
        conn.prepare("SELECT kind, path, old_path, sha256 FROM hashes ORDER BY id")
            .unwrap()
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap()
    }

    fn currents(conn: &Connection) -> Vec<(String, Option<String>)> {
        conn.prepare("SELECT path, sha256 FROM current_hashes ORDER BY path")
            .unwrap()
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap()
    }

    #[test]
    fn records_history_and_current_state() {
        let path = temp_db("flow");
        let mut conn = open(&path).unwrap();
        conn.execute(
            "INSERT INTO sessions (started_at, started_at_utc) VALUES (0, '')",
            [],
        )
        .unwrap();
        let mut chain = crate::chain::load(&conn, "file_hashes").unwrap();
        let mut scans = HashMap::new();
        let v = r"\Device\HarddiskVolume3";
        let batch = vec![
            hashed(&format!(r"{v}\a.txt"), Kind::Scan, 10, "aa", 1),
            hashed(&format!(r"{v}\dir\b.txt"), Kind::Scan, 10, "bb", 2),
            // 同じ中身: 行は足さない
            hashed(&format!(r"{v}\A.TXT"), Kind::Write, 20, "aa", 1),
            // 古い観測 (スキャンが遅れて届いた): 捨てる
            hashed(&format!(r"{v}\a.txt"), Kind::Offline, 5, "old", 1),
            hashed(&format!(r"{v}\a.txt"), Kind::Write, 30, "a2", 3),
            Msg::Moved {
                old: format!(r"{v}\dir"),
                new: format!(r"{v}\moved"),
                link: false,
                observed: 40,
                pid: Some(8),
                event_time: Some(40),
            },
            Msg::Gone {
                path: format!(r"{v}\a.txt"),
                kind: Kind::Delete,
                observed: 50,
                pid: Some(8),
                event_time: Some(50),
            },
        ];
        let n = flush(&mut conn, 1, &batch, &mut chain, &mut scans).unwrap();
        assert_eq!(n, 5);
        let a = format!(r"{v}\a.txt");
        let b = format!(r"{v}\dir\b.txt");
        let moved = format!(r"{v}\moved\b.txt");
        let s = |x: &str| Some(x.to_owned());
        assert_eq!(
            history(&conn),
            vec![
                ("scan".into(), a.clone(), None, s("aa")),
                ("scan".into(), b.clone(), None, s("bb")),
                ("write".into(), a.clone(), None, s("a2")),
                ("rename".into(), moved.clone(), s(&b), s("bb")),
                ("delete".into(), a.clone(), None, s("a2")),
            ]
        );
        assert_eq!(currents(&conn), vec![(moved, s("bb"))]);
        let report = crate::chain::verify(&conn, "file_hashes", VERIFY_SELECT).unwrap();
        assert!(report.broken.is_none(), "{:?}", report.broken);
        assert_eq!(report.checked, 5);
    }

    #[test]
    fn hashes_files_and_matches_paths() {
        let path = temp_db("file");
        let file = path.with_file_name("x.bin");
        std::fs::write(&file, b"abc").unwrap();
        let stop = AtomicBool::new(false);
        assert_eq!(
            hash_file(&file.to_string_lossy(), &stop, &mut LinkCache::default())
                .unwrap()
                .sha256,
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert!(is_under(r"\device\v1\a\b", r"\device\v1\a"));
        assert!(is_under(r"\device\v1\a", r"\device\v1\a"));
        assert!(!is_under(r"\device\v1\ab", r"\device\v1\a"));
        let mut pending = PendingMap::new();
        let now = Instant::now();
        for p in [r"\D\old\x", r"\D\older"] {
            pending.insert(
                p.to_lowercase(),
                Pending {
                    path: p.into(),
                    kind: Kind::Write,
                    old: None,
                    changed: true,
                    pid: 1,
                    time: 1,
                    first: now,
                    last: now,
                },
            );
        }
        rekey(&mut pending, r"\D\old", r"\D\new");
        let mut keys: Vec<_> = pending.keys().cloned().collect();
        keys.sort();
        assert_eq!(keys, vec![r"\d\new\x".to_owned(), r"\d\older".to_owned()]);
    }

    #[test]
    fn replays_folder_renames_from_the_journal() {
        // 1: 0 (ルート) \a\x → \a\y、2: \a → \b (今は \b\y)。どちらの順でも当時のパスで写す
        let root = r"\Device\HarddiskVolume2\".to_owned();
        let now: HashMap<u64, String> = [
            (0, root.clone()),
            (1, format!(r"{root}b")),
            (2, format!(r"{root}b\y")),
        ]
        .into();
        let mut path_of = |f: u64| now.get(&f).cloned();
        let v = r"\Device\HarddiskVolume2";
        let dirs = vec![(2, 1, "x".to_owned(), 10), (1, 0, "a".to_owned(), 20)];
        assert_eq!(
            dir_moves(dirs, &mut path_of),
            vec![
                (format!(r"{v}\a\x"), format!(r"{v}\a\y"), 10),
                (format!(r"{v}\a"), format!(r"{v}\b"), 20),
            ]
        );
        // 逆の順: \a → \b の後で \b\x → \b\y
        let dirs = vec![(1, 0, "a".to_owned(), 10), (2, 1, "x".to_owned(), 20)];
        let moves = dir_moves(dirs, &mut path_of);
        assert_eq!(
            moves,
            vec![
                (format!(r"{v}\a"), format!(r"{v}\b"), 10),
                (format!(r"{v}\b\x"), format!(r"{v}\b\y"), 20),
            ]
        );
        // DB にある古いパスに当てると今のパスになる
        let applied: Vec<_> = moves.into_iter().map(|(o, n, _)| (o, n)).collect();
        assert_eq!(
            redo_renames(&format!(r"{v}\A\x\f.txt"), &applied),
            format!(r"{v}\b\y\f.txt")
        );
        assert_eq!(
            redo_renames(&format!(r"{v}\ab\f.txt"), &applied),
            format!(r"{v}\ab\f.txt")
        );
    }

    #[test]
    fn hard_links_are_read_once_and_kept_in_step() {
        // 実際のハードリンク: 2 つ目の名前は読まずに同じ値を使う
        let db = temp_db("links");
        let a = db.with_file_name("a.bin");
        let b = db.with_file_name("b.bin");
        std::fs::write(&a, b"abc").unwrap();
        std::fs::hard_link(&a, &b).unwrap();
        let stop = AtomicBool::new(false);
        let counters = Counters::default();
        let mut links = LinkCache::default();
        let mut run = |p: &Path| {
            let nt = nt_path_of(&p.to_string_lossy()).unwrap();
            let meta = std::fs::metadata(p).unwrap();
            compute(
                &nt,
                &meta,
                Kind::Scan,
                None,
                1,
                None,
                &stop,
                &counters,
                &mut links,
            )
            .unwrap()
        };
        let (ha, hb) = (run(&a), run(&b));
        assert_eq!(ha.sha256, hb.sha256);
        assert!(!ha.reused && hb.reused);
        assert_eq!(ha.file.unwrap().links, 2);
        assert_eq!(ha.file.map(|f| f.index), hb.file.map(|f| f.index));

        // 書き込みは同じ実体の他の名前にも行を足す
        let mut conn = open(&db).unwrap();
        conn.execute(
            "INSERT INTO sessions (started_at, started_at_utc) VALUES (0, '')",
            [],
        )
        .unwrap();
        let mut chain = crate::chain::load(&conn, "file_hashes").unwrap();
        let f = Some(FileId {
            serial: 7,
            index: 42,
            links: 2,
        });
        let msg = |path: &str, kind, observed, sha: &str| {
            let Msg::Hashed(mut h) = hashed(path, kind, observed, sha, 3) else {
                unreachable!()
            };
            h.file = f;
            Msg::Hashed(h)
        };
        let v = r"\Device\HarddiskVolume3";
        let (x, y) = (format!(r"{v}\a.dll"), format!(r"{v}\sxs\a.dll"));
        let batch = vec![
            msg(&x, Kind::Scan, 10, "old"),
            msg(&y, Kind::Scan, 10, "old"),
            msg(&x, Kind::Write, 20, "new"),
        ];
        flush(&mut conn, 1, &batch, &mut chain, &mut HashMap::new()).unwrap();
        let s = |v: &str| Some(v.to_owned());
        assert_eq!(
            history(&conn),
            vec![
                ("scan".into(), x.clone(), None, s("old")),
                ("scan".into(), y.clone(), None, s("old")),
                ("write".into(), x.clone(), None, s("new")),
                ("linked".into(), y.clone(), s(&x), s("new")),
            ]
        );
        assert_eq!(currents(&conn), vec![(x, s("new")), (y, s("new"))]);
        assert!(
            crate::chain::verify(&conn, "file_hashes", VERIFY_SELECT)
                .unwrap()
                .broken
                .is_none()
        );
    }

    #[test]
    fn app_execution_aliases_are_not_failures() {
        // アプリ実行エイリアス (WindowsApps の 0 バイトの再解析ポイント)。無いマシンでは確かめない
        let Some(dir) =
            std::env::var_os("LOCALAPPDATA").map(|d| Path::new(&d).join(r"Microsoft\WindowsApps"))
        else {
            return;
        };
        let Some(alias) = std::fs::read_dir(&dir).ok().and_then(|mut it| {
            it.find_map(|e| {
                let e = e.ok()?;
                let m = e.metadata().ok()?;
                (m.is_file() && m.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0)
                    .then(|| e.path())
            })
        }) else {
            return;
        };
        let nt = nt_path_of(&alias.to_string_lossy()).unwrap();
        let meta = std::fs::symlink_metadata(&alias).unwrap();
        let counters = Counters::default();
        let h = compute(
            &nt,
            &meta,
            Kind::Scan,
            None,
            1,
            None,
            &AtomicBool::new(false),
            &counters,
            &mut LinkCache::default(),
        )
        .unwrap();
        assert_eq!(
            (h.sha256.as_deref(), h.error),
            (None, Some(ERROR_REPARSE)),
            "{}",
            alias.display()
        );
        assert_eq!(counters.failed.load(Ordering::Relaxed), 0);
    }
}
