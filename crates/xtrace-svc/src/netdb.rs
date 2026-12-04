//! ネットワーク通信の保存先 (network.db)。別ファイル・別スレッド。
//! 通信の始まり (WFP の ALE_FLOW_ESTABLISHED) を 1 行ずつ `flows` に入れ、
//! `processes` (pid + 開始時刻) に紐付ける (images.db などと同じ作り)。

use std::{
    collections::{HashMap, VecDeque},
    net::IpAddr,
    path::Path,
    sync::mpsc::{Receiver, RecvTimeoutError, SyncSender, TrySendError, channel, sync_channel},
    thread::JoinHandle,
    time::{Duration, Instant},
};

use rusqlite::{Connection, params, types::Value};
use xtrace_common::{EventKind, NetEvent, ProcessEvent};

use crate::{
    device::{filetime_now, format_filetime},
    dns::DnsQuery,
    filedb::{Checkpointer, FILETIME_DAY, ProcTable, checkpoint_loop, open_configured},
    recorder::format_addr,
};

const BATCH_MAX: usize = 1000;
const BATCH_INTERVAL: Duration = Duration::from_secs(1);
const QUEUE_MAX: usize = 50_000;
const RETENTION_CHECK: Duration = Duration::from_secs(3600);
const DELETE_CHUNK: i64 = 20_000;
/// 通信を書く前に名前 (DNS の応答) の到着を待つ時間 (FILETIME の単位)。
/// ETW は 1 秒ごとにまとめて届くのと、ドライバのリングも 1 秒ごとに読むため
const NAME_WAIT: i64 = 3 * 10_000_000;
/// 名前を覚えておく時間 (DNS の TTL は見ていない。長く使う接続先もあるので長め)
const NAME_TTL: i64 = 24 * 3600 * 10_000_000;
/// 覚えておくアドレスの数の上限
const NAME_CACHE_MAX: usize = 100_000;
/// 中身と終わりを紐付けるために覚えておく通信の数の上限
const FLOW_ROWS_MAX: usize = 500_000;
/// IP パケットを書く前に待つ時間。TCP の SYN などは通信の始まり (ALE) より先に届くので、
/// 通信の行が先に書かれるよう NAME_WAIT より長く待つ
const PACKET_WAIT: i64 = NAME_WAIT + 2 * 10_000_000;
/// 通信に紐付かないパケット (サービスの起動前からの通信など) で IP ヘッダを読めないものに残すバイト数
const UNPARSED_KEEP: usize = 64;

/// 1: 初版
/// 2: packets (IP 層で取った本物のパケット)
/// 3: dns_messages / dns_records / ip_owners / tls_handshakes / tls_certs (通信の相手の詳しい情報)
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
    server_name  TEXT,               -- 最初の送信データの TLS SNI / HTTP Host (無ければ NULL)
    chain_hash   BLOB                -- 改ざん検出用 (chain.rs)
);
CREATE INDEX IF NOT EXISTS idx_flows_time ON flows(timestamp);
CREATE INDEX IF NOT EXISTS idx_flows_proc ON flows(process_id);
CREATE INDEX IF NOT EXISTS idx_flows_remote ON flows(remote_addr);

-- 通信の中身 (1 通信・片方向あたり上限まで)。flow_ref は flows.id (保持期間で flows が先に消えることがあるので外部キーにしない)
CREATE TABLE IF NOT EXISTS flow_data (
    id               INTEGER PRIMARY KEY,
    session_id       INTEGER NOT NULL REFERENCES sessions(id),
    timestamp        INTEGER NOT NULL,
    flow_id          INTEGER NOT NULL,   -- flows.flow_id
    flow_ref         INTEGER NOT NULL,
    direction        INTEGER NOT NULL,   -- 0 送信 / 1 受信
    offset           INTEGER NOT NULL,   -- この向きで何バイト目からか (TCP はストリーム上の位置)
    flags            INTEGER NOT NULL,   -- bit0 データグラム (1 行 1 パケット) / bit1 切り詰め
    original_length  INTEGER NOT NULL,   -- 本来のバイト数 (data より長いことがある)
    data             BLOB    NOT NULL,
    chain_hash       BLOB
);
CREATE INDEX IF NOT EXISTS idx_fd_flow ON flow_data(flow_ref);
CREATE INDEX IF NOT EXISTS idx_fd_time ON flow_data(timestamp);

-- 通信の終わり (WFP がフローを消した時)
CREATE TABLE IF NOT EXISTS flow_ends (
    id          INTEGER PRIMARY KEY,
    session_id  INTEGER NOT NULL REFERENCES sessions(id),
    timestamp   INTEGER NOT NULL,
    flow_id     INTEGER NOT NULL,   -- flows.flow_id
    flow_ref    INTEGER NOT NULL,
    bytes_out   INTEGER NOT NULL,   -- 送ったデータのバイト数 (TCP はストリーム、UDP などはペイロード)
    bytes_in    INTEGER NOT NULL,
    chain_hash  BLOB
);
CREATE INDEX IF NOT EXISTS idx_fe_flow ON flow_ends(flow_ref);
CREATE INDEX IF NOT EXISTS idx_fe_time ON flow_ends(timestamp);

-- 名前解決 (ETW の Microsoft-Windows-DNS-Client。プロセスは名前解決を呼んだアプリ)
CREATE TABLE IF NOT EXISTS dns_queries (
    id          INTEGER PRIMARY KEY,
    session_id  INTEGER NOT NULL REFERENCES sessions(id),
    timestamp   INTEGER NOT NULL,   -- FILETIME (UTC, 100ns)
    process_id  INTEGER NOT NULL REFERENCES processes(id),
    name        TEXT    NOT NULL,   -- 問い合わせた名前
    qtype       INTEGER NOT NULL,   -- 1 A / 28 AAAA / 5 CNAME / 12 PTR / 65 HTTPS など
    status      INTEGER NOT NULL,   -- 0 成功 / 9003 名前なし / 1460 タイムアウトなど
    addresses   TEXT    NOT NULL,   -- 応答の IP アドレス (カンマ区切り)
    results     TEXT    NOT NULL,   -- OS の書いた結果の文字列 (CNAME を含む)
    chain_hash  BLOB
);
CREATE INDEX IF NOT EXISTS idx_dns_time ON dns_queries(timestamp);
CREATE INDEX IF NOT EXISTS idx_dns_proc ON dns_queries(process_id);
CREATE INDEX IF NOT EXISTS idx_dns_name ON dns_queries(name);

-- IP 層で取った本物のパケット (IP ヘッダから)。flow_ref は 5 タプルで紐付けた flows.id (分からなければ NULL)。
-- 中身は 1 通信・片方向あたり保存の上限 (flow_data と同じ) まで、それを超えた分と紐付かないものはヘッダだけ
CREATE TABLE IF NOT EXISTS packets (
    id               INTEGER PRIMARY KEY,
    session_id       INTEGER NOT NULL REFERENCES sessions(id),
    timestamp        INTEGER NOT NULL,
    flow_ref         INTEGER,
    direction        INTEGER NOT NULL,   -- 0 送信 / 1 受信
    ip_version       INTEGER NOT NULL,   -- 4 / 6
    protocol         INTEGER NOT NULL,   -- IP のプロトコル番号 (読めなければ 0)
    local_addr       TEXT    NOT NULL,
    local_port       INTEGER NOT NULL,
    remote_addr      TEXT    NOT NULL,
    remote_port      INTEGER NOT NULL,
    flags            INTEGER NOT NULL,   -- bit1 切り詰め / bit3 IP ヘッダなし (受信で IP ヘッダまで戻れなかった)
    original_length  INTEGER NOT NULL,   -- 本来のバイト数 (data より長いことがある)
    data             BLOB    NOT NULL,
    chain_hash       BLOB
);
CREATE INDEX IF NOT EXISTS idx_pk_flow ON packets(flow_ref);
CREATE INDEX IF NOT EXISTS idx_pk_time ON packets(timestamp);

-- DNS の応答 1 つ 1 行 (dig の 1 回分)。source 1 = 取った通信の中の応答 (flow_ref はその通信)、2 = xtrace が自分で問い合わせた
CREATE TABLE IF NOT EXISTS dns_messages (
    id          INTEGER PRIMARY KEY,
    session_id  INTEGER NOT NULL REFERENCES sessions(id),
    timestamp   INTEGER NOT NULL,
    source      INTEGER NOT NULL,
    flow_ref    INTEGER,
    server      TEXT    NOT NULL,   -- 応答した DNS サーバー
    qname       TEXT    NOT NULL,
    qtype       INTEGER NOT NULL,
    rcode       INTEGER NOT NULL,   -- 0 NOERROR / 2 SERVFAIL / 3 NXDOMAIN など
    flags       INTEGER NOT NULL,   -- ヘッダの 2 バイト目 (QR AA TC RD RA AD CD)
    raw         BLOB    NOT NULL,   -- 応答のメッセージそのまま
    chain_hash  BLOB
);
CREATE INDEX IF NOT EXISTS idx_dm_qname ON dns_messages(qname);
CREATE INDEX IF NOT EXISTS idx_dm_time ON dns_messages(timestamp);

-- 応答の各レコード (dig の ANSWER / AUTHORITY / ADDITIONAL)。message_ref は dns_messages.id
CREATE TABLE IF NOT EXISTS dns_records (
    id           INTEGER PRIMARY KEY,
    message_ref  INTEGER NOT NULL,
    timestamp    INTEGER NOT NULL,
    section      INTEGER NOT NULL,   -- 1 ANSWER / 2 AUTHORITY / 3 ADDITIONAL
    name         TEXT    NOT NULL,
    type         INTEGER NOT NULL,
    ttl          INTEGER NOT NULL,
    data         TEXT    NOT NULL,   -- dig と同じような書き方
    chain_hash   BLOB
);
CREATE INDEX IF NOT EXISTS idx_dr_msg ON dns_records(message_ref);
CREATE INDEX IF NOT EXISTS idx_dr_name ON dns_records(name);
CREATE INDEX IF NOT EXISTS idx_dr_data ON dns_records(data);
CREATE INDEX IF NOT EXISTS idx_dr_time ON dns_records(timestamp);

-- IP アドレスの持ち主 (RDAP)
CREATE TABLE IF NOT EXISTS ip_owners (
    id          INTEGER PRIMARY KEY,
    session_id  INTEGER NOT NULL REFERENCES sessions(id),
    timestamp   INTEGER NOT NULL,
    addr        TEXT    NOT NULL,   -- 調べたアドレス
    url         TEXT    NOT NULL,
    status      INTEGER NOT NULL,   -- HTTP のステータス (0 は通信できなかった)
    handle      TEXT,
    name        TEXT,               -- ネットワークの名前
    org         TEXT,               -- 登録者 (registrant) の名前
    country     TEXT,
    cidr        TEXT,
    start_addr  TEXT,
    end_addr    TEXT,
    asn         TEXT,               -- ARIN の originas0 拡張がある時だけ
    raw         TEXT    NOT NULL,   -- 応答の JSON (エラーならその内容)
    chain_hash  BLOB
);
CREATE INDEX IF NOT EXISTS idx_io_addr ON ip_owners(addr);
CREATE INDEX IF NOT EXISTS idx_io_time ON ip_owners(timestamp);

-- サーバーの TLS のハンドシェイク (ServerHello)
CREATE TABLE IF NOT EXISTS tls_handshakes (
    id          INTEGER PRIMARY KEY,
    session_id  INTEGER NOT NULL REFERENCES sessions(id),
    timestamp   INTEGER NOT NULL,
    flow_ref    INTEGER NOT NULL,
    version     INTEGER NOT NULL,   -- 0x0303 TLS 1.2 / 0x0304 TLS 1.3
    cipher      INTEGER NOT NULL,
    cert_count  INTEGER NOT NULL,   -- TLS 1.3 は暗号化されているので 0
    chain_hash  BLOB
);
CREATE INDEX IF NOT EXISTS idx_th_flow ON tls_handshakes(flow_ref);
CREATE INDEX IF NOT EXISTS idx_th_time ON tls_handshakes(timestamp);

-- サーバーの証明書 (TLS 1.2 以前)。depth 0 がサーバーの証明書
CREATE TABLE IF NOT EXISTS tls_certs (
    id          INTEGER PRIMARY KEY,
    session_id  INTEGER NOT NULL REFERENCES sessions(id),
    timestamp   INTEGER NOT NULL,
    flow_ref    INTEGER NOT NULL,
    depth       INTEGER NOT NULL,
    subject     TEXT    NOT NULL,
    issuer      TEXT    NOT NULL,
    serial      TEXT    NOT NULL,
    not_before  TEXT    NOT NULL,
    not_after   TEXT    NOT NULL,
    san         TEXT    NOT NULL,   -- subjectAltName (カンマ区切り)
    sha256      TEXT    NOT NULL,   -- 証明書 (DER) の SHA-256
    der         BLOB    NOT NULL,
    chain_hash  BLOB
);
CREATE INDEX IF NOT EXISTS idx_tc_flow ON tls_certs(flow_ref);
CREATE INDEX IF NOT EXISTS idx_tc_time ON tls_certs(timestamp);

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
    f.local_addr, f.local_port, f.remote_addr, f.remote_port, f.remote_name, f.server_name,
    (f.flags & 1) != 0 AS loopback,
    e.timestamp AS ended_at, e.bytes_out, e.bytes_in,
    f.ip_version, f.flow_id, f.session_id
FROM flows f
JOIN processes p ON p.id = f.process_id
LEFT JOIN flow_ends e ON e.flow_ref = f.id;

DROP VIEW IF EXISTS net_dns;
CREATE VIEW net_dns AS
SELECT
    d.id, d.timestamp,
    strftime('%Y-%m-%d %H:%M:%f', (d.timestamp - 116444736000000000) / 10000000.0, 'unixepoch')
        || 'Z' AS time_utc,
    p.pid, p.image_path AS process, p.start_utc AS process_start, d.process_id,
    d.name,
    CASE d.qtype WHEN 1 THEN 'A' WHEN 28 THEN 'AAAA' WHEN 5 THEN 'CNAME' WHEN 12 THEN 'PTR'
                 WHEN 33 THEN 'SRV' WHEN 65 THEN 'HTTPS' WHEN 16 THEN 'TXT' ELSE 'type' || d.qtype END AS qtype,
    d.status, d.addresses, d.results, d.session_id
FROM dns_queries d
JOIN processes p ON p.id = d.process_id;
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
    server_name: Option<String>,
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
            server_name: None,
        }
    }
}

/// 通信の中身の 1 件
pub struct DataRecord {
    pub timestamp: i64,
    pub flow_id: u64,
    pub direction: u8,
    pub protocol: u8,
    pub offset: u64,
    pub flags: u16,
    pub original_length: u32,
    pub data: Vec<u8>,
}

/// IP 層で取ったパケットの 1 件
pub struct PacketRecord {
    pub timestamp: i64,
    pub direction: u8,
    /// 4 / 6
    pub ip_version: u8,
    pub flags: u16,
    pub original_length: u32,
    pub data: Vec<u8>,
}

enum Msg {
    Flow(FlowRecord),
    /// 通信の中身
    Data(DataRecord),
    /// IP パケット
    Packet(PacketRecord),
    /// 相手を自分から調べた結果
    Found(crate::peers::Found),
    /// 通信の終わり (flow_id, 時刻, 送信バイト数, 受信バイト数)
    End {
        flow_id: u64,
        time: i64,
        bytes_out: u64,
        bytes_in: u64,
    },
    Dns(DnsQuery),
    ProcessStart {
        pid: u32,
        time: i64,
        image: String,
    },
    ProcessExit {
        pid: u32,
        time: i64,
    },
    Dropped(u64),
}

#[derive(Debug, Default)]
pub struct NetDbStats {
    pub session_id: i64,
    pub inserted: u64,
    /// 名前を付けられた通信の数
    pub named: u64,
    pub dns_inserted: u64,
    /// 書いた通信の中身の行数とバイト数
    pub data_rows: u64,
    pub data_bytes: u64,
    /// 書いた通信の終わりの行数
    pub ends: u64,
    /// 始まりを知らない (サービスの起動前からの) 通信の中身・終わりで、書かなかったもの
    pub orphans: u64,
    /// SNI / Host を取れた通信の数
    pub server_named: u64,
    /// 書いたパケットの行数とバイト数、そのうち通信に紐付かなかったもの
    pub packet_rows: u64,
    pub packet_bytes: u64,
    pub packets_unmatched: u64,
    /// 書いた DNS の応答 (取ったもの / 自分で問い合わせたもの) とそのレコード、RDAP、TLS
    pub dns_captured: u64,
    pub dns_looked_up: u64,
    pub dns_records: u64,
    pub ip_owners: u64,
    pub tls_handshakes: u64,
    pub tls_certs: u64,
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
    pub fn start(
        path: &Path,
        retention_days: u32,
        capture_bytes: u32,
        lookup: Option<crate::peers::LookupOptions>,
    ) -> rusqlite::Result<Self> {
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
            .spawn(move || writer_loop(conn, session_id, retention_days, capture_bytes, lookup, rx))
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
        let msg = if ev.kind == xtrace_common::NET_KIND_END {
            Msg::End {
                flow_id: ev.flow_id,
                time: ev.timestamp,
                bytes_out: ev.bytes_out,
                bytes_in: ev.bytes_in,
            }
        } else {
            Msg::Flow(FlowRecord::from(ev))
        };
        self.send(msg);
    }

    pub fn push_data(&mut self, d: DataRecord) {
        self.send(Msg::Data(d));
    }

    pub fn push_packet(&mut self, p: PacketRecord) {
        self.send(Msg::Packet(p));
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

    /// 名前解決を受け取る関数 (DnsWatcher の受信スレッドから呼ぶ)。
    /// 返した関数が生きている間は書き込みスレッドが終わらないので、finish の前に捨てること
    pub fn dns_sink(&self) -> Option<impl Fn(DnsQuery) + Send + Sync + use<>> {
        let tx = self.tx.clone()?;
        Some(move |q| {
            let _ = tx.try_send(Msg::Dns(q));
        })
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
    crate::chain::load(&conn, "dns_queries")?;
    crate::chain::load(&conn, "flow_data")?;
    crate::chain::load(&conn, "flow_ends")?;
    crate::chain::load(&conn, "packets")?;
    for t in PEER_TABLES {
        crate::chain::load(&conn, t)?;
    }
    Ok(conn)
}

fn writer_loop(
    mut conn: Connection,
    session_id: i64,
    retention_days: u32,
    capture_bytes: u32,
    lookup: Option<crate::peers::LookupOptions>,
    rx: Receiver<Msg>,
) -> rusqlite::Result<NetDbStats> {
    let mut stats = NetDbStats {
        session_id,
        ..Default::default()
    };
    let mut chains = Chains::load(&conn)?;
    let mut lookup = lookup.map(crate::peers::PeerLookup::start);
    let mut sniff = Sniffers::default();
    // 通信を待つパケット (時刻順)
    let mut packet_wait: VecDeque<PacketRecord> = VecDeque::new();
    let mut matcher = PacketMatcher {
        capture_bytes,
        ..Default::default()
    };
    let mut procs = ProcTable::default();
    let mut names = Names::default();
    // 名前 (DNS の応答) を待っている通信。ETW の配送は通信の記録より遅れることがある
    let mut pending: VecDeque<Msg> = VecDeque::new();
    // このセッションで書いた通信: flow_id → flows.id (中身と終わりを紐付ける)
    let mut flow_rows: HashMap<u64, i64> = HashMap::new();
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
            names.prune(filetime_now());
            crate::chain::log_head(&conn, "flows", "network", &chains.flows);
            crate::chain::log_head(&conn, "dns_queries", "network dns", &chains.dns);
            let ms = started.elapsed().as_millis() as u64;
            crate::slow::end("network", "retention", 0, ms);
            next_retention = Instant::now() + RETENTION_CHECK;
        }

        // 次に起きる時刻: バッチの締め切りか、待っている通信の最初のものが待ち終わる時
        let wait_pending = pending.front().map(|m| {
            let waited = filetime_now() - pending_time(m);
            Instant::now() + Duration::from_micros(((NAME_WAIT - waited).max(0) / 10) as u64)
        });
        let wait_packet = packet_wait.front().map(|p| {
            let waited = filetime_now() - p.timestamp;
            Instant::now() + Duration::from_micros(((PACKET_WAIT - waited).max(0) / 10) as u64)
        });
        // 調べた結果を拾うため 1 秒ごとに起きる
        let wait_lookup = lookup
            .as_ref()
            .map(|_| Instant::now() + Duration::from_secs(1));
        let wake = [deadline, wait_pending, wait_packet, wait_lookup]
            .into_iter()
            .flatten()
            .min();
        let msg = match wake {
            Some(d) => rx.recv_timeout(d.saturating_duration_since(Instant::now())),
            None => rx.recv_timeout(RETENTION_CHECK),
        };
        let closed = match msg {
            Ok(Msg::Data(d)) => {
                // 最初の送信データから SNI / Host を取って、待っている通信に付ける
                if d.direction == xtrace_common::NET_DIR_OUTBOUND
                    && d.offset == 0
                    && d.protocol == 6
                    && let Some(name) = crate::sniff::server_name(&d.data)
                    && let Some(Msg::Flow(r)) = pending
                        .iter_mut()
                        .rev()
                        .find(|m| matches!(m, Msg::Flow(r) if r.flow_id == d.flow_id))
                    && r.server_name.is_none()
                {
                    r.server_name = Some(name);
                    stats.server_named += 1;
                }
                pending.push_back(Msg::Data(d));
                false
            }
            Ok(Msg::Packet(p)) => {
                packet_wait.push_back(p);
                false
            }
            Ok(m @ (Msg::Flow(_) | Msg::End { .. })) => {
                pending.push_back(m);
                false
            }
            Ok(m) => {
                match &m {
                    Msg::Dropped(t) => last_dropped = *t,
                    Msg::Dns(q) => names.add(q),
                    _ => {}
                }
                batch.push(m);
                deadline.get_or_insert_with(|| Instant::now() + BATCH_INTERVAL);
                false
            }
            Err(RecvTimeoutError::Timeout) => false,
            Err(RecvTimeoutError::Disconnected) => true,
        };

        // 待ち終わった通信に名前を付けてバッチへ (終了時は全部)
        let now = filetime_now();
        while let Some(m) = pending.front() {
            if !closed && now - pending_time(m) < NAME_WAIT {
                break;
            }
            let mut m = pending.pop_front().expect("front");
            if let Msg::Flow(r) = &mut m {
                r.remote_name = names.lookup(&r.remote_addr, r.pid, r.timestamp);
                if r.remote_name.is_some() {
                    stats.named += 1;
                }
                // 相手を調べる (自分の問い合わせの通信とループバックは除く)
                if let Some(l) = &lookup
                    && r.pid != sniff.own_pid
                    && r.flags & 1 == 0
                {
                    if let Ok(ip) = r.remote_addr.parse() {
                        l.addr(ip);
                    }
                    for n in [&r.remote_name, &r.server_name].into_iter().flatten() {
                        l.name(n);
                    }
                }
            }
            batch.push(m);
            deadline.get_or_insert_with(|| Instant::now() + BATCH_INTERVAL);
        }
        if let Some(l) = &mut lookup {
            if closed {
                l.stop();
            }
            while let Ok(f) = l.results.try_recv() {
                batch.push(Msg::Found(f));
                deadline.get_or_insert_with(|| Instant::now() + BATCH_INTERVAL);
            }
        }
        while let Some(p) = packet_wait.front() {
            if !closed && now - p.timestamp < PACKET_WAIT {
                break;
            }
            batch.push(Msg::Packet(packet_wait.pop_front().expect("front")));
            deadline.get_or_insert_with(|| Instant::now() + BATCH_INTERVAL);
        }

        let due = deadline.is_some_and(|d| Instant::now() >= d);
        if !batch.is_empty() && (batch.len() >= BATCH_MAX || due || closed) {
            let t = Instant::now();
            crate::slow::begin();
            let r = flush(
                &mut conn,
                session_id,
                &mut procs,
                &mut flow_rows,
                &mut matcher,
                &mut sniff,
                &batch,
                &mut chains,
            );
            let ms = t.elapsed().as_millis() as u64;
            crate::slow::end("network", "batch", batch.len(), ms);
            stats.flush_ms += ms;
            stats.max_flush_ms = stats.max_flush_ms.max(ms);
            match r {
                Ok(c) => {
                    stats.inserted += c.flows;
                    stats.dns_inserted += c.dns;
                    stats.data_rows += c.data_rows;
                    stats.data_bytes += c.data_bytes;
                    stats.ends += c.ends;
                    stats.orphans += c.orphans;
                    stats.packet_rows += c.packet_rows;
                    stats.packet_bytes += c.packet_bytes;
                    stats.packets_unmatched += c.packets_unmatched;
                    stats.dns_captured += c.dns_captured;
                    stats.dns_looked_up += c.dns_looked_up;
                    stats.dns_records += c.dns_records;
                    stats.ip_owners += c.ip_owners;
                    stats.tls_handshakes += c.tls_handshakes;
                    stats.tls_certs += c.tls_certs;
                    stats.batches += 1;
                }
                Err(e) => {
                    crate::log!("network: batch of {} failed: {e}", batch.len());
                    procs.forget_rows();
                    // ロールバックした行を指さないように (この後の中身は書けなくなる)
                    flow_rows.clear();
                    matcher.rows.clear();
                }
            }
            batch.clear();
            deadline = None;
            procs.prune(filetime_now());
            if flow_rows.len() > FLOW_ROWS_MAX {
                flow_rows.clear();
            }
            if matcher.rows.len() > FLOW_ROWS_MAX || matcher.saved.len() > FLOW_ROWS_MAX {
                matcher.rows.clear();
                matcher.saved.clear();
            }
        }
        if closed {
            break;
        }
    }

    crate::chain::log_head(&conn, "flows", "network", &chains.flows);
    crate::chain::log_head(&conn, "dns_queries", "network dns", &chains.dns);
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

/// 表ごとのハッシュチェーンの末尾
#[derive(Clone, Copy)]
struct Chains {
    flows: crate::chain::Hash,
    dns: crate::chain::Hash,
    data: crate::chain::Hash,
    ends: crate::chain::Hash,
    packets: crate::chain::Hash,
    dns_msgs: crate::chain::Hash,
    dns_recs: crate::chain::Hash,
    owners: crate::chain::Hash,
    tls_hs: crate::chain::Hash,
    tls_certs: crate::chain::Hash,
}

impl Chains {
    fn load(conn: &Connection) -> rusqlite::Result<Self> {
        use crate::chain::load;
        Ok(Self {
            flows: load(conn, "flows")?,
            dns: load(conn, "dns_queries")?,
            data: load(conn, "flow_data")?,
            ends: load(conn, "flow_ends")?,
            packets: load(conn, "packets")?,
            dns_msgs: load(conn, "dns_messages")?,
            dns_recs: load(conn, "dns_records")?,
            owners: load(conn, "ip_owners")?,
            tls_hs: load(conn, "tls_handshakes")?,
            tls_certs: load(conn, "tls_certs")?,
        })
    }
}

/// 相手の詳しい情報の表 (ハッシュチェーン・保持期間の対象)
const PEER_TABLES: [&str; 5] = [
    "dns_messages",
    "dns_records",
    "ip_owners",
    "tls_handshakes",
    "tls_certs",
];

/// 通信の中身から相手の情報を読むための状態
struct Sniffers {
    /// このサービスの PID (自分で問い合わせた DNS は取ったものとして二重に入れない)
    own_pid: u32,
    /// DNS (UDP 53 番) の通信: flow_id → サーバーのアドレス
    dns_flows: HashMap<u64, String>,
    /// 外向きの TCP の通信: flow_id → 受信ストリームの先頭 (サーバーの TLS ハンドシェイクを読み終えるまで)
    tls: HashMap<u64, Vec<u8>>,
}

impl Default for Sniffers {
    fn default() -> Self {
        Self {
            own_pid: std::process::id(),
            dns_flows: HashMap::new(),
            tls: HashMap::new(),
        }
    }
}

/// 証明書のチェーンを読むために溜める受信の上限
const TLS_BUF_MAX: usize = 64 * 1024;

/// パケットを通信に紐付ける 5 タプル (プロトコル, ローカル IP, ポート, 相手 IP, ポート)。ICMP はポート 0
type TupleKey = (u8, IpAddr, u16, IpAddr, u16);

fn tuple_key(
    protocol: u8,
    local: IpAddr,
    local_port: u16,
    remote: IpAddr,
    remote_port: u16,
) -> TupleKey {
    if matches!(protocol, 6 | 17) {
        (protocol, local, local_port, remote, remote_port)
    } else {
        (protocol, local, 0, remote, 0)
    }
}

/// 外向きの通信の受信データから相手の情報を読む: DNS の応答、サーバーの TLS のハンドシェイク
fn sniff_data(
    tx: &rusqlite::Transaction<'_>,
    c: &mut Chains,
    w: &mut Written,
    session_id: i64,
    sniff: &mut Sniffers,
    d: &DataRecord,
    flow_ref: i64,
) -> rusqlite::Result<()> {
    if let Some(server) = sniff.dns_flows.get(&d.flow_id)
        && let Some(n) = insert_dns_message(
            tx,
            c,
            session_id,
            d.timestamp,
            1,
            Some(flow_ref),
            server,
            &d.data,
        )?
    {
        w.dns_captured += 1;
        w.dns_records += n;
    }
    let Some(buf) = sniff.tls.get_mut(&d.flow_id) else {
        return Ok(());
    };
    if d.offset != buf.len() as u64 {
        // 途中が抜けた (保存の上限など)
        sniff.tls.remove(&d.flow_id);
        return Ok(());
    }
    buf.extend_from_slice(&d.data[..d.data.len().min(TLS_BUF_MAX.saturating_sub(buf.len()))]);
    match crate::tlscert::read_server(buf) {
        crate::tlscert::Progress::NeedMore if buf.len() < TLS_BUF_MAX => {}
        crate::tlscert::Progress::Done(hs) => {
            sniff.tls.remove(&d.flow_id);
            w.tls_certs += insert_tls(tx, c, session_id, d.timestamp, flow_ref, &hs)?;
            w.tls_handshakes += 1;
        }
        _ => {
            sniff.tls.remove(&d.flow_id);
        }
    }
    Ok(())
}

/// `own` の値でハッシュチェーンをつなぎ、`own` + `extra` + chain_hash の順で INSERT する
fn insert_chained(
    tx: &rusqlite::Transaction<'_>,
    sql: &str,
    chain: &mut crate::chain::Hash,
    own: Vec<Value>,
    extra: Vec<Value>,
) -> rusqlite::Result<i64> {
    let hash = crate::chain::link(chain, &own);
    let mut values = own;
    values.extend(extra);
    values.push(Value::Blob(hash.to_vec()));
    tx.prepare_cached(sql)?
        .execute(rusqlite::params_from_iter(values))?;
    *chain = hash;
    Ok(tx.last_insert_rowid())
}

fn opt_text(s: &Option<String>) -> Value {
    s.clone().map_or(Value::Null, Value::Text)
}

/// DNS の応答を dns_messages と dns_records に入れる。応答として読めなければ何もしない (None)。レコード数を返す
#[allow(clippy::too_many_arguments)]
fn insert_dns_message(
    tx: &rusqlite::Transaction<'_>,
    c: &mut Chains,
    session_id: i64,
    timestamp: i64,
    source: u8,
    flow_ref: Option<i64>,
    server: &str,
    raw: &[u8],
) -> rusqlite::Result<Option<u64>> {
    let Some(m) = crate::dnsmsg::parse(raw).filter(|m| m.is_response()) else {
        return Ok(None);
    };
    let id = insert_chained(
        tx,
        "INSERT INTO dns_messages (timestamp, source, server, qname, qtype, rcode, flags, raw,
                                   session_id, flow_ref, chain_hash)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
        &mut c.dns_msgs,
        vec![
            Value::Integer(timestamp),
            Value::Integer(source as i64),
            Value::Text(server.to_string()),
            Value::Text(m.qname.clone()),
            Value::Integer(m.qtype as i64),
            Value::Integer(m.rcode as i64),
            Value::Integer(m.flags as i64),
            Value::Blob(raw.to_vec()),
        ],
        vec![
            Value::Integer(session_id),
            flow_ref.map_or(Value::Null, Value::Integer),
        ],
    )?;
    for r in &m.records {
        insert_chained(
            tx,
            "INSERT INTO dns_records (timestamp, section, name, type, ttl, data, message_ref, chain_hash)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            &mut c.dns_recs,
            vec![
                Value::Integer(timestamp),
                Value::Integer(r.section as i64),
                Value::Text(r.name.clone()),
                Value::Integer(r.rtype as i64),
                Value::Integer(r.ttl as i64),
                Value::Text(r.data.clone()),
            ],
            vec![Value::Integer(id)],
        )?;
    }
    Ok(Some(m.records.len() as u64))
}

/// TLS のハンドシェイクと証明書を入れる。入れた証明書の数を返す
fn insert_tls(
    tx: &rusqlite::Transaction<'_>,
    c: &mut Chains,
    session_id: i64,
    timestamp: i64,
    flow_ref: i64,
    hs: &crate::tlscert::ServerHandshake,
) -> rusqlite::Result<u64> {
    use sha2::Digest;
    insert_chained(
        tx,
        "INSERT INTO tls_handshakes (timestamp, version, cipher, cert_count, session_id, flow_ref, chain_hash)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
        &mut c.tls_hs,
        vec![
            Value::Integer(timestamp),
            Value::Integer(hs.version as i64),
            Value::Integer(hs.cipher as i64),
            Value::Integer(hs.certs.len() as i64),
        ],
        vec![Value::Integer(session_id), Value::Integer(flow_ref)],
    )?;
    let mut n = 0;
    for (depth, der) in hs.certs.iter().enumerate() {
        let info = crate::tlscert::parse_cert(der).unwrap_or_default();
        let sha: String = sha2::Sha256::digest(der)
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        insert_chained(
            tx,
            "INSERT INTO tls_certs (timestamp, depth, subject, issuer, serial, not_before, not_after, san, sha256, der,
                                    session_id, flow_ref, chain_hash)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)",
            &mut c.tls_certs,
            vec![
                Value::Integer(timestamp),
                Value::Integer(depth as i64),
                Value::Text(info.subject),
                Value::Text(info.issuer),
                Value::Text(info.serial),
                Value::Text(info.not_before),
                Value::Text(info.not_after),
                Value::Text(info.san),
                Value::Text(sha),
                Value::Blob(der.clone()),
            ],
            vec![Value::Integer(session_id), Value::Integer(flow_ref)],
        )?;
        n += 1;
    }
    Ok(n)
}

/// RDAP の結果を入れる
fn insert_owner(
    tx: &rusqlite::Transaction<'_>,
    c: &mut Chains,
    session_id: i64,
    r: &crate::peers::RdapResult,
) -> rusqlite::Result<()> {
    insert_chained(
        tx,
        "INSERT INTO ip_owners (timestamp, addr, url, status, handle, name, org, country, cidr,
                                start_addr, end_addr, asn, raw, session_id, chain_hash)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15)",
        &mut c.owners,
        vec![
            Value::Integer(r.timestamp),
            Value::Text(r.addr.clone()),
            Value::Text(r.url.clone()),
            Value::Integer(r.status as i64),
            opt_text(&r.handle),
            opt_text(&r.name),
            opt_text(&r.org),
            opt_text(&r.country),
            opt_text(&r.cidr),
            opt_text(&r.start_addr),
            opt_text(&r.end_addr),
            opt_text(&r.asn),
            Value::Text(r.raw.clone()),
        ],
        vec![Value::Integer(session_id)],
    )?;
    Ok(())
}

/// 検証用 (相手の情報の各表): (表, `SELECT id, chain_hash, <INSERT の own と同じ列>`)
pub const PEER_VERIFY: [(&str, &str); 5] = [
    (
        "dns_messages",
        "SELECT id, chain_hash, timestamp, source, server, qname, qtype, rcode, flags, raw
         FROM dns_messages WHERE id > ?1 ORDER BY id",
    ),
    (
        "dns_records",
        "SELECT id, chain_hash, timestamp, section, name, type, ttl, data
         FROM dns_records WHERE id > ?1 ORDER BY id",
    ),
    (
        "ip_owners",
        "SELECT id, chain_hash, timestamp, addr, url, status, handle, name, org, country, cidr,
                start_addr, end_addr, asn, raw
         FROM ip_owners WHERE id > ?1 ORDER BY id",
    ),
    (
        "tls_handshakes",
        "SELECT id, chain_hash, timestamp, version, cipher, cert_count
         FROM tls_handshakes WHERE id > ?1 ORDER BY id",
    ),
    (
        "tls_certs",
        "SELECT id, chain_hash, timestamp, depth, subject, issuer, serial, not_before, not_after, san, sha256, der
         FROM tls_certs WHERE id > ?1 ORDER BY id",
    ),
];

/// 覚えておく DNS / TLS の通信の数の上限
const SNIFF_MAX: usize = 50_000;

/// パケットと通信の紐付け
#[derive(Default)]
struct PacketMatcher {
    /// 5 タプル → flows.id (同じ 5 タプルなら新しい通信)
    rows: HashMap<TupleKey, i64>,
    /// (flows.id, 向き) → これまでに保存したペイロードのバイト数
    saved: HashMap<(i64, u8), u64>,
    /// 1 通信・片方向あたり保存するペイロードのバイト数 (u32::MAX = 上限なし)
    capture_bytes: u32,
}

/// 名前解決の応答: IP アドレス → (問い合わせたプロセス, 時刻, 名前)
#[derive(Default)]
struct Names {
    map: HashMap<IpAddr, Vec<NameEntry>>,
}

struct NameEntry {
    pid: u32,
    time: i64,
    name: String,
}

/// 1 アドレスに覚えておく名前の数
const NAMES_PER_ADDR: usize = 8;

impl Names {
    fn add(&mut self, q: &DnsQuery) {
        if q.status != 0 {
            return;
        }
        for a in &q.addresses {
            let list = self.map.entry(*a).or_default();
            list.retain(|e| !(e.pid == q.pid && e.name == q.name));
            list.push(NameEntry {
                pid: q.pid,
                time: q.timestamp,
                name: q.name.clone(),
            });
            if list.len() > NAMES_PER_ADDR {
                list.remove(0);
            }
        }
        if self.map.len() > NAME_CACHE_MAX {
            self.prune(q.timestamp);
            if self.map.len() > NAME_CACHE_MAX {
                self.map.clear();
            }
        }
    }

    /// `ts` に `pid` が `addr` と通信した時の相手の名前。同じプロセスの問い合わせを優先し、
    /// 無ければ他のプロセスの (OS のキャッシュを共有するので同じ名前のことが多い) 最新のもの
    fn lookup(&self, addr: &str, pid: u32, ts: i64) -> Option<String> {
        let ip: IpAddr = addr.parse().ok()?;
        let list = self.map.get(&ip)?;
        let usable = |e: &&NameEntry| e.time <= ts + NAME_WAIT && ts - e.time < NAME_TTL;
        list.iter()
            .filter(usable)
            .filter(|e| e.pid == pid)
            .max_by_key(|e| e.time)
            .or_else(|| list.iter().filter(usable).max_by_key(|e| e.time))
            .map(|e| e.name.clone())
    }

    fn prune(&mut self, now: i64) {
        self.map.retain(|_, list| {
            list.retain(|e| now - e.time < NAME_TTL);
            !list.is_empty()
        });
    }
}

/// ハッシュチェーンに入れるプロセス (pid, 開始時刻, イメージ)
type ProcKey = (u32, i64, Option<String>);

/// `pid` の `ts` 時点のプロセスの processes.id と、ハッシュチェーンに入れる (pid, 開始時刻, イメージ)
fn process_row(
    procs: &mut ProcTable,
    upsert: &mut rusqlite::CachedStatement<'_>,
    touched: &mut HashMap<i64, i64>,
    pid: u32,
    ts: i64,
) -> rusqlite::Result<(i64, ProcKey)> {
    let p = procs.lookup(pid, ts);
    let row = match p.row {
        Some(id) => {
            let seen = touched.entry(id).or_insert(i64::MIN);
            *seen = (*seen).max(ts);
            id
        }
        None => {
            let (id, image): (i64, Option<String>) = upsert.query_row(
                params![
                    pid,
                    p.start,
                    format_filetime(p.start),
                    p.image,
                    p.source,
                    ts
                ],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )?;
            p.row = Some(id);
            p.image = image;
            id
        }
    };
    Ok((row, (pid, p.start, p.image.clone())))
}

/// 1 バッチで書いた行数
#[derive(Default, Debug, PartialEq, Eq)]
struct Written {
    flows: u64,
    dns: u64,
    data_rows: u64,
    data_bytes: u64,
    ends: u64,
    orphans: u64,
    packet_rows: u64,
    packet_bytes: u64,
    packets_unmatched: u64,
    dns_captured: u64,
    dns_looked_up: u64,
    dns_records: u64,
    ip_owners: u64,
    tls_handshakes: u64,
    tls_certs: u64,
}

/// 待ち行列 (名前を待つ通信・中身・終わり) の要素の時刻
fn pending_time(m: &Msg) -> i64 {
    match m {
        Msg::Flow(r) => r.timestamp,
        Msg::Data(d) => d.timestamp,
        Msg::End { time, .. } => *time,
        Msg::Packet(p) => p.timestamp,
        _ => 0,
    }
}

/// 1 バッチを書く
#[allow(clippy::too_many_arguments)]
fn flush(
    conn: &mut Connection,
    session_id: i64,
    procs: &mut ProcTable,
    flow_rows: &mut HashMap<u64, i64>,
    matcher: &mut PacketMatcher,
    sniff: &mut Sniffers,
    batch: &[Msg],
    chains: &mut Chains,
) -> rusqlite::Result<Written> {
    crate::slow::mark("prepare");
    let tx = conn.transaction()?;
    let mut w = Written::default();
    let mut c = *chains;
    // ロールバックした時に flow_rows を戻せるよう、このバッチで足したものは後で入れる
    let mut new_rows: Vec<(u64, i64)> = Vec::new();
    let mut ended: Vec<u64> = Vec::new();
    let mut new_tuples: Vec<(TupleKey, i64)> = Vec::new();
    {
        let mut insert = tx.prepare_cached(
            "INSERT INTO flows
               (timestamp, flow_id, ip_version, protocol, direction, flags,
                local_addr, local_port, remote_addr, remote_port, remote_name, server_name,
                session_id, process_id, chain_hash)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15)",
        )?;
        let mut insert_dns = tx.prepare_cached(
            "INSERT INTO dns_queries
               (timestamp, name, qtype, status, addresses, results,
                session_id, process_id, chain_hash)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
        )?;
        let mut insert_data = tx.prepare_cached(
            "INSERT INTO flow_data
               (timestamp, flow_id, direction, offset, flags, original_length, data,
                session_id, flow_ref, chain_hash)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
        )?;
        let mut insert_packet = tx.prepare_cached(
            "INSERT INTO packets
               (timestamp, direction, ip_version, protocol, local_addr, local_port,
                remote_addr, remote_port, flags, original_length, data,
                session_id, flow_ref, chain_hash)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14)",
        )?;
        let mut insert_end = tx.prepare_cached(
            "INSERT INTO flow_ends (timestamp, flow_id, bytes_out, bytes_in, session_id, flow_ref, chain_hash)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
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
        let row_of = |rows: &HashMap<u64, i64>, new: &[(u64, i64)], id: u64| {
            new.iter()
                .rev()
                .find(|(f, _)| *f == id)
                .map(|(_, r)| *r)
                .or_else(|| rows.get(&id).copied())
        };

        for msg in batch {
            match msg {
                Msg::ProcessStart { pid, time, image } => procs.start(*pid, *time, image.clone()),
                Msg::ProcessExit { pid, time } => procs.exit(*pid, *time),
                Msg::Dropped(total) => {
                    drop_stmt.execute(params![session_id, filetime_now(), *total as i64])?;
                }
                Msg::Flow(r) => {
                    let (row, process) =
                        process_row(procs, &mut upsert_proc, &mut touched, r.pid, r.timestamp)?;
                    let mut values = canonical(r, &process);
                    let hash = crate::chain::link(&c.flows, &values);
                    values.truncate(CANONICAL_OWN);
                    values.extend([
                        Value::Integer(session_id),
                        Value::Integer(row),
                        Value::Blob(hash.to_vec()),
                    ]);
                    insert.execute(rusqlite::params_from_iter(values))?;
                    let row_id = tx.last_insert_rowid();
                    new_rows.push((r.flow_id, row_id));
                    if r.protocol == 17 && r.remote_port == 53 && r.pid != sniff.own_pid {
                        if sniff.dns_flows.len() > SNIFF_MAX {
                            sniff.dns_flows.clear();
                        }
                        sniff.dns_flows.insert(r.flow_id, r.remote_addr.clone());
                    }
                    if r.protocol == 6 && r.direction == 0 {
                        if sniff.tls.len() > SNIFF_MAX {
                            sniff.tls.clear();
                        }
                        sniff.tls.insert(r.flow_id, Vec::new());
                    }
                    if let (Ok(l), Ok(rem)) = (r.local_addr.parse(), r.remote_addr.parse()) {
                        new_tuples.push((
                            tuple_key(r.protocol, l, r.local_port, rem, r.remote_port),
                            row_id,
                        ));
                    }
                    c.flows = hash;
                    w.flows += 1;
                }
                Msg::Data(d) => {
                    let Some(flow_ref) = row_of(flow_rows, &new_rows, d.flow_id) else {
                        w.orphans += 1;
                        continue;
                    };
                    let mut values = canonical_data(d);
                    let hash = crate::chain::link(&c.data, &values);
                    values.extend([
                        Value::Integer(session_id),
                        Value::Integer(flow_ref),
                        Value::Blob(hash.to_vec()),
                    ]);
                    insert_data.execute(rusqlite::params_from_iter(values))?;
                    c.data = hash;
                    w.data_rows += 1;
                    w.data_bytes += d.data.len() as u64;
                    if d.direction == xtrace_common::NET_DIR_INBOUND {
                        sniff_data(&tx, &mut c, &mut w, session_id, sniff, d, flow_ref)?;
                    }
                }
                Msg::End {
                    flow_id,
                    time,
                    bytes_out,
                    bytes_in,
                } => {
                    let Some(flow_ref) = row_of(flow_rows, &new_rows, *flow_id) else {
                        w.orphans += 1;
                        continue;
                    };
                    let mut values = vec![
                        Value::Integer(*time),
                        Value::Integer(*flow_id as i64),
                        Value::Integer(*bytes_out as i64),
                        Value::Integer(*bytes_in as i64),
                    ];
                    let hash = crate::chain::link(&c.ends, &values);
                    values.extend([
                        Value::Integer(session_id),
                        Value::Integer(flow_ref),
                        Value::Blob(hash.to_vec()),
                    ]);
                    insert_end.execute(rusqlite::params_from_iter(values))?;
                    c.ends = hash;
                    ended.push(*flow_id);
                    w.ends += 1;
                }
                Msg::Found(crate::peers::Found::Dns {
                    timestamp,
                    server,
                    raw,
                }) => {
                    if let Some(n) = insert_dns_message(
                        &tx, &mut c, session_id, *timestamp, 2, None, server, raw,
                    )? {
                        w.dns_looked_up += 1;
                        w.dns_records += n;
                    }
                }
                Msg::Found(crate::peers::Found::Rdap(r)) => {
                    insert_owner(&tx, &mut c, session_id, r)?;
                    w.ip_owners += 1;
                }
                Msg::Packet(p) => {
                    let row = packet_row(p, matcher, &new_tuples);
                    if row.flow_ref.is_none() {
                        w.packets_unmatched += 1;
                    }
                    let mut values = canonical_packet(&row);
                    let hash = crate::chain::link(&c.packets, &values);
                    values.extend([
                        Value::Integer(session_id),
                        row.flow_ref.map_or(Value::Null, Value::Integer),
                        Value::Blob(hash.to_vec()),
                    ]);
                    insert_packet.execute(rusqlite::params_from_iter(values))?;
                    c.packets = hash;
                    w.packet_rows += 1;
                    w.packet_bytes += row.data.len() as u64;
                }
                Msg::Dns(q) => {
                    let (row, process) =
                        process_row(procs, &mut upsert_proc, &mut touched, q.pid, q.timestamp)?;
                    let mut values = canonical_dns(q, &process);
                    let hash = crate::chain::link(&c.dns, &values);
                    values.truncate(CANONICAL_DNS_OWN);
                    values.extend([
                        Value::Integer(session_id),
                        Value::Integer(row),
                        Value::Blob(hash.to_vec()),
                    ]);
                    insert_dns.execute(rusqlite::params_from_iter(values))?;
                    c.dns = hash;
                    w.dns += 1;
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
    *chains = c;
    flow_rows.extend(new_rows);
    matcher.rows.extend(new_tuples);
    for id in ended {
        flow_rows.remove(&id);
        // 終わりは同じバッチの中身より先に来ることがある (DNS はすぐソケットを閉じる) ので、バッチの後で忘れる
        sniff.dns_flows.remove(&id);
        sniff.tls.remove(&id);
    }
    Ok(w)
}

/// 通信の中身の行のハッシュチェーンに入れる値の並び (INSERT の ?1..?7 と同じ)。`DATA_VERIFY_SELECT` の 3 列目以降と同じ順・同じ型
fn canonical_data(d: &DataRecord) -> Vec<Value> {
    vec![
        Value::Integer(d.timestamp),
        Value::Integer(d.flow_id as i64),
        Value::Integer(d.direction as i64),
        Value::Integer(d.offset as i64),
        Value::Integer(d.flags as i64),
        Value::Integer(d.original_length as i64),
        Value::Blob(d.data.clone()),
    ]
}

/// 検証用 (通信の中身): `SELECT id, chain_hash, <canonical_data と同じ列>`
pub const DATA_VERIFY_SELECT: &str = "SELECT d.id, d.chain_hash,
    d.timestamp, d.flow_id, d.direction, d.offset, d.flags, d.original_length, d.data
    FROM flow_data d
    WHERE d.id > ?1 ORDER BY d.id";

/// packets の 1 行 (ハッシュチェーンに入れる列)
struct PacketRow<'a> {
    timestamp: i64,
    direction: u8,
    ip_version: u8,
    protocol: u8,
    local: String,
    local_port: u16,
    remote: String,
    remote_port: u16,
    flags: u16,
    original_length: u32,
    data: &'a [u8],
    flow_ref: Option<i64>,
}

/// パケットを読んで通信に紐付け、保存するバイト数を決める。
/// 紐付いた通信で片方向のペイロードが保存の上限を超えたら、それ以降はヘッダだけにする
fn packet_row<'a>(
    p: &'a PacketRecord,
    m: &mut PacketMatcher,
    new: &[(TupleKey, i64)],
) -> PacketRow<'a> {
    let inbound = p.direction == xtrace_common::NET_DIR_INBOUND;
    let info = if p.flags & xtrace_common::NET_DATA_NO_IP_HEADER == 0 {
        xtrace_pcap::parse_ip(&p.data)
    } else {
        None
    };
    let mut row = PacketRow {
        timestamp: p.timestamp,
        direction: p.direction,
        ip_version: p.ip_version,
        protocol: 0,
        local: String::new(),
        local_port: 0,
        remote: String::new(),
        remote_port: 0,
        flags: p.flags,
        original_length: p.original_length,
        data: &p.data[..p.data.len().min(UNPARSED_KEEP)],
        flow_ref: None,
    };
    let Some(i) = info else {
        if row.data.len() < p.data.len() {
            row.flags |= xtrace_common::NET_DATA_TRUNCATED;
        }
        return row;
    };
    let (l, lp, r, rp) = if inbound {
        (i.dst, i.dst_port, i.src, i.src_port)
    } else {
        (i.src, i.src_port, i.dst, i.dst_port)
    };
    let key = tuple_key(i.protocol, l, lp, r, rp);
    row.flow_ref = new
        .iter()
        .rev()
        .find(|(k, _)| *k == key)
        .map(|(_, id)| *id)
        .or_else(|| m.rows.get(&key).copied());
    let keep_all = match row.flow_ref {
        Some(id) => {
            let used = m.saved.entry((id, p.direction)).or_insert(0);
            if m.capture_bytes == u32::MAX || *used < m.capture_bytes as u64 {
                *used += p.data.len().saturating_sub(i.header_len) as u64;
                true
            } else {
                false
            }
        }
        None => false,
    };
    let keep = if keep_all {
        p.data.len()
    } else {
        i.header_len.min(p.data.len())
    };
    if keep < p.data.len() {
        row.flags |= xtrace_common::NET_DATA_TRUNCATED;
    }
    row.ip_version = i.version;
    row.protocol = i.protocol;
    row.local = l.to_string();
    row.local_port = lp;
    row.remote = r.to_string();
    row.remote_port = rp;
    row.data = &p.data[..keep];
    row
}

/// パケットの行のハッシュチェーンに入れる値の並び (INSERT の ?1..?11 と同じ)。`PACKET_VERIFY_SELECT` の 3 列目以降と同じ順・同じ型
fn canonical_packet(r: &PacketRow) -> Vec<Value> {
    vec![
        Value::Integer(r.timestamp),
        Value::Integer(r.direction as i64),
        Value::Integer(r.ip_version as i64),
        Value::Integer(r.protocol as i64),
        Value::Text(r.local.clone()),
        Value::Integer(r.local_port as i64),
        Value::Text(r.remote.clone()),
        Value::Integer(r.remote_port as i64),
        Value::Integer(r.flags as i64),
        Value::Integer(r.original_length as i64),
        Value::Blob(r.data.to_vec()),
    ]
}

/// 検証用 (パケット)
pub const PACKET_VERIFY_SELECT: &str = "SELECT k.id, k.chain_hash,
    k.timestamp, k.direction, k.ip_version, k.protocol, k.local_addr, k.local_port,
    k.remote_addr, k.remote_port, k.flags, k.original_length, k.data
    FROM packets k
    WHERE k.id > ?1 ORDER BY k.id";

/// 検証用 (通信の終わり)
pub const END_VERIFY_SELECT: &str = "SELECT e.id, e.chain_hash,
    e.timestamp, e.flow_id, e.bytes_out, e.bytes_in
    FROM flow_ends e
    WHERE e.id > ?1 ORDER BY e.id";

/// canonical_dns のうち dns_queries の列そのもの (INSERT の ?1..?6 と同じ順)
const CANONICAL_DNS_OWN: usize = 6;

/// 名前解決の行のハッシュチェーンに入れる値の並び。`DNS_VERIFY_SELECT` の 3 列目以降と同じ順・同じ型
fn canonical_dns(q: &DnsQuery, process: &ProcKey) -> Vec<Value> {
    vec![
        Value::Integer(q.timestamp),
        Value::Text(q.name.clone()),
        Value::Integer(q.qtype as i64),
        Value::Integer(q.status as i64),
        Value::Text(join_addresses(&q.addresses)),
        Value::Text(q.results.clone()),
        Value::Integer(process.0 as i64),
        Value::Integer(process.1),
        process.2.clone().map_or(Value::Null, Value::Text),
    ]
}

fn join_addresses(a: &[IpAddr]) -> String {
    a.iter()
        .map(IpAddr::to_string)
        .collect::<Vec<_>>()
        .join(",")
}

/// 検証用 (名前解決): `SELECT id, chain_hash, <canonical_dns と同じ列>`
pub const DNS_VERIFY_SELECT: &str = "SELECT d.id, d.chain_hash,
    d.timestamp, d.name, d.qtype, d.status, d.addresses, d.results,
    p.pid, p.start_time, p.image_path
    FROM dns_queries d
    JOIN processes p ON p.id = d.process_id
    WHERE d.id > ?1 ORDER BY d.id";

/// canonical のうち flows の列そのもの (先頭から INSERT の ?1..?12 と同じ順)
const CANONICAL_OWN: usize = 12;

/// ハッシュチェーンに入れる値の並び。`VERIFY_SELECT` の 3 列目以降と同じ順・同じ型にすること。
fn canonical(r: &FlowRecord, process: &ProcKey) -> Vec<Value> {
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
        r.server_name.clone().map_or(Value::Null, Value::Text),
        Value::Integer(process.0 as i64),
        Value::Integer(process.1),
        process.2.clone().map_or(Value::Null, Value::Text),
    ]
}

/// 検証用: `SELECT id, chain_hash, <canonical と同じ列>` (chain::verify に渡す)
pub const VERIFY_SELECT: &str = "SELECT f.id, f.chain_hash,
    f.timestamp, f.flow_id, f.ip_version, f.protocol, f.direction, f.flags,
    f.local_addr, f.local_port, f.remote_addr, f.remote_port, f.remote_name, f.server_name,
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
    let total = crate::chain::delete_expired_prefix(conn, "flows", cutoff, DELETE_CHUNK)?
        + crate::chain::delete_expired_prefix(conn, "dns_queries", cutoff, DELETE_CHUNK)?
        + crate::chain::delete_expired_prefix(conn, "flow_data", cutoff, DELETE_CHUNK)?
        + crate::chain::delete_expired_prefix(conn, "flow_ends", cutoff, DELETE_CHUNK)?
        + crate::chain::delete_expired_prefix(conn, "packets", cutoff, DELETE_CHUNK)?;
    let mut total = total;
    for t in PEER_TABLES {
        total += crate::chain::delete_expired_prefix(conn, t, cutoff, DELETE_CHUNK)?;
    }
    conn.execute(
        "DELETE FROM processes WHERE last_seen < ?1
           AND NOT EXISTS (SELECT 1 FROM flows f WHERE f.process_id = processes.id)
           AND NOT EXISTS (SELECT 1 FROM dns_queries d WHERE d.process_id = processes.id)",
        [cutoff],
    )?;
    conn.execute("DELETE FROM drop_stats WHERE observed_at < ?1", [cutoff])?;
    conn.execute(
        "DELETE FROM sessions WHERE ended_at < ?1
           AND NOT EXISTS (SELECT 1 FROM flows f WHERE f.session_id = sessions.id)
           AND NOT EXISTS (SELECT 1 FROM dns_queries q WHERE q.session_id = sessions.id)
           AND NOT EXISTS (SELECT 1 FROM flow_data x WHERE x.session_id = sessions.id)
           AND NOT EXISTS (SELECT 1 FROM flow_ends y WHERE y.session_id = sessions.id)
           AND NOT EXISTS (SELECT 1 FROM packets k WHERE k.session_id = sessions.id)
           AND NOT EXISTS (SELECT 1 FROM dns_messages m WHERE m.session_id = sessions.id)
           AND NOT EXISTS (SELECT 1 FROM ip_owners o WHERE o.session_id = sessions.id)
           AND NOT EXISTS (SELECT 1 FROM tls_handshakes h WHERE h.session_id = sessions.id)
           AND NOT EXISTS (SELECT 1 FROM tls_certs t WHERE t.session_id = sessions.id)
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

/// `--show-peer`: 通信の相手 (IP アドレスか名前) について分かっていることを dig のように表示する
pub fn show_peer(path: &Path, target: &str) -> rusqlite::Result<()> {
    let conn = Connection::open_with_flags(path, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)?;
    let target = target.trim_end_matches('.').to_ascii_lowercase();
    let ip: Option<IpAddr> = target.parse().ok();
    let strings = |sql: &str, p: &str| -> rusqlite::Result<Vec<String>> {
        conn.prepare(sql)?.query_map([p], |r| r.get(0))?.collect()
    };
    // 名前: 指定された名前、または IP アドレスを答えに持つ問い合わせと、そのアドレスとの通信に付いた名前
    let mut names: Vec<String> = Vec::new();
    let mut addrs: Vec<String> = Vec::new();
    if let Some(ip) = ip {
        let a = ip.to_string();
        addrs.push(a.clone());
        for n in strings(
            "SELECT DISTINCT m.qname FROM dns_records r JOIN dns_messages m ON m.id = r.message_ref
             WHERE r.data = ?1 AND r.type IN (1, 28) LIMIT 20",
            &a,
        )?
        .into_iter()
        .chain(strings(
            "SELECT DISTINCT coalesce(server_name, remote_name) FROM flows
             WHERE remote_addr = ?1 AND coalesce(server_name, remote_name) IS NOT NULL LIMIT 20",
            &a,
        )?) {
            let n = n.to_ascii_lowercase();
            if !names.contains(&n) {
                names.push(n);
            }
        }
    } else {
        names.push(target.clone());
        addrs = strings(
            "SELECT DISTINCT r.data FROM dns_records r JOIN dns_messages m ON m.id = r.message_ref
             WHERE m.qname = ?1 AND r.type IN (1, 28) AND r.section = 1 LIMIT 20",
            &target,
        )?;
    }
    println!(";; peer {target}");
    println!(
        ";; names: {}",
        if names.is_empty() {
            "-".into()
        } else {
            names.join(", ")
        }
    );
    println!(
        ";; addresses: {}",
        if addrs.is_empty() {
            "-".into()
        } else {
            addrs.join(", ")
        }
    );

    // DNS: 名前ごと・型ごとに一番新しい応答
    let mut dig_names: Vec<String> = names.iter().take(5).cloned().collect();
    if let Some(ip) = ip {
        dig_names.push(crate::dnsmsg::ptr_name(ip));
    }
    // 名前の zone (SOA の持ち主) の NS も見る
    for n in names.iter().take(5) {
        for z in strings(
            "SELECT DISTINCT r.name FROM dns_records r JOIN dns_messages m ON m.id = r.message_ref
             WHERE m.qname = ?1 AND r.type = 6",
            n,
        )? {
            if !dig_names.contains(&z) {
                dig_names.push(z);
            }
        }
    }
    let mut latest = conn.prepare(
        "SELECT id, timestamp, source, server, qtype, rcode, flags FROM dns_messages
         WHERE id IN (SELECT max(id) FROM dns_messages WHERE qname = ?1 COLLATE NOCASE GROUP BY qtype)
         ORDER BY qtype",
    )?;
    let mut recs = conn.prepare(
        "SELECT section, name, ttl, type, data FROM dns_records WHERE message_ref = ?1 AND type != 41 ORDER BY id",
    )?;
    for n in &dig_names {
        let msgs: Vec<(i64, i64, i64, String, i64, i64, i64)> = latest
            .query_map([n], |r| {
                Ok((
                    r.get(0)?,
                    r.get(1)?,
                    r.get(2)?,
                    r.get(3)?,
                    r.get(4)?,
                    r.get(5)?,
                    r.get(6)?,
                ))
            })?
            .collect::<Result<_, _>>()?;
        for (id, ts, source, server, qtype, rcode, flags) in msgs {
            println!();
            println!(
                ";; {n} {} @{server} {} ({}) status: {} flags:{}",
                crate::dnsmsg::type_name(qtype as u16),
                format_filetime(ts),
                if source == 1 {
                    "captured"
                } else {
                    "xtrace lookup"
                },
                crate::dnsmsg::rcode_name(rcode as u8),
                [
                    (0x0400, " aa"),
                    (0x0200, " tc"),
                    (0x0100, " rd"),
                    (0x0080, " ra"),
                    (0x0020, " ad")
                ]
                .iter()
                .filter(|(b, _)| flags & b != 0)
                .map(|(_, s)| *s)
                .collect::<String>()
            );
            let rows: Vec<(i64, String, i64, i64, String)> = recs
                .query_map([id], |r| {
                    Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?))
                })?
                .collect::<Result<_, _>>()?;
            let mut section = 0;
            for (s, name, ttl, t, data) in rows {
                if s != section {
                    section = s;
                    println!(
                        ";; {} SECTION:",
                        ["", "ANSWER", "AUTHORITY", "ADDITIONAL"][s.clamp(0, 3) as usize]
                    );
                }
                println!(
                    "{name}.\t{ttl}\tIN\t{}\t{data}",
                    crate::dnsmsg::type_name(t as u16)
                );
            }
        }
    }

    // RDAP
    for a in addrs.iter().take(10) {
        let row = conn
            .query_row(
                "SELECT timestamp, status, handle, name, org, country, cidr, asn, url, substr(raw, 1, 200)
                 FROM ip_owners WHERE addr = ?1 ORDER BY id DESC LIMIT 1",
                [a],
                |r| {
                    Ok((
                        r.get::<_, i64>(0)?,
                        r.get::<_, i64>(1)?,
                        r.get::<_, Option<String>>(2)?,
                        r.get::<_, Option<String>>(3)?,
                        r.get::<_, Option<String>>(4)?,
                        r.get::<_, Option<String>>(5)?,
                        r.get::<_, Option<String>>(6)?,
                        r.get::<_, Option<String>>(7)?,
                        r.get::<_, String>(8)?,
                        r.get::<_, String>(9)?,
                    ))
                },
            )
            .ok();
        println!();
        match row {
            Some((ts, status, handle, name, org, country, cidr, asn, url, raw)) => {
                let d = |v: &Option<String>| v.clone().unwrap_or_else(|| "-".into());
                println!(
                    ";; owner of {a} (RDAP {}, HTTP {status}, {url})",
                    format_filetime(ts)
                );
                if status == 200 {
                    println!("org:      {}", d(&org));
                    println!("network:  {} ({})", d(&name), d(&handle));
                    println!("range:    {}", d(&cidr));
                    println!("country:  {}", d(&country));
                    println!("asn:      {}", d(&asn));
                } else {
                    println!("error:    {raw}");
                }
            }
            None => {
                println!(
                    ";; owner of {a}: not looked up (looked up only for addresses this machine talked to; not for private addresses or with --no-rdap)"
                )
            }
        }
    }

    // TLS: この相手との通信のハンドシェイクと証明書 (一番新しいもの)
    let mut flow_sql = String::from(
        "SELECT h.flow_ref, h.timestamp, h.version, h.cipher, h.cert_count, f.remote_addr, f.remote_port
         FROM tls_handshakes h JOIN flows f ON f.id = h.flow_ref WHERE ",
    );
    flow_sql += if ip.is_some() {
        "f.remote_addr = ?1"
    } else {
        "lower(coalesce(f.server_name, f.remote_name, '')) = ?1"
    };
    flow_sql += " ORDER BY h.id DESC LIMIT 1";
    let key = ip.map_or(target.clone(), |i| i.to_string());
    if let Ok((flow, ts, version, cipher, count, ra, rp)) = conn.query_row(&flow_sql, [&key], |r| {
        Ok((
            r.get::<_, i64>(0)?,
            r.get::<_, i64>(1)?,
            r.get::<_, i64>(2)?,
            r.get::<_, i64>(3)?,
            r.get::<_, i64>(4)?,
            r.get::<_, String>(5)?,
            r.get::<_, i64>(6)?,
        ))
    }) {
        println!();
        println!(
            ";; TLS with {ra}:{rp} (flow #{flow}, {}): {} {} certificates={count}",
            format_filetime(ts),
            crate::tlscert::version_name(version as u16),
            crate::tlscert::cipher_name(cipher as u16)
        );
        let mut certs = conn.prepare(
            "SELECT depth, subject, issuer, not_before, not_after, san, sha256 FROM tls_certs
             WHERE flow_ref = ?1 ORDER BY depth",
        )?;
        let rows = certs.query_map([flow], |r| {
            Ok((
                r.get::<_, i64>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, String>(3)?,
                r.get::<_, String>(4)?,
                r.get::<_, String>(5)?,
                r.get::<_, String>(6)?,
            ))
        })?;
        for c in rows {
            let (depth, subject, issuer, nb, na, san, sha) = c?;
            println!(" {depth} subject: {subject}");
            println!("   issuer:  {issuer}");
            println!("   valid:   {nb} - {na}");
            if !san.is_empty() {
                println!("   san:     {san}");
            }
            println!("   sha256:  {sha}");
        }
        if count == 0 {
            println!("   (TLS 1.3: the certificate is encrypted and cannot be read)");
        }
    }

    // 通信したプロセス
    let mut sql = String::from(
        "SELECT p.image_path, count(*), max(f.timestamp) FROM flows f JOIN processes p ON p.id = f.process_id WHERE ",
    );
    sql += if ip.is_some() {
        "f.remote_addr = ?1"
    } else {
        "lower(coalesce(f.server_name, f.remote_name, '')) = ?1"
    };
    sql += " GROUP BY p.image_path ORDER BY 2 DESC LIMIT 10";
    let mut stmt = conn.prepare(&sql)?;
    let rows: Vec<(Option<String>, i64, i64)> = stmt
        .query_map([&key], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?
        .collect::<Result<_, _>>()?;
    if !rows.is_empty() {
        println!();
        println!(";; processes that talked to {target}");
        for (image, n, last) in rows {
            println!(
                "{n:>6}  {}  {}",
                format_filetime(last),
                image.as_deref().unwrap_or("?")
            );
        }
    }
    Ok(())
}

/// `--show-net N`: 直近 N 件を表示する
/// `--export-pcap`: 通信を pcapng に書き出す。`ids` が空なら直近の 200 件
pub fn export_pcap(
    path: &Path,
    ids: &[i64],
    out: &Path,
) -> Result<xtrace_pcap::ExportStats, Box<dyn std::error::Error>> {
    let conn = Connection::open_with_flags(path, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)?;
    let ids = if ids.is_empty() {
        let mut stmt = conn.prepare("SELECT id FROM flows ORDER BY id DESC LIMIT 200")?;
        stmt.query_map([], |r| r.get(0))?
            .collect::<rusqlite::Result<Vec<i64>>>()?
    } else {
        ids.to_vec()
    };
    let mut w = std::io::BufWriter::new(std::fs::File::create(out)?);
    Ok(xtrace_pcap::export(&conn, &ids, &mut w)?)
}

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

    /// テスト用の TCP パケット (xtrace-pcap で作ったものを IP 層のパケットとして使う)
    fn test_tcp(f: &xtrace_pcap::Flow, dir: u8, payload: &[u8]) -> Vec<u8> {
        let chunk = xtrace_pcap::Chunk {
            flow: 0,
            timestamp: 1,
            direction: dir,
            offset: 0,
            data: payload.to_vec(),
        };
        let mut out = Vec::new();
        xtrace_pcap::write_pcapng(&mut out, std::slice::from_ref(f), &[chunk], &[]).unwrap();
        // SHB, IDB, SYN, SYN-ACK, ACK の後がデータのパケット (EPB の 28 バイト目から)
        let mut pos = 0;
        for _ in 0..5 {
            pos += u32::from_le_bytes(out[pos + 4..pos + 8].try_into().unwrap()) as usize;
        }
        let cap = u32::from_le_bytes(out[pos + 20..pos + 24].try_into().unwrap()) as usize;
        out[pos + 28..pos + 28 + cap].to_vec()
    }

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

    fn dns(pid: u32, ts: i64, name: &str, results: &str) -> DnsQuery {
        DnsQuery {
            timestamp: ts,
            pid,
            name: name.into(),
            qtype: 1,
            status: 0,
            results: results.into(),
            addresses: crate::dns::parse_addresses(results),
        }
    }

    #[test]
    fn names_prefer_same_process() {
        let mut n = Names::default();
        let s = 10_000_000;
        n.add(&dns(1, 100 * s, "a.example", "1.2.3.4;"));
        n.add(&dns(2, 101 * s, "b.example", "::ffff:1.2.3.4;"));
        // 同じプロセスの問い合わせを優先、無ければ最新
        assert_eq!(
            n.lookup("1.2.3.4", 1, 102 * s).as_deref(),
            Some("a.example")
        );
        assert_eq!(
            n.lookup("1.2.3.4", 3, 102 * s).as_deref(),
            Some("b.example")
        );
        // 通信より後 (待ち時間を超えて) の応答は使わない
        assert_eq!(n.lookup("1.2.3.4", 1, 90 * s), None);
        assert_eq!(n.lookup("5.6.7.8", 1, 102 * s), None);
        // 失敗した問い合わせは覚えない
        let mut fail = dns(1, 103 * s, "c.example", "5.6.7.8;");
        fail.status = 9003;
        n.add(&fail);
        assert_eq!(n.lookup("5.6.7.8", 1, 104 * s), None);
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
        let mut batch = batch;
        batch.push(Msg::Dns(dns(
            7,
            105,
            "example.com",
            "::ffff:93.184.215.14;",
        )));
        // 1 本目 (flow_id 110) の中身と終わり、始まりを知らない通信 (999) の中身
        let data = |flow_id: u64, dir: u8, offset: u64, bytes: &[u8]| {
            Msg::Data(DataRecord {
                timestamp: 115,
                flow_id,
                direction: dir,
                protocol: 6,
                offset,
                flags: 0,
                original_length: bytes.len() as u32,
                data: bytes.to_vec(),
            })
        };
        batch.push(data(
            110,
            0,
            0,
            b"GET / HTTP/1.1
Host: example.com

",
        ));
        batch.push(data(
            110,
            1,
            0,
            b"HTTP/1.1 200 OK

",
        ));
        batch.push(data(999, 0, 0, b"x"));
        // 本物のパケット: 1 本目の SYN (送信) と SYN-ACK (受信)、知らない通信、IP ヘッダの無い受信
        let f1 = xtrace_pcap::Flow {
            id: 0,
            timestamp: 0,
            ended_at: None,
            protocol: 6,
            direction: 0,
            local: "10.0.0.2".parse().unwrap(),
            local_port: 50000,
            remote: "93.184.215.14".parse().unwrap(),
            remote_port: 443,
            bytes_out: None,
            bytes_in: None,
            comment: String::new(),
        };
        let syn = test_tcp(&f1, 0, b"");
        let synack = test_tcp(&f1, 1, b"hello");
        let mut other = f1.clone();
        other.remote_port = 8080;
        let packet = |dir: u8, flags: u16, data: Vec<u8>| {
            Msg::Packet(PacketRecord {
                timestamp: 108,
                direction: dir,
                ip_version: 4,
                flags,
                original_length: data.len() as u32,
                data,
            })
        };
        batch.push(packet(0, 0, syn.clone()));
        batch.push(packet(1, 0, synack.clone()));
        batch.push(packet(0, 0, test_tcp(&other, 0, b"secret")));
        batch.push(packet(
            1,
            xtrace_common::NET_DATA_NO_IP_HEADER,
            vec![7; 100],
        ));
        batch.push(Msg::End {
            flow_id: 110,
            time: 130,
            bytes_out: 37,
            bytes_in: 19,
        });
        let mut chains = Chains::load(&conn).unwrap();
        let mut rows = HashMap::new();
        // 上限 3 バイト: SYN-ACK の 5 バイトは最初なので全部、それ以降はヘッダだけ
        let mut matcher = PacketMatcher {
            capture_bytes: 3,
            ..Default::default()
        };
        assert_eq!(
            flush(
                &mut conn,
                1,
                &mut procs,
                &mut rows,
                &mut matcher,
                &mut Sniffers::default(),
                &batch,
                &mut chains
            )
            .unwrap(),
            Written {
                flows: 3,
                dns: 1,
                data_rows: 2,
                data_bytes: 51,
                ends: 1,
                orphans: 1,
                packet_rows: 4,
                packet_bytes: (40 + 45 + 40 + 64) as u64,
                packets_unmatched: 2,
                ..Default::default()
            }
        );
        // 終わった通信は忘れる
        assert_eq!(rows.len(), 2);
        for (table, select, n) in [
            ("flow_data", DATA_VERIFY_SELECT, 2),
            ("flow_ends", END_VERIFY_SELECT, 1),
            ("packets", PACKET_VERIFY_SELECT, 4),
        ] {
            let v = crate::chain::verify(&conn, table, select).unwrap();
            assert_eq!((v.checked, v.broken.is_none()), (n, true), "{table}");
        }
        let (bytes_in, captured): (i64, i64) = conn
            .query_row(
                "SELECT bytes_in, (SELECT sum(length(data)) FROM flow_data WHERE flow_ref = f.id)
                 FROM net_flows f WHERE flow_id = 110",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap();
        assert_eq!((bytes_in, captured), (19, 51));
        // pcapng: 1 本目は SYN 3 + データ 2 + FIN 3、2 本目 (中身・終わりなし) は SYN 3 だけ
        let refs: Vec<(Option<i64>, i64, i64)> = conn
            .prepare("SELECT flow_ref, length(data), flags FROM packets ORDER BY id")
            .unwrap()
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap();
        assert_eq!(
            refs,
            vec![
                (Some(1), 40, 0),
                (Some(1), 45, 0),
                (None, 40, 2),
                (None, 64, 2 | 8)
            ]
        );
        // 1 本目は本物のパケット 2 つ、2 本目は合成した SYN 3 つ
        let mut pcap = Vec::new();
        let s = xtrace_pcap::export(&conn, &[1, 2], &mut pcap).unwrap();
        assert_eq!(
            (s.flows, s.packets, s.real_packets, s.real_flows),
            (2, 5, 2, 1)
        );
        assert!(
            pcap.windows(synack.len()).any(|w| w == synack),
            "real packet as is"
        );
        assert!(
            pcap.windows(11).any(|w| w == b"pid=7 x.exe"),
            "comment has the process"
        );
        let v = crate::chain::verify(&conn, "flows", VERIFY_SELECT).unwrap();
        assert_eq!(
            (v.checked, v.broken.is_none(), v.head),
            (3, true, chains.flows)
        );
        let v = crate::chain::verify(&conn, "dns_queries", DNS_VERIFY_SELECT).unwrap();
        assert_eq!(
            (v.checked, v.broken.is_none(), v.head),
            (1, true, chains.dns)
        );
        let a: String = conn
            .query_row(
                "SELECT addresses FROM net_dns WHERE process = 'x.exe'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(a, "93.184.215.14");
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
    #[test]
    fn writes_peer_info() {
        let dir = std::env::temp_dir().join(format!("xtrace-netdb-peer-{}", std::process::id()));
        let path = dir.join("network.db");
        let _ = std::fs::remove_dir_all(&dir);
        let mut conn = open(&path).unwrap();
        conn.execute(
            "INSERT INTO sessions (id, started_at, started_at_utc, protocol_version) VALUES (1, 0, '', 9)",
            [],
        )
        .unwrap();
        // UDP 53 番の通信と、外向きの TCP 443 番の通信
        let mut dns_ev = NetEvent {
            timestamp: 110,
            flow_id: 1,
            pid: 7,
            kind: xtrace_common::NET_KIND_FLOW,
            ip_version: 4,
            protocol: 17,
            local_port: 50001,
            remote_port: 53,
            ..Default::default()
        };
        dns_ev.local_addr[..4].copy_from_slice(&[10, 0, 0, 2]);
        dns_ev.remote_addr[..4].copy_from_slice(&[10, 0, 0, 1]);
        // example.com A の応答 (93.184.215.14, TTL 60)
        let q = crate::dnsmsg::build_query(5, "example.com", 1);
        let mut resp = q[..q.len() - 11].to_vec();
        resp[2] = 0x81;
        resp[3] = 0x80;
        resp[7] = 1;
        resp[11] = 0;
        resp.extend([0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 93, 184, 215, 14]);
        // TLS 1.3 の ServerHello (2 つの受信に分ける)
        let mut sh = vec![3, 3];
        sh.extend([0; 32]);
        sh.extend([0, 0x13, 0x01, 0, 0, 6, 0, 43, 0, 2, 3, 4]);
        let mut hs = vec![2, 0, 0, sh.len() as u8];
        hs.extend(&sh);
        let mut tls = vec![22, 3, 3, 0, hs.len() as u8];
        tls.extend(&hs);
        let data = |flow_id: u64, offset: u64, bytes: &[u8], protocol: u8| {
            Msg::Data(DataRecord {
                timestamp: 115,
                flow_id,
                direction: xtrace_common::NET_DIR_INBOUND,
                protocol,
                offset,
                flags: 0,
                original_length: bytes.len() as u32,
                data: bytes.to_vec(),
            })
        };
        let batch = vec![
            Msg::ProcessStart {
                pid: 7,
                time: 100,
                image: "x.exe".into(),
            },
            Msg::Flow(FlowRecord::from(&dns_ev)),
            // DNS はすぐソケットを閉じるので、終わりが中身より先に届く
            Msg::End {
                flow_id: 1,
                time: 112,
                bytes_out: 0,
                bytes_in: 0,
            },
            flow(7, 120, [93, 184, 215, 14], 443),
            data(1, 0, &resp, 17),
            data(120, 0, &tls[..20], 6),
            data(120, 20, &tls[20..], 6),
            Msg::Found(crate::peers::Found::Dns {
                timestamp: 130,
                server: "10.0.0.1".into(),
                raw: resp.clone(),
            }),
            Msg::Found(crate::peers::Found::Rdap(Box::new(
                crate::peers::RdapResult {
                    timestamp: 131,
                    addr: "93.184.215.14".into(),
                    url: "https://rdap.example/ip/93.184.215.14".into(),
                    status: 200,
                    org: Some("Edgecast Inc.".into()),
                    raw: "{}".into(),
                    ..Default::default()
                },
            ))),
        ];
        let mut chains = Chains::load(&conn).unwrap();
        let w = flush(
            &mut conn,
            1,
            &mut ProcTable::default(),
            &mut HashMap::new(),
            &mut PacketMatcher::default(),
            &mut Sniffers::default(),
            &batch,
            &mut chains,
        )
        .unwrap();
        assert_eq!(
            (
                w.dns_captured,
                w.dns_looked_up,
                w.dns_records,
                w.ip_owners,
                w.tls_handshakes,
                w.tls_certs
            ),
            (1, 1, 2, 1, 1, 0)
        );
        for ((table, select), n) in PEER_VERIFY.iter().zip([2, 2, 1, 1, 0]) {
            let v = crate::chain::verify(&conn, table, select).unwrap();
            assert_eq!((v.checked, v.broken.is_none()), (n, true), "{table}");
        }
        let m: Vec<(i64, Option<i64>, String)> = conn
            .prepare("SELECT source, flow_ref, qname FROM dns_messages ORDER BY id")
            .unwrap()
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap();
        assert_eq!(
            m,
            vec![
                (1, Some(1), "example.com".into()),
                (2, None, "example.com".into())
            ]
        );
        let (v, c): (i64, i64) = conn
            .query_row("SELECT version, cipher FROM tls_handshakes", [], |r| {
                Ok((r.get(0)?, r.get(1)?))
            })
            .unwrap();
        assert_eq!((v, c), (0x0304, 0x1301));
        drop(conn);
        show_peer(&path, "93.184.215.14").unwrap();
        show_peer(&path, "example.com").unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }
}
