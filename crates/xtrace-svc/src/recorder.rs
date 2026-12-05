//! ドライバからイベントを受け取り DB に書き込むメインループ。
//! コンソール実行とサービス実行の両方から使う。

use std::{
    path::PathBuf,
    sync::atomic::{AtomicBool, Ordering},
    time::{Duration, Instant},
};

use xtrace_common::{
    EventKind, FILE_FLAG_DELETE_CLEARED, FILE_FLAG_DELETE_ON_CLOSE, FILE_FLAG_DIRECTORY,
    FILE_FLAG_HAS_FILE_ID, FILE_FLAG_MAPPED_WRITE, FileEvent, FileOp, IMAGE_PROP_SYSTEM_MODE,
    ImageEvent, NET_DIR_INBOUND, NET_FLAG_LOOPBACK, NET_FLAG_NO_PID, NetEvent, ProcessEvent,
    REG_FLAG_DATA_TRUNCATED, REG_FLAG_HAS_OLD, REG_FLAG_UNREADABLE, REG_FLAG_WITH_KEY, RegOp,
    TOKEN_ELEVATED,
};

use windows_sys::Win32::System::Threading::{
    GetCurrentThread, SetThreadPriority, THREAD_PRIORITY_HIGHEST,
};

use crate::{
    db::DbWriter,
    device::{self, Device},
    dns::DnsWatcher,
    enrich,
    filedb::FileDbWriter,
    hashdb::HashDbWriter,
    imagedb::ImageDbWriter,
    log,
    netdb::NetDbWriter,
    regdb::RegDbWriter,
    regval,
};

pub struct RunOptions {
    pub db: PathBuf,
    /// この時間が経ったら終了する (テスト用)
    pub duration: Option<Duration>,
    /// 受信したイベントを stdout に表示する
    pub print: bool,
    /// ファイル操作イベントを表示する。値はパスの絞り込み (部分一致、大小無視。空なら全部)
    pub file_events: Option<String>,
    /// ファイル操作の保存先 (None なら保存しない)
    pub file_db: Option<PathBuf>,
    /// file.db の保持日数 (0 なら消さない)
    pub file_retention_days: u32,
    /// レジストリ操作を表示する。値はキーパス/値の名前の絞り込み (部分一致、大小無視。空なら全部)
    pub reg_events: Option<String>,
    /// レジストリ操作の保存先 (None なら保存しない)
    pub reg_db: Option<PathBuf>,
    /// registry.db の保持日数 (0 なら消さない)
    pub reg_retention_days: u32,
    /// イメージ (exe / DLL / ドライバ) の読み込みを表示する。値はパスの絞り込み (部分一致、大小無視。空なら全部)
    pub image_events: Option<String>,
    /// イメージの読み込みの保存先 (None なら保存しない)
    pub image_db: Option<PathBuf>,
    /// image.db の保持日数 (0 なら消さない)
    pub image_retention_days: u32,
    /// ネットワーク通信を表示する。値は行の絞り込み (部分一致、大小無視。空なら全部)
    pub net_events: Option<String>,
    /// ネットワーク通信の保存先 (None なら保存しない)
    pub net_db: Option<PathBuf>,
    /// network.db の保持日数 (0 なら消さない)
    pub net_retention_days: u32,
    /// 1 通信・片方向あたり保存する中身のバイト数 (0 = 保存しない、u32::MAX = 上限なし)
    pub net_capture_bytes: u32,
    /// IP パケットを 1 つあたり何バイトまで取るか (0 = 取らない)
    pub net_packet_bytes: u32,
    /// 通信の相手を自分から調べる (None なら調べない)
    pub net_lookup: Option<crate::peers::LookupOptions>,
    /// ファイルのハッシュの保存先 (None なら計算しない)
    pub hash_db: Option<PathBuf>,
    /// hash.db の履歴の保持日数 (0 なら消さない)
    pub hash_retention_days: u32,
}

impl RunOptions {
    fn reads_files(&self) -> bool {
        self.file_events.is_some() || self.file_db.is_some() || self.hash_db.is_some()
    }

    fn reads_registry(&self) -> bool {
        self.reg_events.is_some() || self.reg_db.is_some()
    }

    fn reads_images(&self) -> bool {
        self.image_events.is_some() || self.image_db.is_some()
    }

    fn reads_net(&self) -> bool {
        self.net_events.is_some() || self.net_db.is_some()
    }
}

/// `stop` が立つか `duration` が経つまで記録する。失敗時は Err。
pub fn run(opts: &RunOptions, stop: &AtomicBool) -> Result<(), String> {
    // 負荷が高い時もドライバのリングを先に空けられるよう、受信スレッドは優先度を上げる
    unsafe { SetThreadPriority(GetCurrentThread(), THREAD_PRIORITY_HIGHEST) };
    let (device, writer, mut file_db, mut reg_db, mut image_db, mut net_db, mut hash_db) =
        open(opts).inspect_err(|e| log!("xtrace-svc: {e}"))?;
    log!(
        "xtrace-svc {}: connected to {} (protocol v{}), db={}{}{}{}{}{}{}",
        env!("CARGO_PKG_VERSION"),
        xtrace_common::USER_DEVICE_PATH,
        xtrace_common::PROTOCOL_VERSION,
        opts.db.display(),
        opts.file_db
            .as_ref()
            .map(|p| format!(
                ", file db={} (keep {} days)",
                p.display(),
                opts.file_retention_days
            ))
            .unwrap_or_default(),
        opts.reg_db
            .as_ref()
            .map(|p| format!(
                ", registry db={} (keep {} days)",
                p.display(),
                opts.reg_retention_days
            ))
            .unwrap_or_default(),
        opts.image_db
            .as_ref()
            .map(|p| format!(
                ", image db={} (keep {} days)",
                p.display(),
                opts.image_retention_days
            ))
            .unwrap_or_default(),
        opts.net_db
            .as_ref()
            .map(|p| format!(
                ", network db={} (keep {} days)",
                p.display(),
                opts.net_retention_days
            ))
            .unwrap_or_default(),
        opts.hash_db
            .as_ref()
            .map(|p| format!(
                ", hash db={} (keep history {} days)",
                p.display(),
                opts.hash_retention_days
            ))
            .unwrap_or_default(),
        opts.duration
            .map(|d| format!(", exit after {}s", d.as_secs()))
            .unwrap_or_default()
    );

    // 自分の DB のチェーンを定期的に確かめる (起動 10 分後と、その後 24 時間ごと)
    let self_check = crate::selfcheck::SelfCheck::start(crate::selfcheck::targets(
        &opts.db,
        opts.file_db.as_deref(),
        opts.reg_db.as_deref(),
        opts.image_db.as_deref(),
        opts.net_db.as_deref(),
        opts.hash_db.as_deref(),
    ))
    .inspect_err(|e| log!("chain check: failed to start: {e}"))
    .ok();

    let start = Instant::now();
    let mut buf = device::EventBuffer::new(64);
    let mut file_buf = device::EventBuffer::new(256);
    let mut file_stats = FileStats::default();
    let mut reg_buf = device::RegBuffer::new(4 << 20);
    let mut reg_stats = RegStats::default();
    let mut reg_pending = false;
    let mut image_buf = device::EventBuffer::new(256);
    let mut image_stats = ImageStats::default();
    let mut image_pending = false;
    let mut net_buf = device::EventBuffer::new(512);
    let mut net_stats = NetStats::default();
    // 古いドライバなどで読めなければ以後は読まない
    let mut net_enabled = opts.reads_net();
    let mut net_data_buf = device::NetDataBuffer::new(4 << 20);
    let mut packet_buf = device::NetDataBuffer::new(4 << 20);
    // 古いドライバならパケットだけ止める
    let mut packets_enabled = net_enabled && opts.net_packet_bytes > 0;
    if net_enabled {
        let cfg = xtrace_common::NetConfig {
            capture_bytes: opts.net_capture_bytes,
            packet_bytes: opts.net_packet_bytes,
        };
        if let Err(e) = device.set_net_config(&cfg) {
            log!("network: setting capture size failed: {e}");
        }
    }
    // 名前解決 (ETW)。通信の相手の名前に使う。始められなくても通信の記録は続ける
    let dns = if opts.reads_net() {
        let print = opts
            .net_events
            .as_deref()
            .filter(|_| opts.print)
            .map(str::to_lowercase);
        let sink = net_db.as_ref().and_then(NetDbWriter::dns_sink);
        match DnsWatcher::start(move |q| {
            if let Some(filter) = &print {
                let line = format_dns_query(&q);
                if filter.is_empty() || line.to_lowercase().contains(filter.as_str()) {
                    println!("{line}");
                }
            }
            if let Some(sink) = &sink {
                sink(q);
            }
        }) {
            Ok(w) => Some(w),
            Err(e) => {
                log!("dns: {e} (names of network peers are not recorded)");
                None
            }
        }
    } else {
        None
    };
    let mut last_dropped = None::<u64>;
    let mut total = 0u64;
    let mut result = Ok(());

    let mut file_pending = false;
    // パケットをたくさん読めた (大きな転送の最中)。待たずに読み直してドライバのリングをあふれさせない
    let mut packets_busy = false;
    'outer: while !stop.load(Ordering::Relaxed) {
        if let Some(d) = opts.duration
            && start.elapsed() >= d
        {
            break;
        }
        // 1 秒ごとに起きて停止要求を確認する。ファイル側の読み残しがあれば待たない
        // (ドライバはリングが空→非空になった時しかシグナルしないため)
        if !file_pending
            && !packets_busy
            && !reg_pending
            && !image_pending
            // ネットワークはドライバが知らせないので、記録する時は短い間隔で読みに行く
            && let Err(e) = device.wait(if net_enabled {
                Duration::from_millis(250)
            } else {
                Duration::from_secs(1)
            })
        {
            result = Err(format!("wait failed: {e}"));
            break;
        }

        // シグナル 1 回で複数件溜まっていることがあるので空になるまで読む
        loop {
            let (header, events) = match device.read_events(&mut buf) {
                Ok(r) => r,
                Err(e) => {
                    result = Err(format!("read failed: {e}"));
                    break 'outer;
                }
            };
            if last_dropped != Some(header.dropped_total) {
                // 初回は値を記録するだけ (前回セッション以前のドロップも含む累計なので)
                if let Some(prev) = last_dropped {
                    log!(
                        "driver dropped {} events (total {})",
                        header.dropped_total - prev,
                        header.dropped_total
                    );
                }
                writer.dropped(header.dropped_total);
                last_dropped = Some(header.dropped_total);
            }
            for ev in events {
                writer.push(ev);
                if let Some(f) = &mut file_db {
                    f.push_process(ev);
                }
                if let Some(r) = &mut reg_db {
                    r.push_process(ev);
                }
                if let Some(i) = &mut image_db {
                    i.push_process(ev);
                }
                if let Some(n) = &mut net_db {
                    n.push_process(ev);
                }
                if opts.print {
                    print_event(ev);
                }
            }
            total += events.len() as u64;
            if events.is_empty() {
                break;
            }
        }

        if opts.reads_files() {
            let print = opts.file_events.as_deref().filter(|_| opts.print);
            match drain_file_events(
                &device,
                &mut file_buf,
                print,
                file_db.as_mut(),
                hash_db.as_mut(),
                &mut file_stats,
            ) {
                Ok(pending) => file_pending = pending,
                Err(e) => {
                    result = Err(format!("read file events failed: {e}"));
                    break;
                }
            }
        }
        if opts.reads_registry() {
            let print = opts.reg_events.as_deref().filter(|_| opts.print);
            match drain_reg_events(
                &device,
                &mut reg_buf,
                print,
                reg_db.as_mut(),
                &mut reg_stats,
            ) {
                Ok(pending) => reg_pending = pending,
                Err(e) => {
                    result = Err(format!("read registry events failed: {e}"));
                    break;
                }
            }
        }
        if opts.reads_images() {
            let print = opts.image_events.as_deref().filter(|_| opts.print);
            match drain_image_events(
                &device,
                &mut image_buf,
                print,
                image_db.as_mut(),
                &mut image_stats,
            ) {
                Ok(pending) => image_pending = pending,
                Err(e) => {
                    result = Err(format!("read image events failed: {e}"));
                    break;
                }
            }
        }
        if net_enabled {
            let print = opts.net_events.as_deref().filter(|_| opts.print);
            if let Err(e) = drain_net_events(
                &device,
                &mut net_buf,
                print,
                net_db.as_mut(),
                &mut net_stats,
            ) {
                log!("read network events failed: {e} (network capture is off)");
                net_enabled = false;
            }
            if net_enabled
                && let Err(e) = drain_net_data(
                    &device,
                    &mut net_data_buf,
                    print,
                    net_db.as_mut(),
                    &mut net_stats,
                )
            {
                log!("read network data failed: {e} (network capture is off)");
                net_enabled = false;
            }
            packets_busy = false;
            if net_enabled && packets_enabled {
                match drain_net_packets(
                    &device,
                    &mut packet_buf,
                    print,
                    net_db.as_mut(),
                    &mut net_stats,
                ) {
                    Ok(busy) => packets_busy = busy,
                    Err(e) => {
                        log!("read network packets failed: {e} (packet capture is off)");
                        packets_enabled = false;
                    }
                }
            }
        }
    }
    if opts.reads_net() {
        log!(
            "network events: flows={} ends={} data={} records {} bytes, printed={} driver dropped={} (total {}), data dropped={} bytes (total {}), packets={} {} bytes, packets dropped={} bytes (total {})",
            net_stats.received,
            net_stats.ends,
            net_stats.data_records,
            net_stats.data_bytes,
            net_stats.printed,
            net_stats.dropped - net_stats.dropped_at_start.unwrap_or(0),
            net_stats.dropped,
            net_stats.data_dropped - net_stats.data_dropped_at_start.unwrap_or(0),
            net_stats.data_dropped,
            net_stats.packets,
            net_stats.packet_bytes,
            net_stats.packets_dropped - net_stats.packets_dropped_at_start.unwrap_or(0),
            net_stats.packets_dropped
        );
    }
    if opts.reads_images() {
        log!(
            "image events: loaded={} printed={} driver dropped={} (total {})",
            image_stats.received,
            image_stats.printed,
            image_stats.dropped - image_stats.dropped_at_start.unwrap_or(0),
            image_stats.dropped
        );
    }
    if opts.reads_files() {
        log!(
            "file events: create={} write={} delete={} rename={} basic={} size={} link={} security={} printed={} driver dropped={} (total {})",
            file_stats.by_op[1],
            file_stats.by_op[2],
            file_stats.by_op[3],
            file_stats.by_op[4],
            file_stats.by_op[5],
            file_stats.by_op[6],
            file_stats.by_op[7],
            file_stats.by_op[8],
            file_stats.printed,
            file_stats.dropped - file_stats.dropped_at_start.unwrap_or(0),
            file_stats.dropped
        );
    }

    if opts.reads_registry() {
        log!(
            "registry events: create-key={} set-value={} delete-key={} delete-value={} rename-key={} printed={} driver dropped={} (total {})",
            reg_stats.by_op[1],
            reg_stats.by_op[2],
            reg_stats.by_op[3],
            reg_stats.by_op[4],
            reg_stats.by_op[5],
            reg_stats.printed,
            reg_stats.dropped - reg_stats.dropped_at_start.unwrap_or(0),
            reg_stats.dropped
        );
    }

    // 検証中なら中断する (読み取り専用なので書き込みは待たせない)
    if let Some(c) = self_check {
        c.stop();
    }
    // デバイスを先に閉じてから DB を閉じる
    drop(device);
    // 名前解決の受信を止める (network.db への送り口を閉じる)
    if let Some(w) = dns {
        w.stop();
    }
    if let Some(n) = net_db {
        match n.finish() {
            Ok(s) => log!(
                "network: inserted {} flows ({} named) and {} dns queries, {} packets {} bytes ({} unmatched), dns answers {} captured / {} looked up ({} records), ip owners {}, tls {} handshakes / {} certs in {} batches (session {}), app dropped={}, retention removed={}, flush total={}ms max={}ms, checkpoint total={}ms max={}ms",
                s.inserted,
                s.named,
                s.dns_inserted,
                s.packet_rows,
                s.packet_bytes,
                s.packets_unmatched,
                s.dns_captured,
                s.dns_looked_up,
                s.dns_records,
                s.ip_owners,
                s.tls_handshakes,
                s.tls_certs,
                s.batches,
                s.session_id,
                s.app_dropped,
                s.retention_deleted,
                s.flush_ms,
                s.max_flush_ms,
                s.checkpoint_ms,
                s.max_checkpoint_ms
            ),
            Err(e) => log!("network: failed to close session: {e}"),
        }
    }
    if let Some(i) = image_db {
        match i.finish() {
            Ok(s) => log!(
                "image: inserted {} in {} batches (session {}), app dropped={}, retention removed={}, sha256 computed={} from hash.db={} failed={}, signatures checked={} undecided={}, flush total={}ms max={}ms, checkpoint total={}ms max={}ms",
                s.inserted,
                s.batches,
                s.session_id,
                s.app_dropped,
                s.retention_deleted,
                s.hashes_computed,
                s.hashes_reused,
                s.hash_failed,
                s.signatures_checked,
                s.signatures_unknown,
                s.flush_ms,
                s.max_flush_ms,
                s.checkpoint_ms,
                s.max_checkpoint_ms
            ),
            Err(e) => log!("image: failed to close session: {e}"),
        }
    }
    if let Some(r) = reg_db {
        match r.finish() {
            Ok(s) => log!(
                "registry: inserted {} in {} batches (session {}), app dropped={}, retention removed={}, flush total={}ms max={}ms, checkpoint total={}ms max={}ms",
                s.inserted,
                s.batches,
                s.session_id,
                s.app_dropped,
                s.retention_deleted,
                s.flush_ms,
                s.max_flush_ms,
                s.checkpoint_ms,
                s.max_checkpoint_ms
            ),
            Err(e) => log!("registry: failed to close session: {e}"),
        }
    }
    if let Some(h) = hash_db {
        match h.finish() {
            Ok(s) => log!(
                "hash: inserted {} rows (session {}), hashed={} failed={} triggers dropped={}, retention removed={}, checkpoint total={}ms max={}ms",
                s.inserted,
                s.session_id,
                s.hashed,
                s.failed,
                s.triggers_dropped,
                s.retention_deleted,
                s.checkpoint_ms,
                s.max_checkpoint_ms
            ),
            Err(e) => log!("hash: failed to close session: {e}"),
        }
    }
    if let Some(f) = file_db {
        match f.finish() {
            Ok(s) => log!(
                "file: inserted {} in {} batches (session {}), app dropped={}, retention removed={}, flush total={}ms max={}ms, checkpoint total={}ms max={}ms",
                s.inserted,
                s.batches,
                s.session_id,
                s.app_dropped,
                s.retention_deleted,
                s.flush_ms,
                s.max_flush_ms,
                s.checkpoint_ms,
                s.max_checkpoint_ms
            ),
            Err(e) => log!("file: failed to close session: {e}"),
        }
    }
    match writer.finish() {
        Ok(s) => log!(
            "xtrace-svc: stopped after {}s; received {total} events, inserted {} in {} batches \
             (session {}), driver dropped_total={}, sha256 computed={} cached={} failed={}",
            start.elapsed().as_secs(),
            s.inserted,
            s.batches,
            s.session_id,
            last_dropped.unwrap_or(0),
            s.hashes_computed,
            s.hash_cache_hits,
            s.hash_failed
        ),
        Err(e) => log!("xtrace-svc: failed to close session: {e}"),
    }
    if let Err(e) = &result {
        log!("xtrace-svc: {e}");
    }
    result
}

/// 開いたデバイスと各 DB の書き込み先
type Opened = (
    Device,
    DbWriter,
    Option<FileDbWriter>,
    Option<RegDbWriter>,
    Option<ImageDbWriter>,
    Option<NetDbWriter>,
    Option<HashDbWriter>,
);

fn open(opts: &RunOptions) -> Result<Opened, String> {
    let device = Device::open().map_err(|e| {
        format!(
            "failed to open {}: {e} (ドライバがロードされているか、管理者/SYSTEM で実行しているか確認)",
            xtrace_common::USER_DEVICE_PATH
        )
    })?;
    let writer = DbWriter::start(&opts.db)
        .map_err(|e| format!("failed to open database {}: {e}", opts.db.display()))?;
    let file_db = match &opts.file_db {
        Some(p) => Some(
            FileDbWriter::start(p, opts.file_retention_days)
                .map_err(|e| format!("failed to open database {}: {e}", p.display()))?,
        ),
        None => None,
    };
    let reg_db = match &opts.reg_db {
        Some(p) => Some(
            RegDbWriter::start(p, opts.reg_retention_days)
                .map_err(|e| format!("failed to open database {}: {e}", p.display()))?,
        ),
        None => None,
    };
    let image_db = match &opts.image_db {
        Some(p) => Some(
            ImageDbWriter::start(p, opts.image_retention_days, opts.hash_db.as_deref())
                .map_err(|e| format!("failed to open database {}: {e}", p.display()))?,
        ),
        None => None,
    };
    let net_db = match &opts.net_db {
        Some(p) => Some(
            NetDbWriter::start(
                p,
                opts.net_retention_days,
                opts.net_capture_bytes,
                opts.net_lookup.clone(),
            )
            .map_err(|e| format!("failed to open database {}: {e}", p.display()))?,
        ),
        None => None,
    };
    let hash_db = match &opts.hash_db {
        Some(p) => Some(
            HashDbWriter::start(p, opts.hash_retention_days)
                .map_err(|e| format!("failed to open database {}: {e}", p.display()))?,
        ),
        None => None,
    };
    Ok((device, writer, file_db, reg_db, image_db, net_db, hash_db))
}

#[derive(Default)]
struct ImageStats {
    received: u64,
    printed: u64,
    dropped_at_start: Option<u64>,
    dropped: u64,
}

/// 1 回の drain で読む最大回数
const IMAGE_READS_PER_PASS: usize = 16;

/// イメージ用リングを読み、`filter` (None なら表示しない) に合うものを表示する。
/// 読み残しがあるかもしれなければ true。
fn drain_image_events(
    device: &Device,
    buf: &mut device::EventBuffer<ImageEvent>,
    filter: Option<&str>,
    mut db: Option<&mut ImageDbWriter>,
    stats: &mut ImageStats,
) -> std::io::Result<bool> {
    use std::io::Write;
    let filter = filter.map(str::to_lowercase);
    let mut out = std::io::BufWriter::new(std::io::stdout().lock());
    for _ in 0..IMAGE_READS_PER_PASS {
        let (header, events) = device.read_image_events(buf)?;
        if stats.dropped_at_start.is_none() {
            stats.dropped_at_start = Some(header.dropped_total);
            stats.dropped = header.dropped_total;
            if let Some(db) = db.as_deref_mut() {
                db.dropped(header.dropped_total);
            }
        }
        if header.dropped_total != stats.dropped {
            log!(
                "driver dropped {} image events (total {})",
                header.dropped_total - stats.dropped,
                header.dropped_total
            );
            stats.dropped = header.dropped_total;
            if let Some(db) = db.as_deref_mut() {
                db.dropped(header.dropped_total);
            }
        }
        for ev in events {
            if let Some(db) = db.as_deref_mut() {
                db.push_image(ev);
            }
            stats.received += 1;
            let Some(filter) = &filter else { continue };
            let path = String::from_utf16_lossy(ev.path());
            if filter.is_empty() || path.to_lowercase().contains(filter) {
                stats.printed += 1;
                writeln!(
                    out,
                    "{} pid={:<6} LOAD    {}{path} base=0x{:X} size=0x{:X} signing={}/{}",
                    device::format_filetime(ev.timestamp),
                    ev.pid,
                    if ev.properties & IMAGE_PROP_SYSTEM_MODE != 0 {
                        "(kernel) "
                    } else {
                        ""
                    },
                    ev.image_base,
                    ev.image_size,
                    xtrace_common::image_signature_level(ev.properties),
                    xtrace_common::image_signature_type(ev.properties),
                )?;
            }
        }
        if events.len() < buf.capacity() {
            out.flush()?;
            return Ok(false);
        }
    }
    out.flush()?;
    Ok(true)
}

#[derive(Default)]
struct FileStats {
    /// FileOp の値ごとの件数
    by_op: [u64; 9],
    printed: u64,
    /// ドライバの累計ドロップ数 (最初に読んだ値。前回セッション以前の分も含む)
    dropped_at_start: Option<u64>,
    dropped: u64,
}

/// 1 回の drain で読む最大回数 (プロセス側や停止確認を飢えさせないため)
const FILE_READS_PER_PASS: usize = 16;

/// ファイル用リングを読み、`filter` (None なら表示しない) に合うものを表示する。
/// 読み残しがあるかもしれなければ true。
fn drain_file_events(
    device: &Device,
    buf: &mut device::EventBuffer<FileEvent>,
    filter: Option<&str>,
    mut db: Option<&mut FileDbWriter>,
    mut hash_db: Option<&mut HashDbWriter>,
    stats: &mut FileStats,
) -> std::io::Result<bool> {
    use std::io::Write;
    let filter = filter.map(str::to_lowercase);
    let mut out = std::io::BufWriter::new(std::io::stdout().lock());
    for _ in 0..FILE_READS_PER_PASS {
        let (header, events) = device.read_file_events(buf)?;
        if stats.dropped_at_start.is_none() {
            stats.dropped_at_start = Some(header.dropped_total);
            stats.dropped = header.dropped_total;
            if let Some(db) = db.as_deref_mut() {
                db.dropped(header.dropped_total);
            }
        }
        if header.dropped_total != stats.dropped {
            log!(
                "driver dropped {} file events (total {})",
                header.dropped_total - stats.dropped,
                header.dropped_total
            );
            stats.dropped = header.dropped_total;
            if let Some(db) = db.as_deref_mut() {
                db.dropped(header.dropped_total);
            }
            if let Some(h) = hash_db.as_deref() {
                h.missed();
            }
        }
        for ev in events {
            if let Some(db) = db.as_deref_mut() {
                db.push_file(ev);
            }
            if let Some(h) = hash_db.as_deref_mut() {
                h.push_file(ev);
            }
            if let Some(n) = stats.by_op.get_mut(ev.op as usize) {
                *n += 1;
            }
            let Some(filter) = &filter else { continue };
            let path = String::from_utf16_lossy(ev.path());
            let new_path = String::from_utf16_lossy(ev.new_path());
            if filter.is_empty()
                || path.to_lowercase().contains(filter)
                || new_path.to_lowercase().contains(filter)
            {
                stats.printed += 1;
                print_file_event(&mut out, ev, &path, &new_path)?;
            }
        }
        if events.len() < buf.capacity() {
            out.flush()?;
            return Ok(false);
        }
    }
    out.flush()?;
    Ok(true)
}

fn print_file_event(
    out: &mut impl std::io::Write,
    ev: &FileEvent,
    path: &str,
    new_path: &str,
) -> std::io::Result<()> {
    let time = device::format_filetime(ev.timestamp);
    let dir = if ev.flags & FILE_FLAG_DIRECTORY != 0 {
        " [dir]"
    } else {
        ""
    };
    let detail = match ev.op {
        x if x == FileOp::Create as u32 => {
            let result = match ev.create_result {
                0 => "superseded",
                1 => "opened",
                2 => "created",
                3 => "overwritten",
                _ => "?",
            };
            let doc = if ev.flags & FILE_FLAG_DELETE_ON_CLOSE != 0 {
                " delete-on-close"
            } else {
                ""
            };
            format!("CREATE  {result} access=0x{:08X}{doc}", ev.desired_access)
        }
        x if x == FileOp::Write as u32 => {
            let mapped = ev.flags & FILE_FLAG_MAPPED_WRITE != 0;
            if ev.write_count == 0 && mapped {
                "WRITE   via memory map".to_owned()
            } else {
                let m = if mapped { " +memory map" } else { "" };
                format!(
                    "WRITE   {} times, {} bytes{m}",
                    ev.write_count, ev.write_bytes
                )
            }
        }
        x if x == FileOp::Delete as u32 => {
            if ev.flags & FILE_FLAG_DELETE_CLEARED != 0 {
                "UNDELETE".into()
            } else {
                "DELETE ".into()
            }
        }
        x if x == FileOp::Rename as u32 => format!("RENAME  -> {new_path}"),
        x if x == FileOp::HardLink as u32 => format!("LINK    -> {new_path}"),
        x if x == FileOp::SetSize as u32 => format!("SETSIZE {} bytes", ev.info),
        x if x == FileOp::SetSecurity as u32 => format!("SETSEC  info=0x{:X}", ev.info),
        x if x == FileOp::SetBasic as u32 => {
            let t = |v: i64| match v {
                0 => "-".to_owned(),
                -1 => "freeze".to_owned(),
                v => device::format_filetime(v),
            };
            format!(
                "SETBASIC attr=0x{:X} created={} accessed={} written={} changed={}",
                ev.info,
                t(ev.times[0]),
                t(ev.times[1]),
                t(ev.times[2]),
                t(ev.times[3])
            )
        }
        other => format!("op={other}"),
    };
    let status = if ev.status < 0 {
        format!(" [status 0x{:08X}]", ev.status as u32)
    } else {
        String::new()
    };
    let id = if ev.flags & FILE_FLAG_HAS_FILE_ID != 0 {
        format!(
            " id={:016X}:{}",
            ev.volume_serial,
            ev.file_id
                .iter()
                .rev()
                .map(|b| format!("{b:02X}"))
                .collect::<String>()
        )
    } else {
        String::new()
    };
    writeln!(
        out,
        "{time} pid={:<6} {detail} {path}{dir}{status}{id}",
        ev.pid
    )
}

fn print_event(ev: &ProcessEvent) {
    let time = device::format_filetime(ev.timestamp);
    if ev.kind == EventKind::Create as u32 {
        let image = String::from_utf16_lossy(ev.image_path());
        let cmdline = String::from_utf16_lossy(ev.command_line());
        let trunc = if ev.truncated != 0 {
            " (truncated)"
        } else {
            ""
        };
        let user = enrich::sid_to_string(ev.user_sid()).unwrap_or_else(|| "?".into());
        let elevated = if ev.token_flags & TOKEN_ELEVATED != 0 {
            " elevated"
        } else {
            ""
        };
        println!(
            "{time} CREATE pid={} ppid={} creator={}:{} status=0x{:08X} image={image}{trunc}",
            ev.pid, ev.parent_pid, ev.creator_pid, ev.creator_tid, ev.creation_status as u32
        );
        println!(
            "{time}        user={user} integrity={}{elevated} session={}",
            enrich::integrity_label(ev.integrity_rid),
            ev.win_session_id
        );
        if !cmdline.is_empty() {
            println!("{time}        cmdline={cmdline}");
        }
    } else {
        println!(
            "{time} EXIT   pid={} exit=0x{:08X}",
            ev.pid, ev.exit_status as u32
        );
    }
}

#[derive(Default)]
struct RegStats {
    /// RegOp の値ごとの件数
    by_op: [u64; 6],
    printed: u64,
    dropped_at_start: Option<u64>,
    dropped: u64,
}

/// 1 回の drain で読む最大回数
const REG_READS_PER_PASS: usize = 8;

/// レジストリ用リングを読み、`filter` (None なら表示しない) に合うものを表示する。
/// 読み残しがあるかもしれなければ true。
fn drain_reg_events(
    device: &Device,
    buf: &mut device::RegBuffer,
    filter: Option<&str>,
    mut db: Option<&mut RegDbWriter>,
    stats: &mut RegStats,
) -> std::io::Result<bool> {
    use std::io::Write;
    let filter = filter.map(str::to_lowercase);
    let mut out = std::io::BufWriter::new(std::io::stdout().lock());
    for _ in 0..REG_READS_PER_PASS {
        let (header, records) = device.read_reg_events(buf)?;
        if stats.dropped_at_start.is_none() {
            stats.dropped_at_start = Some(header.dropped_total);
            stats.dropped = header.dropped_total;
            if let Some(db) = db.as_deref_mut() {
                db.dropped(header.dropped_total);
            }
        }
        if header.dropped_total != stats.dropped {
            log!(
                "driver dropped {} registry events (total {})",
                header.dropped_total - stats.dropped,
                header.dropped_total
            );
            stats.dropped = header.dropped_total;
            if let Some(db) = db.as_deref_mut() {
                db.dropped(header.dropped_total);
            }
        }
        if header.count == 0 {
            out.flush()?;
            return Ok(false);
        }
        for rec in records {
            let rec = rec?;
            if let Some(db) = db.as_deref_mut() {
                db.push_reg(&rec);
            }
            if let Some(n) = stats.by_op.get_mut(rec.header.op as usize) {
                *n += 1;
            }
            warn_guarded_key(&rec);
            let Some(filter) = &filter else { continue };
            let key = String::from_utf16_lossy(rec.key);
            let name = String::from_utf16_lossy(rec.value_name);
            if filter.is_empty()
                || key.to_lowercase().contains(filter)
                || name.to_lowercase().contains(filter)
            {
                stats.printed += 1;
                print_reg_event(&mut out, &rec, &key, &name)?;
            }
        }
    }
    out.flush()?;
    Ok(true)
}

/// ブート構成 (BCD) の変更と、守っているサービスのキーへの拒否された変更をログに警告する。
/// BCD はセーフモードでの起動 (ドライバを読み込まない) やテスト署名の無効化に使えるので、拒まずに記録だけする
fn warn_guarded_key(rec: &device::RegRecord) {
    use xtrace_common::protect::{is_bcd_key, is_protected_key};
    const ACCESS_DENIED: i32 = 0xC000_0022_u32 as i32;
    let h = &rec.header;
    let what = if is_bcd_key(rec.key) {
        // セッションマネージャ (smss.exe) は起動のたびに BCD を書くので除く
        if h.status == ACCESS_DENIED || is_session_manager(h.pid) {
            return;
        }
        "boot configuration (BCD) changed"
    } else if h.status == ACCESS_DENIED && is_protected_key(rec.key) {
        "refused a change to the protected service key"
    } else {
        return;
    };
    let name = String::from_utf16_lossy(rec.value_name);
    log!(
        "warning: {what}: pid {} op {} {}{}{}",
        h.pid,
        h.op,
        String::from_utf16_lossy(rec.key),
        if name.is_empty() { "" } else { " " },
        name
    );
}

/// `pid` が `\Windows\System32\smss.exe` か (もう終わっていれば false)
fn is_session_manager(pid: u32) -> bool {
    use windows_sys::Win32::{
        Foundation::CloseHandle,
        System::Threading::{
            OpenProcess, PROCESS_NAME_WIN32, PROCESS_QUERY_LIMITED_INFORMATION,
            QueryFullProcessImageNameW,
        },
    };
    let h = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
    if h.is_null() {
        return false;
    }
    let mut buf = [0u16; 512];
    let mut len = buf.len() as u32;
    let ok =
        unsafe { QueryFullProcessImageNameW(h, PROCESS_NAME_WIN32, buf.as_mut_ptr(), &mut len) };
    unsafe { CloseHandle(h) };
    ok != 0
        && String::from_utf16_lossy(&buf[..len as usize])
            .to_ascii_lowercase()
            .ends_with(r"\windows\system32\smss.exe")
}

fn print_reg_event(
    out: &mut impl std::io::Write,
    rec: &device::RegRecord,
    key: &str,
    name: &str,
) -> std::io::Result<()> {
    let h = &rec.header;
    let time = device::format_filetime(h.timestamp);
    let name = if name.is_empty() { "(default)" } else { name };
    let unreadable = if h.flags & REG_FLAG_UNREADABLE != 0 {
        " (unreadable)"
    } else {
        ""
    };
    let old = if h.flags & REG_FLAG_HAS_OLD != 0 {
        format!(
            " (was {} {})",
            regval::type_name(h.old_value_type),
            regval::format_value(h.old_value_type, rec.old_data, 32)
        )
    } else {
        String::new()
    };
    let status = if h.status < 0 {
        format!(" [status 0x{:08X}]", h.status as u32)
    } else {
        String::new()
    };
    let detail = match h.op {
        x if x == RegOp::CreateKey as u32 => format!("CREATEKEY {key}"),
        x if x == RegOp::DeleteKey as u32 => format!("DELETEKEY {key}"),
        x if x == RegOp::DeleteValue as u32 => {
            let with_key = if h.flags & REG_FLAG_WITH_KEY != 0 {
                " (with key)"
            } else {
                ""
            };
            format!("DELVALUE  {key} : {name}{old}{with_key}{unreadable}")
        }
        x if x == RegOp::RenameKey as u32 => format!("RENAMEKEY {key} -> {name}{unreadable}"),
        x if x == RegOp::SetValue as u32 => {
            let trunc = if h.flags & REG_FLAG_DATA_TRUNCATED != 0 {
                format!(" (truncated, original {} bytes)", h.data_original_len)
            } else {
                String::new()
            };
            format!(
                "SETVALUE  {key} : {name} = {} {} [{} bytes]{trunc}{old}{unreadable}",
                regval::type_name(h.value_type),
                regval::format_value(h.value_type, rec.data, 32),
                rec.data.len()
            )
        }
        other => format!("op={other} {key}"),
    };
    writeln!(out, "{time} pid={:<6} {detail}{status}", h.pid)
}

#[derive(Default)]
struct NetStats {
    received: u64,
    ends: u64,
    data_records: u64,
    data_bytes: u64,
    data_dropped_at_start: Option<u64>,
    data_dropped: u64,
    packets: u64,
    packet_bytes: u64,
    packets_dropped_at_start: Option<u64>,
    packets_dropped: u64,
    printed: u64,
    dropped_at_start: Option<u64>,
    dropped: u64,
}

/// ネットワーク用リングを読む (ドライバは通知しないので毎回呼ぶ)。`filter` (None なら表示しない) に合うものを表示する
fn drain_net_events(
    device: &Device,
    buf: &mut device::EventBuffer<NetEvent>,
    filter: Option<&str>,
    mut db: Option<&mut NetDbWriter>,
    stats: &mut NetStats,
) -> std::io::Result<()> {
    use std::io::Write;
    let filter = filter.map(str::to_lowercase);
    let mut out = std::io::BufWriter::new(std::io::stdout().lock());
    loop {
        let (header, events) = device.read_net_events(buf)?;
        if stats.dropped_at_start.is_none() {
            stats.dropped_at_start = Some(header.dropped_total);
            stats.dropped = header.dropped_total;
            if let Some(db) = db.as_deref_mut() {
                db.dropped(header.dropped_total);
            }
        }
        if header.dropped_total != stats.dropped {
            if let Some(db) = db.as_deref_mut() {
                db.dropped(header.dropped_total);
            }
            log!(
                "driver dropped {} network events (total {})",
                header.dropped_total - stats.dropped,
                header.dropped_total
            );
            stats.dropped = header.dropped_total;
        }
        for ev in events {
            if let Some(db) = db.as_deref_mut() {
                db.push_flow(ev);
            }
            if ev.kind == xtrace_common::NET_KIND_END {
                stats.ends += 1;
            } else {
                stats.received += 1;
            }
            let Some(filter) = &filter else { continue };
            let line = format_net_event(ev);
            if filter.is_empty() || line.to_lowercase().contains(filter) {
                stats.printed += 1;
                writeln!(out, "{line}")?;
            }
        }
        if events.len() < buf.capacity() {
            break;
        }
    }
    out.flush()
}

/// IP アドレス (ネットワークバイトオーダー) を文字列にする
pub fn format_addr(version: u8, addr: &[u8; 16]) -> String {
    if version == 6 {
        std::net::Ipv6Addr::from(*addr).to_string()
    } else {
        std::net::Ipv4Addr::new(addr[0], addr[1], addr[2], addr[3]).to_string()
    }
}

/// IP のプロトコル番号の名前
pub fn protocol_name(p: u8) -> String {
    match p {
        1 => "ICMP".into(),
        6 => "TCP".into(),
        17 => "UDP".into(),
        58 => "ICMPv6".into(),
        _ => format!("proto{p}"),
    }
}

fn format_net_event(ev: &NetEvent) -> String {
    let local = format_addr(ev.ip_version, &ev.local_addr);
    let remote = format_addr(ev.ip_version, &ev.remote_addr);
    let (l, r) = if ev.ip_version == 6 {
        (
            format!("[{local}]:{}", ev.local_port),
            format!("[{remote}]:{}", ev.remote_port),
        )
    } else {
        (
            format!("{local}:{}", ev.local_port),
            format!("{remote}:{}", ev.remote_port),
        )
    };
    let arrow = if ev.direction == NET_DIR_INBOUND {
        "<-"
    } else {
        "->"
    };
    format!(
        "{} pid={:<6} {} {:<6} {l} {arrow} {r} flow=0x{:X}{}{}{}",
        device::format_filetime(ev.timestamp),
        ev.pid,
        if ev.kind == xtrace_common::NET_KIND_END {
            format!("NET-END out={} in={}", ev.bytes_out, ev.bytes_in)
        } else {
            "NET    ".to_owned()
        },
        protocol_name(ev.protocol),
        ev.flow_id,
        if ev.flags & NET_FLAG_LOOPBACK != 0 {
            " loopback"
        } else {
            ""
        },
        if ev.flags & NET_FLAG_NO_PID != 0 {
            " no-pid"
        } else {
            ""
        },
        if ev.flags & xtrace_common::NET_FLAG_PID_FROM_THREAD != 0 {
            " pid-from-thread"
        } else {
            ""
        },
    )
}

fn format_dns_query(q: &crate::dns::DnsQuery) -> String {
    let addrs: Vec<String> = q.addresses.iter().map(ToString::to_string).collect();
    format!(
        "{} pid={:<6} DNS     {} type={} status={} -> {}",
        device::format_filetime(q.timestamp),
        q.pid,
        q.name,
        q.qtype,
        q.status,
        if addrs.is_empty() {
            q.results.clone()
        } else {
            addrs.join(", ")
        }
    )
}

/// 通信の中身のリングを空になるまで読む
fn drain_net_data(
    device: &Device,
    buf: &mut device::NetDataBuffer,
    filter: Option<&str>,
    mut db: Option<&mut NetDbWriter>,
    stats: &mut NetStats,
) -> std::io::Result<()> {
    use std::io::Write;
    let filter = filter.map(str::to_lowercase);
    let mut out = std::io::BufWriter::new(std::io::stdout().lock());
    // 1 回で読み切れない時に備えて回数を区切る (他のイベントを待たせない)
    for _ in 0..16 {
        let (header, records) = device.read_net_data(buf)?;
        if stats.data_dropped_at_start.is_none() {
            stats.data_dropped_at_start = Some(header.dropped_total);
            stats.data_dropped = header.dropped_total;
        }
        if header.dropped_total != stats.data_dropped {
            log!(
                "driver dropped {} bytes of network data (total {})",
                header.dropped_total - stats.data_dropped,
                header.dropped_total
            );
            stats.data_dropped = header.dropped_total;
        }
        let used: usize = records.iter().map(|r| r.header.record_len as usize).sum();
        let n = records.len();
        for r in records {
            let h = r.header;
            stats.data_records += 1;
            stats.data_bytes += r.data.len() as u64;
            if let Some(filter) = &filter {
                let line = format!(
                    "{} DATA    {} flow=0x{:X} offset={} {} bytes{}",
                    device::format_filetime(h.timestamp),
                    if h.direction == NET_DIR_INBOUND {
                        "<-"
                    } else {
                        "->"
                    },
                    h.flow_id,
                    h.offset,
                    r.data.len(),
                    if h.flags & xtrace_common::NET_DATA_TRUNCATED != 0 {
                        format!(" (of {})", h.original_length)
                    } else {
                        String::new()
                    }
                );
                if filter.is_empty() || line.to_lowercase().contains(filter.as_str()) {
                    writeln!(out, "{line}")?;
                }
            }
            if let Some(db) = db.as_deref_mut() {
                db.push_data(crate::netdb::DataRecord {
                    timestamp: h.timestamp,
                    flow_id: h.flow_id,
                    direction: h.direction,
                    protocol: h.protocol,
                    offset: h.offset,
                    flags: h.flags,
                    original_length: h.original_length,
                    data: r.data.to_vec(),
                });
            }
        }
        // 半分も埋まらなければ読み切った
        if n == 0 || used < buf.byte_len() / 2 {
            break;
        }
    }
    out.flush()
}

/// IP パケットのリングを空になるまで読む。たくさん読めた (ドライバのリングの 4 分の 1、4MB 以上) 時は true
fn drain_net_packets(
    device: &Device,
    buf: &mut device::NetDataBuffer,
    filter: Option<&str>,
    mut db: Option<&mut NetDbWriter>,
    stats: &mut NetStats,
) -> std::io::Result<bool> {
    use std::io::Write;
    let filter = filter.map(str::to_lowercase);
    let mut out = std::io::BufWriter::new(std::io::stdout().lock());
    let mut total = 0usize;
    for _ in 0..16 {
        let (header, records) = device.read_net_packets(buf)?;
        if stats.packets_dropped_at_start.is_none() {
            stats.packets_dropped_at_start = Some(header.dropped_total);
            stats.packets_dropped = header.dropped_total;
        }
        if header.dropped_total != stats.packets_dropped {
            log!(
                "driver dropped {} bytes of network packets (total {})",
                header.dropped_total - stats.packets_dropped,
                header.dropped_total
            );
            stats.packets_dropped = header.dropped_total;
        }
        let used: usize = records.iter().map(|r| r.header.record_len as usize).sum();
        total += used;
        let n = records.len();
        for r in records {
            let h = r.header;
            stats.packets += 1;
            stats.packet_bytes += r.data.len() as u64;
            if let Some(filter) = &filter {
                let what = if h.flags & xtrace_common::NET_DATA_NO_IP_HEADER != 0 {
                    "(no IP header)".to_string()
                } else if let Some(i) = xtrace_pcap::parse_ip(r.data) {
                    format!(
                        "{} {} -> {}",
                        protocol_name(i.protocol),
                        std::net::SocketAddr::new(i.src, i.src_port),
                        std::net::SocketAddr::new(i.dst, i.dst_port)
                    )
                } else {
                    "(unknown)".to_string()
                };
                let line = format!(
                    "{} PKT     {} IPv{} {what} {} bytes",
                    device::format_filetime(h.timestamp),
                    if h.direction == NET_DIR_INBOUND {
                        "<-"
                    } else {
                        "->"
                    },
                    h.protocol,
                    h.original_length
                );
                if filter.is_empty() || line.to_lowercase().contains(filter.as_str()) {
                    writeln!(out, "{line}")?;
                }
            }
            if let Some(db) = db.as_deref_mut() {
                db.push_packet(crate::netdb::PacketRecord {
                    timestamp: h.timestamp,
                    direction: h.direction,
                    ip_version: h.protocol,
                    flags: h.flags,
                    original_length: h.original_length,
                    data: r.data.to_vec(),
                });
            }
        }
        if n == 0 || used < buf.byte_len() / 2 {
            break;
        }
    }
    out.flush()?;
    Ok(total >= 4 << 20)
}
