//! xtrace ユーザーモード側: ドライバからイベントを受け取り SQLite に記録する。
//! 使い方は `xtrace-svc --help` を参照。

mod chain;
mod db;
mod device;
mod dns;
mod dnsmsg;
mod enrich;
mod filedb;
mod guard;
mod hashdb;
mod imagedb;
mod log;
mod netdb;
mod notify;
mod peers;
mod recorder;
mod regdb;
mod regval;
mod service;
mod sign;
mod slow;
mod sniff;
mod tlscert;
mod unlock;
mod usn;

use std::{
    ffi::OsString,
    path::PathBuf,
    sync::atomic::{AtomicBool, Ordering},
    time::Duration,
};

use windows_sys::Win32::System::Console::SetConsoleCtrlHandler;

const DATA_DIR: &str = r"C:\ProgramData\xtrace";
const DEFAULT_DB: &str = r"C:\ProgramData\xtrace\process.db";
const DEFAULT_FILE_DB: &str = r"C:\ProgramData\xtrace\file.db";
const DEFAULT_FILE_RETENTION_DAYS: u32 = 7;
const DEFAULT_REG_DB: &str = r"C:\ProgramData\xtrace\registry.db";
const DEFAULT_REG_RETENTION_DAYS: u32 = 7;
const DEFAULT_IMAGE_DB: &str = r"C:\ProgramData\xtrace\image.db";
const DEFAULT_IMAGE_RETENTION_DAYS: u32 = 7;
const DEFAULT_NET_DB: &str = r"C:\ProgramData\xtrace\network.db";
const DEFAULT_NET_RETENTION_DAYS: u32 = 7;
const DEFAULT_HASH_DB: &str = r"C:\ProgramData\xtrace\hash.db";
/// ハッシュの履歴は既定では消さない (今の状態は保持期間に関係なく残る)
const DEFAULT_HASH_RETENTION_DAYS: u32 = 0;
/// 1 通信・片方向あたり保存する中身のバイト数の既定
const DEFAULT_NET_CAPTURE_BYTES: u32 = 1 << 20;
/// IP パケットを 1 つあたり取る上限 (IPv6 ヘッダ + 最大の IP ペイロード)
const DEFAULT_NET_PACKET_BYTES: u32 = 65_535 + 40;
const SERVICE_LOG: &str = r"C:\ProgramData\xtrace\xtrace-svc.log";

/// コンソール実行時の停止フラグ (Ctrl+C で立つ)
static CONSOLE_STOP: AtomicBool = AtomicBool::new(false);

enum Command {
    Console,
    Show(u32),
    ShowFiles(u32),
    ShowReg(u32),
    ShowImages(u32),
    ShowNet(u32),
    ShowHashes(u32),
    /// 通信の相手 (IP アドレスか名前) の詳しい情報
    ShowPeer(String),
    /// 出力先と flows.id (空なら直近の通信)
    ExportPcap(PathBuf, Vec<i64>),
    /// ハッシュチェーンを検証する。ファイルがあれば、ホストに控えた各チェーンの先頭とも照合する
    Verify(Option<PathBuf>),
    /// 各チェーンの先頭 (最新の id とハッシュ) を表示する (ホストに控える用)
    ChainHeads,
    Install,
    Uninstall,
    /// サービスとドライバを SYSTEM 以外が止められないようにし、ドライバの守りもすぐに戻す
    Lock,
    /// 守りを外す (ドライバが守っている時は、ホストで作った署名を付ける)
    Unlock(Option<String>),
    /// ドライバに解除用の nonce を作らせて表示する
    Challenge,
    /// [ホスト] 解除の署名に使う鍵を作り、公開鍵を表示する
    Keygen,
    /// [ホスト] nonce に署名する
    SignUnlock(String),
    Service,
}

struct Args {
    command: Command,
    db: Option<PathBuf>,
    duration: Option<Duration>,
    quiet: bool,
    file_events: Option<String>,
    file_db: Option<PathBuf>,
    no_file_db: bool,
    file_retention_days: Option<u32>,
    reg_events: Option<String>,
    reg_db: Option<PathBuf>,
    no_reg_db: bool,
    reg_retention_days: Option<u32>,
    image_events: Option<String>,
    image_db: Option<PathBuf>,
    no_image_db: bool,
    image_retention_days: Option<u32>,
    net_events: Option<String>,
    net_db: Option<PathBuf>,
    no_net_db: bool,
    net_retention_days: Option<u32>,
    net_capture_bytes: Option<u32>,
    net_packet_bytes: Option<u32>,
    hash_db: Option<PathBuf>,
    no_hash_db: bool,
    hash_retention_days: Option<u32>,
    /// 相手を自分から調べない
    no_net_lookup: bool,
    /// RDAP を使わない
    no_rdap: bool,
    rdap_url: Option<String>,
}

fn main() {
    let args = parse_args();
    let db = args.db.clone().unwrap_or_else(|| PathBuf::from(DEFAULT_DB));
    let file_db = (!args.no_file_db).then(|| {
        args.file_db
            .clone()
            .unwrap_or_else(|| PathBuf::from(DEFAULT_FILE_DB))
    });
    let file_retention_days = args
        .file_retention_days
        .unwrap_or(DEFAULT_FILE_RETENTION_DAYS);
    let reg_db = (!args.no_reg_db).then(|| {
        args.reg_db
            .clone()
            .unwrap_or_else(|| PathBuf::from(DEFAULT_REG_DB))
    });
    let reg_retention_days = args
        .reg_retention_days
        .unwrap_or(DEFAULT_REG_RETENTION_DAYS);
    let image_db = (!args.no_image_db).then(|| {
        args.image_db
            .clone()
            .unwrap_or_else(|| PathBuf::from(DEFAULT_IMAGE_DB))
    });
    let image_retention_days = args
        .image_retention_days
        .unwrap_or(DEFAULT_IMAGE_RETENTION_DAYS);
    let net_db = (!args.no_net_db).then(|| {
        args.net_db
            .clone()
            .unwrap_or_else(|| PathBuf::from(DEFAULT_NET_DB))
    });
    let net_retention_days = args
        .net_retention_days
        .unwrap_or(DEFAULT_NET_RETENTION_DAYS);
    let net_capture_bytes = args.net_capture_bytes.unwrap_or(DEFAULT_NET_CAPTURE_BYTES);
    let net_packet_bytes = args.net_packet_bytes.unwrap_or(DEFAULT_NET_PACKET_BYTES);
    let hash_db = (!args.no_hash_db).then(|| {
        args.hash_db
            .clone()
            .unwrap_or_else(|| PathBuf::from(DEFAULT_HASH_DB))
    });
    let hash_retention_days = args
        .hash_retention_days
        .unwrap_or(DEFAULT_HASH_RETENTION_DAYS);
    let net_lookup = (!args.no_net_lookup).then(|| peers::LookupOptions {
        dns: true,
        rdap: (!args.no_rdap).then(|| {
            args.rdap_url
                .clone()
                .map_or(peers::RdapServer::Iana, peers::RdapServer::Fixed)
        }),
    });

    let code = match args.command {
        Command::Show(n) => match db::show_recent(&db, n) {
            Ok(()) => 0,
            Err(e) => {
                eprintln!("failed to read {}: {e}", db.display());
                1
            }
        },
        Command::ShowFiles(n) => {
            let path = args
                .file_db
                .clone()
                .unwrap_or_else(|| PathBuf::from(DEFAULT_FILE_DB));
            match filedb::show_recent(&path, n) {
                Ok(()) => 0,
                Err(e) => {
                    eprintln!("failed to read {}: {e}", path.display());
                    1
                }
            }
        }
        Command::ShowHashes(n) => {
            let path = args
                .hash_db
                .clone()
                .unwrap_or_else(|| PathBuf::from(DEFAULT_HASH_DB));
            match hashdb::show_recent(&path, n) {
                Ok(()) => 0,
                Err(e) => {
                    eprintln!("failed to read {}: {e}", path.display());
                    1
                }
            }
        }
        Command::ShowReg(n) => {
            let path = args
                .reg_db
                .clone()
                .unwrap_or_else(|| PathBuf::from(DEFAULT_REG_DB));
            match regdb::show_recent(&path, n) {
                Ok(()) => 0,
                Err(e) => {
                    eprintln!("failed to read {}: {e}", path.display());
                    1
                }
            }
        }
        Command::ShowImages(n) => {
            let path = args
                .image_db
                .clone()
                .unwrap_or_else(|| PathBuf::from(DEFAULT_IMAGE_DB));
            match imagedb::show_recent(&path, n) {
                Ok(()) => 0,
                Err(e) => {
                    eprintln!("failed to read {}: {e}", path.display());
                    1
                }
            }
        }
        Command::ShowPeer(ref target) => {
            let path = args
                .net_db
                .clone()
                .unwrap_or_else(|| PathBuf::from(DEFAULT_NET_DB));
            match netdb::show_peer(&path, target) {
                Ok(()) => 0,
                Err(e) => {
                    eprintln!("failed to read {}: {e}", path.display());
                    1
                }
            }
        }
        Command::ShowNet(n) => {
            let path = args
                .net_db
                .clone()
                .unwrap_or_else(|| PathBuf::from(DEFAULT_NET_DB));
            match netdb::show_recent(&path, n) {
                Ok(()) => 0,
                Err(e) => {
                    eprintln!("failed to read {}: {e}", path.display());
                    1
                }
            }
        }
        Command::ExportPcap(ref out, ref ids) => {
            let path = args
                .net_db
                .clone()
                .unwrap_or_else(|| PathBuf::from(DEFAULT_NET_DB));
            match netdb::export_pcap(&path, ids, out) {
                Ok(s) => {
                    println!(
                        "wrote {} ({} flows, {} packets, {} bytes; real packets {} in {} flows, the rest synthesized)",
                        out.display(),
                        s.flows,
                        s.packets,
                        s.bytes,
                        s.real_packets,
                        s.real_flows
                    );
                    0
                }
                Err(e) => {
                    eprintln!("failed to export {}: {e}", path.display());
                    1
                }
            }
        }
        Command::Verify(_) | Command::ChainHeads => {
            let targets = {
                let net = args
                    .net_db
                    .clone()
                    .unwrap_or_else(|| PathBuf::from(DEFAULT_NET_DB));
                let mut v = vec![
                    (db.clone(), "process_events", db::VERIFY_SELECT),
                    (
                        args.file_db
                            .clone()
                            .unwrap_or_else(|| PathBuf::from(DEFAULT_FILE_DB)),
                        "file_events",
                        filedb::VERIFY_SELECT,
                    ),
                    (
                        args.reg_db
                            .clone()
                            .unwrap_or_else(|| PathBuf::from(DEFAULT_REG_DB)),
                        "reg_events",
                        regdb::VERIFY_SELECT,
                    ),
                    (
                        args.image_db
                            .clone()
                            .unwrap_or_else(|| PathBuf::from(DEFAULT_IMAGE_DB)),
                        "image_loads",
                        imagedb::VERIFY_SELECT,
                    ),
                    (
                        args.net_db
                            .clone()
                            .unwrap_or_else(|| PathBuf::from(DEFAULT_NET_DB)),
                        "flows",
                        netdb::VERIFY_SELECT,
                    ),
                    (
                        args.net_db
                            .clone()
                            .unwrap_or_else(|| PathBuf::from(DEFAULT_NET_DB)),
                        "dns_queries",
                        netdb::DNS_VERIFY_SELECT,
                    ),
                    (
                        args.net_db
                            .clone()
                            .unwrap_or_else(|| PathBuf::from(DEFAULT_NET_DB)),
                        "flow_data",
                        netdb::DATA_VERIFY_SELECT,
                    ),
                    (
                        args.net_db
                            .clone()
                            .unwrap_or_else(|| PathBuf::from(DEFAULT_NET_DB)),
                        "flow_ends",
                        netdb::END_VERIFY_SELECT,
                    ),
                    (
                        args.net_db
                            .clone()
                            .unwrap_or_else(|| PathBuf::from(DEFAULT_NET_DB)),
                        "packets",
                        netdb::PACKET_VERIFY_SELECT,
                    ),
                ];
                v.push((
                    args.hash_db
                        .clone()
                        .unwrap_or_else(|| PathBuf::from(DEFAULT_HASH_DB)),
                    "file_hashes",
                    hashdb::VERIFY_SELECT,
                ));
                v.extend(
                    netdb::PEER_VERIFY
                        .iter()
                        .map(|(t, s)| (net.clone(), *t, *s)),
                );
                v
            };
            match &args.command {
                Command::Verify(anchors) => verify_all(&targets, anchors.as_deref()),
                _ => chain_heads(&targets),
            }
        }
        Command::Install => {
            // DB とログの置き場所を先に作ってアクセス権を絞る
            let mut dirs = vec![PathBuf::from(DATA_DIR)];
            for parent in [
                Some(db.as_path()),
                file_db.as_deref(),
                reg_db.as_deref(),
                image_db.as_deref(),
                net_db.as_deref(),
                hash_db.as_deref(),
            ]
            .into_iter()
            .flatten()
            .filter_map(std::path::Path::parent)
            {
                if !dirs.iter().any(|d| d == parent) {
                    dirs.push(parent.to_path_buf());
                }
            }
            for dir in &dirs {
                if let Err(e) = service::secure_data_dir(dir) {
                    eprintln!("error: cannot secure {}: {e}", dir.display());
                    std::process::exit(1);
                }
            }
            // --db を指定した場合だけ SCM の起動引数に入れる
            let launch: Vec<OsString> = args
                .db
                .iter()
                .flat_map(|p| [OsString::from("--db"), p.clone().into_os_string()])
                .chain(
                    args.file_db
                        .iter()
                        .flat_map(|p| [OsString::from("--file-db"), p.clone().into_os_string()]),
                )
                .chain(args.no_file_db.then(|| OsString::from("--no-file-db")))
                .chain(args.file_retention_days.iter().flat_map(|d| {
                    [
                        OsString::from("--file-retention-days"),
                        OsString::from(d.to_string()),
                    ]
                }))
                .chain(
                    args.reg_db
                        .iter()
                        .flat_map(|p| [OsString::from("--reg-db"), p.clone().into_os_string()]),
                )
                .chain(args.no_reg_db.then(|| OsString::from("--no-reg-db")))
                .chain(args.reg_retention_days.iter().flat_map(|d| {
                    [
                        OsString::from("--reg-retention-days"),
                        OsString::from(d.to_string()),
                    ]
                }))
                .chain(
                    args.image_db
                        .iter()
                        .flat_map(|p| [OsString::from("--image-db"), p.clone().into_os_string()]),
                )
                .chain(args.no_image_db.then(|| OsString::from("--no-image-db")))
                .chain(args.image_retention_days.iter().flat_map(|d| {
                    [
                        OsString::from("--image-retention-days"),
                        OsString::from(d.to_string()),
                    ]
                }))
                .chain(
                    args.net_db
                        .iter()
                        .flat_map(|p| [OsString::from("--net-db"), p.clone().into_os_string()]),
                )
                .chain(
                    args.hash_db
                        .iter()
                        .flat_map(|p| [OsString::from("--hash-db"), p.clone().into_os_string()]),
                )
                .chain(args.no_hash_db.then(|| OsString::from("--no-hash-db")))
                .chain(args.hash_retention_days.iter().flat_map(|d| {
                    [
                        OsString::from("--hash-retention-days"),
                        OsString::from(d.to_string()),
                    ]
                }))
                .chain(args.no_net_db.then(|| OsString::from("--no-net-db")))
                .chain(args.net_retention_days.iter().flat_map(|d| {
                    [
                        OsString::from("--net-retention-days"),
                        OsString::from(d.to_string()),
                    ]
                }))
                .chain(args.net_capture_bytes.iter().flat_map(|d| {
                    [
                        OsString::from("--net-capture-bytes"),
                        OsString::from(d.to_string()),
                    ]
                }))
                .chain(args.net_packet_bytes.iter().flat_map(|d| {
                    [
                        OsString::from("--net-packet-bytes"),
                        OsString::from(d.to_string()),
                    ]
                }))
                .chain(
                    args.no_net_lookup
                        .then(|| OsString::from("--no-net-lookup")),
                )
                .chain(args.no_rdap.then(|| OsString::from("--no-rdap")))
                .chain(
                    args.rdap_url
                        .iter()
                        .flat_map(|u| [OsString::from("--rdap-url"), OsString::from(u)]),
                )
                .collect();
            match service::install(launch) {
                Ok(()) => guard_result(guard::lock()),
                Err(e) => report(Err(e)),
            }
        }
        Command::Uninstall => report(service::uninstall()),
        Command::Lock => guard_result(unlock::lock()),
        Command::Unlock(sig) => guard_result(unlock::unlock(sig.as_deref())),
        Command::Challenge => guard_result(unlock::challenge()),
        Command::Keygen => guard_result(unlock::keygen()),
        Command::SignUnlock(nonce) => guard_result(unlock::sign(&nonce)),
        Command::Service => {
            if let Err(e) = log::init_file(std::path::Path::new(SERVICE_LOG)) {
                eprintln!("cannot open log {SERVICE_LOG}: {e}");
            }
            let opts = recorder::RunOptions {
                db,
                duration: None,
                print: false,
                file_events: None,
                file_db,
                file_retention_days,
                reg_events: None,
                reg_db: reg_db.clone(),
                reg_retention_days,
                image_events: None,
                image_db,
                image_retention_days,
                net_events: None,
                net_db,
                net_retention_days,
                net_capture_bytes,
                net_packet_bytes,
                net_lookup: net_lookup.clone(),
                hash_db: hash_db.clone(),
                hash_retention_days,
            };
            match service::run_dispatcher(opts) {
                Ok(()) => 0,
                Err(e) => {
                    // SCM 以外から --service で起動した場合などはここに来る
                    log!("failed to start service dispatcher: {e}");
                    1
                }
            }
        }
        Command::Console => {
            install_ctrl_handler();
            let opts = recorder::RunOptions {
                db,
                duration: args.duration,
                print: !args.quiet,
                file_events: args.file_events.clone(),
                file_db,
                file_retention_days,
                reg_events: args.reg_events.clone(),
                reg_db,
                reg_retention_days,
                image_events: args.image_events.clone(),
                image_db,
                image_retention_days,
                net_events: args.net_events.clone(),
                net_db,
                net_retention_days,
                net_capture_bytes,
                net_packet_bytes,
                net_lookup: net_lookup.clone(),
                hash_db: hash_db.clone(),
                hash_retention_days,
            };
            match recorder::run(&opts, &CONSOLE_STOP) {
                Ok(()) => 0,
                Err(_) => 1, // 内容は recorder がログ済み
            }
        }
    };
    std::process::exit(code);
}

/// `--verify`: すべての DB のハッシュチェーンを確かめる。どれかが壊れていれば 1、読めなければ 2 を返す。
/// `anchors` (ホストに控えた `--chain-heads` の出力) があれば、控えた各先頭が今の DB に残っているかも確かめる
fn verify_all(targets: &[(PathBuf, &str, &str)], anchors: Option<&std::path::Path>) -> i32 {
    let mut code = 0;
    let anchors = match anchors.map(std::fs::read_to_string) {
        None => Vec::new(),
        Some(Ok(text)) => chain::parse_anchors(&text),
        Some(Err(e)) => {
            println!("ERROR   cannot read the anchors: {e}");
            return 2;
        }
    };
    for (path, table, select) in targets {
        let name = path.display();
        let conn =
            rusqlite::Connection::open_with_flags(path, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY);
        let result = conn
            .as_ref()
            .map_err(|e| e.to_string())
            .and_then(|c| chain::verify(c, table, select).map_err(|e| e.to_string()));
        match result {
            Ok(r) => {
                let head = format!("head id={} hash={}", r.head_id, chain::hex(&r.head));
                match &r.broken {
                    None => println!(
                        "OK      {name} ({table}): {} rows checked after id {}, {head}",
                        r.checked, r.anchor_id
                    ),
                    Some((id, why)) => {
                        println!(
                            "BROKEN  {name} ({table}): at id {id}: {why}; {} rows read, {head}",
                            r.checked
                        );
                        code = code.max(1);
                    }
                }
                if let Ok(c) = &conn {
                    let mine: Vec<_> = anchors.iter().filter(|a| a.table == *table).collect();
                    if !mine.is_empty() {
                        let check = chain::check_anchors(c, table, &r, &mine);
                        match &check.broken {
                            None => println!(
                                "OK      {name} ({table}): {} host anchors match ({} removed by retention)",
                                check.matched, check.expired
                            ),
                            Some((id, why)) => {
                                println!("BROKEN  {name} ({table}): host anchor id {id}: {why}");
                                code = code.max(1);
                            }
                        }
                    }
                }
            }
            Err(e) => {
                println!("ERROR   {name} ({table}): {e}");
                code = 2;
            }
        }
    }
    if anchors.is_empty() {
        println!(
            "compare the head with the last \"chain head\" line in {SERVICE_LOG} to detect removed tail rows \
             (or check against heads recorded on another machine: --verify --anchors FILE)"
        );
    }
    code
}

/// `--chain-heads`: 各チェーンの先頭 (最新の行の id と chain_hash) を `HEAD <表> <id> <ハッシュ>` で出す
fn chain_heads(targets: &[(PathBuf, &str, &str)]) -> i32 {
    let mut code = 0;
    for (path, table, _) in targets {
        let result =
            rusqlite::Connection::open_with_flags(path, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)
                .and_then(|c| chain::head(&c, table));
        match result {
            Ok(Some((id, hash))) => println!("HEAD {table} {id} {}", chain::hex(&hash)),
            Ok(None) => {}
            Err(e) => {
                eprintln!("error: {} ({table}): {e}", path.display());
                code = 2;
            }
        }
    }
    code
}

fn guard_result(result: std::io::Result<()>) -> i32 {
    match result {
        Ok(()) => 0,
        Err(e) => {
            eprintln!("error: {e} (管理者として実行していますか?)");
            1
        }
    }
}

fn report(result: windows_service::Result<()>) -> i32 {
    match result {
        Ok(()) => 0,
        Err(e) => {
            eprintln!("error: {e} (管理者として実行していますか?)");
            1
        }
    }
}

/// Ctrl+C / Ctrl+Break / コンソールを閉じた時に CONSOLE_STOP を立てる
fn install_ctrl_handler() {
    unsafe extern "system" fn handler(_ctrl_type: u32) -> i32 {
        CONSOLE_STOP.store(true, Ordering::Relaxed);
        1 // 処理した (プロセスを即終了させない)
    }
    unsafe { SetConsoleCtrlHandler(Some(handler), 1) };
}

fn parse_args() -> Args {
    let mut it = std::env::args().skip(1).peekable();
    let mut args = Args {
        command: Command::Console,
        db: None,
        duration: None,
        quiet: false,
        file_events: None,
        file_db: None,
        no_file_db: false,
        file_retention_days: None,
        reg_events: None,
        reg_db: None,
        no_reg_db: false,
        reg_retention_days: None,
        image_events: None,
        image_db: None,
        no_image_db: false,
        image_retention_days: None,
        net_events: None,
        net_db: None,
        no_net_db: false,
        net_retention_days: None,
        net_capture_bytes: None,
        net_packet_bytes: None,
        hash_db: None,
        no_hash_db: false,
        hash_retention_days: None,
        no_net_lookup: false,
        no_rdap: false,
        rdap_url: None,
    };
    match it.peek().map(String::as_str) {
        Some("install") => {
            args.command = Command::Install;
            it.next();
        }
        Some("uninstall") => {
            args.command = Command::Uninstall;
            it.next();
        }
        Some("lock") => {
            args.command = Command::Lock;
            it.next();
        }
        Some("unlock") => {
            it.next();
            let sig = it.next_if(|a| !a.starts_with("-"));
            args.command = Command::Unlock(sig);
        }
        Some("challenge") => {
            args.command = Command::Challenge;
            it.next();
        }
        Some("keygen") => {
            args.command = Command::Keygen;
            it.next();
        }
        Some("sign-unlock") => {
            it.next();
            let nonce = it
                .next()
                .unwrap_or_else(|| usage("sign-unlock needs the nonce"));
            args.command = Command::SignUnlock(nonce);
        }
        _ => {}
    }
    while let Some(a) = it.next() {
        match a.as_str() {
            "--db" => {
                args.db = Some(
                    it.next()
                        .map(PathBuf::from)
                        .unwrap_or_else(|| usage("--db needs a path")),
                )
            }
            "--duration" => {
                let secs: u64 = it
                    .next()
                    .and_then(|s| s.parse().ok())
                    .unwrap_or_else(|| usage("--duration needs seconds"));
                args.duration = Some(Duration::from_secs(secs));
            }
            "--show" => {
                args.command = Command::Show(
                    it.next()
                        .and_then(|s| s.parse().ok())
                        .unwrap_or_else(|| usage("--show needs a count")),
                )
            }
            "--service" => args.command = Command::Service,
            "-q" | "--quiet" => args.quiet = true,
            "--file-events" => {
                args.file_events = Some(match it.peek() {
                    Some(v) if !v.starts_with("-") => it.next().unwrap_or_default(),
                    _ => String::new(),
                })
            }
            "--reg-events" => {
                args.reg_events = Some(match it.peek() {
                    Some(v) if !v.starts_with("-") => it.next().unwrap_or_default(),
                    _ => String::new(),
                })
            }
            "--reg-db" => {
                args.reg_db = Some(
                    it.next()
                        .map(PathBuf::from)
                        .unwrap_or_else(|| usage("--reg-db needs a path")),
                )
            }
            "--no-reg-db" => args.no_reg_db = true,
            "--reg-retention-days" => {
                args.reg_retention_days = Some(
                    it.next()
                        .and_then(|s| s.parse().ok())
                        .unwrap_or_else(|| usage("--reg-retention-days needs a number")),
                )
            }
            "--net-events" => {
                args.net_events = Some(match it.peek() {
                    Some(v) if !v.starts_with("-") => it.next().unwrap_or_default(),
                    _ => String::new(),
                })
            }
            "--image-events" => {
                args.image_events = Some(match it.peek() {
                    Some(v) if !v.starts_with("-") => it.next().unwrap_or_default(),
                    _ => String::new(),
                })
            }
            "--image-db" => {
                args.image_db = Some(
                    it.next()
                        .map(PathBuf::from)
                        .unwrap_or_else(|| usage("--image-db needs a path")),
                )
            }
            "--no-image-db" => args.no_image_db = true,
            "--image-retention-days" => {
                args.image_retention_days = Some(
                    it.next()
                        .and_then(|s| s.parse().ok())
                        .unwrap_or_else(|| usage("--image-retention-days needs a number")),
                )
            }
            "--net-db" => {
                args.net_db = Some(
                    it.next()
                        .map(PathBuf::from)
                        .unwrap_or_else(|| usage("--net-db needs a path")),
                )
            }
            "--no-net-db" => args.no_net_db = true,
            "--net-retention-days" => {
                args.net_retention_days = Some(
                    it.next()
                        .and_then(|s| s.parse().ok())
                        .unwrap_or_else(|| usage("--net-retention-days needs a number")),
                )
            }
            "--net-capture-bytes" => {
                args.net_capture_bytes = Some(
                    it.next()
                        .and_then(|s| {
                            if s == "all" {
                                Some(u32::MAX)
                            } else {
                                s.parse().ok()
                            }
                        })
                        .unwrap_or_else(|| usage("--net-capture-bytes needs a number or all")),
                )
            }
            "--net-packet-bytes" => {
                args.net_packet_bytes = Some(
                    it.next()
                        .and_then(|s| s.parse().ok())
                        .unwrap_or_else(|| usage("--net-packet-bytes needs a number")),
                )
            }
            "--no-net-lookup" => args.no_net_lookup = true,
            "--no-rdap" => args.no_rdap = true,
            "--rdap-url" => {
                args.rdap_url = Some(
                    it.next()
                        .filter(|u| u.starts_with("https://"))
                        .unwrap_or_else(|| usage("--rdap-url needs an https:// URL")),
                )
            }
            "--show-peer" => {
                args.command = Command::ShowPeer(
                    it.next()
                        .unwrap_or_else(|| usage("--show-peer needs an IP address or a name")),
                )
            }
            "--show-net" => {
                args.command = Command::ShowNet(
                    it.next()
                        .and_then(|s| s.parse().ok())
                        .unwrap_or_else(|| usage("--show-net needs a count")),
                )
            }
            "--export-pcap" => {
                let out = it
                    .next()
                    .map(PathBuf::from)
                    .unwrap_or_else(|| usage("--export-pcap needs an output path"));
                // 続く引数が数字ならカンマ区切りの flows.id
                let mut ids = Vec::new();
                if let Some(list) = it.next_if(|s| s.starts_with(|c: char| c.is_ascii_digit())) {
                    ids = list
                        .split(',')
                        .map(|s| {
                            s.trim()
                                .parse()
                                .unwrap_or_else(|_| usage("--export-pcap: bad flow id"))
                        })
                        .collect();
                }
                args.command = Command::ExportPcap(out, ids);
            }
            "--show-images" => {
                args.command = Command::ShowImages(
                    it.next()
                        .and_then(|s| s.parse().ok())
                        .unwrap_or_else(|| usage("--show-images needs a count")),
                )
            }
            "--verify" => {
                if !matches!(args.command, Command::Verify(Some(_))) {
                    args.command = Command::Verify(None);
                }
            }
            "--anchors" => {
                let path = it
                    .next()
                    .map(PathBuf::from)
                    .unwrap_or_else(|| usage("--anchors needs a file"));
                args.command = Command::Verify(Some(path));
            }
            "--chain-heads" => args.command = Command::ChainHeads,
            "--show-reg" => {
                args.command = Command::ShowReg(
                    it.next()
                        .and_then(|s| s.parse().ok())
                        .unwrap_or_else(|| usage("--show-reg needs a count")),
                )
            }
            "--file-db" => {
                args.file_db = Some(
                    it.next()
                        .map(PathBuf::from)
                        .unwrap_or_else(|| usage("--file-db needs a path")),
                )
            }
            "--no-file-db" => args.no_file_db = true,
            "--file-retention-days" => {
                args.file_retention_days = Some(
                    it.next()
                        .and_then(|s| s.parse().ok())
                        .unwrap_or_else(|| usage("--file-retention-days needs a number")),
                )
            }
            "--hash-db" => {
                args.hash_db = Some(
                    it.next()
                        .map(PathBuf::from)
                        .unwrap_or_else(|| usage("--hash-db needs a path")),
                )
            }
            "--no-hash-db" => args.no_hash_db = true,
            "--hash-retention-days" => {
                args.hash_retention_days = Some(
                    it.next()
                        .and_then(|s| s.parse().ok())
                        .unwrap_or_else(|| usage("--hash-retention-days needs a number")),
                )
            }
            "--show-hashes" => {
                args.command = Command::ShowHashes(
                    it.next()
                        .and_then(|s| s.parse().ok())
                        .unwrap_or_else(|| usage("--show-hashes needs a count")),
                )
            }
            "--show-files" => {
                args.command = Command::ShowFiles(
                    it.next()
                        .and_then(|s| s.parse().ok())
                        .unwrap_or_else(|| usage("--show-files needs a count")),
                )
            }
            "-h" | "--help" => usage(""),
            other => usage(&format!("unknown argument: {other}")),
        }
    }
    args
}

fn usage(msg: &str) -> ! {
    if !msg.is_empty() {
        eprintln!("{msg}");
    }
    eprintln!("usage: xtrace-svc [OPTIONS] [--duration SECONDS] [--quiet]  record in console");
    eprintln!("       xtrace-svc --show N [--db PATH]                     show recent processes");
    eprintln!(
        "       xtrace-svc --show-files N [--file-db PATH]          show recent file operations"
    );
    eprintln!(
        "       xtrace-svc --show-reg N [--reg-db PATH]             show recent registry operations"
    );
    eprintln!(
        "       xtrace-svc --show-images N [--image-db PATH]        show recent image (exe/DLL/driver) loads"
    );
    eprintln!(
        "       xtrace-svc --show-net N [--net-db PATH]             show recent network flows"
    );
    eprintln!(
        "       xtrace-svc --show-hashes N [--hash-db PATH]        show recent file hashes and scan progress"
    );
    eprintln!(
        "       xtrace-svc --show-peer ADDR|NAME [--net-db PATH]   show what is known about a peer (DNS, owner, TLS)"
    );
    eprintln!(
        "       xtrace-svc --export-pcap OUT [ID,..] [--net-db P]  write flows (default: recent 200) as pcapng"
    );
    eprintln!(
        "       xtrace-svc --verify [--db P] [--file-db P] [--reg-db P] [--image-db P] [--net-db P] [--hash-db P] check hash chains of all DBs"
    );
    eprintln!(
        "                  [--anchors FILE]               also check chain heads recorded on another machine (--chain-heads output)"
    );
    eprintln!(
        "       xtrace-svc --chain-heads [DB options]               print the head (id and hash) of every chain"
    );
    eprintln!(
        "       xtrace-svc install [OPTIONS]                        register Windows service"
    );
    eprintln!("       xtrace-svc uninstall                                remove Windows service");
    eprintln!(
        "       xtrace-svc lock                                     only SYSTEM can stop, reconfigure or delete the service and driver; protect them in the driver now"
    );
    eprintln!(
        "       xtrace-svc challenge                                print a nonce to sign for unlock (the driver state goes to stderr)"
    );
    eprintln!(
        "       xtrace-svc unlock [SIGNATURE]                       lift the driver protection for 30 minutes and restore the default permissions"
    );
    eprintln!(
        "       xtrace-svc keygen                                   [host] create the unlock key (%USERPROFILE%\\.xtrace\\unlock.key), print the public key"
    );
    eprintln!(
        "       xtrace-svc sign-unlock NONCE                        [host] print the signature for unlock"
    );
    eprintln!("options: --db PATH                 process DB");
    eprintln!("         --file-db PATH            file operation DB");
    eprintln!("         --no-file-db              do not record file operations");
    eprintln!(
        "         --file-retention-days N   delete file operations older than N days (default {DEFAULT_FILE_RETENTION_DAYS}, 0 = keep)"
    );
    eprintln!("         --reg-db PATH             registry operation DB");
    eprintln!("         --no-reg-db               do not record registry operations");
    eprintln!(
        "         --reg-retention-days N    delete registry operations older than N days (default {DEFAULT_REG_RETENTION_DAYS}, 0 = keep)"
    );
    eprintln!("         --image-db PATH           image load DB");
    eprintln!("         --no-image-db             do not record image loads");
    eprintln!(
        "         --image-retention-days N  delete image loads older than N days (default {DEFAULT_IMAGE_RETENTION_DAYS}, 0 = keep)"
    );
    eprintln!("         --net-db PATH             network flow DB");
    eprintln!("         --no-net-db               do not record network flows");
    eprintln!(
        "         --net-retention-days N    delete network flows older than N days (default {DEFAULT_NET_RETENTION_DAYS}, 0 = keep)"
    );
    eprintln!(
        "         --hash-db PATH            file hash DB (SHA-256 of every file on fixed drives, kept up to date)"
    );
    eprintln!("         --no-hash-db              do not hash files");
    eprintln!(
        "         --hash-retention-days N   delete hash history older than N days (default {DEFAULT_HASH_RETENTION_DAYS}, 0 = keep)"
    );
    eprintln!(
        "         --net-capture-bytes N     save up to N bytes of content per flow and direction (default {DEFAULT_NET_CAPTURE_BYTES}, 0 = none, all = no limit)"
    );
    eprintln!(
        "         --net-packet-bytes N      save real IP packets, up to N bytes each (default {DEFAULT_NET_PACKET_BYTES}, 0 = off)"
    );
    eprintln!(
        "         --no-net-lookup           do not look up peers (DNS: A/AAAA/MX/TXT/SOA/NS of names, PTR of addresses; RDAP)"
    );
    eprintln!("         --no-rdap                 do not ask RDAP who owns peer addresses");
    eprintln!(
        "         --rdap-url URL            fixed RDAP entry point, the address is appended (default: ask the RIR\n\
         \x20                                 that holds the address, found from the IANA RDAP list; at most one\n\
         \x20                                 lookup per 2 s and 500 per 24 hours; contact details are not kept)"
    );
    eprintln!(
        "         --file-events [FILTER]    also print file operations whose path contains FILTER"
    );
    eprintln!(
        "         --reg-events [FILTER]     also print registry operations whose key/value name contains FILTER"
    );
    eprintln!(
        "         --image-events [FILTER]   also print image loads whose path contains FILTER"
    );
    eprintln!(
        "         --net-events [FILTER]     also print network flows whose line contains FILTER (pid, address, port)"
    );
    eprintln!(
        "data dir: {DATA_DIR} (process.db, file.db, registry.db, image.db, network.db, hash.db, xtrace-svc.log)"
    );
    std::process::exit(2);
}
