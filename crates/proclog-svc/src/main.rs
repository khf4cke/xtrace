//! proclog ユーザーモード側
//!
//! ドライバ (`\\.\ProcLog`) からプロセスの起動/終了イベントを受け取り、SQLite (WAL) に記録する。
//!
//! 使い方 (管理者で実行):
//!   proclog-svc.exe [--db PATH] [--duration SECONDS] [--quiet]
//!       コンソールで記録する (Ctrl+C か --duration 経過まで)。既定では受信イベントも表示。
//!   proclog-svc.exe --show N [--db PATH]
//!       DB の直近 N プロセスを表示する。
//!   proclog-svc.exe install [--db PATH]
//!       Windows サービス ProcLogSvc として登録する (自動開始・遅延、ドライバ ProcLog に依存)。
//!   proclog-svc.exe uninstall
//!       サービスを停止して削除する。
//!   proclog-svc.exe --service [--db PATH]
//!       SCM から起動されるときの形式 (手で実行しない)。
//!
//! 既定の DB:   C:\ProgramData\proclog\proclog.db
//! サービスのログ: C:\ProgramData\proclog\proclog-svc.log

mod db;
mod device;
mod enrich;
mod log;
mod recorder;
mod service;

use std::{
    ffi::OsString,
    path::PathBuf,
    sync::atomic::{AtomicBool, Ordering},
    time::Duration,
};

use windows_sys::Win32::System::Console::SetConsoleCtrlHandler;

const DATA_DIR: &str = r"C:\ProgramData\proclog";
const DEFAULT_DB: &str = r"C:\ProgramData\proclog\proclog.db";
const SERVICE_LOG: &str = r"C:\ProgramData\proclog\proclog-svc.log";

/// コンソール実行時の停止フラグ (Ctrl+C で立つ)
static CONSOLE_STOP: AtomicBool = AtomicBool::new(false);

enum Command {
    Console,
    Show(u32),
    Install,
    Uninstall,
    Service,
}

struct Args {
    command: Command,
    db: Option<PathBuf>,
    duration: Option<Duration>,
    quiet: bool,
}

fn main() {
    let args = parse_args();
    let db = args.db.clone().unwrap_or_else(|| PathBuf::from(DEFAULT_DB));

    let code = match args.command {
        Command::Show(n) => match db::show_recent(&db, n) {
            Ok(()) => 0,
            Err(e) => {
                eprintln!("failed to read {}: {e}", db.display());
                1
            }
        },
        Command::Install => {
            // --db を指定した場合だけ SCM の起動引数に入れる
            let launch: Vec<OsString> = args
                .db
                .iter()
                .flat_map(|p| [OsString::from("--db"), p.clone().into_os_string()])
                .collect();
            report(service::install(launch))
        }
        Command::Uninstall => report(service::uninstall()),
        Command::Service => {
            if let Err(e) = log::init_file(std::path::Path::new(SERVICE_LOG)) {
                eprintln!("cannot open log {SERVICE_LOG}: {e}");
            }
            let opts = recorder::RunOptions {
                db,
                duration: None,
                print: false,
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
            };
            match recorder::run(&opts, &CONSOLE_STOP) {
                Ok(()) => 0,
                Err(_) => 1, // 内容は recorder がログ済み
            }
        }
    };
    std::process::exit(code);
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
    eprintln!("usage: proclog-svc [--db PATH] [--duration SECONDS] [--quiet]   record in console");
    eprintln!("       proclog-svc --show N [--db PATH]                        show recent processes");
    eprintln!("       proclog-svc install [--db PATH]                         register Windows service");
    eprintln!("       proclog-svc uninstall                                   remove Windows service");
    eprintln!("data dir: {DATA_DIR} (db: proclog.db, service log: proclog-svc.log)");
    std::process::exit(2);
}
