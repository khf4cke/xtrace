//! proclog ユーザーモード側 (フェーズ 4: SQLite 保存)
//!
//! `\\.\ProcLog` を開き、自動リセット Event をドライバに登録して、
//! シグナルされるたびに `IOCTL_PROCLOG_READ_EVENTS` で溜まったイベントを取り出し、
//! SQLite (WAL) に書き込む。
//!
//! 使い方 (管理者で実行):
//!   proclog-svc.exe [--db PATH] [--duration SECONDS] [--quiet]
//!       Ctrl+C (または --duration 経過) まで記録する。既定では受信したイベントも表示する。
//!   proclog-svc.exe --show N [--db PATH]
//!       DB の直近 N プロセスを表示して終了する。
//!
//! 既定の DB: C:\ProgramData\proclog\proclog.db
//!
//! フェーズ 6: Windows サービス化

mod db;
mod device;
mod enrich;

use std::{
    path::PathBuf,
    sync::atomic::{AtomicBool, Ordering},
    time::{Duration, Instant},
};

use proclog_common::{EventKind, ProcessEvent};
use windows_sys::Win32::System::Console::SetConsoleCtrlHandler;

use crate::{
    db::DbWriter,
    device::{Device, WaitResult},
};

const DEFAULT_DB: &str = r"C:\ProgramData\proclog\proclog.db";

static STOP: AtomicBool = AtomicBool::new(false);

struct Args {
    db: PathBuf,
    duration: Option<Duration>,
    quiet: bool,
    show: Option<u32>,
}

fn main() {
    let args = parse_args();

    if let Some(n) = args.show {
        if let Err(e) = db::show_recent(&args.db, n) {
            eprintln!("failed to read {}: {e}", args.db.display());
            std::process::exit(1);
        }
        return;
    }

    install_ctrl_handler();

    let device = match Device::open() {
        Ok(d) => d,
        Err(e) => {
            eprintln!("failed to open {}: {e}", proclog_common::USER_DEVICE_PATH);
            eprintln!("(ドライバがロードされているか、管理者で実行しているか確認してください)");
            std::process::exit(1);
        }
    };
    let writer = match DbWriter::start(&args.db) {
        Ok(w) => w,
        Err(e) => {
            eprintln!("failed to open database {}: {e}", args.db.display());
            std::process::exit(1);
        }
    };
    eprintln!(
        "proclog-svc: connected to {} (protocol v{}), db={}{}",
        proclog_common::USER_DEVICE_PATH,
        proclog_common::PROTOCOL_VERSION,
        args.db.display(),
        args.duration
            .map(|d| format!(", exit after {}s", d.as_secs()))
            .unwrap_or_default()
    );

    let start = Instant::now();
    let mut buf = device::EventBuffer::new(64);
    let mut last_dropped = None::<u64>;
    let mut total = 0u64;

    'outer: while !STOP.load(Ordering::Relaxed) {
        if let Some(d) = args.duration
            && start.elapsed() >= d
        {
            break;
        }
        // 1 秒ごとに起きて停止要求を確認する
        match device.wait(Duration::from_secs(1)) {
            Ok(WaitResult::Signaled | WaitResult::Timeout) => {}
            Err(e) => {
                eprintln!("wait failed: {e}");
                break;
            }
        }

        // シグナル 1 回で複数件溜まっていることがあるので空になるまで読む
        loop {
            let (header, events) = match device.read_events(&mut buf) {
                Ok(r) => r,
                Err(e) => {
                    eprintln!("read failed: {e}");
                    break 'outer;
                }
            };
            if last_dropped != Some(header.dropped_total) {
                // 初回は値を記録するだけ (前回セッション以前のドロップも含む累計なので)
                if let Some(prev) = last_dropped {
                    eprintln!(
                        "!! driver dropped {} events (total {})",
                        header.dropped_total - prev,
                        header.dropped_total
                    );
                }
                writer.dropped(header.dropped_total);
                last_dropped = Some(header.dropped_total);
            }
            for ev in events {
                writer.push(ev);
                if !args.quiet {
                    print_event(ev);
                }
            }
            total += events.len() as u64;
            if events.is_empty() {
                break;
            }
        }
    }

    // デバイスを先に閉じてから DB を閉じる
    drop(device);
    match writer.finish() {
        Ok(s) => eprintln!(
            "proclog-svc: received {total} events, inserted {} in {} batches (session {}), \
             driver dropped_total={}, sha256 computed={} cached={} failed={}",
            s.inserted,
            s.batches,
            s.session_id,
            last_dropped.unwrap_or(0),
            s.hashes_computed,
            s.hash_cache_hits,
            s.hash_failed
        ),
        Err(e) => eprintln!("proclog-svc: failed to close session: {e}"),
    }
}

/// Ctrl+C / Ctrl+Break / コンソールを閉じた時に STOP を立てる
fn install_ctrl_handler() {
    unsafe extern "system" fn handler(_ctrl_type: u32) -> i32 {
        STOP.store(true, Ordering::Relaxed);
        1 // 処理した (プロセスを即終了させない)
    }
    unsafe { SetConsoleCtrlHandler(Some(handler), 1) };
}

fn parse_args() -> Args {
    let mut it = std::env::args().skip(1);
    let mut args = Args {
        db: PathBuf::from(DEFAULT_DB),
        duration: None,
        quiet: false,
        show: None,
    };
    while let Some(a) = it.next() {
        match a.as_str() {
            "--db" => {
                args.db = it
                    .next()
                    .map(PathBuf::from)
                    .unwrap_or_else(|| usage("--db needs a path"))
            }
            "--duration" => {
                let secs: u64 = it
                    .next()
                    .and_then(|s| s.parse().ok())
                    .unwrap_or_else(|| usage("--duration needs seconds"));
                args.duration = Some(Duration::from_secs(secs));
            }
            "--show" => {
                args.show = Some(
                    it.next()
                        .and_then(|s| s.parse().ok())
                        .unwrap_or_else(|| usage("--show needs a count")),
                )
            }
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
    eprintln!("usage: proclog-svc [--db PATH] [--duration SECONDS] [--quiet]");
    eprintln!("       proclog-svc --show N [--db PATH]");
    eprintln!("default db: {DEFAULT_DB}");
    std::process::exit(2);
}

fn print_event(ev: &ProcessEvent) {
    let time = device::format_filetime(ev.timestamp);
    if ev.kind == EventKind::Create as u32 {
        let image = String::from_utf16_lossy(ev.image_path());
        let cmdline = String::from_utf16_lossy(ev.command_line());
        let trunc = if ev.truncated != 0 { " (truncated)" } else { "" };
        let user = enrich::sid_to_string(ev.user_sid()).unwrap_or_else(|| "?".into());
        let elevated = if ev.token_flags & proclog_common::TOKEN_ELEVATED != 0 {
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
