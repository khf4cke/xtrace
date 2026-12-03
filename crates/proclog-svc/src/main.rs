//! proclog ユーザーモード側 (フェーズ 3: コンソール表示)
//!
//! `\\.\ProcLog` を開き、自動リセット Event をドライバに登録して、
//! シグナルされるたびに `IOCTL_PROCLOG_READ_EVENTS` で溜まったイベントを取り出して表示する。
//!
//! 使い方 (管理者で実行):
//!   proclog-svc.exe                 Ctrl+C まで表示し続ける
//!   proclog-svc.exe --duration 10   10 秒で終了 (SSH からのテスト用)
//!
//! フェーズ 4: SQLite (WAL) へバッチ INSERT / フェーズ 6: Windows サービス化

mod device;

use std::time::{Duration, Instant};

use proclog_common::{EventKind, ProcessEvent};

use crate::device::{Device, WaitResult};

fn main() {
    let duration = parse_args();

    let device = match Device::open() {
        Ok(d) => d,
        Err(e) => {
            eprintln!("failed to open {}: {e}", proclog_common::USER_DEVICE_PATH);
            eprintln!("(ドライバがロードされているか、管理者で実行しているか確認してください)");
            std::process::exit(1);
        }
    };
    eprintln!(
        "proclog-svc: connected to {} (protocol v{}){}",
        proclog_common::USER_DEVICE_PATH,
        proclog_common::PROTOCOL_VERSION,
        duration.map(|d| format!(", exit after {}s", d.as_secs())).unwrap_or_default()
    );

    let start = Instant::now();
    let mut buf = device::EventBuffer::new(64);
    let mut last_dropped = 0u64;
    let mut total = 0u64;

    loop {
        let remaining = match duration {
            Some(d) => match d.checked_sub(start.elapsed()) {
                Some(r) => r,
                None => break,
            },
            None => Duration::from_secs(3600),
        };
        match device.wait(remaining.min(Duration::from_secs(1))) {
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
                    std::process::exit(1);
                }
            };
            if header.dropped_total != last_dropped {
                eprintln!(
                    "!! driver dropped {} events (total {})",
                    header.dropped_total - last_dropped,
                    header.dropped_total
                );
                last_dropped = header.dropped_total;
            }
            for ev in events {
                print_event(ev);
            }
            total += events.len() as u64;
            if events.is_empty() {
                break;
            }
        }
    }
    eprintln!("proclog-svc: received {total} events, dropped {last_dropped}");
}

fn parse_args() -> Option<Duration> {
    let mut args = std::env::args().skip(1);
    let mut duration = None;
    while let Some(a) = args.next() {
        match a.as_str() {
            "--duration" => {
                let secs: u64 = args
                    .next()
                    .and_then(|s| s.parse().ok())
                    .unwrap_or_else(|| usage("--duration needs seconds"));
                duration = Some(Duration::from_secs(secs));
            }
            "-h" | "--help" => usage(""),
            other => usage(&format!("unknown argument: {other}")),
        }
    }
    duration
}

fn usage(msg: &str) -> ! {
    if !msg.is_empty() {
        eprintln!("{msg}");
    }
    eprintln!("usage: proclog-svc [--duration SECONDS]");
    std::process::exit(2);
}

fn print_event(ev: &ProcessEvent) {
    let time = device::format_filetime(ev.timestamp);
    if ev.kind == EventKind::Create as u32 {
        let image = String::from_utf16_lossy(ev.image_path());
        let cmdline = String::from_utf16_lossy(ev.command_line());
        let trunc = if ev.truncated != 0 { " (truncated)" } else { "" };
        println!(
            "{time} CREATE pid={} ppid={} creator={}:{} status=0x{:08X} image={image}{trunc}",
            ev.pid, ev.parent_pid, ev.creator_pid, ev.creator_tid, ev.creation_status as u32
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
