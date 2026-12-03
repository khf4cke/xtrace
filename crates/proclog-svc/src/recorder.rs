//! ドライバからイベントを受け取り DB に書き込むメインループ。
//! コンソール実行とサービス実行の両方から使う。

use std::{
    path::PathBuf,
    sync::atomic::{AtomicBool, Ordering},
    time::{Duration, Instant},
};

use proclog_common::{EventKind, ProcessEvent, TOKEN_ELEVATED};

use crate::{
    db::DbWriter,
    device::{self, Device},
    enrich, log,
};

pub struct RunOptions {
    pub db: PathBuf,
    /// この時間が経ったら終了する (テスト用)
    pub duration: Option<Duration>,
    /// 受信したイベントを stdout に表示する
    pub print: bool,
}

/// `stop` が立つか `duration` が経つまで記録する。失敗時は Err。
pub fn run(opts: &RunOptions, stop: &AtomicBool) -> Result<(), String> {
    let (device, writer) = open(opts).inspect_err(|e| log!("proclog-svc: {e}"))?;
    log!(
        "proclog-svc {}: connected to {} (protocol v{}), db={}{}",
        env!("CARGO_PKG_VERSION"),
        proclog_common::USER_DEVICE_PATH,
        proclog_common::PROTOCOL_VERSION,
        opts.db.display(),
        opts.duration
            .map(|d| format!(", exit after {}s", d.as_secs()))
            .unwrap_or_default()
    );

    let start = Instant::now();
    let mut buf = device::EventBuffer::new(64);
    let mut last_dropped = None::<u64>;
    let mut total = 0u64;
    let mut result = Ok(());

    'outer: while !stop.load(Ordering::Relaxed) {
        if let Some(d) = opts.duration
            && start.elapsed() >= d
        {
            break;
        }
        // 1 秒ごとに起きて停止要求を確認する
        if let Err(e) = device.wait(Duration::from_secs(1)) {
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
                if opts.print {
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
        Ok(s) => log!(
            "proclog-svc: stopped after {}s; received {total} events, inserted {} in {} batches \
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
        Err(e) => log!("proclog-svc: failed to close session: {e}"),
    }
    if let Err(e) = &result {
        log!("proclog-svc: {e}");
    }
    result
}

fn open(opts: &RunOptions) -> Result<(Device, DbWriter), String> {
    let device = Device::open().map_err(|e| {
        format!(
            "failed to open {}: {e} (ドライバがロードされているか、管理者/SYSTEM で実行しているか確認)",
            proclog_common::USER_DEVICE_PATH
        )
    })?;
    let writer = DbWriter::start(&opts.db)
        .map_err(|e| format!("failed to open database {}: {e}", opts.db.display()))?;
    Ok((device, writer))
}

fn print_event(ev: &ProcessEvent) {
    let time = device::format_filetime(ev.timestamp);
    if ev.kind == EventKind::Create as u32 {
        let image = String::from_utf16_lossy(ev.image_path());
        let cmdline = String::from_utf16_lossy(ev.command_line());
        let trunc = if ev.truncated != 0 { " (truncated)" } else { "" };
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
