//! ハッシュチェーンの検証の対象と、サービスが自分で行う定期的な検証。
//!
//! サービスは起動 10 分後と、その後 24 時間ごとに全 DB のチェーンを確かめ、壊れていればログに警告を出す
//! (`--verify` と同じ確認。読み取り専用で開き、優先度を下げた別スレッドで行う)。
//! 同じマシンの管理者が計算し直した改ざんは見つけられないので、ホストに控えた先頭との照合
//! (`scripts\chain-anchor.ps1 -Check`) と組み合わせる。

use std::{
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
        mpsc::{Receiver, RecvTimeoutError, Sender, channel},
    },
    thread::JoinHandle,
    time::{Duration, Instant},
};

use windows_sys::Win32::System::Threading::{
    GetCurrentThread, SetThreadPriority, THREAD_PRIORITY_LOWEST,
};

use rusqlite::InterruptHandle;

use crate::{chain, db, filedb, hashdb, imagedb, log, netdb, regdb};

/// 検証の対象 (DB のパス, 表, 検証用の SELECT)
pub type Target = (PathBuf, &'static str, &'static str);

/// 起動から最初の検証まで (起動直後の書き込みが落ち着いてから)
const FIRST_CHECK: Duration = Duration::from_secs(10 * 60);
/// 検証の間隔
const INTERVAL: Duration = Duration::from_secs(24 * 60 * 60);

/// 全 DB のチェーンの表。None の DB (記録しない設定) は外す
pub fn targets(
    process: &Path,
    file: Option<&Path>,
    registry: Option<&Path>,
    image: Option<&Path>,
    network: Option<&Path>,
    hash: Option<&Path>,
) -> Vec<Target> {
    let mut v: Vec<Target> = vec![(process.to_path_buf(), "process_events", db::VERIFY_SELECT)];
    if let Some(p) = file {
        v.push((p.to_path_buf(), "file_events", filedb::VERIFY_SELECT));
    }
    if let Some(p) = registry {
        v.push((p.to_path_buf(), "reg_events", regdb::VERIFY_SELECT));
    }
    if let Some(p) = image {
        v.push((p.to_path_buf(), "image_loads", imagedb::VERIFY_SELECT));
    }
    if let Some(p) = network {
        for (table, select) in [
            ("flows", netdb::VERIFY_SELECT),
            ("dns_queries", netdb::DNS_VERIFY_SELECT),
            ("flow_data", netdb::DATA_VERIFY_SELECT),
            ("flow_ends", netdb::END_VERIFY_SELECT),
            ("packets", netdb::PACKET_VERIFY_SELECT),
        ] {
            v.push((p.to_path_buf(), table, select));
        }
    }
    if let Some(p) = hash {
        v.push((p.to_path_buf(), "file_hashes", hashdb::VERIFY_SELECT));
    }
    if let Some(p) = network {
        v.extend(
            netdb::PEER_VERIFY
                .iter()
                .map(|(t, s)| (p.to_path_buf(), *t, *s)),
        );
    }
    v
}

/// 1 回分の検証の結果
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Summary {
    pub ok: u32,
    pub broken: u32,
    pub errors: u32,
    pub rows: u64,
}

/// 止める合図と、検証中の接続を中断する口
#[derive(Default)]
pub struct Cancel {
    stopping: AtomicBool,
    current: Mutex<Option<InterruptHandle>>,
}

impl Cancel {
    fn cancel(&self) {
        self.stopping.store(true, Ordering::SeqCst);
        if let Some(h) = self
            .current
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
        {
            h.interrupt();
        }
    }

    fn stopping(&self) -> bool {
        self.stopping.load(Ordering::SeqCst)
    }
}

/// すべての対象を検証し、壊れていた・読めなかったものをログに出す。止められたら None
pub fn check_all(targets: &[Target], cancel: &Cancel) -> Option<Summary> {
    let mut s = Summary::default();
    for (path, table, select) in targets {
        let conn = rusqlite::Connection::open_with_flags(
            path,
            rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX,
        );
        let result = conn.and_then(|c| {
            c.busy_timeout(Duration::from_secs(30))?;
            *cancel.current.lock().unwrap_or_else(|e| e.into_inner()) =
                Some(c.get_interrupt_handle());
            // 合図が中断の口を置く前に来ていても取りこぼさない
            if cancel.stopping() {
                return Err(rusqlite::Error::SqliteFailure(
                    rusqlite::ffi::Error::new(rusqlite::ffi::SQLITE_INTERRUPT),
                    None,
                ));
            }
            chain::verify(&c, table, select)
        });
        *cancel.current.lock().unwrap_or_else(|e| e.into_inner()) = None;
        if cancel.stopping() {
            return None;
        }
        match result {
            Ok(r) => {
                s.rows += r.checked;
                match r.broken {
                    None => s.ok += 1,
                    Some((id, why)) => {
                        s.broken += 1;
                        log!(
                            "warning: hash chain BROKEN in {} ({table}) at id {id}: {why}",
                            path.display()
                        );
                    }
                }
            }
            Err(e) => {
                s.errors += 1;
                log!(
                    "chain check: cannot verify {} ({table}): {e}",
                    path.display()
                );
            }
        }
    }
    Some(s)
}

/// 定期的な検証のスレッド
pub struct SelfCheck {
    stop: Sender<()>,
    cancel: Arc<Cancel>,
    thread: JoinHandle<()>,
}

impl SelfCheck {
    pub fn start(targets: Vec<Target>) -> std::io::Result<Self> {
        let (stop, rx) = channel();
        let cancel = Arc::new(Cancel::default());
        let c = cancel.clone();
        let thread = std::thread::Builder::new()
            .name("chain-check".into())
            .spawn(move || run(&targets, &rx, &c))?;
        Ok(Self {
            stop,
            cancel,
            thread,
        })
    }

    /// 検証の途中なら中断して、スレッドの終わりを待つ
    pub fn stop(self) {
        self.cancel.cancel();
        let _ = self.stop.send(());
        let _ = self.thread.join();
    }
}

fn run(targets: &[Target], stop: &Receiver<()>, cancel: &Cancel) {
    // 記録の邪魔をしないよう、ほかのスレッドより後回しにする
    unsafe { SetThreadPriority(GetCurrentThread(), THREAD_PRIORITY_LOWEST) };
    let mut wait = FIRST_CHECK;
    while let Err(RecvTimeoutError::Timeout) = stop.recv_timeout(wait) {
        let started = Instant::now();
        let Some(s) = check_all(targets, cancel) else {
            log!("chain check: stopped before it finished");
            return;
        };
        log!(
            "chain check: {} OK, {} BROKEN, {} unreadable ({} rows in {}s)",
            s.ok,
            s.broken,
            s.errors,
            s.rows,
            started.elapsed().as_secs()
        );
        wait = INTERVAL;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rusqlite::{Connection, params, types::Value};

    const SELECT: &str = "SELECT id, chain_hash, v FROM t WHERE id > ?1 ORDER BY id";

    #[test]
    fn finds_broken_chain_and_stops_on_request() {
        let dir = std::env::temp_dir().join(format!("xtrace-selfcheck-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("t.db");
        let _ = std::fs::remove_file(&path);
        {
            let c = Connection::open(&path).unwrap();
            c.execute_batch(chain::STATE_SCHEMA).unwrap();
            c.execute_batch(
                "CREATE TABLE t (id INTEGER PRIMARY KEY, v TEXT, chain_hash BLOB);
                 INSERT INTO chain_state VALUES ('t', 0, zeroblob(32));",
            )
            .unwrap();
            let mut prev = [0u8; 32];
            for v in ["a", "b", "c"] {
                prev = chain::link(&prev, &[Value::Text(v.into())]);
                c.execute(
                    "INSERT INTO t (v, chain_hash) VALUES (?1, ?2)",
                    params![v, &prev[..]],
                )
                .unwrap();
            }
        }
        let targets: Vec<Target> = vec![
            (path.clone(), "t", SELECT),
            (dir.join("missing.db"), "t", SELECT),
        ];
        let ok = check_all(&targets, &Cancel::default()).unwrap();
        assert_eq!((ok.ok, ok.broken, ok.errors, ok.rows), (1, 0, 1, 3));

        Connection::open(&path)
            .unwrap()
            .execute("UPDATE t SET v = 'B' WHERE id = 2", [])
            .unwrap();
        let bad = check_all(&targets, &Cancel::default()).unwrap();
        assert_eq!((bad.ok, bad.broken), (0, 1));

        let cancel = Cancel::default();
        cancel.cancel();
        assert_eq!(check_all(&targets, &cancel), None);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
