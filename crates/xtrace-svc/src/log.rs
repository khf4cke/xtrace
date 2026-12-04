//! 最小限のロガー。コンソール実行時は stderr、サービス実行時はファイルに書く。

use std::{
    fmt,
    fs::{File, OpenOptions},
    io::Write,
    path::Path,
    sync::Mutex,
};

use crate::device::{filetime_now, format_filetime};

/// これを超えていたら起動時に `.old` に退避する
const MAX_LOG_BYTES: u64 = 10 * 1024 * 1024;

static FILE: Mutex<Option<File>> = Mutex::new(None);

/// 以降のログを `path` に追記する
pub fn init_file(path: &Path) -> std::io::Result<()> {
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)?;
    }
    if std::fs::metadata(path).is_ok_and(|m| m.len() > MAX_LOG_BYTES) {
        let _ = std::fs::rename(path, path.with_extension("log.old"));
    }
    let f = OpenOptions::new().create(true).append(true).open(path)?;
    *FILE.lock().unwrap_or_else(|e| e.into_inner()) = Some(f);
    Ok(())
}

pub fn write(args: fmt::Arguments) {
    let mut guard = FILE.lock().unwrap_or_else(|e| e.into_inner());
    match guard.as_mut() {
        Some(f) => {
            let _ = writeln!(f, "{} {args}", format_filetime(filetime_now()));
            let _ = f.flush();
        }
        None => eprintln!("{args}"),
    }
}

#[macro_export]
macro_rules! log {
    ($($arg:tt)*) => {
        $crate::log::write(format_args!($($arg)*))
    };
}
