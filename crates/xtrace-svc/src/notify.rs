//! ユーザーへの通知。サービス (セッション 0) からは画面に直接出せないので、
//! WTSSendMessage で今コンソールにログオンしているユーザーの画面にメッセージボックスを出す (待たない)。

use windows_sys::Win32::{
    Foundation::{FILETIME, SYSTEMTIME},
    Storage::FileSystem::FileTimeToLocalFileTime,
    System::{
        RemoteDesktop::{WTSGetActiveConsoleSessionId, WTSSendMessageW},
        Time::FileTimeToSystemTime,
    },
};

/// UNIX 時刻 (ミリ秒) の今
pub fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

/// UNIX 時刻 (ミリ秒) をこのマシンのローカル時刻 `YYYY-MM-DD HH:MM` にする
pub fn local_time_ms(ms: u64) -> String {
    let ft = 116_444_736_000_000_000u64 + ms * 10_000;
    let utc = FILETIME {
        dwLowDateTime: ft as u32,
        dwHighDateTime: (ft >> 32) as u32,
    };
    let mut local: FILETIME = unsafe { std::mem::zeroed() };
    let mut st: SYSTEMTIME = unsafe { std::mem::zeroed() };
    if unsafe { FileTimeToLocalFileTime(&utc, &mut local) } == 0
        || unsafe { FileTimeToSystemTime(&local, &mut st) } == 0
    {
        return format!("{ms}");
    }
    format!(
        "{:04}-{:02}-{:02} {:02}:{:02}",
        st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute
    )
}

/// ログオンしているユーザーの画面にメッセージボックスを出す (閉じるのを待たない)。出せなければ何もしない
pub fn desktop(message: &str) {
    let session = unsafe { WTSGetActiveConsoleSessionId() };
    if session == u32::MAX {
        return;
    }
    let title: Vec<u16> = "xtrace".encode_utf16().collect();
    let text: Vec<u16> = message.encode_utf16().collect();
    let mut response = 0;
    // MB_OK (0) | MB_ICONWARNING | MB_SETFOREGROUND | MB_TOPMOST
    let style = 0x0000_0030 | 0x0001_0000 | 0x0004_0000;
    let ok = unsafe {
        WTSSendMessageW(
            std::ptr::null_mut(),
            session,
            title.as_ptr(),
            (title.len() * 2) as u32,
            text.as_ptr(),
            (text.len() * 2) as u32,
            style,
            0,
            &mut response,
            0,
        )
    };
    if ok == 0 {
        crate::log!(
            "notify: cannot show a message on session {session}: {}",
            std::io::Error::last_os_error()
        );
    }
}
