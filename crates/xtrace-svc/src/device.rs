//! `\\.\XTrace` デバイスとの通信 (Win32 API の薄いラッパ)

use std::{io, marker::PhantomData, mem::size_of, ptr, time::Duration};

use windows_sys::Win32::{
    Foundation::{
        CloseHandle, FILETIME, GENERIC_READ, GENERIC_WRITE, HANDLE, INVALID_HANDLE_VALUE,
        SYSTEMTIME, WAIT_FAILED, WAIT_OBJECT_0, WAIT_TIMEOUT,
    },
    Storage::FileSystem::{CreateFileW, OPEN_EXISTING},
    System::{
        IO::DeviceIoControl,
        SystemInformation::GetSystemTimePreciseAsFileTime,
        Threading::{CreateEventW, WaitForSingleObject},
        Time::FileTimeToSystemTime,
    },
};
use xtrace_common::{
    FileEvent, IOCTL_XTRACE_READ_EVENTS, IOCTL_XTRACE_READ_FILE_EVENTS,
    IOCTL_XTRACE_READ_IMAGE_EVENTS, IOCTL_XTRACE_READ_NET_DATA, IOCTL_XTRACE_READ_NET_EVENTS,
    IOCTL_XTRACE_READ_NET_PACKETS, IOCTL_XTRACE_READ_REG_EVENTS, IOCTL_XTRACE_REGISTER_EVENT,
    IOCTL_XTRACE_SET_NET_CONFIG, ImageEvent, NetConfig, NetDataHeader, NetEvent, PROTOCOL_VERSION,
    ProcessEvent, REG_MAX_RECORD, ReadEventsHeader, RegEventHeader, USER_DEVICE_PATH,
};

/// 所有権付きの HANDLE
struct OwnedHandle(HANDLE);

impl Drop for OwnedHandle {
    fn drop(&mut self) {
        unsafe { CloseHandle(self.0) };
    }
}

pub struct Device {
    // フィールドの drop 順: event → file (ファイルを閉じるとドライバ側で Event 参照が解放される)
    event: OwnedHandle,
    file: OwnedHandle,
}

pub enum WaitResult {
    Signaled,
    Timeout,
}

impl Device {
    /// デバイスを開き、自動リセット Event を作ってドライバに登録する
    pub fn open() -> io::Result<Self> {
        let path: Vec<u16> = USER_DEVICE_PATH.encode_utf16().chain([0]).collect();
        let file = unsafe {
            CreateFileW(
                path.as_ptr(),
                GENERIC_READ | GENERIC_WRITE,
                0,
                ptr::null(),
                OPEN_EXISTING,
                0,
                ptr::null_mut(),
            )
        };
        if file == INVALID_HANDLE_VALUE {
            return Err(io::Error::last_os_error());
        }
        let file = OwnedHandle(file);

        // bManualReset = FALSE (自動リセット), bInitialState = FALSE
        let event = unsafe { CreateEventW(ptr::null(), 0, 0, ptr::null()) };
        if event.is_null() {
            return Err(io::Error::last_os_error());
        }
        let event = OwnedHandle(event);

        let handle_value: u64 = event.0 as usize as u64;
        ioctl(
            file.0,
            IOCTL_XTRACE_REGISTER_EVENT,
            (&raw const handle_value).cast(),
            size_of::<u64>(),
            ptr::null_mut(),
            0,
        )?;

        Ok(Self { event, file })
    }

    /// 新着イベントの通知を待つ
    pub fn wait(&self, timeout: Duration) -> io::Result<WaitResult> {
        let ms = timeout.as_millis().min(u32::MAX as u128 - 1) as u32;
        match unsafe { WaitForSingleObject(self.event.0, ms) } {
            WAIT_OBJECT_0 => Ok(WaitResult::Signaled),
            WAIT_TIMEOUT => Ok(WaitResult::Timeout),
            WAIT_FAILED => Err(io::Error::last_os_error()),
            other => Err(io::Error::other(format!("unexpected wait result {other}"))),
        }
    }

    /// 溜まっているプロセスイベントを `buf` に入るだけ取り出す
    pub fn read_events<'a>(
        &self,
        buf: &'a mut EventBuffer<ProcessEvent>,
    ) -> io::Result<(ReadEventsHeader, &'a [ProcessEvent])> {
        self.read(IOCTL_XTRACE_READ_EVENTS, buf)
    }

    /// 溜まっているファイル操作イベントを `buf` に入るだけ取り出す
    pub fn read_file_events<'a>(
        &self,
        buf: &'a mut EventBuffer<FileEvent>,
    ) -> io::Result<(ReadEventsHeader, &'a [FileEvent])> {
        self.read(IOCTL_XTRACE_READ_FILE_EVENTS, buf)
    }

    /// 溜まっているイメージ読み込みイベントを `buf` に入るだけ取り出す
    pub fn read_image_events<'a>(
        &self,
        buf: &'a mut EventBuffer<ImageEvent>,
    ) -> io::Result<(ReadEventsHeader, &'a [ImageEvent])> {
        self.read(IOCTL_XTRACE_READ_IMAGE_EVENTS, buf)
    }

    /// 溜まっているネットワークイベントを `buf` に入るだけ取り出す
    pub fn read_net_events<'a>(
        &self,
        buf: &'a mut EventBuffer<NetEvent>,
    ) -> io::Result<(ReadEventsHeader, &'a [NetEvent])> {
        self.read(IOCTL_XTRACE_READ_NET_EVENTS, buf)
    }

    /// 溜まっている通信内容のレコードを `buf` に入るだけ取り出す
    pub fn read_net_data<'a>(
        &self,
        buf: &'a mut NetDataBuffer,
    ) -> io::Result<(ReadEventsHeader, Vec<NetData<'a>>)> {
        let returned = ioctl(
            self.file.0,
            IOCTL_XTRACE_READ_NET_DATA,
            ptr::null(),
            0,
            buf.storage.as_mut_ptr().cast(),
            buf.storage.len() * 8,
        )?;
        buf.parse(returned)
    }

    /// 溜まっている IP パケットを `buf` に入るだけ取り出す (形は通信内容と同じ)
    pub fn read_net_packets<'a>(
        &self,
        buf: &'a mut NetDataBuffer,
    ) -> io::Result<(ReadEventsHeader, Vec<NetData<'a>>)> {
        let returned = ioctl(
            self.file.0,
            IOCTL_XTRACE_READ_NET_PACKETS,
            ptr::null(),
            0,
            buf.storage.as_mut_ptr().cast(),
            buf.storage.len() * 8,
        )?;
        buf.parse(returned)
    }

    /// 通信内容を保存する量 (1 通信・片方向あたりのバイト数) を設定する
    pub fn set_net_config(&self, cfg: &NetConfig) -> io::Result<()> {
        ioctl(
            self.file.0,
            IOCTL_XTRACE_SET_NET_CONFIG,
            ptr::from_ref(cfg).cast(),
            size_of::<NetConfig>(),
            ptr::null_mut(),
            0,
        )
        .map(|_| ())
    }

    /// 溜まっているレジストリ操作レコードを `buf` に入るだけ取り出す
    pub fn read_reg_events<'a>(
        &self,
        buf: &'a mut RegBuffer,
    ) -> io::Result<(ReadEventsHeader, RegRecords<'a>)> {
        let returned = ioctl(
            self.file.0,
            IOCTL_XTRACE_READ_REG_EVENTS,
            ptr::null(),
            0,
            buf.storage.as_mut_ptr().cast(),
            buf.storage.len() * 8,
        )?;
        buf.parse(returned)
    }

    fn read<'a, T>(
        &self,
        code: u32,
        buf: &'a mut EventBuffer<T>,
    ) -> io::Result<(ReadEventsHeader, &'a [T])> {
        let returned = ioctl(
            self.file.0,
            code,
            ptr::null(),
            0,
            buf.as_mut_ptr(),
            buf.byte_len(),
        )?;
        buf.parse(returned)
    }
}

fn ioctl(
    file: HANDLE,
    code: u32,
    input: *const u8,
    input_len: usize,
    output: *mut u8,
    output_len: usize,
) -> io::Result<usize> {
    let mut returned = 0u32;
    let ok = unsafe {
        DeviceIoControl(
            file,
            code,
            input.cast(),
            input_len as u32,
            output.cast(),
            output_len as u32,
            &mut returned,
            ptr::null_mut(),
        )
    };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(returned as usize)
}

/// `ReadEventsHeader` + `T` × N を受け取る、8 バイト境界に揃えたバッファ
pub struct EventBuffer<T> {
    storage: Vec<u64>,
    capacity: usize,
    _event: PhantomData<T>,
}

impl<T> EventBuffer<T> {
    const HDR: usize = size_of::<ReadEventsHeader>();
    const EV: usize = size_of::<T>();

    pub fn new(capacity: usize) -> Self {
        let bytes = Self::HDR + capacity * Self::EV;
        Self {
            storage: vec![0u64; bytes.div_ceil(8)],
            capacity,
            _event: PhantomData,
        }
    }

    pub fn capacity(&self) -> usize {
        self.capacity
    }

    fn byte_len(&self) -> usize {
        Self::HDR + self.capacity * Self::EV
    }

    fn as_mut_ptr(&mut self) -> *mut u8 {
        self.storage.as_mut_ptr().cast()
    }

    fn parse(&self, returned: usize) -> io::Result<(ReadEventsHeader, &[T])> {
        if returned < Self::HDR {
            return Err(io::Error::other(format!("short read: {returned} bytes")));
        }
        let base = self.storage.as_ptr().cast::<u8>();
        // SAFETY: storage は 8 バイト境界、ヘッダ 16 バイトの後ろも 8 バイト境界
        let header = unsafe { base.cast::<ReadEventsHeader>().read() };
        if header.version != PROTOCOL_VERSION {
            return Err(io::Error::other(format!(
                "protocol mismatch: driver v{}, app v{PROTOCOL_VERSION}",
                header.version
            )));
        }
        let count = header.count as usize;
        if count > self.capacity || Self::HDR + count * Self::EV > returned {
            return Err(io::Error::other(format!(
                "invalid count {count} for {returned} bytes"
            )));
        }
        let events = unsafe { std::slice::from_raw_parts(base.add(Self::HDR).cast::<T>(), count) };
        Ok((header, events))
    }
}

/// 現在時刻 (FILETIME, UTC)。ドライバの `KeQuerySystemTimePrecise` と同じ基準。
pub fn filetime_now() -> i64 {
    let mut ft: FILETIME = unsafe { std::mem::zeroed() };
    unsafe { GetSystemTimePreciseAsFileTime(&mut ft) };
    ((ft.dwHighDateTime as i64) << 32) | ft.dwLowDateTime as i64
}

/// FILETIME (UTC, 100ns 単位) を `YYYY-MM-DD HH:MM:SS.mmmZ` にする
pub fn format_filetime(ft: i64) -> String {
    let ft = FILETIME {
        dwLowDateTime: ft as u32,
        dwHighDateTime: (ft >> 32) as u32,
    };
    let mut st: SYSTEMTIME = unsafe { std::mem::zeroed() };
    if unsafe { FileTimeToSystemTime(&ft, &mut st) } == 0 {
        return "????-??-?? ??:??:??".into();
    }
    format!(
        "{:04}-{:02}-{:02} {:02}:{:02}:{:02}.{:03}Z",
        st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute, st.wSecond, st.wMilliseconds
    )
}

/// レジストリ操作レコードを受け取るバッファ (8 バイト境界)
pub struct RegBuffer {
    storage: Vec<u64>,
}

impl RegBuffer {
    const HDR: usize = size_of::<ReadEventsHeader>();

    /// `bytes` は 1 レコードの最大サイズより小さくても、その分まで広げる
    pub fn new(bytes: usize) -> Self {
        let bytes = bytes.max(Self::HDR + REG_MAX_RECORD);
        Self {
            storage: vec![0u64; bytes.div_ceil(8)],
        }
    }

    fn parse(&self, returned: usize) -> io::Result<(ReadEventsHeader, RegRecords<'_>)> {
        let bytes = unsafe {
            std::slice::from_raw_parts(self.storage.as_ptr().cast::<u8>(), self.storage.len() * 8)
        };
        if returned < Self::HDR || returned > bytes.len() {
            return Err(io::Error::other(format!("short read: {returned} bytes")));
        }
        let header = unsafe { bytes.as_ptr().cast::<ReadEventsHeader>().read() };
        if header.version != PROTOCOL_VERSION {
            return Err(io::Error::other(format!(
                "protocol mismatch: driver v{}, app v{PROTOCOL_VERSION}",
                header.version
            )));
        }
        Ok((
            header,
            RegRecords {
                rest: &bytes[Self::HDR..returned],
                remaining: header.count,
            },
        ))
    }
}

/// 1 件のレジストリ操作 (バッファを借用)
pub struct RegRecord<'a> {
    pub header: RegEventHeader,
    /// NT パス (UTF-16)
    pub key: &'a [u16],
    pub value_name: &'a [u16],
    pub data: &'a [u8],
    /// 変更前の値 (REG_FLAG_HAS_OLD のとき)
    pub old_data: &'a [u8],
}

/// `RegBuffer` 内のレコードを順に返す。壊れたレコードがあればそこで止まる。
pub struct RegRecords<'a> {
    rest: &'a [u8],
    remaining: u32,
}

impl<'a> Iterator for RegRecords<'a> {
    type Item = io::Result<RegRecord<'a>>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.remaining == 0 {
            return None;
        }
        self.remaining -= 1;
        let fail = |this: &mut Self, msg: String| {
            this.remaining = 0;
            Some(Err(io::Error::other(msg)))
        };
        if self.rest.len() < RegEventHeader::SIZE {
            return fail(
                self,
                format!("truncated record header ({} bytes left)", self.rest.len()),
            );
        }
        // SAFETY: レコードは 8 バイト境界に並ぶ
        let header = unsafe { self.rest.as_ptr().cast::<RegEventHeader>().read() };
        let size = header.size as usize;
        let key_bytes = header.key_len as usize * 2;
        let name_bytes = header.value_name_len as usize * 2;
        let data_len = header.data_len as usize;
        let old_len = header.old_data_len as usize;
        if !size.is_multiple_of(8)
            || size > self.rest.len()
            || RegEventHeader::SIZE + key_bytes + name_bytes + data_len + old_len > size
        {
            return fail(self, format!("invalid record size {size}"));
        }
        let body = &self.rest[RegEventHeader::SIZE..size];
        let u16s = |b: &'a [u8]| unsafe {
            std::slice::from_raw_parts(b.as_ptr().cast::<u16>(), b.len() / 2)
        };
        let rec = RegRecord {
            header,
            key: u16s(&body[..key_bytes]),
            value_name: u16s(&body[key_bytes..key_bytes + name_bytes]),
            data: &body[key_bytes + name_bytes..key_bytes + name_bytes + data_len],
            old_data: &body
                [key_bytes + name_bytes + data_len..key_bytes + name_bytes + data_len + old_len],
        };
        self.rest = &self.rest[size..];
        Some(Ok(rec))
    }
}

/// 通信内容のレコードを受け取るバッファ (8 バイト境界)
pub struct NetDataBuffer {
    storage: Vec<u64>,
}

/// 1 件の通信内容 (バッファを借用)
pub struct NetData<'a> {
    pub header: NetDataHeader,
    pub data: &'a [u8],
}

impl NetDataBuffer {
    const HDR: usize = size_of::<ReadEventsHeader>();

    /// ドライバの 1 レコードの上限 (2MB) より大きくすること
    pub fn new(bytes: usize) -> Self {
        Self {
            storage: vec![0u64; bytes.div_ceil(8)],
        }
    }

    pub fn byte_len(&self) -> usize {
        self.storage.len() * 8
    }

    fn parse(&self, returned: usize) -> io::Result<(ReadEventsHeader, Vec<NetData<'_>>)> {
        let bytes = unsafe {
            std::slice::from_raw_parts(self.storage.as_ptr().cast::<u8>(), self.storage.len() * 8)
        };
        if returned < Self::HDR || returned > bytes.len() {
            return Err(io::Error::other(format!("short read: {returned} bytes")));
        }
        let header = unsafe { bytes.as_ptr().cast::<ReadEventsHeader>().read() };
        if header.version != PROTOCOL_VERSION {
            return Err(io::Error::other(format!(
                "protocol mismatch: driver v{}, app v{PROTOCOL_VERSION}",
                header.version
            )));
        }
        let mut rest = &bytes[Self::HDR..returned];
        let mut out = Vec::with_capacity(header.count as usize);
        for _ in 0..header.count {
            const H: usize = size_of::<NetDataHeader>();
            if rest.len() < H {
                return Err(io::Error::other("truncated net data record"));
            }
            let h = unsafe { rest.as_ptr().cast::<NetDataHeader>().read_unaligned() };
            let rl = h.record_len as usize;
            if rl < H + h.length as usize || rl > rest.len() {
                return Err(io::Error::other(format!(
                    "broken net data record (len={rl})"
                )));
            }
            out.push(NetData {
                header: h,
                data: &rest[H..H + h.length as usize],
            });
            rest = &rest[rl..];
        }
        Ok((header, out))
    }
}
