//! DNS の問い合わせを ETW (Microsoft-Windows-DNS-Client) で受け取る。
//!
//! パケットの DNS は Dnscache サービス (svchost) が送るのでドライバからはアプリが分からない。
//! DNS-Client のイベント 3008 (問い合わせ完了) は名前解決を呼んだプロセスで記録されるので、
//! ヘッダの PID がアプリになる。応答のアドレスを通信 (flows) の相手の名前に使う。

use std::{net::IpAddr, sync::Arc, thread::JoinHandle};

use windows_sys::{
    Win32::{
        Foundation::{ERROR_ALREADY_EXISTS, ERROR_SUCCESS},
        System::Diagnostics::Etw::{
            CONTROLTRACE_HANDLE, CloseTrace, ControlTraceW, EVENT_CONTROL_CODE_ENABLE_PROVIDER,
            EVENT_RECORD, EVENT_TRACE_CONTROL_STOP, EVENT_TRACE_LOGFILEW, EVENT_TRACE_PROPERTIES,
            EVENT_TRACE_REAL_TIME_MODE, EnableTraceEx2, OpenTraceW,
            PROCESS_TRACE_MODE_EVENT_RECORD, PROCESS_TRACE_MODE_REAL_TIME, PROCESSTRACE_HANDLE,
            ProcessTrace, StartTraceW, WNODE_FLAG_TRACED_GUID,
        },
    },
    core::GUID,
};

/// Microsoft-Windows-DNS-Client {1C95126E-7EEA-49A9-A3FE-A378B03DDB4D}
const DNS_CLIENT: GUID = GUID::from_u128(0x1c95126e_7eea_49a9_a3fe_a378b03ddb4d);
/// 問い合わせ完了 (QueryName, QueryType, QueryOptions, QueryStatus, QueryResults)
const EVENT_QUERY_COMPLETED: u16 = 3008;
/// ETW セッション名 (前回の異常終了で残っていれば止めてから作り直す)
const SESSION_NAME: &str = "xtrace-dns";
const TRACE_LEVEL_INFORMATION: u8 = 4;

/// 1 回の名前解決
#[derive(Clone, Debug)]
pub struct DnsQuery {
    /// FILETIME (UTC)
    pub timestamp: i64,
    pub pid: u32,
    pub name: String,
    /// 1 A / 28 AAAA / 5 CNAME / 12 PTR / 33 SRV / 65 HTTPS など
    pub qtype: u32,
    /// 0 成功 / 9003 名前なし (DNS_ERROR_RCODE_NAME_ERROR) / 1460 タイムアウトなど (Win32 エラー)
    pub status: u32,
    /// OS の書いた結果の文字列そのまま (`type:  5 xxx;::ffff:1.2.3.4;` の形)
    pub results: String,
    /// 結果のうち IP アドレス (::ffff:a.b.c.d は IPv4 にする)
    pub addresses: Vec<IpAddr>,
}

type Sink = Box<dyn Fn(DnsQuery) + Send + Sync>;

/// 動いている ETW セッション。`stop` (または drop) で止める
pub struct DnsWatcher {
    control: CONTROLTRACE_HANDLE,
    thread: Option<JoinHandle<()>>,
    _sink: Arc<Sink>,
}

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(Some(0)).collect()
}

/// EVENT_TRACE_PROPERTIES の後ろにセッション名の領域を足したもの
#[repr(C)]
struct Properties {
    p: EVENT_TRACE_PROPERTIES,
    name: [u16; 64],
}

fn properties() -> Box<Properties> {
    let mut b = Box::new(Properties {
        p: EVENT_TRACE_PROPERTIES::default(),
        name: [0; 64],
    });
    b.p.Wnode.BufferSize = size_of::<Properties>() as u32;
    b.p.Wnode.Flags = WNODE_FLAG_TRACED_GUID;
    // 1 = QueryPerformanceCounter (精度のため)。受け取る時はシステム時刻 (FILETIME) に直される
    b.p.Wnode.ClientContext = 1;
    b.p.LogFileMode = EVENT_TRACE_REAL_TIME_MODE;
    // 溜まった分を 1 秒ごとに届けさせる (通信の記録が名前を待つ時間を短くする)
    b.p.FlushTimer = 1;
    b.p.LoggerNameOffset = std::mem::offset_of!(Properties, name) as u32;
    b
}

fn stop_session(name: &[u16]) {
    let mut p = properties();
    unsafe {
        ControlTraceW(
            CONTROLTRACE_HANDLE { Value: 0 },
            name.as_ptr(),
            &mut p.p,
            EVENT_TRACE_CONTROL_STOP,
        )
    };
}

impl DnsWatcher {
    /// セッションを作って DNS-Client を有効にし、受信スレッドを始める。`sink` は受信スレッドから呼ばれる
    pub fn start(sink: impl Fn(DnsQuery) + Send + Sync + 'static) -> Result<Self, String> {
        let name = wide(SESSION_NAME);
        let mut control = CONTROLTRACE_HANDLE::default();
        let mut p = properties();
        let mut rc = unsafe { StartTraceW(&mut control, name.as_ptr(), &mut p.p) };
        if rc == ERROR_ALREADY_EXISTS {
            stop_session(&name);
            p = properties();
            rc = unsafe { StartTraceW(&mut control, name.as_ptr(), &mut p.p) };
        }
        if rc != ERROR_SUCCESS {
            return Err(format!("StartTrace failed ({rc})"));
        }
        let rc = unsafe {
            EnableTraceEx2(
                control,
                &DNS_CLIENT,
                EVENT_CONTROL_CODE_ENABLE_PROVIDER,
                TRACE_LEVEL_INFORMATION,
                0,
                0,
                0,
                std::ptr::null(),
            )
        };
        if rc != ERROR_SUCCESS {
            stop_session(&name);
            return Err(format!("EnableTraceEx2 failed ({rc})"));
        }

        let sink: Arc<Sink> = Arc::new(Box::new(sink));
        let mut logfile = EVENT_TRACE_LOGFILEW::default();
        let mut logger_name = name.clone();
        logfile.LoggerName = logger_name.as_mut_ptr();
        logfile.Anonymous1.ProcessTraceMode =
            PROCESS_TRACE_MODE_REAL_TIME | PROCESS_TRACE_MODE_EVENT_RECORD;
        logfile.Anonymous2.EventRecordCallback = Some(on_event);
        // コールバックに渡る (sink は Self が持ち続けるので生きている)
        logfile.Context = Arc::as_ptr(&sink) as *mut _;
        let trace = unsafe { OpenTraceW(&mut logfile) };
        if trace.Value == u64::MAX {
            stop_session(&name);
            return Err(format!(
                "OpenTrace failed ({})",
                std::io::Error::last_os_error()
            ));
        }
        let thread = std::thread::Builder::new()
            .name("dns-etw".into())
            .spawn(move || {
                // セッションが止まるまで戻らない
                let handles = [PROCESSTRACE_HANDLE { Value: trace.Value }];
                let rc = unsafe {
                    ProcessTrace(handles.as_ptr(), 1, std::ptr::null(), std::ptr::null())
                };
                if rc != ERROR_SUCCESS {
                    crate::log!("dns: ProcessTrace ended ({rc})");
                }
                unsafe { CloseTrace(handles[0]) };
                drop(logger_name);
            })
            .expect("spawn dns-etw");
        Ok(Self {
            control,
            thread: Some(thread),
            _sink: sink,
        })
    }

    /// セッションを止めて受信スレッドの終わりを待つ
    pub fn stop(mut self) {
        self.shutdown();
    }

    fn shutdown(&mut self) {
        if let Some(t) = self.thread.take() {
            let mut p = properties();
            unsafe {
                ControlTraceW(
                    self.control,
                    std::ptr::null(),
                    &mut p.p,
                    EVENT_TRACE_CONTROL_STOP,
                )
            };
            let _ = t.join();
        }
    }
}

impl Drop for DnsWatcher {
    fn drop(&mut self) {
        self.shutdown();
    }
}

unsafe extern "system" fn on_event(rec: *mut EVENT_RECORD) {
    let Some(rec) = (unsafe { rec.as_ref() }) else {
        return;
    };
    let h = &rec.EventHeader;
    if !same_guid(&h.ProviderId, &DNS_CLIENT) || h.EventDescriptor.Id != EVENT_QUERY_COMPLETED {
        return;
    }
    let sink = rec.UserContext as *const Sink;
    if sink.is_null() || rec.UserData.is_null() {
        return;
    }
    let data = unsafe {
        std::slice::from_raw_parts(rec.UserData as *const u8, rec.UserDataLength as usize)
    };
    if let Some(q) = parse_query_completed(data, h.TimeStamp, h.ProcessId) {
        unsafe { (*sink)(q) };
    }
}

fn same_guid(a: &GUID, b: &GUID) -> bool {
    (a.data1, a.data2, a.data3, a.data4) == (b.data1, b.data2, b.data3, b.data4)
}

/// NUL 終端の UTF-16 を読み、文字列と次の位置を返す
fn read_wstr(data: &[u8], pos: usize) -> Option<(String, usize)> {
    let mut units = Vec::new();
    let mut i = pos;
    loop {
        let b = data.get(i..i + 2)?;
        i += 2;
        let u = u16::from_le_bytes([b[0], b[1]]);
        if u == 0 {
            break;
        }
        units.push(u);
    }
    Some((String::from_utf16_lossy(&units), i))
}

fn read_u32(data: &[u8], pos: usize) -> Option<u32> {
    Some(u32::from_le_bytes(data.get(pos..pos + 4)?.try_into().ok()?))
}

/// イベント 3008 の UserData: QueryName (UnicodeString), QueryType (UInt32), QueryOptions (UInt64),
/// QueryStatus (UInt32), QueryResults (UnicodeString)
fn parse_query_completed(data: &[u8], timestamp: i64, pid: u32) -> Option<DnsQuery> {
    let (name, pos) = read_wstr(data, 0)?;
    let qtype = read_u32(data, pos)?;
    let status = read_u32(data, pos + 12)?;
    let (results, _) = read_wstr(data, pos + 16).unwrap_or_default();
    let addresses = parse_addresses(&results);
    Some(DnsQuery {
        timestamp,
        pid,
        name,
        qtype,
        status,
        results,
        addresses,
    })
}

/// `type:  5 xxx;::ffff:1.2.3.4;2606:...;` から IP アドレスを取り出す
pub fn parse_addresses(results: &str) -> Vec<IpAddr> {
    results
        .split(';')
        .filter_map(|s| s.trim().parse::<IpAddr>().ok())
        .map(|a| match a {
            IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(IpAddr::V6(v6), IpAddr::V4),
            v4 => v4,
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn wstr(s: &str) -> Vec<u8> {
        s.encode_utf16()
            .chain(Some(0))
            .flat_map(u16::to_le_bytes)
            .collect()
    }

    #[test]
    fn parses_event_3008() {
        let mut d = wstr("www.example.com");
        d.extend(1u32.to_le_bytes());
        d.extend(0x2000_0000u64.to_le_bytes());
        d.extend(0u32.to_le_bytes());
        d.extend(wstr(
            "type:  5 www.example.com-v4.edgesuite.net;::ffff:23.215.0.136;2600:1406::17;",
        ));
        let q = parse_query_completed(&d, 123, 42).unwrap();
        assert_eq!(
            (q.name.as_str(), q.qtype, q.status, q.pid),
            ("www.example.com", 1, 0, 42)
        );
        assert_eq!(
            q.addresses,
            vec![
                "23.215.0.136".parse::<IpAddr>().unwrap(),
                "2600:1406::17".parse().unwrap()
            ]
        );
    }
}
