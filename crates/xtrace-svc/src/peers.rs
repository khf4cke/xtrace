//! 通信の相手を自分から調べる (別スレッド)。
//! 名前は A / AAAA / MX / TXT / SOA (と、その zone の NS)、IP アドレスは逆引き (PTR) と RDAP (持ち主・国・AS)。
//! DNS はこのマシンの DNS サーバーに直接 UDP (切れたら TCP) で問い合わせ、応答をそのまま返す。

use std::{
    collections::HashMap,
    io::{Read, Write},
    net::{IpAddr, SocketAddr, TcpStream, UdpSocket},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
        mpsc::{Receiver, SyncSender, TrySendError, sync_channel},
    },
    thread::JoinHandle,
    time::{Duration, Instant},
};

use crate::{device::filetime_now, dnsmsg};

/// 同じ名前・アドレスを調べ直すまでの時間
const DNS_AGAIN: Duration = Duration::from_secs(24 * 3600);
const RDAP_AGAIN: Duration = Duration::from_secs(7 * 24 * 3600);
/// RDAP の問い合わせの間隔 (公開サーバーに負担を掛けない)
const RDAP_INTERVAL: Duration = Duration::from_secs(2);
const DNS_TIMEOUT: Duration = Duration::from_secs(2);
const JOBS_MAX: usize = 10_000;
const SEEN_MAX: usize = 100_000;
/// 既定の RDAP の入口 (IANA の登録から各 RIR へ転送してくれる)
pub const DEFAULT_RDAP_URL: &str = "https://rdap.org/ip/";

#[derive(Clone, Debug)]
pub struct LookupOptions {
    /// 名前・逆引きを DNS に問い合わせる
    pub dns: bool,
    /// RDAP の入口 (末尾に IP アドレスを付ける)。None なら RDAP を使わない
    pub rdap_url: Option<String>,
}

enum Job {
    Name(String),
    Addr(IpAddr),
}

/// 調べた結果 (書き込みスレッドが DB に入れる)
pub enum Found {
    /// DNS の応答 (dig の 1 回分)
    Dns {
        timestamp: i64,
        server: String,
        raw: Vec<u8>,
    },
    Rdap(Box<RdapResult>),
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RdapResult {
    pub timestamp: i64,
    pub addr: String,
    pub url: String,
    /// HTTP のステータス (0 は通信できなかった)
    pub status: u32,
    pub handle: Option<String>,
    pub name: Option<String>,
    pub org: Option<String>,
    pub country: Option<String>,
    /// 範囲 (cidr0 拡張。無ければ start - end)
    pub cidr: Option<String>,
    pub start_addr: Option<String>,
    pub end_addr: Option<String>,
    /// AS 番号 (ARIN の originas0 拡張がある時だけ)
    pub asn: Option<String>,
    /// 応答の JSON そのまま (エラーならその内容)
    pub raw: String,
}

pub struct PeerLookup {
    jobs: Option<SyncSender<Job>>,
    pub results: Receiver<Found>,
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

impl PeerLookup {
    pub fn start(opts: LookupOptions) -> Self {
        let (jtx, jrx) = sync_channel(JOBS_MAX);
        let (rtx, rrx) = sync_channel(JOBS_MAX);
        let stop = Arc::new(AtomicBool::new(false));
        let s = stop.clone();
        let thread = std::thread::Builder::new()
            .name("peer-lookup".into())
            .spawn(move || lookup_loop(opts, jrx, rtx, s))
            .expect("spawn peer-lookup");
        Self {
            jobs: Some(jtx),
            results: rrx,
            stop,
            thread: Some(thread),
        }
    }

    pub fn name(&self, name: &str) {
        let n = name.trim_end_matches('.').to_ascii_lowercase();
        if n.is_empty() || n.parse::<IpAddr>().is_ok() || !n.contains('.') {
            return;
        }
        self.send(Job::Name(n));
    }

    pub fn addr(&self, addr: IpAddr) {
        self.send(Job::Addr(canonical_ip(addr)));
    }

    fn send(&self, job: Job) {
        if let Some(tx) = &self.jobs
            && let Err(TrySendError::Full(_)) = tx.try_send(job)
        {
            // 追いつかなければ捨てる (次に同じ相手と通信した時に調べる)
        }
    }

    /// 調べるのをやめてスレッドの終わりを待つ。この後 `results` に残りがある
    pub fn stop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        self.jobs.take();
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

impl Drop for PeerLookup {
    fn drop(&mut self) {
        self.stop();
    }
}

fn canonical_ip(a: IpAddr) -> IpAddr {
    match a {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(a, IpAddr::V4),
        v4 => v4,
    }
}

/// インターネット上の (RDAP に登録されている) アドレスか
pub fn is_global(a: IpAddr) -> bool {
    match canonical_ip(a) {
        IpAddr::V4(v) => {
            let o = v.octets();
            !(v.is_private()
                || v.is_loopback()
                || v.is_link_local()
                || v.is_multicast()
                || v.is_broadcast()
                || v.is_unspecified()
                || v.is_documentation()
                || o[0] == 0
                || (o[0] == 100 && (64..128).contains(&o[1]))
                || o[0] >= 240)
        }
        IpAddr::V6(v) => {
            let s = v.segments();
            !(v.is_loopback()
                || v.is_unspecified()
                || v.is_multicast()
                || (s[0] & 0xfe00) == 0xfc00
                || (s[0] & 0xffc0) == 0xfe80
                || (s[0] == 0x2001 && s[1] == 0x0db8))
        }
    }
}

fn lookup_loop(
    opts: LookupOptions,
    jobs: Receiver<Job>,
    out: SyncSender<Found>,
    stop: Arc<AtomicBool>,
) {
    let mut servers: Vec<IpAddr> = Vec::new();
    let mut servers_at: Option<Instant> = None;
    let mut seen_names: HashMap<String, Instant> = HashMap::new();
    let mut seen_zones: HashMap<String, Instant> = HashMap::new();
    let mut seen_addrs: HashMap<IpAddr, Instant> = HashMap::new();
    let mut seen_rdap: HashMap<IpAddr, Instant> = HashMap::new();
    // RDAP で分かった範囲 (この中のアドレスは調べ直さない)
    let mut ranges: Vec<(u128, u128, bool, Instant)> = Vec::new();
    let mut last_rdap: Option<Instant> = None;
    let mut id: u16 = (std::process::id() as u16) ^ (filetime_now() as u16);

    while let Ok(job) = jobs.recv() {
        if stop.load(Ordering::Relaxed) {
            break;
        }
        if opts.dns && servers_at.is_none_or(|t| t.elapsed() > Duration::from_secs(600)) {
            servers = dns_servers();
            servers_at = Some(Instant::now());
        }
        for m in [&mut seen_names, &mut seen_zones] {
            if m.len() > SEEN_MAX {
                m.clear();
            }
        }
        if seen_addrs.len() > SEEN_MAX || seen_rdap.len() > SEEN_MAX {
            seen_addrs.clear();
            seen_rdap.clear();
        }
        let mut ask = |name: &str, qtype: u16| -> Option<dnsmsg::Message> {
            id = id.wrapping_add(1);
            let (server, raw) = query(&servers, name, qtype, id)?;
            let m = dnsmsg::parse(&raw);
            let _ = out.send(Found::Dns {
                timestamp: filetime_now(),
                server: server.to_string(),
                raw,
            });
            m
        };
        match job {
            Job::Name(name) => {
                if !opts.dns || fresh(&seen_names, &name, DNS_AGAIN) {
                    continue;
                }
                seen_names.insert(name.clone(), Instant::now());
                let mut zone = None;
                for qtype in [1, 28, 15, 16, 6] {
                    if stop.load(Ordering::Relaxed) {
                        return;
                    }
                    let Some(m) = ask(&name, qtype) else {
                        continue;
                    };
                    if qtype == 6 {
                        // SOA の持ち主が zone (答えに無ければ AUTHORITY に入っている)
                        zone = m
                            .records
                            .iter()
                            .find(|r| r.rtype == 6)
                            .map(|r| r.name.clone());
                    }
                }
                if let Some(z) = zone.filter(|z| z != ".")
                    && !fresh(&seen_zones, &z, DNS_AGAIN)
                {
                    seen_zones.insert(z.clone(), Instant::now());
                    ask(&z, 2);
                }
            }
            Job::Addr(addr) => {
                if opts.dns && !fresh(&seen_addrs, &addr, DNS_AGAIN) {
                    seen_addrs.insert(addr, Instant::now());
                    ask(&dnsmsg::ptr_name(addr), 12);
                }
                let Some(base) = &opts.rdap_url else { continue };
                if !is_global(addr) || fresh(&seen_rdap, &addr, RDAP_AGAIN) {
                    continue;
                }
                let n = ip_u128(addr);
                let v6 = addr.is_ipv6();
                ranges.retain(|r| r.3.elapsed() < RDAP_AGAIN);
                if ranges.iter().any(|r| r.2 == v6 && r.0 <= n && n <= r.1) {
                    continue;
                }
                seen_rdap.insert(addr, Instant::now());
                if let Some(t) = last_rdap {
                    let wait = RDAP_INTERVAL.saturating_sub(t.elapsed());
                    if !wait.is_zero() {
                        std::thread::sleep(wait);
                    }
                }
                if stop.load(Ordering::Relaxed) {
                    return;
                }
                last_rdap = Some(Instant::now());
                let url = format!("{base}{addr}");
                let r = rdap(&url, addr);
                if let (Some(s), Some(e)) = (
                    r.start_addr
                        .as_deref()
                        .and_then(|s| s.parse::<IpAddr>().ok()),
                    r.end_addr.as_deref().and_then(|s| s.parse::<IpAddr>().ok()),
                ) && s.is_ipv6() == v6
                {
                    ranges.push((ip_u128(s), ip_u128(e), v6, Instant::now()));
                }
                let _ = out.send(Found::Rdap(Box::new(r)));
            }
        }
    }
}

/// `k` を `again` より最近に調べたか
fn fresh<K: std::hash::Hash + Eq>(m: &HashMap<K, Instant>, k: &K, again: Duration) -> bool {
    m.get(k).is_some_and(|t| t.elapsed() < again)
}

fn ip_u128(a: IpAddr) -> u128 {
    match a {
        IpAddr::V4(v) => u32::from(v) as u128,
        IpAddr::V6(v) => u128::from(v),
    }
}

/// DNS の問い合わせ。答えたサーバーと応答をそのまま返す
fn query(servers: &[IpAddr], name: &str, qtype: u16, id: u16) -> Option<(IpAddr, Vec<u8>)> {
    let q = dnsmsg::build_query(id, name, qtype);
    for &s in servers.iter().take(2) {
        let addr = SocketAddr::new(s, 53);
        let bind: SocketAddr = if s.is_ipv6() {
            "[::]:0".parse().ok()?
        } else {
            "0.0.0.0:0".parse().ok()?
        };
        let Ok(sock) = UdpSocket::bind(bind) else {
            continue;
        };
        let _ = sock.set_read_timeout(Some(DNS_TIMEOUT));
        if sock.send_to(&q, addr).is_err() {
            continue;
        }
        let mut buf = vec![0u8; 4096];
        let deadline = Instant::now() + DNS_TIMEOUT;
        while Instant::now() < deadline {
            let Ok((n, from)) = sock.recv_from(&mut buf) else {
                break;
            };
            if from.ip() != s || n < 12 || buf[..2] != id.to_be_bytes() {
                continue;
            }
            // TC (切り詰め) なら TCP で問い合わせ直す
            if buf[2] & 0x02 != 0
                && let Some(r) = query_tcp(addr, &q)
            {
                return Some((s, r));
            }
            return Some((s, buf[..n].to_vec()));
        }
    }
    None
}

fn query_tcp(addr: SocketAddr, q: &[u8]) -> Option<Vec<u8>> {
    let mut t = TcpStream::connect_timeout(&addr, DNS_TIMEOUT).ok()?;
    t.set_read_timeout(Some(DNS_TIMEOUT)).ok()?;
    let mut m = (q.len() as u16).to_be_bytes().to_vec();
    m.extend(q);
    t.write_all(&m).ok()?;
    let mut len = [0u8; 2];
    t.read_exact(&mut len).ok()?;
    let mut r = vec![0u8; u16::from_be_bytes(len) as usize];
    t.read_exact(&mut r).ok()?;
    Some(r)
}

/// 動いているネットワークアダプタの DNS サーバー
pub fn dns_servers() -> Vec<IpAddr> {
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        GAA_FLAG_SKIP_ANYCAST, GAA_FLAG_SKIP_MULTICAST, GAA_FLAG_SKIP_UNICAST,
        GetAdaptersAddresses, IP_ADAPTER_ADDRESSES_LH,
    };
    let mut out = Vec::new();
    let mut size: u32 = 32 * 1024;
    for _ in 0..3 {
        let mut buf = vec![0u64; size as usize / 8 + 1];
        let head = buf.as_mut_ptr().cast::<IP_ADAPTER_ADDRESSES_LH>();
        // AF_UNSPEC = 0
        let r = unsafe {
            GetAdaptersAddresses(
                0,
                GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_UNICAST,
                std::ptr::null(),
                head,
                &mut size,
            )
        };
        if r == 111 {
            // ERROR_BUFFER_OVERFLOW
            continue;
        }
        if r != 0 {
            return out;
        }
        let mut a = head;
        while !a.is_null() {
            let ad = unsafe { &*a };
            // IfOperStatusUp = 1
            if ad.OperStatus == 1 {
                let mut d = ad.FirstDnsServerAddress;
                while !d.is_null() {
                    let s = unsafe { &*d };
                    if let Some(ip) = unsafe { sockaddr_ip(s.Address.lpSockaddr.cast(), s.Address.iSockaddrLength) }
                        && !out.contains(&ip)
                        // 設定されていない時の既定値 fec0:0:0:ffff::1〜3
                        && !matches!(ip, IpAddr::V6(v) if v.segments()[0] == 0xfec0)
                    {
                        out.push(ip);
                    }
                    d = s.Next;
                }
            }
            a = ad.Next;
        }
        break;
    }
    // IPv4 を先に
    out.sort_by_key(|a| a.is_ipv6());
    out
}

/// SOCKADDR を IP アドレスにする
unsafe fn sockaddr_ip(p: *const u8, len: i32) -> Option<IpAddr> {
    if p.is_null() {
        return None;
    }
    let d = unsafe { std::slice::from_raw_parts(p, len.max(0) as usize) };
    match u16::from_le_bytes([*d.first()?, *d.get(1)?]) {
        // AF_INET
        2 => {
            let a: [u8; 4] = d.get(4..8)?.try_into().ok()?;
            Some(IpAddr::from(a))
        }
        // AF_INET6
        23 => {
            let a: [u8; 16] = d.get(8..24)?.try_into().ok()?;
            Some(IpAddr::from(a))
        }
        _ => None,
    }
}

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(Some(0)).collect()
}

/// HTTPS で GET する。(ステータス, 本文) を返す
fn https_get(url: &str, accept: &str) -> Result<(u32, Vec<u8>), String> {
    use windows_sys::Win32::Networking::WinHttp::*;
    let rest = url.strip_prefix("https://").ok_or("https only")?;
    let (host, path) = rest
        .split_once('/')
        .map_or((rest, "/".to_string()), |(h, p)| (h, format!("/{p}")));
    let (host, port) = match host.rsplit_once(':') {
        Some((h, p)) if p.parse::<u16>().is_ok() => (h, p.parse().unwrap_or(443)),
        _ => (host, 443),
    };
    let err = |what: &str| format!("{what} failed: {}", std::io::Error::last_os_error());
    struct H(*mut core::ffi::c_void);
    impl Drop for H {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe { WinHttpCloseHandle(self.0) };
            }
        }
    }
    unsafe {
        let agent = wide(concat!("xtrace/", env!("CARGO_PKG_VERSION")));
        let session = H(WinHttpOpen(
            agent.as_ptr(),
            WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY,
            std::ptr::null(),
            std::ptr::null(),
            0,
        ));
        if session.0.is_null() {
            return Err(err("WinHttpOpen"));
        }
        WinHttpSetTimeouts(session.0, 5000, 5000, 5000, 10000);
        let h = wide(host);
        let conn = H(WinHttpConnect(session.0, h.as_ptr(), port, 0));
        if conn.0.is_null() {
            return Err(err("WinHttpConnect"));
        }
        let verb = wide("GET");
        let p = wide(&path);
        let req = H(WinHttpOpenRequest(
            conn.0,
            verb.as_ptr(),
            p.as_ptr(),
            std::ptr::null(),
            std::ptr::null(),
            std::ptr::null(),
            WINHTTP_FLAG_SECURE,
        ));
        if req.0.is_null() {
            return Err(err("WinHttpOpenRequest"));
        }
        let hdr = wide(&format!("Accept: {accept}"));
        WinHttpAddRequestHeaders(req.0, hdr.as_ptr(), u32::MAX, 0x2000_0000);
        if WinHttpSendRequest(req.0, std::ptr::null(), 0, std::ptr::null(), 0, 0, 0) == 0 {
            return Err(err("WinHttpSendRequest"));
        }
        if WinHttpReceiveResponse(req.0, std::ptr::null_mut()) == 0 {
            return Err(err("WinHttpReceiveResponse"));
        }
        let mut status: u32 = 0;
        let mut size = 4u32;
        WinHttpQueryHeaders(
            req.0,
            WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
            std::ptr::null(),
            (&raw mut status).cast(),
            &mut size,
            std::ptr::null_mut(),
        );
        let mut body = Vec::new();
        let mut chunk = vec![0u8; 16 * 1024];
        loop {
            let mut n = 0u32;
            if WinHttpReadData(req.0, chunk.as_mut_ptr().cast(), chunk.len() as u32, &mut n) == 0 {
                return Err(err("WinHttpReadData"));
            }
            if n == 0 || body.len() > 4 << 20 {
                break;
            }
            body.extend_from_slice(&chunk[..n as usize]);
        }
        Ok((status, body))
    }
}

/// RDAP で IP アドレスの持ち主を調べる
fn rdap(url: &str, addr: IpAddr) -> RdapResult {
    let mut r = RdapResult {
        timestamp: filetime_now(),
        addr: addr.to_string(),
        url: url.to_string(),
        ..Default::default()
    };
    match https_get(url, "application/rdap+json, application/json") {
        Ok((status, body)) => {
            r.status = status;
            r.raw = String::from_utf8_lossy(&body).into_owned();
            if status == 200 {
                parse_rdap(&mut r);
            }
        }
        Err(e) => r.raw = e,
    }
    r
}

/// RDAP の JSON (RFC 9083 の ip network) から主な項目を取る
pub fn parse_rdap(r: &mut RdapResult) {
    let Ok(v) = serde_json::from_str::<serde_json::Value>(&r.raw) else {
        return;
    };
    let s = |k: &str| v.get(k).and_then(|x| x.as_str()).map(str::to_owned);
    r.handle = s("handle");
    r.name = s("name");
    r.country = s("country");
    r.start_addr = s("startAddress");
    r.end_addr = s("endAddress");
    let cidrs: Vec<String> = v
        .get("cidr0_cidrs")
        .and_then(|c| c.as_array())
        .map(|a| {
            a.iter()
                .filter_map(|c| {
                    let p = c.get("v4prefix").or_else(|| c.get("v6prefix"))?.as_str()?;
                    Some(format!("{p}/{}", c.get("length")?.as_u64()?))
                })
                .collect()
        })
        .unwrap_or_default();
    r.cidr = if cidrs.is_empty() {
        match (&r.start_addr, &r.end_addr) {
            (Some(a), Some(b)) => Some(format!("{a} - {b}")),
            _ => None,
        }
    } else {
        Some(cidrs.join(","))
    };
    r.asn = v
        .get("arin_originas0_originautnums")
        .and_then(|a| a.as_array())
        .map(|a| {
            a.iter()
                .filter_map(|n| n.as_u64())
                .map(|n| format!("AS{n}"))
                .collect::<Vec<_>>()
                .join(",")
        })
        .filter(|s| !s.is_empty());
    // 組織: registrant の vCard の fn (無ければ最初に fn を持つ entity)
    let entities = v
        .get("entities")
        .and_then(|e| e.as_array())
        .cloned()
        .unwrap_or_default();
    let fn_of = |e: &serde_json::Value| -> Option<String> {
        e.get("vcardArray")?
            .get(1)?
            .as_array()?
            .iter()
            .find(|p| p.get(0).and_then(|k| k.as_str()) == Some("fn"))?
            .get(3)?
            .as_str()
            .map(str::to_owned)
    };
    let has_role = |e: &serde_json::Value, role: &str| {
        e.get("roles")
            .and_then(|r| r.as_array())
            .is_some_and(|r| r.iter().any(|x| x.as_str() == Some(role)))
    };
    r.org = entities
        .iter()
        .filter(|e| has_role(e, "registrant"))
        .find_map(fn_of)
        .or_else(|| entities.iter().find_map(fn_of));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn global_addresses() {
        for a in [
            "10.1.2.3",
            "192.168.0.1",
            "127.0.0.1",
            "100.64.1.1",
            "169.254.1.1",
            "fe80::1",
            "fd00::1",
            "::1",
            "::ffff:10.0.0.1",
        ] {
            assert!(!is_global(a.parse().unwrap()), "{a}");
        }
        for a in [
            "93.184.215.14",
            "1.1.1.1",
            "2606:4700::1111",
            "::ffff:8.8.8.8",
        ] {
            assert!(is_global(a.parse().unwrap()), "{a}");
        }
    }

    #[test]
    fn parses_rdap_json() {
        let mut r = RdapResult {
            raw: r#"{"objectClassName":"ip network","handle":"NET-93-184-208-0-1","name":"EDGECAST-NETBLK-03",
                "startAddress":"93.184.208.0","endAddress":"93.184.223.255","country":"US",
                "cidr0_cidrs":[{"v4prefix":"93.184.208.0","length":20}],
                "arin_originas0_originautnums":[15133],
                "entities":[{"roles":["technical"],"vcardArray":["vcard",[["version",{},"text","4.0"],["fn",{},"text","Tech"]]]},
                            {"roles":["registrant"],"vcardArray":["vcard",[["version",{},"text","4.0"],["fn",{},"text","Edgecast Inc."]]]}]}"#
                .into(),
            ..Default::default()
        };
        parse_rdap(&mut r);
        assert_eq!(r.handle.as_deref(), Some("NET-93-184-208-0-1"));
        assert_eq!(r.org.as_deref(), Some("Edgecast Inc."));
        assert_eq!(r.cidr.as_deref(), Some("93.184.208.0/20"));
        assert_eq!(r.asn.as_deref(), Some("AS15133"));
        assert_eq!(r.country.as_deref(), Some("US"));
    }
}
