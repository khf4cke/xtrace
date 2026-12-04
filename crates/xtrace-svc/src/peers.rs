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

pub use xtrace_rdap::{RdapResult, RdapServer};
use xtrace_rdap::{Skip, canonical_ip, ip_u128};

/// 同じ名前・アドレスを調べ直すまでの時間
const DNS_AGAIN: Duration = Duration::from_secs(24 * 3600);
const RDAP_AGAIN: Duration = Duration::from_secs(7 * 24 * 3600);
const DNS_TIMEOUT: Duration = Duration::from_secs(2);
const JOBS_MAX: usize = 10_000;
const SEEN_MAX: usize = 100_000;

#[derive(Clone, Debug)]
pub struct LookupOptions {
    /// 名前・逆引きを DNS に問い合わせる
    pub dns: bool,
    /// RDAP の問い合わせ先。None なら RDAP を使わない
    pub rdap: Option<RdapServer>,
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
    let mut rdap = opts
        .rdap
        .clone()
        .map(|s| xtrace_rdap::Client::new(s, xtrace_rdap::Source::Service));
    // 最後に記録した調べなかった理由 (同じものを繰り返し記録しない)
    let mut last_skip = String::new();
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
                let Some(client) = rdap.as_mut() else {
                    continue;
                };
                if fresh(&seen_rdap, &addr, RDAP_AGAIN) {
                    continue;
                }
                let n = ip_u128(addr);
                let v6 = addr.is_ipv6();
                ranges.retain(|r| r.3.elapsed() < RDAP_AGAIN);
                if ranges.iter().any(|r| r.2 == v6 && r.0 <= n && n <= r.1) {
                    continue;
                }
                // 上限・停止中なら調べない (次にそのアドレスと通信した時に調べる)
                let r = match client.lookup(addr) {
                    Ok(r) => r,
                    Err(e) => {
                        match &e {
                            Skip::NotGlobal | Skip::Paused { .. } => {}
                            Skip::DailyLimit { until, first, .. } => {
                                if *first {
                                    crate::log!(
                                        "network: {e}; not looking up owners until {}",
                                        crate::notify::local_time_ms(*until)
                                    );
                                    crate::notify::desktop(&format!(
                                        "このマシンから RDAP への問い合わせが 24 時間の上限 ({} 回) に達しました。\n\
                                         {} まで、通信相手の IP アドレスの持ち主を調べません。\n\
                                         (サービスとビューアの合計。RIPE NCC の 1 日 1,000 件の上限に掛からないようにしています)",
                                        xtrace_rdap::DAILY_MAX,
                                        crate::notify::local_time_ms(*until)
                                    ));
                                }
                            }
                            Skip::NoServer(_) | Skip::Usage(_) => {
                                let e = e.to_string();
                                if e != last_skip {
                                    crate::log!("network: RDAP lookup of {addr} skipped: {e}");
                                    last_skip = e;
                                }
                            }
                        }
                        continue;
                    }
                };
                seen_rdap.insert(addr, Instant::now());
                if stop.load(Ordering::Relaxed) {
                    return;
                }
                if r.status == 429 || r.status == 403 {
                    let until = crate::notify::local_time_ms(
                        crate::notify::now_ms() + xtrace_rdap::PAUSE.as_millis() as u64,
                    );
                    crate::log!(
                        "network: RDAP returned HTTP {} for {}; pausing RDAP lookups on this machine until {until}",
                        r.status,
                        r.url
                    );
                    crate::notify::desktop(&format!(
                        "RDAP サーバーから HTTP {} が返りました ({})。\n\
                         問い合わせが多すぎるか、このマシンからの問い合わせが止められています。\n\
                         {until} まで、このマシンからの RDAP の問い合わせ (サービスとビューア) を止めます。",
                        r.status, r.url
                    ));
                    // 止められている間の結果なので、後でもう一度調べる
                    seen_rdap.remove(&addr);
                }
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
