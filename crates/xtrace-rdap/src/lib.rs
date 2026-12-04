//! RDAP で IP アドレスの持ち主 (組織・範囲・国・AS) を調べる。xtrace-svc (通信の相手を自動で調べる) と
//! ビューア (ユーザーが選んだ相手をその場で調べる) で使う。
//!
//! - 問い合わせ先は IANA の一覧 (RFC 9224 の bootstrap) で、アドレスを持つ RIR (ARIN / RIPE NCC / APNIC /
//!   LACNIC / AFRINIC) の RDAP。一覧は IANA の指定 (max-age=86400) に合わせて 24 時間ごとに読み直す
//! - 2 秒に 1 回、24 時間に決めた回数まで。429 / 403 が返ったら 1 時間止める
//! - 結果の `raw` はネットワークの項目と組織の名前だけで、担当者の名前・メール・電話・住所や自由記述は捨てる

use std::{
    collections::VecDeque,
    net::IpAddr,
    time::{Duration, Instant},
};

/// RDAP の問い合わせの間隔 (公開サーバーに負担を掛けない)
pub const INTERVAL: Duration = Duration::from_secs(2);
/// 24 時間に RDAP を問い合わせる上限 (サービス)。RIPE NCC は個人情報を含む応答を 1 つの IP から 1 日 1,000 件までに
/// していて、超えるとその日は止められる (繰り返すと恒久的に)。同じ回線の後ろの他のマシンの分も考えて半分にする
pub const DAILY_MAX: usize = 500;
/// 429 (多すぎ) / 403 (止められた) が返ったら、しばらく問い合わせない
pub const PAUSE: Duration = Duration::from_secs(3600);
/// IANA の RDAP の一覧 (RFC 9224 の bootstrap)。どのアドレスをどの RIR の RDAP が持つか
const IANA_BOOTSTRAP: [(&str, bool); 2] = [
    ("https://data.iana.org/rdap/ipv4.json", false),
    ("https://data.iana.org/rdap/ipv6.json", true),
];
/// 一覧を読み直すまでの時間 (IANA は Cache-Control: max-age=86400 で返す。RFC 9224 はそれに従うよう求める)
/// / 読めなかった時に読み直すまでの時間
const BOOTSTRAP_AGAIN: Duration = Duration::from_secs(24 * 3600);
const BOOTSTRAP_RETRY: Duration = Duration::from_secs(3600);
const DAY: Duration = Duration::from_secs(24 * 3600);

/// FILETIME (UTC, 100ns 単位) の今
fn filetime_now() -> i64 {
    let unix = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default();
    116_444_736_000_000_000 + (unix.as_nanos() / 100) as i64
}

/// 調べなかった理由
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Skip {
    /// プライベートなどインターネット上に無いアドレス
    NotGlobal,
    /// 429 / 403 が返ったので止めている
    Paused,
    /// 24 時間の上限に当たった
    DailyLimit,
    /// IANA の一覧が読めない、または一覧にアドレスを持つ RDAP が無い
    NoServer(String),
}

impl std::fmt::Display for Skip {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Skip::NotGlobal => write!(f, "not a global address"),
            Skip::Paused => write!(f, "paused for an hour after HTTP 429/403"),
            Skip::DailyLimit => write!(f, "limit of lookups per 24 hours reached"),
            Skip::NoServer(e) => write!(f, "no RDAP server: {e}"),
        }
    }
}

/// 問い合わせ先・間隔・回数の上限を持って RDAP を問い合わせる
pub struct Client {
    server: RdapServer,
    daily_max: usize,
    last: Option<Instant>,
    /// 24 時間以内に問い合わせた時刻
    times: VecDeque<Instant>,
    pause: Option<Instant>,
    bootstrap: Option<Bootstrap>,
    /// 一覧を読んだ (読もうとした) 時刻と、読めたか
    bootstrap_at: Option<(Instant, bool, String)>,
}

impl Client {
    pub fn new(server: RdapServer, daily_max: usize) -> Self {
        Self {
            server,
            daily_max,
            last: None,
            times: VecDeque::new(),
            pause: None,
            bootstrap: None,
            bootstrap_at: None,
        }
    }

    /// 24 時間以内に問い合わせた回数と上限
    pub fn used(&mut self) -> (usize, usize) {
        self.expire();
        (self.times.len(), self.daily_max)
    }

    fn expire(&mut self) {
        while self.times.front().is_some_and(|t| t.elapsed() >= DAY) {
            self.times.pop_front();
        }
    }

    /// 問い合わせられるか (上限・停止中・アドレスの種類)。問い合わせはしない
    pub fn check(&mut self, addr: IpAddr) -> Result<(), Skip> {
        if !is_global(addr) {
            return Err(Skip::NotGlobal);
        }
        if self.pause.is_some_and(|t| Instant::now() < t) {
            return Err(Skip::Paused);
        }
        self.expire();
        if self.times.len() >= self.daily_max {
            return Err(Skip::DailyLimit);
        }
        Ok(())
    }

    /// RDAP の URL。IANA の一覧が古ければ読み直す
    fn url(&mut self, addr: IpAddr) -> Result<String, Skip> {
        match &self.server {
            RdapServer::Fixed(base) => Ok(format!("{base}{addr}")),
            RdapServer::Iana => {
                let again = match &self.bootstrap_at {
                    None => true,
                    Some((t, ok, _)) => {
                        t.elapsed()
                            > if *ok {
                                BOOTSTRAP_AGAIN
                            } else {
                                BOOTSTRAP_RETRY
                            }
                    }
                };
                if again {
                    match Bootstrap::load() {
                        Ok(b) => {
                            self.bootstrap = Some(b);
                            self.bootstrap_at = Some((Instant::now(), true, String::new()));
                        }
                        Err(e) => {
                            self.bootstrap_at = Some((Instant::now(), false, e));
                        }
                    }
                }
                match self.bootstrap.as_ref().and_then(|b| b.find(addr)) {
                    Some(base) => Ok(format!("{base}ip/{addr}")),
                    None => Err(Skip::NoServer(match &self.bootstrap_at {
                        Some((_, false, e)) => format!("cannot read the IANA RDAP list: {e}"),
                        _ => "not in the IANA RDAP list".into(),
                    })),
                }
            }
        }
    }

    /// 調べる。前の問い合わせから 2 秒たっていなければ待つ。429 / 403 が返ったら 1 時間止める
    /// (結果はそのまま返すので、呼んだ側で `status` を見て記録する)
    pub fn lookup(&mut self, addr: IpAddr) -> Result<RdapResult, Skip> {
        let addr = canonical_ip(addr);
        self.check(addr)?;
        let url = self.url(addr)?;
        self.times.push_back(Instant::now());
        if let Some(t) = self.last {
            let wait = INTERVAL.saturating_sub(t.elapsed());
            if !wait.is_zero() {
                std::thread::sleep(wait);
            }
        }
        self.last = Some(Instant::now());
        let r = rdap(&url, addr);
        if r.status == 429 || r.status == 403 {
            self.pause = Some(Instant::now() + PAUSE);
        }
        Ok(r)
    }
}

#[derive(Clone, Debug)]
pub enum RdapServer {
    /// IANA の一覧で、アドレスを持つ RIR (ARIN / RIPE NCC / APNIC / LACNIC / AFRINIC) の RDAP に直接聞く
    Iana,
    /// 決めた入口 (末尾に IP アドレスを付ける)
    Fixed(String),
}

/// IANA の一覧を読んだもの。(先頭のアドレス, プレフィックス長, RDAP の URL (末尾は /))
#[derive(Default)]
struct Bootstrap {
    v4: Vec<(u128, u8, String)>,
    v6: Vec<(u128, u8, String)>,
}

impl Bootstrap {
    fn load() -> Result<Self, String> {
        let mut b = Self::default();
        for (url, v6) in IANA_BOOTSTRAP {
            let (status, body) = https_get(url, "application/json")?;
            if status != 200 {
                return Err(format!("{url}: HTTP {status}"));
            }
            let list = parse_bootstrap(&String::from_utf8_lossy(&body), v6);
            if list.is_empty() {
                return Err(format!("{url}: no entries"));
            }
            if v6 {
                b.v6 = list;
            } else {
                b.v4 = list;
            }
        }
        Ok(b)
    }

    /// アドレスを持つ RDAP の URL (一番長く一致したもの)
    fn find(&self, addr: IpAddr) -> Option<&str> {
        let (list, bits, n) = match addr {
            IpAddr::V4(v) => (&self.v4, 32, u32::from(v) as u128),
            IpAddr::V6(v) => (&self.v6, 128, u128::from(v)),
        };
        list.iter()
            .filter(|(net, len, _)| {
                let shift = bits - *len as u32;
                shift >= bits || (n >> shift) == (net >> shift)
            })
            .max_by_key(|e| e.1)
            .map(|e| e.2.as_str())
    }
}

/// IANA の一覧 (`{"services": [[["1.0.0.0/8", ...], ["https://rdap.apnic.net/"]], ...]}`) を読む
fn parse_bootstrap(json: &str, v6: bool) -> Vec<(u128, u8, String)> {
    let Ok(v) = serde_json::from_str::<serde_json::Value>(json) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for s in v
        .get("services")
        .and_then(|s| s.as_array())
        .into_iter()
        .flatten()
    {
        let (Some(nets), Some(urls)) = (
            s.get(0).and_then(|x| x.as_array()),
            s.get(1).and_then(|x| x.as_array()),
        ) else {
            continue;
        };
        // https のものを使う
        let Some(url) = urls
            .iter()
            .filter_map(|u| u.as_str())
            .find(|u| u.starts_with("https://"))
        else {
            continue;
        };
        let url = if url.ends_with('/') {
            url.to_string()
        } else {
            format!("{url}/")
        };
        for net in nets.iter().filter_map(|n| n.as_str()) {
            let Some((a, len)) = net.split_once('/') else {
                continue;
            };
            let (Ok(a), Ok(len)) = (a.parse::<IpAddr>(), len.parse::<u8>()) else {
                continue;
            };
            if a.is_ipv6() == v6 && len <= if v6 { 128 } else { 32 } {
                out.push((ip_u128(a), len, url.clone()));
            }
        }
    }
    out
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
    /// 応答の JSON から個人情報を除いたもの (エラーならその内容の先頭)
    pub raw: String,
}

impl RdapResult {
    /// `--show-peer` の持ち主の欄と同じ形の文
    pub fn summary(&self) -> String {
        let d = |v: &Option<String>| v.clone().unwrap_or_else(|| "-".into());
        if self.status == 200 {
            format!(
                "org:      {}\nnetwork:  {} ({})\nrange:    {}\ncountry:  {}\nasn:      {}\n",
                d(&self.org),
                d(&self.name),
                d(&self.handle),
                d(&self.cidr),
                d(&self.country),
                d(&self.asn)
            )
        } else {
            format!("error:    HTTP {} {}\n", self.status, self.raw)
        }
    }
}

/// IPv4 射影アドレス (::ffff:a.b.c.d) は IPv4 にする
pub fn canonical_ip(a: IpAddr) -> IpAddr {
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

pub fn ip_u128(a: IpAddr) -> u128 {
    match a {
        IpAddr::V4(v) => u32::from(v) as u128,
        IpAddr::V6(v) => u128::from(v),
    }
}

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(Some(0)).collect()
}

/// HTTPS で GET する。(ステータス, 本文) を返す
pub fn https_get(url: &str, accept: &str) -> Result<(u32, Vec<u8>), String> {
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
pub fn rdap(url: &str, addr: IpAddr) -> RdapResult {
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
            } else {
                r.raw = r.raw.chars().take(RAW_ERROR_MAX).collect();
            }
        }
        Err(e) => r.raw = e,
    }
    r
}

/// エラーの時に残す応答の長さ
const RAW_ERROR_MAX: usize = 300;

/// RDAP の応答のうち残す項目 (ネットワークそのものの情報)。担当者の名前・メール・電話・住所が入る
/// entities と、自由記述の remarks / notices は残さない (RIR の規約でも個人情報の扱いに制限がある)
const RDAP_KEEP: &[&str] = &[
    "objectClassName",
    "handle",
    "startAddress",
    "endAddress",
    "ipVersion",
    "name",
    "type",
    "country",
    "parentHandle",
    "status",
    "port43",
    "cidr0_cidrs",
    "arin_originas0_originautnums",
];

/// vCard の項目 (`["fn", {}, "text", "..."]`) の値
fn vcard(e: &serde_json::Value, key: &str) -> Option<String> {
    e.get("vcardArray")?
        .get(1)?
        .as_array()?
        .iter()
        .find(|p| p.get(0).and_then(|k| k.as_str()) == Some(key))?
        .get(3)?
        .as_str()
        .map(str::to_owned)
}

/// RDAP の JSON (RFC 9083 の ip network) から主な項目を取り、`raw` は個人情報を除いたものにする
pub fn parse_rdap(r: &mut RdapResult) {
    let Ok(v) = serde_json::from_str::<serde_json::Value>(&r.raw) else {
        r.raw = r.raw.chars().take(RAW_ERROR_MAX).collect();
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
    // 組織: vCard の kind が org の entity の fn (registrant を優先)。個人 (individual) や
    // 担当窓口 (group) の名前は使わない。無ければ remarks の description (APNIC はここに組織名を書く)
    let entities = v
        .get("entities")
        .and_then(|e| e.as_array())
        .cloned()
        .unwrap_or_default();
    let has_role = |e: &serde_json::Value, role: &str| {
        e.get("roles")
            .and_then(|r| r.as_array())
            .is_some_and(|r| r.iter().any(|x| x.as_str() == Some(role)))
    };
    let orgs: Vec<&serde_json::Value> = entities
        .iter()
        .filter(|e| vcard(e, "kind").is_some_and(|k| k.eq_ignore_ascii_case("org")))
        .collect();
    let description = || -> Option<String> {
        v.get("remarks")?
            .as_array()?
            .iter()
            .find(|m| {
                m.get("title")
                    .and_then(|t| t.as_str())
                    .is_some_and(|t| t.eq_ignore_ascii_case("description"))
            })?
            .get("description")?
            .get(0)?
            .as_str()
            .map(str::to_owned)
    };
    r.org = orgs
        .iter()
        .filter(|e| has_role(e, "registrant"))
        .find_map(|e| vcard(e, "fn"))
        .or_else(|| orgs.iter().find_map(|e| vcard(e, "fn")))
        .or_else(description);

    // 残すもの: ネットワークの項目と、組織の entity の handle・roles・名前だけ
    let mut keep = serde_json::Map::new();
    for k in RDAP_KEEP {
        if let Some(x) = v.get(*k) {
            keep.insert((*k).into(), x.clone());
        }
    }
    let org_entities: Vec<serde_json::Value> = orgs
        .iter()
        .map(|e| {
            serde_json::json!({
                "handle": e.get("handle"),
                "roles": e.get("roles"),
                "kind": "org",
                "fn": vcard(e, "fn"),
            })
        })
        .collect();
    if !org_entities.is_empty() {
        keep.insert("entities".into(), org_entities.into());
    }
    if let Some(d) = description() {
        keep.insert("description".into(), d.into());
    }
    r.raw = serde_json::Value::Object(keep).to_string();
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
                "remarks":[{"title":"Registration Comments","description":["call Taro"]}],
                "entities":[{"handle":"TY1-ARIN","roles":["technical","registrant"],"vcardArray":["vcard",[["version",{},"text","4.0"],["fn",{},"text","Taro Yamada"],["kind",{},"text","individual"],["email",{},"text","taro@example.net"]]]},
                            {"handle":"EDGEC","roles":["registrant"],"vcardArray":["vcard",[["version",{},"text","4.0"],["fn",{},"text","Edgecast Inc."],["kind",{},"text","org"],["adr",{"label":"1 Main St"},"text",["","","","","","",""]]]]}]}"#
                .into(),
            ..Default::default()
        };
        parse_rdap(&mut r);
        assert_eq!(r.handle.as_deref(), Some("NET-93-184-208-0-1"));
        assert_eq!(r.org.as_deref(), Some("Edgecast Inc."));
        assert_eq!(r.cidr.as_deref(), Some("93.184.208.0/20"));
        assert_eq!(r.asn.as_deref(), Some("AS15133"));
        assert_eq!(r.country.as_deref(), Some("US"));
        // 個人の名前・メール・住所・自由記述は残さない
        for s in ["Taro", "taro@", "1 Main St", "TY1-ARIN"] {
            assert!(!r.raw.contains(s), "{s} in {}", r.raw);
        }
        assert!(r.raw.contains("EDGECAST-NETBLK-03"));
        assert!(r.raw.contains("Edgecast Inc."));
    }

    #[test]
    fn org_is_never_a_person() {
        // APNIC のように組織の entity が無ければ remarks の description。個人の名前は使わない
        let mut r = RdapResult {
            raw: r#"{"handle":"1.1.1.0 - 1.1.1.255","name":"APNIC-LABS",
                "remarks":[{"title":"description","description":["APNIC and Cloudflare DNS Resolver project"]}],
                "entities":[{"roles":["administrative"],"vcardArray":["vcard",[["fn",{},"text","Hanako Suzuki"],["kind",{},"text","individual"]]]}]}"#
                .into(),
            ..Default::default()
        };
        parse_rdap(&mut r);
        assert_eq!(
            r.org.as_deref(),
            Some("APNIC and Cloudflare DNS Resolver project")
        );
        assert!(!r.raw.contains("Hanako"));
        let mut r = RdapResult {
            raw: r#"{"entities":[{"roles":["registrant"],"vcardArray":["vcard",[["fn",{},"text","Hanako Suzuki"]]]}]}"#.into(),
            ..Default::default()
        };
        parse_rdap(&mut r);
        assert_eq!(r.org, None);
        assert!(!r.raw.contains("Hanako"));
    }

    /// 本物の RDAP に問い合わせる (ネットにつながっている時に `cargo test -p xtrace-rdap -- --ignored`)
    #[test]
    #[ignore]
    fn live_lookup() {
        let mut c = Client::new(RdapServer::Iana, 3);
        assert_eq!(c.lookup("10.0.0.1".parse().unwrap()), Err(Skip::NotGlobal));
        for (a, host, org) in [
            ("1.1.1.1", "rdap.apnic.net", "APNIC"),
            ("193.0.6.139", "rdap.db.ripe.net", "RIPE"),
            ("8.8.8.8", "rdap.arin.net", "Google"),
        ] {
            let t = Instant::now();
            let r = c.lookup(a.parse().unwrap()).unwrap();
            println!(
                "{a} {:?} {}
{}",
                t.elapsed(),
                r.url,
                r.summary()
            );
            assert_eq!(r.status, 200);
            assert!(r.url.contains(host), "{}", r.url);
            assert!(r.org.as_deref().unwrap_or("").contains(org), "{:?}", r.org);
            assert!(!r.raw.contains("vcard") && !r.raw.contains('@'));
        }
        assert_eq!(c.used(), (3, 3));
        assert_eq!(c.lookup("9.9.9.9".parse().unwrap()), Err(Skip::DailyLimit));
    }

    #[test]
    fn iana_bootstrap() {
        let v4 = parse_bootstrap(
            r#"{"services":[[["1.0.0.0/8","27.0.0.0/8"],["https://rdap.apnic.net/"]],
                [["3.0.0.0/8"],["http://rdap.arin.net/registry/","https://rdap.arin.net/registry"]],
                [["2.0.0.0/8"],["http://only-http.example/"]]]}"#,
            false,
        );
        let v6 = parse_bootstrap(
            r#"{"services":[[["2001:200::/23","2400::/12"],["https://rdap.apnic.net/"]],
                [["2001::/16"],["https://rdap.example.org/"]]]}"#,
            true,
        );
        let b = Bootstrap { v4, v6 };
        assert_eq!(
            b.find("1.1.1.1".parse().unwrap()),
            Some("https://rdap.apnic.net/")
        );
        assert_eq!(
            b.find("3.5.6.7".parse().unwrap()),
            Some("https://rdap.arin.net/registry/")
        );
        // http しか無いものと、どこにも無いもの
        assert_eq!(b.find("2.1.1.1".parse().unwrap()), None);
        assert_eq!(b.find("9.9.9.9".parse().unwrap()), None);
        // 一番長く一致したもの
        assert_eq!(
            b.find("2001:200::1".parse().unwrap()),
            Some("https://rdap.apnic.net/")
        );
        assert_eq!(
            b.find("2001:1::1".parse().unwrap()),
            Some("https://rdap.example.org/")
        );
    }
}
