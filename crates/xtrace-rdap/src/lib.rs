//! RDAP で IP アドレスの持ち主 (組織・範囲・国・AS) を調べる。xtrace-svc (通信の相手を自動で調べる) と
//! ビューア (ユーザーが選んだ相手をその場で調べる) で使う。
//!
//! - 問い合わせ先は IANA の一覧 (RFC 9224 の bootstrap) で、アドレスを持つ RIR (ARIN / RIPE NCC / APNIC /
//!   LACNIC / AFRINIC) の RDAP。一覧は IANA の指定 (max-age=86400) に合わせて 24 時間ごとに読み直す
//! - 2 秒に 1 回、24 時間に決めた回数まで。429 / 403 が返ったら 1 時間止める
//! - 結果の `raw` はネットワークの項目と組織の名前だけで、担当者の名前・メール・電話・住所や自由記述は捨てる
//! - 回数と停止は、このマシンのサービスとビューア (いくつ開いていても) で 1 つのファイル
//!   (`%ProgramData%\xtrace\rdap-usage.txt`) を鍵を掛けて読み書きして共有する。書けなければ問い合わせない

use std::{
    fs::{File, OpenOptions},
    io::{Read, Seek, Write},
    net::IpAddr,
    path::{Path, PathBuf},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

/// RDAP の問い合わせの間隔 (公開サーバーに負担を掛けない。サービスとビューアで共有)
pub const INTERVAL: Duration = Duration::from_secs(2);
/// このマシンから 24 時間に RDAP を問い合わせる上限 (サービスとビューアの合計)。RIPE NCC は個人情報を含む応答を
/// 1 つの IP から 1 日 1,000 件までにしていて、超えるとその日は止められる (繰り返すと恒久的に)。
/// 同じ回線の後ろの他のマシンの分も考えて半分にする
pub const DAILY_MAX: usize = 500;
/// そのうちビューアから問い合わせてよい数 (サービスの分を残す)
pub const VIEWER_DAILY_MAX: usize = 100;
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
const DAY_MS: u64 = 24 * 3600 * 1000;

/// FILETIME (UTC, 100ns 単位) の今
fn filetime_now() -> i64 {
    116_444_736_000_000_000 + (now_ms() as i64) * 10_000
}

/// UNIX 時刻 (ミリ秒)
fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

/// UNIX 時刻 (ミリ秒) を SystemTime に
pub fn ms_time(ms: u64) -> SystemTime {
    UNIX_EPOCH + Duration::from_millis(ms)
}

/// 問い合わせたのは誰か
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Source {
    Service,
    Viewer,
}

impl Source {
    fn tag(self) -> &'static str {
        match self {
            Source::Service => "svc",
            Source::Viewer => "viewer",
        }
    }
}

/// 調べなかった理由
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Skip {
    /// プライベートなどインターネット上に無いアドレス
    NotGlobal,
    /// 429 / 403 が返ったので `until` (UNIX ミリ秒) まで止めている
    Paused { until: u64, status: u32 },
    /// 24 時間の上限に当たった。`until` (UNIX ミリ秒) に 1 件空く。`viewer` はビューアの分の上限。
    /// `first` はこの上限に当たったのが今回初めて (通知する)
    DailyLimit {
        until: u64,
        max: usize,
        viewer: bool,
        first: bool,
    },
    /// IANA の一覧が読めない、または一覧にアドレスを持つ RDAP が無い
    NoServer(String),
    /// 回数を共有するファイルが読み書きできない
    Usage(String),
}

impl std::fmt::Display for Skip {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Skip::NotGlobal => write!(f, "not a global address"),
            Skip::Paused { status, .. } => {
                write!(
                    f,
                    "paused for an hour after HTTP {status} from an RDAP server"
                )
            }
            Skip::DailyLimit { max, viewer, .. } => write!(
                f,
                "limit of {max} RDAP lookups per 24 hours{} reached",
                if *viewer {
                    " from viewers"
                } else {
                    " on this machine"
                }
            ),
            Skip::NoServer(e) => write!(f, "no RDAP server: {e}"),
            Skip::Usage(e) => write!(f, "cannot record RDAP usage: {e}"),
        }
    }
}

/// 回数を共有するファイルの中身。1 行 1 件:
/// `q <ミリ秒> <svc|viewer>` 問い合わせ、`pause <まで> <HTTP>` 停止、`limit <svc|viewer|all>` 上限を通知済み
#[derive(Default, Debug)]
struct State {
    queries: Vec<(u64, Source)>,
    pause: Option<(u64, u32)>,
    notified_all: bool,
    notified_viewer: bool,
}

impl State {
    fn parse(s: &str, now: u64) -> Self {
        let mut st = State::default();
        for line in s.lines() {
            let mut w = line.split_whitespace();
            match (w.next(), w.next(), w.next()) {
                (Some("q"), Some(t), Some(src)) => {
                    if let Ok(t) = t.parse::<u64>()
                        && t + DAY_MS > now
                    {
                        let src = if src == "viewer" {
                            Source::Viewer
                        } else {
                            Source::Service
                        };
                        st.queries.push((t, src));
                    }
                }
                (Some("pause"), Some(t), Some(status)) => {
                    if let (Ok(t), Ok(s)) = (t.parse::<u64>(), status.parse::<u32>())
                        && t > now
                    {
                        st.pause = Some((t, s));
                    }
                }
                (Some("limit"), Some("all"), _) => st.notified_all = true,
                (Some("limit"), Some("viewer"), _) => st.notified_viewer = true,
                _ => {}
            }
        }
        st.queries.sort_by_key(|q| q.0);
        st
    }

    fn render(&self) -> String {
        let mut s = String::from(
            "# xtrace: RDAP lookups in the last 24 hours (shared by the service and viewers)\n",
        );
        if let Some((t, status)) = self.pause {
            s += &format!("pause {t} {status}\n");
        }
        if self.notified_all {
            s += "limit all\n";
        }
        if self.notified_viewer {
            s += "limit viewer\n";
        }
        for (t, src) in &self.queries {
            s += &format!("q {t} {}\n", src.tag());
        }
        s
    }

    fn viewer_count(&self) -> usize {
        self.queries
            .iter()
            .filter(|q| q.1 == Source::Viewer)
            .count()
    }
}

/// 回数・停止の今の様子 (ビューアの表示用)
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Status {
    /// 24 時間以内の問い合わせ (合計 / ビューアから)
    pub used: usize,
    pub viewer_used: usize,
    /// 429 / 403 で止めている (まで, HTTP)
    pub pause: Option<(u64, u32)>,
    /// 上限に当たっている (1 件空くのはいつか)
    pub limited_until: Option<u64>,
    pub viewer_limited_until: Option<u64>,
}

/// 回数を共有するファイル (`%ProgramData%\xtrace\rdap-usage.txt`)
pub fn default_usage_path() -> PathBuf {
    std::env::var_os("ProgramData")
        .map_or_else(|| PathBuf::from(r"C:\ProgramData"), PathBuf::from)
        .join("xtrace")
        .join("rdap-usage.txt")
}

/// ファイルに鍵を掛けて読み、`f` で変えて書き戻す
fn with_state<R>(path: &Path, f: impl FnOnce(&mut State, u64) -> R) -> Result<R, String> {
    let err = |e: std::io::Error| format!("{}: {e}", path.display());
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir).map_err(err)?;
    }
    let mut file: File = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(path)
        .map_err(err)?;
    file.lock().map_err(err)?;
    let mut s = String::new();
    file.read_to_string(&mut s).map_err(err)?;
    let now = now_ms();
    let mut st = State::parse(&s, now);
    let r = f(&mut st, now);
    let out = st.render();
    if out != s {
        file.rewind().map_err(err)?;
        file.set_len(0).map_err(err)?;
        file.write_all(out.as_bytes()).map_err(err)?;
    }
    Ok(r)
}

/// 上限・停止を見て、問い合わせてよければ問い合わせる時刻 (前の問い合わせから 2 秒後) を予約する
fn reserve(st: &mut State, now: u64, source: Source) -> Result<u64, Skip> {
    if let Some((until, status)) = st.pause {
        return Err(Skip::Paused { until, status });
    }
    let oldest = |src: Option<Source>| {
        st.queries
            .iter()
            .find(|q| src.is_none_or(|s| q.1 == s))
            .map_or(now, |q| q.0)
            + DAY_MS
    };
    if st.queries.len() >= DAILY_MAX {
        let first = !st.notified_all;
        st.notified_all = true;
        return Err(Skip::DailyLimit {
            until: oldest(None),
            max: DAILY_MAX,
            viewer: false,
            first,
        });
    }
    st.notified_all = false;
    if source == Source::Viewer {
        if st.viewer_count() >= VIEWER_DAILY_MAX {
            let first = !st.notified_viewer;
            st.notified_viewer = true;
            return Err(Skip::DailyLimit {
                until: oldest(Some(Source::Viewer)),
                max: VIEWER_DAILY_MAX,
                viewer: true,
                first,
            });
        }
        st.notified_viewer = false;
    }
    let at = st
        .queries
        .last()
        .map_or(now, |q| (q.0 + INTERVAL.as_millis() as u64).max(now));
    st.queries.push((at, source));
    Ok(at)
}

/// 問い合わせ先と、回数を共有するファイルを持って RDAP を問い合わせる
pub struct Client {
    server: RdapServer,
    source: Source,
    usage: PathBuf,
    bootstrap: Option<Bootstrap>,
    /// 一覧を読んだ (読もうとした) 時刻と、読めたか
    bootstrap_at: Option<(Instant, bool, String)>,
}

impl Client {
    pub fn new(server: RdapServer, source: Source) -> Self {
        Self::with_usage(server, source, default_usage_path())
    }

    pub fn with_usage(server: RdapServer, source: Source, usage: PathBuf) -> Self {
        Self {
            server,
            source,
            usage,
            bootstrap: None,
            bootstrap_at: None,
        }
    }

    /// 回数・停止の今の様子
    pub fn status(&self) -> Result<Status, String> {
        status(&self.usage)
    }

    /// 問い合わせられるか (アドレスの種類・停止中・上限)。問い合わせず、回数も数えない
    pub fn check(&self, addr: IpAddr) -> Result<(), Skip> {
        if !is_global(addr) {
            return Err(Skip::NotGlobal);
        }
        let source = self.source;
        with_state(&self.usage, |st, now| {
            // 予約はせずに確かめる (通知済みの印は付ける)
            let r = reserve(st, now, source).map(|_| ());
            if r.is_ok() {
                st.queries.pop();
            }
            r
        })
        .map_err(Skip::Usage)?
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

    /// 調べる。回数をファイルに予約し、前の問い合わせ (他のプロセスのものも) から 2 秒たっていなければ待つ。
    /// 429 / 403 が返ったら、このマシンの問い合わせを 1 時間止める
    /// (結果はそのまま返すので、呼んだ側で `status` を見て記録・通知する)
    pub fn lookup(&mut self, addr: IpAddr) -> Result<RdapResult, Skip> {
        let addr = canonical_ip(addr);
        self.check(addr)?;
        let url = self.url(addr)?;
        let source = self.source;
        let at =
            with_state(&self.usage, |st, now| reserve(st, now, source)).map_err(Skip::Usage)??;
        let wait = at.saturating_sub(now_ms());
        if wait > 0 {
            std::thread::sleep(Duration::from_millis(wait));
        }
        let r = rdap(&url, addr);
        if r.status == 429 || r.status == 403 {
            let until = now_ms() + PAUSE.as_millis() as u64;
            let status = r.status;
            with_state(&self.usage, |st, _| st.pause = Some((until, status)))
                .map_err(Skip::Usage)?;
        }
        Ok(r)
    }
}

/// 回数・停止の今の様子 (ファイルを読むだけ。無ければ 0 件)
pub fn status(path: &Path) -> Result<Status, String> {
    let s = match std::fs::read_to_string(path) {
        Ok(s) => s,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => String::new(),
        Err(e) => return Err(format!("{}: {e}", path.display())),
    };
    let st = State::parse(&s, now_ms());
    let viewer_used = st.viewer_count();
    let oldest = |src: Option<Source>| {
        st.queries
            .iter()
            .find(|q| src.is_none_or(|s| q.1 == s))
            .map(|q| q.0 + DAY_MS)
    };
    Ok(Status {
        used: st.queries.len(),
        viewer_used,
        pause: st.pause,
        limited_until: (st.queries.len() >= DAILY_MAX)
            .then(|| oldest(None))
            .flatten(),
        viewer_limited_until: (viewer_used >= VIEWER_DAILY_MAX)
            .then(|| oldest(Some(Source::Viewer)))
            .flatten(),
    })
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

    fn temp_usage(name: &str) -> PathBuf {
        let p = std::env::temp_dir().join(format!(
            "xtrace-rdap-test-{}-{name}.txt",
            std::process::id()
        ));
        let _ = std::fs::remove_file(&p);
        p
    }

    /// 本物の RDAP に問い合わせる (ネットにつながっている時に `cargo test -p xtrace-rdap -- --ignored`)
    #[test]
    #[ignore]
    fn live_lookup() {
        let usage = temp_usage("live");
        let mut c = Client::with_usage(RdapServer::Iana, Source::Viewer, usage.clone());
        assert_eq!(c.lookup("10.0.0.1".parse().unwrap()), Err(Skip::NotGlobal));
        // 別のプロセスのつもりのもう 1 つ。間隔はファイルで共有する
        let mut other = Client::with_usage(RdapServer::Iana, Source::Service, usage.clone());
        let t0 = Instant::now();
        for (i, (a, host, org)) in [
            ("1.1.1.1", "rdap.apnic.net", "APNIC"),
            ("193.0.6.139", "rdap.db.ripe.net", "RIPE"),
            ("8.8.8.8", "rdap.arin.net", "Google"),
        ]
        .into_iter()
        .enumerate()
        {
            let c = if i == 1 { &mut other } else { &mut c };
            let r = c.lookup(a.parse().unwrap()).unwrap();
            println!("{a} {:?} {}\n{}", t0.elapsed(), r.url, r.summary());
            assert_eq!(r.status, 200);
            assert!(r.url.contains(host), "{}", r.url);
            assert!(r.org.as_deref().unwrap_or("").contains(org), "{:?}", r.org);
            assert!(!r.raw.contains("vcard") && !r.raw.contains('@'));
        }
        // 3 件で少なくとも 2 秒 × 2
        assert!(t0.elapsed() >= Duration::from_millis(3900));
        let s = status(&usage).unwrap();
        assert_eq!((s.used, s.viewer_used), (3, 2));
        let _ = std::fs::remove_file(&usage);
    }

    #[test]
    fn shared_limits() {
        let usage = temp_usage("limits");
        let now = now_ms();
        // ビューアの上限ちょうどまで入れる (間隔は 2 秒ずつ)
        with_state(&usage, |st, now| {
            for i in 0..VIEWER_DAILY_MAX as u64 {
                st.queries
                    .push((now - DAY_MS / 2 + i * 2000, Source::Viewer));
            }
        })
        .unwrap();
        let v = Client::with_usage(RdapServer::Iana, Source::Viewer, usage.clone());
        let s = Client::with_usage(RdapServer::Iana, Source::Service, usage.clone());
        let a: IpAddr = "8.8.8.8".parse().unwrap();
        // ビューアは上限。最初だけ first
        match v.check(a) {
            Err(Skip::DailyLimit {
                viewer: true,
                first: true,
                max,
                ..
            }) => {
                assert_eq!(max, VIEWER_DAILY_MAX)
            }
            r => panic!("{r:?}"),
        }
        assert!(matches!(
            v.check(a),
            Err(Skip::DailyLimit { first: false, .. })
        ));
        // サービスはまだ問い合わせられる
        assert_eq!(s.check(a), Ok(()));
        // 合計の上限まで入れるとサービスも止まる
        with_state(&usage, |st, now| {
            for i in 0..(DAILY_MAX - VIEWER_DAILY_MAX) as u64 {
                st.queries.push((now - DAY_MS / 4 + i, Source::Service));
            }
            st.queries.sort_by_key(|q| q.0);
        })
        .unwrap();
        match s.check(a) {
            Err(Skip::DailyLimit {
                viewer: false,
                first: true,
                until,
                ..
            }) => {
                // 一番古いものから 24 時間後に空く
                assert!(
                    until > now + DAY_MS / 2 - 1000 && until < now + DAY_MS / 2 + 5000,
                    "{until}"
                );
            }
            r => panic!("{r:?}"),
        }
        let st = status(&usage).unwrap();
        assert_eq!((st.used, st.viewer_used), (DAILY_MAX, VIEWER_DAILY_MAX));
        assert!(st.limited_until.is_some() && st.viewer_limited_until.is_some());
        // 24 時間より古いものは数えない
        with_state(&usage, |st, now| {
            st.queries.clear();
            st.queries.push((now - DAY_MS - 1, Source::Viewer));
        })
        .unwrap();
        assert_eq!(status(&usage).unwrap().used, 0);
        // 上限から下がったら、次に当たった時にまた通知する
        assert_eq!(s.check(a), Ok(()));
        let _ = std::fs::remove_file(&usage);
    }

    /// 同時に予約しても (別々にファイルを開く = 別のプロセスと同じ) 数え漏れや同じ時刻が無い
    #[test]
    fn concurrent_reservations() {
        let usage = temp_usage("concurrent");
        let threads: Vec<_> = (0..8)
            .map(|i| {
                let usage = usage.clone();
                std::thread::spawn(move || {
                    let src = if i % 2 == 0 {
                        Source::Service
                    } else {
                        Source::Viewer
                    };
                    for _ in 0..10 {
                        with_state(&usage, |st, now| reserve(st, now, src).unwrap()).unwrap();
                    }
                })
            })
            .collect();
        for t in threads {
            t.join().unwrap();
        }
        let st = with_state(&usage, |st, _| st.queries.clone()).unwrap();
        assert_eq!(st.len(), 80);
        for w in st.windows(2) {
            assert!(w[1].0 - w[0].0 >= INTERVAL.as_millis() as u64);
        }
        let _ = std::fs::remove_file(&usage);
    }

    #[test]
    fn shared_interval_and_pause() {
        let usage = temp_usage("pause");
        // 予約は前の問い合わせ (どのプロセスのものでも) の 2 秒後
        let (a, b) = with_state(&usage, |st, now| {
            let a = reserve(st, now, Source::Service).unwrap();
            let b = reserve(st, now, Source::Viewer).unwrap();
            (a, b)
        })
        .unwrap();
        assert_eq!(b - a, INTERVAL.as_millis() as u64);
        // 停止中は誰も問い合わせない
        with_state(&usage, |st, now| st.pause = Some((now + 60_000, 429))).unwrap();
        let c = Client::with_usage(RdapServer::Iana, Source::Viewer, usage.clone());
        assert!(matches!(
            c.check("8.8.8.8".parse().unwrap()),
            Err(Skip::Paused { status: 429, .. })
        ));
        assert_eq!(status(&usage).unwrap().pause.map(|p| p.1), Some(429));
        // 期限が過ぎた停止は消える
        with_state(&usage, |st, now| st.pause = Some((now - 1, 429))).unwrap();
        assert_eq!(status(&usage).unwrap().pause, None);
        let _ = std::fs::remove_file(&usage);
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
