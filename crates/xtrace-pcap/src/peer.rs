//! 通信の相手 (IP アドレスか名前) について network.db に分かっていることを dig のような文章にする。
//! xtrace-svc の `--show-peer` とビューアの「通信」タブで同じものを使う。

use std::{fmt::Write as _, net::IpAddr};

use rusqlite::Connection;

/// `report` の結果
pub struct Report {
    /// dig のような文
    pub text: String,
    /// 相手のアドレス (IP アドレスで聞かれたらそれ、名前なら DNS の答え)
    pub addrs: Vec<String>,
}

/// 相手について分かっていることを dig のように並べる。`time` は FILETIME を表示用の文字列にする
pub fn report(
    conn: &Connection,
    target: &str,
    time: &dyn Fn(i64) -> String,
) -> rusqlite::Result<Report> {
    let mut out = String::new();
    macro_rules! p {
        () => {
            out.push('\n')
        };
        ($($a:tt)*) => {{
            let _ = writeln!(out, $($a)*);
        }};
    }
    let target = target.trim_end_matches('.').to_ascii_lowercase();
    let ip: Option<IpAddr> = target.parse().ok();
    let strings = |sql: &str, p: &str| -> rusqlite::Result<Vec<String>> {
        conn.prepare(sql)?.query_map([p], |r| r.get(0))?.collect()
    };
    // 名前: 指定された名前、または IP アドレスを答えに持つ問い合わせと、そのアドレスとの通信に付いた名前
    let mut names: Vec<String> = Vec::new();
    let mut addrs: Vec<String> = Vec::new();
    if let Some(ip) = ip {
        let a = ip.to_string();
        addrs.push(a.clone());
        for n in strings(
            "SELECT DISTINCT m.qname FROM dns_records r JOIN dns_messages m ON m.id = r.message_ref
             WHERE r.data = ?1 AND r.type IN (1, 28) LIMIT 20",
            &a,
        )?
        .into_iter()
        .chain(strings(
            "SELECT DISTINCT coalesce(server_name, remote_name) FROM flows
             WHERE remote_addr = ?1 AND coalesce(server_name, remote_name) IS NOT NULL LIMIT 20",
            &a,
        )?) {
            let n = n.to_ascii_lowercase();
            if !names.contains(&n) {
                names.push(n);
            }
        }
    } else {
        names.push(target.clone());
        addrs = strings(
            "SELECT DISTINCT r.data FROM dns_records r JOIN dns_messages m ON m.id = r.message_ref
             WHERE m.qname = ?1 AND r.type IN (1, 28) AND r.section = 1 LIMIT 20",
            &target,
        )?;
    }
    p!(";; peer {target}");
    p!(
        ";; names: {}",
        if names.is_empty() {
            "-".into()
        } else {
            names.join(", ")
        }
    );
    p!(
        ";; addresses: {}",
        if addrs.is_empty() {
            "-".into()
        } else {
            addrs.join(", ")
        }
    );

    // DNS: 名前ごと・型ごとに一番新しい応答
    let mut dig_names: Vec<String> = names.iter().take(5).cloned().collect();
    if let Some(ip) = ip {
        dig_names.push(ptr_name(ip));
    }
    // 名前の zone (SOA の持ち主) の NS も見る
    for n in names.iter().take(5) {
        for z in strings(
            "SELECT DISTINCT r.name FROM dns_records r JOIN dns_messages m ON m.id = r.message_ref
             WHERE m.qname = ?1 AND r.type = 6",
            n,
        )? {
            if !dig_names.contains(&z) {
                dig_names.push(z);
            }
        }
    }
    let mut latest = conn.prepare(
        "SELECT id, timestamp, source, server, qtype, rcode, flags FROM dns_messages
         WHERE id IN (SELECT max(id) FROM dns_messages WHERE qname = ?1 COLLATE NOCASE GROUP BY qtype)
         ORDER BY qtype",
    )?;
    let mut recs = conn.prepare(
        "SELECT section, name, ttl, type, data FROM dns_records WHERE message_ref = ?1 AND type != 41 ORDER BY id",
    )?;
    for n in &dig_names {
        let msgs: Vec<(i64, i64, i64, String, i64, i64, i64)> = latest
            .query_map([n], |r| {
                Ok((
                    r.get(0)?,
                    r.get(1)?,
                    r.get(2)?,
                    r.get(3)?,
                    r.get(4)?,
                    r.get(5)?,
                    r.get(6)?,
                ))
            })?
            .collect::<Result<_, _>>()?;
        for (id, ts, source, server, qtype, rcode, flags) in msgs {
            p!();
            p!(
                ";; {n} {} @{server} {} ({}) status: {} flags:{}",
                type_name(qtype as u16),
                time(ts),
                if source == 1 {
                    "captured"
                } else {
                    "xtrace lookup"
                },
                rcode_name(rcode as u8),
                [
                    (0x0400, " aa"),
                    (0x0200, " tc"),
                    (0x0100, " rd"),
                    (0x0080, " ra"),
                    (0x0020, " ad")
                ]
                .iter()
                .filter(|(b, _)| flags & b != 0)
                .map(|(_, s)| *s)
                .collect::<String>()
            );
            let rows: Vec<(i64, String, i64, i64, String)> = recs
                .query_map([id], |r| {
                    Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?))
                })?
                .collect::<Result<_, _>>()?;
            let mut section = 0;
            for (s, name, ttl, t, data) in rows {
                if s != section {
                    section = s;
                    p!(
                        ";; {} SECTION:",
                        ["", "ANSWER", "AUTHORITY", "ADDITIONAL"][s.clamp(0, 3) as usize]
                    );
                }
                p!("{name}.\t{ttl}\tIN\t{}\t{data}", type_name(t as u16));
            }
        }
    }

    // RDAP
    for a in addrs.iter().take(10) {
        let row = conn
            .query_row(
                "SELECT timestamp, status, handle, name, org, country, cidr, asn, url, substr(raw, 1, 200)
                 FROM ip_owners WHERE addr = ?1 ORDER BY id DESC LIMIT 1",
                [a],
                |r| {
                    Ok((
                        r.get::<_, i64>(0)?,
                        r.get::<_, i64>(1)?,
                        r.get::<_, Option<String>>(2)?,
                        r.get::<_, Option<String>>(3)?,
                        r.get::<_, Option<String>>(4)?,
                        r.get::<_, Option<String>>(5)?,
                        r.get::<_, Option<String>>(6)?,
                        r.get::<_, Option<String>>(7)?,
                        r.get::<_, String>(8)?,
                        r.get::<_, String>(9)?,
                    ))
                },
            )
            .ok();
        p!();
        match row {
            Some((ts, status, handle, name, org, country, cidr, asn, url, raw)) => {
                let d = |v: &Option<String>| v.clone().unwrap_or_else(|| "-".into());
                p!(";; owner of {a} (RDAP {}, HTTP {status}, {url})", time(ts));
                if status == 200 {
                    p!("org:      {}", d(&org));
                    p!("network:  {} ({})", d(&name), d(&handle));
                    p!("range:    {}", d(&cidr));
                    p!("country:  {}", d(&country));
                    p!("asn:      {}", d(&asn));
                } else {
                    p!("error:    {raw}");
                }
            }
            None => {
                p!(
                    ";; owner of {a}: not looked up (only addresses this machine talked to are looked up, at most 500 per 24 hours, one per network range; never private addresses or with --no-rdap)"
                )
            }
        }
    }

    // TLS: この相手との通信のハンドシェイクと証明書 (一番新しいもの)
    let mut flow_sql = String::from(
        "SELECT h.flow_ref, h.timestamp, h.version, h.cipher, h.cert_count, f.remote_addr, f.remote_port
         FROM tls_handshakes h JOIN flows f ON f.id = h.flow_ref WHERE ",
    );
    flow_sql += if ip.is_some() {
        "f.remote_addr = ?1"
    } else {
        "lower(coalesce(f.server_name, f.remote_name, '')) = ?1"
    };
    flow_sql += " ORDER BY h.id DESC LIMIT 1";
    let key = ip.map_or(target.clone(), |i| i.to_string());
    if let Ok((flow, ts, version, cipher, count, ra, rp)) = conn.query_row(&flow_sql, [&key], |r| {
        Ok((
            r.get::<_, i64>(0)?,
            r.get::<_, i64>(1)?,
            r.get::<_, i64>(2)?,
            r.get::<_, i64>(3)?,
            r.get::<_, i64>(4)?,
            r.get::<_, String>(5)?,
            r.get::<_, i64>(6)?,
        ))
    }) {
        p!();
        p!(
            ";; TLS with {ra}:{rp} (flow #{flow}, {}): {} {} certificates={count}",
            time(ts),
            version_name(version as u16),
            cipher_name(cipher as u16)
        );
        let mut certs = conn.prepare(
            "SELECT depth, subject, issuer, not_before, not_after, san, sha256 FROM tls_certs
             WHERE flow_ref = ?1 ORDER BY depth",
        )?;
        let rows = certs.query_map([flow], |r| {
            Ok((
                r.get::<_, i64>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, String>(3)?,
                r.get::<_, String>(4)?,
                r.get::<_, String>(5)?,
                r.get::<_, String>(6)?,
            ))
        })?;
        for c in rows {
            let (depth, subject, issuer, nb, na, san, sha) = c?;
            p!(" {depth} subject: {subject}");
            p!("   issuer:  {issuer}");
            // 証明書の時刻は UTC なので、ほかの時刻と同じく `time` で表示用 (ビューアはローカル時刻) にする
            let show = |s: &str| {
                iso_to_filetime(s)
                    .map(time)
                    // 表示用にできなければ (9999 年の終わりなど) 元の UTC のまま
                    .filter(|t| t.contains('-'))
                    .unwrap_or_else(|| s.to_owned())
            };
            p!("   valid:   {} - {}", show(&nb), show(&na));
            if !san.is_empty() {
                p!("   san:     {san}");
            }
            p!("   sha256:  {sha}");
        }
        if count == 0 {
            p!("   (TLS 1.3: the certificate is encrypted and cannot be read)");
        }
    }

    // 通信したプロセス
    let mut sql = String::from(
        "SELECT p.image_path, count(*), max(f.timestamp) FROM flows f JOIN processes p ON p.id = f.process_id WHERE ",
    );
    sql += if ip.is_some() {
        "f.remote_addr = ?1"
    } else {
        "lower(coalesce(f.server_name, f.remote_name, '')) = ?1"
    };
    sql += " GROUP BY p.image_path ORDER BY 2 DESC LIMIT 10";
    let mut stmt = conn.prepare(&sql)?;
    let rows: Vec<(Option<String>, i64, i64)> = stmt
        .query_map([&key], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?
        .collect::<Result<_, _>>()?;
    if !rows.is_empty() {
        p!();
        p!(";; processes that talked to {target}");
        for (image, n, last) in rows {
            p!(
                "{n:>6}  {}  {}",
                time(last),
                image.as_deref().unwrap_or("?")
            );
        }
    }
    Ok(Report { text: out, addrs })
}

/// 逆引きの名前 (1.2.3.4 → 4.3.2.1.in-addr.arpa)
pub fn ptr_name(ip: IpAddr) -> String {
    match ip {
        IpAddr::V4(a) => {
            let o = a.octets();
            format!("{}.{}.{}.{}.in-addr.arpa", o[3], o[2], o[1], o[0])
        }
        IpAddr::V6(a) => {
            let mut s = String::new();
            for b in a.octets().iter().rev() {
                s.push_str(&format!("{:x}.{:x}.", b & 0xf, b >> 4));
            }
            s + "ip6.arpa"
        }
    }
}

/// レコードの型の名前
pub fn type_name(t: u16) -> String {
    match t {
        1 => "A",
        2 => "NS",
        5 => "CNAME",
        6 => "SOA",
        12 => "PTR",
        15 => "MX",
        16 => "TXT",
        28 => "AAAA",
        33 => "SRV",
        39 => "DNAME",
        41 => "OPT",
        64 => "SVCB",
        65 => "HTTPS",
        257 => "CAA",
        255 => "ANY",
        _ => return format!("TYPE{t}"),
    }
    .into()
}

/// rcode の名前
pub fn rcode_name(r: u8) -> String {
    match r {
        0 => "NOERROR",
        1 => "FORMERR",
        2 => "SERVFAIL",
        3 => "NXDOMAIN",
        4 => "NOTIMP",
        5 => "REFUSED",
        _ => return format!("RCODE{r}"),
    }
    .into()
}

/// 暗号スイートの名前 (よく見るものだけ。他は 0x....)
pub fn cipher_name(c: u16) -> String {
    match c {
        0x1301 => "TLS_AES_128_GCM_SHA256",
        0x1302 => "TLS_AES_256_GCM_SHA384",
        0x1303 => "TLS_CHACHA20_POLY1305_SHA256",
        0xc02b => "ECDHE-ECDSA-AES128-GCM-SHA256",
        0xc02c => "ECDHE-ECDSA-AES256-GCM-SHA384",
        0xc02f => "ECDHE-RSA-AES128-GCM-SHA256",
        0xc030 => "ECDHE-RSA-AES256-GCM-SHA384",
        0xcca8 => "ECDHE-RSA-CHACHA20-POLY1305",
        0xcca9 => "ECDHE-ECDSA-CHACHA20-POLY1305",
        0x009c => "AES128-GCM-SHA256",
        0x009d => "AES256-GCM-SHA384",
        _ => return format!("0x{c:04x}"),
    }
    .into()
}

/// TLS のバージョンの名前
pub fn version_name(v: u16) -> String {
    match v {
        0x0301 => "TLS 1.0",
        0x0302 => "TLS 1.1",
        0x0303 => "TLS 1.2",
        0x0304 => "TLS 1.3",
        _ => return format!("0x{v:04x}"),
    }
    .into()
}

/// 証明書の有効期限 `YYYY-MM-DDTHH:MM:SSZ` (UTC) を FILETIME にする
fn iso_to_filetime(s: &str) -> Option<i64> {
    let b = s.as_bytes();
    if b.len() != 20 || b[4] != b'-' || b[7] != b'-' || b[10] != b'T' || b[19] != b'Z' {
        return None;
    }
    let n = |r: std::ops::Range<usize>| s.get(r)?.parse::<i64>().ok();
    let (y, m, d) = (n(0..4)?, n(5..7)?, n(8..10)?);
    let (hh, mm, ss) = (n(11..13)?, n(14..16)?, n(17..19)?);
    if !(1..=12).contains(&m) || !(1..=31).contains(&d) || hh > 23 || mm > 59 || ss > 60 {
        return None;
    }
    // 1970-01-01 からの日数 (グレゴリオ暦)
    let y2 = if m <= 2 { y - 1 } else { y };
    let era = y2.div_euclid(400);
    let yoe = y2 - era * 400;
    let mp = (m + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    Some((days * 86_400 + hh * 3600 + mm * 60 + ss) * 10_000_000 + 116_444_736_000_000_000)
}

#[cfg(test)]
mod tests {
    use super::iso_to_filetime;

    #[test]
    fn cert_time_to_filetime() {
        assert_eq!(iso_to_filetime("1601-01-01T00:00:00Z"), Some(0));
        assert_eq!(
            iso_to_filetime("1970-01-01T00:00:00Z"),
            Some(116_444_736_000_000_000)
        );
        // うるう年 (2000-02-29 の翌日)
        assert_eq!(
            iso_to_filetime("2000-03-01T00:00:00Z"),
            Some(951_868_800 * 10_000_000 + 116_444_736_000_000_000)
        );
        assert_eq!(
            iso_to_filetime("2025-01-02T03:04:05Z"),
            Some(1_735_787_045 * 10_000_000 + 116_444_736_000_000_000)
        );
        assert_eq!(iso_to_filetime("2025-01-02 03:04:05"), None);
        assert_eq!(iso_to_filetime("20250102030405Z"), None);
    }
}
