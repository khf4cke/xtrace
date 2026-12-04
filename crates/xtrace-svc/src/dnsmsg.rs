//! DNS のメッセージ (RFC 1035) を読む・問い合わせを作る。dig の ANSWER / AUTHORITY / ADDITIONAL に当たるものを取り出す。

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// 応答の 1 レコード
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Record {
    /// 1 ANSWER / 2 AUTHORITY / 3 ADDITIONAL
    pub section: u8,
    pub name: String,
    pub rtype: u16,
    pub class: u16,
    pub ttl: u32,
    /// dig と同じような書き方の RDATA
    pub data: String,
}

#[derive(Clone, Debug)]
pub struct Message {
    /// ヘッダの 2 バイト目 (QR, opcode, AA, TC, RD, RA, AD, CD, rcode)
    pub flags: u16,
    /// rcode (0 NOERROR / 2 SERVFAIL / 3 NXDOMAIN など)
    pub rcode: u8,
    pub qname: String,
    pub qtype: u16,
    pub records: Vec<Record>,
}

impl Message {
    pub fn is_response(&self) -> bool {
        self.flags & 0x8000 != 0
    }
}

fn u16_at(d: &[u8], i: usize) -> Option<u16> {
    Some(u16::from_be_bytes([*d.get(i)?, *d.get(i + 1)?]))
}

fn u32_at(d: &[u8], i: usize) -> Option<u32> {
    Some(u32::from_be_bytes(d.get(i..i + 4)?.try_into().ok()?))
}

/// `pos` から名前を読む (圧縮ポインタに対応)。名前と、名前の後ろの位置を返す
fn read_name(msg: &[u8], mut pos: usize) -> Option<(String, usize)> {
    let mut labels: Vec<String> = Vec::new();
    let mut end = None;
    for _ in 0..128 {
        let len = *msg.get(pos)? as usize;
        match len & 0xc0 {
            0xc0 => {
                let target = ((len & 0x3f) << 8) | *msg.get(pos + 1)? as usize;
                end.get_or_insert(pos + 2);
                if target >= pos {
                    return None;
                }
                pos = target;
            }
            0 => {
                if len == 0 {
                    let name = if labels.is_empty() {
                        ".".to_string()
                    } else {
                        labels.join(".")
                    };
                    return Some((name, end.unwrap_or(pos + 1)));
                }
                let label = msg.get(pos + 1..pos + 1 + len)?;
                labels.push(escape_label(label));
                pos += 1 + len;
            }
            _ => return None,
        }
    }
    None
}

fn escape_label(l: &[u8]) -> String {
    let mut s = String::with_capacity(l.len());
    for &b in l {
        match b {
            b'.' | b'\\' => {
                s.push('\\');
                s.push(b as char);
            }
            0x21..=0x7e => s.push(b as char),
            _ => s.push_str(&format!("\\{b:03}")),
        }
    }
    s
}

/// DNS のメッセージを読む。壊れていれば None
pub fn parse(msg: &[u8]) -> Option<Message> {
    u16_at(msg, 0)?;
    let flags = u16_at(msg, 2)?;
    let qd = u16_at(msg, 4)? as usize;
    let counts = [u16_at(msg, 6)?, u16_at(msg, 8)?, u16_at(msg, 10)?];
    let mut pos = 12;
    let (mut qname, mut qtype) = (String::new(), 0);
    for i in 0..qd.min(4) {
        let (name, p) = read_name(msg, pos)?;
        if i == 0 {
            qname = name;
            qtype = u16_at(msg, p)?;
        }
        pos = p + 4;
    }
    let mut records = Vec::new();
    let mut rcode = (flags & 0x0f) as u8;
    for (section, &n) in counts.iter().enumerate() {
        for _ in 0..n.min(512) {
            let (name, p) = read_name(msg, pos)?;
            let rtype = u16_at(msg, p)?;
            let class = u16_at(msg, p + 2)?;
            let ttl = u32_at(msg, p + 4)?;
            let rdlen = u16_at(msg, p + 8)? as usize;
            let start = p + 10;
            let rdata = msg.get(start..start + rdlen)?;
            if rtype == 41 {
                // EDNS の OPT: TTL の上位 8 ビットが拡張 rcode
                rcode = (((ttl >> 24) as u16) << 4 | (flags & 0x0f)).min(255) as u8;
            }
            let data = render(msg, start, rdata, rtype, class, ttl);
            records.push(Record {
                section: section as u8 + 1,
                name,
                rtype,
                class,
                ttl: if rtype == 41 { 0 } else { ttl },
                data,
            });
            pos = start + rdlen;
        }
    }
    Some(Message {
        flags,
        rcode,
        qname,
        qtype,
        records,
    })
}

fn hex(d: &[u8]) -> String {
    d.iter().map(|b| format!("{b:02x}")).collect()
}

fn quoted(d: &[u8]) -> String {
    let mut s = String::from("\"");
    for &b in d {
        match b {
            b'"' | b'\\' => {
                s.push('\\');
                s.push(b as char);
            }
            0x20..=0x7e => s.push(b as char),
            _ => s.push_str(&format!("\\{b:03}")),
        }
    }
    s.push('"');
    s
}

/// 文字列の並び (TXT, CAA の値など)
fn strings(d: &[u8]) -> Option<String> {
    let mut out = Vec::new();
    let mut i = 0;
    while i < d.len() {
        let n = d[i] as usize;
        out.push(quoted(d.get(i + 1..i + 1 + n)?));
        i += 1 + n;
    }
    Some(out.join(" "))
}

/// RDATA を dig と同じような文字列にする。読めなければ RFC 3597 の `\# 長さ 16進`
fn render(msg: &[u8], start: usize, rd: &[u8], rtype: u16, class: u16, ttl: u32) -> String {
    let name_at = |p: usize| read_name(msg, p).map(|(n, _)| n);
    let r = match rtype {
        1 if rd.len() == 4 => Some(Ipv4Addr::new(rd[0], rd[1], rd[2], rd[3]).to_string()),
        28 if rd.len() == 16 => {
            let a: [u8; 16] = rd.try_into().unwrap_or([0; 16]);
            Some(Ipv6Addr::from(a).to_string())
        }
        // NS, CNAME, PTR, DNAME
        2 | 5 | 12 | 39 => name_at(start),
        15 => u16_at(rd, 0).and_then(|p| Some(format!("{p} {}", name_at(start + 2)?))),
        16 => strings(rd),
        6 => (|| {
            let (mname, p) = read_name(msg, start)?;
            let (rname, p) = read_name(msg, p)?;
            let v: Vec<String> = (0..5)
                .map(|i| u32_at(msg, p + 4 * i).map(|x| x.to_string()))
                .collect::<Option<_>>()?;
            Some(format!("{mname} {rname} {}", v.join(" ")))
        })(),
        33 => (|| {
            Some(format!(
                "{} {} {} {}",
                u16_at(rd, 0)?,
                u16_at(rd, 2)?,
                u16_at(rd, 4)?,
                name_at(start + 6)?
            ))
        })(),
        257 => (|| {
            let tl = *rd.get(1)? as usize;
            let tag = std::str::from_utf8(rd.get(2..2 + tl)?).ok()?;
            Some(format!("{} {tag} {}", rd[0], quoted(&rd[2 + tl..])))
        })(),
        64 | 65 => svcb(msg, start, rd),
        41 => Some(format!(
            "udp={} version={} do={}",
            class,
            (ttl >> 16) & 0xff,
            (ttl >> 15) & 1
        )),
        _ => None,
    };
    r.unwrap_or_else(|| format!("\\# {} {}", rd.len(), hex(rd)))
}

/// SVCB / HTTPS: 優先度 名前 key=value ...
fn svcb(msg: &[u8], start: usize, rd: &[u8]) -> Option<String> {
    let prio = u16_at(rd, 0)?;
    let (target, p) = read_name(msg, start + 2)?;
    let mut s = format!("{prio} {target}");
    let mut i = p - start;
    while i + 4 <= rd.len() {
        let key = u16_at(rd, i)?;
        let len = u16_at(rd, i + 2)? as usize;
        let v = rd.get(i + 4..i + 4 + len)?;
        let text = match key {
            1 => {
                let mut ids = Vec::new();
                let mut j = 0;
                while j < v.len() {
                    let n = v[j] as usize;
                    ids.push(String::from_utf8_lossy(v.get(j + 1..j + 1 + n)?).into_owned());
                    j += 1 + n;
                }
                format!("alpn={}", ids.join(","))
            }
            2 => "no-default-alpn".into(),
            3 => format!("port={}", u16_at(v, 0)?),
            4 => format!(
                "ipv4hint={}",
                v.chunks(4)
                    .filter(|c| c.len() == 4)
                    .map(|c| Ipv4Addr::new(c[0], c[1], c[2], c[3]).to_string())
                    .collect::<Vec<_>>()
                    .join(",")
            ),
            6 => format!(
                "ipv6hint={}",
                v.chunks(16)
                    .filter_map(|c| <[u8; 16]>::try_from(c).ok())
                    .map(|c| Ipv6Addr::from(c).to_string())
                    .collect::<Vec<_>>()
                    .join(",")
            ),
            5 => format!("ech={}", hex(v)),
            _ => format!("key{key}={}", hex(v)),
        };
        s.push(' ');
        s.push_str(&text);
        i += 4 + len;
    }
    Some(s)
}

/// 問い合わせのメッセージを作る (RD=1、EDNS0 の UDP 1232 バイト)
pub fn build_query(id: u16, name: &str, qtype: u16) -> Vec<u8> {
    let mut m = Vec::with_capacity(64);
    m.extend(id.to_be_bytes());
    m.extend(0x0100u16.to_be_bytes()); // RD
    m.extend([0, 1, 0, 0, 0, 0, 0, 1]);
    for label in name
        .trim_end_matches('.')
        .split('.')
        .filter(|l| !l.is_empty())
    {
        let l = &label.as_bytes()[..label.len().min(63)];
        m.push(l.len() as u8);
        m.extend(l);
    }
    m.push(0);
    m.extend(qtype.to_be_bytes());
    m.extend(1u16.to_be_bytes());
    // OPT
    m.push(0);
    m.extend(41u16.to_be_bytes());
    m.extend(1232u16.to_be_bytes());
    m.extend([0, 0, 0, 0, 0, 0]);
    m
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

#[cfg(test)]
mod tests {
    use super::*;

    /// 問い合わせに答えを足した応答を作る
    fn response(query: &[u8], answers: &[(&str, u16, u32, Vec<u8>)], authority: usize) -> Vec<u8> {
        // OPT を除いた問い合わせ部分
        let qend = query.len() - 11;
        let mut m = query[..qend].to_vec();
        m[2] = 0x81;
        m[3] = 0x80;
        m[6..8].copy_from_slice(&((answers.len() - authority) as u16).to_be_bytes());
        m[8..10].copy_from_slice(&(authority as u16).to_be_bytes());
        m[10..12].copy_from_slice(&0u16.to_be_bytes());
        for (name, t, ttl, rd) in answers {
            if name.is_empty() {
                m.extend([0xc0, 12]);
            } else {
                for l in name.split('.') {
                    m.push(l.len() as u8);
                    m.extend(l.as_bytes());
                }
                m.push(0);
            }
            m.extend(t.to_be_bytes());
            m.extend(1u16.to_be_bytes());
            m.extend(ttl.to_be_bytes());
            m.extend((rd.len() as u16).to_be_bytes());
            m.extend(rd);
        }
        m
    }

    #[test]
    fn parses_answers_and_compression() {
        let q = build_query(0x1234, "www.example.com", 1);
        let p = parse(&q).unwrap();
        assert_eq!(
            (p.qname.as_str(), p.qtype, p.is_response()),
            ("www.example.com", 1, false)
        );
        // CNAME (圧縮ポインタで www.example.com の example.com を指す) → A
        let cname = vec![3, b'c', b'd', b'n', 0xc0, 16];
        let r = response(
            &q,
            &[
                ("", 5, 300, cname),
                ("cdn.example.com", 1, 60, vec![93, 184, 215, 14]),
                (
                    "example.com",
                    6,
                    3600,
                    [
                        vec![2, b'n', b's', 0xc0, 16, 0],
                        [1u32, 2, 3, 4, 5]
                            .iter()
                            .flat_map(|v| v.to_be_bytes())
                            .collect(),
                    ]
                    .concat(),
                ),
            ],
            1,
        );
        let m = parse(&r).unwrap();
        assert!(m.is_response());
        assert_eq!(m.rcode, 0);
        assert_eq!(m.records.len(), 3);
        assert_eq!(m.records[0].name, "www.example.com");
        assert_eq!(m.records[0].data, "cdn.example.com");
        assert_eq!(
            (m.records[1].ttl, m.records[1].data.as_str()),
            (60, "93.184.215.14")
        );
        assert_eq!(m.records[2].section, 2);
        assert_eq!(m.records[2].data, "ns.example.com . 1 2 3 4 5");
    }

    #[test]
    fn renders_other_types() {
        let q = build_query(1, "example.com", 16);
        let r = response(
            &q,
            &[
                ("", 16, 1, vec![2, b'h', b'i', 3, b'a', b'"', b'b']),
                ("", 15, 1, vec![0, 10, 0xc0, 12]),
                (
                    "",
                    28,
                    1,
                    "2001:db8::1".parse::<Ipv6Addr>().unwrap().octets().to_vec(),
                ),
                (
                    "",
                    65,
                    1,
                    vec![0, 1, 0, 0, 1, 0, 3, 2, b'h', b'2', 0, 3, 0, 2, 1, 187],
                ),
                ("", 99, 1, vec![0xab]),
            ],
            0,
        );
        let d: Vec<String> = parse(&r)
            .unwrap()
            .records
            .into_iter()
            .map(|r| r.data)
            .collect();
        assert_eq!(
            d,
            vec![
                "\"hi\" \"a\\\"b\"",
                "10 example.com",
                "2001:db8::1",
                "1 . alpn=h2 port=443",
                "\\# 1 ab"
            ]
        );
    }

    #[test]
    fn rejects_loops_and_names_ptr() {
        // 自分を指す圧縮ポインタ
        let mut m = vec![0, 1, 0x81, 0x80, 0, 1, 0, 0, 0, 0, 0, 0];
        m.extend([0xc0, 12, 0, 1, 0, 1]);
        assert!(parse(&m).is_none());
        assert_eq!(ptr_name("1.2.3.4".parse().unwrap()), "4.3.2.1.in-addr.arpa");
        assert!(ptr_name("2001:db8::1".parse().unwrap()).starts_with("1.0.0.0."));
        assert!(ptr_name("2001:db8::1".parse().unwrap()).ends_with(".8.b.d.0.1.0.0.2.ip6.arpa"));
    }
}
