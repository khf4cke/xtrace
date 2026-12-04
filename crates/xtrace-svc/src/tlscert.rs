//! サーバーから届いた TLS のハンドシェイク (ServerHello と Certificate) を読み、証明書の中身 (X.509) を取り出す。
//! TLS 1.3 は ServerHello より後が暗号化されるので、証明書は TLS 1.2 以前だけ読める。

/// サーバー側のハンドシェイクを読んだ結果
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ServerHandshake {
    /// 0x0303 TLS 1.2 / 0x0304 TLS 1.3 など (1.3 は supported_versions 拡張から)
    pub version: u16,
    pub cipher: u16,
    /// 証明書 (DER)。サーバーの証明書が先頭
    pub certs: Vec<Vec<u8>>,
}

/// 読んだ所まででの状態
#[derive(Debug, PartialEq, Eq)]
pub enum Progress {
    /// まだ足りない
    NeedMore,
    /// 読み終えた (証明書が無いこともある)
    Done(ServerHandshake),
    /// TLS ではない
    NotTls,
}

/// 受信ストリームの先頭 `d` からサーバーのハンドシェイクを読む
pub fn read_server(d: &[u8]) -> Progress {
    if d.is_empty() {
        return Progress::NeedMore;
    }
    if d[0] != 22 || d.get(1).is_some_and(|v| *v != 3) {
        return Progress::NotTls;
    }
    // ハンドシェイクのレコードをつなげる
    let mut hs = Vec::new();
    let mut pos = 0;
    let mut other_record = false;
    while pos + 5 <= d.len() {
        let typ = d[pos];
        let len = u16::from_be_bytes([d[pos + 3], d[pos + 4]]) as usize;
        if typ != 22 {
            other_record = true;
            break;
        }
        let Some(body) = d.get(pos + 5..pos + 5 + len) else {
            break;
        };
        hs.extend_from_slice(body);
        pos += 5 + len;
    }
    let mut out = ServerHandshake::default();
    let mut i = 0;
    while i + 4 <= hs.len() {
        let typ = hs[i];
        let len = u32::from_be_bytes([0, hs[i + 1], hs[i + 2], hs[i + 3]]) as usize;
        let Some(body) = hs.get(i + 4..i + 4 + len) else {
            break;
        };
        match typ {
            2 => {
                let Some((v, c)) = server_hello(body) else {
                    return Progress::NotTls;
                };
                out.version = v;
                out.cipher = c;
                if v >= 0x0304 {
                    return Progress::Done(out);
                }
            }
            11 => {
                out.certs = certificate_list(body);
            }
            // ServerHelloDone / ServerKeyExchange の後は証明書が来ない
            14 => return Progress::Done(out),
            _ => {}
        }
        if !out.certs.is_empty() {
            return Progress::Done(out);
        }
        i += 4 + len;
    }
    if other_record {
        // ChangeCipherSpec などが来た (再開したセッションで証明書が無い)
        return if out.version != 0 {
            Progress::Done(out)
        } else {
            Progress::NotTls
        };
    }
    Progress::NeedMore
}

/// ServerHello から (バージョン, 暗号スイート)
fn server_hello(b: &[u8]) -> Option<(u16, u16)> {
    let mut version = u16::from_be_bytes([*b.first()?, *b.get(1)?]);
    let mut i = 2 + 32;
    let sid = *b.get(i)? as usize;
    i += 1 + sid;
    let cipher = u16::from_be_bytes([*b.get(i)?, *b.get(i + 1)?]);
    i += 3; // cipher + compression
    if let Some(ext) = b.get(i..i + 2) {
        let total = u16::from_be_bytes([ext[0], ext[1]]) as usize;
        let mut j = i + 2;
        let end = (j + total).min(b.len());
        while j + 4 <= end {
            let typ = u16::from_be_bytes([b[j], b[j + 1]]);
            let len = u16::from_be_bytes([b[j + 2], b[j + 3]]) as usize;
            if typ == 43 && len == 2 {
                version = u16::from_be_bytes([*b.get(j + 4)?, *b.get(j + 5)?]);
            }
            j += 4 + len;
        }
    }
    Some((version, cipher))
}

fn certificate_list(b: &[u8]) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    if b.len() < 3 {
        return out;
    }
    let total = u32::from_be_bytes([0, b[0], b[1], b[2]]) as usize;
    let mut i = 3;
    let end = (3 + total).min(b.len());
    while i + 3 <= end && out.len() < 10 {
        let len = u32::from_be_bytes([0, b[i], b[i + 1], b[i + 2]]) as usize;
        let Some(c) = b.get(i + 3..i + 3 + len) else {
            break;
        };
        out.push(c.to_vec());
        i += 3 + len;
    }
    out
}

/// 証明書から読んだもの
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CertInfo {
    pub subject: String,
    pub issuer: String,
    /// シリアル番号 (16 進)
    pub serial: String,
    /// `2025-01-02T03:04:05Z`
    pub not_before: String,
    pub not_after: String,
    /// subjectAltName の DNS 名と IP (カンマ区切り)
    pub san: String,
}

/// DER の 1 要素: (タグ, 中身, 次の位置)
fn tlv(d: &[u8], pos: usize) -> Option<(u8, &[u8], usize)> {
    let tag = *d.get(pos)?;
    let first = *d.get(pos + 1)? as usize;
    let (len, hdr) = if first < 0x80 {
        (first, 2)
    } else {
        let n = first & 0x7f;
        if n == 0 || n > 4 {
            return None;
        }
        let mut l = 0usize;
        for k in 0..n {
            l = (l << 8) | *d.get(pos + 2 + k)? as usize;
        }
        (l, 2 + n)
    };
    let body = d.get(pos + hdr..pos + hdr + len)?;
    Some((tag, body, pos + hdr + len))
}

/// SEQUENCE などの中身を要素に分ける
fn children(d: &[u8]) -> Vec<(u8, &[u8])> {
    let mut out = Vec::new();
    let mut pos = 0;
    while pos < d.len() {
        let Some((t, b, next)) = tlv(d, pos) else {
            break;
        };
        out.push((t, b));
        pos = next;
    }
    out
}

fn oid_string(b: &[u8]) -> String {
    let Some(&first) = b.first() else {
        return String::new();
    };
    let mut parts = vec![(first / 40) as u64, (first % 40) as u64];
    let mut v = 0u64;
    for &x in &b[1..] {
        v = (v << 7) | (x & 0x7f) as u64;
        if x & 0x80 == 0 {
            parts.push(v);
            v = 0;
        }
    }
    parts
        .iter()
        .map(u64::to_string)
        .collect::<Vec<_>>()
        .join(".")
}

fn string_value(tag: u8, b: &[u8]) -> String {
    match tag {
        // BMPString (UTF-16BE)
        0x1e => {
            let u: Vec<u16> = b
                .chunks(2)
                .filter(|c| c.len() == 2)
                .map(|c| u16::from_be_bytes([c[0], c[1]]))
                .collect();
            String::from_utf16_lossy(&u)
        }
        _ => String::from_utf8_lossy(b).into_owned(),
    }
}

/// Name (RDNSequence) を `CN=example.com, O=..., C=US` にする
fn name(d: &[u8]) -> String {
    let mut parts = Vec::new();
    for (_, set) in children(d) {
        for (_, atv) in children(set) {
            let c = children(atv);
            let (Some((_, oid)), Some((vt, val))) = (c.first(), c.get(1)) else {
                continue;
            };
            let key = match oid_string(oid).as_str() {
                "2.5.4.3" => "CN".to_string(),
                "2.5.4.6" => "C".into(),
                "2.5.4.7" => "L".into(),
                "2.5.4.8" => "ST".into(),
                "2.5.4.10" => "O".into(),
                "2.5.4.11" => "OU".into(),
                "2.5.4.5" => "serialNumber".into(),
                "1.2.840.113549.1.9.1" => "emailAddress".into(),
                o => o.to_string(),
            };
            parts.push(format!("{key}={}", string_value(*vt, val)));
        }
    }
    parts.join(", ")
}

fn time(tag: u8, b: &[u8]) -> String {
    let s = String::from_utf8_lossy(b);
    let s = s.trim_end_matches('Z');
    let full = match tag {
        // UTCTime: YYMMDDHHMMSS
        0x17 if s.len() >= 12 => {
            let yy: u32 = s[..2].parse().unwrap_or(0);
            format!("{}{}", if yy >= 50 { 19 } else { 20 }, s)
        }
        _ => s.to_string(),
    };
    if full.len() >= 14 {
        format!(
            "{}-{}-{}T{}:{}:{}Z",
            &full[..4],
            &full[4..6],
            &full[6..8],
            &full[8..10],
            &full[10..12],
            &full[12..14]
        )
    } else {
        full
    }
}

fn san(ext_value: &[u8]) -> Vec<String> {
    let mut out = Vec::new();
    let Some((_, seq, _)) = tlv(ext_value, 0) else {
        return out;
    };
    for (t, b) in children(seq) {
        match t {
            0x82 => out.push(String::from_utf8_lossy(b).into_owned()),
            0x87 if b.len() == 4 => {
                out.push(std::net::Ipv4Addr::new(b[0], b[1], b[2], b[3]).to_string())
            }
            0x87 if b.len() == 16 => {
                let a: [u8; 16] = b.try_into().unwrap_or([0; 16]);
                out.push(std::net::Ipv6Addr::from(a).to_string());
            }
            _ => {}
        }
    }
    out
}

/// 証明書 (DER) を読む
pub fn parse_cert(der: &[u8]) -> Option<CertInfo> {
    let (_, cert, _) = tlv(der, 0)?;
    let (_, tbs, _) = tlv(cert, 0)?;
    let f = children(tbs);
    // version [0] があれば 1 つずれる
    let base = usize::from(f.first()?.0 == 0xa0);
    let serial = f.get(base)?.1;
    let issuer = name(f.get(base + 2)?.1);
    let validity = children(f.get(base + 3)?.1);
    let subject = name(f.get(base + 4)?.1);
    let mut info = CertInfo {
        subject,
        issuer,
        serial: serial.iter().map(|b| format!("{b:02x}")).collect(),
        not_before: validity
            .first()
            .map(|(t, b)| time(*t, b))
            .unwrap_or_default(),
        not_after: validity
            .get(1)
            .map(|(t, b)| time(*t, b))
            .unwrap_or_default(),
        san: String::new(),
    };
    if let Some((_, exts)) = f.iter().find(|(t, _)| *t == 0xa3) {
        let (_, list, _) = tlv(exts, 0)?;
        for (_, ext) in children(list) {
            let c = children(ext);
            if c.first().map(|(_, o)| oid_string(o)).as_deref() == Some("2.5.29.17")
                && let Some((_, v)) = c.last()
            {
                info.san = san(v).join(",");
            }
        }
    }
    Some(info)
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

#[cfg(test)]
mod tests {
    use super::*;

    fn der(tag: u8, body: &[u8]) -> Vec<u8> {
        let mut v = vec![tag];
        if body.len() < 0x80 {
            v.push(body.len() as u8);
        } else {
            v.push(0x82);
            v.extend((body.len() as u16).to_be_bytes());
        }
        v.extend(body);
        v
    }

    fn rdn(oid: &[u8], value: &str) -> Vec<u8> {
        der(
            0x31,
            &der(
                0x30,
                &[der(0x06, oid), der(0x0c, value.as_bytes())].concat(),
            ),
        )
    }

    /// 署名の無い最低限の証明書
    fn test_cert() -> Vec<u8> {
        let issuer = der(
            0x30,
            &[rdn(&[0x55, 4, 6], "US"), rdn(&[0x55, 4, 10], "Test CA")].concat(),
        );
        let subject = der(0x30, &rdn(&[0x55, 4, 3], "www.example.com"));
        let validity = der(
            0x30,
            &[der(0x17, b"250102030405Z"), der(0x18, b"20260102030405Z")].concat(),
        );
        let san_names = der(
            0x30,
            &[
                der(0x82, b"www.example.com"),
                der(0x87, &[93, 184, 215, 14]),
            ]
            .concat(),
        );
        let ext = der(
            0x30,
            &[der(0x06, &[0x55, 29, 17]), der(0x04, &san_names)].concat(),
        );
        let exts = der(0xa3, &der(0x30, &ext));
        let tbs = der(
            0x30,
            &[
                der(0xa0, &der(0x02, &[2])),
                der(0x02, &[0x01, 0xab]),
                der(0x30, &der(0x06, &[0x2a, 0x86, 0x48])),
                issuer,
                validity,
                subject,
                der(0x30, &[]),
                exts,
            ]
            .concat(),
        );
        der(0x30, &[tbs, der(0x30, &[]), der(0x03, &[0])].concat())
    }

    #[test]
    fn reads_certificate() {
        let c = parse_cert(&test_cert()).unwrap();
        assert_eq!(c.subject, "CN=www.example.com");
        assert_eq!(c.issuer, "C=US, O=Test CA");
        assert_eq!(c.serial, "01ab");
        assert_eq!(c.not_before, "2025-01-02T03:04:05Z");
        assert_eq!(c.not_after, "2026-01-02T03:04:05Z");
        assert_eq!(c.san, "www.example.com,93.184.215.14");
    }

    fn record(typ: u8, body: &[u8]) -> Vec<u8> {
        let mut r = vec![typ, 3, 3];
        r.extend((body.len() as u16).to_be_bytes());
        r.extend(body);
        r
    }

    fn handshake(typ: u8, body: &[u8]) -> Vec<u8> {
        let mut h = vec![typ];
        h.extend(&(body.len() as u32).to_be_bytes()[1..]);
        h.extend(body);
        h
    }

    fn server_hello(ext: &[u8]) -> Vec<u8> {
        let mut b = vec![3, 3];
        b.extend([0; 32]);
        b.push(0);
        b.extend([0xc0, 0x2f, 0]);
        b.extend((ext.len() as u16).to_be_bytes());
        b.extend(ext);
        handshake(2, &b)
    }

    #[test]
    fn reads_tls12_chain_across_records() {
        let cert = test_cert();
        let mut list = (cert.len() as u32).to_be_bytes()[1..].to_vec();
        list.extend(&cert);
        let mut body = ((list.len()) as u32).to_be_bytes()[1..].to_vec();
        body.extend(&list);
        let hs = [server_hello(&[]), handshake(11, &body)].concat();
        // 2 つのレコードに分ける
        let (a, b) = hs.split_at(50);
        let stream = [record(22, a), record(22, b)].concat();
        assert_eq!(read_server(&stream[..60]), Progress::NeedMore);
        let Progress::Done(h) = read_server(&stream) else {
            panic!("not done")
        };
        assert_eq!((h.version, h.cipher, h.certs.len()), (0x0303, 0xc02f, 1));
        assert_eq!(h.certs[0], cert);
    }

    #[test]
    fn tls13_has_no_certificate() {
        let sh = server_hello(&[0, 43, 0, 2, 3, 4]);
        let Progress::Done(h) = read_server(&record(22, &sh)) else {
            panic!("not done")
        };
        assert_eq!((h.version, h.certs.len()), (0x0304, 0));
        assert_eq!(read_server(b"HTTP/1.1 200 OK"), Progress::NotTls);
    }
}
