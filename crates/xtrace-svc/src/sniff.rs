//! 通信の最初の送信データから接続先の名前を取る。
//! TLS は ClientHello の SNI (server_name 拡張)、HTTP はリクエストの Host ヘッダ。

/// 最初の送信データ (ストリームの先頭) から名前を取る
pub fn server_name(data: &[u8]) -> Option<String> {
    tls_sni(data).or_else(|| http_host(data))
}

fn u16_at(d: &[u8], i: usize) -> Option<usize> {
    Some(u16::from_be_bytes([*d.get(i)?, *d.get(i + 1)?]) as usize)
}

/// TLS の ClientHello から SNI を取る
pub fn tls_sni(d: &[u8]) -> Option<String> {
    // レコード: type 22 (handshake), version, length
    if *d.first()? != 22 || *d.get(1)? != 3 {
        return None;
    }
    let rec_len = u16_at(d, 3)?;
    let hs = d.get(5..(5 + rec_len).min(d.len()))?;
    // ハンドシェイク: type 1 (ClientHello), length (3 バイト)
    if *hs.first()? != 1 {
        return None;
    }
    // client_version (2) + random (32)
    let mut i = 4 + 2 + 32;
    let sid = *hs.get(i)? as usize;
    i += 1 + sid;
    let suites = u16_at(hs, i)?;
    i += 2 + suites;
    let comp = *hs.get(i)? as usize;
    i += 1 + comp;
    let ext_total = u16_at(hs, i)?;
    i += 2;
    let end = (i + ext_total).min(hs.len());
    while i + 4 <= end {
        let typ = u16_at(hs, i)?;
        let len = u16_at(hs, i + 2)?;
        let body = hs.get(i + 4..i + 4 + len)?;
        if typ == 0 {
            // server_name_list: length (2), [type (1) = 0 host_name, length (2), name]
            let mut j = 2;
            while j + 3 <= body.len() {
                let kind = body[j];
                let n = u16_at(body, j + 1)?;
                let name = body.get(j + 3..j + 3 + n)?;
                if kind == 0 {
                    return std::str::from_utf8(name).ok().map(str::to_owned);
                }
                j += 3 + n;
            }
            return None;
        }
        i += 4 + len;
    }
    None
}

const METHODS: &[&str] = &[
    "GET ", "POST ", "PUT ", "HEAD ", "DELETE ", "OPTIONS ", "PATCH ", "CONNECT ",
];

/// HTTP/1.x のリクエストから Host ヘッダを取る
pub fn http_host(d: &[u8]) -> Option<String> {
    let head = &d[..d.len().min(8192)];
    if !METHODS.iter().any(|m| head.starts_with(m.as_bytes())) {
        return None;
    }
    let text = String::from_utf8_lossy(head);
    let headers = text.split("\r\n\r\n").next()?;
    headers.split("\r\n").skip(1).find_map(|line| {
        let (k, v) = line.split_once(':')?;
        k.trim()
            .eq_ignore_ascii_case("host")
            .then(|| v.trim().to_owned())
            .filter(|v| !v.is_empty())
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 最小の ClientHello (SNI だけ)
    fn client_hello(name: &str) -> Vec<u8> {
        let mut sni = vec![0u8]; // host_name
        sni.extend((name.len() as u16).to_be_bytes());
        sni.extend(name.as_bytes());
        let mut list = (sni.len() as u16).to_be_bytes().to_vec();
        list.extend(sni);
        let mut ext = vec![0, 0]; // server_name
        ext.extend((list.len() as u16).to_be_bytes());
        ext.extend(list);
        let mut ch = vec![3, 3];
        ch.extend([0u8; 32]);
        ch.push(0); // session id
        ch.extend([0, 2, 0x13, 0x01]); // cipher suites
        ch.extend([1, 0]); // compression
        ch.extend((ext.len() as u16).to_be_bytes());
        ch.extend(ext);
        let mut hs = vec![1, 0];
        hs.extend((ch.len() as u16).to_be_bytes());
        hs.extend(ch);
        let mut rec = vec![22, 3, 1];
        rec.extend((hs.len() as u16).to_be_bytes());
        rec.extend(hs);
        rec
    }

    #[test]
    fn finds_sni_and_host() {
        assert_eq!(
            server_name(&client_hello("www.example.com")).as_deref(),
            Some("www.example.com")
        );
        assert_eq!(
            server_name(b"GET / HTTP/1.1\r\nUser-Agent: x\r\nhost: neverssl.com\r\n\r\n")
                .as_deref(),
            Some("neverssl.com")
        );
        assert_eq!(server_name(b"SSH-2.0-OpenSSH_9.5\r\n"), None);
        assert_eq!(server_name(&client_hello("a.example")[..20]), None);
    }
}
