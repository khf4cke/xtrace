//! network.db の通信を pcapng (Wireshark で開ける形式) に書き出す。
//!
//! ドライバが取るのは TCP のストリームと UDP などのペイロードで、IP/TCP/UDP のヘッダは無い。
//! そこで 5 タプルとストリーム上の位置からヘッダを合成する (リンク層は LINKTYPE_RAW)。
//! TCP は始まりに 3 ウェイハンドシェイク、終わりに FIN を足す。シーケンス番号はストリーム上の
//! 位置そのままなので、保存の上限で切れた所は Wireshark で「前のセグメントが無い」と出る。
//! 各通信の最初のパケットにはプロセスと名前をコメント (opt_comment) で付ける。

use std::{
    collections::HashMap,
    io::{self, Write},
    net::IpAddr,
};

use rusqlite::{Connection, params_from_iter};

pub mod peer;

/// FILETIME (1601 年からの 100ns) と UNIX 時刻 (1970 年から) の差
const EPOCH_DIFF: i64 = 116_444_736_000_000_000;
/// LINKTYPE_RAW (IPv4 / IPv6 のパケットそのもの)
const LINKTYPE_RAW: u16 = 101;
/// 1 パケットに入れる TCP のデータの上限
const TCP_SEGMENT: usize = 16 * 1024;

/// 書き出す 1 通信 (network.db の net_flows の 1 行)
#[derive(Clone, Debug)]
pub struct Flow {
    pub id: i64,
    pub timestamp: i64,
    pub ended_at: Option<i64>,
    pub protocol: u8,
    /// 0 = このマシンから始めた / 1 = 相手から
    pub direction: u8,
    pub local: IpAddr,
    pub local_port: u16,
    pub remote: IpAddr,
    pub remote_port: u16,
    pub bytes_out: Option<u64>,
    pub bytes_in: Option<u64>,
    /// 最初のパケットに付けるコメント
    pub comment: String,
}

/// 通信の中身の 1 件
#[derive(Clone, Debug)]
pub struct Chunk {
    pub flow: i64,
    pub timestamp: i64,
    /// 0 = 送信 (local → remote) / 1 = 受信
    pub direction: u8,
    pub offset: u64,
    pub data: Vec<u8>,
}

#[derive(Debug, Default)]
pub struct ExportStats {
    pub flows: u64,
    pub packets: u64,
    pub bytes: u64,
    /// そのうち本物のパケット (IP 層で取ったもの) の数。残りは記録から作ったもの
    pub real_packets: u64,
    /// 本物のパケットで書いた通信の数
    pub real_flows: u64,
}

/// IP パケットの宛先などを読んだもの
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IpInfo {
    pub version: u8,
    /// トランスポートのプロトコル番号 (IPv6 は拡張ヘッダをたどった先)
    pub protocol: u8,
    pub src: IpAddr,
    pub dst: IpAddr,
    /// TCP / UDP のポート (それ以外は 0)
    pub src_port: u16,
    pub dst_port: u16,
    /// IP ヘッダとトランスポートヘッダを合わせた長さ (この後ろがデータ)
    pub header_len: usize,
}

/// IP ヘッダから始まるパケットを読む。足りなければ None
pub fn parse_ip(p: &[u8]) -> Option<IpInfo> {
    let version = p.first()? >> 4;
    let (protocol, src, dst, mut pos) = match version {
        4 => {
            let ihl = ((p[0] & 0x0f) as usize) * 4;
            if ihl < 20 || p.len() < ihl {
                return None;
            }
            let src: [u8; 4] = p[12..16].try_into().ok()?;
            let dst: [u8; 4] = p[16..20].try_into().ok()?;
            // 先頭でない断片はトランスポートヘッダを持たない
            let frag_offset = u16::from_be_bytes([p[6], p[7]]) & 0x1fff;
            if frag_offset != 0 {
                return Some(IpInfo {
                    version,
                    protocol: p[9],
                    src: IpAddr::from(src),
                    dst: IpAddr::from(dst),
                    src_port: 0,
                    dst_port: 0,
                    header_len: ihl,
                });
            }
            (p[9], IpAddr::from(src), IpAddr::from(dst), ihl)
        }
        6 => {
            if p.len() < 40 {
                return None;
            }
            let src: [u8; 16] = p[8..24].try_into().ok()?;
            let dst: [u8; 16] = p[24..40].try_into().ok()?;
            let mut next = p[6];
            let mut pos = 40;
            // 拡張ヘッダ: hop-by-hop 0、routing 43、fragment 44、destination options 60
            for _ in 0..8 {
                match next {
                    0 | 43 | 60 => {
                        let len = (*p.get(pos + 1)? as usize + 1) * 8;
                        next = *p.get(pos)?;
                        pos += len;
                    }
                    44 => {
                        next = *p.get(pos)?;
                        pos += 8;
                    }
                    _ => break,
                }
            }
            (next, IpAddr::from(src), IpAddr::from(dst), pos)
        }
        _ => return None,
    };
    let (mut src_port, mut dst_port) = (0, 0);
    match protocol {
        6 | 17 => {
            src_port = u16::from_be_bytes([*p.get(pos)?, *p.get(pos + 1)?]);
            dst_port = u16::from_be_bytes([*p.get(pos + 2)?, *p.get(pos + 3)?]);
            pos += if protocol == 6 {
                // ICMP のエラーの中の元のパケットは先頭 8 バイトしか無いことがある
                p.get(pos + 12)
                    .map_or(20, |b| ((b >> 4) as usize * 4).max(20))
            } else {
                8
            };
        }
        1 | 58 => pos += 8,
        _ => {}
    }
    Some(IpInfo {
        version,
        protocol,
        src,
        dst,
        src_port,
        dst_port,
        header_len: pos.min(p.len()),
    })
}

/// packets.flags の「ICMP のエラーで、中の元のパケットから通信に紐付けた」 (xtrace_common::NET_DATA_ICMP_ERROR と同じ値)
pub const ICMP_ERROR_FLAG: u16 = 1 << 4;

/// ポートを持つプロトコル (TCP / UDP / UDP-Lite / SCTP / DCCP) か。それ以外は WFP のポートの欄に意味が無いか、
/// ICMP / ICMPv6 では種類 (type) とコード (code) が入る
pub fn has_ports(protocol: u8) -> bool {
    matches!(protocol, 6 | 17 | 33 | 132 | 136)
}

/// IP のプロトコル番号の名前
pub fn protocol_name(protocol: u8) -> String {
    match protocol {
        1 => "ICMP",
        2 => "IGMP",
        4 => "IP-in-IP",
        6 => "TCP",
        17 => "UDP",
        41 => "IPv6-in-IPv4",
        47 => "GRE",
        50 => "ESP",
        51 => "AH",
        58 => "ICMPv6",
        89 => "OSPF",
        103 => "PIM",
        112 => "VRRP",
        132 => "SCTP",
        _ => return format!("proto {protocol}"),
    }
    .into()
}

/// ICMP (`v6` なら ICMPv6) の種類とコードの名前
pub fn icmp_name(v6: bool, t: u8, code: u8) -> String {
    let unreach4 = |c: u8| match c {
        0 => "net unreachable",
        1 => "host unreachable",
        2 => "protocol unreachable",
        3 => "port unreachable",
        4 => "fragmentation needed",
        9 | 10 | 13 => "administratively prohibited",
        _ => "destination unreachable",
    };
    let unreach6 = |c: u8| match c {
        0 => "no route",
        1 => "administratively prohibited",
        3 => "address unreachable",
        4 => "port unreachable",
        5 | 6 => "rejected by policy",
        _ => "destination unreachable",
    };
    let s: String = if v6 {
        match t {
            1 => unreach6(code).into(),
            2 => "packet too big".into(),
            3 if code == 1 => "fragment reassembly time exceeded".into(),
            3 => "time exceeded (hop limit)".into(),
            4 => "parameter problem".into(),
            128 => "echo request".into(),
            129 => "echo reply".into(),
            130..=132 | 143 => "multicast listener".into(),
            133 => "router solicitation".into(),
            134 => "router advertisement".into(),
            135 => "neighbor solicitation".into(),
            136 => "neighbor advertisement".into(),
            137 => "redirect".into(),
            _ => format!("type {t} code {code}"),
        }
    } else {
        match t {
            0 => "echo reply".into(),
            3 => unreach4(code).into(),
            4 => "source quench".into(),
            5 => "redirect".into(),
            8 => "echo request".into(),
            9 => "router advertisement".into(),
            10 => "router solicitation".into(),
            11 if code == 1 => "fragment reassembly time exceeded".into(),
            11 => "time exceeded (TTL)".into(),
            12 => "parameter problem".into(),
            13 => "timestamp request".into(),
            14 => "timestamp reply".into(),
            _ => format!("type {t} code {code}"),
        }
    };
    s
}

/// ICMP / ICMPv6 のエラー (元のパケットを中に入れて返すもの) の種類か
pub fn is_icmp_error(v6: bool, t: u8) -> bool {
    if v6 {
        matches!(t, 1..=4)
    } else {
        matches!(t, 3 | 4 | 5 | 11 | 12)
    }
}

/// ICMP / ICMPv6 のパケット (`info` は `parse_ip` の結果) なら (種類, コード)
pub fn icmp_type(p: &[u8], info: &IpInfo) -> Option<(u8, u8)> {
    if !matches!(info.protocol, 1 | 58) {
        return None;
    }
    let at = info.header_len.checked_sub(8)?;
    Some((*p.get(at)?, *p.get(at + 1)?))
}

/// ICMP / ICMPv6 の echo なら (要求か, 識別子, 番号)。echo の応答は要求と同じ識別子・番号で返ってくる
pub fn icmp_echo(p: &[u8], info: &IpInfo) -> Option<(bool, u16, u16)> {
    let (t, _) = icmp_type(p, info)?;
    let request = match (info.protocol, t) {
        (1, 8) | (58, 128) => true,
        (1, 0) | (58, 129) => false,
        _ => return None,
    };
    let at = info.header_len.checked_sub(4)?;
    let id = u16::from_be_bytes([*p.get(at)?, *p.get(at + 1)?]);
    let seq = u16::from_be_bytes([*p.get(at + 2)?, *p.get(at + 3)?]);
    Some((request, id, seq))
}

/// ICMP / ICMPv6 のエラーなら (種類, コード, 中の元のパケット)。元のパケットは IP ヘッダと先頭 8 バイト以上
pub fn icmp_error_inner(p: &[u8], info: &IpInfo) -> Option<(u8, u8, IpInfo)> {
    let (t, code) = icmp_type(p, info)?;
    if !is_icmp_error(info.protocol == 58, t) {
        return None;
    }
    let inner = parse_ip(p.get(info.header_len..)?)?;
    Some((t, code, inner))
}

/// network.db から `flow_ids` (flows.id) の通信を読み出して pcapng を書く
pub fn export(
    conn: &Connection,
    flow_ids: &[i64],
    out: &mut impl Write,
) -> io::Result<ExportStats> {
    let flows = load_flows(conn, flow_ids).map_err(io::Error::other)?;
    let chunks = load_chunks(conn, flow_ids).map_err(io::Error::other)?;
    let real = load_packets(conn, flow_ids).map_err(io::Error::other)?;
    write_pcapng(out, &flows, &chunks, &real)
}

fn placeholders(n: usize) -> String {
    vec!["?"; n].join(",")
}

fn load_flows(conn: &Connection, ids: &[i64]) -> rusqlite::Result<Vec<Flow>> {
    let mut out = Vec::new();
    for part in ids.chunks(500) {
        let sql = format!(
            "SELECT f.id, f.timestamp, e.timestamp, f.protocol, f.direction,
                    f.local_addr, f.local_port, f.remote_addr, f.remote_port,
                    e.bytes_out, e.bytes_in, p.pid, p.image_path, f.remote_name, f.server_name
             FROM flows f
             JOIN processes p ON p.id = f.process_id
             LEFT JOIN flow_ends e ON e.flow_ref = f.id
             WHERE f.id IN ({})",
            placeholders(part.len())
        );
        let mut stmt = conn.prepare(&sql)?;
        let rows = stmt.query_map(params_from_iter(part), |r| {
            let local: String = r.get(5)?;
            let remote: String = r.get(7)?;
            let pid: i64 = r.get(11)?;
            let image: Option<String> = r.get(12)?;
            let remote_name: Option<String> = r.get(13)?;
            let server_name: Option<String> = r.get(14)?;
            let mut comment = format!(
                "xtrace flow #{} pid={pid} {}",
                r.get::<_, i64>(0)?,
                image.as_deref().unwrap_or("?")
            );
            if let Some(n) = &remote_name {
                comment += &format!(" remote={n}");
            }
            if let Some(n) = &server_name {
                comment += &format!(" server_name={n}");
            }
            Ok(Flow {
                id: r.get(0)?,
                timestamp: r.get(1)?,
                ended_at: r.get(2)?,
                protocol: r.get::<_, i64>(3)? as u8,
                direction: r.get::<_, i64>(4)? as u8,
                local: local.parse().unwrap_or(IpAddr::from([0, 0, 0, 0])),
                local_port: r.get::<_, i64>(6)? as u16,
                remote: remote.parse().unwrap_or(IpAddr::from([0, 0, 0, 0])),
                remote_port: r.get::<_, i64>(8)? as u16,
                bytes_out: r.get::<_, Option<i64>>(9)?.map(|v| v as u64),
                bytes_in: r.get::<_, Option<i64>>(10)?.map(|v| v as u64),
                comment,
            })
        })?;
        for f in rows {
            out.push(f?);
        }
    }
    Ok(out)
}

/// network.db の packets にある本物のパケット (表が無い古い DB なら空)
fn load_packets(conn: &Connection, ids: &[i64]) -> rusqlite::Result<Vec<RealPacket>> {
    let exists: bool = conn.query_row(
        "SELECT count(*) > 0 FROM sqlite_master WHERE type = 'table' AND name = 'packets'",
        [],
        |r| r.get(0),
    )?;
    let mut out = Vec::new();
    if !exists {
        return Ok(out);
    }
    for part in ids.chunks(500) {
        // bit3: IP ヘッダが無い (受信で IP ヘッダの前に戻れなかった) ものは書けない
        let sql = format!(
            "SELECT flow_ref, timestamp, original_length, data FROM packets
             WHERE flow_ref IN ({}) AND flags & 8 = 0 ORDER BY id",
            placeholders(part.len())
        );
        let mut stmt = conn.prepare(&sql)?;
        let rows = stmt.query_map(params_from_iter(part), |r| {
            Ok(RealPacket {
                flow: r.get(0)?,
                timestamp: r.get(1)?,
                original_length: r.get::<_, i64>(2)? as u32,
                data: r.get(3)?,
            })
        })?;
        for p in rows {
            out.push(p?);
        }
    }
    Ok(out)
}

fn load_chunks(conn: &Connection, ids: &[i64]) -> rusqlite::Result<Vec<Chunk>> {
    let mut out = Vec::new();
    for part in ids.chunks(500) {
        let sql = format!(
            "SELECT flow_ref, timestamp, direction, offset, data FROM flow_data
             WHERE flow_ref IN ({}) ORDER BY id",
            placeholders(part.len())
        );
        let mut stmt = conn.prepare(&sql)?;
        let rows = stmt.query_map(params_from_iter(part), |r| {
            Ok(Chunk {
                flow: r.get(0)?,
                timestamp: r.get(1)?,
                direction: r.get::<_, i64>(2)? as u8,
                offset: r.get::<_, i64>(3)? as u64,
                data: r.get(4)?,
            })
        })?;
        for c in rows {
            out.push(c?);
        }
    }
    Ok(out)
}

/// IP 層で取った本物のパケット (IP ヘッダから)
#[derive(Clone, Debug)]
pub struct RealPacket {
    pub flow: i64,
    pub timestamp: i64,
    /// 本来の長さ (保存の上限で `data` より長いことがある)
    pub original_length: u32,
    pub data: Vec<u8>,
}

/// 書き出す 1 パケット (合成したもの、または本物)
struct Packet {
    timestamp: i64,
    /// 同じ時刻の中での順番 (ハンドシェイク → データ → FIN)
    order: u64,
    data: Vec<u8>,
    /// 本来の長さ (切り詰めていなければ data.len())
    orig_len: u32,
    comment: Option<String>,
}

/// TCP の通信ごとの状態
struct TcpState {
    /// [送信, 受信] の初期シーケンス番号
    isn: [u32; 2],
    /// [送信, 受信] のこれまでに見たストリームの終わり (ACK に使う)
    seen: [u64; 2],
}

/// pcapng を書く。`chunks` と `real` は時刻順でなくてよい。
/// 本物のパケット (`real`) がある通信はそれを書き、無い通信だけ `chunks` からパケットを作る
pub fn write_pcapng(
    out: &mut impl Write,
    flows: &[Flow],
    chunks: &[Chunk],
    real: &[RealPacket],
) -> io::Result<ExportStats> {
    let mut packets: Vec<Packet> = Vec::new();
    let mut order = 0u64;
    let mut next = || {
        order += 1;
        order
    };
    let by_id: HashMap<i64, &Flow> = flows.iter().map(|f| (f.id, f)).collect();
    let mut tcp: HashMap<i64, TcpState> = HashMap::new();
    let mut first_comment: HashMap<i64, bool> = HashMap::new();

    // 本物のパケット: 通信ごとに時刻順、最初の 1 つにコメント
    let mut real_sorted: Vec<&RealPacket> = real
        .iter()
        .filter(|p| by_id.contains_key(&p.flow))
        .collect();
    real_sorted.sort_by_key(|p| p.timestamp);
    let mut has_real: HashMap<i64, ()> = HashMap::new();
    for p in real_sorted {
        let f = by_id[&p.flow];
        let comment = if has_real.insert(f.id, ()).is_none() {
            Some(f.comment.clone())
        } else {
            None
        };
        packets.push(Packet {
            timestamp: p.timestamp,
            order: next(),
            data: p.data.clone(),
            orig_len: p.original_length,
            comment,
        });
    }
    let real_count = packets.len() as u64;
    let synth: Vec<&Flow> = flows
        .iter()
        .filter(|f| !has_real.contains_key(&f.id))
        .collect();

    for f in synth.iter().copied() {
        if f.protocol == 6 {
            let st = TcpState {
                isn: [isn(f.id, 0), isn(f.id, 1)],
                seen: [0, 0],
            };
            // 始めた側 (direction) から SYN、相手から SYN-ACK、ACK
            let (a, b) = if f.direction == 0 { (0, 1) } else { (1, 0) };
            let syn = tcp_packet(f, a, st.isn[a], 0, TCP_SYN, &[]);
            let synack = tcp_packet(
                f,
                b,
                st.isn[b],
                st.isn[a].wrapping_add(1),
                TCP_SYN | TCP_ACK,
                &[],
            );
            let ack = tcp_packet(
                f,
                a,
                st.isn[a].wrapping_add(1),
                st.isn[b].wrapping_add(1),
                TCP_ACK,
                &[],
            );
            packets.push(Packet {
                timestamp: f.timestamp,
                order: next(),
                data: syn,
                orig_len: 0,
                comment: Some(f.comment.clone()),
            });
            first_comment.insert(f.id, true);
            for p in [synack, ack] {
                packets.push(Packet {
                    timestamp: f.timestamp,
                    order: next(),
                    data: p,
                    orig_len: 0,
                    comment: None,
                });
            }
            tcp.insert(f.id, st);
        }
    }

    // データは時刻順 (同じ時刻なら元の順) に並べてから ACK を計算する
    let mut sorted: Vec<&Chunk> = chunks.iter().collect();
    sorted.sort_by_key(|c| c.timestamp);
    for c in sorted {
        let Some(f) = by_id.get(&c.flow) else {
            continue;
        };
        if has_real.contains_key(&f.id) {
            continue;
        }
        let dir = (c.direction as usize).min(1);
        let comment = if first_comment.insert(f.id, true).is_none() {
            Some(f.comment.clone())
        } else {
            None
        };
        if f.protocol == 6 {
            let st = tcp.get_mut(&f.id).expect("tcp state");
            let mut pos = 0usize;
            let mut comment = comment;
            while pos < c.data.len() || (c.data.is_empty() && pos == 0) {
                let end = (pos + TCP_SEGMENT).min(c.data.len());
                let seq = st.isn[dir]
                    .wrapping_add(1)
                    .wrapping_add((c.offset + pos as u64) as u32);
                let ack = st.isn[1 - dir]
                    .wrapping_add(1)
                    .wrapping_add(st.seen[1 - dir] as u32);
                let p = tcp_packet(f, dir, seq, ack, TCP_ACK | TCP_PSH, &c.data[pos..end]);
                packets.push(Packet {
                    timestamp: c.timestamp,
                    order: next(),
                    data: p,
                    orig_len: 0,
                    comment: comment.take(),
                });
                if end == pos {
                    break;
                }
                pos = end;
            }
            st.seen[dir] = st.seen[dir].max(c.offset + c.data.len() as u64);
        } else {
            packets.push(Packet {
                timestamp: c.timestamp,
                order: next(),
                data: datagram(f, dir, &c.data),
                orig_len: 0,
                comment,
            });
        }
    }

    // TCP の終わり: 始めた側から FIN、相手から FIN-ACK、ACK
    for f in synth.iter().copied() {
        let (Some(end), Some(st)) = (f.ended_at, tcp.get(&f.id)) else {
            continue;
        };
        let total = [
            f.bytes_out.unwrap_or(st.seen[0]).max(st.seen[0]),
            f.bytes_in.unwrap_or(st.seen[1]).max(st.seen[1]),
        ];
        let seq = |d: usize, extra: u32| {
            st.isn[d]
                .wrapping_add(1)
                .wrapping_add(total[d] as u32)
                .wrapping_add(extra)
        };
        let (a, b) = if f.direction == 0 { (0, 1) } else { (1, 0) };
        for (dir, s, ack, flags) in [
            (a, seq(a, 0), seq(b, 0), TCP_FIN | TCP_ACK),
            (b, seq(b, 0), seq(a, 1), TCP_FIN | TCP_ACK),
            (a, seq(a, 1), seq(b, 1), TCP_ACK),
        ] {
            packets.push(Packet {
                timestamp: end,
                order: next(),
                data: tcp_packet(f, dir, s, ack, flags, &[]),
                orig_len: 0,
                comment: None,
            });
        }
    }

    packets.sort_by_key(|p| (p.timestamp, p.order));
    let mut stats = ExportStats {
        flows: flows.len() as u64,
        real_packets: real_count,
        real_flows: has_real.len() as u64,
        ..Default::default()
    };
    write_header(out)?;
    for p in &packets {
        write_packet(out, p)?;
        stats.packets += 1;
        stats.bytes += p.data.len() as u64;
    }
    out.flush()?;
    Ok(stats)
}

/// 通信ごと・向きごとの初期シーケンス番号 (見分けやすいよう固定の式で決める)
fn isn(flow: i64, dir: usize) -> u32 {
    (flow as u32)
        .wrapping_mul(2_654_435_761)
        .wrapping_add(dir as u32 * 0x4000_0000)
}

const TCP_FIN: u8 = 0x01;
const TCP_SYN: u8 = 0x02;
const TCP_PSH: u8 = 0x08;
const TCP_ACK: u8 = 0x10;

/// `dir` (0 = local → remote) の送信元・宛先
fn endpoints(f: &Flow, dir: usize) -> (IpAddr, u16, IpAddr, u16) {
    if dir == 0 {
        (f.local, f.local_port, f.remote, f.remote_port)
    } else {
        (f.remote, f.remote_port, f.local, f.local_port)
    }
}

fn tcp_packet(f: &Flow, dir: usize, seq: u32, ack: u32, flags: u8, payload: &[u8]) -> Vec<u8> {
    let (src, sport, dst, dport) = endpoints(f, dir);
    let mut t = Vec::with_capacity(20 + payload.len());
    t.extend(sport.to_be_bytes());
    t.extend(dport.to_be_bytes());
    t.extend(seq.to_be_bytes());
    t.extend(if flags & TCP_ACK != 0 { ack } else { 0 }.to_be_bytes());
    t.push(5 << 4); // ヘッダ長 20 バイト
    t.push(flags);
    t.extend(65535u16.to_be_bytes()); // ウィンドウ
    t.extend([0, 0, 0, 0]); // チェックサム、緊急ポインタ
    t.extend(payload);
    let sum = transport_checksum(src, dst, 6, &t);
    t[16..18].copy_from_slice(&sum.to_be_bytes());
    ip_packet(src, dst, 6, &t)
}

/// UDP はヘッダを付け、それ以外 (ICMP など) はペイロードをそのまま IP に入れる
fn datagram(f: &Flow, dir: usize, payload: &[u8]) -> Vec<u8> {
    let (src, sport, dst, dport) = endpoints(f, dir);
    if f.protocol != 17 {
        return ip_packet(src, dst, f.protocol, payload);
    }
    let payload = &payload[..payload.len().min(65_000)];
    let mut u = Vec::with_capacity(8 + payload.len());
    u.extend(sport.to_be_bytes());
    u.extend(dport.to_be_bytes());
    u.extend(((8 + payload.len()) as u16).to_be_bytes());
    u.extend([0, 0]);
    u.extend(payload);
    let mut sum = transport_checksum(src, dst, 17, &u);
    if sum == 0 {
        sum = 0xffff;
    }
    u[6..8].copy_from_slice(&sum.to_be_bytes());
    ip_packet(src, dst, 17, &u)
}

fn ip_packet(src: IpAddr, dst: IpAddr, proto: u8, payload: &[u8]) -> Vec<u8> {
    match (src, dst) {
        (IpAddr::V4(s), IpAddr::V4(d)) => {
            let total = (20 + payload.len()).min(65535) as u16;
            let mut h = vec![0x45, 0];
            h.extend(total.to_be_bytes());
            h.extend([0, 0, 0x40, 0]); // ID、DF
            h.push(128); // TTL
            h.push(proto);
            h.extend([0, 0]);
            h.extend(s.octets());
            h.extend(d.octets());
            let sum = !fold(sum16(&h));
            h[10..12].copy_from_slice(&sum.to_be_bytes());
            h.extend(&payload[..payload.len().min(65535 - 20)]);
            h
        }
        _ => {
            let s = to_v6(src);
            let d = to_v6(dst);
            let mut h = vec![0x60, 0, 0, 0];
            h.extend((payload.len().min(65535) as u16).to_be_bytes());
            h.push(proto);
            h.push(128); // ホップ制限
            h.extend(s);
            h.extend(d);
            h.extend(&payload[..payload.len().min(65535)]);
            h
        }
    }
}

fn to_v6(a: IpAddr) -> [u8; 16] {
    match a {
        IpAddr::V4(v4) => v4.to_ipv6_mapped().octets(),
        IpAddr::V6(v6) => v6.octets(),
    }
}

fn sum16(data: &[u8]) -> u32 {
    let mut s = 0u32;
    for c in data.chunks(2) {
        let w = if c.len() == 2 {
            u16::from_be_bytes([c[0], c[1]])
        } else {
            u16::from_be_bytes([c[0], 0])
        };
        s = s.wrapping_add(w as u32);
    }
    s
}

fn fold(mut s: u32) -> u16 {
    while s > 0xffff {
        s = (s & 0xffff) + (s >> 16);
    }
    s as u16
}

/// TCP / UDP のチェックサム (疑似ヘッダ込み)
fn transport_checksum(src: IpAddr, dst: IpAddr, proto: u8, seg: &[u8]) -> u16 {
    let mut pseudo = Vec::new();
    match (src, dst) {
        (IpAddr::V4(s), IpAddr::V4(d)) => {
            pseudo.extend(s.octets());
            pseudo.extend(d.octets());
            pseudo.extend([0, proto]);
            pseudo.extend((seg.len() as u16).to_be_bytes());
        }
        _ => {
            pseudo.extend(to_v6(src));
            pseudo.extend(to_v6(dst));
            pseudo.extend((seg.len() as u32).to_be_bytes());
            pseudo.extend([0, 0, 0, proto]);
        }
    }
    !fold(sum16(&pseudo).wrapping_add(sum16(seg)))
}

// ---- pcapng ----------------------------------------------------------------

fn pad4(n: usize) -> usize {
    (n + 3) & !3
}

fn option(buf: &mut Vec<u8>, code: u16, value: &[u8]) {
    buf.extend(code.to_le_bytes());
    buf.extend((value.len() as u16).to_le_bytes());
    buf.extend(value);
    buf.resize(pad4(buf.len()), 0);
}

fn block(out: &mut impl Write, typ: u32, body: &[u8]) -> io::Result<()> {
    let len = (12 + body.len()) as u32;
    out.write_all(&typ.to_le_bytes())?;
    out.write_all(&len.to_le_bytes())?;
    out.write_all(body)?;
    out.write_all(&len.to_le_bytes())
}

fn write_header(out: &mut impl Write) -> io::Result<()> {
    // Section Header Block
    let mut shb = Vec::new();
    shb.extend(0x1A2B_3C4Du32.to_le_bytes());
    shb.extend(1u16.to_le_bytes());
    shb.extend(0u16.to_le_bytes());
    shb.extend((-1i64).to_le_bytes());
    option(&mut shb, 4, b"xtrace"); // shb_userappl
    option(&mut shb, 0, &[]);
    block(out, 0x0A0D_0D0A, &shb)?;
    // Interface Description Block (時刻は 100ns 単位 = FILETIME と同じ細かさ)
    let mut idb = Vec::new();
    idb.extend(LINKTYPE_RAW.to_le_bytes());
    idb.extend(0u16.to_le_bytes());
    idb.extend(0u32.to_le_bytes());
    option(&mut idb, 2, b"xtrace (synthesized headers)"); // if_name
    option(&mut idb, 9, &[7]); // if_tsresol = 10^-7
    option(&mut idb, 0, &[]);
    block(out, 1, &idb)
}

fn write_packet(out: &mut impl Write, p: &Packet) -> io::Result<()> {
    let ts = (p.timestamp - EPOCH_DIFF).max(0) as u64;
    let mut epb = Vec::with_capacity(32 + p.data.len());
    epb.extend(0u32.to_le_bytes()); // interface 0
    epb.extend(((ts >> 32) as u32).to_le_bytes());
    epb.extend((ts as u32).to_le_bytes());
    epb.extend((p.data.len() as u32).to_le_bytes()); // caplen
    epb.extend(p.orig_len.max(p.data.len() as u32).to_le_bytes()); // origlen
    epb.extend(&p.data);
    epb.resize(pad4(epb.len()), 0);
    if let Some(c) = &p.comment {
        option(&mut epb, 1, c.as_bytes()); // opt_comment
        option(&mut epb, 0, &[]);
    }
    block(out, 6, &epb)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// IPv4 ヘッダ (20 バイト、チェックサムは見ないので 0) + `body`
    fn ipv4(protocol: u8, src: [u8; 4], dst: [u8; 4], body: &[u8]) -> Vec<u8> {
        let len = (20 + body.len()) as u16;
        let mut p = vec![0x45, 0];
        p.extend_from_slice(&len.to_be_bytes());
        p.extend_from_slice(&[0, 0, 0, 0, 64, protocol, 0, 0]);
        p.extend_from_slice(&src);
        p.extend_from_slice(&dst);
        p.extend_from_slice(body);
        p
    }

    #[test]
    fn icmp_echo_and_names() {
        let p = ipv4(
            1,
            [10, 0, 0, 2],
            [1, 1, 1, 1],
            &[8, 0, 0, 0, 0, 1, 0, 1, b'a', b'b'],
        );
        let info = parse_ip(&p).unwrap();
        assert_eq!((info.protocol, info.src_port, info.dst_port), (1, 0, 0));
        assert_eq!(info.header_len, 28);
        assert_eq!(icmp_type(&p, &info), Some((8, 0)));
        assert_eq!(icmp_echo(&p, &info), Some((true, 1, 1)));
        assert!(icmp_error_inner(&p, &info).is_none());
        assert_eq!(icmp_name(false, 8, 0), "echo request");
        assert_eq!(icmp_name(false, 11, 0), "time exceeded (TTL)");
        assert_eq!(icmp_name(false, 3, 3), "port unreachable");
        assert_eq!(icmp_name(true, 1, 4), "port unreachable");
        assert_eq!(icmp_name(false, 200, 1), "type 200 code 1");
        assert_eq!(protocol_name(1), "ICMP");
        assert_eq!(protocol_name(253), "proto 253");
        assert!(has_ports(6) && has_ports(17) && !has_ports(1) && !has_ports(47));
        // ICMP でないものは種類を読まない
        let udp = ipv4(17, [10, 0, 0, 2], [1, 1, 1, 1], &[0, 53, 0, 53, 0, 8, 0, 0]);
        assert_eq!(icmp_type(&udp, &parse_ip(&udp).unwrap()), None);
    }

    #[test]
    fn icmp_error_carries_original_packet() {
        // 元のパケット: 10.0.0.2:50000 → 8.8.8.8:53 の UDP (先頭 8 バイトだけ入っている)
        let orig = ipv4(
            17,
            [10, 0, 0, 2],
            [8, 8, 8, 8],
            &[0xc3, 0x50, 0, 53, 0, 30, 0, 0],
        );
        // ルーターからの time exceeded
        let mut body = vec![11, 0, 0, 0, 0, 0, 0, 0];
        body.extend_from_slice(&orig);
        let p = ipv4(1, [192, 168, 1, 1], [10, 0, 0, 2], &body);
        let info = parse_ip(&p).unwrap();
        let (t, code, inner) = icmp_error_inner(&p, &info).unwrap();
        assert_eq!((t, code), (11, 0));
        assert_eq!(inner.protocol, 17);
        assert_eq!(inner.src, IpAddr::from([10, 0, 0, 2]));
        assert_eq!(inner.dst, IpAddr::from([8, 8, 8, 8]));
        assert_eq!((inner.src_port, inner.dst_port), (50000, 53));

        // 中が TCP で先頭 8 バイトしか無くてもポートは読める
        let orig = ipv4(
            6,
            [10, 0, 0, 2],
            [1, 2, 3, 4],
            &[0xc3, 0x51, 1, 187, 0, 0, 0, 1],
        );
        let mut body = vec![3, 3, 0, 0, 0, 0, 0, 0];
        body.extend_from_slice(&orig);
        let p = ipv4(1, [1, 2, 3, 4], [10, 0, 0, 2], &body);
        let (_, _, inner) = icmp_error_inner(&p, &parse_ip(&p).unwrap()).unwrap();
        assert_eq!(
            (inner.protocol, inner.src_port, inner.dst_port),
            (6, 50001, 443)
        );

        // 切れていて中が読めなければ None
        let p = ipv4(
            1,
            [1, 2, 3, 4],
            [10, 0, 0, 2],
            &[11, 0, 0, 0, 0, 0, 0, 0, 0x45],
        );
        assert!(icmp_error_inner(&p, &parse_ip(&p).unwrap()).is_none());
    }

    fn flow() -> Flow {
        Flow {
            id: 1,
            timestamp: EPOCH_DIFF + 10_000_000,
            ended_at: Some(EPOCH_DIFF + 30_000_000),
            protocol: 6,
            direction: 0,
            local: "10.0.0.2".parse().unwrap(),
            local_port: 50000,
            remote: "93.184.215.14".parse().unwrap(),
            remote_port: 80,
            bytes_out: Some(4),
            bytes_in: Some(3),
            comment: "pid=1 x.exe".into(),
        }
    }

    #[test]
    fn tcp_flow_packets() {
        let f = flow();
        let chunks = vec![
            Chunk {
                flow: 1,
                timestamp: f.timestamp + 2,
                direction: 0,
                offset: 0,
                data: b"GET ".to_vec(),
            },
            Chunk {
                flow: 1,
                timestamp: f.timestamp + 3,
                direction: 1,
                offset: 0,
                data: b"200".to_vec(),
            },
        ];
        let mut out = Vec::new();
        let s = write_pcapng(&mut out, &[f], &chunks, &[]).unwrap();
        // SYN, SYN-ACK, ACK, データ 2, FIN 3
        assert_eq!(s.packets, 8);
        // SHB の先頭とブロック長の整合
        assert_eq!(&out[..4], &0x0A0D_0D0Au32.to_le_bytes());
        let mut pos = 0;
        let mut blocks = 0;
        while pos < out.len() {
            let len = u32::from_le_bytes(out[pos + 4..pos + 8].try_into().unwrap()) as usize;
            assert_eq!(len % 4, 0);
            assert_eq!(&out[pos + len - 4..pos + len], &out[pos + 4..pos + 8]);
            pos += len;
            blocks += 1;
        }
        assert_eq!(blocks, 2 + 8);
    }

    #[test]
    fn checksums_verify() {
        let f = flow();
        let p = tcp_packet(&f, 0, 1, 2, TCP_ACK | TCP_PSH, b"hello");
        // IPv4 ヘッダのチェックサムは全体の和が 0xffff になる
        assert_eq!(fold(sum16(&p[..20])), 0xffff);
        let src = f.local;
        let dst = f.remote;
        let seg = &p[20..];
        let mut pseudo = Vec::new();
        if let (IpAddr::V4(s), IpAddr::V4(d)) = (src, dst) {
            pseudo.extend(s.octets());
            pseudo.extend(d.octets());
        }
        pseudo.extend([0, 6]);
        pseudo.extend((seg.len() as u16).to_be_bytes());
        assert_eq!(fold(sum16(&pseudo).wrapping_add(sum16(seg))), 0xffff);
    }

    #[test]
    fn parse_ip_reads_synthesized() {
        let f = flow();
        let p = tcp_packet(&f, 0, 1, 2, TCP_ACK, b"hello");
        let i = parse_ip(&p).unwrap();
        assert_eq!(i.version, 4);
        assert_eq!(i.protocol, 6);
        assert_eq!(i.src, f.local);
        assert_eq!(i.dst, f.remote);
        assert_eq!((i.src_port, i.dst_port), (50000, f.remote_port));
        assert_eq!(i.header_len, 40);
        assert_eq!(&p[i.header_len..], b"hello");

        let mut f6 = flow();
        f6.protocol = 17;
        f6.local = "fe80::1".parse().unwrap();
        f6.remote = "2001:db8::2".parse().unwrap();
        let u = datagram(&f6, 1, b"dns");
        let i = parse_ip(&u).unwrap();
        assert_eq!((i.version, i.protocol), (6, 17));
        assert_eq!(i.src, f6.remote);
        assert_eq!(i.header_len, 48);
        assert!(parse_ip(&[0x45, 0]).is_none());
    }

    #[test]
    fn real_packets_replace_synthesized() {
        let f = flow();
        let mut f2 = flow();
        f2.id = 2;
        f2.timestamp += 100;
        let chunks = vec![
            Chunk {
                flow: 1,
                timestamp: f.timestamp + 2,
                direction: 0,
                offset: 0,
                data: b"GET ".to_vec(),
            },
            Chunk {
                flow: 2,
                timestamp: f.timestamp + 200,
                direction: 0,
                offset: 0,
                data: b"GET ".to_vec(),
            },
        ];
        let pkt = tcp_packet(&f, 0, 7, 0, TCP_SYN, &[]);
        let real = vec![
            RealPacket {
                flow: 1,
                timestamp: f.timestamp + 1,
                original_length: 1500,
                data: pkt.clone(),
            },
            RealPacket {
                flow: 1,
                timestamp: f.timestamp,
                original_length: 0,
                data: pkt.clone(),
            },
        ];
        let mut out = Vec::new();
        let s = write_pcapng(&mut out, &[f, f2], &chunks, &real).unwrap();
        // flow 1: 本物 2、flow 2: 合成 (ハンドシェイク 3 + データ 1 + FIN 3)
        assert_eq!(s.real_packets, 2);
        assert_eq!(s.real_flows, 1);
        assert_eq!(s.packets, 2 + 7);
        // 先頭のブロック (SHB, IDB) の次が最も早い本物のパケット: origlen = caplen
        let mut pos = 0;
        for _ in 0..2 {
            pos += u32::from_le_bytes(out[pos + 4..pos + 8].try_into().unwrap()) as usize;
        }
        let cap = u32::from_le_bytes(out[pos + 20..pos + 24].try_into().unwrap());
        let orig = u32::from_le_bytes(out[pos + 24..pos + 28].try_into().unwrap());
        assert_eq!((cap, orig), (pkt.len() as u32, pkt.len() as u32));
        let len = u32::from_le_bytes(out[pos + 4..pos + 8].try_into().unwrap()) as usize;
        assert!(
            out[pos..pos + len].windows(5).any(|w| w == b"pid=1"),
            "comment on first real"
        );
        pos += len;
        let orig = u32::from_le_bytes(out[pos + 24..pos + 28].try_into().unwrap());
        assert_eq!(orig, 1500);
    }
}
