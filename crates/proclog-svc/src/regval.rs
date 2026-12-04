//! レジストリの値の型名と、表示用の文字列への変換

/// REG_* の型名 (不明なら数値)
pub fn type_name(t: u32) -> String {
    match t {
        0 => "REG_NONE".into(),
        1 => "REG_SZ".into(),
        2 => "REG_EXPAND_SZ".into(),
        3 => "REG_BINARY".into(),
        4 => "REG_DWORD".into(),
        5 => "REG_DWORD_BIG_ENDIAN".into(),
        6 => "REG_LINK".into(),
        7 => "REG_MULTI_SZ".into(),
        8 => "REG_RESOURCE_LIST".into(),
        9 => "REG_FULL_RESOURCE_DESCRIPTOR".into(),
        10 => "REG_RESOURCE_REQUIREMENTS_LIST".into(),
        11 => "REG_QWORD".into(),
        other => format!("type{other}"),
    }
}

fn utf16(data: &[u8]) -> Vec<u16> {
    data.as_chunks::<2>()
        .0
        .iter()
        .map(|c| u16::from_le_bytes(*c))
        .collect()
}

/// 値を人が読める形にする。文字列は末尾の NUL を除き、バイナリは先頭 `max_hex` バイトを 16 進で。
pub fn format_value(t: u32, data: &[u8], max_hex: usize) -> String {
    match t {
        1 | 2 | 6 => {
            let s = utf16(data);
            let end = s.iter().position(|&c| c == 0).unwrap_or(s.len());
            format!("\"{}\"", String::from_utf16_lossy(&s[..end]))
        }
        7 => {
            let s = utf16(data);
            let parts: Vec<String> = s
                .split(|&c| c == 0)
                .filter(|p| !p.is_empty())
                .map(|p| format!("\"{}\"", String::from_utf16_lossy(p)))
                .collect();
            format!("[{}]", parts.join(", "))
        }
        4 if data.len() == 4 => {
            let v = u32::from_le_bytes(data.try_into().unwrap());
            format!("0x{v:08X} ({v})")
        }
        5 if data.len() == 4 => {
            let v = u32::from_be_bytes(data.try_into().unwrap());
            format!("0x{v:08X} ({v})")
        }
        11 if data.len() == 8 => {
            let v = u64::from_le_bytes(data.try_into().unwrap());
            format!("0x{v:016X} ({v})")
        }
        _ => hex(data, max_hex),
    }
}

/// DB の `value` 列に入れる値。文字列はそのまま (MULTI_SZ は改行区切り)、数値は 10 進。
/// バイナリなど文字にできない型は None。
pub fn decode_text(t: u32, data: &[u8]) -> Option<String> {
    match t {
        1 | 2 | 6 => {
            let s = utf16(data);
            let end = s.iter().position(|&c| c == 0).unwrap_or(s.len());
            Some(String::from_utf16_lossy(&s[..end]))
        }
        7 => {
            let s = utf16(data);
            let parts: Vec<String> = s
                .split(|&c| c == 0)
                .filter(|p| !p.is_empty())
                .map(String::from_utf16_lossy)
                .collect();
            Some(parts.join("\n"))
        }
        4 if data.len() == 4 => Some(u32::from_le_bytes(data.try_into().unwrap()).to_string()),
        5 if data.len() == 4 => Some(u32::from_be_bytes(data.try_into().unwrap()).to_string()),
        11 if data.len() == 8 => Some(u64::from_le_bytes(data.try_into().unwrap()).to_string()),
        _ => None,
    }
}

/// 先頭 `max` バイトを 16 進で
pub fn hex(data: &[u8], max: usize) -> String {
    let mut s: String = data
        .iter()
        .take(max)
        .map(|b| format!("{b:02X}"))
        .collect::<Vec<_>>()
        .join(" ");
    if data.len() > max {
        s.push_str(" ...");
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    fn w(s: &str) -> Vec<u8> {
        s.encode_utf16().flat_map(u16::to_le_bytes).collect()
    }

    #[test]
    fn formats_common_types() {
        assert_eq!(format_value(1, &w("abc\0"), 16), "\"abc\"");
        assert_eq!(format_value(7, &w("a\0bc\0\0"), 16), "[\"a\", \"bc\"]");
        assert_eq!(format_value(4, &1u32.to_le_bytes(), 16), "0x00000001 (1)");
        assert_eq!(
            format_value(11, &2u64.to_le_bytes(), 16),
            "0x0000000000000002 (2)"
        );
        assert_eq!(format_value(3, &[1, 2, 3], 2), "01 02 ...");
        assert_eq!(format_value(4, &[1, 2], 16), "01 02");
    }
}
