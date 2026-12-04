//! 開発用ベンチマーク: レジストリ操作の速さを測る (R6)。管理者で実行 (HKLM に書く)。
//! 使い方: regbench [sets] [threads] [queries]
//!
//! 1 組 = キー作成、DWORD を 2 回書く (2 回目は上書きなので前の値を読む)、文字列と 4KB のバイナリを書く、
//! 文字列を削除、値の残ったキーを削除 (削除前に値を全部読む)。読み取りだけのループは記録対象外の比較用。

use std::time::Instant;

use windows_sys::Win32::System::Registry::{
    HKEY, HKEY_LOCAL_MACHINE, KEY_ALL_ACCESS, KEY_QUERY_VALUE, REG_BINARY, REG_DWORD,
    REG_OPTION_NON_VOLATILE, REG_SZ, RegCloseKey, RegCreateKeyExW, RegDeleteTreeW, RegDeleteValueW,
    RegOpenKeyExW, RegQueryValueExW, RegSetValueExW,
};

const ROOT: &str = r"SOFTWARE\ProclogBench";

fn w(s: &str) -> Vec<u16> {
    s.encode_utf16().chain([0]).collect()
}

fn create(path: &str) -> HKEY {
    let mut h: HKEY = std::ptr::null_mut();
    let r = unsafe {
        RegCreateKeyExW(
            HKEY_LOCAL_MACHINE,
            w(path).as_ptr(),
            0,
            std::ptr::null(),
            REG_OPTION_NON_VOLATILE,
            KEY_ALL_ACCESS,
            std::ptr::null(),
            &mut h,
            std::ptr::null_mut(),
        )
    };
    assert_eq!(r, 0, "RegCreateKeyExW {path}");
    h
}

fn set(h: HKEY, name: &str, ty: u32, data: &[u8]) {
    let r = unsafe { RegSetValueExW(h, w(name).as_ptr(), 0, ty, data.as_ptr(), data.len() as u32) };
    assert_eq!(r, 0, "RegSetValueExW {name}");
}

fn main() {
    let mut args = std::env::args().skip(1);
    let sets: usize = args.next().map_or(2000, |s| s.parse().unwrap());
    let threads: usize = args.next().map_or(4, |s| s.parse().unwrap());
    let queries: usize = args.next().map_or(100_000, |s| s.parse().unwrap());
    unsafe { RegDeleteTreeW(HKEY_LOCAL_MACHINE, w(ROOT).as_ptr()) };

    let text: Vec<u8> = "x"
        .repeat(64)
        .encode_utf16()
        .chain([0])
        .flat_map(u16::to_le_bytes)
        .collect();
    let blob = vec![0x5au8; 4096];
    let t = Instant::now();
    std::thread::scope(|s| {
        for th in 0..threads {
            let (text, blob) = (&text, &blob);
            s.spawn(move || {
                for i in 0..sets / threads {
                    let path = format!(r"{ROOT}\T{th}\K{i}");
                    let h = create(&path);
                    set(h, "d", REG_DWORD, &(i as u32).to_le_bytes());
                    set(h, "d", REG_DWORD, &(i as u32 + 1).to_le_bytes());
                    set(h, "s", REG_SZ, text);
                    set(h, "b", REG_BINARY, blob);
                    assert_eq!(unsafe { RegDeleteValueW(h, w("s").as_ptr()) }, 0);
                    unsafe { RegCloseKey(h) };
                    let r = unsafe { RegDeleteTreeW(HKEY_LOCAL_MACHINE, w(&path).as_ptr()) };
                    assert_eq!(r, 0, "RegDeleteTreeW {path}");
                }
            });
        }
    });
    let reg_secs = t.elapsed().as_secs_f64();
    let done = sets / threads * threads;

    // 読み取りのみ (ドライバは照会を記録しない)
    let h = create(ROOT);
    set(h, "q", REG_DWORD, &7u32.to_le_bytes());
    unsafe { RegCloseKey(h) };
    let mut q: HKEY = std::ptr::null_mut();
    assert_eq!(
        unsafe {
            RegOpenKeyExW(
                HKEY_LOCAL_MACHINE,
                w(ROOT).as_ptr(),
                0,
                KEY_QUERY_VALUE,
                &mut q,
            )
        },
        0
    );
    let name = w("q");
    let t = Instant::now();
    for _ in 0..queries {
        let mut buf = [0u8; 4];
        let mut len = 4u32;
        unsafe {
            RegQueryValueExW(
                q,
                name.as_ptr(),
                std::ptr::null(),
                std::ptr::null_mut(),
                buf.as_mut_ptr(),
                &mut len,
            )
        };
    }
    let q_secs = t.elapsed().as_secs_f64();
    unsafe {
        RegCloseKey(q);
        RegDeleteTreeW(HKEY_LOCAL_MACHINE, w(ROOT).as_ptr());
    }

    println!(
        "reg: {done} sets in {reg_secs:.2}s = {:.0} sets/s ({:.1} us/set) | query: {queries} in {q_secs:.2}s = {:.2} us/query",
        done as f64 / reg_secs,
        reg_secs * 1e6 / done as f64,
        q_secs * 1e6 / queries as f64
    );
}
