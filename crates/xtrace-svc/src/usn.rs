//! NTFS の変更ジャーナル (USN ジャーナル) を読む。サービスが止まっていた間に変わったファイルを知るために使う
//!
//! ジャーナルにはボリューム上の変更 (作成・書き込み・名前の変更・削除など) が、何も動いていない間の分も
//! ファイル番号 (FRN) で残っている。大きさに上限があり、古い記録から消える。

use std::{
    fs::{File, OpenOptions},
    io,
    os::windows::io::{AsRawHandle, FromRawHandle},
};

use windows_sys::Win32::{
    Foundation::{HANDLE, INVALID_HANDLE_VALUE},
    Storage::FileSystem::{
        FILE_ID_DESCRIPTOR, FILE_ID_DESCRIPTOR_0, FileIdType, GetFinalPathNameByHandleW,
        GetVolumeInformationW, OpenFileById, VOLUME_NAME_NT,
    },
    System::{
        IO::DeviceIoControl,
        Ioctl::{
            FSCTL_QUERY_USN_JOURNAL, FSCTL_READ_USN_JOURNAL, READ_USN_JOURNAL_DATA_V0,
            USN_JOURNAL_DATA_V0, USN_REASON_DATA_EXTEND, USN_REASON_DATA_OVERWRITE,
            USN_REASON_DATA_TRUNCATION, USN_REASON_FILE_CREATE, USN_REASON_FILE_DELETE,
            USN_REASON_HARD_LINK_CHANGE, USN_REASON_RENAME_NEW_NAME, USN_REASON_RENAME_OLD_NAME,
        },
    },
};

/// 中身・名前・有無が変わったかもしれない理由だけを読む (属性・時刻・ACL だけの変更は読まない)
pub const REASONS: u32 = USN_REASON_DATA_OVERWRITE
    | USN_REASON_DATA_EXTEND
    | USN_REASON_DATA_TRUNCATION
    | USN_REASON_FILE_CREATE
    | USN_REASON_FILE_DELETE
    | USN_REASON_RENAME_OLD_NAME
    | USN_REASON_RENAME_NEW_NAME
    | USN_REASON_HARD_LINK_CHANGE;
pub const RENAME_OLD_NAME: u32 = USN_REASON_RENAME_OLD_NAME;

const FILE_ATTRIBUTE_DIRECTORY: u32 = 0x10;
const FILE_READ_ATTRIBUTES: u32 = 0x80;
const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000;
const READ_BUF: usize = 64 * 1024;

/// ジャーナルの今の状態
#[derive(Clone, Copy, Debug)]
pub struct Journal {
    /// ジャーナルを作り直すと変わる
    pub id: u64,
    /// これより前の記録はもう無い
    pub first: i64,
    /// 次に書かれる記録の位置 (ここまで読めば今に追いつく)
    pub next: i64,
}

/// ジャーナルの 1 件
#[derive(Debug)]
pub struct Change {
    /// ファイル番号 (GetFileInformationByHandle の nFileIndex と同じ値)
    pub frn: u64,
    pub parent: u64,
    pub time: i64,
    pub reason: u32,
    pub dir: bool,
    pub name: String,
}

/// ボリュームのハンドル (`\\.\C:`)
pub struct Volume {
    handle: File,
}

impl Volume {
    pub fn open(dos: &str) -> io::Result<Self> {
        let handle = OpenOptions::new().read(true).open(format!(r"\\.\{dos}"))?;
        Ok(Self { handle })
    }

    fn raw(&self) -> HANDLE {
        self.handle.as_raw_handle() as HANDLE
    }

    /// ジャーナルが無い (FAT など・無効にされている) ならエラー
    pub fn query(&self) -> io::Result<Journal> {
        let mut data = USN_JOURNAL_DATA_V0::default();
        let mut returned = 0u32;
        let ok = unsafe {
            DeviceIoControl(
                self.raw(),
                FSCTL_QUERY_USN_JOURNAL,
                std::ptr::null(),
                0,
                (&mut data as *mut USN_JOURNAL_DATA_V0).cast(),
                size_of::<USN_JOURNAL_DATA_V0>() as u32,
                &mut returned,
                std::ptr::null_mut(),
            )
        };
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(Journal {
            id: data.UsnJournalID,
            first: data.FirstUsn.max(data.LowestValidUsn),
            next: data.NextUsn,
        })
    }

    /// `from` から `to` の手前までの記録を順に渡す。`stop` が true を返したら途中でやめて Ok(false)
    pub fn read(
        &self,
        journal: u64,
        from: i64,
        to: i64,
        mut each: impl FnMut(Change),
        stop: impl Fn() -> bool,
    ) -> io::Result<bool> {
        let mut buf = vec![0u64; READ_BUF / 8]; // 8 バイト境界にそろえる
        let mut start = from;
        while start < to {
            if stop() {
                return Ok(false);
            }
            let req = READ_USN_JOURNAL_DATA_V0 {
                StartUsn: start,
                ReasonMask: REASONS,
                ReturnOnlyOnClose: 0,
                Timeout: 0,
                BytesToWaitFor: 0,
                UsnJournalID: journal,
            };
            let mut returned = 0u32;
            let ok = unsafe {
                DeviceIoControl(
                    self.raw(),
                    FSCTL_READ_USN_JOURNAL,
                    (&req as *const READ_USN_JOURNAL_DATA_V0).cast(),
                    size_of::<READ_USN_JOURNAL_DATA_V0>() as u32,
                    buf.as_mut_ptr().cast(),
                    READ_BUF as u32,
                    &mut returned,
                    std::ptr::null_mut(),
                )
            };
            if ok == 0 {
                return Err(io::Error::last_os_error());
            }
            let bytes: &[u8] =
                unsafe { std::slice::from_raw_parts(buf.as_ptr().cast(), returned as usize) };
            if bytes.len() < 8 {
                break;
            }
            let next = i64::from_le_bytes(bytes[..8].try_into().unwrap());
            let mut at = 8;
            while let Some(rec) = record(bytes, at) {
                at += rec.0;
                if let Some((usn, change)) = rec.1 {
                    if usn >= to {
                        return Ok(true);
                    }
                    each(change);
                }
            }
            if next <= start {
                break; // もう記録が無い
            }
            start = next;
        }
        Ok(true)
    }

    /// ボリュームのシリアル番号 (current_files.volume_serial と同じ値)
    pub fn serial(dos: &str) -> Option<u32> {
        let root: Vec<u16> = format!("{dos}\\").encode_utf16().chain([0]).collect();
        let mut serial = 0u32;
        let ok = unsafe {
            GetVolumeInformationW(
                root.as_ptr(),
                std::ptr::null_mut(),
                0,
                &mut serial,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                0,
            )
        };
        (ok != 0).then_some(serial)
    }

    /// ファイル番号から今の NT パス (`\Device\HarddiskVolume2\...`) と開いたファイルを得る。
    /// 消えていれば None。ハードリンクなら名前の 1 つだけ
    pub fn open_by_id(&self, frn: u64) -> Option<(String, File)> {
        let desc = FILE_ID_DESCRIPTOR {
            dwSize: size_of::<FILE_ID_DESCRIPTOR>() as u32,
            Type: FileIdType,
            Anonymous: FILE_ID_DESCRIPTOR_0 { FileId: frn as i64 },
        };
        let h = unsafe {
            OpenFileById(
                self.raw(),
                &desc,
                FILE_READ_ATTRIBUTES,
                7, // 読み・書き・削除をすべて許す
                std::ptr::null(),
                FILE_FLAG_BACKUP_SEMANTICS,
            )
        };
        if h == INVALID_HANDLE_VALUE || h.is_null() {
            return None;
        }
        let file = unsafe { File::from_raw_handle(h as _) };
        let mut buf = vec![0u16; 1024];
        loop {
            let n = unsafe {
                GetFinalPathNameByHandleW(h, buf.as_mut_ptr(), buf.len() as u32, VOLUME_NAME_NT)
            } as usize;
            if n == 0 {
                return None;
            }
            if n < buf.len() {
                return Some((String::from_utf16_lossy(&buf[..n]), file));
            }
            buf.resize(n + 1, 0);
        }
    }
}

/// `at` から 1 件読む: (この記録の長さ, (USN, 中身)。V2 以外の記録は None)。読み終えたら None
fn record(bytes: &[u8], at: usize) -> Option<(usize, Option<(i64, Change)>)> {
    let u16_at = |o: usize| u16::from_le_bytes(bytes[at + o..at + o + 2].try_into().unwrap());
    let u32_at = |o: usize| u32::from_le_bytes(bytes[at + o..at + o + 4].try_into().unwrap());
    let u64_at = |o: usize| u64::from_le_bytes(bytes[at + o..at + o + 8].try_into().unwrap());
    if at + 60 > bytes.len() {
        return None;
    }
    let len = u32_at(0) as usize;
    if len < 60 || at + len > bytes.len() {
        return None;
    }
    if u16_at(4) != 2 {
        return Some((len, None));
    }
    let (name_len, name_off) = (u16_at(56) as usize, u16_at(58) as usize);
    if name_off + name_len > len {
        return Some((len, None));
    }
    let name: Vec<u16> = bytes[at + name_off..at + name_off + name_len]
        .as_chunks::<2>()
        .0
        .iter()
        .map(|c| u16::from_le_bytes(*c))
        .collect();
    Some((
        len,
        Some((
            u64_at(24) as i64,
            Change {
                frn: u64_at(8),
                parent: u64_at(16),
                time: u64_at(32) as i64,
                reason: u32_at(40),
                dir: u32_at(52) & FILE_ATTRIBUTE_DIRECTORY != 0,
                name: String::from_utf16_lossy(&name),
            },
        )),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_v2_records() {
        // USN_RECORD_V2 を 1 件組み立てる
        let name: Vec<u8> = "a.txt".encode_utf16().flat_map(u16::to_le_bytes).collect();
        let len = (60 + name.len()).next_multiple_of(8);
        let mut rec = vec![0u8; len];
        rec[0..4].copy_from_slice(&(len as u32).to_le_bytes());
        rec[4..6].copy_from_slice(&2u16.to_le_bytes());
        rec[8..16].copy_from_slice(&0x0005_0000_0000_1234u64.to_le_bytes());
        rec[16..24].copy_from_slice(&5u64.to_le_bytes());
        rec[24..32].copy_from_slice(&4096i64.to_le_bytes());
        rec[32..40].copy_from_slice(&133_000_000_000_000_000i64.to_le_bytes());
        rec[40..44].copy_from_slice(&USN_REASON_DATA_EXTEND.to_le_bytes());
        rec[52..56].copy_from_slice(&0x20u32.to_le_bytes());
        rec[56..58].copy_from_slice(&(name.len() as u16).to_le_bytes());
        rec[58..60].copy_from_slice(&60u16.to_le_bytes());
        rec[60..60 + name.len()].copy_from_slice(&name);
        let (n, parsed) = record(&rec, 0).unwrap();
        assert_eq!(n, len);
        let (usn, c) = parsed.unwrap();
        assert_eq!(usn, 4096);
        assert_eq!(c.frn, 0x0005_0000_0000_1234);
        assert_eq!(c.parent, 5);
        assert_eq!(c.name, "a.txt");
        assert!(!c.dir);
        assert_eq!(c.reason, USN_REASON_DATA_EXTEND);
        assert!(record(&rec, len).is_none());
    }

    #[test]
    #[ignore = "管理者で実行する (ボリュームを開く)"]
    fn reads_the_system_volume() {
        let v = Volume::open("C:").unwrap();
        let j = v.query().unwrap();
        let mut n = 0;
        v.read(
            j.id,
            j.next.saturating_sub(1 << 20).max(j.first),
            j.next,
            |_| n += 1,
            || false,
        )
        .unwrap();
        println!("journal {:x}: {} .. {}, read {n}", j.id, j.first, j.next);
    }
}
