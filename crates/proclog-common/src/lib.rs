//! ドライバとユーザーモードサービスで共有する定義。
//!
//! カーネル側でもリンクされるので `no_std` かつ依存なし。
//! 構造体はすべて `#[repr(C)]` にして、将来 C 版ドライバに差し替えても
//! 同じバイナリレイアウトで通信できるようにする。

#![no_std]

/// デバイス名 (カーネル側)
pub const DEVICE_NAME: &str = r"\Device\ProcLog";
/// シンボリックリンク (カーネル側)
pub const SYMLINK_NAME: &str = r"\DosDevices\ProcLog";
/// ユーザーモードから CreateFile で開くパス
pub const USER_DEVICE_PATH: &str = r"\\.\ProcLog";

/// プロトコルのバージョン。構造体レイアウトを変えたら上げる。
pub const PROTOCOL_VERSION: u32 = 2;

/// 文字列フィールドの最大長 (UTF-16 コードユニット数)。超えた分は切り詰める。
pub const MAX_IMAGE_PATH: usize = 520;
pub const MAX_COMMAND_LINE: usize = 2048;
/// SID の最大バイト数 (`SECURITY_MAX_SID_SIZE`)
pub const MAX_SID: usize = 68;

/// `token_flags` のビット
pub const TOKEN_INFO_VALID: u32 = 1 << 0;
pub const TOKEN_ELEVATED: u32 = 1 << 1;

// ---- IOCTL ----------------------------------------------------------------

const FILE_DEVICE_UNKNOWN: u32 = 0x0000_0022;
const METHOD_BUFFERED: u32 = 0;
const FILE_READ_ACCESS: u32 = 0x0001;
const FILE_WRITE_ACCESS: u32 = 0x0002;

/// `CTL_CODE` マクロ相当
pub const fn ctl_code(device_type: u32, function: u32, method: u32, access: u32) -> u32 {
    (device_type << 16) | (access << 14) | (function << 2) | method
}

/// 入力: `u64` (ユーザーモードの Event HANDLE)。新着イベントがあるとドライバがシグナルする。
pub const IOCTL_PROCLOG_REGISTER_EVENT: u32 =
    ctl_code(FILE_DEVICE_UNKNOWN, 0x800, METHOD_BUFFERED, FILE_READ_ACCESS | FILE_WRITE_ACCESS);

/// 出力: `ReadEventsHeader` に続けて `ProcessEvent` が `count` 個。
pub const IOCTL_PROCLOG_READ_EVENTS: u32 =
    ctl_code(FILE_DEVICE_UNKNOWN, 0x801, METHOD_BUFFERED, FILE_READ_ACCESS);

// ---- イベント --------------------------------------------------------------

#[repr(u32)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EventKind {
    Create = 1,
    Exit = 2,
}

/// 1 プロセスイベント。固定長にしてリングバッファへそのまま積めるようにする。
#[repr(C)]
#[derive(Clone, Copy)]
pub struct ProcessEvent {
    /// `EventKind` の値
    pub kind: u32,
    pub pid: u32,
    pub parent_pid: u32,
    pub creator_pid: u32,
    pub creator_tid: u32,
    /// `PS_CREATE_NOTIFY_INFO.CreationStatus` (Create のみ)
    pub creation_status: i32,
    /// `PsGetProcessExitStatus` の値 (Exit のみ)
    pub exit_status: i32,
    pub _reserved: u32,
    /// `KeQuerySystemTimePrecise` の値 (FILETIME, UTC)
    pub timestamp: i64,
    /// 実際の文字数 (切り詰め後)
    pub image_path_len: u16,
    pub command_line_len: u16,
    /// 切り詰めが発生したら bit0=image, bit1=cmdline
    pub truncated: u32,
    // ---- 以下 v2 (Create のみ。新プロセスのプライマリトークンから取得) ----
    /// `TOKEN_INFO_VALID` | `TOKEN_ELEVATED`
    pub token_flags: u32,
    /// Windows のセッション ID (0 = サービス, 1 以上 = ログオンセッション)
    pub win_session_id: u32,
    /// 整合性レベルの RID (0x1000 Low / 0x2000 Medium / 0x3000 High / 0x4000 System)
    pub integrity_rid: u32,
    /// `user_sid` の有効バイト数 (0 なら取得失敗)
    pub user_sid_len: u32,
    /// バイナリ SID
    pub user_sid: [u8; MAX_SID],
    pub _reserved2: u32,
    pub image_path: [u16; MAX_IMAGE_PATH],
    pub command_line: [u16; MAX_COMMAND_LINE],
}

impl ProcessEvent {
    pub const fn zeroed() -> Self {
        Self {
            kind: 0,
            pid: 0,
            parent_pid: 0,
            creator_pid: 0,
            creator_tid: 0,
            creation_status: 0,
            exit_status: 0,
            _reserved: 0,
            timestamp: 0,
            image_path_len: 0,
            command_line_len: 0,
            truncated: 0,
            token_flags: 0,
            win_session_id: 0,
            integrity_rid: 0,
            user_sid_len: 0,
            user_sid: [0; MAX_SID],
            _reserved2: 0,
            image_path: [0; MAX_IMAGE_PATH],
            command_line: [0; MAX_COMMAND_LINE],
        }
    }

    pub fn image_path(&self) -> &[u16] {
        &self.image_path[..(self.image_path_len as usize).min(MAX_IMAGE_PATH)]
    }

    pub fn command_line(&self) -> &[u16] {
        &self.command_line[..(self.command_line_len as usize).min(MAX_COMMAND_LINE)]
    }

    pub fn user_sid(&self) -> &[u8] {
        &self.user_sid[..(self.user_sid_len as usize).min(MAX_SID)]
    }
}

/// `IOCTL_PROCLOG_READ_EVENTS` の出力バッファ先頭
#[repr(C)]
#[derive(Clone, Copy, Default, Debug)]
pub struct ReadEventsHeader {
    pub version: u32,
    /// 後続の `ProcessEvent` の個数
    pub count: u32,
    /// ドライバ起動以降にキューあふれで捨てたイベント数 (累計)
    pub dropped_total: u64,
}

// レイアウトが意図せず変わったらコンパイルエラーにする
const _: () = assert!(core::mem::size_of::<ReadEventsHeader>() == 16);
const _: () = assert!(
    core::mem::size_of::<ProcessEvent>() == 136 + (MAX_IMAGE_PATH + MAX_COMMAND_LINE) * 2
);
const _: () = assert!(core::mem::offset_of!(ProcessEvent, user_sid) == 64);
const _: () = assert!(core::mem::offset_of!(ProcessEvent, image_path) == 136);
const _: () = assert!(core::mem::offset_of!(ProcessEvent, timestamp) == 32);

/// ASCII 文字列を UTF-16 配列に変換する (カーネル側の UNICODE_STRING 定数用)
pub const fn ascii_to_utf16<const N: usize>(s: &str) -> [u16; N] {
    let bytes = s.as_bytes();
    assert!(bytes.len() == N);
    let mut out = [0u16; N];
    let mut i = 0;
    while i < N {
        assert!(bytes[i] < 0x80);
        out[i] = bytes[i] as u16;
        i += 1;
    }
    out
}
