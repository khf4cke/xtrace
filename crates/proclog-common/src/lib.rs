//! ドライバとユーザーモードで共有する定義 (no_std)。
//! 構造体は `#[repr(C)]` で固定レイアウトにする。

#![no_std]

/// デバイス名 (カーネル側)
pub const DEVICE_NAME: &str = r"\Device\ProcLog";
/// シンボリックリンク (カーネル側)
pub const SYMLINK_NAME: &str = r"\DosDevices\ProcLog";
/// ユーザーモードから CreateFile で開くパス
pub const USER_DEVICE_PATH: &str = r"\\.\ProcLog";

/// プロトコルのバージョン。構造体レイアウトを変えたら上げる。
pub const PROTOCOL_VERSION: u32 = 3;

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

/// 出力: `ReadEventsHeader` に続けて `FileEvent` が `count` 個。通知は REGISTER_EVENT と同じ Event。
pub const IOCTL_PROCLOG_READ_FILE_EVENTS: u32 =
    ctl_code(FILE_DEVICE_UNKNOWN, 0x802, METHOD_BUFFERED, FILE_READ_ACCESS);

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

// ---- ファイル操作イベント --------------------------------------------------

/// パスの最大長 (UTF-16 コードユニット数)
pub const MAX_FILE_PATH: usize = 520;

#[repr(u32)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FileOp {
    /// 作成/オープン (成功したもののみ)
    Create = 1,
    /// ハンドルを閉じるまでの書き込みの集計 (cleanup 時に 1 件)
    Write = 2,
    /// 削除の指定 (FileDispositionInformation)
    Delete = 3,
    /// 名前変更 (`new_path` が変更後)
    Rename = 4,
}

/// `FileEvent::flags` のビット
pub const FILE_FLAG_DIRECTORY: u32 = 1 << 0;
pub const FILE_FLAG_PATH_TRUNCATED: u32 = 1 << 1;
pub const FILE_FLAG_NEW_PATH_TRUNCATED: u32 = 1 << 2;
/// FILE_DELETE_ON_CLOSE 付きで開いた
pub const FILE_FLAG_DELETE_ON_CLOSE: u32 = 1 << 3;

/// 1 ファイル操作イベント (固定長)
#[repr(C)]
#[derive(Clone, Copy)]
pub struct FileEvent {
    /// `FileOp` の値
    pub op: u32,
    /// 操作したプロセス (FltGetRequestorProcessId)
    pub pid: u32,
    /// 操作の NTSTATUS
    pub status: i32,
    pub flags: u32,
    /// FILETIME (UTC)
    pub timestamp: i64,
    /// Create: 要求したアクセス権
    pub desired_access: u32,
    /// Create: CreateOptions (上位 8 ビットが CreateDisposition)
    pub create_options: u32,
    /// Create: IoStatus.Information (0 上書き置換 / 1 オープン / 2 作成 / 3 上書き)
    pub create_result: u32,
    /// Write: 書き込み回数
    pub write_count: u32,
    /// Write: 書き込んだバイト数の合計
    pub write_bytes: u64,
    pub path_len: u16,
    pub new_path_len: u16,
    pub _reserved: u32,
    pub path: [u16; MAX_FILE_PATH],
    pub new_path: [u16; MAX_FILE_PATH],
}

impl FileEvent {
    pub fn path(&self) -> &[u16] {
        &self.path[..(self.path_len as usize).min(MAX_FILE_PATH)]
    }

    pub fn new_path(&self) -> &[u16] {
        &self.new_path[..(self.new_path_len as usize).min(MAX_FILE_PATH)]
    }
}

const _: () = assert!(core::mem::size_of::<FileEvent>() == 56 + MAX_FILE_PATH * 4);
const _: () = assert!(core::mem::offset_of!(FileEvent, path) == 56);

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
