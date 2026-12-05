//! ドライバとユーザーモードで共有する定義 (no_std)。
//! 構造体は `#[repr(C)]` で固定レイアウトにする。

#![no_std]

pub mod protect;

/// デバイス名 (カーネル側)
pub const DEVICE_NAME: &str = r"\Device\XTrace";
/// シンボリックリンク (カーネル側)
pub const SYMLINK_NAME: &str = r"\DosDevices\XTrace";
/// ユーザーモードから CreateFile で開くパス
pub const USER_DEVICE_PATH: &str = r"\\.\XTrace";

/// プロトコルのバージョン。構造体レイアウトを変えたら上げる。
pub const PROTOCOL_VERSION: u32 = 1;

/// DB のスキーマの版 (SQLite の `PRAGMA user_version`)。6 つの DB で共通。表や列を変えたら上げ、
/// サービスに前の版からの移行を書く
pub const DB_SCHEMA_VERSION: i64 = 1;
/// xtrace の DB の印 (SQLite の `PRAGMA application_id`、"xtrc")。初版より前の試作の DB には無い
pub const DB_APPLICATION_ID: i32 = 0x7874_7263;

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
const METHOD_OUT_DIRECT: u32 = 2;
const FILE_READ_ACCESS: u32 = 0x0001;
const FILE_WRITE_ACCESS: u32 = 0x0002;

/// `CTL_CODE` マクロ相当
pub const fn ctl_code(device_type: u32, function: u32, method: u32, access: u32) -> u32 {
    (device_type << 16) | (access << 14) | (function << 2) | method
}

/// 入力: `u64` (ユーザーモードの Event HANDLE)。新着イベントがあるとドライバがシグナルする。
pub const IOCTL_XTRACE_REGISTER_EVENT: u32 = ctl_code(
    FILE_DEVICE_UNKNOWN,
    0x800,
    METHOD_BUFFERED,
    FILE_READ_ACCESS | FILE_WRITE_ACCESS,
);

/// 出力: `ReadEventsHeader` に続けて `ProcessEvent` が `count` 個。
pub const IOCTL_XTRACE_READ_EVENTS: u32 = ctl_code(
    FILE_DEVICE_UNKNOWN,
    0x801,
    METHOD_BUFFERED,
    FILE_READ_ACCESS,
);

/// 出力: `ReadEventsHeader` に続けて `FileEvent` が `count` 個。通知は REGISTER_EVENT と同じ Event。
pub const IOCTL_XTRACE_READ_FILE_EVENTS: u32 = ctl_code(
    FILE_DEVICE_UNKNOWN,
    0x802,
    METHOD_BUFFERED,
    FILE_READ_ACCESS,
);

/// 出力: `ReadEventsHeader` に続けて可変長の `RegEventHeader` レコードが `count` 個。
/// 出力バッファは `REG_MAX_RECORD` 以上にすること。大きいので METHOD_OUT_DIRECT (MDL) で受け渡す。
pub const IOCTL_XTRACE_READ_REG_EVENTS: u32 = ctl_code(
    FILE_DEVICE_UNKNOWN,
    0x803,
    METHOD_OUT_DIRECT,
    FILE_READ_ACCESS,
);

/// 出力: `ReadEventsHeader` に続けて `ImageEvent` が `count` 個。通知は REGISTER_EVENT と同じ Event。
pub const IOCTL_XTRACE_READ_IMAGE_EVENTS: u32 = ctl_code(
    FILE_DEVICE_UNKNOWN,
    0x804,
    METHOD_BUFFERED,
    FILE_READ_ACCESS,
);

/// 出力: `ReadEventsHeader` に続けて `NetEvent` が `count` 個。
/// WFP のコールアウトは DISPATCH_LEVEL で動くので Event での通知はせず、サービスが定期的に読む。
pub const IOCTL_XTRACE_READ_NET_EVENTS: u32 = ctl_code(
    FILE_DEVICE_UNKNOWN,
    0x805,
    METHOD_BUFFERED,
    FILE_READ_ACCESS,
);

/// 出力: `ReadEventsHeader` に続けて可変長の通信内容のレコード (`NetDataHeader` + データ) が `count` 個。
/// `dropped_total` は入りきらずに捨てたバイト数 (累計)。大きいので METHOD_OUT_DIRECT
pub const IOCTL_XTRACE_READ_NET_DATA: u32 = ctl_code(
    FILE_DEVICE_UNKNOWN,
    0x806,
    METHOD_OUT_DIRECT,
    FILE_READ_ACCESS,
);

/// 出力: `ReadEventsHeader` に続けて IP パケットのレコード (`NetDataHeader` + IP ヘッダから始まるパケット) が `count` 個。
/// WFP の IP パケット層 (INBOUND/OUTBOUND_IPPACKET) で見た本物のパケット。`flow_id` と `offset` は 0、
/// `protocol` は IP のバージョン (4 / 6)、`flags` に `NET_DATA_PACKET`。`dropped_total` は捨てたバイト数 (累計)
pub const IOCTL_XTRACE_READ_NET_PACKETS: u32 = ctl_code(
    FILE_DEVICE_UNKNOWN,
    0x808,
    METHOD_OUT_DIRECT,
    FILE_READ_ACCESS,
);

/// 入力: `NetConfig`。通信内容を保存する量を変える
pub const IOCTL_XTRACE_SET_NET_CONFIG: u32 = ctl_code(
    FILE_DEVICE_UNKNOWN,
    0x807,
    METHOD_BUFFERED,
    FILE_READ_ACCESS | FILE_WRITE_ACCESS,
);

/// v10 出力: `protect::UnlockState` (守りの状態と、解除の署名に使う nonce)。呼ぶたびに nonce を作り直す
pub const IOCTL_XTRACE_GET_CHALLENGE: u32 = ctl_code(
    FILE_DEVICE_UNKNOWN,
    0x809,
    METHOD_BUFFERED,
    FILE_READ_ACCESS | FILE_WRITE_ACCESS,
);

/// v10 入力: 直前の GET_CHALLENGE の nonce への署名 (`protect::SIGNATURE_LEN` バイト)。
/// 正しければ `protect::UNLOCK_SECONDS` の間だけ守りを外す。正しくなければ STATUS_ACCESS_DENIED
pub const IOCTL_XTRACE_UNLOCK: u32 = ctl_code(
    FILE_DEVICE_UNKNOWN,
    0x80A,
    METHOD_BUFFERED,
    FILE_READ_ACCESS | FILE_WRITE_ACCESS,
);

/// v10: すぐに守りに戻す (入出力なし)
pub const IOCTL_XTRACE_LOCK: u32 = ctl_code(
    FILE_DEVICE_UNKNOWN,
    0x80B,
    METHOD_BUFFERED,
    FILE_READ_ACCESS | FILE_WRITE_ACCESS,
);

/// v10 出力: `protect::UnlockState` (nonce は 0。作り直さない)。サービスが停止の要求を断るかの判断に使う
pub const IOCTL_XTRACE_GET_LOCK_STATE: u32 = ctl_code(
    FILE_DEVICE_UNKNOWN,
    0x80C,
    METHOD_BUFFERED,
    FILE_READ_ACCESS,
);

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
    // ---- 以下 Create のみ (新プロセスのプライマリトークンから取得) ----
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

/// `IOCTL_XTRACE_READ_EVENTS` の出力バッファ先頭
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
    /// 属性・タイムスタンプの変更 (FileBasicInformation)。`times` と `info` (属性)
    SetBasic = 5,
    /// サイズの変更 (FileEndOfFileInformation)。`info` が新しいサイズ
    SetSize = 6,
    /// ハードリンクの作成 (`new_path` が作ったリンク)
    HardLink = 7,
    /// セキュリティ記述子の変更 (IRP_MJ_SET_SECURITY)。`info` が SECURITY_INFORMATION
    SetSecurity = 8,
}

/// `FileEvent::flags` のビット
pub const FILE_FLAG_DIRECTORY: u32 = 1 << 0;
pub const FILE_FLAG_PATH_TRUNCATED: u32 = 1 << 1;
pub const FILE_FLAG_NEW_PATH_TRUNCATED: u32 = 1 << 2;
/// FILE_DELETE_ON_CLOSE 付きで開いた
pub const FILE_FLAG_DELETE_ON_CLOSE: u32 = 1 << 3;
/// 書き込み可能なセクションを作った (メモリマップトファイル経由の書き込み。バイト数は数えられない)
pub const FILE_FLAG_MAPPED_WRITE: u32 = 1 << 4;
/// 削除指定を取り消した (Delete で DeleteFile = FALSE)
pub const FILE_FLAG_DELETE_CLEARED: u32 = 1 << 5;
/// `volume_serial` / `file_id` が有効
pub const FILE_FLAG_HAS_FILE_ID: u32 = 1 << 6;
/// 正規化した名前を取れず、呼び出し元が渡した名前をそのまま入れた (失敗した作成など)
pub const FILE_FLAG_RAW_NAME: u32 = 1 << 7;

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
    /// FileIdInformation のボリュームシリアル番号 (FILE_FLAG_HAS_FILE_ID のとき有効)
    pub volume_serial: u64,
    /// 128 ビットのファイル ID。名前変更・移動をまたいで同じファイルを追うのに使う
    pub file_id: [u8; 16],
    /// 操作ごとの値: SetBasic は属性、SetSize は新しいサイズ、SetSecurity は SECURITY_INFORMATION
    pub info: u64,
    /// SetBasic: 作成・最終アクセス・最終書き込み・変更の各時刻 (0 = 変更なし, -1 = 自動更新を止める)
    pub times: [i64; 4],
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

const _: () = assert!(core::mem::size_of::<FileEvent>() == 120 + MAX_FILE_PATH * 4);
const _: () = assert!(core::mem::offset_of!(FileEvent, path) == 120);

// ---- イメージ (exe / DLL / ドライバ) の読み込みイベント ----------------------

// `ImageEvent::properties` (IMAGE_INFO.Properties) のビット
/// カーネルのイメージ (ドライバ)。`pid` は 0
pub const IMAGE_PROP_SYSTEM_MODE: u32 = 1 << 8;
/// アーキテクチャが違う (64 ビット OS 上の 32 ビット用など)
pub const IMAGE_PROP_MACHINE_MISMATCH: u32 = 1 << 11;
/// 一部だけのマップ
pub const IMAGE_PROP_PARTIAL_MAP: u32 = 1 << 19;

/// 署名レベル (SE_SIGNING_LEVEL_*: 0 未確認 / 1 署名なし / 4 Authenticode / 6 Store /
/// 7 Antimalware / 8 Microsoft / 12 Windows / 14 Windows TCB など)
pub const fn image_signature_level(properties: u32) -> u32 {
    (properties >> 12) & 0xF
}

/// 署名の種類 (SE_IMAGE_SIGNATURE_TYPE: 0 なし / 1 埋め込み / 2 カタログ / 3 キャッシュ /
/// 4 カタログのキャッシュ / 5 ハッシュのキャッシュ)
pub const fn image_signature_type(properties: u32) -> u32 {
    (properties >> 16) & 0x7
}

/// `ImageEvent::flags` のビット
pub const IMAGE_FLAG_PATH_TRUNCATED: u32 = 1 << 0;
/// OS が名前を渡さなかった
pub const IMAGE_FLAG_NO_NAME: u32 = 1 << 1;

/// 1 イメージ読み込みイベント (固定長)
#[repr(C)]
#[derive(Clone, Copy)]
pub struct ImageEvent {
    /// 読み込んだプロセス (カーネルのイメージは 0)
    pub pid: u32,
    /// IMAGE_INFO.Properties (IMAGE_PROP_* と署名レベル・種類)
    pub properties: u32,
    /// FILETIME (UTC)
    pub timestamp: i64,
    pub image_base: u64,
    pub image_size: u64,
    pub path_len: u16,
    pub _reserved: u16,
    /// IMAGE_FLAG_*
    pub flags: u32,
    /// OS が渡した名前 (`\Device\HarddiskVolume3\...` や `\SystemRoot\...` の形)
    pub path: [u16; MAX_FILE_PATH],
}

impl ImageEvent {
    pub fn path(&self) -> &[u16] {
        &self.path[..(self.path_len as usize).min(MAX_FILE_PATH)]
    }
}

const _: () = assert!(core::mem::size_of::<ImageEvent>() == 40 + MAX_FILE_PATH * 2);
const _: () = assert!(core::mem::offset_of!(ImageEvent, path) == 40);

// ---- ネットワークイベント ------------------------------------------------

/// 通信の始まり (WFP の ALE_FLOW_ESTABLISHED。TCP は接続確立、UDP などは最初のパケット)
pub const NET_KIND_FLOW: u32 = 1;
/// 通信の終わり (WFP がフローを消した時。bytes_out / bytes_in が入る)
pub const NET_KIND_END: u32 = 2;

/// 外向き (このマシンから始めた通信)
pub const NET_DIR_OUTBOUND: u8 = 0;
/// 内向き (相手から始めた通信)
pub const NET_DIR_INBOUND: u8 = 1;

/// ループバック (FWP_CONDITION_FLAG_IS_LOOPBACK)
pub const NET_FLAG_LOOPBACK: u32 = 1 << 0;
/// PID が取れなかった
pub const NET_FLAG_NO_PID: u32 = 1 << 1;
/// WFP の PID は System だったが、通信の始まりを処理していたスレッドのプロセスに直した (ping などの外向きの ICMP)
pub const NET_FLAG_PID_FROM_THREAD: u32 = 1 << 2;

/// 1 ネットワークイベント (固定長)。アドレスはネットワークバイトオーダー (IPv4 は先頭 4 バイト)。
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct NetEvent {
    /// FILETIME (UTC)
    pub timestamp: i64,
    /// WFP のフローハンドル (同じ通信の後続イベントと対応付ける)
    pub flow_id: u64,
    pub pid: u32,
    /// NET_KIND_*
    pub kind: u32,
    /// 4 か 6
    pub ip_version: u8,
    /// IP のプロトコル番号 (6 = TCP、17 = UDP、1 = ICMP など)
    pub protocol: u8,
    /// NET_DIR_*
    pub direction: u8,
    pub _reserved: u8,
    /// NET_FLAG_*
    pub flags: u32,
    pub local_port: u16,
    pub remote_port: u16,
    pub _reserved2: u32,
    pub local_addr: [u8; 16],
    pub remote_addr: [u8; 16],
    /// NET_KIND_END: 送ったデータのバイト数 (TCP はストリーム、UDP などはペイロード)
    pub bytes_out: u64,
    /// NET_KIND_END: 受け取ったデータのバイト数
    pub bytes_in: u64,
}

const _: () = assert!(core::mem::size_of::<NetEvent>() == 88);

/// 通信内容の 1 レコードの先頭 (8 バイト境界。後ろに `length` バイトのデータと詰め物)
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct NetDataHeader {
    /// 詰め物を含むレコード全体の長さ (8 の倍数)
    pub record_len: u32,
    /// データのバイト数
    pub length: u32,
    /// FILETIME (UTC)
    pub timestamp: i64,
    pub flow_id: u64,
    /// この向きで何バイト目からか (TCP はストリーム上の位置、UDP などはそれまでのペイロードの合計)
    pub offset: u64,
    /// NET_DIR_OUTBOUND (送信) / NET_DIR_INBOUND (受信)
    pub direction: u8,
    pub protocol: u8,
    /// NET_DATA_*
    pub flags: u16,
    /// この通知の本来のバイト数 (上限や切り詰めで `length` より大きいことがある)
    pub original_length: u32,
}

const _: () = assert!(core::mem::size_of::<NetDataHeader>() == 40);

/// データグラム (UDP など。1 レコードが 1 パケット)
pub const NET_DATA_DATAGRAM: u16 = 1 << 0;
/// 保存の上限などで後ろを切り詰めた
pub const NET_DATA_TRUNCATED: u16 = 1 << 1;
/// IP パケット層のパケット (`IOCTL_XTRACE_READ_NET_PACKETS`)
pub const NET_DATA_PACKET: u16 = 1 << 2;
/// 受信のパケットで IP ヘッダの前に戻れず、トランスポートヘッダから始まる
pub const NET_DATA_NO_IP_HEADER: u16 = 1 << 3;
/// (サービスが付ける) ICMP / ICMPv6 のエラー (宛先到達不能・TTL 切れなど) で、中の元のパケットから通信に紐付けた
pub const NET_DATA_ICMP_ERROR: u16 = 1 << 4;

/// `IOCTL_XTRACE_SET_NET_CONFIG` の入力
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct NetConfig {
    /// 1 通信・片方向あたり保存するバイト数 (0 = 保存しない、u32::MAX = 上限なし)
    pub capture_bytes: u32,
    /// v9: IP パケットを 1 つあたり何バイトまで保存するか (0 = パケットを取らない)
    pub packet_bytes: u32,
}

// ---- レジストリ操作イベント ------------------------------------------------

#[repr(u32)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RegOp {
    /// キーの新規作成 (既存キーのオープンは含まない)
    CreateKey = 1,
    /// 値の書き込み
    SetValue = 2,
    /// キーの削除
    DeleteKey = 3,
    /// 値の削除
    DeleteValue = 4,
    /// キーの名前変更 (value_name に新しい名前 (末尾の要素だけ) が入る)
    RenameKey = 5,
}

/// キーパスの最大長 (UTF-16 コードユニット数)。NT パス (`\REGISTRY\MACHINE\...`)。
pub const REG_MAX_KEY: usize = 2048;
/// 値の名前の最大長 (レジストリの上限 16383 文字)
pub const REG_MAX_VALUE_NAME: usize = 16383;
/// 保存する値データの最大バイト数。超えた分は切り詰めて `data_original_len` に元の長さを残す。
pub const REG_MAX_DATA: usize = 1 << 20;

/// `RegEventHeader::flags` のビット
pub const REG_FLAG_KEY_TRUNCATED: u32 = 1 << 0;
pub const REG_FLAG_NAME_TRUNCATED: u32 = 1 << 1;
pub const REG_FLAG_DATA_TRUNCATED: u32 = 1 << 2;
/// 呼び出し元のバッファを読めなかった (値の名前/データは空)
pub const REG_FLAG_UNREADABLE: u32 = 1 << 3;
/// キー名を取得できなかった
pub const REG_FLAG_NO_KEY_NAME: u32 = 1 << 4;
/// 変更前の値を取得できた (SetValue: 上書きされた値 / DeleteValue: 消された値)。old_* が有効
pub const REG_FLAG_HAS_OLD: u32 = 1 << 5;
/// 変更前の値を切り詰めた
pub const REG_FLAG_OLD_TRUNCATED: u32 = 1 << 6;
/// キーの削除に伴って消えた値 (DeleteValue として、DeleteKey の前に出す)
pub const REG_FLAG_WITH_KEY: u32 = 1 << 7;
/// キー削除時の値の一覧が上限 (件数/サイズ) で途中までしか取れなかった (DeleteKey に付く)
pub const REG_FLAG_SNAPSHOT_INCOMPLETE: u32 = 1 << 8;

/// 可変長レコードの先頭。後ろに key (UTF-16) → value_name (UTF-16) → data → old_data (バイト列) が続き、
/// 全体を 8 バイト境界に揃えた長さが `size`。
#[repr(C)]
#[derive(Clone, Copy, Default, Debug)]
pub struct RegEventHeader {
    /// パディング込みのレコード全体のバイト数 (8 の倍数)
    pub size: u32,
    /// `RegOp` の値
    pub op: u32,
    /// 操作したプロセス
    pub pid: u32,
    /// 操作の NTSTATUS
    pub status: i32,
    /// FILETIME (UTC)
    pub timestamp: i64,
    pub flags: u32,
    /// SetValue: REG_SZ などの型
    pub value_type: u32,
    /// 後続の data のバイト数 (切り詰め後)
    pub data_len: u32,
    /// SetValue: 元のデータサイズ
    pub data_original_len: u32,
    /// key の UTF-16 コードユニット数
    pub key_len: u16,
    /// value_name の UTF-16 コードユニット数
    pub value_name_len: u16,
    pub _reserved: u32,
    /// 変更前の値の型 (REG_FLAG_HAS_OLD のとき)
    pub old_value_type: u32,
    /// 後続の old_data のバイト数 (切り詰め後)
    pub old_data_len: u32,
    /// 変更前の値の元のサイズ
    pub old_data_original_len: u32,
    pub _reserved2: u32,
}

impl RegEventHeader {
    pub const SIZE: usize = core::mem::size_of::<Self>();

    /// ヘッダと可変部からレコード全体のバイト数を求める
    pub const fn record_size(
        key_len: usize,
        value_name_len: usize,
        data_len: usize,
        old_data_len: usize,
    ) -> usize {
        (Self::SIZE + (key_len + value_name_len) * 2 + data_len + old_data_len + 7) & !7
    }
}

/// 1 レコードの最大バイト数
pub const REG_MAX_RECORD: usize =
    RegEventHeader::record_size(REG_MAX_KEY, REG_MAX_VALUE_NAME, REG_MAX_DATA, REG_MAX_DATA);

const _: () = assert!(RegEventHeader::SIZE == 64);
const _: () = assert!(core::mem::offset_of!(RegEventHeader, timestamp) == 16);

// レイアウトが意図せず変わったらコンパイルエラーにする
const _: () = assert!(core::mem::size_of::<ReadEventsHeader>() == 16);
const _: () =
    assert!(core::mem::size_of::<ProcessEvent>() == 136 + (MAX_IMAGE_PATH + MAX_COMMAND_LINE) * 2);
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
