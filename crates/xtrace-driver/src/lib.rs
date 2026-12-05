//! xtrace カーネルドライバ: プロセスの起動/終了をリングバッファに積み、IOCTL で渡す。
//! 文字列がページング可能なメモリにあり得るので、ロックはスピンロックでなく KGUARDED_MUTEX。

#![no_std]

mod fileops;
mod flt;
mod imageops;
mod netops;
mod protect;
mod regops;
mod wfp_sys;

#[cfg(not(test))]
extern crate wdk_panic;

#[cfg(not(test))]
use wdk_alloc::WdkAllocator;

#[cfg(not(test))]
#[global_allocator]
static GLOBAL_ALLOCATOR: WdkAllocator = WdkAllocator;

use core::{mem::size_of, ptr};

use wdk_sys::{
    _MODE, _TOKEN_INFORMATION_CLASS, BOOLEAN, DEVICE_OBJECT, DRIVER_OBJECT, EVENT_MODIFY_STATE,
    ExEventObjectType, FILE_DEVICE_SECURE_OPEN, FILE_DEVICE_UNKNOWN, GUID, HANDLE, IO_NO_INCREMENT,
    IO_STACK_LOCATION, IRP, IRP_MJ_CLEANUP, IRP_MJ_CLOSE, IRP_MJ_CREATE, IRP_MJ_DEVICE_CONTROL,
    KGUARDED_MUTEX, LARGE_INTEGER, NTSTATUS, OBJ_KERNEL_HANDLE, PCUNICODE_STRING, PDEVICE_OBJECT,
    PDRIVER_OBJECT, PEPROCESS, PFILE_OBJECT, POOL_FLAG_PAGED, PPS_CREATE_NOTIFY_INFO, PRKEVENT,
    PVOID, STATUS_BUFFER_TOO_SMALL, STATUS_INSUFFICIENT_RESOURCES, STATUS_INVALID_DEVICE_REQUEST,
    STATUS_INVALID_PARAMETER, STATUS_SUCCESS, SeTokenObjectType, TOKEN_ELEVATION,
    TOKEN_INFORMATION_CLASS, TOKEN_MANDATORY_LABEL, TOKEN_QUERY, TOKEN_USER, UNICODE_STRING,
    ntddk::{
        DbgPrint, ExAllocatePool2, ExFreePoolWithTag, IoCreateSymbolicLink, IoDeleteDevice,
        IoDeleteSymbolicLink, IofCompleteRequest, KeAcquireGuardedMutex, KeInitializeGuardedMutex,
        KeQuerySystemTimePrecise, KeReleaseGuardedMutex, KeSetEvent, ObOpenObjectByPointer,
        ObReferenceObjectByHandle, ObfDereferenceObject, PsGetCurrentProcessId,
        PsGetProcessExitStatus, PsReferencePrimaryToken, PsSetCreateProcessNotifyRoutineEx,
        RtlLengthSid, RtlSubAuthorityCountSid, RtlSubAuthoritySid, ZwClose,
        ZwQueryInformationToken,
    },
};
use xtrace_common::{
    EventKind, IOCTL_XTRACE_GET_CHALLENGE, IOCTL_XTRACE_GET_LOCK_STATE, IOCTL_XTRACE_LOCK,
    IOCTL_XTRACE_READ_EVENTS, IOCTL_XTRACE_READ_FILE_EVENTS, IOCTL_XTRACE_READ_IMAGE_EVENTS,
    IOCTL_XTRACE_READ_NET_DATA, IOCTL_XTRACE_READ_NET_EVENTS, IOCTL_XTRACE_READ_NET_PACKETS,
    IOCTL_XTRACE_READ_REG_EVENTS, IOCTL_XTRACE_REGISTER_EVENT, IOCTL_XTRACE_SET_NET_CONFIG,
    IOCTL_XTRACE_UNLOCK, MAX_COMMAND_LINE, MAX_IMAGE_PATH, MAX_SID, PROTOCOL_VERSION, ProcessEvent,
    ReadEventsHeader, TOKEN_ELEVATED, TOKEN_INFO_VALID,
};

const STATUS_ACCESS_DENIED: NTSTATUS = 0xC000_0022_u32 as NTSTATUS;
/// アンロードを断る (fltKernel.h の STATUS_FLT_DO_NOT_DETACH)
const STATUS_FLT_DO_NOT_DETACH: NTSTATUS = 0xC01C_0010_u32 as NTSTATUS;
const TRUE: BOOLEAN = 1;
const FALSE: BOOLEAN = 0;

/// リングバッファのイベント数。1 件 ~5KB なので 1024 件で ~5MB (ページプール)。
const QUEUE_CAPACITY: usize = 1024;
/// プールタグ (poolmon / !pool で "XTrc" と表示される)
const POOL_TAG: u32 = u32::from_le_bytes(*b"XTrc");

/// デバイスの ACL: SYSTEM と (昇格済みの) Administrators だけがフルアクセス。
/// 一般ユーザーや UAC で昇格していない管理者は `\\.\XTrace` を開けない。
const DEVICE_SDDL_STR: &str = "D:P(A;;GA;;;SY)(A;;GA;;;BA)";
static DEVICE_SDDL_W: [u16; DEVICE_SDDL_STR.len()] = xtrace_common::ascii_to_utf16(DEVICE_SDDL_STR);

/// このドライバ固有のデバイスクラス GUID {6b1f3c8e-4d2a-4f7b-9a51-2c7e8d0f1a37}
static DEVICE_CLASS_GUID: GUID = GUID {
    Data1: 0x6b1f_3c8e,
    Data2: 0x4d2a,
    Data3: 0x4f7b,
    Data4: [0x9a, 0x51, 0x2c, 0x7e, 0x8d, 0x0f, 0x1a, 0x37],
};

unsafe extern "C" {
    /// wdmsec.h の `IoCreateDeviceSecure` (マクロで WdmlibIoCreateDeviceSecure に置き換わる)
    #[link_name = "WdmlibIoCreateDeviceSecure"]
    fn IoCreateDeviceSecure(
        driver_object: PDRIVER_OBJECT,
        device_extension_size: u32,
        device_name: *mut UNICODE_STRING,
        device_type: u32,
        device_characteristics: u32,
        exclusive: BOOLEAN,
        default_sddl: *const UNICODE_STRING,
        device_class_guid: *const GUID,
        device_object: *mut PDEVICE_OBJECT,
    ) -> NTSTATUS;
}

const DEVICE_NAME_STR: &str = xtrace_common::DEVICE_NAME;
const SYMLINK_NAME_STR: &str = xtrace_common::SYMLINK_NAME;
static DEVICE_NAME_W: [u16; DEVICE_NAME_STR.len()] = xtrace_common::ascii_to_utf16(DEVICE_NAME_STR);
static SYMLINK_NAME_W: [u16; SYMLINK_NAME_STR.len()] =
    xtrace_common::ascii_to_utf16(SYMLINK_NAME_STR);

// ---- グローバル状態 ---------------------------------------------------------

struct State {
    /// `ring`/`head`/`len`/`dropped`/`event`/`event_owner` を保護する
    mutex: KGUARDED_MUTEX,
    /// `QUEUE_CAPACITY` 個の `ProcessEvent` (ページプール)
    ring: *mut ProcessEvent,
    /// 最古のイベントの位置
    head: usize,
    /// 溜まっている件数
    len: usize,
    /// 累計ドロップ数
    dropped: u64,
    /// 登録済みのユーザー Event (参照カウントを 1 つ保持)
    event: PRKEVENT,
    /// `event` を登録したハンドルの FILE_OBJECT (クローズ時に解放するため)
    event_owner: PFILE_OBJECT,
    device: PDEVICE_OBJECT,
    symlink_created: bool,
    callback_registered: bool,
    /// ミニフィルタとしての登録ハンドル
    filter: flt::PFLT_FILTER,
}

// 通知コールバックはコンテキスト引数を持たないのでグローバルに置く。
// ドライバイメージのデータセクションは非ページなので KGUARDED_MUTEX を置いてよい。
static mut STATE: State = State {
    // SAFETY: KGUARDED_MUTEX は C の POD。DriverEntry で KeInitializeGuardedMutex する。
    mutex: unsafe { core::mem::zeroed() },
    ring: ptr::null_mut(),
    head: 0,
    len: 0,
    dropped: 0,
    event: ptr::null_mut(),
    event_owner: ptr::null_mut(),
    device: ptr::null_mut(),
    symlink_created: false,
    callback_registered: false,
    filter: ptr::null_mut(),
};

/// グローバル状態への生ポインタ
#[inline]
fn state() -> *mut State {
    &raw mut STATE
}

/// KGUARDED_MUTEX の RAII ガード。保持中は `&mut State` を安全に使える。
struct Locked {
    st: *mut State,
}

impl Locked {
    /// Safety: IRQL <= APC_LEVEL かつ mutex 初期化済みであること
    unsafe fn acquire() -> Self {
        let st = state();
        unsafe { KeAcquireGuardedMutex(&raw mut (*st).mutex) };
        Self { st }
    }

    fn get(&mut self) -> &mut State {
        // SAFETY: mutex を保持している間は排他
        unsafe { &mut *self.st }
    }
}

impl Drop for Locked {
    fn drop(&mut self) {
        unsafe { KeReleaseGuardedMutex(&raw mut (*self.st).mutex) };
    }
}

// ---- ヘルパ ----------------------------------------------------------------

#[inline]
pub(crate) fn handle_to_u32(h: HANDLE) -> u32 {
    h as usize as u32
}

/// UNICODE_STRING をメモリ上で参照する (Buffer は読み取り専用で使われる前提)
fn unicode_string(buf: &'static [u16]) -> UNICODE_STRING {
    let bytes = (buf.len() * 2) as u16;
    UNICODE_STRING {
        Length: bytes,
        MaximumLength: bytes,
        Buffer: buf.as_ptr().cast_mut(),
    }
}

/// UNICODE_STRING (NULL 可) を固定長配列にコピーし、(文字数, 切り詰めたか) を返す
unsafe fn copy_unicode(src: PCUNICODE_STRING, dst: &mut [u16]) -> (u16, bool) {
    let Some(s) = (unsafe { src.as_ref() }) else {
        return (0, false);
    };
    if s.Buffer.is_null() {
        return (0, false);
    }
    let chars = (s.Length / 2) as usize;
    let n = chars.min(dst.len());
    unsafe { ptr::copy_nonoverlapping(s.Buffer, dst.as_mut_ptr(), n) };
    (n as u16, chars > n)
}

fn now_filetime() -> i64 {
    let mut t: LARGE_INTEGER = unsafe { core::mem::zeroed() };
    unsafe {
        KeQuerySystemTimePrecise(&mut t);
        t.QuadPart
    }
}

/// `IoGetCurrentIrpStackLocation` 相当 (C のインライン関数なのでバインディングがない)
#[inline]
unsafe fn current_stack(irp: *mut IRP) -> *mut IO_STACK_LOCATION {
    unsafe {
        (*irp)
            .Tail
            .Overlay
            .__bindgen_anon_2
            .__bindgen_anon_1
            .CurrentStackLocation
    }
}

/// `IoCompleteRequest` 相当 (未完了の IRP に対して呼ぶ)
unsafe fn complete(irp: *mut IRP, status: NTSTATUS, information: usize) -> NTSTATUS {
    unsafe {
        (*irp).IoStatus.__bindgen_anon_1.Status = status;
        (*irp).IoStatus.Information = information as _;
        IofCompleteRequest(irp, IO_NO_INCREMENT as _);
    }
    status
}

// ---- トークン情報 ------------------------------------------------------------

/// 新プロセスのプライマリトークンから取った情報
struct TokenInfo {
    flags: u32,
    session_id: u32,
    integrity_rid: u32,
    sid_len: u32,
    sid: [u8; MAX_SID],
}

/// `ZwQueryInformationToken` で固定長の値を 1 つ読む (`T` は情報クラスの出力型)
unsafe fn query_token_fixed<T>(token: HANDLE, class: TOKEN_INFORMATION_CLASS) -> Option<T> {
    let mut value = core::mem::MaybeUninit::<T>::zeroed();
    let mut ret = 0u32;
    let status = unsafe {
        ZwQueryInformationToken(
            token,
            class,
            value.as_mut_ptr().cast(),
            size_of::<T>() as u32,
            &mut ret,
        )
    };
    (status == STATUS_SUCCESS).then(|| unsafe { value.assume_init() })
}

/// ユーザー SID・整合性レベル・昇格・セッション ID を取得する (PASSIVE_LEVEL)。
/// 失敗した項目は 0 のまま。
unsafe fn query_token_info(process: PEPROCESS) -> TokenInfo {
    let mut info = TokenInfo {
        flags: 0,
        session_id: 0,
        integrity_rid: 0,
        sid_len: 0,
        sid: [0; MAX_SID],
    };

    // トークンへのカーネルハンドルを作る (Zw* はハンドルを要求するため)
    let token = unsafe { PsReferencePrimaryToken(process) };
    if token.is_null() {
        return info;
    }
    let mut handle: HANDLE = ptr::null_mut();
    let status = unsafe {
        ObOpenObjectByPointer(
            token,
            OBJ_KERNEL_HANDLE,
            ptr::null_mut(),
            TOKEN_QUERY,
            *SeTokenObjectType,
            _MODE::KernelMode as _,
            &mut handle,
        )
    };
    // PsDereferencePrimaryToken 相当
    unsafe { ObfDereferenceObject(token) };
    if status != STATUS_SUCCESS {
        return info;
    }

    // TOKEN_USER / TOKEN_MANDATORY_LABEL は SID 本体が後ろに続く可変長。
    // SID_AND_ATTRIBUTES (16) + SID (最大 68) なので 128 バイトで足りる。
    let mut buf = [0u64; 16];
    let mut ret = 0u32;
    unsafe {
        if ZwQueryInformationToken(
            handle,
            _TOKEN_INFORMATION_CLASS::TokenUser,
            buf.as_mut_ptr().cast(),
            size_of_val(&buf) as u32,
            &mut ret,
        ) == STATUS_SUCCESS
        {
            let sid = (*buf.as_ptr().cast::<TOKEN_USER>()).User.Sid;
            let len = RtlLengthSid(sid) as usize;
            if len <= MAX_SID {
                ptr::copy_nonoverlapping(sid.cast::<u8>(), info.sid.as_mut_ptr(), len);
                info.sid_len = len as u32;
                info.flags |= TOKEN_INFO_VALID;
            }
        }

        if ZwQueryInformationToken(
            handle,
            _TOKEN_INFORMATION_CLASS::TokenIntegrityLevel,
            buf.as_mut_ptr().cast(),
            size_of_val(&buf) as u32,
            &mut ret,
        ) == STATUS_SUCCESS
        {
            // 整合性レベル SID (S-1-16-xxxx) の最後のサブ権限が RID
            let sid = (*buf.as_ptr().cast::<TOKEN_MANDATORY_LABEL>()).Label.Sid;
            let count = *RtlSubAuthorityCountSid(sid);
            if count > 0 {
                info.integrity_rid = *RtlSubAuthoritySid(sid, (count - 1) as u32);
            }
        }

        if let Some(e) =
            query_token_fixed::<TOKEN_ELEVATION>(handle, _TOKEN_INFORMATION_CLASS::TokenElevation)
            && e.TokenIsElevated != 0
        {
            info.flags |= TOKEN_ELEVATED;
        }
        if let Some(s) = query_token_fixed::<u32>(handle, _TOKEN_INFORMATION_CLASS::TokenSessionId)
        {
            info.session_id = s;
        }

        let _ = ZwClose(handle);
    }
    info
}

// ---- 通知コールバック --------------------------------------------------------

/// プロセス作成/終了の通知。作成元スレッドのコンテキスト・PASSIVE_LEVEL で同期的に呼ばれる。
unsafe extern "C" fn on_process_notify(
    process: PEPROCESS,
    process_id: HANDLE,
    create_info: PPS_CREATE_NOTIFY_INFO,
) {
    let timestamp = now_filetime();
    // トークン照会はロックの外で行う (Zw* 呼び出しで時間がかかり得るため)
    let token = if create_info.is_null() {
        None
    } else {
        Some(unsafe { query_token_info(process) })
    };
    let mut guard = unsafe { Locked::acquire() };
    let st = guard.get();
    if st.ring.is_null() {
        return;
    }

    // あふれたら最古を捨てる
    if st.len == QUEUE_CAPACITY {
        st.head = (st.head + 1) % QUEUE_CAPACITY;
        st.len -= 1;
        st.dropped += 1;
    }
    let idx = (st.head + st.len) % QUEUE_CAPACITY;
    st.len += 1;

    // SAFETY: idx < QUEUE_CAPACITY。前回の内容がユーザーに漏れないようゼロクリアしてから埋める。
    let ev = unsafe {
        let p = st.ring.add(idx);
        ptr::write_bytes(p, 0, 1);
        &mut *p
    };
    ev.pid = handle_to_u32(process_id);
    ev.timestamp = timestamp;

    match unsafe { create_info.as_ref() } {
        Some(info) => {
            ev.kind = EventKind::Create as u32;
            ev.parent_pid = handle_to_u32(info.ParentProcessId);
            ev.creator_pid = handle_to_u32(info.CreatingThreadId.UniqueProcess);
            ev.creator_tid = handle_to_u32(info.CreatingThreadId.UniqueThread);
            ev.creation_status = info.CreationStatus;
            let (n, t1) = unsafe { copy_unicode(info.ImageFileName, &mut ev.image_path) };
            ev.image_path_len = n;
            let (n, t2) = unsafe { copy_unicode(info.CommandLine, &mut ev.command_line) };
            ev.command_line_len = n;
            ev.truncated = (t1 as u32) | ((t2 as u32) << 1);
            if let Some(t) = &token {
                ev.token_flags = t.flags;
                ev.win_session_id = t.session_id;
                ev.integrity_rid = t.integrity_rid;
                ev.user_sid_len = t.sid_len;
                ev.user_sid = t.sid;
            }
        }
        None => {
            ev.kind = EventKind::Exit as u32;
            ev.exit_status = unsafe { PsGetProcessExitStatus(process) };
        }
    }

    if !st.event.is_null() {
        unsafe { KeSetEvent(st.event, 0, FALSE) };
    }
}

// ---- ディスパッチ -----------------------------------------------------------

unsafe extern "C" fn dispatch_create_close(_dev: *mut DEVICE_OBJECT, irp: *mut IRP) -> NTSTATUS {
    unsafe { complete(irp, STATUS_SUCCESS, 0) }
}

/// ハンドルのクローズ (最後のハンドル) 時。登録された Event を解放する。
unsafe extern "C" fn dispatch_cleanup(_dev: *mut DEVICE_OBJECT, irp: *mut IRP) -> NTSTATUS {
    let file_object = unsafe { (*current_stack(irp)).FileObject };
    {
        let mut guard = unsafe { Locked::acquire() };
        let st = guard.get();
        if !st.event.is_null() && st.event_owner == file_object {
            unsafe { ObfDereferenceObject(st.event.cast()) };
            st.event = ptr::null_mut();
            st.event_owner = ptr::null_mut();
            fileops::set_excluded_pid(0);
            protect::service_disconnected();
        }
    }
    unsafe { complete(irp, STATUS_SUCCESS, 0) }
}

/// 登録済みの Event をシグナルして読み手を起こす (ファイル用リングから呼ぶ)
fn notify_reader() {
    let mut guard = unsafe { Locked::acquire() };
    let st = guard.get();
    if !st.event.is_null() {
        unsafe { KeSetEvent(st.event, 0, FALSE) };
    }
}

unsafe extern "C" fn dispatch_device_control(_dev: *mut DEVICE_OBJECT, irp: *mut IRP) -> NTSTATUS {
    let stack = unsafe { &*current_stack(irp) };
    let params = unsafe { stack.Parameters.DeviceIoControl };
    let in_len = params.InputBufferLength as usize;
    let out_len = params.OutputBufferLength as usize;
    // METHOD_BUFFERED: 入出力とも SystemBuffer (max(in, out) バイト)
    let buf = unsafe { (*irp).AssociatedIrp.SystemBuffer };

    let code = params.IoControlCode;
    // 守りの IOCTL はデバイスを開ける者 (SYSTEM / 管理者) なら誰でも
    let guard_ioctl = matches!(
        code,
        IOCTL_XTRACE_GET_CHALLENGE
            | IOCTL_XTRACE_GET_LOCK_STATE
            | IOCTL_XTRACE_UNLOCK
            | IOCTL_XTRACE_LOCK
    );
    // 守っている間、ほかは通知先を登録したハンドル (= サービス) からだけ受け付ける。
    // ほかのハンドルから読まれるとイベントを横取りされる
    if !guard_ioctl && code != IOCTL_XTRACE_REGISTER_EVENT && protect::enforcing() {
        let owner = {
            let mut guard = unsafe { Locked::acquire() };
            guard.get().event_owner
        };
        if owner.is_null() || owner != stack.FileObject {
            return unsafe { complete(irp, STATUS_ACCESS_DENIED, 0) };
        }
    }

    let (status, info) = match code {
        IOCTL_XTRACE_GET_CHALLENGE => unsafe { protect::ioctl_challenge(buf, out_len) },
        IOCTL_XTRACE_GET_LOCK_STATE => unsafe { protect::ioctl_state(buf, out_len) },
        IOCTL_XTRACE_UNLOCK => unsafe { protect::ioctl_unlock(buf, in_len) },
        IOCTL_XTRACE_LOCK => protect::ioctl_lock(),
        IOCTL_XTRACE_REGISTER_EVENT => unsafe { ioctl_register_event(irp, stack, buf, in_len) },
        IOCTL_XTRACE_READ_EVENTS => unsafe { ioctl_read_events(buf, out_len) },
        IOCTL_XTRACE_READ_FILE_EVENTS => unsafe { fileops::ioctl_read(buf, out_len) },
        IOCTL_XTRACE_READ_REG_EVENTS => unsafe { regops::ioctl_read((*irp).MdlAddress, out_len) },
        IOCTL_XTRACE_READ_IMAGE_EVENTS => unsafe { imageops::ioctl_read(buf, out_len) },
        IOCTL_XTRACE_READ_NET_EVENTS => unsafe { netops::ioctl_read(buf, out_len) },
        IOCTL_XTRACE_READ_NET_DATA => unsafe {
            netops::ioctl_read_data((*irp).MdlAddress, out_len)
        },
        IOCTL_XTRACE_READ_NET_PACKETS => unsafe {
            netops::ioctl_read_packets((*irp).MdlAddress, out_len)
        },
        IOCTL_XTRACE_SET_NET_CONFIG => unsafe { netops::ioctl_set_config(buf, in_len) },
        _ => (STATUS_INVALID_DEVICE_REQUEST, 0),
    };
    unsafe { complete(irp, status, info) }
}

/// 入力の u64 をユーザーの Event ハンドルとして解決し、通知先に登録する。
unsafe fn ioctl_register_event(
    irp: *mut IRP,
    stack: &IO_STACK_LOCATION,
    buf: PVOID,
    in_len: usize,
) -> (NTSTATUS, usize) {
    if buf.is_null() || in_len < size_of::<u64>() {
        return (STATUS_INVALID_PARAMETER, 0);
    }
    let handle = unsafe { buf.cast::<u64>().read_unaligned() } as usize as HANDLE;

    // 守っている間は、サービスの exe だけが、ほかに登録が無い時だけ登録できる
    // (ほかのプロセスに通知先と除外 PID を奪われないように)
    let is_service = unsafe { protect::caller_is_service() };
    if protect::enforcing() {
        let taken = {
            let mut guard = unsafe { Locked::acquire() };
            let st = guard.get();
            !st.event.is_null() && st.event_owner != stack.FileObject
        };
        if !is_service || taken {
            return (STATUS_ACCESS_DENIED, 0);
        }
    }

    let mut object: PVOID = ptr::null_mut();
    let status = unsafe {
        ObReferenceObjectByHandle(
            handle,
            EVENT_MODIFY_STATE,
            *ExEventObjectType, // Event 以外のハンドルは拒否される
            (*irp).RequestorMode,
            &mut object,
            ptr::null_mut(),
        )
    };
    if status != STATUS_SUCCESS {
        return (status, 0);
    }

    let old = {
        let mut guard = unsafe { Locked::acquire() };
        let st = guard.get();
        let old = st.event;
        st.event = object.cast();
        st.event_owner = stack.FileObject;
        // 読み手 (xtrace-svc) 自身のファイル操作は記録しない (DB 書き込みの無限ループ防止)
        let pid = handle_to_u32(unsafe { PsGetCurrentProcessId() });
        fileops::set_excluded_pid(pid);
        // このプロセスを守る。サービスの exe なら守りを有効にする
        protect::service_connected(pid, is_service);
        // 既に溜まっていればすぐ知らせる (ファイル側は次の 1 秒タイムアウトで読まれる)
        if st.len > 0 {
            unsafe { KeSetEvent(st.event, 0, FALSE) };
        }
        old
    };
    if !old.is_null() {
        unsafe { ObfDereferenceObject(old.cast()) };
    }
    (STATUS_SUCCESS, 0)
}

/// 出力バッファに入るだけイベントを取り出す
unsafe fn ioctl_read_events(buf: PVOID, out_len: usize) -> (NTSTATUS, usize) {
    const HDR: usize = size_of::<ReadEventsHeader>();
    const EV: usize = size_of::<ProcessEvent>();
    if buf.is_null() || out_len < HDR {
        return (STATUS_BUFFER_TOO_SMALL, 0);
    }
    let max = (out_len - HDR) / EV;
    let out_events = unsafe { buf.cast::<u8>().add(HDR).cast::<ProcessEvent>() };

    let mut guard = unsafe { Locked::acquire() };
    let st = guard.get();
    // アンロード後も開いたままのハンドルから IOCTL が来ることがある
    if st.ring.is_null() {
        return (STATUS_INVALID_DEVICE_REQUEST, 0);
    }
    let n = st.len.min(max);
    // リングは 2 区間に分かれ得る
    let first = n.min(QUEUE_CAPACITY - st.head);
    unsafe {
        ptr::copy_nonoverlapping(st.ring.add(st.head), out_events, first);
        ptr::copy_nonoverlapping(st.ring, out_events.add(first), n - first);
    }
    st.head = (st.head + n) % QUEUE_CAPACITY;
    st.len -= n;

    let header = ReadEventsHeader {
        version: PROTOCOL_VERSION,
        count: n as u32,
        dropped_total: st.dropped,
    };
    unsafe { buf.cast::<ReadEventsHeader>().write_unaligned(header) };
    (STATUS_SUCCESS, HDR + n * EV)
}

// ---- ロード / アンロード ----------------------------------------------------

/// 確保したものを逆順に解放する。DriverEntry の失敗時と DriverUnload の両方から使う。
unsafe fn teardown() {
    let st = state();
    unsafe {
        // サービスのプロセスの保護 (Ob コールバック) の解除
        protect::free();
    }
    unsafe {
        // WFP のフィルタ・コールアウトの解除とリング解放 (コールアウトはデバイスを使うので先に)
        netops::free();
        // イメージ読み込み通知の解除とリング解放
        imageops::free();
        // レジストリコールバックの解除 (実行中のコールバックの完了を待つ) とリング解放
        regops::free();
        // 0. ミニフィルタの登録解除 (実行中のファイル操作コールバックの完了を待つ)
        if !(*st).filter.is_null() {
            flt::FltUnregisterFilter((*st).filter);
            (*st).filter = ptr::null_mut();
        }
        fileops::free();
        // 1. コールバック解除 (実行中のコールバックの完了を待ってから戻る)
        if (*st).callback_registered {
            let _ = PsSetCreateProcessNotifyRoutineEx(Some(on_process_notify), TRUE);
            (*st).callback_registered = false;
        }
        // 2. デバイス
        if (*st).symlink_created {
            let mut link = unicode_string(&SYMLINK_NAME_W);
            let _ = IoDeleteSymbolicLink(&mut link);
            (*st).symlink_created = false;
        }
        if !(*st).device.is_null() {
            IoDeleteDevice((*st).device);
            (*st).device = ptr::null_mut();
        }
        // 3. Event とリングバッファ (この時点で他から触られることはない)
        if !(*st).event.is_null() {
            ObfDereferenceObject((*st).event.cast());
            (*st).event = ptr::null_mut();
            (*st).event_owner = ptr::null_mut();
        }
        if !(*st).ring.is_null() {
            ExFreePoolWithTag((*st).ring.cast(), POOL_TAG);
            (*st).ring = ptr::null_mut();
        }
    }
}

/// ミニフィルタのアンロード (`sc stop` / `fltmc unload`)。DriverUnload の代わりに呼ばれる。
unsafe extern "C" fn filter_unload(flags: flt::FLT_FILTER_UNLOAD_FLAGS) -> NTSTATUS {
    // 守っている間は断る (Filter Manager が強制する時 = MANDATORY は断れない)
    if flags & flt::FLTFL_FILTER_UNLOAD_MANDATORY == 0 && protect::enforcing() {
        unsafe { DbgPrint(c"[xtrace] unload refused (protected)\n".as_ptr()) };
        return STATUS_FLT_DO_NOT_DETACH;
    }
    let dropped = unsafe { (*state()).dropped };
    unsafe {
        teardown();
        DbgPrint(c"[xtrace] unload (dropped=%llu)\n".as_ptr(), dropped);
    }
    STATUS_SUCCESS
}

/// Filter Manager に渡す登録情報 (操作とコンテキストの一覧は fileops)
fn filter_registration() -> flt::FLT_REGISTRATION {
    // SAFETY: すべてポインタ/Option/整数なのでゼロ初期化でよい
    let mut reg: flt::FLT_REGISTRATION = unsafe { core::mem::zeroed() };
    reg.Size = size_of::<flt::FLT_REGISTRATION>() as u16;
    reg.Version = flt::FLT_REGISTRATION_VERSION as u16;
    reg.FilterUnloadCallback = Some(filter_unload);
    reg.OperationRegistration = (&raw const fileops::OPERATIONS).cast();
    reg.ContextRegistration = (&raw const fileops::CONTEXTS).cast();
    reg
}

/// エントリポイント
///
/// # Safety
/// OS から呼ばれる。`driver` は有効な DRIVER_OBJECT を指す。
#[unsafe(export_name = "DriverEntry")]
pub unsafe extern "system" fn driver_entry(
    driver: &mut DRIVER_OBJECT,
    _registry_path: PCUNICODE_STRING,
) -> NTSTATUS {
    let status = unsafe { init(driver) };
    if status != STATUS_SUCCESS {
        unsafe {
            DbgPrint(c"[xtrace] DriverEntry failed: 0x%08X\n".as_ptr(), status);
            teardown();
        }
        return status;
    }
    unsafe {
        DbgPrint(
            c"[xtrace] DriverEntry ok (protocol v%lu, queue=%lu, event=%lu bytes)\n".as_ptr(),
            PROTOCOL_VERSION,
            QUEUE_CAPACITY as u32,
            size_of::<ProcessEvent>() as u32,
        );
    }
    STATUS_SUCCESS
}

unsafe fn init(driver: &mut DRIVER_OBJECT) -> NTSTATUS {
    let st = state();
    unsafe {
        KeInitializeGuardedMutex(&raw mut (*st).mutex);

        // リングバッファ
        let ring = ExAllocatePool2(
            POOL_FLAG_PAGED,
            (QUEUE_CAPACITY * size_of::<ProcessEvent>()) as _,
            POOL_TAG,
        );
        if ring.is_null() {
            return STATUS_INSUFFICIENT_RESOURCES;
        }
        (*st).ring = ring.cast();
        (*st).head = 0;
        (*st).len = 0;
        (*st).dropped = 0;

        // デバイスとシンボリックリンク
        let mut name = unicode_string(&DEVICE_NAME_W);
        let mut device: PDEVICE_OBJECT = ptr::null_mut();
        let sddl = unicode_string(&DEVICE_SDDL_W);
        let status = IoCreateDeviceSecure(
            driver,
            0,
            &mut name,
            FILE_DEVICE_UNKNOWN,
            FILE_DEVICE_SECURE_OPEN,
            FALSE,
            &sddl,
            &DEVICE_CLASS_GUID,
            &mut device,
        );
        if status != STATUS_SUCCESS {
            return status;
        }
        (*st).device = device;

        let mut link = unicode_string(&SYMLINK_NAME_W);
        let status = IoCreateSymbolicLink(&mut link, &mut name);
        if status != STATUS_SUCCESS {
            return status;
        }
        (*st).symlink_created = true;

        driver.MajorFunction[IRP_MJ_CREATE as usize] = Some(dispatch_create_close);
        driver.MajorFunction[IRP_MJ_CLOSE as usize] = Some(dispatch_create_close);
        driver.MajorFunction[IRP_MJ_CLEANUP as usize] = Some(dispatch_cleanup);
        driver.MajorFunction[IRP_MJ_DEVICE_CONTROL as usize] = Some(dispatch_device_control);
        // アンロードは Filter Manager 経由 (filter_unload) なので DriverUnload は設定しない

        // プロセス通知の登録。ACCESS_DENIED なら /INTEGRITYCHECK が付いていない
        let status = PsSetCreateProcessNotifyRoutineEx(Some(on_process_notify), FALSE);
        if status != STATUS_SUCCESS {
            return status;
        }
        (*st).callback_registered = true;

        // 自己防衛 (守りの状態とサービスのプロセスの保護)。ファイル・レジストリのコールバックより先に
        protect::init();

        // 最後にミニフィルタとして登録・開始する (INF の Instances/Altitude が必要)
        let status = fileops::init();
        if status != STATUS_SUCCESS {
            return status;
        }
        let reg = filter_registration();
        let mut filter: flt::PFLT_FILTER = ptr::null_mut();
        let status = flt::FltRegisterFilter(driver, &reg, &mut filter);
        if status != STATUS_SUCCESS {
            return status;
        }
        (*st).filter = filter;
        let status = flt::FltStartFiltering(filter);
        if status != STATUS_SUCCESS {
            return status;
        }

        // レジストリ操作の捕捉
        let status = regops::init(driver);
        if status != STATUS_SUCCESS {
            return status;
        }

        // イメージ (exe / DLL / ドライバ) の読み込みの捕捉
        let status = imageops::init();
        if status != STATUS_SUCCESS {
            return status;
        }

        // ネットワーク通信の捕捉 (WFP)。失敗してもネットワーク以外の記録は続ける
        let status = netops::init((*st).device.cast());
        if status != STATUS_SUCCESS {
            DbgPrint(
                c"[xtrace] network capture disabled 0x%08x
"
                .as_ptr(),
                status,
            );
            netops::free();
        }
    }
    STATUS_SUCCESS
}

// 共有定義のサイズがこのドライバの想定と一致していること
const _: () = assert!(MAX_IMAGE_PATH > 0 && MAX_COMMAND_LINE > 0);
