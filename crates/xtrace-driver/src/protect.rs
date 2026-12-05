//! 自己防衛 (案 2): 管理者・SYSTEM でもサービスとドライバを止められないようにする。
//!
//! 守りが有効 (ARMED) で解除中でない間 (`enforcing`)、ユーザーモードからの次の操作を拒む:
//! - ドライバのアンロード (`fltmc unload` / `sc stop`): `filter_unload` が STATUS_FLT_DO_NOT_DETACH を返す
//! - サービスとドライバのレジストリのキーの書き換え・削除・名前変更・権限の変更 (regops)
//! - サービスのプロセスの強制終了・メモリの書き換え・スレッドの注入・一時停止 (ここの Ob コールバック)
//! - `\Program Files\xtrace` と Driver Store のドライバの書き換え・削除・名前変更 (fileops)
//! - サービス以外のハンドルからの読み出し (横取り) と、ほかのプロセスからの通知先の登録 (lib.rs)
//!
//! 守りは、ドライバの読み込み時にサービス (XTraceSvc) が登録済みなら最初から有効 (起動時)。
//! インストールの途中で読み込まれた時は、サービスが初めてつないだ時に有効になる。
//! 外すには GET_CHALLENGE の nonce へのホストの署名を UNLOCK で渡す (`UNLOCK_SECONDS` の間だけ)。
//! セーフモードではドライバを読み込まないので、そこが最後の逃げ道になる。

use core::{
    mem::size_of,
    ptr,
    sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering},
};

use wdk_sys::{
    _MODE, _OB_PREOP_CALLBACK_STATUS, BOOLEAN, HANDLE, KEY_QUERY_VALUE, KGUARDED_MUTEX, NTSTATUS,
    OB_CALLBACK_REGISTRATION, OB_FLT_REGISTRATION_VERSION, OB_OPERATION_HANDLE_CREATE,
    OB_OPERATION_HANDLE_DUPLICATE, OB_OPERATION_REGISTRATION, OB_PREOP_CALLBACK_STATUS,
    OBJ_CASE_INSENSITIVE, OBJ_KERNEL_HANDLE, OBJECT_ATTRIBUTES, PEPROCESS,
    POB_PRE_OPERATION_INFORMATION, PUNICODE_STRING, PVOID, PsProcessType, PsThreadType,
    STATUS_BUFFER_TOO_SMALL, STATUS_INVALID_PARAMETER, STATUS_SUCCESS, UNICODE_STRING,
    ntddk::{
        DbgPrint, ExFreePool, ExGetPreviousMode, IoGetCurrentProcess, KeAcquireGuardedMutex,
        KeInitializeGuardedMutex, KeQueryPerformanceCounter, KeQueryUnbiasedInterruptTime,
        KeReleaseGuardedMutex, ObRegisterCallbacks, ObUnRegisterCallbacks, PsGetCurrentProcessId,
        PsGetProcessId, PsGetThreadProcessId, RtlRandomEx, SeLocateProcessImageName, ZwClose,
        ZwOpenKey,
    },
};
use xtrace_common::protect::{
    LOCK_ARMED, LOCK_ENFORCING, NONCE_LEN, SIGNATURE_LEN, UNLOCK_PUBLIC_KEY, UNLOCK_SECONDS,
    UnlockState, is_lsass_image, is_service_image, verify_unlock,
};

use crate::{handle_to_u32, now_filetime};

/// 守りが有効か (サービスがつないだ・起動時に登録済みだった・LOCK された)
static ARMED: AtomicBool = AtomicBool::new(false);
/// 解除の終わり (KeQueryUnbiasedInterruptTime、100ns 単位)。0 なら解除していない
static UNLOCKED_UNTIL: AtomicU64 = AtomicU64::new(0);
const STATUS_ACCESS_DENIED: NTSTATUS = 0xC000_0022_u32 as NTSTATUS;

/// 守るサービスのプロセス (通知先を登録したプロセス。0 ならいない)
static SERVICE_PID: AtomicU32 = AtomicU32::new(0);
/// lsass.exe の pid (0 はまだ分からない)
static LSASS_PID: AtomicU32 = AtomicU32::new(0);
/// nonce を作った回数 (nonce に混ぜて同じ値が出ないようにする)
static NONCE_COUNT: AtomicU64 = AtomicU64::new(0);

/// nonce を保護する
static mut NONCE_LOCK: KGUARDED_MUTEX = unsafe { core::mem::zeroed() };
/// 署名を待っている nonce (None なら無い。1 回使えば捨てる)
static mut NONCE: Option<[u8; NONCE_LEN]> = None;
/// ObRegisterCallbacks のハンドル
static mut OB_HANDLE: PVOID = ptr::null_mut();

/// サービスのプロセスへのハンドルから外す権限:
/// TERMINATE | CREATE_THREAD | SET_SESSIONID | VM_OPERATION | VM_WRITE | DUP_HANDLE |
/// CREATE_PROCESS | SET_QUOTA | SET_INFORMATION | SUSPEND_RESUME
const PROCESS_STRIP: u32 =
    0x0001 | 0x0002 | 0x0004 | 0x0008 | 0x0020 | 0x0040 | 0x0080 | 0x0100 | 0x0200 | 0x0800;
/// サービスのスレッドへのハンドルから外す権限:
/// TERMINATE | SUSPEND_RESUME | SET_CONTEXT | SET_INFORMATION | SET_THREAD_TOKEN | IMPERSONATE |
/// DIRECT_IMPERSONATION | SET_LIMITED_INFORMATION
const THREAD_STRIP: u32 = 0x0001 | 0x0002 | 0x0010 | 0x0020 | 0x0080 | 0x0100 | 0x0200 | 0x0400;
/// lsass からのハンドルには残す権限: VM_OPERATION | VM_WRITE | DUP_HANDLE。
/// TLS (Schannel) などは LSA がクライアントのメモリに結果を書くので、外すと「セキュリティ パッケージがありません」で失敗する。
/// lsass が PPL (LSA の保護、RunAsPPL) で動いている時だけ残す。保護されていない lsass には管理者がコードを入れられ、
/// そこからサービスのメモリを書き換えられるため
const LSASS_KEEP: u32 = 0x0008 | 0x0020 | 0x0040;

/// `ExGetPreviousMode` / `RequestorMode` の UserMode
pub(crate) const USER_MODE: i8 = _MODE::UserMode as i8;

/// Ob コールバックの高度 (ほかのドライバの Ob コールバックと重ならない値)
const OB_ALTITUDE_STR: &str = "385217";
static OB_ALTITUDE_W: [u16; OB_ALTITUDE_STR.len()] = xtrace_common::ascii_to_utf16(OB_ALTITUDE_STR);

/// サービスのキー (あれば起動時から守る)
const SERVICE_KEY_STR: &str = r"\Registry\Machine\System\CurrentControlSet\Services\XTraceSvc";
static SERVICE_KEY_W: [u16; SERVICE_KEY_STR.len()] = xtrace_common::ascii_to_utf16(SERVICE_KEY_STR);

fn us(buf: &'static [u16]) -> UNICODE_STRING {
    let bytes = (buf.len() * 2) as u16;
    UNICODE_STRING {
        Length: bytes,
        MaximumLength: bytes,
        Buffer: buf.as_ptr().cast_mut(),
    }
}

/// 100ns 単位の単調な時刻 (スリープ中は進まない。時計を戻されても影響しない)
fn now() -> u64 {
    unsafe { KeQueryUnbiasedInterruptTime() }
}

/// いま守っているか (どの IRQL からでも呼べる)
pub(crate) fn enforcing() -> bool {
    ARMED.load(Ordering::Relaxed) && now() >= UNLOCKED_UNTIL.load(Ordering::Relaxed)
}

/// いまの操作がユーザーモードから来たか (レジストリのコールバック用)
pub(crate) fn from_user() -> bool {
    unsafe { ExGetPreviousMode() == USER_MODE }
}

/// 守っていて、ユーザーモードからの操作か
pub(crate) fn deny_user() -> bool {
    enforcing() && from_user()
}

/// 守るサービスのプロセス ID (0 ならいない)
pub(crate) fn service_pid() -> u32 {
    SERVICE_PID.load(Ordering::Relaxed)
}

/// 通知先の登録が通った: そのプロセスを守り、サービスの exe なら守りを有効にする
pub(crate) fn service_connected(pid: u32, is_service: bool) {
    SERVICE_PID.store(pid, Ordering::Relaxed);
    if is_service && !ARMED.swap(true, Ordering::Relaxed) {
        unsafe {
            DbgPrint(
                c"[xtrace] protection armed by the service (pid %lu)\n".as_ptr(),
                pid,
            )
        };
    }
}

/// 通知先を登録したハンドルが閉じられた
pub(crate) fn service_disconnected() {
    SERVICE_PID.store(0, Ordering::Relaxed);
}

/// 呼び出し元のプロセスがサービスの exe (`\Program Files\xtrace\xtrace-svc.exe`) か (PASSIVE_LEVEL)
pub(crate) unsafe fn caller_is_service() -> bool {
    unsafe { process_is_service(IoGetCurrentProcess()) }
}

/// ファイル操作をしたプロセスがサービスか。つながっている間はそのプロセスだけ。
/// つながる前 (起動直後のログ) と切れた後 (終了時の DB の後片付け) はサービスの exe なら
pub(crate) unsafe fn requestor_is_service(pid: u32, process: PEPROCESS) -> bool {
    match service_pid() {
        0 => !process.is_null() && unsafe { process_is_service(process) },
        p => p == pid,
    }
}

/// プロセスの exe が `\Program Files\xtrace\xtrace-svc.exe` か (PASSIVE_LEVEL)
unsafe fn process_is_service(process: PEPROCESS) -> bool {
    unsafe { process_image_is(process, is_service_image) }
}

unsafe extern "C" {
    /// プロセスが PPL (保護されたプロセス・ライト) か。ntoskrnl が出している (ntddk.h には無い)
    fn PsIsProtectedProcessLight(process: PEPROCESS) -> BOOLEAN;
}

/// いまのプロセスが PPL で動いている lsass.exe か (PASSIVE_LEVEL)。一度見つけたら pid を覚える
unsafe fn current_is_protected_lsass() -> bool {
    let pid = handle_to_u32(unsafe { PsGetCurrentProcessId() });
    unsafe { PsIsProtectedProcessLight(IoGetCurrentProcess()) != 0 && current_is_lsass(pid) }
}

/// いまのプロセス (pid) が lsass.exe か (PASSIVE_LEVEL)。一度見つけたら pid を覚える
unsafe fn current_is_lsass(pid: u32) -> bool {
    match LSASS_PID.load(Ordering::Relaxed) {
        0 => {
            let yes = unsafe { process_image_is(IoGetCurrentProcess(), is_lsass_image) };
            if yes {
                LSASS_PID.store(pid, Ordering::Relaxed);
            }
            yes
        }
        known => known == pid,
    }
}

/// プロセスの exe のパス (デバイス形式) を `test` で調べる (PASSIVE_LEVEL)
unsafe fn process_image_is(process: PEPROCESS, test: fn(&[u16]) -> bool) -> bool {
    unsafe {
        let mut name: PUNICODE_STRING = ptr::null_mut();
        if SeLocateProcessImageName(process, &mut name) != STATUS_SUCCESS || name.is_null() {
            return false;
        }
        let s = &*name;
        let ok = !s.Buffer.is_null()
            && test(core::slice::from_raw_parts(
                s.Buffer,
                (s.Length / 2) as usize,
            ));
        ExFreePool(name.cast());
        ok
    }
}

/// サービスのキーがあるか (= インストール済みで、起動時の読み込み)
unsafe fn service_installed() -> bool {
    unsafe {
        let mut name = us(&SERVICE_KEY_W);
        let mut oa: OBJECT_ATTRIBUTES = core::mem::zeroed();
        oa.Length = size_of::<OBJECT_ATTRIBUTES>() as u32;
        oa.ObjectName = &mut name;
        oa.Attributes = OBJ_KERNEL_HANDLE | OBJ_CASE_INSENSITIVE;
        let mut h: HANDLE = ptr::null_mut();
        if ZwOpenKey(&mut h, KEY_QUERY_VALUE, &mut oa) == STATUS_SUCCESS {
            let _ = ZwClose(h);
            true
        } else {
            false
        }
    }
}

// ---- Ob コールバック (サービスのプロセスとスレッド) --------------------------------

unsafe extern "C" fn pre_handle(
    _ctx: PVOID,
    info: POB_PRE_OPERATION_INFORMATION,
) -> OB_PREOP_CALLBACK_STATUS {
    const OK: OB_PREOP_CALLBACK_STATUS = _OB_PREOP_CALLBACK_STATUS::OB_PREOP_SUCCESS;
    let pid = service_pid();
    if pid == 0 || !enforcing() {
        return OK;
    }
    unsafe {
        let info = &mut *info;
        // カーネルハンドル (KernelHandle ビット) は対象外
        if info.__bindgen_anon_1.Flags & 1 != 0 || info.Parameters.is_null() {
            return OK;
        }
        let is_process = info.ObjectType == *PsProcessType;
        let target = if is_process {
            PsGetProcessId(info.Object.cast())
        } else {
            PsGetThreadProcessId(info.Object.cast())
        };
        if handle_to_u32(target) != pid || handle_to_u32(PsGetCurrentProcessId()) == pid {
            return OK;
        }
        let strip = if is_process {
            if current_is_protected_lsass() {
                PROCESS_STRIP & !LSASS_KEEP
            } else {
                PROCESS_STRIP
            }
        } else {
            THREAD_STRIP
        };
        let params = &mut *info.Parameters;
        if info.Operation == OB_OPERATION_HANDLE_CREATE {
            params.CreateHandleInformation.DesiredAccess &= !strip;
        } else if info.Operation == OB_OPERATION_HANDLE_DUPLICATE {
            params.DuplicateHandleInformation.DesiredAccess &= !strip;
        }
    }
    OK
}

static mut OB_OPERATIONS: [OB_OPERATION_REGISTRATION; 2] = unsafe { core::mem::zeroed() };

/// 守りの初期化 (DriverEntry から)。Ob コールバックが登録できなくても読み込みは続ける
pub(crate) unsafe fn init() {
    unsafe {
        KeInitializeGuardedMutex(&raw mut NONCE_LOCK);
        if service_installed() {
            ARMED.store(true, Ordering::Relaxed);
        }

        let ops = &raw mut OB_OPERATIONS;
        (*ops)[0] = OB_OPERATION_REGISTRATION {
            ObjectType: PsProcessType,
            Operations: OB_OPERATION_HANDLE_CREATE | OB_OPERATION_HANDLE_DUPLICATE,
            PreOperation: Some(pre_handle),
            PostOperation: None,
        };
        (*ops)[1] = OB_OPERATION_REGISTRATION {
            ObjectType: PsThreadType,
            Operations: OB_OPERATION_HANDLE_CREATE | OB_OPERATION_HANDLE_DUPLICATE,
            PreOperation: Some(pre_handle),
            PostOperation: None,
        };
        let mut reg = OB_CALLBACK_REGISTRATION {
            Version: OB_FLT_REGISTRATION_VERSION as u16,
            OperationRegistrationCount: 2,
            Altitude: us(&OB_ALTITUDE_W),
            RegistrationContext: ptr::null_mut(),
            OperationRegistration: (*ops).as_mut_ptr(),
        };
        let status = ObRegisterCallbacks(&mut reg, &raw mut OB_HANDLE);
        if status != STATUS_SUCCESS {
            OB_HANDLE = ptr::null_mut();
            DbgPrint(
                c"[xtrace] ObRegisterCallbacks failed 0x%08x (the service process is not protected)\n"
                    .as_ptr(),
                status,
            );
        }
        DbgPrint(
            c"[xtrace] protection %s\n".as_ptr(),
            if ARMED.load(Ordering::Relaxed) {
                c"armed (service installed)".as_ptr()
            } else {
                c"waits for the service".as_ptr()
            },
        );
    }
}

pub(crate) unsafe fn free() {
    unsafe {
        if !OB_HANDLE.is_null() {
            ObUnRegisterCallbacks(OB_HANDLE);
            OB_HANDLE = ptr::null_mut();
        }
    }
}

// ---- 解除 -------------------------------------------------------------------

/// 重ならない nonce を作る (性能カウンタ・時刻・回数・RtlRandomEx を混ぜる)
fn make_nonce() -> [u8; NONCE_LEN] {
    let count = NONCE_COUNT.fetch_add(1, Ordering::Relaxed);
    let qpc = unsafe { KeQueryPerformanceCounter(ptr::null_mut()).QuadPart } as u64;
    let time = now_filetime() as u64;
    let mut seed = (qpc as u32) ^ ((qpc >> 32) as u32) ^ (count as u32).rotate_left(16);
    let mut out = [0u8; NONCE_LEN];
    out[0..8].copy_from_slice(&qpc.to_le_bytes());
    out[8..16].copy_from_slice(&time.to_le_bytes());
    out[16..24].copy_from_slice(&(count ^ now()).to_le_bytes());
    for chunk in out[24..].chunks_mut(4) {
        let r = unsafe { RtlRandomEx(&mut seed) };
        chunk.copy_from_slice(&r.to_le_bytes());
    }
    out
}

fn state(nonce: [u8; NONCE_LEN]) -> UnlockState {
    let until = UNLOCKED_UNTIL.load(Ordering::Relaxed);
    let t = now();
    let mut flags = 0;
    if ARMED.load(Ordering::Relaxed) {
        flags |= LOCK_ARMED;
    }
    if enforcing() {
        flags |= LOCK_ENFORCING;
    }
    UnlockState {
        flags,
        unlocked_seconds: if until > t {
            ((until - t) / 10_000_000) as u32
        } else {
            0
        },
        nonce,
    }
}

/// IOCTL_XTRACE_GET_CHALLENGE: 新しい nonce を作って状態と一緒に返す
pub(crate) unsafe fn ioctl_challenge(buf: PVOID, out_len: usize) -> (NTSTATUS, usize) {
    if buf.is_null() || out_len < size_of::<UnlockState>() {
        return (STATUS_BUFFER_TOO_SMALL, 0);
    }
    let nonce = make_nonce();
    unsafe {
        KeAcquireGuardedMutex(&raw mut NONCE_LOCK);
        NONCE = Some(nonce);
        KeReleaseGuardedMutex(&raw mut NONCE_LOCK);
        buf.cast::<UnlockState>().write_unaligned(state(nonce));
    }
    (STATUS_SUCCESS, size_of::<UnlockState>())
}

/// IOCTL_XTRACE_GET_LOCK_STATE: 状態だけ返す (nonce は 0)
pub(crate) unsafe fn ioctl_state(buf: PVOID, out_len: usize) -> (NTSTATUS, usize) {
    if buf.is_null() || out_len < size_of::<UnlockState>() {
        return (STATUS_BUFFER_TOO_SMALL, 0);
    }
    unsafe {
        buf.cast::<UnlockState>()
            .write_unaligned(state([0; NONCE_LEN]))
    };
    (STATUS_SUCCESS, size_of::<UnlockState>())
}

/// IOCTL_XTRACE_UNLOCK: 直前の nonce への署名を確かめて、しばらく守りを外す。nonce は成否によらず捨てる
pub(crate) unsafe fn ioctl_unlock(buf: PVOID, in_len: usize) -> (NTSTATUS, usize) {
    if buf.is_null() || in_len != SIGNATURE_LEN {
        return (STATUS_INVALID_PARAMETER, 0);
    }
    let sig = unsafe { buf.cast::<[u8; SIGNATURE_LEN]>().read_unaligned() };
    let nonce = unsafe {
        KeAcquireGuardedMutex(&raw mut NONCE_LOCK);
        let n = (*(&raw mut NONCE)).take();
        KeReleaseGuardedMutex(&raw mut NONCE_LOCK);
        n
    };
    let pid = handle_to_u32(unsafe { PsGetCurrentProcessId() });
    let Some(nonce) = nonce else {
        unsafe {
            DbgPrint(
                c"[xtrace] unlock without a challenge (pid %lu)\n".as_ptr(),
                pid,
            )
        };
        return (STATUS_ACCESS_DENIED, 0);
    };
    if !verify_unlock(&UNLOCK_PUBLIC_KEY, &nonce, &sig) {
        unsafe { DbgPrint(c"[xtrace] unlock: bad signature (pid %lu)\n".as_ptr(), pid) };
        return (STATUS_ACCESS_DENIED, 0);
    }
    UNLOCKED_UNTIL.store(
        now() + u64::from(UNLOCK_SECONDS) * 10_000_000,
        Ordering::Relaxed,
    );
    unsafe {
        DbgPrint(
            c"[xtrace] unlocked for %lu seconds (pid %lu)\n".as_ptr(),
            UNLOCK_SECONDS,
            pid,
        )
    };
    (STATUS_SUCCESS, 0)
}

/// IOCTL_XTRACE_LOCK: すぐに守りに戻す
pub(crate) fn ioctl_lock() -> (NTSTATUS, usize) {
    ARMED.store(true, Ordering::Relaxed);
    UNLOCKED_UNTIL.store(0, Ordering::Relaxed);
    unsafe { DbgPrint(c"[xtrace] locked\n".as_ptr()) };
    (STATUS_SUCCESS, 0)
}
