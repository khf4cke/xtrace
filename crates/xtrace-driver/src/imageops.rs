//! イメージ (exe / DLL / ドライバ) の読み込みを `PsSetLoadImageNotifyRoutineEx` で捕捉し、専用リングに積む。
//! 通知はイメージをマップしたスレッドで PASSIVE_LEVEL で呼ばれる。ユーザー空間の仮想メモリを触る処理
//! (OS が内部のロックを握っているため) はしない。

use core::{mem::size_of, ptr};

use wdk_sys::{
    HANDLE, IMAGE_INFO, KGUARDED_MUTEX, NTSTATUS, PIMAGE_INFO, POOL_FLAG_PAGED,
    PS_IMAGE_NOTIFY_CONFLICTING_ARCHITECTURE, PUNICODE_STRING, PVOID, STATUS_BUFFER_TOO_SMALL,
    STATUS_INSUFFICIENT_RESOURCES, STATUS_INVALID_DEVICE_REQUEST, STATUS_SUCCESS,
    ntddk::{
        ExAllocatePool2, ExFreePoolWithTag, KeAcquireGuardedMutex, KeInitializeGuardedMutex,
        KeReleaseGuardedMutex, PsRemoveLoadImageNotifyRoutine, PsSetLoadImageNotifyRoutine,
        PsSetLoadImageNotifyRoutineEx,
    },
};
use xtrace_common::{
    IMAGE_FLAG_NO_NAME, IMAGE_FLAG_PATH_TRUNCATED, ImageEvent, PROTOCOL_VERSION, ReadEventsHeader,
};

use crate::{POOL_TAG, copy_unicode, handle_to_u32, now_filetime};

/// イメージ用リングの件数。1 件 ~1KB なので ~17MB (ページプール)。
/// OS 起動時はサービスがつながるまでの分をここに溜める
const IMAGE_QUEUE_CAPACITY: usize = 16384;

struct ImageRing {
    mutex: KGUARDED_MUTEX,
    ring: *mut ImageEvent,
    head: usize,
    len: usize,
    dropped: u64,
    registered: bool,
}

static mut RING: ImageRing = ImageRing {
    // SAFETY: C の POD。init で KeInitializeGuardedMutex する。
    mutex: unsafe { core::mem::zeroed() },
    ring: ptr::null_mut(),
    head: 0,
    len: 0,
    dropped: 0,
    registered: false,
};

/// リングを確保して通知を登録する
pub(crate) unsafe fn init() -> NTSTATUS {
    let r = &raw mut RING;
    unsafe {
        KeInitializeGuardedMutex(&raw mut (*r).mutex);
        let p = ExAllocatePool2(
            POOL_FLAG_PAGED,
            (IMAGE_QUEUE_CAPACITY * size_of::<ImageEvent>()) as _,
            POOL_TAG,
        );
        if p.is_null() {
            return STATUS_INSUFFICIENT_RESOURCES;
        }
        (*r).ring = p.cast();
        (*r).head = 0;
        (*r).len = 0;
        (*r).dropped = 0;

        // 64 ビット OS 上の 32 ビット用イメージなども受け取る (Windows 10 1709 以降)。
        // 使えない OS では従来の登録にする
        let mut status = PsSetLoadImageNotifyRoutineEx(
            Some(on_image_load),
            PS_IMAGE_NOTIFY_CONFLICTING_ARCHITECTURE as _,
        );
        if status != STATUS_SUCCESS {
            status = PsSetLoadImageNotifyRoutine(Some(on_image_load));
        }
        if status != STATUS_SUCCESS {
            return status;
        }
        (*r).registered = true;
    }
    STATUS_SUCCESS
}

/// 通知を解除してリングを解放する
pub(crate) unsafe fn free() {
    let r = &raw mut RING;
    unsafe {
        if (*r).registered {
            // 解除は実行中のコールバックの完了を待つ。念のためリングはロックを取ってから外す
            let _ = PsRemoveLoadImageNotifyRoutine(Some(on_image_load));
            (*r).registered = false;
        }
        if !(*r).ring.is_null() {
            KeAcquireGuardedMutex(&raw mut (*r).mutex);
            let p = (*r).ring;
            (*r).ring = ptr::null_mut();
            KeReleaseGuardedMutex(&raw mut (*r).mutex);
            ExFreePoolWithTag(p.cast(), POOL_TAG);
        }
    }
}

/// イメージの読み込み通知
unsafe extern "C" fn on_image_load(
    full_image_name: PUNICODE_STRING,
    process_id: HANDLE,
    image_info: PIMAGE_INFO,
) {
    let timestamp = now_filetime();
    let Some(info) = (unsafe { image_info.as_ref() }) else {
        return;
    };
    let info: &IMAGE_INFO = info;
    let r = &raw mut RING;
    let was_empty;
    unsafe {
        KeAcquireGuardedMutex(&raw mut (*r).mutex);
        if (*r).ring.is_null() {
            KeReleaseGuardedMutex(&raw mut (*r).mutex);
            return;
        }
        if (*r).len == IMAGE_QUEUE_CAPACITY {
            (*r).head = ((*r).head + 1) % IMAGE_QUEUE_CAPACITY;
            (*r).len -= 1;
            (*r).dropped += 1;
        }
        was_empty = (*r).len == 0;
        let idx = ((*r).head + (*r).len) % IMAGE_QUEUE_CAPACITY;
        (*r).len += 1;

        // 前回の内容がユーザーに漏れないようゼロクリアしてから埋める
        let ev = &mut *(*r).ring.add(idx);
        ptr::write_bytes(ptr::from_mut(ev), 0, 1);
        ev.pid = handle_to_u32(process_id);
        ev.properties = info.__bindgen_anon_1.Properties;
        ev.timestamp = timestamp;
        ev.image_base = info.ImageBase as usize as u64;
        ev.image_size = info.ImageSize as u64;
        let mut flags = 0;
        if full_image_name.is_null() {
            flags |= IMAGE_FLAG_NO_NAME;
        } else {
            let (n, t) = copy_unicode(full_image_name, &mut ev.path);
            ev.path_len = n;
            if t {
                flags |= IMAGE_FLAG_PATH_TRUNCATED;
            }
        }
        ev.flags = flags;
        KeReleaseGuardedMutex(&raw mut (*r).mutex);
    }
    if was_empty {
        crate::notify_reader();
    }
}

/// IOCTL_XTRACE_READ_IMAGE_EVENTS: 出力バッファに入るだけ取り出す
pub(crate) unsafe fn ioctl_read(buf: PVOID, out_len: usize) -> (NTSTATUS, usize) {
    const HDR: usize = size_of::<ReadEventsHeader>();
    const EV: usize = size_of::<ImageEvent>();
    if buf.is_null() || out_len < HDR {
        return (STATUS_BUFFER_TOO_SMALL, 0);
    }
    let max = (out_len - HDR) / EV;
    let out = unsafe { buf.cast::<u8>().add(HDR).cast::<ImageEvent>() };
    let r = &raw mut RING;
    unsafe {
        KeAcquireGuardedMutex(&raw mut (*r).mutex);
        if (*r).ring.is_null() {
            KeReleaseGuardedMutex(&raw mut (*r).mutex);
            return (STATUS_INVALID_DEVICE_REQUEST, 0);
        }
        let n = (*r).len.min(max);
        let first = n.min(IMAGE_QUEUE_CAPACITY - (*r).head);
        ptr::copy_nonoverlapping((*r).ring.add((*r).head), out, first);
        ptr::copy_nonoverlapping((*r).ring, out.add(first), n - first);
        (*r).head = ((*r).head + n) % IMAGE_QUEUE_CAPACITY;
        (*r).len -= n;
        let header = ReadEventsHeader {
            version: PROTOCOL_VERSION,
            count: n as u32,
            dropped_total: (*r).dropped,
        };
        KeReleaseGuardedMutex(&raw mut (*r).mutex);
        buf.cast::<ReadEventsHeader>().write_unaligned(header);
        (STATUS_SUCCESS, HDR + n * EV)
    }
}
