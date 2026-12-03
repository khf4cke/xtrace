//! レジストリ操作 (キー作成 / 値の書き込み / キー削除 / 値削除) を CmRegisterCallbackEx で捕捉し、
//! 可変長レコードのリングに積む。キーパスは NT パス (`\REGISTRY\MACHINE\...`) のまま。
//!
//! 値の書き込み・削除は pre でレコードを組み立てて CallContext に置き、post で成功したものだけ積む。
//! 呼び出し元のバッファ (値の名前・データ) はユーザーモードのアドレスであり得るので、
//! SEH の代わりに MmCopyMemory で安全にコピーする (不正なアドレスならエラーが返るだけ)。

use core::{
    mem::size_of,
    ptr,
};

use proclog_common::{
    PROTOCOL_VERSION, REG_FLAG_DATA_TRUNCATED, REG_FLAG_KEY_TRUNCATED, REG_FLAG_NAME_TRUNCATED,
    REG_FLAG_NO_KEY_NAME, REG_FLAG_UNREADABLE, REG_MAX_DATA, REG_MAX_KEY, REG_MAX_VALUE_NAME,
    ReadEventsHeader, RegEventHeader, RegOp,
};
use wdk_sys::{
    _MEMORY_CACHING_TYPE, _MM_PAGE_PRIORITY, _MODE, _REG_NOTIFY_CLASS, DRIVER_OBJECT,
    KGUARDED_MUTEX, LARGE_INTEGER, MDL_MAPPED_TO_SYSTEM_VA, MDL_SOURCE_IS_NONPAGED_POOL,
    MM_COPY_ADDRESS, MM_COPY_MEMORY_VIRTUAL, MdlMappingNoExecute, NTSTATUS, PCUNICODE_STRING,
    PMDL, POOL_FLAG_PAGED, PUNICODE_STRING, PVOID, REG_CREATE_KEY_INFORMATION,
    REG_CREATED_NEW_KEY, REG_DELETE_KEY_INFORMATION, REG_DELETE_VALUE_KEY_INFORMATION,
    REG_POST_OPERATION_INFORMATION, REG_SET_VALUE_KEY_INFORMATION, STATUS_BUFFER_TOO_SMALL,
    STATUS_INSUFFICIENT_RESOURCES, STATUS_INVALID_DEVICE_REQUEST, STATUS_SUCCESS,
    UNICODE_STRING,
    ntddk::{
        CmCallbackGetKeyObjectIDEx, CmCallbackReleaseKeyObjectIDEx, CmRegisterCallbackEx,
        CmUnRegisterCallback, ExAllocatePool2, ExFreePoolWithTag, KeAcquireGuardedMutex,
        KeInitializeGuardedMutex, KeReleaseGuardedMutex, MmCopyMemory,
        MmMapLockedPagesSpecifyCache, PsGetCurrentProcessId,
    },
};

use crate::{POOL_TAG, now_filetime};

/// リングのバイト数 (ページプール)
const RING_BYTES: usize = 8 << 20;
const _: () = assert!(RING_BYTES.is_multiple_of(8) && RING_BYTES > proclog_common::REG_MAX_RECORD);

/// CmRegisterCallbackEx の高度 (ミニフィルタと同じ値。レジストリコールバック間で一意なら良い)
const ALTITUDE_STR: &str = "385217";
static ALTITUDE_W: [u16; ALTITUDE_STR.len()] = proclog_common::ascii_to_utf16(ALTITUDE_STR);

/// wdk-sys に無い定数 (ExAllocatePool2 の非ページ・実行不可プール)
const POOL_FLAG_NON_PAGED: u64 = 0x40;

// ---- リング ------------------------------------------------------------------

struct RegRing {
    mutex: KGUARDED_MUTEX,
    buf: *mut u8,
    /// 最古のレコードの位置
    head: usize,
    /// 使用中のバイト数
    used: usize,
    /// 溜まっているレコード数
    count: usize,
    dropped: u64,
}

static mut RING: RegRing = RegRing {
    // SAFETY: C の POD。init で KeInitializeGuardedMutex する。
    mutex: unsafe { core::mem::zeroed() },
    buf: ptr::null_mut(),
    head: 0,
    used: 0,
    count: 0,
    dropped: 0,
};

/// CmRegisterCallbackEx の Cookie (0 なら未登録)
static mut COOKIE: LARGE_INTEGER = unsafe { core::mem::zeroed() };
static mut REGISTERED: bool = false;

/// リング上の `pos` から `len` バイト読み出す (末尾で折り返す)
unsafe fn ring_read(buf: *const u8, pos: usize, dst: *mut u8, len: usize) {
    let first = len.min(RING_BYTES - pos);
    unsafe {
        ptr::copy_nonoverlapping(buf.add(pos), dst, first);
        ptr::copy_nonoverlapping(buf, dst.add(first), len - first);
    }
}

/// リング上の `pos` へ `len` バイト書き込む (末尾で折り返す)
unsafe fn ring_write(buf: *mut u8, pos: usize, src: *const u8, len: usize) {
    let first = len.min(RING_BYTES - pos);
    unsafe {
        ptr::copy_nonoverlapping(src, buf.add(pos), first);
        ptr::copy_nonoverlapping(src.add(first), buf, len - first);
    }
}

/// 先頭レコードのサイズ (ロック中に呼ぶ)
unsafe fn head_size(r: *const RegRing) -> usize {
    let mut size = 0u32;
    unsafe { ring_read((*r).buf, (*r).head, (&raw mut size).cast(), size_of::<u32>()) };
    size as usize
}

/// リングを確保してコールバックを登録する (DriverEntry から)
pub(crate) unsafe fn init(driver: *mut DRIVER_OBJECT) -> NTSTATUS {
    let r = &raw mut RING;
    unsafe {
        KeInitializeGuardedMutex(&raw mut (*r).mutex);
        let p = ExAllocatePool2(POOL_FLAG_PAGED, RING_BYTES as _, POOL_TAG);
        if p.is_null() {
            return STATUS_INSUFFICIENT_RESOURCES;
        }
        (*r).buf = p.cast();
        (*r).head = 0;
        (*r).used = 0;
        (*r).count = 0;
        (*r).dropped = 0;

        let altitude = UNICODE_STRING {
            Length: (ALTITUDE_W.len() * 2) as u16,
            MaximumLength: (ALTITUDE_W.len() * 2) as u16,
            Buffer: ALTITUDE_W.as_ptr().cast_mut(),
        };
        let status = CmRegisterCallbackEx(
            Some(on_registry),
            &altitude,
            driver.cast(),
            ptr::null_mut(),
            &raw mut COOKIE,
            ptr::null_mut(),
        );
        if status != STATUS_SUCCESS {
            return status;
        }
        REGISTERED = true;
    }
    STATUS_SUCCESS
}

/// コールバックを解除してリングを解放する (実行中のコールバックの完了を待つ)
pub(crate) unsafe fn free() {
    let r = &raw mut RING;
    unsafe {
        if REGISTERED {
            let _ = CmUnRegisterCallback(COOKIE);
            REGISTERED = false;
        }
        if !(*r).buf.is_null() {
            ExFreePoolWithTag((*r).buf.cast(), POOL_TAG);
            (*r).buf = ptr::null_mut();
        }
    }
}

/// 組み立て済みのレコードを積む。あふれたら古いものから捨てる。空から非空になったら読み手を起こす。
unsafe fn push(rec: *const u8, size: usize) {
    let r = &raw mut RING;
    let was_empty;
    unsafe {
        KeAcquireGuardedMutex(&raw mut (*r).mutex);
        if (*r).buf.is_null() {
            KeReleaseGuardedMutex(&raw mut (*r).mutex);
            return;
        }
        while (*r).used + size > RING_BYTES {
            let old = head_size(r);
            (*r).head = ((*r).head + old) % RING_BYTES;
            (*r).used -= old;
            (*r).count -= 1;
            (*r).dropped += 1;
        }
        was_empty = (*r).count == 0;
        let tail = ((*r).head + (*r).used) % RING_BYTES;
        ring_write((*r).buf, tail, rec, size);
        (*r).used += size;
        (*r).count += 1;
        KeReleaseGuardedMutex(&raw mut (*r).mutex);
    }
    if was_empty {
        crate::notify_reader();
    }
}

/// `MmGetSystemAddressForMdlSafe` 相当 (C のマクロなのでバインディングがない)
unsafe fn mdl_address(mdl: PMDL) -> PVOID {
    unsafe {
        if ((*mdl).MdlFlags as u32) & (MDL_MAPPED_TO_SYSTEM_VA | MDL_SOURCE_IS_NONPAGED_POOL) != 0 {
            (*mdl).MappedSystemVa
        } else {
            MmMapLockedPagesSpecifyCache(
                mdl,
                _MODE::KernelMode as _,
                _MEMORY_CACHING_TYPE::MmCached,
                ptr::null_mut(),
                0,
                (_MM_PAGE_PRIORITY::NormalPagePriority as u32 | MdlMappingNoExecute) as _,
            )
        }
    }
}

/// IOCTL_PROCLOG_READ_REG_EVENTS (METHOD_OUT_DIRECT): 出力バッファに入るだけレコードを取り出す
pub(crate) unsafe fn ioctl_read(mdl: PMDL, out_len: usize) -> (NTSTATUS, usize) {
    const HDR: usize = size_of::<ReadEventsHeader>();
    if mdl.is_null() || out_len < HDR {
        return (STATUS_BUFFER_TOO_SMALL, 0);
    }
    let buf = unsafe { mdl_address(mdl) };
    if buf.is_null() {
        return (STATUS_INSUFFICIENT_RESOURCES, 0);
    }
    let out = unsafe { buf.cast::<u8>().add(HDR) };
    let avail = out_len - HDR;
    let r = &raw mut RING;
    let mut written = 0usize;
    let mut n = 0u32;
    unsafe {
        KeAcquireGuardedMutex(&raw mut (*r).mutex);
        if (*r).buf.is_null() {
            KeReleaseGuardedMutex(&raw mut (*r).mutex);
            return (STATUS_INVALID_DEVICE_REQUEST, 0);
        }
        while (*r).count > 0 {
            let size = head_size(r);
            if written + size > avail {
                break;
            }
            ring_read((*r).buf, (*r).head, out.add(written), size);
            (*r).head = ((*r).head + size) % RING_BYTES;
            (*r).used -= size;
            (*r).count -= 1;
            written += size;
            n += 1;
        }
        let header = ReadEventsHeader {
            version: PROTOCOL_VERSION,
            count: n,
            dropped_total: (*r).dropped,
        };
        KeReleaseGuardedMutex(&raw mut (*r).mutex);
        buf.cast::<ReadEventsHeader>().write_unaligned(header);
    }
    (STATUS_SUCCESS, HDR + written)
}

// ---- レコードの組み立て ------------------------------------------------------

/// 呼び出し元のメモリ (ユーザーモード可) を安全にコピーする。全部読めたら true。
unsafe fn safe_copy(dst: *mut u8, src: *const u8, len: usize) -> bool {
    if len == 0 {
        return true;
    }
    if src.is_null() {
        return false;
    }
    let mut addr: MM_COPY_ADDRESS = unsafe { core::mem::zeroed() };
    addr.__bindgen_anon_1.VirtualAddress = src.cast_mut().cast();
    let mut done = 0;
    let status = unsafe {
        MmCopyMemory(dst.cast(), addr, len as _, MM_COPY_MEMORY_VIRTUAL, &mut done)
    };
    status == STATUS_SUCCESS && done as usize == len
}

/// 呼び出し元の UNICODE_STRING 構造体を安全に読む
unsafe fn read_unicode(p: PUNICODE_STRING) -> Option<UNICODE_STRING> {
    if p.is_null() {
        return None;
    }
    let mut s: UNICODE_STRING = unsafe { core::mem::zeroed() };
    unsafe { safe_copy((&raw mut s).cast(), p.cast(), size_of::<UNICODE_STRING>()) }.then_some(s)
}

/// CmCallbackGetKeyObjectIDEx で得たキー名 (drop で解放)
struct KeyName(PCUNICODE_STRING);

impl KeyName {
    unsafe fn query(object: PVOID) -> Option<Self> {
        if object.is_null() {
            return None;
        }
        let mut name: PCUNICODE_STRING = ptr::null();
        let status = unsafe {
            CmCallbackGetKeyObjectIDEx(&raw mut COOKIE, object, ptr::null_mut(), &mut name, 0)
        };
        (status == STATUS_SUCCESS && !name.is_null()).then_some(Self(name))
    }

    fn chars(&self) -> (*const u16, usize) {
        let s = unsafe { &*self.0 };
        if s.Buffer.is_null() {
            (ptr::null(), 0)
        } else {
            (s.Buffer, (s.Length / 2) as usize)
        }
    }
}

impl Drop for KeyName {
    fn drop(&mut self) {
        unsafe { CmCallbackReleaseKeyObjectIDEx(self.0) };
    }
}

/// プールに確保したレコード (drop で解放)
struct Record {
    p: *mut u8,
}

impl Record {
    fn header(&mut self) -> &mut RegEventHeader {
        unsafe { &mut *self.p.cast::<RegEventHeader>() }
    }

    /// CallContext に置くため所有権を手放す
    fn into_raw(self) -> PVOID {
        let p = self.p;
        core::mem::forget(self);
        p.cast()
    }

    unsafe fn from_raw(p: PVOID) -> Option<Self> {
        (!p.is_null()).then(|| Self { p: p.cast() })
    }

    /// 状態を書いてリングに積む
    fn commit(mut self, status: NTSTATUS) {
        self.header().status = status;
        let size = self.header().size as usize;
        unsafe { push(self.p, size) };
    }
}

impl Drop for Record {
    fn drop(&mut self) {
        unsafe { ExFreePoolWithTag(self.p.cast(), POOL_TAG) };
    }
}

/// レコードを組み立てる。`value_name` と `data` は呼び出し元のメモリ (ユーザーモード可)。
unsafe fn build(
    op: RegOp,
    object: PVOID,
    value_name: PUNICODE_STRING,
    value_type: u32,
    data: PVOID,
    data_size: u32,
) -> Option<Record> {
    let mut flags = 0u32;

    let key = unsafe { KeyName::query(object) };
    let (key_buf, key_chars) = key.as_ref().map_or((ptr::null(), 0), KeyName::chars);
    if key.is_none() {
        flags |= REG_FLAG_NO_KEY_NAME;
    }
    let key_len = key_chars.min(REG_MAX_KEY);
    if key_chars > key_len {
        flags |= REG_FLAG_KEY_TRUNCATED;
    }

    let name = unsafe { read_unicode(value_name) };
    if !value_name.is_null() && name.is_none() {
        flags |= REG_FLAG_UNREADABLE;
    }
    let name_chars = name.map_or(0, |s| (s.Length / 2) as usize);
    let name_len = name_chars.min(REG_MAX_VALUE_NAME);
    if name_chars > name_len {
        flags |= REG_FLAG_NAME_TRUNCATED;
    }

    let data_original = data_size as usize;
    let data_len = data_original.min(REG_MAX_DATA);
    if data_original > data_len {
        flags |= REG_FLAG_DATA_TRUNCATED;
    }

    let size = RegEventHeader::record_size(key_len, name_len, data_len);
    // MmCopyMemory のコピー先は非ページメモリでなければならない (ページプールだと
    // ページフォールトでバグチェックする)。ExAllocatePool2 はゼロ初期化するのでパディングもゼロ。
    let p = unsafe { ExAllocatePool2(POOL_FLAG_NON_PAGED, size as _, POOL_TAG) };
    if p.is_null() {
        return None;
    }
    let mut rec = Record { p: p.cast() };

    let base = rec.p;
    let key_dst = unsafe { base.add(RegEventHeader::SIZE) };
    let name_dst = unsafe { key_dst.add(key_len * 2) };
    let data_dst = unsafe { name_dst.add(name_len * 2) };
    // キー名は Configuration Manager が確保したカーネルメモリ
    if key_len > 0 {
        unsafe { ptr::copy_nonoverlapping(key_buf.cast::<u8>(), key_dst, key_len * 2) };
    }
    drop(key);

    let mut name_ok = true;
    if let Some(s) = name {
        name_ok = unsafe { safe_copy(name_dst, s.Buffer.cast(), name_len * 2) };
    }
    let data_ok = unsafe { safe_copy(data_dst, data.cast(), data_len) };
    let (name_len, data_len) = if name_ok && data_ok {
        (name_len, data_len)
    } else {
        // 読めなかった部分を残さない (サイズはそのまま、可変部をゼロにする)
        unsafe { ptr::write_bytes(name_dst, 0, size - RegEventHeader::SIZE - key_len * 2) };
        flags |= REG_FLAG_UNREADABLE;
        (0, 0)
    };

    let h = rec.header();
    h.size = size as u32;
    h.op = op as u32;
    h.pid = unsafe { PsGetCurrentProcessId() } as usize as u32;
    h.timestamp = now_filetime();
    h.flags = flags;
    h.value_type = value_type;
    h.data_len = data_len as u32;
    h.data_original_len = data_original as u32;
    h.key_len = key_len as u16;
    h.value_name_len = name_len as u16;
    Some(rec)
}

// ---- コールバック ------------------------------------------------------------

/// レジストリ操作の通知。操作したスレッドのコンテキスト・PASSIVE_LEVEL で呼ばれる。
unsafe extern "C" fn on_registry(_context: PVOID, arg1: PVOID, arg2: PVOID) -> NTSTATUS {
    if arg2.is_null() {
        return STATUS_SUCCESS;
    }
    let class = arg1 as usize as _REG_NOTIFY_CLASS::Type;
    unsafe {
        match class {
            _REG_NOTIFY_CLASS::RegNtPreSetValueKey => {
                let info = &mut *arg2.cast::<REG_SET_VALUE_KEY_INFORMATION>();
                info.CallContext = build(
                    RegOp::SetValue,
                    info.Object,
                    info.ValueName,
                    info.Type,
                    info.Data,
                    info.DataSize,
                )
                .map_or(ptr::null_mut(), Record::into_raw);
            }
            _REG_NOTIFY_CLASS::RegNtPreDeleteValueKey => {
                let info = &mut *arg2.cast::<REG_DELETE_VALUE_KEY_INFORMATION>();
                info.CallContext =
                    build(RegOp::DeleteValue, info.Object, info.ValueName, 0, ptr::null_mut(), 0)
                        .map_or(ptr::null_mut(), Record::into_raw);
            }
            _REG_NOTIFY_CLASS::RegNtPreDeleteKey => {
                let info = &mut *arg2.cast::<REG_DELETE_KEY_INFORMATION>();
                info.CallContext =
                    build(RegOp::DeleteKey, info.Object, ptr::null_mut(), 0, ptr::null_mut(), 0)
                        .map_or(ptr::null_mut(), Record::into_raw);
            }
            _REG_NOTIFY_CLASS::RegNtPostSetValueKey
            | _REG_NOTIFY_CLASS::RegNtPostDeleteValueKey
            | _REG_NOTIFY_CLASS::RegNtPostDeleteKey => {
                let post = &*arg2.cast::<REG_POST_OPERATION_INFORMATION>();
                // 失敗した操作は捨てる (Record の drop で解放)
                if let Some(rec) = Record::from_raw(post.CallContext)
                    && post.Status == STATUS_SUCCESS
                {
                    rec.commit(post.Status);
                }
            }
            _REG_NOTIFY_CLASS::RegNtPostCreateKeyEx => {
                let post = &*arg2.cast::<REG_POST_OPERATION_INFORMATION>();
                if post.Status != STATUS_SUCCESS || post.PreInformation.is_null() {
                    return STATUS_SUCCESS;
                }
                // 既存キーのオープン (REG_OPENED_EXISTING_KEY) は記録しない
                let pre = &*post.PreInformation.cast::<REG_CREATE_KEY_INFORMATION>();
                let mut disposition = 0u32;
                if !safe_copy(
                    (&raw mut disposition).cast(),
                    pre.Disposition.cast(),
                    size_of::<u32>(),
                ) || disposition != REG_CREATED_NEW_KEY
                {
                    return STATUS_SUCCESS;
                }
                if let Some(rec) =
                    build(RegOp::CreateKey, post.Object, ptr::null_mut(), 0, ptr::null_mut(), 0)
                {
                    rec.commit(post.Status);
                }
            }
            _ => {}
        }
    }
    STATUS_SUCCESS
}
