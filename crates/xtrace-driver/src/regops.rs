//! レジストリ操作 (キー作成 / 値の書き込み / キー削除 / 値削除 / キー名変更) を CmRegisterCallbackEx で捕捉し、
//! 可変長レコードのリングに積む。キーパスは NT パス (`\REGISTRY\MACHINE\...`) のまま。
//!
//! 値の書き込み・削除などは pre でレコードを組み立てて CallContext に置き、post で成功したもの
//! (とアクセス拒否されたもの) だけ積む。pre では変更前の値も読んでおく (上書き・削除で消える値を残すため)。
//! 呼び出し元のバッファ (値の名前・データ) はユーザーモードのアドレスであり得るので、
//! SEH の代わりに MmCopyMemory で安全にコピーする (不正なアドレスならエラーが返るだけ)。

use core::{mem::size_of, ptr};

use wdk_sys::{
    _KEY_VALUE_INFORMATION_CLASS, _MEMORY_CACHING_TYPE, _MM_PAGE_PRIORITY, _MODE,
    _REG_NOTIFY_CLASS, CmKeyObjectType, DRIVER_OBJECT, HANDLE, KEY_QUERY_VALUE,
    KEY_VALUE_FULL_INFORMATION, KEY_VALUE_PARTIAL_INFORMATION, KGUARDED_MUTEX, LARGE_INTEGER,
    MDL_MAPPED_TO_SYSTEM_VA, MDL_SOURCE_IS_NONPAGED_POOL, MM_COPY_ADDRESS, MM_COPY_MEMORY_VIRTUAL,
    MdlMappingNoExecute, NTSTATUS, OBJ_KERNEL_HANDLE, PCUNICODE_STRING, PMDL, POOL_FLAG_PAGED,
    PUNICODE_STRING, PVOID, REG_CREATE_KEY_INFORMATION, REG_CREATED_NEW_KEY,
    REG_DELETE_KEY_INFORMATION, REG_DELETE_VALUE_KEY_INFORMATION, REG_POST_OPERATION_INFORMATION,
    REG_RENAME_KEY_INFORMATION, REG_REPLACE_KEY_INFORMATION, REG_RESTORE_KEY_INFORMATION,
    REG_SET_KEY_SECURITY_INFORMATION, REG_SET_VALUE_KEY_INFORMATION, STATUS_BUFFER_TOO_SMALL,
    STATUS_INSUFFICIENT_RESOURCES, STATUS_INVALID_DEVICE_REQUEST, STATUS_SUCCESS, UNICODE_STRING,
    ntddk::{
        CmCallbackGetKeyObjectIDEx, CmCallbackReleaseKeyObjectIDEx, CmRegisterCallbackEx,
        CmUnRegisterCallback, ExAllocatePool2, ExFreePoolWithTag, KeAcquireGuardedMutex,
        KeInitializeGuardedMutex, KeReleaseGuardedMutex, MmCopyMemory,
        MmMapLockedPagesSpecifyCache, ObOpenObjectByPointer, PsGetCurrentProcessId, ZwClose,
        ZwEnumerateValueKey, ZwQueryValueKey,
    },
};
use xtrace_common::{
    PROTOCOL_VERSION, REG_FLAG_DATA_TRUNCATED, REG_FLAG_HAS_OLD, REG_FLAG_KEY_TRUNCATED,
    REG_FLAG_NAME_TRUNCATED, REG_FLAG_NO_KEY_NAME, REG_FLAG_OLD_TRUNCATED,
    REG_FLAG_SNAPSHOT_INCOMPLETE, REG_FLAG_UNREADABLE, REG_FLAG_WITH_KEY, REG_MAX_DATA,
    REG_MAX_KEY, REG_MAX_VALUE_NAME, ReadEventsHeader, RegEventHeader, RegOp,
    protect::{is_protected_key, is_protected_key_ancestor},
};

use crate::{POOL_TAG, now_filetime};

const STATUS_ACCESS_DENIED: NTSTATUS = 0xC000_0022_u32 as NTSTATUS;
const STATUS_BUFFER_OVERFLOW: NTSTATUS = 0x8000_0005_u32 as NTSTATUS;
const STATUS_NO_MORE_ENTRIES: NTSTATUS = 0x8000_001A_u32 as NTSTATUS;
/// 変更前の値を読むときに確保する最大バイト数 (これより大きい値は中身を残さない)
const OLD_VALUE_QUERY_MAX: usize = 16 << 20;
/// キー削除時に残す値の最大件数と合計バイト数
const SNAPSHOT_MAX_VALUES: u32 = 1024;
const SNAPSHOT_MAX_BYTES: usize = 4 << 20;

/// リングのバイト数 (ページプール)
const RING_BYTES: usize = 8 << 20;
const _: () = assert!(RING_BYTES.is_multiple_of(8) && RING_BYTES > xtrace_common::REG_MAX_RECORD);

/// CmRegisterCallbackEx の高度 (ミニフィルタと同じ値。レジストリコールバック間で一意なら良い)
const ALTITUDE_STR: &str = "385217";
static ALTITUDE_W: [u16; ALTITUDE_STR.len()] = xtrace_common::ascii_to_utf16(ALTITUDE_STR);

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
    unsafe {
        ring_read(
            (*r).buf,
            (*r).head,
            (&raw mut size).cast(),
            size_of::<u32>(),
        )
    };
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
pub(crate) unsafe fn mdl_address(mdl: PMDL) -> PVOID {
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

/// IOCTL_XTRACE_READ_REG_EVENTS (METHOD_OUT_DIRECT): 出力バッファに入るだけレコードを取り出す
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
        MmCopyMemory(
            dst.cast(),
            addr,
            len as _,
            MM_COPY_MEMORY_VIRTUAL,
            &mut done,
        )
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
        (status == STATUS_SUCCESS && !name.is_null()).then(|| Self(name))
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
        if !self.0.is_null() {
            unsafe { CmCallbackReleaseKeyObjectIDEx(self.0) };
        }
    }
}

/// プールに確保したバッファ (drop で解放)
struct Pool {
    p: *mut u8,
}

impl Pool {
    unsafe fn alloc(flags: u64, len: usize) -> Option<Self> {
        let p = unsafe { ExAllocatePool2(flags, len.max(1) as _, POOL_TAG) };
        (!p.is_null()).then(|| Self { p: p.cast() })
    }
}

impl Drop for Pool {
    fn drop(&mut self) {
        if !self.p.is_null() {
            unsafe { ExFreePoolWithTag(self.p.cast(), POOL_TAG) };
        }
    }
}

/// カーネル側にコピーした UTF-16 文字列
struct WStr {
    buf: Option<Pool>,
    len: usize,
    truncated: bool,
}

impl WStr {
    fn as_slice(&self) -> &[u16] {
        match &self.buf {
            Some(b) if self.len > 0 => unsafe {
                core::slice::from_raw_parts(b.p.cast::<u16>(), self.len)
            },
            _ => &[],
        }
    }

    /// 呼び出し元の UNICODE_STRING (ユーザーモード可) を非ページプールへ安全にコピーする。読めなければ None。
    unsafe fn from_caller(p: PUNICODE_STRING, max: usize) -> Option<Self> {
        let s = unsafe { read_unicode(p) }?;
        let chars = (s.Length / 2) as usize;
        let len = chars.min(max);
        let buf = unsafe { Pool::alloc(POOL_FLAG_NON_PAGED, len * 2) }?;
        unsafe { safe_copy(buf.p, s.Buffer.cast(), len * 2) }.then_some(Self {
            buf: Some(buf),
            len,
            truncated: chars > len,
        })
    }

    /// キーオブジェクトの名前 (取れなければ None)
    unsafe fn key_name(object: PVOID) -> Option<Self> {
        let key = unsafe { KeyName::query(object) }?;
        let (src, chars) = key.chars();
        let len = chars.min(REG_MAX_KEY);
        let buf = unsafe { Pool::alloc(POOL_FLAG_PAGED, len * 2) }?;
        if len > 0 {
            unsafe { ptr::copy_nonoverlapping(src, buf.p.cast::<u16>(), len) };
        }
        Some(Self {
            buf: Some(buf),
            len,
            truncated: chars > len,
        })
    }

    /// `root` キーからの相対名 `rel` (呼び出し元のメモリ) をつないだフルパス。`rel` が `\` で始まればそのまま。
    unsafe fn joined(root: PVOID, rel: PUNICODE_STRING) -> Option<Self> {
        let rel = unsafe { Self::from_caller(rel, REG_MAX_KEY) }?;
        let rel_s = rel.as_slice();
        if rel_s.first() == Some(&(b'\\' as u16)) || root.is_null() {
            return Some(rel);
        }
        let root = unsafe { Self::key_name(root) }?;
        let root_s = root.as_slice();
        let total = root_s.len() + 1 + rel_s.len();
        let len = total.min(REG_MAX_KEY);
        let buf = unsafe { Pool::alloc(POOL_FLAG_PAGED, len * 2) }?;
        let out = unsafe { core::slice::from_raw_parts_mut(buf.p.cast::<u16>(), len) };
        for (o, c) in out.iter_mut().zip(
            root_s
                .iter()
                .chain([b'\\' as u16].iter())
                .chain(rel_s.iter()),
        ) {
            *o = *c;
        }
        Some(Self {
            buf: Some(buf),
            len,
            truncated: total > len || rel.truncated,
        })
    }
}

/// 変更前の値 (カーネルから照会したもの)
struct OldValue {
    ty: u32,
    /// 値のデータ (切り詰め前の長さは `original`)
    buf: Option<Pool>,
    offset: usize,
    len: usize,
    original: usize,
}

impl OldValue {
    fn data(&self) -> &[u8] {
        match &self.buf {
            Some(b) if self.len > 0 => unsafe {
                core::slice::from_raw_parts(b.p.add(self.offset), self.len)
            },
            _ => &[],
        }
    }
}

/// キーオブジェクトへのカーネルハンドル (drop で閉じる)
struct KeyHandle(HANDLE);

impl KeyHandle {
    unsafe fn open(object: PVOID) -> Option<Self> {
        if object.is_null() {
            return None;
        }
        let mut h: HANDLE = ptr::null_mut();
        let status = unsafe {
            ObOpenObjectByPointer(
                object,
                OBJ_KERNEL_HANDLE,
                ptr::null_mut(),
                KEY_QUERY_VALUE,
                *CmKeyObjectType,
                _MODE::KernelMode as _,
                &mut h,
            )
        };
        (status == STATUS_SUCCESS).then(|| Self(h))
    }
}

impl Drop for KeyHandle {
    fn drop(&mut self) {
        unsafe {
            if !self.0.is_null() {
                let _ = ZwClose(self.0);
            }
        }
    }
}

/// サイズを聞いてから確保して読む Zw* 照会の共通部分。(バッファ, 長さ) を返す。
unsafe fn query_sized(
    mut call: impl FnMut(PVOID, u32, &mut u32) -> NTSTATUS,
) -> Option<(Pool, usize)> {
    let mut needed = 0u32;
    let status = call(ptr::null_mut(), 0, &mut needed);
    if status != STATUS_BUFFER_TOO_SMALL && status != STATUS_BUFFER_OVERFLOW {
        return None;
    }
    let needed = needed as usize;
    if needed == 0 || needed > OLD_VALUE_QUERY_MAX {
        return None;
    }
    let buf = unsafe { Pool::alloc(POOL_FLAG_PAGED, needed) }?;
    let mut ret = 0u32;
    (call(buf.p.cast(), needed as u32, &mut ret) == STATUS_SUCCESS).then_some((buf, ret as usize))
}

/// 値 `name` の今の内容。値が無ければ None。大きすぎて読めなければ中身なし (`buf` = None)。
unsafe fn query_value(key: &KeyHandle, name: &[u16]) -> Option<OldValue> {
    let mut us = UNICODE_STRING {
        Length: (name.len() * 2) as u16,
        MaximumLength: (name.len() * 2) as u16,
        // 既定値 (名前が空) のとき空スライスのポインタはダミー (0x2) なので NULL にする。
        // そのまま渡すと Verifier にユーザーモードのアドレスとみなされる (0xC4/0xE3)
        Buffer: if name.is_empty() {
            ptr::null_mut()
        } else {
            name.as_ptr().cast_mut()
        },
    };
    let class = _KEY_VALUE_INFORMATION_CLASS::KeyValuePartialInformation;
    // 先に固定部分だけ読んで型とサイズを知る
    let mut head: KEY_VALUE_PARTIAL_INFORMATION = unsafe { core::mem::zeroed() };
    let mut needed = 0u32;
    let status = unsafe {
        ZwQueryValueKey(
            key.0,
            &mut us,
            class,
            (&raw mut head).cast(),
            size_of::<KEY_VALUE_PARTIAL_INFORMATION>() as u32,
            &mut needed,
        )
    };
    if status != STATUS_SUCCESS && status != STATUS_BUFFER_OVERFLOW {
        return None; // 値が無い (STATUS_OBJECT_NAME_NOT_FOUND) など
    }
    let original = head.DataLength as usize;
    let data_offset = core::mem::offset_of!(KEY_VALUE_PARTIAL_INFORMATION, Data);
    let full =
        unsafe { query_sized(|p, len, ret| ZwQueryValueKey(key.0, &mut us, class, p, len, ret)) };
    Some(match full {
        Some((buf, ret)) if ret >= data_offset => {
            let info = unsafe { &*buf.p.cast::<KEY_VALUE_PARTIAL_INFORMATION>() };
            let ty = info.Type;
            let have = (info.DataLength as usize).min(ret - data_offset);
            OldValue {
                ty,
                buf: Some(buf),
                offset: data_offset,
                len: have,
                original,
            }
        }
        _ => OldValue {
            ty: head.Type,
            buf: None,
            offset: 0,
            len: 0,
            original,
        },
    })
}

/// プールに確保したレコード (drop で解放)。先頭 8 バイトに次のレコードへのポインタを持つ
/// (キー削除時に消える値のレコードをつなぐ)。
struct Record {
    /// 確保した先頭 (next ポインタ)。レコード本体は +8
    base: *mut u8,
}

const LINK: usize = size_of::<*mut u8>();

impl Record {
    fn body(&self) -> *mut u8 {
        unsafe { self.base.add(LINK) }
    }

    fn header(&mut self) -> &mut RegEventHeader {
        unsafe { &mut *self.body().cast::<RegEventHeader>() }
    }

    fn take_next(&mut self) -> Option<Record> {
        unsafe {
            let slot = self.base.cast::<*mut u8>();
            let next = *slot;
            *slot = ptr::null_mut();
            (!next.is_null()).then(|| Record { base: next })
        }
    }

    fn set_next(&mut self, next: Option<Record>) {
        let p = next.map_or(ptr::null_mut(), |r| {
            let b = r.base;
            core::mem::forget(r);
            b
        });
        unsafe { *self.base.cast::<*mut u8>() = p };
    }

    /// CallContext に置くため所有権を手放す
    fn into_raw(self) -> PVOID {
        let p = self.base;
        core::mem::forget(self);
        p.cast()
    }

    unsafe fn from_raw(p: PVOID) -> Option<Self> {
        (!p.is_null()).then(|| Self { base: p.cast() })
    }

    /// 状態を書いてリングに積む。つないだレコード (消える値) を先に積む。
    /// つながりは最大 SNAPSHOT_MAX_VALUES 個あるので、再帰せずループで辿る (カーネルスタックは 24KB ほどしかない)。
    fn commit(mut self, status: NTSTATUS, with_chain: bool) {
        let mut next = self.take_next();
        while let Some(mut r) = next {
            next = r.take_next();
            if with_chain {
                r.push_with(status);
            }
            // r はここで解放される
        }
        self.push_with(status);
    }

    fn push_with(&mut self, status: NTSTATUS) {
        self.header().status = status;
        let size = self.header().size as usize;
        unsafe { push(self.body(), size) };
    }
}

impl Drop for Record {
    fn drop(&mut self) {
        // then_some などで空のまま作られた値が捨てられても落ちないように
        if self.base.is_null() {
            return;
        }
        // つないだ先も順に解放する (再帰しないようループで)
        let mut next = self.take_next();
        while let Some(mut r) = next {
            next = r.take_next();
            drop(r);
        }
        unsafe { ExFreePoolWithTag(self.base.cast(), POOL_TAG) };
    }
}

/// レコードを組み立てる。`key` と `name` はカーネルにコピー済みのもの、
/// `data` は呼び出し元のメモリ (ユーザーモード可、MmCopyMemory で読む)。
unsafe fn build(
    op: RegOp,
    key: Option<&WStr>,
    name: Option<&WStr>,
    value_type: u32,
    data: Option<(PVOID, u32)>,
    old: Option<&OldValue>,
    mut flags: u32,
) -> Option<Record> {
    let key_s = key.map_or(&[][..], WStr::as_slice);
    match key {
        None => flags |= REG_FLAG_NO_KEY_NAME,
        Some(k) if k.truncated => flags |= REG_FLAG_KEY_TRUNCATED,
        _ => {}
    }
    let name_s = name.map_or(&[][..], WStr::as_slice);
    if name.is_some_and(|n| n.truncated) {
        flags |= REG_FLAG_NAME_TRUNCATED;
    }

    let (data_ptr, data_original) = data.map_or((ptr::null_mut(), 0), |(p, n)| (p, n as usize));
    let data_len = data_original.min(REG_MAX_DATA);
    if data_original > data_len {
        flags |= REG_FLAG_DATA_TRUNCATED;
    }

    let old_s = old.map_or(&[][..], OldValue::data);
    let old_len = old_s.len().min(REG_MAX_DATA);
    if let Some(o) = old {
        flags |= REG_FLAG_HAS_OLD;
        if o.original > old_len {
            flags |= REG_FLAG_OLD_TRUNCATED;
        }
    }

    let size = RegEventHeader::record_size(key_s.len(), name_s.len(), data_len, old_len);
    // MmCopyMemory のコピー先は非ページメモリでなければならない (ページプールだと
    // ページフォールトでバグチェックする)。ExAllocatePool2 はゼロ初期化するので next もパディングもゼロ。
    let p = unsafe { ExAllocatePool2(POOL_FLAG_NON_PAGED, (LINK + size) as _, POOL_TAG) };
    if p.is_null() {
        return None;
    }
    let mut rec = Record { base: p.cast() };

    let body = rec.body();
    let data_ok;
    unsafe {
        let key_dst = body.add(RegEventHeader::SIZE);
        let name_dst = key_dst.add(key_s.len() * 2);
        let data_dst = name_dst.add(name_s.len() * 2);
        let old_dst = data_dst.add(data_len);
        ptr::copy_nonoverlapping(key_s.as_ptr().cast::<u8>(), key_dst, key_s.len() * 2);
        ptr::copy_nonoverlapping(name_s.as_ptr().cast::<u8>(), name_dst, name_s.len() * 2);
        ptr::copy_nonoverlapping(old_s.as_ptr(), old_dst, old_len);
        data_ok = safe_copy(data_dst, data_ptr.cast(), data_len);
        if !data_ok {
            // 読めなかった分は残さず、old_data をデータの位置へ詰める (読み手は data_len で位置を決める)
            ptr::copy(old_dst, data_dst, old_len);
            ptr::write_bytes(data_dst.add(old_len), 0, data_len);
            flags |= REG_FLAG_UNREADABLE;
        }
    }
    let data_len = if data_ok { data_len } else { 0 };

    let h = rec.header();
    h.size = size as u32;
    h.op = op as u32;
    h.pid = unsafe { PsGetCurrentProcessId() } as usize as u32;
    h.timestamp = now_filetime();
    h.flags = flags;
    h.value_type = value_type;
    h.data_len = data_len as u32;
    h.data_original_len = data_original as u32;
    h.key_len = key_s.len() as u16;
    h.value_name_len = name_s.len() as u16;
    if let Some(o) = old {
        h.old_value_type = o.ty;
        h.old_data_len = old_len as u32;
        h.old_data_original_len = o.original as u32;
    }
    Some(rec)
}

/// キーを消す前に、そのキーにある値を全部読んで「キーと一緒に消える値」のレコードにする。
/// (先頭のレコード, 上限で打ち切ったか) を返す。
unsafe fn snapshot_values(object: PVOID, key: Option<&WStr>) -> (Option<Record>, bool) {
    let Some(h) = (unsafe { KeyHandle::open(object) }) else {
        return (None, false);
    };
    let class = _KEY_VALUE_INFORMATION_CLASS::KeyValueFullInformation;
    let mut head: Option<Record> = None;
    let mut total = 0usize;
    // 読めなかった (大きすぎる・確保できない) 値があれば「途中まで」と印を付ける
    let mut skipped = false;
    let name_offset = core::mem::offset_of!(KEY_VALUE_FULL_INFORMATION, Name);
    for index in 0..SNAPSHOT_MAX_VALUES {
        let mut needed = 0u32;
        let status =
            unsafe { ZwEnumerateValueKey(h.0, index, class, ptr::null_mut(), 0, &mut needed) };
        if status == STATUS_NO_MORE_ENTRIES {
            return (head, skipped);
        }
        let Some((buf, ret)) =
            (unsafe { query_sized(|p, len, r| ZwEnumerateValueKey(h.0, index, class, p, len, r)) })
        else {
            skipped = true;
            continue;
        };
        let info = unsafe { &*buf.p.cast::<KEY_VALUE_FULL_INFORMATION>() };
        let name_bytes = (info.NameLength as usize).min(ret.saturating_sub(name_offset));
        let off = info.DataOffset as usize;
        let data_len = (info.DataLength as usize).min(ret.saturating_sub(off));
        let name_chars = (name_bytes / 2).min(REG_MAX_VALUE_NAME);
        let name_buf = unsafe { Pool::alloc(POOL_FLAG_PAGED, name_chars * 2) };
        let Some(name_buf) = name_buf else {
            skipped = true;
            continue;
        };
        unsafe {
            ptr::copy_nonoverlapping(buf.p.add(name_offset), name_buf.p, name_chars * 2);
        }
        let name = WStr {
            buf: Some(name_buf),
            len: name_chars,
            truncated: name_bytes / 2 > name_chars,
        };
        let ty = info.Type;
        let original = info.DataLength as usize;
        total += data_len.min(REG_MAX_DATA);
        let old = OldValue {
            ty,
            buf: Some(buf),
            offset: off,
            len: data_len,
            original,
        };
        if let Some(mut rec) = unsafe {
            build(
                RegOp::DeleteValue,
                key,
                Some(&name),
                0,
                None,
                Some(&old),
                REG_FLAG_WITH_KEY,
            )
        } {
            rec.set_next(head.take());
            head = Some(rec);
        } else {
            skipped = true;
        }
        if total >= SNAPSHOT_MAX_BYTES {
            return (head, true);
        }
    }
    // 件数の上限まで来た: まだ残っていれば打ち切り
    let mut needed = 0u32;
    let more = unsafe {
        ZwEnumerateValueKey(
            h.0,
            SNAPSHOT_MAX_VALUES,
            class,
            ptr::null_mut(),
            0,
            &mut needed,
        )
    } != STATUS_NO_MORE_ENTRIES;
    (head, more || skipped)
}

/// 守るキー (サービスとドライバのキー。`ancestors` なら親の SYSTEM・制御セット・Services も) への
/// ユーザーモードからの変更で、いま守っているか
fn denied(key: Option<&WStr>, ancestors: bool) -> bool {
    if !crate::protect::deny_user() {
        return false;
    }
    key.is_some_and(|k| {
        let s = k.as_slice();
        is_protected_key(s) || (ancestors && is_protected_key_ancestor(s))
    })
}

/// 拒否した操作: レコードがあれば「アクセス拒否」として積み、CallContext を空にして拒否の状態を返す
unsafe fn refuse(rec: Option<Record>, call_context: &mut PVOID) -> NTSTATUS {
    if let Some(r) = rec {
        r.commit(STATUS_ACCESS_DENIED, false);
    }
    *call_context = ptr::null_mut();
    STATUS_ACCESS_DENIED
}

/// キーを指すだけの操作 (権限の変更・復元・差し替え) を守るキーに対して拒否するか
unsafe fn denied_object(object: PVOID) -> bool {
    if !crate::protect::deny_user() {
        return false;
    }
    let key = unsafe { WStr::key_name(object) };
    denied(key.as_ref(), true)
}

/// 値の書き込み・削除の pre: 名前を写し、今の値を読んでからレコードを作る
unsafe fn build_value_op(
    op: RegOp,
    key: Option<WStr>,
    object: PVOID,
    value_name: PUNICODE_STRING,
    value_type: u32,
    data: Option<(PVOID, u32)>,
) -> Option<Record> {
    let name = unsafe { WStr::from_caller(value_name, REG_MAX_VALUE_NAME) };
    let mut flags = 0;
    let old = match &name {
        Some(n) if !n.truncated => unsafe {
            KeyHandle::open(object).and_then(|h| query_value(&h, n.as_slice()))
        },
        Some(_) => None,
        None => {
            flags |= REG_FLAG_UNREADABLE;
            None
        }
    };
    unsafe {
        build(
            op,
            key.as_ref(),
            name.as_ref(),
            value_type,
            data,
            old.as_ref(),
            flags,
        )
    }
}

// ---- コールバック ------------------------------------------------------------

/// post で積む操作か (成功したものと、アクセス拒否されたもの)
fn worth_recording(status: NTSTATUS) -> bool {
    status == STATUS_SUCCESS || status == STATUS_ACCESS_DENIED
}

/// レジストリ操作の通知。操作したスレッドのコンテキスト・PASSIVE_LEVEL で呼ばれる。
/// ここから Zw* のレジストリ関数を呼ぶと再びこのコールバックが来るが、照会系は無視するので問題ない。
unsafe extern "C" fn on_registry(_context: PVOID, arg1: PVOID, arg2: PVOID) -> NTSTATUS {
    if arg2.is_null() {
        return STATUS_SUCCESS;
    }
    let class = arg1 as usize as _REG_NOTIFY_CLASS::Type;
    unsafe {
        match class {
            _REG_NOTIFY_CLASS::RegNtPreSetValueKey => {
                let info = &mut *arg2.cast::<REG_SET_VALUE_KEY_INFORMATION>();
                let key = WStr::key_name(info.Object);
                let deny = denied(key.as_ref(), false);
                let rec = build_value_op(
                    RegOp::SetValue,
                    key,
                    info.Object,
                    info.ValueName,
                    info.Type,
                    Some((info.Data, info.DataSize)),
                );
                if deny {
                    return refuse(rec, &mut info.CallContext);
                }
                info.CallContext = rec.map_or(ptr::null_mut(), Record::into_raw);
            }
            _REG_NOTIFY_CLASS::RegNtPreDeleteValueKey => {
                let info = &mut *arg2.cast::<REG_DELETE_VALUE_KEY_INFORMATION>();
                let key = WStr::key_name(info.Object);
                let deny = denied(key.as_ref(), false);
                let rec = build_value_op(
                    RegOp::DeleteValue,
                    key,
                    info.Object,
                    info.ValueName,
                    0,
                    None,
                );
                if deny {
                    return refuse(rec, &mut info.CallContext);
                }
                info.CallContext = rec.map_or(ptr::null_mut(), Record::into_raw);
            }
            _REG_NOTIFY_CLASS::RegNtPreSetKeySecurity => {
                let info = &mut *arg2.cast::<REG_SET_KEY_SECURITY_INFORMATION>();
                if denied_object(info.Object) {
                    return refuse(None, &mut info.CallContext);
                }
            }
            _REG_NOTIFY_CLASS::RegNtPreRestoreKey => {
                let info = &mut *arg2.cast::<REG_RESTORE_KEY_INFORMATION>();
                if denied_object(info.Object) {
                    return refuse(None, &mut info.CallContext);
                }
            }
            _REG_NOTIFY_CLASS::RegNtPreReplaceKey => {
                let info = &mut *arg2.cast::<REG_REPLACE_KEY_INFORMATION>();
                if denied_object(info.Object) {
                    return refuse(None, &mut info.CallContext);
                }
            }
            _REG_NOTIFY_CLASS::RegNtPreDeleteKey => {
                let info = &mut *arg2.cast::<REG_DELETE_KEY_INFORMATION>();
                let key = WStr::key_name(info.Object);
                if denied(key.as_ref(), true) {
                    let rec = build(RegOp::DeleteKey, key.as_ref(), None, 0, None, None, 0);
                    return refuse(rec, &mut info.CallContext);
                }
                let (values, incomplete) = snapshot_values(info.Object, key.as_ref());
                let flags = if incomplete {
                    REG_FLAG_SNAPSHOT_INCOMPLETE
                } else {
                    0
                };
                info.CallContext =
                    match build(RegOp::DeleteKey, key.as_ref(), None, 0, None, None, flags) {
                        Some(mut rec) => {
                            rec.set_next(values);
                            rec.into_raw()
                        }
                        None => ptr::null_mut(), // values は drop で解放
                    };
            }
            _REG_NOTIFY_CLASS::RegNtPreRenameKey => {
                let info = &mut *arg2.cast::<REG_RENAME_KEY_INFORMATION>();
                let key = WStr::key_name(info.Object);
                let new_name = WStr::from_caller(info.NewName, REG_MAX_VALUE_NAME);
                let flags = if new_name.is_none() {
                    REG_FLAG_UNREADABLE
                } else {
                    0
                };
                let rec = build(
                    RegOp::RenameKey,
                    key.as_ref(),
                    new_name.as_ref(),
                    0,
                    None,
                    None,
                    flags,
                );
                if denied(key.as_ref(), true) {
                    return refuse(rec, &mut info.CallContext);
                }
                info.CallContext = rec.map_or(ptr::null_mut(), Record::into_raw);
            }
            _REG_NOTIFY_CLASS::RegNtPostSetValueKey
            | _REG_NOTIFY_CLASS::RegNtPostDeleteValueKey
            | _REG_NOTIFY_CLASS::RegNtPostDeleteKey
            | _REG_NOTIFY_CLASS::RegNtPostRenameKey => {
                let post = &*arg2.cast::<REG_POST_OPERATION_INFORMATION>();
                // 記録しない結果なら捨てる (Record の drop で解放)
                if let Some(rec) = Record::from_raw(post.CallContext)
                    && worth_recording(post.Status)
                {
                    // 拒否されたキー削除では値は消えていないので、値のレコードは出さない
                    rec.commit(post.Status, post.Status == STATUS_SUCCESS);
                }
            }
            _REG_NOTIFY_CLASS::RegNtPostCreateKeyEx => {
                let post = &*arg2.cast::<REG_POST_OPERATION_INFORMATION>();
                if post.PreInformation.is_null() {
                    return STATUS_SUCCESS;
                }
                let pre = &*post.PreInformation.cast::<REG_CREATE_KEY_INFORMATION>();
                if post.Status == STATUS_ACCESS_DENIED {
                    // 作れなかった (開けなかった) キー。名前は親キー + 相対名から作る
                    let key = WStr::joined(pre.RootObject, pre.CompleteName);
                    if let Some(rec) = build(RegOp::CreateKey, key.as_ref(), None, 0, None, None, 0)
                    {
                        rec.commit(post.Status, false);
                    }
                    return STATUS_SUCCESS;
                }
                if post.Status != STATUS_SUCCESS {
                    return STATUS_SUCCESS;
                }
                // 既存キーのオープン (REG_OPENED_EXISTING_KEY) は記録しない
                let mut disposition = 0u32;
                if !safe_copy(
                    (&raw mut disposition).cast(),
                    pre.Disposition.cast(),
                    size_of::<u32>(),
                ) || disposition != REG_CREATED_NEW_KEY
                {
                    return STATUS_SUCCESS;
                }
                let key = WStr::key_name(post.Object);
                if let Some(rec) = build(RegOp::CreateKey, key.as_ref(), None, 0, None, None, 0) {
                    rec.commit(post.Status, false);
                }
            }
            _ => {}
        }
    }
    STATUS_SUCCESS
}
