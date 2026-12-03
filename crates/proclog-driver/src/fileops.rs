//! ミニフィルタのコールバックで作成/書き込み/削除/名前変更を捕捉し、ファイル用リングに積む。
//! イベントは 1 件 ~2KB あるのでスタックには置かず、ロック内でリングの枠に直接書く。

use core::{
    mem::size_of,
    ptr,
    sync::atomic::{AtomicU32, AtomicU64, Ordering},
};

use proclog_common::{
    FILE_FLAG_DELETE_ON_CLOSE, FILE_FLAG_DIRECTORY, FILE_FLAG_NEW_PATH_TRUNCATED,
    FILE_FLAG_PATH_TRUNCATED, FileEvent, FileOp, PROTOCOL_VERSION, ReadEventsHeader,
};
use wdk_sys::{
    _FILE_INFORMATION_CLASS, _POOL_TYPE, BOOLEAN, FILE_DISPOSITION_INFORMATION,
    FILE_DISPOSITION_INFORMATION_EX, IRP_MJ_CLEANUP, IRP_MJ_CREATE, IRP_MJ_SET_INFORMATION,
    IRP_MJ_WRITE, KGUARDED_MUTEX, NTSTATUS, POOL_FLAG_PAGED, PVOID, STATUS_BUFFER_TOO_SMALL,
    STATUS_INSUFFICIENT_RESOURCES, STATUS_INVALID_DEVICE_REQUEST, STATUS_SUCCESS, UNICODE_STRING,
    ntddk::{
        ExAllocatePool2, ExFreePoolWithTag, KeAcquireGuardedMutex, KeInitializeGuardedMutex,
        KeReleaseGuardedMutex,
    },
};

use crate::{POOL_TAG, copy_unicode, flt, now_filetime};

/// ファイル用リングの件数。1 件 ~2KB なので ~8.7MB (ページプール)。
const FILE_QUEUE_CAPACITY: usize = 4096;

// wdk-sys / 生成バインディングに無い定数
const IRP_MJ_OPERATION_END: u8 = 0x80;
const FILE_OPENED: usize = 1;
const FILE_CREATED: usize = 2;
/// FILE_READ_ATTRIBUTES | READ_CONTROL | SYNCHRONIZE (中身に触れないアクセス)
const METADATA_ACCESS: u32 = 0x0000_0080 | 0x0002_0000 | 0x0010_0000;
const FILE_DELETE_ON_CLOSE: u32 = 0x0000_1000;
const FILE_DISPOSITION_DELETE: u32 = 0x1;
const STATUS_REPARSE: NTSTATUS = 0x0000_0104;
const NAME_OPTIONS: u32 = flt::FLT_FILE_NAME_OPENED | flt::FLT_FILE_NAME_QUERY_DEFAULT;

type PreStatus = flt::FLT_PREOP_CALLBACK_STATUS;
type PostStatus = flt::FLT_POSTOP_CALLBACK_STATUS;
const PRE_NO_CALLBACK: PreStatus = flt::_FLT_PREOP_CALLBACK_STATUS::FLT_PREOP_SUCCESS_NO_CALLBACK;
const PRE_SYNCHRONIZE: PreStatus = flt::_FLT_PREOP_CALLBACK_STATUS::FLT_PREOP_SYNCHRONIZE;
const PRE_WITH_CALLBACK: PreStatus =
    flt::_FLT_PREOP_CALLBACK_STATUS::FLT_PREOP_SUCCESS_WITH_CALLBACK;
const POST_FINISHED: PostStatus = flt::_FLT_POSTOP_CALLBACK_STATUS::FLT_POSTOP_FINISHED_PROCESSING;

// ---- 除外 PID ----------------------------------------------------------------

/// 通知 Event を登録したプロセス (= proclog-svc)。自分の DB 書き込みを記録しないため除外する。
static EXCLUDED_PID: AtomicU32 = AtomicU32::new(0);

pub(crate) fn set_excluded_pid(pid: u32) {
    EXCLUDED_PID.store(pid, Ordering::Relaxed);
}

/// 操作したプロセスの PID (除外対象なら None)
unsafe fn requestor_pid(data: flt::PFLT_CALLBACK_DATA) -> Option<u32> {
    let pid = unsafe { flt::FltGetRequestorProcessId(data) };
    (pid != EXCLUDED_PID.load(Ordering::Relaxed)).then_some(pid)
}

// ---- ファイル用リング --------------------------------------------------------

struct FileRing {
    mutex: KGUARDED_MUTEX,
    ring: *mut FileEvent,
    head: usize,
    len: usize,
    dropped: u64,
}

static mut RING: FileRing = FileRing {
    // SAFETY: C の POD。init で KeInitializeGuardedMutex する。
    mutex: unsafe { core::mem::zeroed() },
    ring: ptr::null_mut(),
    head: 0,
    len: 0,
    dropped: 0,
};

/// リングを確保する (DriverEntry から、フィルタ開始前に呼ぶ)
pub(crate) unsafe fn init() -> NTSTATUS {
    let r = &raw mut RING;
    unsafe {
        KeInitializeGuardedMutex(&raw mut (*r).mutex);
        let p = ExAllocatePool2(
            POOL_FLAG_PAGED,
            (FILE_QUEUE_CAPACITY * size_of::<FileEvent>()) as _,
            POOL_TAG,
        );
        if p.is_null() {
            return STATUS_INSUFFICIENT_RESOURCES;
        }
        (*r).ring = p.cast();
        (*r).head = 0;
        (*r).len = 0;
        (*r).dropped = 0;
    }
    STATUS_SUCCESS
}

/// リングを解放する (FltUnregisterFilter の後に呼ぶ)
pub(crate) unsafe fn free() {
    let r = &raw mut RING;
    unsafe {
        if !(*r).ring.is_null() {
            ExFreePoolWithTag((*r).ring.cast(), POOL_TAG);
            (*r).ring = ptr::null_mut();
        }
    }
}

/// イベントの中身 (パスは参照で受け取り、ロック内でコピーする)
struct Record<'a> {
    op: FileOp,
    pid: u32,
    status: NTSTATUS,
    flags: u32,
    desired_access: u32,
    create_options: u32,
    create_result: u32,
    write_count: u32,
    write_bytes: u64,
    path: Option<&'a UNICODE_STRING>,
    new_path: Option<&'a UNICODE_STRING>,
}

impl Record<'_> {
    fn new(op: FileOp, pid: u32) -> Self {
        Self {
            op,
            pid,
            status: STATUS_SUCCESS,
            flags: 0,
            desired_access: 0,
            create_options: 0,
            create_result: 0,
            write_count: 0,
            write_bytes: 0,
            path: None,
            new_path: None,
        }
    }
}

/// リングに 1 件積む。空から 1 件になったときだけ読み手を起こす。IRQL <= APC_LEVEL。
unsafe fn push(rec: &Record) {
    let timestamp = now_filetime();
    let r = &raw mut RING;
    let was_empty;
    unsafe {
        KeAcquireGuardedMutex(&raw mut (*r).mutex);
        if (*r).ring.is_null() {
            KeReleaseGuardedMutex(&raw mut (*r).mutex);
            return;
        }
        if (*r).len == FILE_QUEUE_CAPACITY {
            (*r).head = ((*r).head + 1) % FILE_QUEUE_CAPACITY;
            (*r).len -= 1;
            (*r).dropped += 1;
        }
        was_empty = (*r).len == 0;
        let idx = ((*r).head + (*r).len) % FILE_QUEUE_CAPACITY;
        (*r).len += 1;

        // 前回の内容 (他のパス) がユーザーに漏れないようゼロクリアしてから埋める
        let ev = &mut *(*r).ring.add(idx);
        ptr::write_bytes(ptr::from_mut(ev), 0, 1);
        ev.op = rec.op as u32;
        ev.pid = rec.pid;
        ev.status = rec.status;
        ev.timestamp = timestamp;
        ev.desired_access = rec.desired_access;
        ev.create_options = rec.create_options;
        ev.create_result = rec.create_result;
        ev.write_count = rec.write_count;
        ev.write_bytes = rec.write_bytes;
        let mut flags = rec.flags;
        if let Some(p) = rec.path {
            let (n, t) = copy_unicode(p, &mut ev.path);
            ev.path_len = n;
            if t {
                flags |= FILE_FLAG_PATH_TRUNCATED;
            }
        }
        if let Some(p) = rec.new_path {
            let (n, t) = copy_unicode(p, &mut ev.new_path);
            ev.new_path_len = n;
            if t {
                flags |= FILE_FLAG_NEW_PATH_TRUNCATED;
            }
        }
        ev.flags = flags;
        KeReleaseGuardedMutex(&raw mut (*r).mutex);
    }
    if was_empty {
        crate::notify_reader();
    }
}

/// IOCTL_PROCLOG_READ_FILE_EVENTS: 出力バッファに入るだけ取り出す
pub(crate) unsafe fn ioctl_read(buf: PVOID, out_len: usize) -> (NTSTATUS, usize) {
    const HDR: usize = size_of::<ReadEventsHeader>();
    const EV: usize = size_of::<FileEvent>();
    if buf.is_null() || out_len < HDR {
        return (STATUS_BUFFER_TOO_SMALL, 0);
    }
    let max = (out_len - HDR) / EV;
    let out = unsafe { buf.cast::<u8>().add(HDR).cast::<FileEvent>() };
    let r = &raw mut RING;
    unsafe {
        KeAcquireGuardedMutex(&raw mut (*r).mutex);
        if (*r).ring.is_null() {
            KeReleaseGuardedMutex(&raw mut (*r).mutex);
            return (STATUS_INVALID_DEVICE_REQUEST, 0);
        }
        let n = (*r).len.min(max);
        let first = n.min(FILE_QUEUE_CAPACITY - (*r).head);
        ptr::copy_nonoverlapping((*r).ring.add((*r).head), out, first);
        ptr::copy_nonoverlapping((*r).ring, out.add(first), n - first);
        (*r).head = ((*r).head + n) % FILE_QUEUE_CAPACITY;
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

// ---- 名前の照会 --------------------------------------------------------------

/// FltGetFileNameInformation の結果 (drop で解放)
struct Name(flt::PFLT_FILE_NAME_INFORMATION);

impl Name {
    unsafe fn query(data: flt::PFLT_CALLBACK_DATA) -> Option<Self> {
        let mut info = ptr::null_mut();
        let status = unsafe { flt::FltGetFileNameInformation(data, NAME_OPTIONS, &mut info) };
        (status == STATUS_SUCCESS && !info.is_null()).then(|| Self(info))
    }

    fn take(self) -> flt::PFLT_FILE_NAME_INFORMATION {
        let p = self.0;
        core::mem::forget(self);
        p
    }

    fn get(&self) -> &UNICODE_STRING {
        unsafe { &(*self.0).Name }
    }
}

impl Drop for Name {
    fn drop(&mut self) {
        unsafe { flt::FltReleaseFileNameInformation(self.0) };
    }
}

// ---- 作成/オープン ------------------------------------------------------------

/// post-create (PASSIVE_LEVEL が保証される)。成功したオープンだけ記録する。
unsafe extern "C" fn post_create(
    data: flt::PFLT_CALLBACK_DATA,
    objs: flt::PCFLT_RELATED_OBJECTS,
    _ctx: PVOID,
    flags: flt::FLT_POST_OPERATION_FLAGS,
) -> PostStatus {
    unsafe {
        let status = (*data).IoStatus.__bindgen_anon_1.Status;
        if flags & flt::FLTFL_POST_OPERATION_DRAINING != 0 || status < 0 || status == STATUS_REPARSE {
            return POST_FINISHED;
        }
        let Some(pid) = requestor_pid(data) else {
            return POST_FINISHED;
        };
        let fo = (*objs).FileObject;
        // ボリュームそのもののオープンは記録しない
        if fo.is_null() || ((*fo).FileName.Length == 0 && (*fo).RelatedFileObject.is_null()) {
            return POST_FINISHED;
        }
        let result = (*data).IoStatus.Information as usize;
        let mut is_dir: BOOLEAN = 0;
        let _ = flt::FltIsDirectory(fo, (*objs).Instance, &mut is_dir);
        // ディレクトリは件数が多いので、新しく作った場合だけ記録する
        if is_dir != 0 && result != FILE_CREATED {
            return POST_FINISHED;
        }
        let create = (*(*data).Iopb).Parameters.Create.as_ref();
        let access = if create.SecurityContext.is_null() {
            0
        } else {
            (*create.SecurityContext).DesiredAccess
        };
        // 属性を見るだけの既存オープン (エクスプローラ等で大量に出る) は記録しない
        if result == FILE_OPENED
            && access & !METADATA_ACCESS == 0
            && create.Options & FILE_DELETE_ON_CLOSE == 0
        {
            return POST_FINISHED;
        }
        let Some(name) = Name::query(data) else {
            return POST_FINISHED;
        };

        let mut rec = Record::new(FileOp::Create, pid);
        rec.status = status;
        rec.create_options = create.Options;
        rec.create_result = result as u32;
        rec.desired_access = access;
        if is_dir != 0 {
            rec.flags |= FILE_FLAG_DIRECTORY;
        }
        if create.Options & FILE_DELETE_ON_CLOSE != 0 {
            rec.flags |= FILE_FLAG_DELETE_ON_CLOSE;
        }
        rec.path = Some(name.get());
        push(&rec);
    }
    POST_FINISHED
}

// ---- 書き込み (ハンドルごとに集計) --------------------------------------------

/// ストリームハンドルコンテキスト。FltAllocateContext で非ページプールに確保される。
#[repr(C)]
struct WriteCtx {
    count: AtomicU32,
    bytes: AtomicU64,
}

/// このハンドルの WriteCtx を取得 (無ければ作る)。返した参照は FltReleaseContext すること。
unsafe fn write_ctx(objs: flt::PCFLT_RELATED_OBJECTS, create: bool) -> *mut WriteCtx {
    unsafe {
        let (inst, fo) = ((*objs).Instance, (*objs).FileObject);
        let mut ctx: flt::PFLT_CONTEXT = ptr::null_mut();
        if flt::FltGetStreamHandleContext(inst, fo, &mut ctx) == STATUS_SUCCESS {
            return ctx.cast();
        }
        if !create {
            return ptr::null_mut();
        }
        let filter = (*crate::state()).filter;
        if flt::FltAllocateContext(
            filter,
            flt::FLT_STREAMHANDLE_CONTEXT as u16,
            size_of::<WriteCtx>() as _,
            _POOL_TYPE::NonPagedPoolNx,
            &mut ctx,
        ) != STATUS_SUCCESS
        {
            return ptr::null_mut();
        }
        ptr::write(
            ctx.cast::<WriteCtx>(),
            WriteCtx { count: AtomicU32::new(0), bytes: AtomicU64::new(0) },
        );
        let mut old: flt::PFLT_CONTEXT = ptr::null_mut();
        let status = flt::FltSetStreamHandleContext(
            inst,
            fo,
            flt::_FLT_SET_CONTEXT_OPERATION::FLT_SET_CONTEXT_KEEP_IF_EXISTS,
            ctx,
            &mut old,
        );
        if status == STATUS_SUCCESS {
            return ctx.cast();
        }
        // 他のスレッドが先に付けた (old に参照付きで返る) か、付けられなかった
        flt::FltReleaseContext(ctx);
        old.cast()
    }
}

/// pre-write (IRQL <= APC_LEVEL, ページング I/O は登録時に除外)。コンテキストを用意して post へ渡す。
/// 数えるのは post で成功を確認してから (fast I/O が失敗して IRP でやり直すと pre が 2 回来るため)。
unsafe extern "C" fn pre_write(
    data: flt::PFLT_CALLBACK_DATA,
    objs: flt::PCFLT_RELATED_OBJECTS,
    completion: *mut PVOID,
) -> PreStatus {
    unsafe {
        if requestor_pid(data).is_none() || (*(*data).Iopb).Parameters.Write.as_ref().Length == 0 {
            return PRE_NO_CALLBACK;
        }
        let ctx = write_ctx(objs, true);
        if ctx.is_null() {
            return PRE_NO_CALLBACK;
        }
        *completion = ctx.cast(); // 参照は post で解放する
    }
    PRE_WITH_CALLBACK
}

/// post-write (IRQL <= DISPATCH_LEVEL)。実際に書けたバイト数を足す。
unsafe extern "C" fn post_write(
    data: flt::PFLT_CALLBACK_DATA,
    _objs: flt::PCFLT_RELATED_OBJECTS,
    ctx: PVOID,
    _flags: flt::FLT_POST_OPERATION_FLAGS,
) -> PostStatus {
    unsafe {
        let c = ctx.cast::<WriteCtx>();
        let status = (*data).IoStatus.__bindgen_anon_1.Status;
        let written = (*data).IoStatus.Information;
        if status >= 0 && written > 0 {
            (*c).count.fetch_add(1, Ordering::Relaxed);
            (*c).bytes.fetch_add(written, Ordering::Relaxed);
        }
        flt::FltReleaseContext(ctx);
    }
    POST_FINISHED
}

/// pre-cleanup (ハンドルが閉じられた): 書き込みがあれば集計を 1 件出す
unsafe extern "C" fn pre_cleanup(
    data: flt::PFLT_CALLBACK_DATA,
    objs: flt::PCFLT_RELATED_OBJECTS,
    _ctx: *mut PVOID,
) -> PreStatus {
    unsafe {
        let ctx = write_ctx(objs, false);
        if ctx.is_null() {
            return PRE_NO_CALLBACK;
        }
        let count = (*ctx).count.swap(0, Ordering::Relaxed);
        let bytes = (*ctx).bytes.swap(0, Ordering::Relaxed);
        flt::FltReleaseContext(ctx.cast());
        if count == 0 {
            return PRE_NO_CALLBACK;
        }
        let pid = flt::FltGetRequestorProcessId(data);
        let name = Name::query(data);
        let mut rec = Record::new(FileOp::Write, pid);
        rec.write_count = count;
        rec.write_bytes = bytes;
        rec.path = name.as_ref().map(Name::get);
        push(&rec);
    }
    PRE_NO_CALLBACK
}

// ---- 削除 / 名前変更 ----------------------------------------------------------

/// pre-set-info から post-set-info へ渡す情報 (ページプール)
struct SetInfoCtx {
    op: FileOp,
    pid: u32,
    name: flt::PFLT_FILE_NAME_INFORMATION,
    dest: flt::PFLT_FILE_NAME_INFORMATION,
}

/// pre-set-info: 削除指定と名前変更だけ、名前を取って post (同期・PASSIVE) に回す
unsafe extern "C" fn pre_set_info(
    data: flt::PFLT_CALLBACK_DATA,
    objs: flt::PCFLT_RELATED_OBJECTS,
    completion: *mut PVOID,
) -> PreStatus {
    unsafe {
        let p = (*(*data).Iopb).Parameters.SetFileInformation.as_ref();
        let op = match p.FileInformationClass {
            _FILE_INFORMATION_CLASS::FileDispositionInformation => {
                let info = p.InfoBuffer.cast::<FILE_DISPOSITION_INFORMATION>();
                if info.is_null() || (*info).DeleteFile == 0 {
                    return PRE_NO_CALLBACK;
                }
                FileOp::Delete
            }
            _FILE_INFORMATION_CLASS::FileDispositionInformationEx => {
                let info = p.InfoBuffer.cast::<FILE_DISPOSITION_INFORMATION_EX>();
                if info.is_null() || (*info).Flags & FILE_DISPOSITION_DELETE == 0 {
                    return PRE_NO_CALLBACK;
                }
                FileOp::Delete
            }
            _FILE_INFORMATION_CLASS::FileRenameInformation
            | _FILE_INFORMATION_CLASS::FileRenameInformationEx => FileOp::Rename,
            _ => return PRE_NO_CALLBACK,
        };
        let Some(pid) = requestor_pid(data) else {
            return PRE_NO_CALLBACK;
        };
        let Some(name) = Name::query(data) else {
            return PRE_NO_CALLBACK;
        };

        let mut dest: flt::PFLT_FILE_NAME_INFORMATION = ptr::null_mut();
        if op == FileOp::Rename {
            let info = p.InfoBuffer.cast::<flt::FILE_RENAME_INFORMATION>();
            if !info.is_null() {
                let _ = flt::FltGetDestinationFileNameInformation(
                    (*objs).Instance,
                    (*objs).FileObject,
                    (*info).RootDirectory,
                    (&raw mut (*info).FileName).cast(),
                    (*info).FileNameLength,
                    NAME_OPTIONS,
                    &mut dest,
                );
            }
        }

        let c = ExAllocatePool2(POOL_FLAG_PAGED, size_of::<SetInfoCtx>() as _, POOL_TAG)
            .cast::<SetInfoCtx>();
        if c.is_null() {
            if !dest.is_null() {
                flt::FltReleaseFileNameInformation(dest);
            }
            return PRE_NO_CALLBACK;
        }
        ptr::write(c, SetInfoCtx { op, pid, name: name.take(), dest });
        *completion = c.cast();
    }
    PRE_SYNCHRONIZE
}

/// post-set-info (SYNCHRONIZE なので同じスレッド・IRQL <= APC_LEVEL)。成功したら記録する。
unsafe extern "C" fn post_set_info(
    data: flt::PFLT_CALLBACK_DATA,
    _objs: flt::PCFLT_RELATED_OBJECTS,
    ctx: PVOID,
    flags: flt::FLT_POST_OPERATION_FLAGS,
) -> PostStatus {
    unsafe {
        let c = ctx.cast::<SetInfoCtx>();
        if c.is_null() {
            return POST_FINISHED;
        }
        let status = (*data).IoStatus.__bindgen_anon_1.Status;
        if flags & flt::FLTFL_POST_OPERATION_DRAINING == 0 && status >= 0 {
            let mut rec = Record::new((*c).op, (*c).pid);
            rec.status = status;
            rec.path = Some(&(*(*c).name).Name);
            if !(*c).dest.is_null() {
                rec.new_path = Some(&(*(*c).dest).Name);
            }
            push(&rec);
        }
        flt::FltReleaseFileNameInformation((*c).name);
        if !(*c).dest.is_null() {
            flt::FltReleaseFileNameInformation((*c).dest);
        }
        ExFreePoolWithTag(c.cast(), POOL_TAG);
    }
    POST_FINISHED
}

// ---- 登録情報 ----------------------------------------------------------------

const fn op_reg(
    major: u32,
    flags: u32,
    pre: flt::PFLT_PRE_OPERATION_CALLBACK,
    post: flt::PFLT_POST_OPERATION_CALLBACK,
) -> flt::FLT_OPERATION_REGISTRATION {
    flt::FLT_OPERATION_REGISTRATION {
        MajorFunction: major as u8,
        Flags: flags,
        PreOperation: pre,
        PostOperation: post,
        Reserved1: ptr::null_mut(),
    }
}

/// Filter Manager に渡す操作の一覧 (登録中は参照され続けるので static)
pub(crate) static mut OPERATIONS: [flt::FLT_OPERATION_REGISTRATION; 5] = [
    op_reg(IRP_MJ_CREATE, 0, None, Some(post_create)),
    op_reg(
        IRP_MJ_WRITE,
        flt::FLTFL_OPERATION_REGISTRATION_SKIP_PAGING_IO,
        Some(pre_write),
        Some(post_write),
    ),
    op_reg(IRP_MJ_CLEANUP, 0, Some(pre_cleanup), None),
    op_reg(
        IRP_MJ_SET_INFORMATION,
        flt::FLTFL_OPERATION_REGISTRATION_SKIP_PAGING_IO,
        Some(pre_set_info),
        Some(post_set_info),
    ),
    op_reg(IRP_MJ_OPERATION_END as u32, 0, None, None),
];

/// コンテキストの種類の一覧
pub(crate) static mut CONTEXTS: [flt::FLT_CONTEXT_REGISTRATION; 2] = [
    flt::FLT_CONTEXT_REGISTRATION {
        ContextType: flt::FLT_STREAMHANDLE_CONTEXT as u16,
        Flags: 0,
        ContextCleanupCallback: None,
        Size: size_of::<WriteCtx>() as _,
        PoolTag: POOL_TAG,
        ContextAllocateCallback: None,
        ContextFreeCallback: None,
        Reserved1: ptr::null_mut(),
    },
    flt::FLT_CONTEXT_REGISTRATION {
        ContextType: flt::FLT_CONTEXT_END as u16,
        Flags: 0,
        ContextCleanupCallback: None,
        Size: 0,
        PoolTag: 0,
        ContextAllocateCallback: None,
        ContextFreeCallback: None,
        Reserved1: ptr::null_mut(),
    },
];
