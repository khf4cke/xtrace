//! ミニフィルタのコールバックで作成/書き込み/削除/名前変更を捕捉し、ファイル用リングに積む。
//! イベントは 1 件 ~2KB あるのでスタックには置かず、ロック内でリングの枠に直接書く。

use core::{
    mem::size_of,
    ptr,
    sync::atomic::{AtomicU32, AtomicU64, Ordering},
};

use wdk_sys::{
    _FILE_INFORMATION_CLASS, _FS_FILTER_SECTION_SYNC_TYPE, _POOL_TYPE, BOOLEAN,
    FILE_BASIC_INFORMATION, FILE_DISPOSITION_INFORMATION, FILE_DISPOSITION_INFORMATION_EX,
    FILE_END_OF_FILE_INFORMATION, FILE_ID_INFORMATION, IRP_MJ_CLEANUP, IRP_MJ_CREATE,
    IRP_MJ_SET_INFORMATION, IRP_MJ_SET_SECURITY, IRP_MJ_WRITE, KGUARDED_MUTEX, NTSTATUS,
    PAGE_EXECUTE_READWRITE, PAGE_READWRITE, POOL_FLAG_PAGED, PVOID, STATUS_BUFFER_TOO_SMALL,
    STATUS_INSUFFICIENT_RESOURCES, STATUS_INVALID_DEVICE_REQUEST, STATUS_SUCCESS, UNICODE_STRING,
    ntddk::{
        ExAllocatePool2, ExFreePoolWithTag, KeAcquireGuardedMutex, KeInitializeGuardedMutex,
        KeReleaseGuardedMutex,
    },
};
use xtrace_common::{
    FILE_FLAG_DELETE_CLEARED, FILE_FLAG_DELETE_ON_CLOSE, FILE_FLAG_DIRECTORY,
    FILE_FLAG_HAS_FILE_ID, FILE_FLAG_MAPPED_WRITE, FILE_FLAG_NEW_PATH_TRUNCATED,
    FILE_FLAG_PATH_TRUNCATED, FILE_FLAG_RAW_NAME, FileEvent, FileOp, PROTOCOL_VERSION,
    ReadEventsHeader,
};

use xtrace_common::protect::{
    is_data_path, is_protected_ancestor, is_protected_path, is_wal_index, may_be_protected_raw,
    volume_relative,
};

use crate::{POOL_TAG, copy_unicode, flt, now_filetime, protect};

/// ファイル用リングの件数。1 件 ~2KB なので ~35MB (ページプール)。
/// OS 起動時はサービスがつながるまで (約 25 秒) の分をここに溜める。実測で約 9,200 件
const FILE_QUEUE_CAPACITY: usize = 16384;

// wdk-sys / 生成バインディングに無い定数
const IRP_MJ_OPERATION_END: u8 = 0x80;
/// IRP_MJ_ACQUIRE_FOR_SECTION_SYNCHRONIZATION ((UCHAR)-1)
const IRP_MJ_ACQUIRE_FOR_SECTION_SYNCHRONIZATION: u8 = 0xFF;
const STATUS_ACCESS_DENIED: NTSTATUS = 0xC000_0022_u32 as NTSTATUS;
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

/// 通知 Event を登録したプロセス (= xtrace-svc)。自分の DB 書き込みを記録しないため除外する。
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
    /// (ボリュームシリアル, ファイル ID)
    file_id: Option<FileId>,
    info: u64,
    times: [i64; 4],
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
            file_id: None,
            info: 0,
            times: [0; 4],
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
        ev.info = rec.info;
        ev.times = rec.times;
        if let Some((serial, id)) = rec.file_id {
            ev.volume_serial = serial;
            ev.file_id = id;
            flags |= FILE_FLAG_HAS_FILE_ID;
        }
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

/// IOCTL_XTRACE_READ_FILE_EVENTS: 出力バッファに入るだけ取り出す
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

// ---- ファイル ID ---------------------------------------------------------------

/// (ボリュームシリアル番号, 128 ビットのファイル ID)
type FileId = (u64, [u8; 16]);

/// FileIdInformation を照会する (PASSIVE_LEVEL)。名前変更・移動をまたいで同じファイルを追うため。
unsafe fn query_file_id(objs: flt::PCFLT_RELATED_OBJECTS) -> Option<FileId> {
    unsafe {
        let (inst, fo) = ((*objs).Instance, (*objs).FileObject);
        if inst.is_null() || fo.is_null() {
            return None;
        }
        let mut info: FILE_ID_INFORMATION = core::mem::zeroed();
        let mut ret = 0u32;
        let status = flt::FltQueryInformationFile(
            inst,
            fo,
            (&raw mut info).cast(),
            size_of::<FILE_ID_INFORMATION>() as u32,
            _FILE_INFORMATION_CLASS::FileIdInformation,
            &mut ret,
        );
        (status == STATUS_SUCCESS).then_some((info.VolumeSerialNumber, info.FileId.Identifier))
    }
}

/// プールに確保した UNICODE_STRING (drop で解放)
struct OwnedName {
    us: UNICODE_STRING,
}

impl Drop for OwnedName {
    fn drop(&mut self) {
        if !self.us.Buffer.is_null() {
            unsafe { ExFreePoolWithTag(self.us.Buffer.cast(), POOL_TAG) };
        }
    }
}

/// `\Device\HarddiskVolumeN` + `name` (name は `\` で始まるボリューム内のパス)。PASSIVE_LEVEL で呼ぶ。
unsafe fn volume_prefixed(volume: flt::PFLT_VOLUME, name: &UNICODE_STRING) -> Option<OwnedName> {
    unsafe {
        if volume.is_null()
            || name.Buffer.is_null()
            || name.Length < 2
            || *name.Buffer != u16::from(b'\\')
        {
            return None;
        }
        let mut need = 0u32;
        let mut probe: UNICODE_STRING = core::mem::zeroed();
        if flt::FltGetVolumeName(volume, &mut probe, &mut need) != STATUS_BUFFER_TOO_SMALL
            || need == 0
        {
            return None;
        }
        let total = need as usize + name.Length as usize;
        if total > u16::MAX as usize {
            return None;
        }
        let buf = ExAllocatePool2(POOL_FLAG_PAGED, total as _, POOL_TAG).cast::<u16>();
        if buf.is_null() {
            return None;
        }
        let mut owned = OwnedName {
            us: UNICODE_STRING {
                Length: 0,
                MaximumLength: total as u16,
                Buffer: buf,
            },
        };
        if flt::FltGetVolumeName(volume, &mut owned.us, &mut need) != STATUS_SUCCESS {
            return None;
        }
        let used = owned.us.Length as usize;
        if used + name.Length as usize > total {
            return None;
        }
        ptr::copy_nonoverlapping(
            name.Buffer.cast::<u8>(),
            buf.cast::<u8>().add(used),
            name.Length as usize,
        );
        owned.us.Length += name.Length;
        Some(owned)
    }
}

// ---- 自己防衛 (守るファイルの書き換え・削除・名前変更を拒否する) -----------------

/// 書き換え・削除・権限の変更につながるアクセス:
/// FILE_WRITE_DATA | FILE_APPEND_DATA | FILE_WRITE_EA | FILE_DELETE_CHILD | DELETE | WRITE_DAC |
/// WRITE_OWNER | ACCESS_SYSTEM_SECURITY | MAXIMUM_ALLOWED | GENERIC_ALL | GENERIC_WRITE
const WRITE_LIKE_ACCESS: u32 = 0x0002
    | 0x0004
    | 0x0010
    | 0x0040
    | 0x0001_0000
    | 0x0004_0000
    | 0x0008_0000
    | 0x0100_0000
    | 0x0200_0000
    | 0x1000_0000
    | 0x4000_0000;
const FILE_OPEN: u32 = 1;
/// FILE_OPEN (1)・FILE_CREATE (2)・FILE_OPEN_IF (3) までは中身を消さない
const FILE_OPEN_IF: u32 = 3;
/// -shm でも許さないアクセス: DELETE | WRITE_DAC | WRITE_OWNER | ACCESS_SYSTEM_SECURITY | MAXIMUM_ALLOWED | GENERIC_ALL
const SHM_DENIED_ACCESS: u32 =
    0x0001_0000 | 0x0004_0000 | 0x0008_0000 | 0x0100_0000 | 0x0200_0000 | 0x1000_0000;
const FILE_OPEN_BY_FILE_ID: u32 = 0x0000_2000;
const FILE_SHORT_NAME_INFORMATION: u32 = 40;
/// post-create で名前を確かめる印 (ファイル ID で開いたもの)
const CHECK_IN_POST: PVOID = 1 as PVOID;
const NORMALIZED: u32 = flt::FLT_FILE_NAME_NORMALIZED | flt::FLT_FILE_NAME_QUERY_DEFAULT;

/// 正規化した名前 (`\Device\HarddiskVolumeN\...`)。取れなければ開いた時の名前
unsafe fn protected_name(data: flt::PFLT_CALLBACK_DATA) -> Option<Name> {
    unsafe {
        let mut info = ptr::null_mut();
        if flt::FltGetFileNameInformation(data, NORMALIZED, &mut info) == STATUS_SUCCESS
            && !info.is_null()
        {
            return Some(Name(info));
        }
        Name::query(data)
    }
}

fn slice_of(s: &UNICODE_STRING) -> &[u16] {
    if s.Buffer.is_null() {
        &[]
    } else {
        unsafe { core::slice::from_raw_parts(s.Buffer, (s.Length / 2) as usize) }
    }
}

/// 守るファイル・フォルダか (`ancestors` なら、その親フォルダも)。DB とログのフォルダ (`\ProgramData\xtrace`) は
/// サービス自身の操作なら許す
unsafe fn is_protected(
    data: flt::PFLT_CALLBACK_DATA,
    name: &UNICODE_STRING,
    ancestors: bool,
) -> bool {
    let Some(rel) = volume_relative(slice_of(name)) else {
        return false;
    };
    if ancestors && is_protected_ancestor(rel) {
        return true;
    }
    if !is_protected_path(rel) {
        return false;
    }
    !(is_data_path(rel)
        && unsafe {
            protect::requestor_is_service(
                flt::FltGetRequestorProcessId(data),
                flt::FltGetRequestorProcess(data),
            )
        })
}

/// 拒否して完了させ、記録する
unsafe fn refuse(data: flt::PFLT_CALLBACK_DATA, mut rec: Record) -> PreStatus {
    unsafe {
        rec.status = STATUS_ACCESS_DENIED;
        push(&rec);
        (*data).IoStatus.__bindgen_anon_1.Status = STATUS_ACCESS_DENIED;
        (*data).IoStatus.Information = 0;
    }
    flt::_FLT_PREOP_CALLBACK_STATUS::FLT_PREOP_COMPLETE
}

/// pre-create: 守っている間、ユーザーモードから守るファイルを書き込み・削除できるように開く (作る) のを拒否する。
/// 名前の照会は重いので、開く時の名前に "xtrace" か "~" を含む・相対で開く時だけ行う。
/// ファイル ID で開くものは名前が分からないので post-create で確かめる
unsafe extern "C" fn pre_create(
    data: flt::PFLT_CALLBACK_DATA,
    objs: flt::PCFLT_RELATED_OBJECTS,
    completion: *mut PVOID,
) -> PreStatus {
    unsafe {
        if !protect::enforcing() || (*data).RequestorMode != protect::USER_MODE {
            return PRE_WITH_CALLBACK;
        }
        let fo = (*objs).FileObject;
        if fo.is_null() {
            return PRE_WITH_CALLBACK;
        }
        let create = (*(*data).Iopb).Parameters.Create.as_ref();
        let access = if create.SecurityContext.is_null() {
            0
        } else {
            (*create.SecurityContext).DesiredAccess
        };
        let disposition = create.Options >> 24;
        let writes = access & WRITE_LIKE_ACCESS != 0
            || disposition != FILE_OPEN
            || create.Options & FILE_DELETE_ON_CLOSE != 0;
        if !writes {
            return PRE_WITH_CALLBACK;
        }
        if create.Options & FILE_OPEN_BY_FILE_ID != 0 {
            *completion = CHECK_IN_POST;
            return PRE_WITH_CALLBACK;
        }
        if (*fo).RelatedFileObject.is_null() && !may_be_protected_raw(slice_of(&(*fo).FileName)) {
            return PRE_WITH_CALLBACK;
        }
        let Some(name) = protected_name(data) else {
            return PRE_WITH_CALLBACK;
        };
        if !is_protected(data, name.get(), false) {
            return PRE_WITH_CALLBACK;
        }
        // SQLite の WAL の索引 (-shm) は読むだけの接続も書き込みで開くので、削除・権限の変更・切り詰めでなければ許す
        if volume_relative(slice_of(name.get())).is_some_and(is_wal_index)
            && access & SHM_DENIED_ACCESS == 0
            && disposition <= FILE_OPEN_IF
            && create.Options & FILE_DELETE_ON_CLOSE == 0
        {
            return PRE_WITH_CALLBACK;
        }
        let mut rec = Record::new(FileOp::Create, flt::FltGetRequestorProcessId(data));
        rec.create_options = create.Options;
        rec.desired_access = access;
        rec.path = Some(name.get());
        refuse(data, rec)
    }
}

/// post-create の前半: ファイル ID で書き込み用に開いたものが守るファイルなら、開いたのを取り消す。取り消したら true
unsafe fn cancel_protected_open(
    data: flt::PFLT_CALLBACK_DATA,
    objs: flt::PCFLT_RELATED_OBJECTS,
) -> bool {
    unsafe {
        if (*data).IoStatus.__bindgen_anon_1.Status != STATUS_SUCCESS {
            return false;
        }
        let Some(name) = protected_name(data) else {
            return false;
        };
        if !is_protected(data, name.get(), false) {
            return false;
        }
        flt::FltCancelFileOpen((*objs).Instance, (*objs).FileObject);
        let create = (*(*data).Iopb).Parameters.Create.as_ref();
        let mut rec = Record::new(FileOp::Create, flt::FltGetRequestorProcessId(data));
        rec.status = STATUS_ACCESS_DENIED;
        rec.create_options = create.Options;
        rec.path = Some(name.get());
        push(&rec);
        (*data).IoStatus.__bindgen_anon_1.Status = STATUS_ACCESS_DENIED;
        (*data).IoStatus.Information = 0;
        true
    }
}

/// pre-set-info の前半: 守るファイルの削除・名前変更・ハードリンク作成、守るフォルダの親の削除・名前変更、
/// 守る場所への名前変更・ハードリンク作成を拒否する。拒否したら Some
unsafe fn refuse_set_info(
    data: flt::PFLT_CALLBACK_DATA,
    objs: flt::PCFLT_RELATED_OBJECTS,
) -> Option<PreStatus> {
    unsafe {
        if !protect::enforcing() || (*data).RequestorMode != protect::USER_MODE {
            return None;
        }
        let p = (*(*data).Iopb).Parameters.SetFileInformation.as_ref();
        if p.InfoBuffer.is_null() {
            return None;
        }
        let class = p.FileInformationClass;
        let (op, dest_info, ancestors) = match class {
            _FILE_INFORMATION_CLASS::FileDispositionInformation => {
                if (*p.InfoBuffer.cast::<FILE_DISPOSITION_INFORMATION>()).DeleteFile == 0 {
                    return None;
                }
                (FileOp::Delete, ptr::null_mut(), true)
            }
            _FILE_INFORMATION_CLASS::FileDispositionInformationEx => {
                if (*p.InfoBuffer.cast::<FILE_DISPOSITION_INFORMATION_EX>()).Flags
                    & FILE_DISPOSITION_DELETE
                    == 0
                {
                    return None;
                }
                (FileOp::Delete, ptr::null_mut(), true)
            }
            _FILE_INFORMATION_CLASS::FileRenameInformation
            | _FILE_INFORMATION_CLASS::FileRenameInformationEx => (
                FileOp::Rename,
                p.InfoBuffer.cast::<flt::FILE_RENAME_INFORMATION>(),
                true,
            ),
            _FILE_INFORMATION_CLASS::FileLinkInformation
            | _FILE_INFORMATION_CLASS::FileLinkInformationEx => (
                FileOp::HardLink,
                p.InfoBuffer.cast::<flt::FILE_RENAME_INFORMATION>(),
                false,
            ),
            c if c as u32 == FILE_SHORT_NAME_INFORMATION => {
                (FileOp::Rename, ptr::null_mut(), false)
            }
            _ => return None,
        };
        let pid = flt::FltGetRequestorProcessId(data);
        let name = protected_name(data);
        if let Some(n) = &name
            && is_protected(data, n.get(), ancestors)
        {
            let mut rec = Record::new(op, pid);
            rec.path = Some(n.get());
            return Some(refuse(data, rec));
        }
        if dest_info.is_null() {
            return None;
        }
        let mut dest: flt::PFLT_FILE_NAME_INFORMATION = ptr::null_mut();
        if flt::FltGetDestinationFileNameInformation(
            (*objs).Instance,
            (*objs).FileObject,
            (*dest_info).RootDirectory,
            (&raw mut (*dest_info).FileName).cast(),
            (*dest_info).FileNameLength,
            NORMALIZED,
            &mut dest,
        ) != STATUS_SUCCESS
            || dest.is_null()
        {
            return None;
        }
        let dest = Name(dest);
        if !is_protected(data, dest.get(), false) {
            return None;
        }
        let mut rec = Record::new(op, pid);
        rec.path = name.as_ref().map(|n| n.get());
        rec.new_path = Some(dest.get());
        Some(refuse(data, rec))
    }
}

// ---- 作成/オープン ------------------------------------------------------------

/// post-create (PASSIVE_LEVEL が保証される)。成功したオープンと、アクセス拒否された作成/オープンを記録する。
unsafe extern "C" fn post_create(
    data: flt::PFLT_CALLBACK_DATA,
    objs: flt::PCFLT_RELATED_OBJECTS,
    ctx: PVOID,
    flags: flt::FLT_POST_OPERATION_FLAGS,
) -> PostStatus {
    unsafe {
        if ctx == CHECK_IN_POST
            && flags & flt::FLTFL_POST_OPERATION_DRAINING == 0
            && cancel_protected_open(data, objs)
        {
            return POST_FINISHED;
        }
        let status = (*data).IoStatus.__bindgen_anon_1.Status;
        if flags & flt::FLTFL_POST_OPERATION_DRAINING != 0 || status == STATUS_REPARSE {
            return POST_FINISHED;
        }
        if status < 0 && status != STATUS_ACCESS_DENIED {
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
        let create = (*(*data).Iopb).Parameters.Create.as_ref();
        let access = if create.SecurityContext.is_null() {
            0
        } else {
            (*create.SecurityContext).DesiredAccess
        };

        if status == STATUS_ACCESS_DENIED {
            // 開けなかったので正規化した名前は取れない。呼び出し元が渡した名前を残す。
            // ボリュームのルートからの名前なら、前にボリュームのデバイス名を付けて NT パスにする
            let raw = &(*fo).FileName;
            let full = if (*fo).RelatedFileObject.is_null() {
                volume_prefixed((*objs).Volume, raw)
            } else {
                None
            };
            let mut rec = Record::new(FileOp::Create, pid);
            rec.status = status;
            rec.create_options = create.Options;
            rec.desired_access = access;
            rec.flags |= FILE_FLAG_RAW_NAME;
            rec.path = Some(full.as_ref().map_or(raw, |f| &f.us));
            push(&rec);
            return POST_FINISHED;
        }

        let result = (*data).IoStatus.Information as usize;
        let mut is_dir: BOOLEAN = 0;
        let _ = flt::FltIsDirectory(fo, (*objs).Instance, &mut is_dir);
        // ディレクトリは件数が多いので、新しく作った場合だけ記録する
        if is_dir != 0 && result != FILE_CREATED {
            return POST_FINISHED;
        }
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
        rec.file_id = query_file_id(objs);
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
    /// 書き込み可能なセクションを作った (メモリマップトファイル経由で書ける)
    mapped: AtomicU32,
    /// 書き込みを記録したプロセス (cleanup はシステムスレッドから来ることがあるため)
    pid: AtomicU32,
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
            WriteCtx {
                count: AtomicU32::new(0),
                bytes: AtomicU64::new(0),
                mapped: AtomicU32::new(0),
                pid: AtomicU32::new(0),
            },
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
        let Some(pid) = requestor_pid(data) else {
            return PRE_NO_CALLBACK;
        };
        if (*(*data).Iopb).Parameters.Write.as_ref().Length == 0 {
            return PRE_NO_CALLBACK;
        }
        let ctx = write_ctx(objs, true);
        if ctx.is_null() {
            return PRE_NO_CALLBACK;
        }
        (*ctx).pid.store(pid, Ordering::Relaxed);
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

/// pre-acquire-for-section-sync: 書き込み可能なセクション (メモリマップト書き込み) を作る時に印を付ける。
/// 実際の書き込みは後でページング I/O (システム) から来て誰のものか分からないため、ここで記録する。
unsafe extern "C" fn pre_acquire_section(
    data: flt::PFLT_CALLBACK_DATA,
    objs: flt::PCFLT_RELATED_OBJECTS,
    _completion: *mut PVOID,
) -> PreStatus {
    unsafe {
        let p = (*(*data).Iopb)
            .Parameters
            .AcquireForSectionSynchronization
            .as_ref();
        if p.SyncType != _FS_FILTER_SECTION_SYNC_TYPE::SyncTypeCreateSection
            || p.PageProtection & (PAGE_READWRITE | PAGE_EXECUTE_READWRITE) == 0
        {
            return PRE_NO_CALLBACK;
        }
        let Some(pid) = requestor_pid(data) else {
            return PRE_NO_CALLBACK;
        };
        let ctx = write_ctx(objs, true);
        if !ctx.is_null() {
            (*ctx).mapped.store(1, Ordering::Relaxed);
            (*ctx).pid.store(pid, Ordering::Relaxed);
            flt::FltReleaseContext(ctx.cast());
        }
    }
    PRE_NO_CALLBACK
}

/// pre-cleanup (ハンドルが閉じられた): 書き込み・書き込み可能なマップがあれば集計を 1 件出す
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
        let mapped = (*ctx).mapped.swap(0, Ordering::Relaxed);
        let ctx_pid = (*ctx).pid.load(Ordering::Relaxed);
        flt::FltReleaseContext(ctx.cast());
        if count == 0 && mapped == 0 {
            return PRE_NO_CALLBACK;
        }
        let pid = if ctx_pid != 0 {
            ctx_pid
        } else {
            flt::FltGetRequestorProcessId(data)
        };
        let name = Name::query(data);
        let mut rec = Record::new(FileOp::Write, pid);
        rec.write_count = count;
        rec.write_bytes = bytes;
        if mapped != 0 {
            rec.flags |= FILE_FLAG_MAPPED_WRITE;
        }
        rec.file_id = query_file_id(objs);
        rec.path = name.as_ref().map(Name::get);
        push(&rec);
    }
    PRE_NO_CALLBACK
}

// ---- 削除 / 名前変更 / ハードリンク / 属性・サイズ・セキュリティの変更 --------------

/// pre から post (同期・PASSIVE) へ渡す情報 (ページプール)
struct SetInfoCtx {
    op: FileOp,
    pid: u32,
    flags: u32,
    info: u64,
    times: [i64; 4],
    file_id: Option<FileId>,
    name: flt::PFLT_FILE_NAME_INFORMATION,
    dest: flt::PFLT_FILE_NAME_INFORMATION,
}

/// 名前・ファイル ID を取って SetInfoCtx を作り、post に回す
unsafe fn defer_to_post(
    data: flt::PFLT_CALLBACK_DATA,
    objs: flt::PCFLT_RELATED_OBJECTS,
    completion: *mut PVOID,
    mut c: SetInfoCtx,
    dest_info: *mut flt::FILE_RENAME_INFORMATION,
) -> PreStatus {
    unsafe {
        let Some(name) = Name::query(data) else {
            return PRE_NO_CALLBACK;
        };
        // 名前変更・ハードリンクの行き先 (FILE_LINK_INFORMATION も同じ並び)
        if !dest_info.is_null() {
            let _ = flt::FltGetDestinationFileNameInformation(
                (*objs).Instance,
                (*objs).FileObject,
                (*dest_info).RootDirectory,
                (&raw mut (*dest_info).FileName).cast(),
                (*dest_info).FileNameLength,
                NAME_OPTIONS,
                &mut c.dest,
            );
        }
        c.file_id = query_file_id(objs);
        let p = ExAllocatePool2(POOL_FLAG_PAGED, size_of::<SetInfoCtx>() as _, POOL_TAG)
            .cast::<SetInfoCtx>();
        if p.is_null() {
            if !c.dest.is_null() {
                flt::FltReleaseFileNameInformation(c.dest);
            }
            return PRE_NO_CALLBACK;
        }
        c.name = name.take();
        ptr::write(p, c);
        *completion = p.cast();
    }
    PRE_SYNCHRONIZE
}

/// pre-set-info: 記録する情報クラスだけ、名前を取って post (同期・PASSIVE) に回す
unsafe extern "C" fn pre_set_info(
    data: flt::PFLT_CALLBACK_DATA,
    objs: flt::PCFLT_RELATED_OBJECTS,
    completion: *mut PVOID,
) -> PreStatus {
    unsafe {
        if let Some(s) = refuse_set_info(data, objs) {
            return s;
        }
        let Some(pid) = requestor_pid(data) else {
            return PRE_NO_CALLBACK;
        };
        let p = (*(*data).Iopb).Parameters.SetFileInformation.as_ref();
        if p.InfoBuffer.is_null() {
            return PRE_NO_CALLBACK;
        }
        let mut c = SetInfoCtx {
            op: FileOp::Delete,
            pid,
            flags: 0,
            info: 0,
            times: [0; 4],
            file_id: None,
            name: ptr::null_mut(),
            dest: ptr::null_mut(),
        };
        let mut dest_info: *mut flt::FILE_RENAME_INFORMATION = ptr::null_mut();
        match p.FileInformationClass {
            _FILE_INFORMATION_CLASS::FileDispositionInformation => {
                let info = p.InfoBuffer.cast::<FILE_DISPOSITION_INFORMATION>();
                if (*info).DeleteFile == 0 {
                    c.flags |= FILE_FLAG_DELETE_CLEARED;
                }
            }
            _FILE_INFORMATION_CLASS::FileDispositionInformationEx => {
                let info = p.InfoBuffer.cast::<FILE_DISPOSITION_INFORMATION_EX>();
                if (*info).Flags & FILE_DISPOSITION_DELETE == 0 {
                    c.flags |= FILE_FLAG_DELETE_CLEARED;
                }
            }
            _FILE_INFORMATION_CLASS::FileRenameInformation
            | _FILE_INFORMATION_CLASS::FileRenameInformationEx => {
                c.op = FileOp::Rename;
                dest_info = p.InfoBuffer.cast();
            }
            _FILE_INFORMATION_CLASS::FileLinkInformation
            | _FILE_INFORMATION_CLASS::FileLinkInformationEx => {
                c.op = FileOp::HardLink;
                dest_info = p.InfoBuffer.cast();
            }
            _FILE_INFORMATION_CLASS::FileBasicInformation => {
                let info = &*p.InfoBuffer.cast::<FILE_BASIC_INFORMATION>();
                c.op = FileOp::SetBasic;
                c.times = [
                    info.CreationTime.QuadPart,
                    info.LastAccessTime.QuadPart,
                    info.LastWriteTime.QuadPart,
                    info.ChangeTime.QuadPart,
                ];
                c.info = info.FileAttributes as u64;
                // 何も変えない呼び出し (全部 0) は記録しない
                if c.times == [0; 4] && c.info == 0 {
                    return PRE_NO_CALLBACK;
                }
            }
            _FILE_INFORMATION_CLASS::FileEndOfFileInformation => {
                // AdvanceOnly はキャッシュマネージャ (遅延書き込み) がディスク上のサイズを追いつかせるだけの更新。
                // ユーザーの操作ではなく、ファイルシステムのリソースを持ったまま来るので名前照会もしない
                if p.__bindgen_anon_1.__bindgen_anon_1.as_ref().AdvanceOnly != 0 {
                    return PRE_NO_CALLBACK;
                }
                let info = &*p.InfoBuffer.cast::<FILE_END_OF_FILE_INFORMATION>();
                c.op = FileOp::SetSize;
                c.info = info.EndOfFile.QuadPart as u64;
            }
            _ => return PRE_NO_CALLBACK,
        }
        defer_to_post(data, objs, completion, c, dest_info)
    }
}

/// pre-set-security: セキュリティ記述子 (所有者・ACL など) の変更
unsafe extern "C" fn pre_set_security(
    data: flt::PFLT_CALLBACK_DATA,
    objs: flt::PCFLT_RELATED_OBJECTS,
    completion: *mut PVOID,
) -> PreStatus {
    unsafe {
        let Some(pid) = requestor_pid(data) else {
            return PRE_NO_CALLBACK;
        };
        let p = (*(*data).Iopb).Parameters.SetSecurity.as_ref();
        let c = SetInfoCtx {
            op: FileOp::SetSecurity,
            pid,
            flags: 0,
            info: p.SecurityInformation as u64,
            times: [0; 4],
            file_id: None,
            name: ptr::null_mut(),
            dest: ptr::null_mut(),
        };
        defer_to_post(data, objs, completion, c, ptr::null_mut())
    }
}

/// post-set-info / post-set-security (SYNCHRONIZE なので同じスレッド・IRQL <= APC_LEVEL)。
/// 成功したものと、アクセス拒否されたものを記録する。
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
        if flags & flt::FLTFL_POST_OPERATION_DRAINING == 0
            && (status >= 0 || status == STATUS_ACCESS_DENIED)
        {
            let mut rec = Record::new((*c).op, (*c).pid);
            rec.status = status;
            rec.flags = (*c).flags;
            rec.info = (*c).info;
            rec.times = (*c).times;
            rec.file_id = (*c).file_id;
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
pub(crate) static mut OPERATIONS: [flt::FLT_OPERATION_REGISTRATION; 7] = [
    op_reg(IRP_MJ_CREATE, 0, Some(pre_create), Some(post_create)),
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
    op_reg(
        IRP_MJ_SET_SECURITY,
        0,
        Some(pre_set_security),
        Some(post_set_info),
    ),
    op_reg(
        IRP_MJ_ACQUIRE_FOR_SECTION_SYNCHRONIZATION as u32,
        0,
        Some(pre_acquire_section),
        None,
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
