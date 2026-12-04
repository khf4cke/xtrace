//! ネットワーク通信を WFP (Windows Filtering Platform) のコールアウトで捕捉し、専用リングに積む。
//!
//! - ALE_FLOW_ESTABLISHED_V4/V6 に検査専用 (通信は止めない) のコールアウトを置き、
//!   通信の始まりごとに PID・5 タプル・向きを記録する。
//! - コールアウト (FwpsCalloutRegister) は DriverEntry で登録する。フィルタなどの管理オブジェクト
//!   (Fwpm*) は BFE サービスが必要なので、BFE が動いていればすぐ、まだなら起動を待って追加する。
//!   動的セッションで追加するので、エンジンを閉じれば (アンロード時) まとめて消える。
//! - classify は DISPATCH_LEVEL で呼ばれることがあるので、リングは非ページプール + スピンロック。
//!   読み手への Event 通知 (ガード付きミューテックスを取る) はできないので、サービスが定期的に読む。

use core::{mem::size_of, ptr};

use wdk_sys::{
    GUID, HANDLE, KIRQL, KSPIN_LOCK, NTSTATUS, POOL_FLAG_NON_PAGED, PVOID, STATUS_BUFFER_TOO_SMALL,
    STATUS_INSUFFICIENT_RESOURCES, STATUS_INVALID_DEVICE_REQUEST, STATUS_SUCCESS,
    ntddk::{
        DbgPrint, ExAllocatePool2, ExFreePoolWithTag, KeAcquireSpinLockRaiseToDpc,
        KeInitializeSpinLock, KeReleaseSpinLock,
    },
};
use xtrace_common::{
    NET_DIR_INBOUND, NET_DIR_OUTBOUND, NET_FLAG_LOOPBACK, NET_FLAG_NO_PID, NET_KIND_FLOW, NetEvent,
    PROTOCOL_VERSION, ReadEventsHeader,
};

use crate::{POOL_TAG, now_filetime, wfp_sys as w};

/// ネットワーク用リングの件数。1 件 72 バイトなので ~1.2MB (非ページプール)
const NET_QUEUE_CAPACITY: usize = 16384;

// ---- GUID ------------------------------------------------------------------

const fn guid(d1: u32, d2: u16, d3: u16, d4: [u8; 8]) -> GUID {
    GUID {
        Data1: d1,
        Data2: d2,
        Data3: d3,
        Data4: d4,
    }
}

/// FWPM_LAYER_ALE_FLOW_ESTABLISHED_V4 (fwpmk.h の DEFINE_GUID はバインディングに出ないので手で書く)
const LAYER_FLOW_ESTABLISHED_V4: GUID = guid(
    0xaf80470a,
    0x5596,
    0x4c13,
    [0x99, 0x92, 0x53, 0x9e, 0x6f, 0xe5, 0x79, 0x67],
);
/// FWPM_LAYER_ALE_FLOW_ESTABLISHED_V6
const LAYER_FLOW_ESTABLISHED_V6: GUID = guid(
    0x7021d2b3,
    0xdfa4,
    0x406e,
    [0xaf, 0xeb, 0x6a, 0xfa, 0xf7, 0xe7, 0x0e, 0xfd],
);

/// xtrace のサブレイヤー
const SUBLAYER_KEY: GUID = guid(
    0xc4012dce,
    0xa07a,
    0x439e,
    [0xb0, 0x26, 0x2f, 0x70, 0xd0, 0x9f, 0xc3, 0xab],
);
/// ALE_FLOW_ESTABLISHED_V4 のコールアウト
const CALLOUT_FLOW_V4: GUID = guid(
    0x0bb73280,
    0x12af,
    0x48ac,
    [0x83, 0xc0, 0xa7, 0xb6, 0x72, 0xcf, 0x0d, 0x7c],
);
/// ALE_FLOW_ESTABLISHED_V6 のコールアウト
const CALLOUT_FLOW_V6: GUID = guid(
    0x09fdb8d4,
    0xe1f3,
    0x4e3e,
    [0xba, 0x2d, 0xac, 0x4d, 0x07, 0x1a, 0x6d, 0x42],
);

// ALE_FLOW_ESTABLISHED_V4/V6 の incomingValue の添字 (FWPS_FIELDS_ALE_FLOW_ESTABLISHED_V4/V6。V4 と V6 で同じ)
const F_IP_LOCAL_ADDRESS: usize = 2;
const F_IP_LOCAL_PORT: usize = 4;
const F_IP_PROTOCOL: usize = 5;
const F_IP_REMOTE_ADDRESS: usize = 6;
const F_IP_REMOTE_PORT: usize = 7;
const F_DIRECTION: usize = 12;
const F_FLAGS: usize = 15;

/// 実行時のレイヤー ID (FWPS_LAYER_ALE_FLOW_ESTABLISHED_V6)
const LAYER_ID_FLOW_ESTABLISHED_V6: u16 = 54;

// ---- 状態 ------------------------------------------------------------------

struct NetRing {
    lock: KSPIN_LOCK,
    ring: *mut NetEvent,
    head: usize,
    len: usize,
    dropped: u64,
    /// FwpsCalloutRegister で得た実行時 ID (0 は未登録)
    callout_ids: [u32; 2],
    /// BFE の状態変化の購読
    bfe_change: HANDLE,
    /// 動的セッションのエンジン (閉じると追加したフィルタなどが消える)
    engine: HANDLE,
}

static mut NET: NetRing = NetRing {
    lock: 0,
    ring: ptr::null_mut(),
    head: 0,
    len: 0,
    dropped: 0,
    callout_ids: [0; 2],
    bfe_change: ptr::null_mut(),
    engine: ptr::null_mut(),
};

/// リングを確保してコールアウトを登録し、BFE が動いていればフィルタを追加する (まだなら起動を待つ)。
/// `device` はコールアウトの登録に使う (このドライバのデバイスオブジェクト)
pub(crate) unsafe fn init(device: PVOID) -> NTSTATUS {
    let n = &raw mut NET;
    unsafe {
        KeInitializeSpinLock(&raw mut (*n).lock);
        let p = ExAllocatePool2(
            POOL_FLAG_NON_PAGED,
            (NET_QUEUE_CAPACITY * size_of::<NetEvent>()) as _,
            POOL_TAG,
        );
        if p.is_null() {
            return STATUS_INSUFFICIENT_RESOURCES;
        }
        (*n).ring = p.cast();
        (*n).head = 0;
        (*n).len = 0;
        (*n).dropped = 0;

        for (i, key) in [CALLOUT_FLOW_V4, CALLOUT_FLOW_V6].iter().enumerate() {
            let mut callout: w::FWPS_CALLOUT3 = core::mem::zeroed();
            callout.calloutKey = *key;
            callout.classifyFn = Some(classify_flow);
            callout.notifyFn = Some(notify);
            let mut id = 0u32;
            let status = w::FwpsCalloutRegister3(device, &callout, &mut id);
            if status != STATUS_SUCCESS {
                return status;
            }
            (*n).callout_ids[i] = id;
        }

        if w::FwpmBfeStateGet0() == w::FWPM_SERVICE_STATE_::FWPM_SERVICE_RUNNING {
            add_filters();
        }
        // BFE の再起動にも備えて購読しておく (停止するとエンジンのハンドルは使えなくなる)
        let mut change: HANDLE = ptr::null_mut();
        let status = w::FwpmBfeStateSubscribeChanges0(
            device,
            Some(on_bfe_state),
            ptr::null_mut(),
            &mut change,
        );
        if status != STATUS_SUCCESS {
            return status;
        }
        (*n).bfe_change = change;
    }
    STATUS_SUCCESS
}

/// 購読を止め、エンジンを閉じて (フィルタが消える) コールアウトを外し、リングを解放する
pub(crate) unsafe fn free() {
    let n = &raw mut NET;
    unsafe {
        if !(*n).bfe_change.is_null() {
            // 実行中の通知の完了を待つ
            let _ = w::FwpmBfeStateUnsubscribeChanges0((*n).bfe_change);
            (*n).bfe_change = ptr::null_mut();
        }
        close_engine();
        for id in &mut (*n).callout_ids {
            if *id != 0 {
                let _ = w::FwpsCalloutUnregisterById0(*id);
                *id = 0;
            }
        }
        if !(*n).ring.is_null() {
            let irql = KeAcquireSpinLockRaiseToDpc(&raw mut (*n).lock);
            let p = (*n).ring;
            (*n).ring = ptr::null_mut();
            KeReleaseSpinLock(&raw mut (*n).lock, irql);
            ExFreePoolWithTag(p.cast(), POOL_TAG);
        }
    }
}

unsafe fn close_engine() {
    let n = &raw mut NET;
    unsafe {
        if !(*n).engine.is_null() {
            let _ = w::FwpmEngineClose0((*n).engine);
            (*n).engine = ptr::null_mut();
        }
    }
}

/// BFE の状態変化 (PASSIVE_LEVEL)。起動したらフィルタを追加し、止まりかけたらエンジンを閉じる
unsafe extern "C" fn on_bfe_state(_context: *mut core::ffi::c_void, state: w::FWPM_SERVICE_STATE) {
    unsafe {
        match state {
            w::FWPM_SERVICE_STATE_::FWPM_SERVICE_RUNNING => {
                close_engine();
                add_filters();
            }
            w::FWPM_SERVICE_STATE_::FWPM_SERVICE_STOP_PENDING => close_engine(),
            _ => {}
        }
    }
}

/// UTF-16 の表示名 (FWPM_DISPLAY_DATA0 は *mut wchar_t を取るが、追加時にコピーされる)
const NAME: [u16; 6] = xtrace_common::ascii_to_utf16::<6>("xtrace");

fn display_data(name: &mut [u16]) -> w::FWPM_DISPLAY_DATA0 {
    w::FWPM_DISPLAY_DATA0 {
        name: name.as_mut_ptr().cast(),
        description: ptr::null_mut(),
    }
}

/// 動的セッションを開いてサブレイヤー・コールアウト・フィルタを 1 トランザクションで追加する
unsafe fn add_filters() {
    let n = &raw mut NET;
    let mut name = [0u16; 7];
    name[..6].copy_from_slice(&NAME);
    unsafe {
        let mut session: w::FWPM_SESSION0 = core::mem::zeroed();
        session.flags = w::FWPM_SESSION_FLAG_DYNAMIC;
        session.displayData = display_data(&mut name);
        let mut engine: HANDLE = ptr::null_mut();
        // RPC_C_AUTHN_WINNT = 10
        let status = w::FwpmEngineOpen0(ptr::null(), 10, ptr::null_mut(), &session, &mut engine);
        if status != STATUS_SUCCESS {
            DbgPrint(c"[xtrace] FwpmEngineOpen0 failed 0x%08x\n".as_ptr(), status);
            return;
        }
        let status = add_objects(engine, &mut name);
        if status != STATUS_SUCCESS {
            DbgPrint(c"[xtrace] WFP filters failed 0x%08x\n".as_ptr(), status);
            let _ = w::FwpmEngineClose0(engine);
            return;
        }
        (*n).engine = engine;
    }
}

unsafe fn add_objects(engine: HANDLE, name: &mut [u16]) -> NTSTATUS {
    unsafe {
        let status = w::FwpmTransactionBegin0(engine, 0);
        if status != STATUS_SUCCESS {
            return status;
        }
        let status = add_in_transaction(engine, name);
        if status != STATUS_SUCCESS {
            let _ = w::FwpmTransactionAbort0(engine);
            return status;
        }
        w::FwpmTransactionCommit0(engine)
    }
}

unsafe fn add_in_transaction(engine: HANDLE, name: &mut [u16]) -> NTSTATUS {
    unsafe {
        let mut sublayer: w::FWPM_SUBLAYER0 = core::mem::zeroed();
        sublayer.subLayerKey = SUBLAYER_KEY;
        sublayer.displayData = display_data(name);
        sublayer.weight = 0;
        let status = w::FwpmSubLayerAdd0(engine, &sublayer, ptr::null_mut());
        if status != STATUS_SUCCESS {
            return status;
        }
        for (callout_key, layer) in [
            (CALLOUT_FLOW_V4, LAYER_FLOW_ESTABLISHED_V4),
            (CALLOUT_FLOW_V6, LAYER_FLOW_ESTABLISHED_V6),
        ] {
            let mut callout: w::FWPM_CALLOUT0 = core::mem::zeroed();
            callout.calloutKey = callout_key;
            callout.displayData = display_data(name);
            callout.applicableLayer = layer;
            let status = w::FwpmCalloutAdd0(engine, &callout, ptr::null_mut(), ptr::null_mut());
            if status != STATUS_SUCCESS {
                return status;
            }

            // 条件なし (すべての通信) で、検査だけするコールアウトを呼ぶ
            let mut filter: w::FWPM_FILTER0 = core::mem::zeroed();
            filter.displayData = display_data(name);
            filter.layerKey = layer;
            filter.subLayerKey = SUBLAYER_KEY;
            filter.weight.type_ = w::FWP_DATA_TYPE_::FWP_EMPTY;
            filter.action.type_ = w::FWP_ACTION_CALLOUT_INSPECTION;
            *filter.action.__bindgen_anon_1.calloutKey.as_mut() = callout_key;
            let mut id = 0u64;
            let status = w::FwpmFilterAdd0(engine, &filter, ptr::null_mut(), &mut id);
            if status != STATUS_SUCCESS {
                return status;
            }
        }
    }
    STATUS_SUCCESS
}

// ---- コールアウト ----------------------------------------------------------

unsafe extern "C" fn notify(
    _notify_type: w::FWPS_CALLOUT_NOTIFY_TYPE,
    _filter_key: *const GUID,
    _filter: *mut w::FWPS_FILTER3,
) -> NTSTATUS {
    STATUS_SUCCESS
}

/// incomingValue[i] (範囲外なら None)
unsafe fn value(values: &w::FWPS_INCOMING_VALUES0, i: usize) -> Option<&w::FWP_VALUE0> {
    if i >= values.valueCount as usize || values.incomingValue.is_null() {
        return None;
    }
    Some(unsafe { &(*values.incomingValue.add(i)).value })
}

unsafe fn value_u8(values: &w::FWPS_INCOMING_VALUES0, i: usize) -> u8 {
    match unsafe { value(values, i) } {
        Some(v) if v.type_ == w::FWP_DATA_TYPE_::FWP_UINT8 => unsafe {
            *v.__bindgen_anon_1.uint8.as_ref()
        },
        _ => 0,
    }
}

unsafe fn value_u16(values: &w::FWPS_INCOMING_VALUES0, i: usize) -> u16 {
    match unsafe { value(values, i) } {
        Some(v) if v.type_ == w::FWP_DATA_TYPE_::FWP_UINT16 => unsafe {
            *v.__bindgen_anon_1.uint16.as_ref()
        },
        _ => 0,
    }
}

unsafe fn value_u32(values: &w::FWPS_INCOMING_VALUES0, i: usize) -> u32 {
    match unsafe { value(values, i) } {
        Some(v) if v.type_ == w::FWP_DATA_TYPE_::FWP_UINT32 => unsafe {
            *v.__bindgen_anon_1.uint32.as_ref()
        },
        _ => 0,
    }
}

/// アドレスをネットワークバイトオーダーで dst に入れる (IPv4 は UINT32 のホストオーダー、IPv6 は 16 バイト配列)
unsafe fn value_addr(values: &w::FWPS_INCOMING_VALUES0, i: usize, dst: &mut [u8; 16]) {
    let Some(v) = (unsafe { value(values, i) }) else {
        return;
    };
    unsafe {
        match v.type_ {
            w::FWP_DATA_TYPE_::FWP_UINT32 => {
                dst[..4].copy_from_slice(&v.__bindgen_anon_1.uint32.as_ref().to_be_bytes());
            }
            w::FWP_DATA_TYPE_::FWP_BYTE_ARRAY16_TYPE => {
                let p = *v.__bindgen_anon_1.byteArray16.as_ref();
                if !p.is_null() {
                    *dst = (*p).byteArray16;
                }
            }
            _ => {}
        }
    }
}

/// ALE_FLOW_ESTABLISHED_V4/V6 の classify (<= DISPATCH_LEVEL)。記録するだけで判定には関わらない
unsafe extern "C" fn classify_flow(
    in_fixed: *const w::FWPS_INCOMING_VALUES0,
    in_meta: *const w::FWPS_INCOMING_METADATA_VALUES0,
    _layer_data: *mut core::ffi::c_void,
    _classify_context: *const core::ffi::c_void,
    _filter: *const w::FWPS_FILTER3,
    _flow_context: u64,
    classify_out: *mut w::FWPS_CLASSIFY_OUT0,
) {
    unsafe {
        // 検査専用: 書き込み権があれば「続行」にしておく (他のフィルタの判定に任せる)
        if let Some(out) = classify_out.as_mut()
            && out.rights & w::FWPS_RIGHT_ACTION_WRITE != 0
        {
            out.actionType = w::FWP_ACTION_CONTINUE;
        }
        let (Some(values), Some(meta)) = (in_fixed.as_ref(), in_meta.as_ref()) else {
            return;
        };

        let mut ev = NetEvent {
            timestamp: now_filetime(),
            kind: NET_KIND_FLOW,
            ..Default::default()
        };
        ev.ip_version = if values.layerId == LAYER_ID_FLOW_ESTABLISHED_V6 {
            6
        } else {
            4
        };
        if meta.currentMetadataValues & w::FWPS_METADATA_FIELD_PROCESS_ID != 0 {
            ev.pid = meta.processId as u32;
        } else {
            ev.flags |= NET_FLAG_NO_PID;
        }
        if meta.currentMetadataValues & w::FWPS_METADATA_FIELD_FLOW_HANDLE != 0 {
            ev.flow_id = meta.flowHandle;
        }
        value_addr(values, F_IP_LOCAL_ADDRESS, &mut ev.local_addr);
        value_addr(values, F_IP_REMOTE_ADDRESS, &mut ev.remote_addr);
        ev.local_port = value_u16(values, F_IP_LOCAL_PORT);
        ev.remote_port = value_u16(values, F_IP_REMOTE_PORT);
        ev.protocol = value_u8(values, F_IP_PROTOCOL);
        // FWP_DIRECTION_OUTBOUND = 0、FWP_DIRECTION_INBOUND = 1
        ev.direction = if value_u32(values, F_DIRECTION) == 1 {
            NET_DIR_INBOUND
        } else {
            NET_DIR_OUTBOUND
        };
        if value_u32(values, F_FLAGS) & w::FWP_CONDITION_FLAG_IS_LOOPBACK != 0 {
            ev.flags |= NET_FLAG_LOOPBACK;
        }
        push(&ev);
    }
}

/// リングに積む (いっぱいなら最も古いものを捨てる)
unsafe fn push(ev: &NetEvent) {
    let n = &raw mut NET;
    unsafe {
        let irql: KIRQL = KeAcquireSpinLockRaiseToDpc(&raw mut (*n).lock);
        if !(*n).ring.is_null() {
            if (*n).len == NET_QUEUE_CAPACITY {
                (*n).head = ((*n).head + 1) % NET_QUEUE_CAPACITY;
                (*n).len -= 1;
                (*n).dropped += 1;
            }
            let idx = ((*n).head + (*n).len) % NET_QUEUE_CAPACITY;
            (*n).len += 1;
            (*n).ring.add(idx).write(*ev);
        }
        KeReleaseSpinLock(&raw mut (*n).lock, irql);
    }
}

/// IOCTL_XTRACE_READ_NET_EVENTS: 出力バッファに入るだけ取り出す
pub(crate) unsafe fn ioctl_read(buf: PVOID, out_len: usize) -> (NTSTATUS, usize) {
    const HDR: usize = size_of::<ReadEventsHeader>();
    const EV: usize = size_of::<NetEvent>();
    if buf.is_null() || out_len < HDR {
        return (STATUS_BUFFER_TOO_SMALL, 0);
    }
    let max = (out_len - HDR) / EV;
    let out = unsafe { buf.cast::<u8>().add(HDR).cast::<NetEvent>() };
    let n = &raw mut NET;
    unsafe {
        let irql = KeAcquireSpinLockRaiseToDpc(&raw mut (*n).lock);
        if (*n).ring.is_null() {
            KeReleaseSpinLock(&raw mut (*n).lock, irql);
            return (STATUS_INVALID_DEVICE_REQUEST, 0);
        }
        // SystemBuffer は非ページプールなのでスピンロック中にコピーしてよい
        let count = (*n).len.min(max);
        let first = count.min(NET_QUEUE_CAPACITY - (*n).head);
        ptr::copy_nonoverlapping((*n).ring.add((*n).head), out, first);
        ptr::copy_nonoverlapping((*n).ring, out.add(first), count - first);
        (*n).head = ((*n).head + count) % NET_QUEUE_CAPACITY;
        (*n).len -= count;
        let header = ReadEventsHeader {
            version: PROTOCOL_VERSION,
            count: count as u32,
            dropped_total: (*n).dropped,
        };
        KeReleaseSpinLock(&raw mut (*n).lock, irql);
        buf.cast::<ReadEventsHeader>().write_unaligned(header);
        (STATUS_SUCCESS, HDR + count * EV)
    }
}
