//! ネットワーク通信を WFP (Windows Filtering Platform) のコールアウトで捕捉する。
//!
//! - ALE_FLOW_ESTABLISHED_V4/V6: 通信の始まりごとに PID・5 タプル・向きをイベントのリングに積み、
//!   そのフローに状態 (`FlowCtx`) を関連付ける。
//! - STREAM_V4/V6 (TCP) と DATAGRAM_DATA_V4/V6 (UDP など): 関連付けたフローだけ呼ばれる
//!   (CONDITIONAL_ON_FLOW)。送受信のバイト数を数え、1 通信・片方向あたり上限まで中身を
//!   データのリングにコピーする。
//! - フローが消える時 (flowDeleteFn) に送受信のバイト数を持った終了イベントを積む。
//! - INBOUND/OUTBOUND_IPPACKET_V4/V6: IP 層の本物のパケット (IP ヘッダから) を、すべての通信について
//!   1 パケットあたり上限までパケットのリングにコピーする。PID は分からないので、サービスが 5 タプルで通信に紐付ける。
//!
//! どのコールアウトも検査専用で、通信を止めたり書き換えたりはしない。
//! コールアウト (FwpsCalloutRegister) は DriverEntry で登録する。フィルタなどの管理オブジェクト
//! (Fwpm*) は BFE サービスが必要なので、BFE が動いていればすぐ、まだなら起動を待って追加する。
//! 動的セッションで追加するので、エンジンを閉じれば (アンロード時) まとめて消える。
//! classify は DISPATCH_LEVEL で呼ばれることがあるので、リングは非ページプール + スピンロック。
//! 読み手への Event 通知 (ガード付きミューテックスを取る) はできないので、サービスが定期的に読む。

use core::{
    mem::size_of,
    ptr,
    sync::atomic::{AtomicU32, Ordering},
};

use wdk_sys::{
    _MODE, GUID, HANDLE, KIRQL, KSPIN_LOCK, LARGE_INTEGER, MDL, NTSTATUS, PMDL,
    POOL_FLAG_NON_PAGED, PVOID, STATUS_BUFFER_TOO_SMALL, STATUS_INSUFFICIENT_RESOURCES,
    STATUS_INVALID_DEVICE_REQUEST, STATUS_INVALID_PARAMETER, STATUS_SUCCESS,
    ntddk::{
        DbgPrint, ExAllocatePool2, ExFreePoolWithTag, KeAcquireSpinLockRaiseToDpc,
        KeDelayExecutionThread, KeGetCurrentIrql, KeInitializeSpinLock, KeIsExecutingDpc,
        KeReleaseSpinLock, PsGetCurrentProcessId,
    },
};
use xtrace_common::{
    NET_DATA_DATAGRAM, NET_DATA_NO_IP_HEADER, NET_DATA_PACKET, NET_DATA_TRUNCATED, NET_DIR_INBOUND,
    NET_DIR_OUTBOUND, NET_FLAG_LOOPBACK, NET_FLAG_NO_PID, NET_FLAG_PID_FROM_THREAD, NET_KIND_END,
    NET_KIND_FLOW, NetConfig, NetDataHeader, NetEvent, PROTOCOL_VERSION, ReadEventsHeader,
};

use crate::{POOL_TAG, now_filetime, regops::mdl_address, wfp_sys as w};

/// イベント用リングの件数。1 件 88 バイトなので ~1.4MB (非ページプール)
const NET_QUEUE_CAPACITY: usize = 16384;
/// 通信内容のリングのバイト数 (非ページプール)。入りきらない分は捨てる
const DATA_RING_BYTES: usize = 8 << 20;
/// 1 レコードのデータの上限 (これを超える通知は後ろを切り詰める)
const MAX_RECORD_DATA: usize = DATA_RING_BYTES / 4;
/// IP パケットのリングのバイト数 (非ページプール)
const PACKET_RING_BYTES: usize = 16 << 20;
/// 1 パケットの上限 (IPv4 / IPv6 の最大 + 拡張ヘッダの余裕。LSO の大きなパケットはここで切る)
const MAX_PACKET_DATA: usize = 65_535 + 40;
/// パケットのリングが半分を超えて埋まっている時に取るバイト数 (IPv6 の拡張ヘッダ + TCP のオプションまで入る)
const PACKET_HEADER_SNAP: usize = 256;
const DATA_HDR: usize = size_of::<NetDataHeader>();
/// 1 通信・片方向あたり保存するバイト数の既定 (サービスが IOCTL で変える)
const DEFAULT_CAPTURE_BYTES: u32 = 1 << 20;

/// 1 通信・片方向あたり保存するバイト数 (0 = 保存しない、u32::MAX = 上限なし)
static CAPTURE_BYTES: AtomicU32 = AtomicU32::new(DEFAULT_CAPTURE_BYTES);
/// IP パケット 1 つあたり保存するバイト数 (0 = パケットを取らない)。サービスが IOCTL で変える
static PACKET_BYTES: AtomicU32 = AtomicU32::new(MAX_PACKET_DATA as u32);

// ---- GUID ------------------------------------------------------------------

const fn guid(d1: u32, d2: u16, d3: u16, d4: [u8; 8]) -> GUID {
    GUID {
        Data1: d1,
        Data2: d2,
        Data3: d3,
        Data4: d4,
    }
}

// fwpmk.h の DEFINE_GUID はバインディングに出ないので手で書く
const LAYER_FLOW_ESTABLISHED_V4: GUID = guid(
    0xaf80470a,
    0x5596,
    0x4c13,
    [0x99, 0x92, 0x53, 0x9e, 0x6f, 0xe5, 0x79, 0x67],
);
const LAYER_FLOW_ESTABLISHED_V6: GUID = guid(
    0x7021d2b3,
    0xdfa4,
    0x406e,
    [0xaf, 0xeb, 0x6a, 0xfa, 0xf7, 0xe7, 0x0e, 0xfd],
);
const LAYER_STREAM_V4: GUID = guid(
    0x3b89653c,
    0xc170,
    0x49e4,
    [0xb1, 0xcd, 0xe0, 0xee, 0xee, 0xe1, 0x9a, 0x3e],
);
const LAYER_STREAM_V6: GUID = guid(
    0x47c9137a,
    0x7ec4,
    0x46b3,
    [0xb6, 0xe4, 0x48, 0xe9, 0x26, 0xb1, 0xed, 0xa4],
);
const LAYER_DATAGRAM_DATA_V4: GUID = guid(
    0x3d08bf4e,
    0x45f6,
    0x4930,
    [0xa9, 0x22, 0x41, 0x70, 0x98, 0xe2, 0x00, 0x27],
);
const LAYER_DATAGRAM_DATA_V6: GUID = guid(
    0xfa45fe2f,
    0x3cba,
    0x4427,
    [0x87, 0xfc, 0x57, 0xb9, 0xa4, 0xb1, 0x0d, 0x00],
);

const LAYER_INBOUND_IPPACKET_V4: GUID = guid(
    0xc86fd1bf,
    0x21cd,
    0x497e,
    [0xa0, 0xbb, 0x17, 0x42, 0x5c, 0x88, 0x5c, 0x58],
);
const LAYER_INBOUND_IPPACKET_V6: GUID = guid(
    0xf52032cb,
    0x991c,
    0x46e7,
    [0x97, 0x1d, 0x26, 0x01, 0x45, 0x9a, 0x91, 0xca],
);
const LAYER_OUTBOUND_IPPACKET_V4: GUID = guid(
    0x1e5c9fae,
    0x8a84,
    0x4135,
    [0xa3, 0x31, 0x95, 0x0b, 0x54, 0x22, 0x9e, 0xcd],
);
const LAYER_OUTBOUND_IPPACKET_V6: GUID = guid(
    0xa3b3ab6b,
    0x3564,
    0x488c,
    [0x91, 0x17, 0xf3, 0x4e, 0x82, 0x14, 0x27, 0x63],
);

/// xtrace のサブレイヤー
const SUBLAYER_KEY: GUID = guid(
    0xc4012dce,
    0xa07a,
    0x439e,
    [0xb0, 0x26, 0x2f, 0x70, 0xd0, 0x9f, 0xc3, 0xab],
);

/// 実行時のレイヤー ID (FWPS_BUILTIN_LAYERS)
const LAYER_ID_INBOUND_IPPACKET_V4: u16 = 0;
const LAYER_ID_INBOUND_IPPACKET_V6: u16 = 2;
const LAYER_ID_OUTBOUND_IPPACKET_V6: u16 = 6;
const LAYER_ID_STREAM_V4: u16 = 20;
const LAYER_ID_STREAM_V6: u16 = 22;
const LAYER_ID_DATAGRAM_DATA_V4: u16 = 24;
const LAYER_ID_DATAGRAM_DATA_V6: u16 = 26;
const LAYER_ID_FLOW_ESTABLISHED_V6: u16 = 54;

/// コールアウトの種類 (`CALLOUTS` と `callout_ids` の添字。0, 1 は FLOW_ESTABLISHED_V4/V6、6〜9 は IPPACKET)
const C_STREAM_V4: usize = 2;
const C_STREAM_V6: usize = 3;
const C_DGRAM_V4: usize = 4;
const C_DGRAM_V6: usize = 5;

type ClassifyFn = unsafe extern "C" fn(
    *const w::FWPS_INCOMING_VALUES0,
    *const w::FWPS_INCOMING_METADATA_VALUES0,
    *mut core::ffi::c_void,
    *const core::ffi::c_void,
    *const w::FWPS_FILTER3,
    u64,
    *mut w::FWPS_CLASSIFY_OUT0,
);

struct Callout {
    key: GUID,
    layer: GUID,
    classify: ClassifyFn,
    /// フローに関連付けた時だけ呼ばれる (flowDeleteFn も持つ)
    on_flow: bool,
}

const fn packet_callout(last: u8, layer: GUID) -> Callout {
    Callout {
        key: guid(
            0x5d1c6a3e,
            0x8b2f,
            0x4e71,
            [0x9c, 0x40, 0x1f, 0x6a, 0x22, 0x9e, 0x73, last],
        ),
        layer,
        classify: classify_packet,
        on_flow: false,
    }
}

const CALLOUT_COUNT: usize = 10;

const CALLOUTS: [Callout; CALLOUT_COUNT] = [
    Callout {
        key: guid(
            0x0bb73280,
            0x12af,
            0x48ac,
            [0x83, 0xc0, 0xa7, 0xb6, 0x72, 0xcf, 0x0d, 0x7c],
        ),
        layer: LAYER_FLOW_ESTABLISHED_V4,
        classify: classify_flow,
        on_flow: false,
    },
    Callout {
        key: guid(
            0x09fdb8d4,
            0xe1f3,
            0x4e3e,
            [0xba, 0x2d, 0xac, 0x4d, 0x07, 0x1a, 0x6d, 0x42],
        ),
        layer: LAYER_FLOW_ESTABLISHED_V6,
        classify: classify_flow,
        on_flow: false,
    },
    Callout {
        key: guid(
            0x5d1c6a3e,
            0x8b2f,
            0x4e71,
            [0x9c, 0x40, 0x1f, 0x6a, 0x22, 0x9e, 0x73, 0x01],
        ),
        layer: LAYER_STREAM_V4,
        classify: classify_stream,
        on_flow: true,
    },
    Callout {
        key: guid(
            0x5d1c6a3e,
            0x8b2f,
            0x4e71,
            [0x9c, 0x40, 0x1f, 0x6a, 0x22, 0x9e, 0x73, 0x02],
        ),
        layer: LAYER_STREAM_V6,
        classify: classify_stream,
        on_flow: true,
    },
    Callout {
        key: guid(
            0x5d1c6a3e,
            0x8b2f,
            0x4e71,
            [0x9c, 0x40, 0x1f, 0x6a, 0x22, 0x9e, 0x73, 0x03],
        ),
        layer: LAYER_DATAGRAM_DATA_V4,
        classify: classify_datagram,
        on_flow: true,
    },
    Callout {
        key: guid(
            0x5d1c6a3e,
            0x8b2f,
            0x4e71,
            [0x9c, 0x40, 0x1f, 0x6a, 0x22, 0x9e, 0x73, 0x04],
        ),
        layer: LAYER_DATAGRAM_DATA_V6,
        classify: classify_datagram,
        on_flow: true,
    },
    packet_callout(0x05, LAYER_INBOUND_IPPACKET_V4),
    packet_callout(0x06, LAYER_INBOUND_IPPACKET_V6),
    packet_callout(0x07, LAYER_OUTBOUND_IPPACKET_V4),
    packet_callout(0x08, LAYER_OUTBOUND_IPPACKET_V6),
];

// ALE_FLOW_ESTABLISHED_V4/V6 の incomingValue の添字 (V4 と V6 で同じ)
const F_IP_LOCAL_ADDRESS: usize = 2;
const F_IP_LOCAL_PORT: usize = 4;
const F_IP_PROTOCOL: usize = 5;
const F_IP_REMOTE_ADDRESS: usize = 6;
const F_IP_REMOTE_PORT: usize = 7;
const F_DIRECTION: usize = 12;
const F_FLAGS: usize = 15;
/// DATAGRAM_DATA_V4/V6 の向き
const F_DGRAM_DIRECTION: usize = 9;

// ---- 状態 ------------------------------------------------------------------

/// フローに関連付ける状態 (非ページプール)。`NET.flows` の双方向リストにつなぐ
struct FlowCtx {
    prev: *mut FlowCtx,
    next: *mut FlowCtx,
    /// 終了イベントの元 (kind 以外は始まりと同じ)
    ev: NetEvent,
    /// 関連付けたレイヤーとコールアウト (外す時に使う)
    layer_id: u16,
    callout_id: u32,
    /// アンロード時に外し始めた
    removing: bool,
    /// [送信, 受信] のバイト数
    bytes: [u64; 2],
    /// [送信, 受信] の保存したバイト数
    captured: [u64; 2],
}

/// 可変長レコード (`NetDataHeader` + データ、8 バイト境界) のリング。NetRing のスピンロックで守る。
/// 入りきらない時は新しい方を捨てて `dropped` に数える
struct VarRing {
    buf: *mut u8,
    size: usize,
    head: usize,
    tail: usize,
    used: usize,
    /// 捨てたバイト数 (累計)
    dropped: u64,
}

impl VarRing {
    const fn new(size: usize) -> Self {
        Self {
            buf: ptr::null_mut(),
            size,
            head: 0,
            tail: 0,
            used: 0,
            dropped: 0,
        }
    }

    /// `data` バイトのレコードの場所を取る。入らなければ None。
    /// 末尾に入らない時は末尾に折り返しの印 (record_len = 0) を置いて先頭から使う
    unsafe fn reserve(&mut self, data: usize) -> Option<*mut u8> {
        if self.buf.is_null() {
            return None;
        }
        let need = record_len(data);
        if self.used == 0 {
            self.head = 0;
            self.tail = 0;
        }
        let free = self.size - self.used;
        let at_end = self.size - self.tail;
        if at_end < need {
            // 折り返す: 末尾の残りは捨てる
            if free < at_end + need {
                return None;
            }
            unsafe { self.buf.add(self.tail).cast::<u32>().write(0) };
            self.used += at_end;
            self.tail = 0;
        } else if free < need {
            return None;
        }
        let rec = unsafe { self.buf.add(self.tail) };
        self.used += need;
        self.tail = (self.tail + need) % self.size;
        Some(rec)
    }

    /// `out` に `avail` バイトまでレコードを取り出す。(書いたバイト数, レコード数)
    unsafe fn read_into(&mut self, out: *mut u8, avail: usize) -> (usize, u32) {
        let (mut written, mut count) = (0usize, 0u32);
        while self.used > 0 {
            let head = self.head;
            let rl = unsafe { self.buf.add(head).cast::<u32>().read() } as usize;
            if rl == 0 {
                // 折り返しの印: 末尾の残りを飛ばす
                self.used -= self.size - head;
                self.head = 0;
                continue;
            }
            if written + rl > avail {
                break;
            }
            unsafe { ptr::copy_nonoverlapping(self.buf.add(head), out.add(written), rl) };
            written += rl;
            count += 1;
            self.used -= rl;
            self.head = (head + rl) % self.size;
        }
        (written, count)
    }
}

struct NetRing {
    lock: KSPIN_LOCK,
    // イベントのリング
    ring: *mut NetEvent,
    head: usize,
    len: usize,
    dropped: u64,
    /// 通信内容のリング
    data: VarRing,
    /// IP パケットのリング
    packets: VarRing,
    /// 生きているフローの状態
    flows: *mut FlowCtx,
    /// FwpsCalloutRegister で得た実行時 ID (0 は未登録)
    callout_ids: [u32; CALLOUT_COUNT],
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
    data: VarRing::new(DATA_RING_BYTES),
    packets: VarRing::new(PACKET_RING_BYTES),
    flows: ptr::null_mut(),
    callout_ids: [0; CALLOUT_COUNT],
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
        let d = ExAllocatePool2(POOL_FLAG_NON_PAGED, DATA_RING_BYTES as _, POOL_TAG);
        if d.is_null() {
            return STATUS_INSUFFICIENT_RESOURCES;
        }
        (*n).data.buf = d.cast();
        let pk = ExAllocatePool2(POOL_FLAG_NON_PAGED, PACKET_RING_BYTES as _, POOL_TAG);
        if pk.is_null() {
            return STATUS_INSUFFICIENT_RESOURCES;
        }
        (*n).packets.buf = pk.cast();

        for (i, c) in CALLOUTS.iter().enumerate() {
            let mut callout: w::FWPS_CALLOUT3 = core::mem::zeroed();
            callout.calloutKey = c.key;
            callout.classifyFn = Some(c.classify);
            callout.notifyFn = Some(notify);
            if c.on_flow {
                callout.flags = w::FWP_CALLOUT_FLAG_CONDITIONAL_ON_FLOW;
                callout.flowDeleteFn = Some(flow_delete);
            }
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

/// 購読を止め、エンジンを閉じ (フィルタが消える)、フローの関連付けとコールアウトを外し、リングを解放する
pub(crate) unsafe fn free() {
    let n = &raw mut NET;
    unsafe {
        if !(*n).bfe_change.is_null() {
            // 実行中の通知の完了を待つ
            let _ = w::FwpmBfeStateUnsubscribeChanges0((*n).bfe_change);
            (*n).bfe_change = ptr::null_mut();
        }
        close_engine();
        remove_flow_contexts();
        for id in &mut (*n).callout_ids {
            if *id == 0 {
                continue;
            }
            // 関連付けが残っている間は STATUS_DEVICE_BUSY になるので少し待つ
            for _ in 0..50 {
                if w::FwpsCalloutUnregisterById0(*id) == STATUS_SUCCESS {
                    break;
                }
                sleep_ms(100);
            }
            *id = 0;
        }
        let irql = KeAcquireSpinLockRaiseToDpc(&raw mut (*n).lock);
        let (ring, data, packets) = ((*n).ring, (*n).data.buf, (*n).packets.buf);
        (*n).ring = ptr::null_mut();
        (*n).data.buf = ptr::null_mut();
        (*n).packets.buf = ptr::null_mut();
        KeReleaseSpinLock(&raw mut (*n).lock, irql);
        for p in [ring.cast::<u8>(), data, packets] {
            if !p.is_null() {
                ExFreePoolWithTag(p.cast(), POOL_TAG);
            }
        }
    }
}

unsafe fn sleep_ms(ms: i64) {
    let mut t = LARGE_INTEGER {
        QuadPart: -ms * 10_000,
    };
    let _ = unsafe { KeDelayExecutionThread(_MODE::KernelMode as _, 0, &mut t) };
}

/// 生きているフローの関連付けをすべて外す (flowDeleteFn が呼ばれて FlowCtx が解放される)
unsafe fn remove_flow_contexts() {
    let n = &raw mut NET;
    // 外せないものが残っても止まらないよう回数を区切る
    for _ in 0..100_000 {
        let target = unsafe {
            let irql = KeAcquireSpinLockRaiseToDpc(&raw mut (*n).lock);
            let mut c = (*n).flows;
            while !c.is_null() && (*c).removing {
                c = (*c).next;
            }
            let t = c.as_mut().map(|c| {
                c.removing = true;
                (c.ev.flow_id, c.layer_id, c.callout_id)
            });
            KeReleaseSpinLock(&raw mut (*n).lock, irql);
            t
        };
        let Some((flow_id, layer_id, callout_id)) = target else {
            return;
        };
        // スピンロックの外で呼ぶ (flowDeleteFn がロックを取る)
        let _ = unsafe { w::FwpsFlowRemoveContext0(flow_id, layer_id, callout_id) };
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
        for c in &CALLOUTS {
            let mut callout: w::FWPM_CALLOUT0 = core::mem::zeroed();
            callout.calloutKey = c.key;
            callout.displayData = display_data(name);
            callout.applicableLayer = c.layer;
            let status = w::FwpmCalloutAdd0(engine, &callout, ptr::null_mut(), ptr::null_mut());
            if status != STATUS_SUCCESS {
                return status;
            }

            // 条件なし (すべての通信) で、検査だけするコールアウトを呼ぶ。
            // ストリームとデータグラムは関連付けたフローだけ呼ばれる (CONDITIONAL_ON_FLOW)
            let mut filter: w::FWPM_FILTER0 = core::mem::zeroed();
            filter.displayData = display_data(name);
            filter.layerKey = c.layer;
            filter.subLayerKey = SUBLAYER_KEY;
            filter.weight.type_ = w::FWP_DATA_TYPE_::FWP_EMPTY;
            filter.action.type_ = w::FWP_ACTION_CALLOUT_INSPECTION;
            *filter.action.__bindgen_anon_1.calloutKey.as_mut() = c.key;
            let mut id = 0u64;
            let status = w::FwpmFilterAdd0(engine, &filter, ptr::null_mut(), &mut id);
            if status != STATUS_SUCCESS {
                return status;
            }
        }
    }
    STATUS_SUCCESS
}

// ---- 設定 ------------------------------------------------------------------

/// IOCTL_XTRACE_SET_NET_CONFIG
pub(crate) unsafe fn ioctl_set_config(buf: PVOID, in_len: usize) -> (NTSTATUS, usize) {
    if buf.is_null() || in_len < size_of::<NetConfig>() {
        return (STATUS_INVALID_PARAMETER, 0);
    }
    let cfg = unsafe { buf.cast::<NetConfig>().read_unaligned() };
    CAPTURE_BYTES.store(cfg.capture_bytes, Ordering::Relaxed);
    PACKET_BYTES.store(
        cfg.packet_bytes.min(MAX_PACKET_DATA as u32),
        Ordering::Relaxed,
    );
    (STATUS_SUCCESS, 0)
}

// ---- コールアウト ----------------------------------------------------------

unsafe extern "C" fn notify(
    _notify_type: w::FWPS_CALLOUT_NOTIFY_TYPE,
    _filter_key: *const GUID,
    _filter: *mut w::FWPS_FILTER3,
) -> NTSTATUS {
    STATUS_SUCCESS
}

/// 検査専用: 書き込み権があれば「続行」にしておく (他のフィルタの判定に任せる)
unsafe fn continue_action(classify_out: *mut w::FWPS_CLASSIFY_OUT0) {
    if let Some(out) = unsafe { classify_out.as_mut() }
        && out.rights & w::FWPS_RIGHT_ACTION_WRITE != 0
    {
        out.actionType = w::FWP_ACTION_CONTINUE;
    }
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

/// ALE_FLOW_ESTABLISHED_V4/V6 の classify (<= DISPATCH_LEVEL)。記録してフローに状態を関連付ける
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
        continue_action(classify_out);
        let (Some(values), Some(meta)) = (in_fixed.as_ref(), in_meta.as_ref()) else {
            return;
        };

        let mut ev = NetEvent {
            timestamp: now_filetime(),
            kind: NET_KIND_FLOW,
            ..Default::default()
        };
        let v6 = values.layerId == LAYER_ID_FLOW_ESTABLISHED_V6;
        ev.ip_version = if v6 { 6 } else { 4 };
        if meta.currentMetadataValues & w::FWPS_METADATA_FIELD_PROCESS_ID != 0 {
            ev.pid = meta.processId as u32;
        } else {
            ev.flags |= NET_FLAG_NO_PID;
        }
        let has_flow = meta.currentMetadataValues & w::FWPS_METADATA_FIELD_FLOW_HANDLE != 0;
        if has_flow {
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
        // ping (IcmpSendEcho) の ICMP は WFP では System になるが、送信はアプリのスレッドのまま TCP/IP に入る
        // (ETW の TCPIP の ICMP Sendmessage がアプリの PID で出る)。IRQL は上がっていることがあるが、
        // DPC の中でなければ今のスレッドはそのアプリのもの。DPC の中 (受信など) の今のプロセスは無関係なので見ない
        if matches!(ev.protocol, 1 | 58)
            && ev.direction == NET_DIR_OUTBOUND
            && (ev.pid <= 4 || ev.flags & NET_FLAG_NO_PID != 0)
            && KeGetCurrentIrql() <= 2
            && KeIsExecutingDpc() == 0
        {
            let cur = PsGetCurrentProcessId() as usize as u32;
            if cur > 4 {
                ev.pid = cur;
                ev.flags = (ev.flags & !NET_FLAG_NO_PID) | NET_FLAG_PID_FROM_THREAD;
            }
        }
        push_event(&ev);
        if has_flow {
            associate(&ev, v6);
        }
    }
}

/// フローに状態を関連付ける (TCP はストリーム、それ以外はデータグラムのコールアウト)
unsafe fn associate(ev: &NetEvent, v6: bool) {
    let n = &raw mut NET;
    let (layer_id, idx) = match (ev.protocol, v6) {
        (6, false) => (LAYER_ID_STREAM_V4, C_STREAM_V4),
        (6, true) => (LAYER_ID_STREAM_V6, C_STREAM_V6),
        (_, false) => (LAYER_ID_DATAGRAM_DATA_V4, C_DGRAM_V4),
        (_, true) => (LAYER_ID_DATAGRAM_DATA_V6, C_DGRAM_V6),
    };
    unsafe {
        let callout_id = (*n).callout_ids[idx];
        if callout_id == 0 {
            return;
        }
        let p = ExAllocatePool2(POOL_FLAG_NON_PAGED, size_of::<FlowCtx>() as _, POOL_TAG)
            .cast::<FlowCtx>();
        if p.is_null() {
            return;
        }
        p.write(FlowCtx {
            prev: ptr::null_mut(),
            next: ptr::null_mut(),
            ev: NetEvent {
                kind: NET_KIND_END,
                ..*ev
            },
            layer_id,
            callout_id,
            removing: false,
            bytes: [0; 2],
            captured: [0; 2],
        });
        // 先にリストへつなぐ (関連付けた直後に flowDeleteFn が呼ばれても外せるように)
        let irql = KeAcquireSpinLockRaiseToDpc(&raw mut (*n).lock);
        (*p).next = (*n).flows;
        if !(*n).flows.is_null() {
            (*(*n).flows).prev = p;
        }
        (*n).flows = p;
        KeReleaseSpinLock(&raw mut (*n).lock, irql);

        let status = w::FwpsFlowAssociateContext0(ev.flow_id, layer_id, callout_id, p as u64);
        if status != STATUS_SUCCESS {
            // 関連付けられなかった (既に関連付け済みなど): flowDeleteFn は呼ばれないので自分で外す
            let irql = KeAcquireSpinLockRaiseToDpc(&raw mut (*n).lock);
            unlink(p);
            KeReleaseSpinLock(&raw mut (*n).lock, irql);
            ExFreePoolWithTag(p.cast(), POOL_TAG);
        }
    }
}

/// リストから外す (ロックを持って呼ぶ)
unsafe fn unlink(p: *mut FlowCtx) {
    let n = &raw mut NET;
    unsafe {
        if (*p).prev.is_null() {
            (*n).flows = (*p).next;
        } else {
            (*(*p).prev).next = (*p).next;
        }
        if !(*p).next.is_null() {
            (*(*p).next).prev = (*p).prev;
        }
    }
}

/// フローが消える時 (関連付けたレイヤーごとに 1 回)。終了イベントを積んで状態を解放する
unsafe extern "C" fn flow_delete(_layer_id: u16, _callout_id: u32, flow_context: u64) {
    let p = flow_context as *mut FlowCtx;
    if p.is_null() {
        return;
    }
    let n = &raw mut NET;
    unsafe {
        let irql = KeAcquireSpinLockRaiseToDpc(&raw mut (*n).lock);
        unlink(p);
        let mut ev = (*p).ev;
        ev.timestamp = now_filetime();
        ev.bytes_out = (*p).bytes[0];
        ev.bytes_in = (*p).bytes[1];
        push_event_locked(&ev);
        KeReleaseSpinLock(&raw mut (*n).lock, irql);
        ExFreePoolWithTag(p.cast(), POOL_TAG);
    }
}

/// STREAM_V4/V6 の classify (TCP のデータ。送受信とも)
unsafe extern "C" fn classify_stream(
    _in_fixed: *const w::FWPS_INCOMING_VALUES0,
    _in_meta: *const w::FWPS_INCOMING_METADATA_VALUES0,
    layer_data: *mut core::ffi::c_void,
    _classify_context: *const core::ffi::c_void,
    _filter: *const w::FWPS_FILTER3,
    flow_context: u64,
    classify_out: *mut w::FWPS_CLASSIFY_OUT0,
) {
    unsafe {
        continue_action(classify_out);
        let io = layer_data.cast::<w::FWPS_STREAM_CALLOUT_IO_PACKET0>();
        let ctx = flow_context as *mut FlowCtx;
        let Some(io) = io.as_mut() else { return };
        io.streamAction = w::FWPS_STREAM_ACTION_TYPE_::FWPS_STREAM_ACTION_NONE;
        let Some(stream) = io.streamData.as_ref() else {
            return;
        };
        if ctx.is_null() || stream.dataLength == 0 {
            return;
        }
        let dir = if stream.flags & w::FWPS_STREAM_FLAG_SEND != 0 {
            0
        } else if stream.flags & w::FWPS_STREAM_FLAG_RECEIVE != 0 {
            1
        } else {
            return;
        };
        let len = stream.dataLength as usize;
        capture(ctx, dir, len, 0, |dst, n| {
            let mut copied: wdk_sys::SIZE_T = 0;
            w::FwpsCopyStreamDataToBuffer0(stream, dst.cast(), n as _, &mut copied);
            copied as usize
        });
    }
}

/// DATAGRAM_DATA_V4/V6 の classify (UDP などの 1 パケット。送受信とも)
unsafe extern "C" fn classify_datagram(
    in_fixed: *const w::FWPS_INCOMING_VALUES0,
    in_meta: *const w::FWPS_INCOMING_METADATA_VALUES0,
    layer_data: *mut core::ffi::c_void,
    _classify_context: *const core::ffi::c_void,
    _filter: *const w::FWPS_FILTER3,
    flow_context: u64,
    classify_out: *mut w::FWPS_CLASSIFY_OUT0,
) {
    unsafe {
        continue_action(classify_out);
        let ctx = flow_context as *mut FlowCtx;
        let nbl = layer_data.cast::<u8>();
        let (Some(values), Some(meta)) = (in_fixed.as_ref(), in_meta.as_ref()) else {
            return;
        };
        if ctx.is_null() || nbl.is_null() {
            return;
        }
        // NET_BUFFER_LIST: Next (+0), FirstNetBuffer (+8)
        let nb = *(nbl.add(8) as *const *mut u8);
        if nb.is_null() {
            return;
        }
        let outbound = value_u32(values, F_DGRAM_DIRECTION) == 0;
        // 送信はトランスポートヘッダから、受信はデータから始まる (WFP の Data offset positions)
        let skip = if outbound
            && meta.currentMetadataValues & w::FWPS_METADATA_FIELD_TRANSPORT_HEADER_SIZE != 0
        {
            meta.transportHeaderSize as usize
        } else {
            0
        };
        // NET_BUFFER: CurrentMdl (+8)、CurrentMdlOffset (+16)、DataLength (+24)
        let data_len = *(nb.add(24) as *const u32) as usize;
        if data_len <= skip {
            return;
        }
        let len = data_len - skip;
        let dir = if outbound { 0 } else { 1 };
        capture(ctx, dir, len, NET_DATA_DATAGRAM, |dst, n| {
            copy_net_buffer(nb, skip, dst, n)
        });
    }
}

/// NET_BUFFER のデータの先頭から `skip` バイト後ろを `len` バイトまで `dst` にコピーする
unsafe fn copy_net_buffer(nb: *mut u8, skip: usize, dst: *mut u8, len: usize) -> usize {
    // NET_BUFFER: CurrentMdl (+8)、CurrentMdlOffset (+16)
    unsafe {
        let mdl = *(nb.add(8) as *const PMDL);
        copy_mdl_chain(mdl, *(nb.add(16) as *const u32) as usize + skip, dst, len)
    }
}

/// `mdl` から始まる MDL の連なりの `start` バイト目から `len` バイトを `dst` にコピーする
unsafe fn copy_mdl_chain(mdl: PMDL, start: usize, dst: *mut u8, len: usize) -> usize {
    unsafe {
        let mut mdl = mdl;
        let mut off = start;
        let mut copied = 0;
        while !mdl.is_null() && copied < len {
            let m: &MDL = &*mdl;
            let count = m.ByteCount as usize;
            if off >= count {
                off -= count;
                mdl = m.Next;
                continue;
            }
            let va = mdl_address(mdl).cast::<u8>();
            if va.is_null() {
                break;
            }
            let k = (count - off).min(len - copied);
            ptr::copy_nonoverlapping(va.add(off), dst.add(copied), k);
            copied += k;
            off = 0;
            mdl = m.Next;
        }
        copied
    }
}

/// INBOUND/OUTBOUND_IPPACKET_V4/V6 の classify (<= DISPATCH_LEVEL)。IP 層のパケットをそのままコピーする。
/// 1 つの NET_BUFFER_LIST に複数の NET_BUFFER (パケット) が入っていることがある
unsafe extern "C" fn classify_packet(
    in_fixed: *const w::FWPS_INCOMING_VALUES0,
    in_meta: *const w::FWPS_INCOMING_METADATA_VALUES0,
    layer_data: *mut core::ffi::c_void,
    _classify_context: *const core::ffi::c_void,
    _filter: *const w::FWPS_FILTER3,
    _flow_context: u64,
    classify_out: *mut w::FWPS_CLASSIFY_OUT0,
) {
    unsafe {
        continue_action(classify_out);
        let snap = PACKET_BYTES.load(Ordering::Relaxed) as usize;
        let nbl = layer_data.cast::<u8>();
        let (Some(values), Some(meta)) = (in_fixed.as_ref(), in_meta.as_ref()) else {
            return;
        };
        if snap == 0 || nbl.is_null() {
            return;
        }
        let layer = values.layerId;
        let inbound =
            layer == LAYER_ID_INBOUND_IPPACKET_V4 || layer == LAYER_ID_INBOUND_IPPACKET_V6;
        let v6 = layer == LAYER_ID_INBOUND_IPPACKET_V6 || layer == LAYER_ID_OUTBOUND_IPPACKET_V6;
        // 受信はトランスポートヘッダから、送信は IP ヘッダから始まる (WFP の Data offset positions)
        let ip_header =
            if inbound && meta.currentMetadataValues & w::FWPS_METADATA_FIELD_IP_HEADER_SIZE != 0 {
                meta.ipHeaderSize as usize
            } else {
                0
            };
        let timestamp = now_filetime();
        // NET_BUFFER_LIST: FirstNetBuffer (+8)、NET_BUFFER: Next (+0)
        let mut nb = *(nbl.add(8) as *const *mut u8);
        let mut guard = 0;
        while !nb.is_null() && guard < 256 {
            push_packet(nb, inbound, v6, ip_header, snap, timestamp);
            nb = *(nb as *const *mut u8);
            guard += 1;
        }
    }
}

/// 1 パケットをパケットのリングにコピーする
unsafe fn push_packet(
    nb: *mut u8,
    inbound: bool,
    v6: bool,
    ip_header: usize,
    snap: usize,
    timestamp: i64,
) {
    let n = &raw mut NET;
    unsafe {
        // NET_BUFFER: DataLength (+24)、MdlChain (+32)、DataOffset (+40 = MdlChain の先頭からデータまで)。
        // 受信の IP ヘッダはデータの前 (前の MDL のこともある) にあるので、MdlChain の先頭から数える
        let data_len = *(nb.add(24) as *const u32) as usize;
        let chain = *(nb.add(32) as *const PMDL);
        let data_offset = *(nb.add(40) as *const u32) as usize;
        // 戻れなければトランスポートヘッダからにする
        let (back, mut flags) = if ip_header == 0 {
            (0, 0)
        } else if data_offset >= ip_header {
            (ip_header, 0)
        } else {
            (0, NET_DATA_NO_IP_HEADER)
        };
        if inbound && ip_header == 0 {
            flags |= NET_DATA_NO_IP_HEADER;
        }
        let len = data_len + back;
        let want = len.min(snap).min(MAX_PACKET_DATA);
        if want == 0 {
            return;
        }
        let irql = KeAcquireSpinLockRaiseToDpc(&raw mut (*n).lock);
        // リングが半分を超えて埋まっている間 (大きな転送の最中) は、ヘッダの分だけ取る。
        // サービスは大きな通信の中身を上限から先は捨てるので、丸ごと取ってあふれさせるより、パケットを数え漏らさない方がよい
        let want = if (*n).packets.used > (*n).packets.size / 2 {
            want.min(PACKET_HEADER_SNAP)
        } else {
            want
        };
        match (*n).packets.reserve(want) {
            Some(rec) => {
                let got = copy_mdl_chain(chain, data_offset - back, rec.add(DATA_HDR), want);
                let hdr = NetDataHeader {
                    record_len: record_len(want) as u32,
                    length: got as u32,
                    timestamp,
                    flow_id: 0,
                    offset: 0,
                    direction: if inbound {
                        NET_DIR_INBOUND
                    } else {
                        NET_DIR_OUTBOUND
                    },
                    protocol: if v6 { 6 } else { 4 },
                    flags: NET_DATA_PACKET | flags | if got < len { NET_DATA_TRUNCATED } else { 0 },
                    original_length: len.min(u32::MAX as usize) as u32,
                };
                rec.cast::<NetDataHeader>().write(hdr);
            }
            None => (*n).packets.dropped += want as u64,
        }
        KeReleaseSpinLock(&raw mut (*n).lock, irql);
    }
}

/// バイト数を数え、上限までデータのリングにコピーする。`copy(dst, n)` は先頭から n バイトをコピーして
/// コピーできた数を返す (スピンロックを持ったまま呼ぶ)
unsafe fn capture(
    ctx: *mut FlowCtx,
    dir: usize,
    len: usize,
    flags: u16,
    copy: impl FnOnce(*mut u8, usize) -> usize,
) {
    let n = &raw mut NET;
    let cap = CAPTURE_BYTES.load(Ordering::Relaxed) as u64;
    unsafe {
        let irql = KeAcquireSpinLockRaiseToDpc(&raw mut (*n).lock);
        let c = &mut *ctx;
        let offset = c.bytes[dir];
        c.bytes[dir] += len as u64;
        let room = cap.saturating_sub(c.captured[dir]);
        let want = (len as u64).min(room).min(MAX_RECORD_DATA as u64) as usize;
        if want > 0 {
            match (*n).data.reserve(want) {
                Some(rec) => {
                    let got = copy(rec.add(DATA_HDR), want);
                    c.captured[dir] += got as u64;
                    let hdr = NetDataHeader {
                        record_len: record_len(want) as u32,
                        length: got as u32,
                        timestamp: now_filetime(),
                        flow_id: c.ev.flow_id,
                        offset,
                        direction: if dir == 0 {
                            NET_DIR_OUTBOUND
                        } else {
                            NET_DIR_INBOUND
                        },
                        protocol: c.ev.protocol,
                        flags: flags | if got < len { NET_DATA_TRUNCATED } else { 0 },
                        original_length: len.min(u32::MAX as usize) as u32,
                    };
                    rec.cast::<NetDataHeader>().write(hdr);
                }
                None => (*n).data.dropped += want as u64,
            }
        }
        KeReleaseSpinLock(&raw mut (*n).lock, irql);
    }
}

const fn record_len(data: usize) -> usize {
    (DATA_HDR + data + 7) & !7
}

/// イベントのリングに積む (いっぱいなら最も古いものを捨てる)
unsafe fn push_event(ev: &NetEvent) {
    let n = &raw mut NET;
    unsafe {
        let irql: KIRQL = KeAcquireSpinLockRaiseToDpc(&raw mut (*n).lock);
        push_event_locked(ev);
        KeReleaseSpinLock(&raw mut (*n).lock, irql);
    }
}

unsafe fn push_event_locked(ev: &NetEvent) {
    let n = &raw mut NET;
    unsafe {
        if (*n).ring.is_null() {
            return;
        }
        if (*n).len == NET_QUEUE_CAPACITY {
            (*n).head = ((*n).head + 1) % NET_QUEUE_CAPACITY;
            (*n).len -= 1;
            (*n).dropped += 1;
        }
        let idx = ((*n).head + (*n).len) % NET_QUEUE_CAPACITY;
        (*n).len += 1;
        (*n).ring.add(idx).write(*ev);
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

/// IOCTL_XTRACE_READ_NET_DATA: 出力バッファ (MDL) に入るだけ通信内容のレコードを取り出す
pub(crate) unsafe fn ioctl_read_data(mdl: PMDL, out_len: usize) -> (NTSTATUS, usize) {
    unsafe { read_var_ring(mdl, out_len, |n| &raw mut (*n).data) }
}

/// IOCTL_XTRACE_READ_NET_PACKETS: 出力バッファ (MDL) に入るだけ IP パケットのレコードを取り出す
pub(crate) unsafe fn ioctl_read_packets(mdl: PMDL, out_len: usize) -> (NTSTATUS, usize) {
    unsafe { read_var_ring(mdl, out_len, |n| &raw mut (*n).packets) }
}

unsafe fn read_var_ring(
    mdl: PMDL,
    out_len: usize,
    ring: impl FnOnce(*mut NetRing) -> *mut VarRing,
) -> (NTSTATUS, usize) {
    const HDR: usize = size_of::<ReadEventsHeader>();
    if mdl.is_null() || out_len < HDR {
        return (STATUS_BUFFER_TOO_SMALL, 0);
    }
    let buf = unsafe { mdl_address(mdl) };
    if buf.is_null() {
        return (STATUS_INSUFFICIENT_RESOURCES, 0);
    }
    let n = &raw mut NET;
    unsafe {
        // 出力は MDL を通した (非ページの) システムアドレスなのでスピンロック中にコピーしてよい
        let irql = KeAcquireSpinLockRaiseToDpc(&raw mut (*n).lock);
        let r = &mut *ring(n);
        if r.buf.is_null() {
            KeReleaseSpinLock(&raw mut (*n).lock, irql);
            return (STATUS_INVALID_DEVICE_REQUEST, 0);
        }
        let (written, count) = r.read_into(buf.cast::<u8>().add(HDR), out_len - HDR);
        let header = ReadEventsHeader {
            version: PROTOCOL_VERSION,
            count,
            dropped_total: r.dropped,
        };
        KeReleaseSpinLock(&raw mut (*n).lock, irql);
        buf.cast::<ReadEventsHeader>().write_unaligned(header);
        (STATUS_SUCCESS, HDR + written)
    }
}
