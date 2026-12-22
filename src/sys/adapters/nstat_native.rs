//! Direct in-process macOS `NetworkStatistics.framework` adapter (`NStatManager`).
//!
//! Talks directly to the XNU `com.apple.network.statistics` kernel control socket
//! via `dlopen("/System/Library/PrivateFrameworks/NetworkStatistics.framework/NetworkStatistics")`
//! — **zero `/usr/bin/nettop` subprocesses, zero PTYs, zero orphan risk**, and runs its
//! callback queue at `QOS_CLASS_UTILITY` on Apple Silicon E-cores.
//! Degrades gracefully to `None` if Apple changes private symbols in a future OS.

use crate::sys::adapters::netstats::{NetProcRaw, NetProcSample};
use crate::tcb::ffi_guard::{
    CFDictionaryGetValue, CFGetTypeID, CFNumberGetTypeID, CFNumberGetValue, CfOwned,
    K_CF_NUMBER_SINT64_TYPE,
};
use crate::tcb::math::safe_delta_rate;
use block2::RcBlock;
use std::collections::HashMap;
use std::ffi::c_void;
use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc, Mutex,
};

type NStatCreateFn =
    unsafe extern "C" fn(*const c_void, *mut c_void, *const c_void) -> *mut c_void;
type NStatAddAllFn = unsafe extern "C" fn(*mut c_void) -> bool;
type NStatQueryAllFn = unsafe extern "C" fn(*mut c_void, *const c_void);
type NStatDestroyFn = unsafe extern "C" fn(*mut c_void);
type NStatSetBlockFn = unsafe extern "C" fn(*mut c_void, *const c_void);
type NStatQuerySrcFn = unsafe extern "C" fn(*mut c_void);

unsafe extern "C" {
    fn dispatch_queue_create(label: *const libc::c_char, attr: *const c_void) -> *mut c_void;
    fn dispatch_queue_attr_make_with_qos_class(
        attr: *const c_void,
        qos_class: u32,
        relative_priority: libc::c_int,
    ) -> *mut c_void;
    fn dispatch_sync_f(
        queue: *mut c_void,
        context: *mut c_void,
        work: extern "C" fn(*mut c_void),
    );
    fn dispatch_release(object: *mut c_void);
}

const QOS_CLASS_UTILITY: u32 = 0x11;

struct NStatApi {
    _lib: *mut c_void,
    create: NStatCreateFn,
    add_all_tcp: NStatAddAllFn,
    add_all_udp: NStatAddAllFn,
    query_all: NStatQueryAllFn,
    destroy: NStatDestroyFn,
    set_desc_block: NStatSetBlockFn,
    set_counts_block: NStatSetBlockFn,
    set_removed_block: Option<NStatSetBlockFn>,
    query_desc: NStatQuerySrcFn,
    query_counts: NStatQuerySrcFn,
}

unsafe impl Send for NStatApi {}
unsafe impl Sync for NStatApi {}

impl NStatApi {
    fn load() -> Option<Self> {
        let lib = unsafe {
            libc::dlopen(
                c"/System/Library/PrivateFrameworks/NetworkStatistics.framework/NetworkStatistics"
                    .as_ptr(),
                libc::RTLD_LAZY,
            )
        };
        if lib.is_null() {
            return None;
        }
        macro_rules! sym {
            ($name:literal, $ty:ty) => {{
                let p = unsafe { libc::dlsym(lib, $name.as_ptr().cast()) };
                if p.is_null() {
                    return None;
                }
                unsafe { std::mem::transmute::<*mut c_void, $ty>(p) }
            }};
        }
        let rem_ptr =
            unsafe { libc::dlsym(lib, c"NStatSourceSetRemovedBlock".as_ptr().cast()) };
        let set_removed_block = if rem_ptr.is_null() {
            None
        } else {
            Some(unsafe { std::mem::transmute::<*mut c_void, NStatSetBlockFn>(rem_ptr) })
        };
        Some(Self {
            _lib: lib,
            create: sym!(c"NStatManagerCreate", NStatCreateFn),
            add_all_tcp: sym!(c"NStatManagerAddAllTCP", NStatAddAllFn),
            add_all_udp: sym!(c"NStatManagerAddAllUDP", NStatAddAllFn),
            query_all: sym!(c"NStatManagerQueryAllSources", NStatQueryAllFn),
            destroy: sym!(c"NStatManagerDestroy", NStatDestroyFn),
            set_desc_block: sym!(c"NStatSourceSetDescriptionBlock", NStatSetBlockFn),
            set_counts_block: sym!(c"NStatSourceSetCountsBlock", NStatSetBlockFn),
            set_removed_block,
            query_desc: sym!(c"NStatSourceQueryDescription", NStatQuerySrcFn),
            query_counts: sym!(c"NStatSourceQueryCounts", NStatQuerySrcFn),
        })
    }
}

#[derive(Copy, Clone, Default)]
struct SocketEntry {
    pid: i32,
    raw: NetProcRaw,
}

struct SharedSockets {
    active: HashMap<usize, SocketEntry>,
    closed_totals: HashMap<i32, NetProcRaw>,
}

struct DictKeys {
    pid: CfOwned,
    rx_bytes: CfOwned,
    tx_bytes: CfOwned,
    rx_packets: CfOwned,
    tx_packets: CfOwned,
}

unsafe impl Send for DictKeys {}
unsafe impl Sync for DictKeys {}

impl DictKeys {
    fn new() -> Option<Self> {
        Some(Self {
            pid: CfOwned::cf_string("processID")?,
            rx_bytes: CfOwned::cf_string("rxBytes")?,
            tx_bytes: CfOwned::cf_string("txBytes")?,
            rx_packets: CfOwned::cf_string("rxPackets")?,
            tx_packets: CfOwned::cf_string("txPackets")?,
        })
    }
}

fn cf_dict_i64(dict: *const c_void, key: &CfOwned) -> Option<i64> {
    if dict.is_null() {
        return None;
    }
    let val = unsafe { CFDictionaryGetValue(dict, key.as_ptr()) };
    if val.is_null() {
        return None;
    }
    if unsafe { CFGetTypeID(val) != CFNumberGetTypeID() } {
        return None;
    }
    let mut out: i64 = 0;
    let ok = unsafe { CFNumberGetValue(val, K_CF_NUMBER_SINT64_TYPE, (&mut out as *mut i64).cast()) };
    if ok != 0 {
        Some(out)
    } else {
        None
    }
}

fn update_socket_from_dict(
    state: &Arc<Mutex<SharedSockets>>,
    keys: &DictKeys,
    src_id: usize,
    dict: *const c_void,
) {
    let pid_opt = cf_dict_i64(dict, &keys.pid).and_then(|v| (v > 0).then_some(v as i32));
    let rx_b = cf_dict_i64(dict, &keys.rx_bytes).map(|v| v.max(0) as u64);
    let tx_b = cf_dict_i64(dict, &keys.tx_bytes).map(|v| v.max(0) as u64);
    let rx_p = cf_dict_i64(dict, &keys.rx_packets).map(|v| v.max(0) as u64);
    let tx_p = cf_dict_i64(dict, &keys.tx_packets).map(|v| v.max(0) as u64);

    if let Ok(mut g) = state.lock() {
        let entry = g.active.entry(src_id).or_default();
        if let Some(p) = pid_opt {
            entry.pid = p;
        }
        if let Some(v) = rx_b {
            entry.raw.bytes_in = entry.raw.bytes_in.max(v);
        }
        if let Some(v) = tx_b {
            entry.raw.bytes_out = entry.raw.bytes_out.max(v);
        }
        if let Some(v) = rx_p {
            entry.raw.packets_in = entry.raw.packets_in.max(v);
        }
        if let Some(v) = tx_p {
            entry.raw.packets_out = entry.raw.packets_out.max(v);
        }
    }
}

pub struct NativeNStatAdapter {
    api: Arc<NStatApi>,
    queue: *mut c_void,
    manager: *mut c_void,
    stopped: Arc<AtomicBool>,
    sockets: Arc<Mutex<SharedSockets>>,
    prev_totals: HashMap<i32, NetProcRaw>,
    prev_abs_ns: u64,
    last_samples: HashMap<i32, NetProcSample>,
}

unsafe impl Send for NativeNStatAdapter {}

impl NativeNStatAdapter {
    pub fn try_start() -> Option<Self> {
        let api = Arc::new(NStatApi::load()?);
        let keys = Arc::new(DictKeys::new()?);
        let stopped = Arc::new(AtomicBool::new(false));
        let sockets = Arc::new(Mutex::new(SharedSockets {
            active: HashMap::with_capacity(256),
            closed_totals: HashMap::with_capacity(128),
        }));

        let attr =
            unsafe { dispatch_queue_attr_make_with_qos_class(std::ptr::null(), QOS_CLASS_UTILITY, 0) };
        let queue = unsafe { dispatch_queue_create(c"dev.activity.nstat".as_ptr(), attr) };
        if !attr.is_null() {
            unsafe { dispatch_release(attr) };
        }
        if queue.is_null() {
            return None;
        }

        let api_cb = Arc::clone(&api);
        let keys_cb = Arc::clone(&keys);
        let sockets_cb = Arc::clone(&sockets);
        let stopped_cb = Arc::clone(&stopped);

        let added_block = RcBlock::new(move |src: *mut c_void, _added_info: *mut c_void| {
            if src.is_null() || stopped_cb.load(Ordering::Acquire) {
                return;
            }
            let src_id = src as usize;

            let s_desc = Arc::clone(&sockets_cb);
            let k_desc = Arc::clone(&keys_cb);
            let st_desc = Arc::clone(&stopped_cb);
            let desc_block = RcBlock::new(move |dict: *const c_void| {
                if !st_desc.load(Ordering::Acquire) {
                    update_socket_from_dict(&s_desc, &k_desc, src_id, dict);
                }
            });

            let s_cnt = Arc::clone(&sockets_cb);
            let k_cnt = Arc::clone(&keys_cb);
            let st_cnt = Arc::clone(&stopped_cb);
            let cnt_block = RcBlock::new(move |dict: *const c_void| {
                if !st_cnt.load(Ordering::Acquire) {
                    update_socket_from_dict(&s_cnt, &k_cnt, src_id, dict);
                }
            });

            unsafe {
                let d_ptr =
                    (&*desc_block as *const block2::Block<dyn Fn(*const c_void)>) as *const c_void;
                let c_ptr =
                    (&*cnt_block as *const block2::Block<dyn Fn(*const c_void)>) as *const c_void;
                (api_cb.set_desc_block)(src, d_ptr);
                (api_cb.set_counts_block)(src, c_ptr);

                if let Some(set_rem) = api_cb.set_removed_block {
                    let s_rem = Arc::clone(&sockets_cb);
                    let st_rem = Arc::clone(&stopped_cb);
                    let rem_block = RcBlock::new(move || {
                        if st_rem.load(Ordering::Acquire) {
                            return;
                        }
                        if let Ok(mut g) = s_rem.lock() {
                            if let Some(entry) = g.active.remove(&src_id) {
                                if entry.pid > 0 {
                                    let tot = g.closed_totals.entry(entry.pid).or_default();
                                    tot.bytes_in = tot.bytes_in.saturating_add(entry.raw.bytes_in);
                                    tot.bytes_out =
                                        tot.bytes_out.saturating_add(entry.raw.bytes_out);
                                    tot.packets_in =
                                        tot.packets_in.saturating_add(entry.raw.packets_in);
                                    tot.packets_out =
                                        tot.packets_out.saturating_add(entry.raw.packets_out);
                                    if g.closed_totals.len() > 4096 {
                                        g.closed_totals.clear();
                                    }
                                }
                            }
                        }
                    });
                    let r_ptr = (&*rem_block as *const block2::Block<dyn Fn()>) as *const c_void;
                    set_rem(src, r_ptr);
                }

                (api_cb.query_desc)(src);
                (api_cb.query_counts)(src);
            }
        });

        let added_ptr =
            (&*added_block as *const block2::Block<dyn Fn(*mut c_void, *mut c_void)>)
                as *const c_void;
        let manager = unsafe { (api.create)(std::ptr::null(), queue, added_ptr) };
        if manager.is_null() {
            unsafe { dispatch_release(queue) };
            return None;
        }
        let ok_tcp = unsafe { (api.add_all_tcp)(manager) };
        let ok_udp = unsafe { (api.add_all_udp)(manager) };
        if !ok_tcp && !ok_udp {
            unsafe {
                (api.destroy)(manager);
                dispatch_release(queue);
            }
            return None;
        }
        // Kick off an immediate query so first Network tab tick has fresh byte totals.
        unsafe {
            (api.query_all)(manager, std::ptr::null());
        }

        Some(Self {
            api,
            queue,
            manager,
            stopped,
            sockets,
            prev_totals: HashMap::new(),
            prev_abs_ns: 0,
            last_samples: HashMap::new(),
        })
    }

    pub fn invalidate_baseline(&mut self) {
        self.prev_totals.clear();
        self.prev_abs_ns = 0;
        self.last_samples.clear();
    }

    pub fn sample(&mut self, now_abs_ns: u64) -> HashMap<i32, NetProcSample> {
        // Trigger async refresh of all active kernel sources for next tick.
        unsafe {
            (self.api.query_all)(self.manager, std::ptr::null());
        }

        let mut aggregated: HashMap<i32, NetProcRaw> = HashMap::new();
        if let Ok(g) = self.sockets.lock() {
            for (&pid, &raw) in &g.closed_totals {
                aggregated.insert(pid, raw);
            }
            for entry in g.active.values() {
                if entry.pid > 0 {
                    let e = aggregated.entry(entry.pid).or_default();
                    e.bytes_in = e.bytes_in.saturating_add(entry.raw.bytes_in);
                    e.bytes_out = e.bytes_out.saturating_add(entry.raw.bytes_out);
                    e.packets_in = e.packets_in.saturating_add(entry.raw.packets_in);
                    e.packets_out = e.packets_out.saturating_add(entry.raw.packets_out);
                }
            }
        }

        let dt_ns = now_abs_ns.saturating_sub(self.prev_abs_ns);
        let compute_rates = self.prev_abs_ns > 0 && dt_ns >= 50_000_000;
        let mut out = HashMap::with_capacity(aggregated.len());
        for (&pid, &curr) in &aggregated {
            let (up, down) = if compute_rates {
                match self.prev_totals.get(&pid) {
                    Some(&prev) => (
                        safe_delta_rate(prev.bytes_out, curr.bytes_out, dt_ns),
                        safe_delta_rate(prev.bytes_in, curr.bytes_in, dt_ns),
                    ),
                    None => (None, None),
                }
            } else {
                match self.last_samples.get(&pid) {
                    Some(prev_s) => (prev_s.upload_rate, prev_s.download_rate),
                    None => (None, None),
                }
            };
            out.insert(
                pid,
                NetProcSample {
                    sent_bytes: curr.bytes_out,
                    rcvd_bytes: curr.bytes_in,
                    sent_packets: curr.packets_out,
                    rcvd_packets: curr.packets_in,
                    upload_rate: up,
                    download_rate: down,
                },
            );
        }

        if self.prev_abs_ns == 0 || compute_rates {
            self.prev_totals = aggregated;
            self.prev_abs_ns = now_abs_ns;
        }
        self.last_samples = out.clone();
        out
    }
}

impl Drop for NativeNStatAdapter {
    fn drop(&mut self) {
        self.stopped.store(true, Ordering::Release);
        unsafe {
            (self.api.destroy)(self.manager);
        }
        extern "C" fn barrier(_: *mut c_void) {}
        unsafe {
            dispatch_sync_f(self.queue, std::ptr::null_mut(), barrier);
            dispatch_release(self.queue);
        }
    }
}
