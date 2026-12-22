//! Dedicated background telemetry sampler thread with:
//! - Owned `Arc<MainCallbackGate>` GCD main-queue notifications (zero dangling pointers)
//! - Line-1 Pre-Warm (`t=0` baseline + `t=110ms` fast burst)
//! - Demand-driven `SampleMask`
//! - Occluded/hidden idle sleep (`0.00% CPU` when hidden/minimized with no Dock/monitors)
//! - Coalesced latest-snapshot mailbox.

use crate::model::{SystemSnapshot, UpdateInterval};
use crate::sys::{SampleMask, TelemetryCollector};
use std::collections::{HashMap, HashSet};
use std::ffi::c_void;
use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc, Condvar, Mutex,
};
use std::thread::{self, JoinHandle};
use std::time::Duration;

unsafe extern "C" {
    static _dispatch_main_q: c_void;
    fn dispatch_async_f(queue: *const c_void, context: *mut c_void, work: extern "C" fn(*mut c_void));
}

/// Owned main-thread callback registration passed across `dispatch_async_f`.
///
/// Safety invariant:
/// - Every queued GCD work item owns a strong `Arc<MainCallbackGate>` reference until
///   `gate_trampoline` runs on the main queue and drops it.
/// - Both `invalidate()` and `gate_trampoline` execute strictly on the main thread
///   (GCD main queue is serial), so once `invalidate()` runs before `AppController`
///   teardown, no already-queued callback can ever dereference the destroyed controller.
pub struct MainCallbackGate {
    target: Mutex<Option<(extern "C" fn(*mut c_void), usize)>>,
}

impl MainCallbackGate {
    /// # Safety
    /// `ctx` must remain valid on the main thread until `invalidate()` is called on the
    /// main thread before `ctx` is destroyed.
    pub unsafe fn new(cb: extern "C" fn(*mut c_void), ctx: *mut c_void) -> Arc<Self> {
        Arc::new(Self {
            target: Mutex::new(Some((cb, ctx as usize))),
        })
    }

    /// Invalidates the callback registration. Must be called on the main thread before
    /// destroying the target object.
    pub fn invalidate(&self) {
        if let Ok(mut g) = self.target.lock() {
            *g = None;
        }
    }

    pub fn is_valid(&self) -> bool {
        self.target.lock().map(|g| g.is_some()).unwrap_or(false)
    }

    /// Enqueues an owned notification on the macOS GCD main queue.
    pub fn enqueue_on_main_queue(self: &Arc<Self>) {
        let raw = Arc::into_raw(Arc::clone(self)) as *mut c_void;
        unsafe {
            dispatch_async_f(&_dispatch_main_q as *const c_void, raw, gate_trampoline);
        }
    }

    fn invoke_on_main_thread(&self) {
        let cb_opt = self.target.lock().ok().and_then(|g| *g);
        if let Some((cb, addr)) = cb_opt {
            cb(addr as *mut c_void);
        }
    }
}

extern "C" fn gate_trampoline(ctx: *mut c_void) {
    if ctx.is_null() {
        return;
    }
    let gate = unsafe { Arc::from_raw(ctx as *const MainCallbackGate) };
    gate.invoke_on_main_thread();
}

struct ControlState {
    interval: UpdateInterval,
    paused: bool,
    occluded_sleep: bool,
    mask: SampleMask,
    refresh_seq: u64,
    clear_cpu_history: bool,
    enable_netstats: bool,
    shutdown: bool,
    windowed_pids: HashSet<i32>,
    app_names: HashMap<i32, Arc<str>>,
}

pub struct SamplerHandle {
    ctrl: Arc<(Mutex<ControlState>, Condvar)>,
    latest: Arc<Mutex<Option<Arc<SystemSnapshot>>>>,
    callback: Arc<Mutex<Option<Arc<MainCallbackGate>>>>,
    wakeup_pending: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

impl SamplerHandle {
    /// Starts pre-warming on line 1 of `main()` before AppKit finishes bootstrapping.
    pub fn start_prewarm(initial_interval: UpdateInterval, initial_mask: SampleMask) -> Self {
        let ctrl = Arc::new((
            Mutex::new(ControlState {
                interval: initial_interval,
                paused: false,
                occluded_sleep: false,
                mask: initial_mask,
                refresh_seq: 0,
                clear_cpu_history: false,
                enable_netstats: initial_mask.need_network,
                shutdown: false,
                windowed_pids: HashSet::new(),
                app_names: HashMap::new(),
            }),
            Condvar::new(),
        ));
        let latest = Arc::new(Mutex::new(None));
        let callback = Arc::new(Mutex::new(None));
        let wakeup_pending = Arc::new(AtomicBool::new(false));

        let ctrl_bg = Arc::clone(&ctrl);
        let latest_bg = Arc::clone(&latest);
        let cb_bg = Arc::clone(&callback);
        let wakeup_bg = Arc::clone(&wakeup_pending);

        let thread = thread::Builder::new()
            .name("activity-sampler".into())
            .spawn(move || {
                let mut collector = TelemetryCollector::new();
                if initial_mask.need_network {
                    collector.enable_per_proc_network();
                }
                let (w_pids, a_names, mask) = {
                    let g = ctrl_bg.0.lock().unwrap();
                    (g.windowed_pids.clone(), g.app_names.clone(), g.mask)
                };
                let s0 = Arc::new(collector.sample_with_mask(&w_pids, &a_names, mask));
                publish(&latest_bg, &cb_bg, &wakeup_bg, s0);

                // Wait 60 ms (> 50 ms MIN_SAMPLE_DT_NS, accounting for spurious wakeups)
                // so real % CPU is already populated before Frame 1 finishes compositing.
                let burst_deadline = std::time::Instant::now() + Duration::from_millis(60);
                {
                    let (lock, cvar) = &*ctrl_bg;
                    let mut g = lock.lock().unwrap();
                    while !g.shutdown {
                        let rem = burst_deadline.saturating_duration_since(std::time::Instant::now());
                        if rem.is_zero() {
                            break;
                        }
                        let (g2, _) = cvar.wait_timeout(g, rem).unwrap();
                        g = g2;
                    }
                }
                let (shutdown, w_pids, a_names, mask, do_net) = {
                    let g = ctrl_bg.0.lock().unwrap();
                    (
                        g.shutdown,
                        g.windowed_pids.clone(),
                        g.app_names.clone(),
                        g.mask,
                        g.enable_netstats,
                    )
                };
                if shutdown {
                    return;
                }
                if do_net {
                    collector.enable_per_proc_network();
                }
                let s1 = Arc::new(collector.sample_with_mask(&w_pids, &a_names, mask));
                publish(&latest_bg, &cb_bg, &wakeup_bg, s1);

                let mut last_seq = 0u64;
                loop {
                    let (paused, do_clear, do_net, mask, w_pids, a_names) = {
                        let (lock, cvar) = &*ctrl_bg;
                        let mut g = lock.lock().unwrap();
                        if g.shutdown {
                            break;
                        }
                        while g.occluded_sleep && !g.shutdown && g.refresh_seq == last_seq {
                            g = cvar.wait(g).unwrap();
                        }
                        if g.shutdown {
                            break;
                        }
                        let wait_dur = Duration::from_millis(g.interval.millis());
                        if g.refresh_seq == last_seq {
                            let (g2, _) = cvar.wait_timeout(g, wait_dur).unwrap();
                            g = g2;
                        }
                        if g.shutdown {
                            break;
                        }
                        if g.occluded_sleep && g.refresh_seq == last_seq {
                            continue;
                        }
                        let seq_changed = g.refresh_seq != last_seq;
                        last_seq = g.refresh_seq;
                        let clear = std::mem::take(&mut g.clear_cpu_history);
                        let net = g.enable_netstats;
                        let paused = g.paused && !seq_changed;
                        (
                            paused,
                            clear,
                            net,
                            g.mask,
                            g.windowed_pids.clone(),
                            g.app_names.clone(),
                        )
                    };
                    if do_clear {
                        collector.clear_cpu_history();
                    }
                    if do_net {
                        collector.enable_per_proc_network();
                    }
                    if paused {
                        continue;
                    }
                    let snap = Arc::new(collector.sample_with_mask(&w_pids, &a_names, mask));
                    publish(&latest_bg, &cb_bg, &wakeup_bg, snap);
                }
            })
            .expect("spawn sampler thread");

        Self {
            ctrl,
            latest,
            callback,
            wakeup_pending,
            thread: Some(thread),
        }
    }

    /// Attaches an owned `MainCallbackGate`, immediately dispatching if a pre-warmed
    /// snapshot is already ready.
    pub fn attach_callback(&self, gate: Arc<MainCallbackGate>) {
        if let Ok(mut g) = self.callback.lock() {
            *g = Some(Arc::clone(&gate));
        }
        let has_snap = self.latest.lock().map(|g| g.is_some()).unwrap_or(false);
        if has_snap && !self.wakeup_pending.swap(true, Ordering::AcqRel) {
            gate.enqueue_on_main_queue();
        }
    }

    pub fn take_latest(&self) -> Option<Arc<SystemSnapshot>> {
        self.wakeup_pending.store(false, Ordering::Release);
        self.latest.lock().ok().and_then(|mut g| g.take())
    }

    pub fn set_interval(&self, interval: UpdateInterval) {
        let (lock, cvar) = &*self.ctrl;
        if let Ok(mut g) = lock.lock() {
            g.interval = interval;
            cvar.notify_one();
        }
    }

    pub fn set_sample_mask(&self, mask: SampleMask) {
        let (lock, cvar) = &*self.ctrl;
        if let Ok(mut g) = lock.lock() {
            if g.mask != mask {
                g.mask = mask;
                g.refresh_seq = g.refresh_seq.wrapping_add(1);
                cvar.notify_one();
            }
        }
    }

    pub fn set_occluded_sleep(&self, sleep: bool) {
        let (lock, cvar) = &*self.ctrl;
        if let Ok(mut g) = lock.lock() {
            if g.occluded_sleep != sleep {
                g.occluded_sleep = sleep;
                if !sleep {
                    g.refresh_seq = g.refresh_seq.wrapping_add(1);
                }
                cvar.notify_one();
            }
        }
    }

    pub fn set_paused(&self, paused: bool) {
        let (lock, cvar) = &*self.ctrl;
        if let Ok(mut g) = lock.lock() {
            g.paused = paused;
            cvar.notify_one();
        }
    }

    pub fn refresh_now(&self) {
        let (lock, cvar) = &*self.ctrl;
        if let Ok(mut g) = lock.lock() {
            g.refresh_seq = g.refresh_seq.wrapping_add(1);
            cvar.notify_one();
        }
    }

    pub fn clear_cpu_history(&self) {
        let (lock, cvar) = &*self.ctrl;
        if let Ok(mut g) = lock.lock() {
            g.clear_cpu_history = true;
            g.refresh_seq = g.refresh_seq.wrapping_add(1);
            cvar.notify_one();
        }
    }

    pub fn enable_per_proc_network(&self) {
        let (lock, cvar) = &*self.ctrl;
        if let Ok(mut g) = lock.lock() {
            if !g.enable_netstats {
                g.enable_netstats = true;
                cvar.notify_one();
            }
        }
    }

    pub fn update_workspace_apps(&self, windowed: HashSet<i32>, names: HashMap<i32, Arc<str>>) {
        let (lock, _) = &*self.ctrl;
        if let Ok(mut g) = lock.lock() {
            g.windowed_pids = windowed;
            g.app_names = names;
        }
    }
}

impl Drop for SamplerHandle {
    fn drop(&mut self) {
        if let Ok(mut g) = self.callback.lock() {
            *g = None;
        }
        let (lock, cvar) = &*self.ctrl;
        if let Ok(mut g) = lock.lock() {
            g.shutdown = true;
            cvar.notify_all();
        }
        if let Some(h) = self.thread.take() {
            let _ = h.join();
        }
    }
}

fn publish(
    latest: &Arc<Mutex<Option<Arc<SystemSnapshot>>>>,
    callback: &Arc<Mutex<Option<Arc<MainCallbackGate>>>>,
    wakeup_pending: &Arc<AtomicBool>,
    snap: Arc<SystemSnapshot>,
) {
    if let Ok(mut g) = latest.lock() {
        *g = Some(snap);
    }
    let gate_opt = callback.lock().ok().and_then(|g| g.clone());
    if let Some(gate) = gate_opt {
        if !wakeup_pending.swap(true, Ordering::AcqRel) {
            gate.enqueue_on_main_queue();
        }
    }
}
