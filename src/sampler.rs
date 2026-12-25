//! Dedicated background telemetry sampler thread with:
//! - Owned `Arc<MainCallbackGate>` GCD main-queue notifications (zero dangling pointers)
//! - Line-1 Pre-Warm (`t=0` baseline + `t=60ms` fast burst at `QOS_CLASS_USER_INTERACTIVE`)
//! - Apple Silicon E-core steady-state QoS (`QOS_CLASS_UTILITY`, dropping to `QOS_CLASS_BACKGROUND`
//!   in macOS Low Power Mode)
//! - Kernel-coalesced GCD timer wakeups (`DISPATCH_SOURCE_TYPE_TIMER` with 10% leeway)
//! - Demand-driven `SampleMask`
//! - Occluded/hidden idle sleep (`0.00% CPU` when hidden/minimized with no Dock/monitors)
//! - Coalesced latest-snapshot mailbox.

use crate::model::{SystemSnapshot, UpdateInterval};
use crate::sys::{SampleMask, TelemetryCollector};
use crate::ui::table_policy::{precompute_flat_order, TablePolicyHint};
use std::collections::{HashMap, HashSet};
use std::ffi::c_void;
use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc, Condvar, Mutex,
};
use std::thread::{self, JoinHandle};
use std::time::Duration;

pub const QOS_CLASS_USER_INTERACTIVE: u32 = 0x21;
pub const QOS_CLASS_UTILITY: u32 = 0x11;
pub const QOS_CLASS_BACKGROUND: u32 = 0x09;

/// Effective steady-state sampling cadence derived from user interval, app focus, and LPM.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct SamplerCadence {
    pub effective_interval_ms: u64,
    pub qos_class: u32,
    pub leeway_ns: u64,
}

/// Computes effective sampling interval, pthread QoS class, and GCD timer coalescing leeway.
///
/// - Focused & normal power: user interval, `QOS_CLASS_UTILITY` (E-cores), 10% leeway (15–500 ms).
/// - Unfocused (`!app_active`) or Low Power Mode: interval clamped to `>= 2000 ms`,
///   `QOS_CLASS_BACKGROUND` (deep E-core throttling), 25% leeway (capped at 500 ms).
pub fn compute_sampler_cadence(
    interval: UpdateInterval,
    app_active: bool,
    low_power_mode: bool,
) -> SamplerCadence {
    let throttled = !app_active || low_power_mode;
    let base_ms = interval.millis();
    let effective_interval_ms = if throttled { base_ms.max(2000) } else { base_ms };
    let qos_class = if throttled {
        QOS_CLASS_BACKGROUND
    } else {
        QOS_CLASS_UTILITY
    };
    let dur_ns = effective_interval_ms.saturating_mul(1_000_000);
    let raw_leeway = if throttled {
        dur_ns / 4
    } else {
        dur_ns / 10
    };
    let leeway_ns = raw_leeway.clamp(15_000_000, 500_000_000);
    SamplerCadence {
        effective_interval_ms,
        qos_class,
        leeway_ns,
    }
}

unsafe extern "C" {
    static _dispatch_main_q: c_void;
    static _dispatch_source_type_timer: c_void;
    fn dispatch_async_f(queue: *const c_void, context: *mut c_void, work: extern "C" fn(*mut c_void));
    fn dispatch_get_global_queue(identifier: libc::c_long, flags: libc::c_ulong) -> *mut c_void;
    fn dispatch_source_create(
        type_: *const c_void,
        handle: usize,
        mask: usize,
        queue: *mut c_void,
    ) -> *mut c_void;
    fn dispatch_source_set_timer(
        source: *mut c_void,
        start: u64,
        interval: u64,
        leeway: u64,
    );
    fn dispatch_source_set_event_handler_f(
        source: *mut c_void,
        handler: extern "C" fn(*mut c_void),
    );
    fn dispatch_source_set_cancel_handler_f(
        source: *mut c_void,
        handler: extern "C" fn(*mut c_void),
    );
    fn dispatch_set_context(object: *mut c_void, context: *mut c_void);
    fn dispatch_resume(object: *mut c_void);
    fn dispatch_source_cancel(source: *mut c_void);
    fn dispatch_release(object: *mut c_void);
    fn dispatch_time(when: u64, delta: i64) -> u64;
    fn pthread_set_qos_class_self_np(qos_class: u32, relative_priority: libc::c_int) -> libc::c_int;
}

const DISPATCH_TIME_NOW: u64 = 0;

/// Kernel-coalesced one-shot GCD timer with leeway that wakes `ctrl` condvar so XNU
/// aligns idle sampler wakeups with other OS timers for deeper SoC package idle.
/// Context lifetime is strictly tied to `dispatch_source_set_cancel_handler_f` so an
/// in-flight callback can never race with `Drop`.
struct CoalescedTimer {
    source: *mut c_void,
}

impl CoalescedTimer {
    fn new(ctrl: Arc<(Mutex<ControlState>, Condvar)>) -> Self {
        extern "C" fn on_timer_fire(ctx: *mut c_void) {
            if ctx.is_null() {
                return;
            }
            let pair = unsafe { &*(ctx as *const (Mutex<ControlState>, Condvar)) };
            if let Ok(mut g) = pair.0.lock() {
                g.timer_fired = true;
            }
            pair.1.notify_one();
        }
        extern "C" fn on_timer_cancel(ctx: *mut c_void) {
            if !ctx.is_null() {
                unsafe {
                    drop(Arc::from_raw(ctx as *const (Mutex<ControlState>, Condvar)));
                }
            }
        }

        // Dispatch timer callback on the global UTILITY queue (E-core aligned).
        let queue = unsafe { dispatch_get_global_queue(QOS_CLASS_UTILITY as libc::c_long, 0) };
        let source = unsafe {
            dispatch_source_create(
                &_dispatch_source_type_timer as *const c_void,
                0,
                0,
                queue,
            )
        };
        let raw_ptr = Arc::into_raw(ctrl) as *mut c_void;
        unsafe {
            dispatch_set_context(source, raw_ptr);
            dispatch_source_set_event_handler_f(source, on_timer_fire);
            dispatch_source_set_cancel_handler_f(source, on_timer_cancel);
            // Start disarmed (far future) until `arm()` is called.
            dispatch_source_set_timer(source, u64::MAX, u64::MAX, 0);
            dispatch_resume(source);
        }
        Self { source }
    }

    fn arm(&self, dur: Duration, leeway_ns: u64) {
        let ns = dur.as_nanos().min(i64::MAX as u128) as i64;
        let when = unsafe { dispatch_time(DISPATCH_TIME_NOW, ns) };
        unsafe {
            dispatch_source_set_timer(self.source, when, u64::MAX, leeway_ns);
        }
    }

    fn disarm(&self) {
        unsafe {
            dispatch_source_set_timer(self.source, u64::MAX, u64::MAX, 0);
        }
    }
}

impl Drop for CoalescedTimer {
    fn drop(&mut self) {
        unsafe {
            dispatch_source_cancel(self.source);
            dispatch_release(self.source);
        }
    }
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
    app_active: bool,
    low_power_mode: bool,
    timer_fired: bool,
    mask: SampleMask,
    refresh_seq: u64,
    clear_cpu_history: bool,
    enable_netstats: bool,
    hold_exited_spikes: bool,
    policy_hint: Option<TablePolicyHint>,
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
        Self::start_prewarm_with_hint(initial_interval, initial_mask, None)
    }

    /// Starts pre-warming with an initial `TablePolicyHint` so Frame 1 arrives pre-sorted.
    pub fn start_prewarm_with_hint(
        initial_interval: UpdateInterval,
        initial_mask: SampleMask,
        initial_hint: Option<TablePolicyHint>,
    ) -> Self {
        let ctrl = Arc::new((
            Mutex::new(ControlState {
                interval: initial_interval,
                paused: false,
                occluded_sleep: false,
                app_active: true,
                low_power_mode: false,
                timer_fired: false,
                mask: initial_mask,
                refresh_seq: 0,
                clear_cpu_history: false,
                enable_netstats: initial_mask.need_network,
                hold_exited_spikes: false,
                policy_hint: initial_hint,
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
                // Keep initial startup burst at USER_INTERACTIVE (P-cores) for fastest Frame 1!
                unsafe {
                    pthread_set_qos_class_self_np(QOS_CLASS_USER_INTERACTIVE, 0);
                }

                let mut collector = TelemetryCollector::new();
                if initial_mask.need_network {
                    collector.enable_per_proc_network();
                }
                let (w_pids, a_names, mask, init_hint) = {
                    let g = ctrl_bg.0.lock().unwrap();
                    (
                        g.windowed_pids.clone(),
                        g.app_names.clone(),
                        g.mask,
                        g.policy_hint.clone(),
                    )
                };
                let mut s0 = collector.sample_with_mask(&w_pids, &a_names, mask);
                if let Some(ref h) = init_hint {
                    s0.precomputed_flat = precompute_flat_order(s0.process_rows(), s0.my_uid, h);
                }
                publish(&latest_bg, &cb_bg, &wakeup_bg, Arc::new(s0));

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
                let (shutdown, w_pids, a_names, mask, do_net, interval, app_active, lpm, burst_hint) = {
                    let g = ctrl_bg.0.lock().unwrap();
                    (
                        g.shutdown,
                        g.windowed_pids.clone(),
                        g.app_names.clone(),
                        g.mask,
                        g.enable_netstats,
                        g.interval,
                        g.app_active,
                        g.low_power_mode,
                        g.policy_hint.clone(),
                    )
                };
                if shutdown {
                    return;
                }
                if do_net {
                    collector.enable_per_proc_network();
                }
                let mut s1 = collector.sample_with_mask(&w_pids, &a_names, mask);
                if mask.need_processes
                    && let Some(ref h) = burst_hint
                {
                    s1.precomputed_flat =
                        precompute_flat_order(s1.process_rows(), s1.my_uid, h);
                }
                publish(&latest_bg, &cb_bg, &wakeup_bg, Arc::new(s1));

                // Drop steady-state sampling to Apple Silicon E-cores (UTILITY / BACKGROUND)!
                let mut cur_qos = compute_sampler_cadence(interval, app_active, lpm).qos_class;
                unsafe {
                    pthread_set_qos_class_self_np(cur_qos, 0);
                }

                // Coalesced GCD timer keeps SoC in deep package idle between ticks.
                let timer = CoalescedTimer::new(Arc::clone(&ctrl_bg));

                let mut last_seq = 0u64;
                loop {
                    let (paused, do_clear, do_net, do_spikes, hint, mask, w_pids, a_names, want_qos) = {
                        let (lock, cvar) = &*ctrl_bg;
                        let mut g = lock.lock().unwrap();
                        if g.shutdown {
                            break;
                        }
                        while g.occluded_sleep && !g.shutdown && g.refresh_seq == last_seq {
                            timer.disarm();
                            g = cvar.wait(g).unwrap();
                        }
                        if g.shutdown {
                            break;
                        }
                        if g.refresh_seq == last_seq {
                            g.timer_fired = false;
                            let target_interval = g.interval;
                            let target_active = g.app_active;
                            let target_lpm = g.low_power_mode;
                            let cadence =
                                compute_sampler_cadence(target_interval, target_active, target_lpm);
                            timer.arm(
                                Duration::from_millis(cadence.effective_interval_ms),
                                cadence.leeway_ns,
                            );
                            while !g.shutdown
                                && !g.timer_fired
                                && g.refresh_seq == last_seq
                                && !g.occluded_sleep
                                && g.interval == target_interval
                                && g.app_active == target_active
                                && g.low_power_mode == target_lpm
                            {
                                g = cvar.wait(g).unwrap();
                            }
                            timer.disarm();
                            if g.shutdown {
                                break;
                            }
                            if g.occluded_sleep && g.refresh_seq == last_seq {
                                continue;
                            }
                            if (g.interval != target_interval
                                || g.app_active != target_active
                                || g.low_power_mode != target_lpm)
                                && !g.timer_fired
                                && g.refresh_seq == last_seq
                            {
                                continue;
                            }
                        }
                        let seq_changed = g.refresh_seq != last_seq;
                        last_seq = g.refresh_seq;
                        let clear = std::mem::take(&mut g.clear_cpu_history);
                        let net = g.enable_netstats;
                        let spikes = g.hold_exited_spikes;
                        let hint = g.policy_hint.clone();
                        let paused = g.paused && !seq_changed;
                        let cadence =
                            compute_sampler_cadence(g.interval, g.app_active, g.low_power_mode);
                        (
                            paused,
                            clear,
                            net,
                            spikes,
                            hint,
                            g.mask,
                            g.windowed_pids.clone(),
                            g.app_names.clone(),
                            cadence.qos_class,
                        )
                    };
                    if want_qos != cur_qos {
                        cur_qos = want_qos;
                        unsafe {
                            pthread_set_qos_class_self_np(cur_qos, 0);
                        }
                    }
                    if do_clear {
                        collector.clear_cpu_history();
                    }
                    if do_net {
                        collector.enable_per_proc_network();
                    }
                    collector.set_hold_exited_spikes(do_spikes);
                    if paused {
                        continue;
                    }
                    let mut snap = collector.sample_with_mask(&w_pids, &a_names, mask);
                    // Offload flat table filter & sort onto Apple Silicon E-core thread!
                    if mask.need_processes
                        && let Some(ref h) = hint
                    {
                        snap.precomputed_flat =
                            precompute_flat_order(snap.process_rows(), snap.my_uid, h);
                    }
                    publish(&latest_bg, &cb_bg, &wakeup_bg, Arc::new(snap));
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

    pub fn set_low_power_mode(&self, enabled: bool) {
        let (lock, cvar) = &*self.ctrl;
        if let Ok(mut g) = lock.lock() {
            if g.low_power_mode != enabled {
                g.low_power_mode = enabled;
                cvar.notify_one();
            }
        }
    }

    pub fn set_app_active(&self, active: bool) {
        let (lock, cvar) = &*self.ctrl;
        if let Ok(mut g) = lock.lock()
            && g.app_active != active
        {
            g.app_active = active;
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

    pub fn set_policy_hint(&self, hint: TablePolicyHint) {
        let (lock, _) = &*self.ctrl;
        if let Ok(mut g) = lock.lock() {
            g.policy_hint = Some(hint);
        }
    }

    pub fn set_hold_exited_spikes(&self, enabled: bool) {
        let (lock, cvar) = &*self.ctrl;
        if let Ok(mut g) = lock.lock() {
            if g.hold_exited_spikes != enabled {
                g.hold_exited_spikes = enabled;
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

#[cfg(test)]
mod tests {
    use super::{
        compute_sampler_cadence, SamplerCadence, QOS_CLASS_BACKGROUND, QOS_CLASS_UTILITY,
    };
    use crate::model::UpdateInterval;

    #[test]
    fn focused_normal_power_uses_user_interval_utility_qos_and_10pct_leeway() {
        assert_eq!(
            compute_sampler_cadence(UpdateInterval::UltraFast, true, false),
            SamplerCadence {
                effective_interval_ms: 500,
                qos_class: QOS_CLASS_UTILITY,
                leeway_ns: 50_000_000,
            }
        );
        assert_eq!(
            compute_sampler_cadence(UpdateInterval::VeryOften, true, false),
            SamplerCadence {
                effective_interval_ms: 1000,
                qos_class: QOS_CLASS_UTILITY,
                leeway_ns: 100_000_000,
            }
        );
        assert_eq!(
            compute_sampler_cadence(UpdateInterval::Often, true, false),
            SamplerCadence {
                effective_interval_ms: 2000,
                qos_class: QOS_CLASS_UTILITY,
                leeway_ns: 200_000_000,
            }
        );
        assert_eq!(
            compute_sampler_cadence(UpdateInterval::Normally, true, false),
            SamplerCadence {
                effective_interval_ms: 5000,
                qos_class: QOS_CLASS_UTILITY,
                leeway_ns: 500_000_000,
            }
        );
    }

    #[test]
    fn unfocused_clamps_interval_drops_to_background_qos_and_raises_leeway() {
        for iv in [
            UpdateInterval::UltraFast,
            UpdateInterval::VeryOften,
            UpdateInterval::Often,
        ] {
            assert_eq!(
                compute_sampler_cadence(iv, false, false),
                SamplerCadence {
                    effective_interval_ms: 2000,
                    qos_class: QOS_CLASS_BACKGROUND,
                    leeway_ns: 500_000_000, // 25% of 2000ms = 500ms
                }
            );
        }
        // 5000ms stays 5000ms, 25% (1250ms) capped at 500ms
        assert_eq!(
            compute_sampler_cadence(UpdateInterval::Normally, false, false),
            SamplerCadence {
                effective_interval_ms: 5000,
                qos_class: QOS_CLASS_BACKGROUND,
                leeway_ns: 500_000_000,
            }
        );
    }

    #[test]
    fn low_power_mode_throttles_even_when_focused() {
        assert_eq!(
            compute_sampler_cadence(UpdateInterval::UltraFast, true, true),
            SamplerCadence {
                effective_interval_ms: 2000,
                qos_class: QOS_CLASS_BACKGROUND,
                leeway_ns: 500_000_000,
            }
        );
        assert_eq!(
            compute_sampler_cadence(UpdateInterval::Normally, true, true),
            SamplerCadence {
                effective_interval_ms: 5000,
                qos_class: QOS_CLASS_BACKGROUND,
                leeway_ns: 500_000_000,
            }
        );
        // Both unfocused and LPM
        assert_eq!(
            compute_sampler_cadence(UpdateInterval::VeryOften, false, true),
            SamplerCadence {
                effective_interval_ms: 2000,
                qos_class: QOS_CLASS_BACKGROUND,
                leeway_ns: 500_000_000,
            }
        );
    }
}
