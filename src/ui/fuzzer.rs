//! Real in-process AppKit UI Interaction Fuzzer + 2-second Hang Watchdog.
//!
//! Instantiates a genuine `NSApplication` (ActivationPolicy::Prohibited — off-screen,
//! zero focus stealing), `AppController`, `NSWindow`, `NSOutlineView`, `ProcessNameCell`,
//! `BottomFooterView`, `NSMenu`, `InspectorWindow`, and `AuxiliaryMonitors`, then drives:
//!   1. Phase 1: Exhaustive deterministic matrix covering EVERY tab transition (all 25
//!      pairs via segmented control, Next/Prev, and Window menu), EVERY column toggle &
//!      header sort, ALL 11 filter modes, search queries, pause/deltas, context menus,
//!      dynamic `menuNeedsUpdate:`, `applicationDockMenu:`, `ProcessNameCell` `[cell copy]`
//!      stress, inspectors, floating monitors, footer popups, resizes, occlusion/hide
//!      cycles, and forced CoreGraphics `displayIfNeeded()`.
//!   2. Phase 2: Seeded randomized interaction fuzzing interleaving all UI actions with
//!      adversarial synthetic snapshots (0 rows, 1 row, 600 rows, deep trees, cycles,
//!      NaN/Inf metrics, rapid PID churn) while asserting strict invariants on every step.

use crate::model::*;
use crate::sys::{SampleMask, TelemetryCollector};
use crate::tcb::identity::ProcKey;
use crate::tcb::math::{ComputedMemoryStats, MemoryPressureLevel};
use crate::tcb::view_state::ProcLifecycle;
use crate::ui::controller::AppController;
use crate::ui::prefs::Prefs;
use crate::ui::process_table::ProcessNameCell;
use objc2::rc::{autoreleasepool, Retained};
use objc2::runtime::AnyObject;
use objc2::{msg_send, sel, AnyThread, DeclaredClass};
use objc2_app_kit::{
    NSApplication, NSApplicationActivationPolicy, NSImage, NSMenu, NSMenuItem, NSPopUpButton,
};
use objc2_core_foundation::{CGPoint, CGRect, CGSize};
use objc2_foundation::{MainThreadMarker, NSMutableIndexSet, NSString};
use std::collections::{HashMap, HashSet};
use std::sync::{
    atomic::{AtomicBool, AtomicU64, Ordering},
    Arc, Mutex,
};
use std::thread;
use std::time::{Duration, Instant};

struct XorShift64(u64);
impl XorShift64 {
    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }
    fn range(&mut self, n: usize) -> usize {
        (self.next() as usize) % n.max(1)
    }
}

struct Watchdog {
    heartbeat: Arc<AtomicU64>,
    current_op: Arc<Mutex<String>>,
    stop: Arc<AtomicBool>,
    handle: Option<thread::JoinHandle<()>>,
}

impl Watchdog {
    fn start(timeout_ms: u64) -> Self {
        let heartbeat = Arc::new(AtomicU64::new(0));
        let current_op = Arc::new(Mutex::new(String::from("startup")));
        let stop = Arc::new(AtomicBool::new(false));

        let hb = Arc::clone(&heartbeat);
        let op = Arc::clone(&current_op);
        let st = Arc::clone(&stop);

        let handle = thread::Builder::new()
            .name("ui-fuzz-watchdog".into())
            .spawn(move || {
                let mut last_hb = hb.load(Ordering::Relaxed);
                let mut last_progress = Instant::now();
                while !st.load(Ordering::Relaxed) {
                    thread::sleep(Duration::from_millis(200));
                    let now_hb = hb.load(Ordering::Relaxed);
                    if now_hb != last_hb {
                        last_hb = now_hb;
                        last_progress = Instant::now();
                    } else if last_progress.elapsed() >= Duration::from_millis(timeout_ms) {
                        let desc = op.lock().map(|g| g.clone()).unwrap_or_default();
                        eprintln!(
                            "\n[UI-FUZZ WATCHDOG] HANG DETECTED (> {timeout_ms} ms with no progress) at step #{last_hb}: {desc}"
                        );
                        std::process::exit(124);
                    }
                }
            })
            .expect("spawn watchdog");

        Self {
            heartbeat,
            current_op,
            stop,
            handle: Some(handle),
        }
    }

    fn tick(&self, op: impl Into<String>) {
        if let Ok(mut g) = self.current_op.lock() {
            *g = op.into();
        }
        self.heartbeat.fetch_add(1, Ordering::Relaxed);
    }
}

impl Drop for Watchdog {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

fn make_synthetic_snapshot(
    rng: &mut XorShift64,
    count: usize,
    seed_offset: u64,
    with_cycles_and_nans: bool,
) -> Arc<SystemSnapshot> {
    let my_uid = unsafe { libc::getuid() };
    let mut processes = Vec::with_capacity(count);
    for i in 0..count {
        let pid = (100 + i + (seed_offset as usize % 17)) as i32;
        let ppid = if i == 0 {
            1
        } else if with_cycles_and_nans && i < 4 {
            // Intentional closed cycle 101 -> 102 -> 103 -> 101
            (100 + ((i % 3) + 1) + (seed_offset as usize % 17)) as i32
        } else {
            (100 + (i / 3) + (seed_offset as usize % 17)) as i32
        };
        let uid = match i % 4 {
            0 => my_uid,
            1 => 0,
            2 => 502,
            _ => my_uid,
        };
        let key = ProcKey::Mach {
            pid,
            start_abstime: 10_000 + pid as u64,
            exe_uuid: [pid as u8; 16],
        };
        let cpu_pct = if with_cycles_and_nans && i == 1 {
            Some(f64::NAN)
        } else if with_cycles_and_nans && i == 2 {
            Some(f64::INFINITY)
        } else {
            Some((rng.range(4000) as f64) / 10.0)
        };
        let is_app = i % 7 == 0;
        let exe_path = if is_app {
            Some(Arc::<str>::from(
                "/System/Applications/Utilities/Activity Monitor.app/Contents/MacOS/Activity Monitor",
            ))
        } else {
            Some(Arc::<str>::from("/usr/libexec/fuzz-helper"))
        };
        processes.push(ProcessRow {
            key,
            pid,
            ppid,
            pgid: pid,
            uid,
            start_sec: 1_700_000_000,
            start_abstime: Some(10_000 + pid as u64),
            user: Arc::from(if uid == 0 { "root" } else { "alex" }),
            name: Arc::from(format!("proc_{i}_{}", rng.range(20))),
            exe_path,
            kind: if i % 5 == 0 {
                ProcessKind::Intel
            } else {
                ProcessKind::Apple
            },
            is_windowed: is_app,
            is_privileged_restricted: uid == 0 && i % 2 == 0,
            lifecycle: ProcLifecycle::Alive,
            cpu_pct,
            pcore_cpu_pct: Some((rng.range(1000) as f64) / 10.0),
            ecore_cpu_pct: Some((rng.range(200) as f64) / 10.0),
            ipc: Some(2.4),
            qos_tier: Some(["UI", "Initiated", "Default", "Utility", "Bg", "Legacy"][i % 6]),
            runnable_wait_pct: Some((rng.range(50) as f64) / 10.0),
            cpu_time_ns: Some(rng.next() % 10_000_000_000_000),
            threads: Some((1 + rng.range(64)) as u32),
            open_files: Some((8 + rng.range(512)) as u32),
            idle_wakeups_per_sec: Some((rng.range(500) as f64) / 2.0),
            faults: Some(rng.next() % 100_000),
            pageins: Some(rng.next() % 10_000),
            context_switches: Some(rng.next() % 1_000_000),
            syscalls_mach: Some(rng.next() % 100_000),
            syscalls_unix: Some(rng.next() % 100_000),
            messages_sent: Some(rng.next() % 10_000),
            messages_rcvd: Some(rng.next() % 10_000),
            phys_footprint: Some((1 + rng.range(1024)) as u64 * 1024 * 1024),
            resident_size: Some((1 + rng.range(512)) as u64 * 1024 * 1024),
            virtual_size: Some(4 * 1024 * 1024 * 1024),
            wired_size: Some(1024 * 1024),
            peak_footprint: Some(1024 * 1024 * 1024),
            neural_footprint: Some(0),
            gpu_pct: if i % 6 == 0 {
                Some((rng.range(1000) as f64) / 10.0)
            } else {
                None
            },
            gpu_time_ns: if i % 6 == 0 {
                Some(rng.next() % 1_000_000_000)
            } else {
                None
            },
            energy_impact: Some((rng.range(500) as f64) / 10.0),
            energy_mw: Some((rng.range(3000) as f64) / 10.0),
            pcore_energy_mw: Some((rng.range(2000) as f64) / 10.0),
            energy_score: Some((rng.range(200) as f64) / 10.0),
            app_nap: None,
            preventing_sleep: i % 9 == 0,
            assertion_count: if i % 9 == 0 { 2 } else { 0 },
            disk_bytes_read: Some(rng.next() % 10_000_000_000),
            disk_bytes_written: Some(rng.next() % 10_000_000_000),
            disk_read_rate: Some((rng.range(50_000_000)) as f64),
            disk_write_rate: Some((rng.range(50_000_000)) as f64),
            logical_writes: Some(rng.next() % 20_000_000_000),
            net_sent_bytes: Some(rng.next() % 1_000_000_000),
            net_rcvd_bytes: Some(rng.next() % 1_000_000_000),
            net_sent_packets: Some(rng.next() % 1_000_000),
            net_rcvd_packets: Some(rng.next() % 1_000_000),
            net_upload_rate: Some((rng.range(10_000_000)) as f64),
            net_download_rate: Some((rng.range(10_000_000)) as f64),
        });
    }

    let cores = 12;
    let per_core: Vec<CoreLoadSample> = (0..cores)
        .map(|_| CoreLoadSample {
            system_pct: (rng.range(300) as f32) / 10.0,
            user_pct: (rng.range(500) as f32) / 10.0,
        })
        .collect();
    let hist_cpu = vec![
        CoreLoadSample {
            system_pct: 8.5,
            user_pct: 22.3,
        };
        16
    ];
    let hist_per_core = vec![hist_cpu.clone(); cores];
    let hist_mem = vec![
        PressurePoint {
            ratio_pct: 42.0,
            level: 0,
        };
        16
    ];
    let hist_dual = vec![DualPoint { a: 120.0, b: 80.0 }; 16];
    let hist_gpu = vec![
        GpuPoint {
            device: 15.0,
            renderer: 10.0,
            tiler: 5.0,
        };
        16
    ];

    Arc::new(SystemSnapshot {
        sample_duration_us: 2100,
        my_uid,
        is_elevated: false,
        topology: CpuTopology {
            total_cores: cores,
            perf_cores: 8,
            eff_cores: 4,
            perf_name: "Performance".into(),
            eff_name: "Efficiency".into(),
        },
        cpu: SystemCpuStats {
            system_pct: 8.5,
            user_pct: 22.3,
            idle_pct: 69.2,
            per_core,
            total_threads: Some((count * 5) as u64),
            threads_partial: false,
            total_processes: Some(count),
        },
        memory: ComputedMemoryStats {
            total_memory: 48 * 1024 * 1024 * 1024,
            memory_used: 28 * 1024 * 1024 * 1024,
            app_memory: 14 * 1024 * 1024 * 1024,
            wired_memory: 10 * 1024 * 1024 * 1024,
            compressed_memory: 4 * 1024 * 1024 * 1024,
            cached_files: 12 * 1024 * 1024 * 1024,
            swap_used: 1024 * 1024 * 1024,
            swap_total: 2 * 1024 * 1024 * 1024,
            pressure_level: MemoryPressureLevel::Normal,
            accounting_inconsistent: false,
        },
        memory_pressure_ratio_pct: 42.0,
        disk: SystemDiskStats {
            reads_in_ops: 1_000_000 + seed_offset,
            writes_out_ops: 500_000 + seed_offset,
            reads_per_sec: 42.0,
            writes_per_sec: 19.0,
            data_read_bytes: 50_000_000_000,
            data_written_bytes: 25_000_000_000,
            read_bytes_per_sec: 1_200_000.0,
            write_bytes_per_sec: 800_000.0,
        },
        network: SystemNetworkStats {
            packets_in: 100_000 + seed_offset,
            packets_out: 80_000 + seed_offset,
            packets_in_per_sec: 15.0,
            packets_out_per_sec: 12.0,
            data_received_bytes: 1_000_000_000,
            data_sent_bytes: 500_000_000,
            download_bytes_per_sec: 250_000.0,
            upload_bytes_per_sec: 90_000.0,
            per_proc_available: true,
        },
        energy: SystemEnergyStats {
            has_battery: true,
            battery_pct: 88.0,
            on_ac_power: true,
            is_charging: false,
            is_charged: true,
            time_remaining_mins: None,
            time_on_current_source_secs: 7200,
            total_energy_impact: 14.5,
        },
        gpu: SystemGpuStats {
            available: true,
            model_name: "Apple M4 Pro".into(),
            device_util_pct: 15.0,
            renderer_util_pct: 10.0,
            tiler_util_pct: 5.0,
            in_use_memory_bytes: 512 * 1024 * 1024,
            alloc_memory_bytes: 1024 * 1024 * 1024,
        },
        soc: if with_cycles_and_nans {
            Some(AppleSiliconStats {
                cpu_watts: f64::NAN,
                gpu_watts: f64::INFINITY,
                ane_watts: -1.0,
                dram_watts: 0.0,
                total_watts: f64::INFINITY,
                system_watts: Some(f32::NAN),
                ecore_mhz: Some(0),
                ecore_max_mhz: Some(0),
                pcore_mhz: None,
                pcore_max_mhz: None,
                gpu_mhz: Some(99999),
                gpu_max_mhz: Some(1578),
                soc_die_temp_c: Some(f32::NAN),
                soc_peak_temp_c: Some(f32::INFINITY),
                ssd_temp_c: Some(f32::NEG_INFINITY),
                battery_temp_c: Some(f32::NAN),
                gpu_working_set_bytes: 0,
                mem_bw_total_gbps: Some(f32::INFINITY),
                mem_bw_cpu_gbps: Some(f32::NAN),
                mem_bw_gpu_gbps: Some(-5.0),
                mem_bw_ane_gbps: Some(f32::NAN),
                mem_bw_media_gbps: Some(f32::INFINITY),
                display_hz: Some(f32::NAN),
                display_nits: Some(f32::INFINITY),
                fan_rpm: [Some(0), None],
                fan_max_rpm: [Some(0), None],
                gpu_throttle_events: 12,
            })
        } else {
            Some(AppleSiliconStats {
                cpu_watts: 3.4,
                gpu_watts: 1.1,
                ane_watts: 0.2,
                dram_watts: 0.6,
                total_watts: 5.3,
                system_watts: Some(18.4),
                ecore_mhz: Some(1896),
                ecore_max_mhz: Some(2592),
                pcore_mhz: Some(3840),
                pcore_max_mhz: Some(4512),
                gpu_mhz: Some(720),
                gpu_max_mhz: Some(1578),
                soc_die_temp_c: Some(54.2),
                soc_peak_temp_c: Some(59.8),
                ssd_temp_c: Some(41.5),
                battery_temp_c: Some(33.2),
                gpu_working_set_bytes: 40 * 1024 * 1024 * 1024,
                mem_bw_total_gbps: Some(32.5),
                mem_bw_cpu_gbps: Some(24.1),
                mem_bw_gpu_gbps: Some(6.8),
                mem_bw_ane_gbps: Some(1.4),
                mem_bw_media_gbps: Some(0.9),
                display_hz: Some(120.0),
                display_nits: Some(380.0),
                fan_rpm: [Some(2100), Some(2250)],
                fan_max_rpm: [Some(7826), Some(7826)],
                gpu_throttle_events: 0,
            })
        },
        processes: ProcessObservation::Fresh(Arc::new(ProcessSnapshot::from_rows(
            processes,
            (count * 5) as u64,
            false,
            14.5,
        ))),
        precomputed_flat: None,
        history: HistorySnapshot {
            cpu_total: hist_cpu,
            cpu_per_core: hist_per_core,
            memory_pressure: hist_mem,
            energy_impact: vec![12.0; 16],
            battery_pct: vec![88.0; 16],
            disk_io: hist_dual.clone(),
            disk_data: hist_dual.clone(),
            net_packets: hist_dual.clone(),
            net_data: hist_dual,
            gpu: hist_gpu,
            soc_watts: vec![5.3; 16],
            mem_bw_gbps: vec![32.5; 16],
        },
    })
}

fn force_render_window(ctrl: &AppController, w: f64, h: f64) {
    if let Some(win) = ctrl.fuzz_window() {
        win.setFrame_display(
            CGRect::new(CGPoint::new(-4000.0, -4000.0), CGSize::new(w, h)),
            false,
        );
        if let Some(cv) = win.contentView() {
            cv.setNeedsDisplay(true);
            cv.displayIfNeeded();
        }
    }
}

fn stress_process_name_cell_copy(mtm: MainThreadMarker) {
    autoreleasepool(|_| {
        let cell = ProcessNameCell::new(mtm);
        let img = NSImage::initWithSize(NSImage::alloc(), CGSize::new(16.0, 16.0));
        cell.set_row_icon(Some(&img));

        let canvas = NSImage::initWithSize(NSImage::alloc(), CGSize::new(240.0, 24.0));
        let dummy_view = objc2_app_kit::NSView::initWithFrame(
            mtm.alloc(),
            CGRect::new(CGPoint::ZERO, CGSize::new(240.0, 24.0)),
        );
        #[allow(deprecated)]
        canvas.lockFocus();
        for i in 0..500 {
            let copied: Retained<ProcessNameCell> = unsafe { msg_send![&*cell, copy] };
            if i % 2 == 0 {
                copied.set_row_icon(Some(&img));
            } else {
                copied.set_row_icon(None);
            }
            let frame = CGRect::new(CGPoint::ZERO, CGSize::new(240.0, 21.0));
            unsafe {
                let _: () = msg_send![&*copied, drawInteriorWithFrame: frame, inView: &*dummy_view];
            }
            drop(copied);
        }
        #[allow(deprecated)]
        canvas.unlockFocus();
        cell.set_row_icon(None);
    });
}

fn walk_menus_needs_update(menu: &NSMenu) {
    if let Some(del) = menu.delegate() {
        unsafe {
            let _: () = msg_send![&*del, menuNeedsUpdate: menu];
        }
    }
    let count = menu.numberOfItems();
    for i in 0..count {
        if let Some(mi) = menu.itemAtIndex(i) {
            if let Some(sub) = mi.submenu() {
                walk_menus_needs_update(&sub);
            }
        }
    }
}

pub fn run_ui_fuzz_suite(random_iters: usize, seed: u64) {
    let start = Instant::now();
    Prefs::set_persist_enabled(false);

    let mtm = MainThreadMarker::new().expect("UI fuzzer must run on the main thread");
    let app = NSApplication::sharedApplication(mtm);
    app.setActivationPolicy(NSApplicationActivationPolicy::Prohibited);

    // Allow initial WindowServer/LaunchServices bootstrap before enforcing strict 2s/step watchdog.
    let ctrl = AppController::new_for_fuzz(mtm, false);
    let wd = Watchdog::start(2_000);
    let mut rng = XorShift64(seed);
    let ctrl_obj: &AnyObject = ctrl.as_ref();

    // Feed an initial real live telemetry snapshot so real macOS process data is exercised too!
    wd.tick("initial live telemetry snapshot");
    {
        let mut col = TelemetryCollector::new();
        let empty_p = HashSet::new();
        let empty_n = HashMap::new();
        let live_snap = Arc::new(col.sample_with_mask(&empty_p, &empty_n, SampleMask::cpu_minimal()));
        ctrl.fuzz_apply_snapshot(mtm, live_snap);
    }
    ctrl.fuzz_verify_invariants("after initial live snapshot");

    // -----------------------------------------------------------------------
    // PHASE 1: EXHAUSTIVE DETERMINISTIC INTERACTION MATRIX
    // -----------------------------------------------------------------------

    // 1A. ProcessNameCell [cell copy] + drawInteriorWithFrame stress (tests Bug #2!)
    wd.tick("phase1: ProcessNameCell [copy] x500 stress");
    stress_process_name_cell_copy(mtm);

    // 1B. All 25 directed tab transitions via SegmentedControl, Next/Prev, AND Window Menu (4000..=4004)!
    for &from_tab in &TabKind::ALL {
        for &to_tab in &TabKind::ALL {
            wd.tick(format!("phase1: tab {from_tab:?} -> {to_tab:?} via segment"));
            if let Some(seg) = ctrl.fuzz_tab_control() {
                seg.setSelectedSegment(from_tab as isize);
                unsafe {
                    let _: () = msg_send![ctrl_obj, tabChanged: &*seg];
                }
                assert_eq!(ctrl.fuzz_active_tab(), from_tab);
                seg.setSelectedSegment(to_tab as isize);
                unsafe {
                    let _: () = msg_send![ctrl_obj, tabChanged: &*seg];
                }
                assert_eq!(ctrl.fuzz_active_tab(), to_tab);
            }
            ctrl.fuzz_verify_invariants(&format!("segment {from_tab:?}->{to_tab:?}"));

            // Verify Window menu tag 4000+idx (tests Bug #3!)
            wd.tick(format!("phase1: Window menu selectTabFromMenu {to_tab:?}"));
            let mi = unsafe {
                NSMenuItem::initWithTitle_action_keyEquivalent(
                    mtm.alloc(),
                    &NSString::from_str(to_tab.title()),
                    Some(sel!(selectTabFromMenu:)),
                    &NSString::from_str(""),
                )
            };
            mi.setTag(4000 + to_tab as isize);
            unsafe {
                let _: () = msg_send![ctrl_obj, selectTabFromMenu: &*mi];
            }
            assert_eq!(
                ctrl.fuzz_active_tab(),
                to_tab,
                "Window menu tag 4000+{} failed to switch to {to_tab:?}!",
                to_tab as isize
            );
            ctrl.fuzz_verify_invariants(&format!("window_menu {to_tab:?}"));
        }
    }

    // Next / Prev tab wrap-around
    for _ in 0..7 {
        wd.tick("phase1: nextTab");
        unsafe {
            let _: () = msg_send![ctrl_obj, nextTab: std::ptr::null::<AnyObject>()];
        }
        ctrl.fuzz_verify_invariants("nextTab");
    }
    for _ in 0..7 {
        wd.tick("phase1: prevTab");
        unsafe {
            let _: () = msg_send![ctrl_obj, prevTab: std::ptr::null::<AnyObject>()];
        }
        ctrl.fuzz_verify_invariants("prevTab");
    }

    // 1C. Toggle EVERY column + click EVERY column header (asc/desc) on EVERY tab + Reset Columns!
    for &tab in &TabKind::ALL {
        wd.tick(format!("phase1: columns & sort sweep on {tab:?}"));
        if let Some(seg) = ctrl.fuzz_tab_control() {
            seg.setSelectedSegment(tab as isize);
            unsafe {
                let _: () = msg_send![ctrl_obj, tabChanged: &*seg];
            }
        }
        for &col in tab.available_columns() {
            let mi = unsafe {
                NSMenuItem::initWithTitle_action_keyEquivalent(
                    mtm.alloc(),
                    &NSString::from_str(col.title()),
                    Some(sel!(toggleColumnFromMenu:)),
                    &NSString::from_str(""),
                )
            };
            unsafe { mi.setRepresentedObject(Some(&NSString::from_str(col.id()))) };
            unsafe {
                let _: () = msg_send![ctrl_obj, toggleColumnFromMenu: &*mi];
                let _: () = msg_send![ctrl_obj, toggleColumnFromMenu: &*mi];
            }
            ctrl.fuzz_verify_invariants(&format!("toggle col {col:?} on {tab:?}"));
        }
        // Click every active column header twice
        if let Some(t) = ctrl.fuzz_table() {
            let cols = t.outline.tableColumns();
            for i in 0..cols.count() {
                let tc = cols.objectAtIndex(i);
                let del: &AnyObject = t.delegate.as_ref();
                unsafe {
                    let _: () = msg_send![del, outlineView: &*t.outline, didClickTableColumn: &*tc];
                    let _: () = msg_send![del, outlineView: &*t.outline, didClickTableColumn: &*tc];
                }
            }
        }
        unsafe {
            let _: () = msg_send![ctrl_obj, menuResetColumns: std::ptr::null::<AnyObject>()];
        }
        force_render_window(&ctrl, 1040.0, 660.0);
        ctrl.fuzz_verify_invariants(&format!("after reset+render {tab:?}"));
    }

    // 1D. All 11 FilterModes (including hierarchical expand/collapse & SelectedProcesses with 0/1/multi rows)
    let syn_snap = make_synthetic_snapshot(&mut rng, 180, 1, true);
    ctrl.fuzz_apply_snapshot(mtm, syn_snap);
    for tag in 0..=10 {
        wd.tick(format!("phase1: filter tag={tag}"));
        if tag == 8 {
            // Test SelectedProcesses with empty selection, then 1 row, then 4 rows
            if let Some(t) = ctrl.fuzz_table() {
                unsafe { t.outline.deselectAll(None) };
            }
        }
        let mi = unsafe {
            NSMenuItem::initWithTitle_action_keyEquivalent(
                mtm.alloc(),
                &NSString::from_str("Filter"),
                Some(sel!(menuFilterMode:)),
                &NSString::from_str(""),
            )
        };
        mi.setTag(tag);
        unsafe {
            let _: () = msg_send![ctrl_obj, menuFilterMode: &*mi];
        }
        if tag == 1 {
            // Hierarchical: expand & collapse top items
            if let Some(t) = ctrl.fuzz_table() {
                let n = t.outline.numberOfRows().min(5);
                for r in 0..n {
                    if let Some(item) = t.outline.itemAtRow(r) {
                        unsafe {
                            t.outline.expandItem(Some(&item));
                            t.outline.collapseItem(Some(&item));
                        }
                    }
                }
            }
        }
        force_render_window(&ctrl, 960.0, 580.0);
        ctrl.fuzz_verify_invariants(&format!("filter tag={tag}"));
    }
    // Reset back to All Processes
    {
        let mi = unsafe {
            NSMenuItem::initWithTitle_action_keyEquivalent(
                mtm.alloc(),
                &NSString::from_str("All"),
                Some(sel!(menuFilterMode:)),
                &NSString::from_str(""),
            )
        };
        mi.setTag(0);
        unsafe {
            let _: () = msg_send![ctrl_obj, menuFilterMode: &*mi];
        }
    }

    // 1E. Search field edge cases (matches, 0 matches, unicode, clear) + tab switch while 0 rows!
    for q in ["proc_1", "zzzz_no_match_0_rows", "🚀🔥", ""] {
        wd.tick(format!("phase1: search '{q}'"));
        if let Some(sf) = ctrl.fuzz_search_field() {
            sf.setStringValue(&NSString::from_str(q));
            unsafe {
                let _: () = msg_send![ctrl_obj, controlTextDidChange: std::ptr::null::<AnyObject>()];
            }
        }
        // Switch tabs while search has 0 rows (tests visible_range overflow Bug #6!)
        unsafe {
            let _: () = msg_send![ctrl_obj, nextTab: std::ptr::null::<AnyObject>()];
        }
        force_render_window(&ctrl, 820.0, 480.0);
        ctrl.fuzz_verify_invariants(&format!("search '{q}'"));
    }

    // 1F. Pause + switch tabs + toggle deltas + unpause (tests Bug #5!)
    wd.tick("phase1: pause + tab switch + deltas + unpause");
    unsafe {
        let _: () = msg_send![ctrl_obj, menuTogglePause: std::ptr::null::<AnyObject>()];
        assert!(ctrl.fuzz_is_paused());
        let _: () = msg_send![ctrl_obj, nextTab: std::ptr::null::<AnyObject>()];
        let _: () = msg_send![ctrl_obj, menuToggleDeltas: std::ptr::null::<AnyObject>()];
    }
    ctrl.fuzz_apply_snapshot(mtm, make_synthetic_snapshot(&mut rng, 150, 2, false));
    force_render_window(&ctrl, 1040.0, 660.0);
    unsafe {
        let _: () = msg_send![ctrl_obj, menuToggleDeltas: std::ptr::null::<AnyObject>()];
        let _: () = msg_send![ctrl_obj, menuTogglePause: std::ptr::null::<AnyObject>()];
        assert!(!ctrl.fuzz_is_paused());
    }
    ctrl.fuzz_verify_invariants("after pause+deltas cycle");

    // 1G. Dynamic menus, Dock menu, context menu freeze + exiting process + selection removal
    wd.tick("phase1: dynamic menus + dock menu + frozen context menu + selection removal");
    if let Some(mm) = app.mainMenu() {
        walk_menus_needs_update(&mm);
    }
    let dock_m: Option<Retained<NSMenu>> = unsafe { msg_send![ctrl_obj, applicationDockMenu: &*app] };
    assert!(dock_m.is_some(), "applicationDockMenu: must return a menu");
    if let Some(t) = ctrl.fuzz_table() {
        // Test selection removal: select first 2 rows, feed empty snapshot -> BOTH native & stored empty!
        let pop_snap = make_synthetic_snapshot(&mut rng, 12, 42, false);
        ctrl.fuzz_apply_snapshot(mtm, pop_snap);
        let set = NSMutableIndexSet::indexSet();
        set.addIndex(0);
        set.addIndex(1);
        t.outline.selectRowIndexes_byExtendingSelection(&set, false);
        assert_eq!(t.outline.selectedRowIndexes().count(), 2);

        // Open context menu (acquires unified freeze via retained Arc<ProcessSnapshot>)
        // then feed empty snapshot -> frozen row MUST remain identifiable & display (Terminated)!
        if let Some(ctx_menu) = t.outline.menu() {
            let del: &AnyObject = t.delegate.as_ref();
            let first_key = t.outline_visible_keys()[0];
            unsafe {
                let _: () = msg_send![del, menuWillOpen: &*ctx_menu];
            }
            ctrl.fuzz_apply_snapshot(mtm, make_synthetic_snapshot(&mut rng, 0, 43, false));
            assert!(
                t.row_for_key(first_key).is_some(),
                "frozen context menu row must remain identifiable after process exits"
            );
            let disp = t
                .delegate
                .ivars()
                .state
                .borrow()
                .format_cell_for(first_key, ColumnId::ProcessName);
            assert!(
                disp.contains("(Terminated)"),
                "exited process under frozen menu must show (Terminated), got: {disp}"
            );
            unsafe {
                let _: () = msg_send![del, menuDidClose: &*ctx_menu];
            }
        }

        // Now unfrozen: applying empty snapshot MUST clear BOTH native & stored selection!
        ctrl.fuzz_apply_snapshot(mtm, make_synthetic_snapshot(&mut rng, 0, 44, false));
        assert_eq!(
            t.outline.selectedRowIndexes().count(),
            0,
            "native selection must be empty when all selected rows exit"
        );
        assert!(
            t.delegate.ivars().state.borrow().selected_keys.is_empty(),
            "stored selected_keys must be empty when all selected rows exit"
        );
    }

    // 1G-2. Native collapsed hierarchy (A -> B -> C): expanding A without new telemetry
    //       immediately exposes B as expandable; hidden child B -> C replacement reloads!
    wd.tick("phase1: native collapsed hierarchy & hidden-child replacement");
    {
        let mi = unsafe {
            NSMenuItem::initWithTitle_action_keyEquivalent(
                mtm.alloc(),
                &NSString::from_str("Hier"),
                Some(sel!(menuFilterMode:)),
                &NSString::from_str(""),
            )
        };
        mi.setTag(1);
        unsafe {
            let _: () = msg_send![ctrl_obj, menuFilterMode: &*mi];
        }
        let mk_chain_snap = |rng: &mut XorShift64, rows_vec: Vec<ProcessRow>| -> Arc<SystemSnapshot> {
            let mut base = (*make_synthetic_snapshot(rng, 0, 50, false)).clone();
            let n = rows_vec.len();
            base.processes = ProcessObservation::Fresh(Arc::new(ProcessSnapshot::from_rows(
                rows_vec,
                n as u64,
                false,
                1.0,
            )));
            Arc::new(base)
        };
        let mut r_a = make_synthetic_snapshot(&mut rng, 1, 51, false).process_rows()[0].clone();
        r_a.pid = 500;
        r_a.ppid = 1;
        r_a.key = ProcKey::Mach { pid: 500, start_abstime: 100, exe_uuid: [5; 16] };
        r_a.start_abstime = Some(100);
        r_a.name = "NodeA".into();
        let mut r_b = r_a.clone();
        r_b.pid = 501;
        r_b.ppid = 500;
        r_b.key = ProcKey::Mach { pid: 501, start_abstime: 200, exe_uuid: [6; 16] };
        r_b.start_abstime = Some(200);
        r_b.name = "NodeB".into();
        let mut r_c = r_a.clone();
        r_c.pid = 502;
        r_c.ppid = 501;
        r_c.key = ProcKey::Mach { pid: 502, start_abstime: 300, exe_uuid: [7; 16] };
        r_c.start_abstime = Some(300);
        r_c.name = "NodeC".into();

        ctrl.fuzz_apply_snapshot(mtm, mk_chain_snap(&mut rng, vec![r_a.clone(), r_b.clone(), r_c.clone()]));
        if let Some(t) = ctrl.fuzz_table() {
            assert_eq!(t.outline.numberOfRows(), 1);
            let item_a = t.outline.itemAtRow(0).expect("row 0 = A");
            unsafe { t.outline.expandItem(Some(&item_a)) };
            assert_eq!(t.outline.numberOfRows(), 2, "expanding A must reveal B");
            let item_b = t.outline.itemAtRow(1).expect("row 1 = B");
            assert!(
                unsafe { t.outline.isExpandable(Some(&item_b)) },
                "B must be immediately expandable without new telemetry!"
            );
            unsafe { t.outline.collapseItem(Some(&item_a)) };

            // Replace hidden child B with D while A is collapsed
            let mut r_d = r_b.clone();
            r_d.pid = 503;
            r_d.ppid = 500;
            r_d.key = ProcKey::Mach { pid: 503, start_abstime: 400, exe_uuid: [8; 16] };
            r_d.start_abstime = Some(400);
            r_d.name = "NodeD".into();
            ctrl.fuzz_apply_snapshot(mtm, mk_chain_snap(&mut rng, vec![r_a, r_d.clone()]));
            let item_a2 = t.outline.itemAtRow(0).expect("row 0 = A");
            unsafe { t.outline.expandItem(Some(&item_a2)) };
            assert_eq!(t.outline_visible_keys(), vec![item_a2.downcast_ref::<crate::ui::process_table::ProcessItem>().unwrap().key(), r_d.key]);
        }

        // Restore All Processes mode
        mi.setTag(0);
        unsafe {
            let _: () = msg_send![ctrl_obj, menuFilterMode: &*mi];
        }
    }

    // 1G-3. Zero-Flicker Steady-State Incremental Update & Selection Regression Test
    wd.tick("phase1: zero-flicker incremental flat update regression test");
    {
        // Switch to CPU tab sorted by Process Name ascending (deterministic ordering)
        if let Some(seg) = ctrl.fuzz_tab_control() {
            seg.setSelectedSegment(TabKind::Cpu as isize);
            unsafe {
                let _: () = msg_send![ctrl_obj, tabChanged: &*seg];
            }
        }
        let template_row = make_synthetic_snapshot(&mut rng, 1, 80, false).process_rows()[0].clone();
        let mk_named_row = |pid: i32, name: &str, cpu: f64, lc: ProcLifecycle| -> ProcessRow {
            let mut r = template_row.clone();
            r.pid = pid;
            r.ppid = 1;
            r.key = ProcKey::Mach {
                pid,
                start_abstime: 50_000 + pid as u64,
                exe_uuid: [(pid & 0xFF) as u8; 16],
            };
            r.start_abstime = Some(50_000 + pid as u64);
            r.name = Arc::from(name);
            r.cpu_pct = Some(cpu);
            r.lifecycle = lc;
            r.exe_path = None;
            r
        };
        let wrap_rows = |rng: &mut XorShift64, rows_vec: Vec<ProcessRow>| -> Arc<SystemSnapshot> {
            let mut base = (*make_synthetic_snapshot(rng, 0, 81, false)).clone();
            let n = rows_vec.len();
            base.processes = ProcessObservation::Fresh(Arc::new(ProcessSnapshot::from_rows(
                rows_vec,
                n as u64,
                false,
                1.0,
            )));
            Arc::new(base)
        };

        // Ensure sorted by % CPU descending so rows move when CPU changes, with stable off-screen tail!
        if let Some(t) = ctrl.fuzz_table() {
            {
                let mut st = t.delegate.ivars().state.borrow_mut();
                st.sort_col = ColumnId::CpuPct;
                st.sort_asc = false;
                st.needs_full_reload = true;
            }

            let base_rows: Vec<ProcessRow> = (0..120i32)
                .map(|i| {
                    let cpu = (200 - i) as f64;
                    mk_named_row(1000 + i, &format!("proc_{i:03}"), cpu, ProcLifecycle::Alive)
                })
                .collect();
            ctrl.fuzz_apply_snapshot(mtm, wrap_rows(&mut rng, base_rows.clone()));
            force_render_window(&ctrl, 1040.0, 660.0);

            // Select row 2 (pid 1002)
            let sel_key = base_rows[2].key;
            let sel_set = NSMutableIndexSet::indexSet();
            sel_set.addIndex(2);
            t.outline.selectRowIndexes_byExtendingSelection(&sel_set, false);
            assert_eq!(t.outline.selectedRowIndexes().count(), 1);

            let (reloads0, inc0, inv0) = {
                let st = t.delegate.ivars().state.borrow();
                (st.full_reload_count, st.incremental_update_count, st.invalidated_row_count)
            };
            let scroll_y0 = t.outline.visibleRect().origin.y;

            // A) 10 ticks of strictly off-screen spawn/exit churn (rows 80..115):
            //    MUST perform ZERO reloadData() calls, ZERO visible-row invalidations, AND zero scroll jump!
            for tick in 0..10i32 {
                let mut tick_rows = base_rows.clone();
                tick_rows.remove(90);
                tick_rows.push(mk_named_row(
                    9000 + tick,
                    &format!("bg_{tick}"),
                    (5 + tick) as f64,
                    ProcLifecycle::Alive,
                ));
                ctrl.fuzz_apply_snapshot(mtm, wrap_rows(&mut rng, tick_rows));
                let (r_now, i_now, v_now, tree_keys) = {
                    let st = t.delegate.ivars().state.borrow();
                    (
                        st.full_reload_count,
                        st.incremental_update_count,
                        st.invalidated_row_count,
                        st.tree.visible_keys(),
                    )
                };
                assert_eq!(
                    r_now, reloads0,
                    "off-screen churn tick {tick} triggered reloadData() -> list-view flicker!"
                );
                assert_eq!(i_now, inc0 + (tick as u64) + 1);
                assert_eq!(
                    v_now, inv0,
                    "off-screen churn tick {tick} needlessly invalidated visible rows!"
                );
                assert_eq!(
                    t.outline.visibleRect().origin.y, scroll_y0,
                    "off-screen churn tick {tick} shifted scroll origin!"
                );
                assert_eq!(t.outline_visible_keys(), tree_keys);
                assert_eq!(t.outline.selectedRowIndexes().count(), 1);
            }

            // B) Mixed visible remove + move + insert in ONE tick (while sel_key moves):
            //    MUST stay on incremental path (ZERO reloadData!), exact native order, selection & scroll kept!
            let mut mixed = base_rows.clone();
            mixed.remove(0); // remove top visible row
            mixed.remove(4); // remove another visible row
            // Boost sel_key (was index 2, now index 1) to #1 CPU so it moves to row 0!
            mixed.iter_mut().find(|r| r.key == sel_key).unwrap().cpu_pct = Some(999.0);
            mixed.push(mk_named_row(8888, "hot_new", 500.0, ProcLifecycle::Alive));
            ctrl.fuzz_apply_snapshot(mtm, wrap_rows(&mut rng, mixed.clone()));
            assert_eq!(
                t.outline.visibleRect().origin.y, scroll_y0,
                "mixed visible remove+move+insert shifted scroll origin!"
            );
            {
                let st = t.delegate.ivars().state.borrow();
                assert_eq!(
                    st.full_reload_count, reloads0,
                    "mixed visible remove+move+insert triggered reloadData() -> flicker!"
                );
                assert_eq!(t.outline_visible_keys(), st.tree.visible_keys());
                assert_eq!(st.selected_keys, vec![sel_key]);
            }
            assert_eq!(t.outline.selectedRowIndexes().count(), 1);
            let sel_row_now = t.outline.selectedRowIndexes().firstIndex() as isize;
            let sel_item_now = t.outline.itemAtRow(sel_row_now).unwrap();
            assert_eq!(
                sel_item_now
                    .downcast_ref::<crate::ui::process_table::ProcessItem>()
                    .unwrap()
                    .key(),
                sel_key,
                "selected process must stay selected at its new row after incremental move"
            );

            // C) Exact presentation dirty hash catches lifecycle change with identical counters!
            let inv_before_lc = t.delegate.ivars().state.borrow().invalidated_row_count;
            let mut lc_rows = mixed.clone();
            lc_rows[1].lifecycle = ProcLifecycle::Zombie;
            ctrl.fuzz_apply_snapshot(mtm, wrap_rows(&mut rng, lc_rows));
            assert!(
                t.delegate.ivars().state.borrow().invalidated_row_count > inv_before_lc,
                "exact presentation hash must invalidate row when lifecycle changes"
            );

            // D) Incremental removal of ALL selected rows reconciles BOTH native & stored selection to empty!
            let mut no_sel = mixed;
            no_sel.retain(|r| r.key != sel_key);
            ctrl.fuzz_apply_snapshot(mtm, wrap_rows(&mut rng, no_sel));
            {
                let st = t.delegate.ivars().state.borrow();
                assert_eq!(
                    st.full_reload_count, reloads0,
                    "single selected-row removal should stay incremental"
                );
                assert!(
                    st.selected_keys.is_empty(),
                    "stored selected_keys must be empty after incremental removal of all selected rows"
                );
                assert_eq!(t.outline_visible_keys(), st.tree.visible_keys());
            }
            assert_eq!(
                t.outline.selectedRowIndexes().count(),
                0,
                "native selection must be empty after incremental removal of all selected rows"
            );
        }
    }

    // 1H. Inspectors, Auxiliary Monitors, Dock Icon modes, Footer Popups, Extreme Resizes
    wd.tick("phase1: inspector + monitors + dock modes + resizes");
    ctrl.fuzz_open_inspector_first_row(mtm);
    for tick in 3..9 {
        ctrl.fuzz_apply_snapshot(mtm, make_synthetic_snapshot(&mut rng, 120, tick, false));
    }
    // Empty snapshot (verifies inspector transitions to "(Terminated)" & 0-row table!)
    ctrl.fuzz_apply_snapshot(mtm, make_synthetic_snapshot(&mut rng, 0, 10, false));
    force_render_window(&ctrl, 780.0, 420.0);
    ctrl.fuzz_close_aux_windows();

    unsafe {
        let _: () = msg_send![ctrl_obj, menuShowCpuUsage: std::ptr::null::<AnyObject>()];
        let _: () = msg_send![ctrl_obj, menuShowCpuHistory: std::ptr::null::<AnyObject>()];
        let _: () = msg_send![ctrl_obj, menuShowGpuHistory: std::ptr::null::<AnyObject>()];
        let _: () = msg_send![ctrl_obj, menuShowAppleSiliconHud: std::ptr::null::<AnyObject>()];
        let _: () = msg_send![ctrl_obj, menuToggleKeepCpuOnTop: std::ptr::null::<AnyObject>()];
        let _: () = msg_send![ctrl_obj, menuToggleKeepCpuOnTop: std::ptr::null::<AnyObject>()];
        let _: () = msg_send![ctrl_obj, menuToggleHoldExitedSpikes: std::ptr::null::<AnyObject>()];
        let _: () = msg_send![ctrl_obj, menuToggleHoldExitedSpikes: std::ptr::null::<AnyObject>()];
        let _: () = msg_send![ctrl_obj, copy: std::ptr::null::<AnyObject>()];
        let _: () = msg_send![ctrl_obj, menuCheckForUpdates: std::ptr::null::<AnyObject>()];
    }
    // Pump both normal and adversarial NaN/Inf telemetry into the open Apple Silicon HUD!
    ctrl.fuzz_apply_snapshot(mtm, make_synthetic_snapshot(&mut rng, 40, 101, false));
    ctrl.fuzz_apply_snapshot(mtm, make_synthetic_snapshot(&mut rng, 40, 102, true));
    for dm in 0..=4 {
        let mi = unsafe {
            NSMenuItem::initWithTitle_action_keyEquivalent(
                mtm.alloc(),
                &NSString::from_str("Dock"),
                Some(sel!(menuDockIconMode:)),
                &NSString::from_str(""),
            )
        };
        mi.setTag(dm);
        unsafe {
            let _: () = msg_send![ctrl_obj, menuDockIconMode: &*mi];
        }
    }
    // Reset dock icon back to ApplicationIcon (0)
    {
        let mi = unsafe {
            NSMenuItem::initWithTitle_action_keyEquivalent(
                mtm.alloc(),
                &NSString::from_str("App"),
                Some(sel!(menuDockIconMode:)),
                &NSString::from_str(""),
            )
        };
        mi.setTag(0);
        unsafe {
            let _: () = msg_send![ctrl_obj, menuDockIconMode: &*mi];
        }
    }
    if let Some(b) = ctrl.fuzz_bottom() {
        b.set_disk_show_data(true);
        b.set_disk_show_data(false);
        b.set_net_show_data(false);
        b.set_net_show_data(true);
    }
    // 1I. Exhaustive Button, Toolbar, Popup, Inspector, Smooth 120Hz, Menu Bar Meter & Live-Scroll Matrix
    wd.tick("phase1: exhaustive buttons, smooth 120Hz, menubar, live-scroll, popups");
    ctrl.fuzz_apply_snapshot(mtm, make_synthetic_snapshot(&mut rng, 80, 11, false));
    // Exercise empty-selection guards on destructive/modal actions (must cleanly no-op, never crash/modal!)
    if let Some(t) = ctrl.fuzz_table() {
        unsafe { t.outline.deselectAll(None) };
    }
    unsafe {
        let _: () = msg_send![ctrl_obj, toolbarStop: std::ptr::null::<AnyObject>()];
        let _: () = msg_send![ctrl_obj, menuSendSignal: std::ptr::null::<AnyObject>()];
        let _: () = msg_send![ctrl_obj, contextQuit: std::ptr::null::<AnyObject>()];
        let _: () = msg_send![ctrl_obj, contextSendSignal: std::ptr::null::<AnyObject>()];
        let _: () = msg_send![ctrl_obj, toolbarActions: std::ptr::null::<AnyObject>()];
        let _: () = msg_send![ctrl_obj, focusSearch: std::ptr::null::<AnyObject>()];
        let _: () = msg_send![ctrl_obj, tableDoubleClick: std::ptr::null::<AnyObject>()];
        let _: () = msg_send![ctrl_obj, menuShowMainWindow: std::ptr::null::<AnyObject>()];
        let _: () = msg_send![ctrl_obj, menuClearCpuHistory: std::ptr::null::<AnyObject>()];
        let _: () = msg_send![ctrl_obj, windowDidChangeOcclusionState: std::ptr::null::<AnyObject>()];
        let dock_menu: Option<Retained<NSMenu>> =
            msg_send![ctrl_obj, applicationDockMenu: &*app];
        assert!(dock_menu.is_some(), "applicationDockMenu: must return a valid NSMenu");
    }
    // Exercise real NSPopUpButton actions (Disk IO/DATA & Network PACKETS/DATA)
    {
        let pop = NSPopUpButton::initWithFrame_pullsDown(
            mtm.alloc(),
            CGRect::new(CGPoint::ZERO, CGSize::new(60.0, 20.0)),
            false,
        );
        pop.addItemWithTitle(&NSString::from_str("A"));
        pop.addItemWithTitle(&NSString::from_str("B"));
        for idx in [0isize, 1, 0] {
            pop.selectItemAtIndex(idx);
            unsafe {
                let _: () = msg_send![ctrl_obj, diskGraphPopupChanged: &*pop];
                let _: () = msg_send![ctrl_obj, netGraphPopupChanged: &*pop];
            }
        }
    }
    // Exercise Inspector + EVERY non-modal inspector button + context copy actions
    ctrl.fuzz_open_inspector_first_row(mtm);
    ctrl.fuzz_exercise_inspector_buttons(mtm);
    if let Some(t) = ctrl.fuzz_table() {
        if t.outline.numberOfRows() > 0 {
            let set = NSMutableIndexSet::indexSetWithIndex(0);
            t.outline.selectRowIndexes_byExtendingSelection(&set, false);
            unsafe {
                let _: () = msg_send![ctrl_obj, toolbarInspect: std::ptr::null::<AnyObject>()];
                let _: () = msg_send![ctrl_obj, contextInspect: std::ptr::null::<AnyObject>()];
                let _: () = msg_send![ctrl_obj, contextCopyPid: std::ptr::null::<AnyObject>()];
                let _: () = msg_send![ctrl_obj, contextCopyPath: std::ptr::null::<AnyObject>()];
            }
        }
    }
    ctrl.fuzz_close_aux_windows();

    // Exercise Smooth 120Hz Graphs toggle + displayLinkTick across all 5 tabs
    unsafe {
        let _: () = msg_send![ctrl_obj, menuToggleSmoothGraphs: std::ptr::null::<AnyObject>()];
        let _: () = msg_send![ctrl_obj, displayLinkTick: std::ptr::null::<AnyObject>()];
    }
    for tab_idx in 0..5 {
        if let Some(seg) = ctrl.fuzz_tab_control() {
            seg.setSelectedSegment(tab_idx);
            unsafe {
                let _: () = msg_send![ctrl_obj, tabChanged: &*seg];
                let _: () = msg_send![ctrl_obj, displayLinkTick: std::ptr::null::<AnyObject>()];
            }
            force_render_window(&ctrl, 1040.0, 660.0);
        }
    }
    unsafe {
        let _: () = msg_send![ctrl_obj, menuToggleSmoothGraphs: std::ptr::null::<AnyObject>()];
    }
    assert!(
        !ctrl.fuzz_has_display_link(),
        "toggling Smooth 120Hz Graphs OFF must invalidate and clear CADisplayLink"
    );

    // Exercise Menu Bar Meter toggle + adversarial NaN/Inf SoC Watts + Dock reopen lifecycle!
    let term_when_off: bool =
        unsafe { msg_send![ctrl_obj, applicationShouldTerminateAfterLastWindowClosed: &*app] };
    assert!(term_when_off, "should terminate on close when Menu Bar Meter is OFF");
    unsafe {
        let _: () = msg_send![ctrl_obj, menuToggleMenuBarMeter: std::ptr::null::<AnyObject>()];
    }
    let term_when_on: bool =
        unsafe { msg_send![ctrl_obj, applicationShouldTerminateAfterLastWindowClosed: &*app] };
    assert!(!term_when_on, "must stay alive on close when Menu Bar Meter is ON");
    ctrl.fuzz_apply_snapshot(mtm, make_synthetic_snapshot(&mut rng, 40, 12, false));
    ctrl.fuzz_apply_snapshot(mtm, make_synthetic_snapshot(&mut rng, 40, 13, true));
    let reopened: bool =
        unsafe { msg_send![ctrl_obj, applicationShouldHandleReopen: &*app, hasVisibleWindows: false] };
    assert!(reopened);
    unsafe {
        let _: () = msg_send![ctrl_obj, menuToggleMenuBarMeter: std::ptr::null::<AnyObject>()];
    }
    let term_restored: bool =
        unsafe { msg_send![ctrl_obj, applicationShouldTerminateAfterLastWindowClosed: &*app] };
    assert!(term_restored, "should terminate on close again after Menu Bar Meter disabled");

    // Exercise 120 Hz Live-Scroll deferral + DidEnd flush
    unsafe {
        let _: () = msg_send![ctrl_obj, scrollWillStartLiveScroll: std::ptr::null::<AnyObject>()];
    }
    ctrl.fuzz_apply_snapshot(mtm, make_synthetic_snapshot(&mut rng, 64, 14, false));
    unsafe {
        let _: () = msg_send![ctrl_obj, scrollDidEndLiveScroll: std::ptr::null::<AnyObject>()];
    }
    assert!(
        !ctrl.fuzz_has_deferred_scroll_snap(),
        "scrollDidEndLiveScroll: must flush any deferred snapshot"
    );

    // Extreme tiny resize (verifies zero div-by-zero / negative CGSize in drawRect!)
    for &(rw, rh) in &[(10.0, 10.0), (420.0, 300.0), (780.0, 420.0), (1440.0, 900.0), (1040.0, 660.0)] {
        force_render_window(&ctrl, rw, rh);
    }
    ctrl.fuzz_verify_invariants("end of phase 1");

    // -----------------------------------------------------------------------
    // PHASE 2: SEEDED RANDOMIZED INTERACTION FUZZER (ALL 26 UI ACTION CLASSES)
    // -----------------------------------------------------------------------
    for step in 0..random_iters {
        let action = rng.range(26);
        wd.tick(format!("phase2 step={step}/{random_iters} action={action}"));

        autoreleasepool(|_| match action {
            0 | 1 => {
                // Random tab switch via segmented control
                let tab = TabKind::from_index(rng.range(5));
                if let Some(seg) = ctrl.fuzz_tab_control() {
                    seg.setSelectedSegment(tab as isize);
                    unsafe {
                        let _: () = msg_send![ctrl_obj, tabChanged: &*seg];
                    }
                    assert_eq!(ctrl.fuzz_active_tab(), tab);
                }
            }
            2 => {
                // Random tab switch via Window menu (tag 4000..=4004)
                let idx = rng.range(5);
                let mi = unsafe {
                    NSMenuItem::initWithTitle_action_keyEquivalent(
                        mtm.alloc(),
                        &NSString::from_str("Tab"),
                        Some(sel!(selectTabFromMenu:)),
                        &NSString::from_str(""),
                    )
                };
                mi.setTag(4000 + idx as isize);
                unsafe {
                    let _: () = msg_send![ctrl_obj, selectTabFromMenu: &*mi];
                }
                assert_eq!(ctrl.fuzz_active_tab(), TabKind::from_index(idx));
            }
            3 => {
                // Next / Prev tab
                unsafe {
                    if rng.range(2) == 0 {
                        let _: () = msg_send![ctrl_obj, nextTab: std::ptr::null::<AnyObject>()];
                    } else {
                        let _: () = msg_send![ctrl_obj, prevTab: std::ptr::null::<AnyObject>()];
                    }
                }
            }
            4 => {
                // Toggle a random available column on active tab
                let tab = ctrl.fuzz_active_tab();
                let avail = tab.available_columns();
                let col = avail[rng.range(avail.len())];
                let mi = unsafe {
                    NSMenuItem::initWithTitle_action_keyEquivalent(
                        mtm.alloc(),
                        &NSString::from_str(col.title()),
                        Some(sel!(toggleColumnFromMenu:)),
                        &NSString::from_str(""),
                    )
                };
                unsafe { mi.setRepresentedObject(Some(&NSString::from_str(col.id()))) };
                unsafe {
                    let _: () = msg_send![ctrl_obj, toggleColumnFromMenu: &*mi];
                }
            }
            5 => {
                // Click a random column header to sort
                if let Some(t) = ctrl.fuzz_table() {
                    let cols = t.outline.tableColumns();
                    if cols.count() > 0 {
                        let tc = cols.objectAtIndex(rng.range(cols.count()));
                        let del: &AnyObject = t.delegate.as_ref();
                        unsafe {
                            let _: () =
                                msg_send![del, outlineView: &*t.outline, didClickTableColumn: &*tc];
                        }
                    }
                }
            }
            6 => {
                // Random FilterMode (0..=10)
                let tag = rng.range(11) as isize;
                let mi = unsafe {
                    NSMenuItem::initWithTitle_action_keyEquivalent(
                        mtm.alloc(),
                        &NSString::from_str("Filter"),
                        Some(sel!(menuFilterMode:)),
                        &NSString::from_str(""),
                    )
                };
                mi.setTag(tag);
                unsafe {
                    let _: () = msg_send![ctrl_obj, menuFilterMode: &*mi];
                }
            }
            7 => {
                // Random search query
                let queries = ["", "proc_1", "proc_99", "no_match_xyz", "a", "🚀"];
                let q = queries[rng.range(queries.len())];
                if let Some(sf) = ctrl.fuzz_search_field() {
                    sf.setStringValue(&NSString::from_str(q));
                    unsafe {
                        let _: () =
                            msg_send![ctrl_obj, controlTextDidChange: std::ptr::null::<AnyObject>()];
                    }
                }
            }
            8 | 9 => {
                // Synthetic snapshot (0, 1, 20, or 350 rows, occasional cycles/NaNs)
                let counts = [0, 1, 24, 160, 350];
                let n = counts[rng.range(counts.len())];
                let adv = rng.range(3) == 0;
                let snap = make_synthetic_snapshot(&mut rng, n, 100 + step as u64, adv);
                ctrl.fuzz_apply_snapshot(mtm, snap);
            }
            10 => {
                // Random selection + expand/collapse
                if let Some(t) = ctrl.fuzz_table() {
                    let n = t.outline.numberOfRows();
                    if n > 0 {
                        let set = NSMutableIndexSet::indexSet();
                        for _ in 0..rng.range(4) {
                            set.addIndex(rng.range(n as usize));
                        }
                        t.outline.selectRowIndexes_byExtendingSelection(&set, false);
                        let r = rng.range(n as usize) as isize;
                        if let Some(item) = t.outline.itemAtRow(r) {
                            unsafe {
                                if rng.range(2) == 0 {
                                    t.outline.expandItem(Some(&item));
                                } else {
                                    t.outline.collapseItem(Some(&item));
                                }
                            }
                        }
                    } else {
                        unsafe { t.outline.deselectAll(None) };
                    }
                }
            }
            11 => {
                // Toggle Pause
                unsafe {
                    let _: () = msg_send![ctrl_obj, menuTogglePause: std::ptr::null::<AnyObject>()];
                }
            }
            12 => {
                // Toggle Show Deltas
                unsafe {
                    let _: () = msg_send![ctrl_obj, menuToggleDeltas: std::ptr::null::<AnyObject>()];
                }
            }
            13 => {
                // Context menu open/close + dynamic menu sync
                if let Some(mm) = app.mainMenu() {
                    walk_menus_needs_update(&mm);
                }
                if let Some(t) = ctrl.fuzz_table() {
                    if let Some(ctx_menu) = t.outline.menu() {
                        let del: &AnyObject = t.delegate.as_ref();
                        unsafe {
                            let _: () = msg_send![del, menuWillOpen: &*ctx_menu];
                            let _: () = msg_send![del, menuDidClose: &*ctx_menu];
                        }
                    }
                }
            }
            14 => {
                // Footer popups + window resize + real CoreGraphics drawRect!
                if let Some(b) = ctrl.fuzz_bottom() {
                    b.set_disk_show_data(rng.range(2) == 0);
                    b.set_net_show_data(rng.range(2) == 0);
                }
                let w = 780.0 + (rng.range(600) as f64);
                let h = 420.0 + (rng.range(400) as f64);
                force_render_window(&ctrl, w, h);
            }
            15 => {
                // Open or close inspector
                if rng.range(2) == 0 {
                    ctrl.fuzz_open_inspector_first_row(mtm);
                } else {
                    ctrl.fuzz_close_aux_windows();
                }
            }
            16 => {
                // Occlusion / hide / unhide / miniaturize delegate simulation
                unsafe {
                    match rng.range(4) {
                        0 => {
                            let _: () =
                                msg_send![ctrl_obj, applicationDidHide: std::ptr::null::<AnyObject>()];
                        }
                        1 => {
                            let _: () = msg_send![
                                ctrl_obj,
                                applicationDidUnhide: std::ptr::null::<AnyObject>()
                            ];
                        }
                        2 => {
                            let _: () = msg_send![
                                ctrl_obj,
                                windowDidMiniaturize: std::ptr::null::<AnyObject>()
                            ];
                        }
                        _ => {
                            let _: () = msg_send![
                                ctrl_obj,
                                windowDidDeminiaturize: std::ptr::null::<AnyObject>()
                            ];
                        }
                    }
                }
            }
            17 => {
                // Reset columns or update frequency
                if rng.range(2) == 0 {
                    unsafe {
                        let _: () =
                            msg_send![ctrl_obj, menuResetColumns: std::ptr::null::<AnyObject>()];
                    }
                } else {
                    let ivs = [500, 1000, 2000, 5000];
                    let mi = unsafe {
                        NSMenuItem::initWithTitle_action_keyEquivalent(
                            mtm.alloc(),
                            &NSString::from_str("Freq"),
                            Some(sel!(menuUpdateInterval:)),
                            &NSString::from_str(""),
                        )
                    };
                    mi.setTag(ivs[rng.range(ivs.len())]);
                    unsafe {
                        let _: () = msg_send![ctrl_obj, menuUpdateInterval: &*mi];
                    }
                }
            }
            18 => {
                // ProMotion Smooth 120Hz Graphs toggle + displayLinkTick
                unsafe {
                    if rng.range(2) == 0 {
                        let _: () = msg_send![
                            ctrl_obj,
                            menuToggleSmoothGraphs: std::ptr::null::<AnyObject>()
                        ];
                    }
                    let _: () =
                        msg_send![ctrl_obj, displayLinkTick: std::ptr::null::<AnyObject>()];
                }
            }
            19 => {
                // Menu Bar Meter toggle + close/reopen lifecycle check
                unsafe {
                    let _: () =
                        msg_send![ctrl_obj, menuToggleMenuBarMeter: std::ptr::null::<AnyObject>()];
                    let _: bool = msg_send![
                        ctrl_obj,
                        applicationShouldTerminateAfterLastWindowClosed: &*app
                    ];
                }
            }
            20 => {
                // Live-scroll deferral cycle
                unsafe {
                    let _: () = msg_send![
                        ctrl_obj,
                        scrollWillStartLiveScroll: std::ptr::null::<AnyObject>()
                    ];
                    let _: () = msg_send![
                        ctrl_obj,
                        scrollDidEndLiveScroll: std::ptr::null::<AnyObject>()
                    ];
                }
            }
            21 => {
                // Toolbar buttons: Search focus, Inspect, Actions, Double-Click
                unsafe {
                    match rng.range(4) {
                        0 => {
                            let _: () =
                                msg_send![ctrl_obj, focusSearch: std::ptr::null::<AnyObject>()];
                        }
                        1 => {
                            let _: () =
                                msg_send![ctrl_obj, toolbarInspect: std::ptr::null::<AnyObject>()];
                        }
                        2 => {
                            let _: () =
                                msg_send![ctrl_obj, toolbarActions: std::ptr::null::<AnyObject>()];
                        }
                        _ => {
                            let _: () = msg_send![
                                ctrl_obj,
                                tableDoubleClick: std::ptr::null::<AnyObject>()
                            ];
                        }
                    }
                }
            }
            22 => {
                // Inspector internal buttons (filter FDs, refresh FDs, copy FDs, inspect parent)
                ctrl.fuzz_exercise_inspector_buttons(mtm);
            }
            23 => {
                // Floating monitors + Dock icon modes
                unsafe {
                    match rng.range(6) {
                        0 => {
                            let _: () = msg_send![
                                ctrl_obj,
                                menuShowCpuUsage: std::ptr::null::<AnyObject>()
                            ];
                        }
                        1 => {
                            let _: () = msg_send![
                                ctrl_obj,
                                menuShowCpuHistory: std::ptr::null::<AnyObject>()
                            ];
                        }
                        2 => {
                            let _: () = msg_send![
                                ctrl_obj,
                                menuShowGpuHistory: std::ptr::null::<AnyObject>()
                            ];
                        }
                        3 => {
                            let _: () = msg_send![
                                ctrl_obj,
                                menuShowAppleSiliconHud: std::ptr::null::<AnyObject>()
                            ];
                        }
                        4 => {
                            let _: () = msg_send![
                                ctrl_obj,
                                menuToggleKeepCpuOnTop: std::ptr::null::<AnyObject>()
                            ];
                        }
                        _ => {
                            let mi = NSMenuItem::initWithTitle_action_keyEquivalent(
                                mtm.alloc(),
                                &NSString::from_str("Dock"),
                                Some(sel!(menuDockIconMode:)),
                                &NSString::from_str(""),
                            );
                            mi.setTag(rng.range(5) as isize);
                            let _: () = msg_send![ctrl_obj, menuDockIconMode: &*mi];
                        }
                    }
                }
            }
            24 => {
                // Footer popups + Clear CPU history + Dock menu
                let pop = NSPopUpButton::initWithFrame_pullsDown(
                    mtm.alloc(),
                    CGRect::new(CGPoint::ZERO, CGSize::new(60.0, 20.0)),
                    false,
                );
                pop.addItemWithTitle(&NSString::from_str("A"));
                pop.addItemWithTitle(&NSString::from_str("B"));
                pop.selectItemAtIndex(rng.range(2) as isize);
                unsafe {
                    let _: () = msg_send![ctrl_obj, diskGraphPopupChanged: &*pop];
                    let _: () = msg_send![ctrl_obj, netGraphPopupChanged: &*pop];
                    let _: () =
                        msg_send![ctrl_obj, menuClearCpuHistory: std::ptr::null::<AnyObject>()];
                    let _: Option<Retained<NSMenu>> =
                        msg_send![ctrl_obj, applicationDockMenu: &*app];
                }
            }
            _ => {
                // Context menu non-modal actions + window occlusion + thermal/workspace notifications
                unsafe {
                    match rng.range(5) {
                        0 => {
                            let _: () = msg_send![
                                ctrl_obj,
                                windowDidChangeOcclusionState: std::ptr::null::<AnyObject>()
                            ];
                        }
                        1 => {
                            let _: () =
                                msg_send![ctrl_obj, contextInspect: std::ptr::null::<AnyObject>()];
                        }
                        2 => {
                            let _: () =
                                msg_send![ctrl_obj, contextCopyPid: std::ptr::null::<AnyObject>()];
                        }
                        3 => {
                            let _: () = msg_send![
                                ctrl_obj,
                                contextCopyPath: std::ptr::null::<AnyObject>()
                            ];
                        }
                        _ => {
                            let _: () = msg_send![
                                ctrl_obj,
                                systemPowerOrThermalChanged: std::ptr::null::<AnyObject>()
                            ];
                            let _: () = msg_send![
                                ctrl_obj,
                                workspaceAppsChanged: std::ptr::null::<AnyObject>()
                            ];
                        }
                    }
                }
            }
        });

        ctrl.fuzz_verify_invariants(&format!("phase2 step={step} action={action}"));
    }

    // Ensure unpaused and clean teardown of Phase 1 & 2 controller!
    wd.tick("phase2 teardown");
    if ctrl.fuzz_is_paused() {
        unsafe {
            let _: () = msg_send![ctrl_obj, menuTogglePause: std::ptr::null::<AnyObject>()];
        }
    }
    ctrl.fuzz_close_aux_windows();
    ctrl.fuzz_teardown();
    drop(ctrl);

    // -----------------------------------------------------------------------
    // PHASE 3: LIVE CONCURRENT SAMPLER + GCD MAIN-QUEUE + NSRunLoop STRESS
    // Tests real background TelemetryCollector + NetStatsAdapter startup/teardown
    // racing against rapid tab switches (Memory <-> CPU <-> Network <-> Disk <-> Energy).
    // -----------------------------------------------------------------------
    wd.tick("phase3: init live-sampler controller");
    let live_ctrl = AppController::new_for_fuzz(mtm, true);
    let live_obj: &AnyObject = live_ctrl.as_ref();
    let rl = objc2_foundation::NSRunLoop::currentRunLoop();
    for cycle in 0..15 {
        wd.tick(format!("phase3: live cycle {cycle}/15"));
        let tab = TabKind::from_index((cycle + 1) % 5);
        if let Some(seg) = live_ctrl.fuzz_tab_control() {
            seg.setSelectedSegment(tab as isize);
            unsafe {
                let _: () = msg_send![live_obj, tabChanged: &*seg];
            }
        }
        unsafe {
            let _: () = msg_send![live_obj, menuRefreshNow: std::ptr::null::<AnyObject>()];
        }
        let until = objc2_foundation::NSDate::dateWithTimeIntervalSinceNow(0.035);
        rl.runUntilDate(&until);
        live_ctrl.fuzz_verify_invariants(&format!("phase3 live cycle {cycle}"));
    }

    // Phase 3B: Live steady-state ticks on a single tab (CPU) must NOT trigger full reloadData()!
    // Also post NSProcessInfoThermalStateDidChangeNotification & PowerStateDidChangeNotification
    // from a BACKGROUND thread (matching macOS libsystem_notify delivery) while pumping the main
    // NSRunLoop (avoiding deadlock if AppKit's own observers dispatch_sync onto main) to verify
    // zero AppKit main-thread violations!
    wd.tick("phase3b: background thermal notification + live steady-state zero-flicker check");
    let bg_done = Arc::new(AtomicBool::new(false));
    let bg_done_tx = Arc::clone(&bg_done);
    let bg_notify = std::thread::spawn(move || {
        let nc = objc2_foundation::NSNotificationCenter::defaultCenter();
        let ws_nc = objc2_app_kit::NSWorkspace::sharedWorkspace().notificationCenter();
        unsafe {
            nc.postNotificationName_object(
                objc2_foundation::NSProcessInfoThermalStateDidChangeNotification,
                None,
            );
            nc.postNotificationName_object(
                objc2_foundation::NSProcessInfoPowerStateDidChangeNotification,
                None,
            );
            ws_nc.postNotificationName_object(
                objc2_app_kit::NSWorkspaceDidLaunchApplicationNotification,
                None,
            );
            ws_nc.postNotificationName_object(
                objc2_app_kit::NSWorkspaceDidTerminateApplicationNotification,
                None,
            );
        }
        bg_done_tx.store(true, Ordering::Release);
    });
    while !bg_done.load(Ordering::Acquire) {
        let pump = objc2_foundation::NSDate::dateWithTimeIntervalSinceNow(0.01);
        rl.runUntilDate(&pump);
    }
    let _ = bg_notify.join();
    let pump = objc2_foundation::NSDate::dateWithTimeIntervalSinceNow(0.05);
    rl.runUntilDate(&pump);
    if let Some(seg) = live_ctrl.fuzz_tab_control() {
        seg.setSelectedSegment(TabKind::Cpu as isize);
        unsafe {
            let _: () = msg_send![live_obj, tabChanged: &*seg];
        }
    }
    // Wait for first live snapshot after tab switch to settle
    unsafe {
        let _: () = msg_send![live_obj, menuRefreshNow: std::ptr::null::<AnyObject>()];
    }
    let settle = objc2_foundation::NSDate::dateWithTimeIntervalSinceNow(0.15);
    rl.runUntilDate(&settle);
    if let Some(t) = live_ctrl.fuzz_table() {
        let reloads_before = t.delegate.ivars().state.borrow().full_reload_count;
        let scroll_y_before = t.outline.visibleRect().origin.y;
        for tick in 0..4 {
            wd.tick(format!("phase3b: live steady tick {tick}/4"));
            unsafe {
                let _: () = msg_send![live_obj, menuRefreshNow: std::ptr::null::<AnyObject>()];
            }
            let wait = objc2_foundation::NSDate::dateWithTimeIntervalSinceNow(0.12);
            rl.runUntilDate(&wait);
            live_ctrl.fuzz_verify_invariants(&format!("phase3b steady tick {tick}"));
            assert_eq!(
                t.outline.visibleRect().origin.y, scroll_y_before,
                "live steady-state CPU tick {tick} shifted scroll origin!"
            );
        }
        let (reloads_after, reason, sort_col, inc_after) = {
            let st = t.delegate.ivars().state.borrow();
            (
                st.full_reload_count,
                st.last_full_reload_reason,
                st.sort_col,
                st.incremental_update_count,
            )
        };
        assert_eq!(
            reloads_after, reloads_before,
            "live steady-state CPU ticks triggered full reloadData() ({reloads_before} -> {reloads_after}, reason={reason}, sort={sort_col:?}, inc={inc_after})!"
        );
    }
    wd.tick("phase3: live teardown (including queued GCD drain AFTER controller drop!)");
    live_ctrl.fuzz_teardown();
    drop(live_ctrl);
    // Drain any already-enqueued main-queue GCD callbacks AFTER `live_ctrl` is DROPPED!
    // MainCallbackGate guarantees zero use-after-free on queued callbacks!
    let drain_until = objc2_foundation::NSDate::dateWithTimeIntervalSinceNow(0.05);
    rl.runUntilDate(&drain_until);

    // -----------------------------------------------------------------------
    // PHASE 4: EXHAUSTIVE MULTI-WINDOW LAYOUT & RESIZE INVARIANT VERIFIER
    // Opens EVERY window (Main, Process Inspector across all 3 tabs with 190-char
    // path, CPU Usage, CPU History, GPU History, Apple Silicon HUD, Sample Viewer),
    // resizes through min / default / narrow / huge / shrink-then-grow sequences,
    // and asserts ZERO sibling overlaps, ZERO out-of-bounds views, and top-anchored
    // inspector grids at every size.
    // -----------------------------------------------------------------------
    wd.tick("phase4: multi-window layout & resize invariant suite");
    verify_all_window_layouts(mtm, &wd);

    drop(wd);
    println!(
        "UI_FUZZ_PASS: exhaustive matrix + {random_iters} random AppKit interactions + 15 live-sampler GCD cycles + multi-window layout invariants verified in {:.2}s (0 hangs, 0 panics, 0 invariant violations)",
        start.elapsed().as_secs_f64()
    );
}

fn assert_container_layout_clean(container: &objc2_app_kit::NSView, ctx: &str) {
    let bounds = container.bounds();
    let subviews = container.subviews();
    let n = subviews.count();
    let mut visible: Vec<(usize, CGRect, String)> = Vec::new();
    for i in 0..n {
        let v = subviews.objectAtIndex(i);
        if v.isHidden() {
            continue;
        }
        let f = v.frame();
        let cls = v.class().name().to_string_lossy().into_owned();
        assert!(
            f.size.width > 0.5 && f.size.height > 0.5,
            "[{ctx}] subview #{i} ({cls}) collapsed to zero/negative size: {f:?} in bounds {bounds:?}"
        );
        assert!(
            f.origin.x >= -1.0
                && f.origin.y >= -1.0
                && (f.origin.x + f.size.width) <= bounds.size.width + 1.0
                && (f.origin.y + f.size.height) <= bounds.size.height + 1.0,
            "[{ctx}] subview #{i} ({cls}) out of parent bounds! frame={f:?} bounds={bounds:?}"
        );
        visible.push((i, f, cls));
    }
    for a_idx in 0..visible.len() {
        for b_idx in (a_idx + 1)..visible.len() {
            let (ia, fa, ref ca) = visible[a_idx];
            let (ib, fb, ref cb) = visible[b_idx];
            let ox = (fa.origin.x + fa.size.width).min(fb.origin.x + fb.size.width)
                - fa.origin.x.max(fb.origin.x);
            let oy = (fa.origin.y + fa.size.height).min(fb.origin.y + fb.size.height)
                - fa.origin.y.max(fb.origin.y);
            assert!(
                !(ox > 0.5 && oy > 0.5),
                "[{ctx}] sibling overlap ({ox:.1}x{oy:.1}pt) between #{ia} ({ca} {fa:?}) and #{ib} ({cb} {fb:?}) in bounds {bounds:?}"
            );
        }
    }
}

fn verify_all_window_layouts(mtm: MainThreadMarker, wd: &Watchdog) {
    use objc2_app_kit::{NSView, NSWindow};

    wd.tick("phase4: main window layout");
    let ctrl = AppController::new_for_fuzz(mtm, false);
    let mut rng = XorShift64(0x1A70_0777);
    let snap = make_synthetic_snapshot(&mut rng, 40, 12, false);
    ctrl.fuzz_apply_snapshot(mtm, Arc::clone(&snap));

    // 1. Main Window across min / default / wide / back-to-min
    if let Some(win) = ctrl.fuzz_window() {
        for (sz_name, sz) in [
            ("min", CGSize::new(820.0, 440.0)),
            ("default", CGSize::new(1040.0, 660.0)),
            ("large", CGSize::new(1600.0, 960.0)),
            ("back-min", CGSize::new(820.0, 440.0)),
        ] {
            win.setContentSize(sz);
            if let Some(cv) = win.contentView() {
                cv.layoutSubtreeIfNeeded();
                assert_container_layout_clean(&cv, &format!("MainWindow {sz_name} {sz:?}"));
            }
        }
    }

    // 2. Process Inspector with realistic long 190-char path across ALL sizes & ALL 3 tabs
    wd.tick("phase4: inspector window layout");
    let mut long_row = snap.process_rows()[0].clone();
    long_row.name = Arc::from("Cyberpunk 2077");
    long_row.exe_path = Some(Arc::from(
        "/Users/demo/.bazel/mnt/6b552fdce913f7b3213ec502f820c0f0_1797916206754808000_11/darwin_arm64-fastbuild/bin/external/+local_apps_repo+local_apps/cyberpunk2077/Cyberpunk 2077.app/Contents/MacOS/Cyberpunk2077",
    ));
    let insp_rc = ctrl.fuzz_open_inspector_for_row(mtm, &long_row);
    {
        let insp = insp_rc.borrow();
        let panel: &NSWindow = &insp.panel;
        let tabs = insp.tabs_view_for_test();
        let min_sz = panel.contentMinSize();
        assert!(
            min_sz.width >= 480.0 && min_sz.height >= 500.0,
            "InspectorWindow must enforce contentMinSize >= 480x500, got {min_sz:?}"
        );

        for (sz_name, sz) in [
            ("default", CGSize::new(520.0, 520.0)),
            ("min", CGSize::new(480.0, 500.0)),
            ("large", CGSize::new(1100.0, 720.0)),
            ("wide-short", CGSize::new(900.0, 500.0)),
            ("back-min", CGSize::new(480.0, 500.0)),
        ] {
            panel.setContentSize(sz);
            for tab_idx in 0..3isize {
                insp.select_tab_for_test(tab_idx);
                if let Some(cv) = panel.contentView() {
                    cv.layoutSubtreeIfNeeded();
                    let ctx = format!("InspectorWindow {sz_name} {sz:?} tab={tab_idx}");
                    assert_container_layout_clean(&cv, &ctx);

                    // Verify NSTabView top stays strictly below the 146pt header zone
                    let tf = tabs.frame();
                    assert!(
                        tf.origin.y + tf.size.height <= sz.height - 144.0,
                        "[{ctx}] NSTabView crept into header! tabs={tf:?} h={}",
                        sz.height
                    );

                    // Verify active tab's inner content view has zero overlaps and top-anchored rows
                    if let Some(item) = tabs.selectedTabViewItem() {
                        if let Some(tv) = item.view(mtm) {
                            tv.layoutSubtreeIfNeeded();
                            assert_container_layout_clean(&tv, &format!("{ctx} tab_content"));
                            if tab_idx == 0 || tab_idx == 1 {
                                let tb = tv.bounds();
                                let first_sub = tv.subviews().objectAtIndex(0);
                                let ff = first_sub.frame();
                                assert!(
                                    ff.origin.y + ff.size.height >= tb.size.height - 28.0,
                                    "[{ctx}] KV row 0 is NOT top-anchored! row0={ff:?} tab_bounds={tb:?}"
                                );
                            }
                        }
                    }
                }
            }
        }
    }

    // 3. Auxiliary Monitors (CPU Usage, CPU History, GPU History, Apple Silicon HUD)
    wd.tick("phase4: auxiliary monitors layout");
    let topo = snap.topology.clone();
    let monitors = ctrl.fuzz_show_all_monitors(mtm, &topo);
    for (name, panel) in &monitors {
        let win: &NSWindow = panel;
        let min_sz = win.contentMinSize();
        assert!(
            min_sz.width >= 200.0 && min_sz.height >= 100.0,
            "[{name}] must set contentMinSize, got {min_sz:?}"
        );
        if *name == "AppleSiliconHud" {
            // Check inner contentView of NSGlassEffectView / NSVisualEffectView
            if let Some(root_v) = win.contentView() {
                root_v.layoutSubtreeIfNeeded();
                let target_v: Retained<NSView> = unsafe {
                    let has_cv: bool = msg_send![&*root_v, respondsToSelector: sel!(contentView)];
                    if has_cv {
                        let inner: Option<Retained<NSView>> = msg_send![&*root_v, contentView];
                        inner.unwrap_or(root_v)
                    } else {
                        root_v
                    }
                };
                assert!(
                    target_v.subviews().count() >= 18,
                    "[AppleSiliconHud] expected >= 18 HUD subviews inside contentView, got {}",
                    target_v.subviews().count()
                );
                assert_container_layout_clean(&target_v, "AppleSiliconHud 456x510");
            }
            continue;
        }
        let sizes = [
            ("min", min_sz),
            ("default", CGSize::new(min_sz.width.max(520.0), min_sz.height.max(260.0))),
            ("large", CGSize::new(1100.0, 720.0)),
            ("back-min", min_sz),
        ];
        let mut min_first_graph_w = 0.0;
        let mut large_first_graph_w = 0.0;
        for (sz_name, sz) in sizes {
            win.setContentSize(sz);
            if let Some(cv) = win.contentView() {
                cv.layoutSubtreeIfNeeded();
                assert_container_layout_clean(&cv, &format!("{name} {sz_name} {sz:?}"));
                if *name == "CpuHistory" && cv.subviews().count() >= 2 {
                    let gw = cv.subviews().objectAtIndex(1).frame().size.width;
                    if sz_name == "min" {
                        min_first_graph_w = gw;
                    } else if sz_name == "large" {
                        large_first_graph_w = gw;
                    }
                }
            }
        }
        if *name == "CpuHistory" {
            assert!(
                large_first_graph_w > min_first_graph_w + 40.0,
                "CpuHistory core graphs did not expand on resize! min={min_first_graph_w} large={large_first_graph_w}"
            );
        }
    }

    // 4. Sample Viewer + Power Assertions Viewer + Live Logs Tail Viewer Windows
    wd.tick("phase4: diagnostic viewers layout");
    let sample_win = crate::ui::actions::open_sample_viewer(mtm, long_row.key, "Cyberpunk 2077");
    sample_win.panel.orderOut(None);
    let power_win = crate::ui::actions::open_power_assertions_viewer(mtm);
    power_win.panel.orderOut(None);
    let logs_win = crate::ui::actions::open_recent_logs_viewer(mtm, long_row.key, "Cyberpunk 2077");
    logs_win.panel.orderOut(None);
    for (vname, win) in [
        ("SampleViewer", &sample_win.panel as &NSWindow),
        ("PowerAssertionsViewer", &power_win.panel as &NSWindow),
        ("LiveLogsViewer", &logs_win.panel as &NSWindow),
    ] {
        let min_sz = win.contentMinSize();
        assert!(
            min_sz.width >= 360.0 && min_sz.height >= 240.0,
            "[{vname}] must set contentMinSize >= 360x240, got {min_sz:?}"
        );
        for (sz_name, sz) in [
            ("min", min_sz),
            ("default", CGSize::new(780.0, 540.0)),
            ("large", CGSize::new(1200.0, 800.0)),
            ("back-min", min_sz),
        ] {
            win.setContentSize(sz);
            if let Some(cv) = win.contentView() {
                cv.layoutSubtreeIfNeeded();
                assert_container_layout_clean(&cv, &format!("{vname} {sz_name} {sz:?}"));
            }
        }
    }

    // 5. Floating Liquid Glass Capture Progress HUD
    wd.tick("phase4: capture progress hud layout");
    let capture_hud = crate::ui::actions::open_capture_hud_for_test(mtm);
    if let Some(root_v) = capture_hud.panel.contentView() {
        root_v.layoutSubtreeIfNeeded();
        let target_v: Retained<NSView> = unsafe {
            let has_cv: bool = msg_send![&*root_v, respondsToSelector: sel!(contentView)];
            if has_cv {
                let inner: Option<Retained<NSView>> = msg_send![&*root_v, contentView];
                inner.unwrap_or(root_v)
            } else {
                root_v
            }
        };
        assert_eq!(
            target_v.subviews().count(),
            5,
            "[CaptureProgressHud] expected 5 HUD subviews (spinner, title, subtitle, bar, cancel)"
        );
        assert_container_layout_clean(&target_v, "CaptureProgressHud 372x92");
    }
    drop(capture_hud);

    ctrl.fuzz_close_aux_windows();
    ctrl.fuzz_teardown();
}

/// Renders a 100% synthetic, realistic macOS hero screenshot of the real native AppKit window
/// (zero real host processes or personal data) and saves it to `out_path`.
pub fn render_synthetic_demo_screenshot(out_path: &str) {
    Prefs::set_persist_enabled(false);
    let mtm = MainThreadMarker::new().expect("demo screenshot must run on main thread");
    let app = NSApplication::sharedApplication(mtm);
    app.setActivationPolicy(NSApplicationActivationPolicy::Regular);

    let ctrl = AppController::new_for_fuzz(mtm, false);
    let ctrl_obj: &AnyObject = ctrl.as_ref();

    // Switch to CPU tab sorted by % CPU descending
    if let Some(seg) = ctrl.fuzz_tab_control() {
        seg.setSelectedSegment(TabKind::Cpu as isize);
        unsafe {
            let _: () = msg_send![ctrl_obj, tabChanged: &*seg];
        }
    }
    if let Some(t) = ctrl.fuzz_table() {
        let mut st = t.delegate.ivars().state.borrow_mut();
        st.sort_col = ColumnId::CpuPct;
        st.sort_asc = false;
        st.needs_full_reload = true;
    }

    // Curated 100% synthetic macOS process catalog (only standard built-in macOS & dev tools)
    struct Spec {
        pid: i32,
        ppid: i32,
        name: &'static str,
        user: &'static str,
        cpu: f64,
        cpu_secs: u64,
        threads: u32,
        wkups: f64,
        gpu_pct: Option<f64>,
        gpu_secs: u64,
        mem_mb: u64,
        exe: Option<&'static str>,
    }

    let activity_exe = std::env::current_dir()
        .ok()
        .map(|d| d.join("dist/Activity.app/Contents/MacOS/activity-rs"))
        .filter(|p| p.exists())
        .and_then(|p| p.to_str().map(str::to_string));

    let specs = [
        Spec { pid: 312, ppid: 1, name: "WindowServer", user: "_windowserver", cpu: 14.8, cpu_secs: 4924, threads: 22, wkups: 18.0, gpu_pct: Some(4.2), gpu_secs: 842, mem_mb: 612, exe: None },
        Spec { pid: 1842, ppid: 1610, name: "rustc", user: "alex", cpu: 11.4, cpu_secs: 184, threads: 14, wkups: 2.0, gpu_pct: None, gpu_secs: 0, mem_mb: 842, exe: None },
        Spec { pid: 842, ppid: 1, name: "Safari", user: "alex", cpu: 6.2, cpu_secs: 1428, threads: 19, wkups: 12.0, gpu_pct: Some(1.6), gpu_secs: 215, mem_mb: 468, exe: Some("/System/Volumes/Preboot/Cryptexes/App/System/Applications/Safari.app/Contents/MacOS/Safari") },
        Spec { pid: 1294, ppid: 842, name: "com.apple.WebKit.WebContent", user: "alex", cpu: 4.9, cpu_secs: 612, threads: 16, wkups: 9.0, gpu_pct: Some(0.8), gpu_secs: 94, mem_mb: 524, exe: Some("/System/Volumes/Preboot/Cryptexes/App/System/Applications/Safari.app/Contents/MacOS/Safari") },
        Spec { pid: 0, ppid: 0, name: "kernel_task", user: "root", cpu: 3.8, cpu_secs: 12840, threads: 386, wkups: 42.0, gpu_pct: None, gpu_secs: 0, mem_mb: 0, exe: None },
        Spec { pid: 1610, ppid: 1, name: "Terminal", user: "alex", cpu: 2.4, cpu_secs: 318, threads: 9, wkups: 4.0, gpu_pct: Some(0.3), gpu_secs: 18, mem_mb: 118, exe: Some("/System/Applications/Utilities/Terminal.app/Contents/MacOS/Terminal") },
        Spec { pid: 964, ppid: 1, name: "Music", user: "alex", cpu: 1.9, cpu_secs: 742, threads: 24, wkups: 14.0, gpu_pct: Some(0.2), gpu_secs: 32, mem_mb: 294, exe: Some("/System/Applications/Music.app/Contents/MacOS/Music") },
        Spec { pid: 2104, ppid: 1, name: "Activity", user: "alex", cpu: 1.4, cpu_secs: 42, threads: 6, wkups: 0.0, gpu_pct: Some(0.1), gpu_secs: 4, mem_mb: 118, exe: None },
        Spec { pid: 1820, ppid: 1610, name: "cargo", user: "alex", cpu: 1.1, cpu_secs: 64, threads: 8, wkups: 1.0, gpu_pct: None, gpu_secs: 0, mem_mb: 96, exe: None },
        Spec { pid: 498, ppid: 1, name: "Finder", user: "alex", cpu: 0.8, cpu_secs: 892, threads: 11, wkups: 3.0, gpu_pct: Some(0.1), gpu_secs: 28, mem_mb: 184, exe: Some("/System/Library/CoreServices/Finder.app/Contents/MacOS/Finder") },
        Spec { pid: 780, ppid: 1, name: "Messages", user: "alex", cpu: 0.6, cpu_secs: 410, threads: 12, wkups: 2.0, gpu_pct: None, gpu_secs: 11, mem_mb: 212, exe: Some("/System/Applications/Messages.app/Contents/MacOS/Messages") },
        Spec { pid: 815, ppid: 1, name: "Mail", user: "alex", cpu: 0.4, cpu_secs: 526, threads: 15, wkups: 1.0, gpu_pct: None, gpu_secs: 6, mem_mb: 246, exe: Some("/System/Applications/Mail.app/Contents/MacOS/Mail") },
        Spec { pid: 1102, ppid: 1, name: "Notes", user: "alex", cpu: 0.3, cpu_secs: 194, threads: 8, wkups: 1.0, gpu_pct: None, gpu_secs: 3, mem_mb: 142, exe: Some("/System/Applications/Notes.app/Contents/MacOS/Notes") },
        Spec { pid: 472, ppid: 1, name: "Dock", user: "alex", cpu: 0.2, cpu_secs: 312, threads: 6, wkups: 1.0, gpu_pct: Some(0.1), gpu_secs: 19, mem_mb: 88, exe: Some("/System/Library/CoreServices/Dock.app/Contents/MacOS/Dock") },
        Spec { pid: 504, ppid: 1, name: "ControlCenter", user: "alex", cpu: 0.2, cpu_secs: 284, threads: 7, wkups: 1.0, gpu_pct: None, gpu_secs: 9, mem_mb: 94, exe: Some("/System/Library/CoreServices/ControlCenter.app/Contents/MacOS/ControlCenter") },
        Spec { pid: 418, ppid: 1, name: "coreaudiod", user: "_coreaudiod", cpu: 0.2, cpu_secs: 640, threads: 10, wkups: 6.0, gpu_pct: None, gpu_secs: 0, mem_mb: 48, exe: None },
        Spec { pid: 1188, ppid: 1, name: "Preview", user: "alex", cpu: 0.1, cpu_secs: 128, threads: 6, wkups: 0.0, gpu_pct: None, gpu_secs: 5, mem_mb: 164, exe: Some("/System/Applications/Preview.app/Contents/MacOS/Preview") },
        Spec { pid: 1044, ppid: 1, name: "Calendar", user: "alex", cpu: 0.1, cpu_secs: 96, threads: 7, wkups: 0.0, gpu_pct: None, gpu_secs: 2, mem_mb: 126, exe: Some("/System/Applications/Calendar.app/Contents/MacOS/Calendar") },
        Spec { pid: 512, ppid: 1, name: "Spotlight", user: "alex", cpu: 0.1, cpu_secs: 215, threads: 9, wkups: 0.0, gpu_pct: None, gpu_secs: 4, mem_mb: 138, exe: Some("/System/Library/CoreServices/Spotlight.app/Contents/MacOS/Spotlight") },
        Spec { pid: 1320, ppid: 1, name: "Photos", user: "alex", cpu: 0.0, cpu_secs: 344, threads: 11, wkups: 0.0, gpu_pct: None, gpu_secs: 14, mem_mb: 268, exe: Some("/System/Applications/Photos.app/Contents/MacOS/Photos") },
        Spec { pid: 1412, ppid: 1, name: "System Settings", user: "alex", cpu: 0.0, cpu_secs: 84, threads: 8, wkups: 0.0, gpu_pct: None, gpu_secs: 3, mem_mb: 152, exe: Some("/System/Applications/System Settings.app/Contents/MacOS/System Settings") },
        Spec { pid: 1504, ppid: 1, name: "Maps", user: "alex", cpu: 0.0, cpu_secs: 112, threads: 9, wkups: 0.0, gpu_pct: None, gpu_secs: 22, mem_mb: 196, exe: Some("/System/Applications/Maps.app/Contents/MacOS/Maps") },
        Spec { pid: 1580, ppid: 1, name: "Reminders", user: "alex", cpu: 0.0, cpu_secs: 52, threads: 5, wkups: 0.0, gpu_pct: None, gpu_secs: 1, mem_mb: 92, exe: Some("/System/Applications/Reminders.app/Contents/MacOS/Reminders") },
        Spec { pid: 294, ppid: 1, name: "mDNSResponder", user: "_mdnsresponder", cpu: 0.0, cpu_secs: 412, threads: 4, wkups: 0.0, gpu_pct: None, gpu_secs: 0, mem_mb: 24, exe: None },
        Spec { pid: 340, ppid: 1, name: "mds_stores", user: "root", cpu: 0.0, cpu_secs: 760, threads: 8, wkups: 0.0, gpu_pct: None, gpu_secs: 0, mem_mb: 184, exe: None },
        Spec { pid: 368, ppid: 1, name: "bluetoothd", user: "root", cpu: 0.0, cpu_secs: 198, threads: 5, wkups: 0.0, gpu_pct: None, gpu_secs: 0, mem_mb: 32, exe: None },
        Spec { pid: 1744, ppid: 1610, name: "node", user: "alex", cpu: 0.0, cpu_secs: 48, threads: 11, wkups: 0.0, gpu_pct: None, gpu_secs: 0, mem_mb: 148, exe: None },
        Spec { pid: 1790, ppid: 1610, name: "python3", user: "alex", cpu: 0.0, cpu_secs: 29, threads: 4, wkups: 0.0, gpu_pct: None, gpu_secs: 0, mem_mb: 64, exe: None },
        Spec { pid: 1, ppid: 0, name: "launchd", user: "root", cpu: 0.0, cpu_secs: 842, threads: 5, wkups: 0.0, gpu_pct: None, gpu_secs: 0, mem_mb: 38, exe: None },
    ];

    let mut rows = Vec::with_capacity(specs.len());
    for (idx, s) in specs.iter().enumerate() {
        let uid = if s.user == "root" { 0 } else if s.user.starts_with('_') { 88 } else { 501 };
        let key = ProcKey::Mach {
            pid: s.pid,
            start_abstime: 100_000 + idx as u64 * 1000,
            exe_uuid: [idx as u8; 16],
        };
        let exe_path: Option<Arc<str>> = if s.name == "Activity" {
            activity_exe.as_deref().map(Arc::from)
        } else {
            s.exe
                .filter(|p| std::path::Path::new(p).exists())
                .map(Arc::from)
        };
        rows.push(ProcessRow {
            key,
            pid: s.pid,
            ppid: s.ppid,
            pgid: s.pid,
            uid,
            start_sec: 1_700_000_000,
            start_abstime: Some(100_000 + idx as u64 * 1000),
            name: Arc::from(s.name),
            user: Arc::from(s.user),
            exe_path,
            kind: ProcessKind::Apple,
            lifecycle: ProcLifecycle::Alive,
            is_privileged_restricted: false,
            is_windowed: s.exe.is_some(),
            cpu_pct: Some(s.cpu),
            pcore_cpu_pct: Some(s.cpu * 0.72),
            ecore_cpu_pct: Some(s.cpu * 0.28),
            ipc: Some(2.85),
            qos_tier: Some("Default"),
            runnable_wait_pct: Some(0.1),
            cpu_time_ns: Some(s.cpu_secs * 1_000_000_000 + (idx as u64 * 130_000_000)),
            threads: Some(s.threads),
            idle_wakeups_per_sec: Some(s.wkups),
            gpu_pct: s.gpu_pct,
            gpu_time_ns: if s.gpu_secs > 0 { Some(s.gpu_secs * 1_000_000_000) } else { None },
            open_files: Some(32 + (idx as u32 * 7) % 180),
            context_switches: Some(12_000 + idx as u64 * 900),
            faults: Some(4_000 + idx as u64 * 300),
            phys_footprint: Some(s.mem_mb * 1024 * 1024),
            resident_size: Some(s.mem_mb * 1024 * 1024),
            wired_size: Some(0),
            peak_footprint: Some((s.mem_mb + 24) * 1024 * 1024),
            neural_footprint: None,
            pageins: Some(0),
            virtual_size: Some(2 * 1024 * 1024 * 1024),
            syscalls_mach: Some(0),
            syscalls_unix: Some(0),
            messages_sent: Some(0),
            messages_rcvd: Some(0),
            energy_impact: Some(s.cpu * 1.15),
            energy_score: Some(s.cpu * 0.8),
            energy_mw: Some(s.cpu * 28.0),
            pcore_energy_mw: Some(s.cpu * 20.0),
            app_nap: None,
            preventing_sleep: s.name == "Music",
            assertion_count: u32::from(s.name == "Music"),
            disk_bytes_written: Some(1024 * 1024 * (10 + idx as u64 * 7)),
            disk_bytes_read: Some(1024 * 1024 * (20 + idx as u64 * 11)),
            disk_write_rate: Some(0.0),
            disk_read_rate: Some(0.0),
            logical_writes: Some(1024 * 1024 * (12 + idx as u64 * 8)),
            net_sent_bytes: Some(1024 * (50 + idx as u64 * 40)),
            net_rcvd_bytes: Some(1024 * (120 + idx as u64 * 90)),
            net_sent_packets: Some(100 + idx as u64 * 15),
            net_rcvd_packets: Some(180 + idx as u64 * 25),
            net_upload_rate: Some(0.0),
            net_download_rate: Some(0.0),
        });
    }

    // Build a realistic 120-sample CPU LOAD waveform (steady light load + realistic compile burst)
    let mut cpu_hist = Vec::with_capacity(HISTORY_LEN);
    for i in 0..HISTORY_LEN {
        let t = i as f32 / HISTORY_LEN as f32;
        let burst = (-((t - 0.68) * 9.0).powi(2)).exp() * 34.0
            + (-((t - 0.30) * 11.0).powi(2)).exp() * 14.0;
        let ripple = ((i as f32 * 0.43).sin() * 2.4 + (i as f32 * 0.19).cos() * 1.8).max(-3.0);
        let sys = (5.2 + burst * 0.28 + (i as f32 * 0.37).sin() * 1.1).clamp(2.5, 22.0);
        let usr = (11.5 + burst * 0.72 + ripple).clamp(5.0, 58.0);
        cpu_hist.push(CoreLoadSample {
            system_pct: sys,
            user_pct: usr,
        });
    }
    let last_s = cpu_hist.last().copied().unwrap();
    let idle = (100.0 - last_s.system_pct - last_s.user_pct).max(0.0);

    let snap = Arc::new(SystemSnapshot {
        sample_duration_us: 3170,
        is_elevated: false,
        my_uid: 501,
        topology: CpuTopology {
            total_cores: 14,
            perf_cores: 10,
            eff_cores: 4,
            perf_name: "Performance".into(),
            eff_name: "Efficiency".into(),
        },
        cpu: SystemCpuStats {
            system_pct: last_s.system_pct as f64,
            user_pct: last_s.user_pct as f64,
            idle_pct: idle as f64,
            per_core: vec![last_s; 14],
            total_threads: Some(3418),
            threads_partial: false,
            total_processes: Some(486),
        },
        memory: ComputedMemoryStats {
            total_memory: 48 * 1024 * 1024 * 1024,
            memory_used: 22 * 1024 * 1024 * 1024,
            app_memory: 14 * 1024 * 1024 * 1024,
            wired_memory: 4 * 1024 * 1024 * 1024,
            compressed_memory: 2 * 1024 * 1024 * 1024,
            cached_files: 16 * 1024 * 1024 * 1024,
            swap_used: 0,
            swap_total: 0,
            pressure_level: MemoryPressureLevel::Normal,
            accounting_inconsistent: false,
        },
        memory_pressure_ratio_pct: 22.0,
        disk: SystemDiskStats {
            reads_in_ops: 2_840_120,
            writes_out_ops: 1_912_450,
            reads_per_sec: 142.0,
            writes_per_sec: 68.0,
            data_read_bytes: 84_200_000_000,
            data_written_bytes: 61_500_000_000,
            read_bytes_per_sec: 4_200_000.0,
            write_bytes_per_sec: 1_850_000.0,
        },
        network: SystemNetworkStats {
            packets_in: 3_120_400,
            packets_out: 940_210,
            packets_in_per_sec: 214.0,
            packets_out_per_sec: 86.0,
            data_received_bytes: 3_820_000_000,
            data_sent_bytes: 640_000_000,
            download_bytes_per_sec: 185_000.0,
            upload_bytes_per_sec: 42_000.0,
            per_proc_available: true,
        },
        energy: SystemEnergyStats {
            has_battery: true,
            battery_pct: 94.0,
            on_ac_power: true,
            is_charging: false,
            is_charged: true,
            time_remaining_mins: None,
            time_on_current_source_secs: 4500,
            total_energy_impact: 42.0,
        },
        gpu: SystemGpuStats {
            available: true,
            model_name: "Apple M4 Pro".into(),
            device_util_pct: 4.0,
            renderer_util_pct: 3.0,
            tiler_util_pct: 2.0,
            in_use_memory_bytes: 512 * 1024 * 1024,
            alloc_memory_bytes: 1024 * 1024 * 1024,
        },
        soc: None,
        processes: ProcessObservation::Fresh(Arc::new(ProcessSnapshot::from_rows(
            rows,
            3418,
            false,
            42.0,
        ))),
        precomputed_flat: None,
        history: HistorySnapshot {
            cpu_total: cpu_hist,
            cpu_per_core: vec![vec![last_s; 60]; 14],
            memory_pressure: vec![PressurePoint { ratio_pct: 22.0, level: 0 }; 60],
            energy_impact: vec![18.0; 60],
            battery_pct: vec![94.0; 60],
            disk_io: vec![DualPoint { a: 142.0, b: 68.0 }; 60],
            disk_data: vec![DualPoint { a: 4_200_000.0, b: 1_850_000.0 }; 60],
            net_packets: vec![DualPoint { a: 214.0, b: 86.0 }; 60],
            net_data: vec![DualPoint { a: 185_000.0, b: 42_000.0 }; 60],
            gpu: vec![GpuPoint { device: 4.0, renderer: 3.0, tiler: 2.0 }; 60],
            soc_watts: vec![8.4; 60],
            mem_bw_gbps: vec![24.0; 60],
        },
    });

    ctrl.fuzz_apply_snapshot(mtm, snap);

    if let Some(win) = ctrl.fuzz_window() {
        let frame = CGRect::new(CGPoint::new(140.0, 180.0), CGSize::new(1080.0, 660.0));
        win.setFrame_display(frame, true);
        if let Some(t) = ctrl.fuzz_table() {
            let cols = t.outline.tableColumns();
            for i in 0..cols.count() {
                let c = cols.objectAtIndex(i);
                let w = match c.identifier().to_string().as_str() {
                    "ProcessName" => 232.0,
                    "CpuPct" => 84.0,
                    "CpuTime" => 96.0,
                    "Threads" => 66.0,
                    "IdleWakeUps" => 96.0,
                    "Kind" => 62.0,
                    "GpuPct" => 68.0,
                    "GpuTime" => 82.0,
                    "Pid" => 56.0,
                    "User" => 112.0,
                    _ => c.width(),
                };
                c.setWidth(w);
            }
        }
        win.makeKeyAndOrderFront(None);
        app.activate();
        #[allow(deprecated)]
        app.activateIgnoringOtherApps(true);
        win.displayIfNeeded();

        let rl = objc2_foundation::NSRunLoop::currentRunLoop();
        let until = objc2_foundation::NSDate::dateWithTimeIntervalSinceNow(0.6);
        rl.runUntilDate(&until);

        let wid = win.windowNumber();
        let status = std::process::Command::new("screencapture")
            .args(["-l", &wid.to_string(), "-x", out_path])
            .status()
            .expect("run screencapture");
        assert!(status.success(), "screencapture failed");
    }

    ctrl.fuzz_teardown();
    drop(ctrl);
}
