//! Live macOS telemetry integration verifier & performance benchmark.

use activity_core::sys::inspector::inspect_open_fds;
use activity_core::sys::TelemetryCollector;
use std::collections::{HashMap, HashSet};
use std::time::{Duration, Instant};

#[test]
fn live_telemetry_sample_accuracy_and_latency_budget() {
    let mut collector = TelemetryCollector::new();
    let empty_pids = HashSet::new();
    let empty_names = HashMap::new();

    // Baseline sample + warm sample after 100ms
    let _first = collector.sample(&empty_pids, &empty_names);
    std::thread::sleep(Duration::from_millis(100));

    let mut durations_us = Vec::new();
    let mut last_snap = None;
    for _ in 0..5 {
        let t0 = Instant::now();
        let snap = collector.sample(&empty_pids, &empty_names);
        durations_us.push(t0.elapsed().as_micros() as u64);
        last_snap = Some(snap);
        std::thread::sleep(Duration::from_millis(60));
    }

    let snap = last_snap.unwrap();
    assert!(snap.processes.is_fresh(), "snapshot should be fresh");
    let rows = snap.process_rows();
    assert!(rows.len() > 20, "expected live macOS process list");
    assert!(snap.topology.total_cores >= 1);
    assert_eq!(snap.cpu.per_core.len(), snap.topology.total_cores);
    assert!(snap.memory.total_memory >= 1024 * 1024 * 1024);
    assert!(snap.memory.memory_used > 0);
    assert!(
        !snap.memory.accounting_inconsistent,
        "memory accounting should be consistent: {:?}",
        snap.memory
    );

    // Own PID must appear with Mach-verified incarnation, valid UID, non-zero phys_footprint.
    let my_pid = std::process::id() as i32;
    let me = rows
        .iter()
        .find(|p| p.pid == my_pid)
        .expect("own process must appear in snapshot");
    assert!(me.key.is_mach_verified());
    assert_eq!(me.uid, unsafe { libc::getuid() });
    assert!(me.phys_footprint.unwrap_or(0) > 0);
    assert!(me.threads.unwrap_or(0) >= 1);
    assert!(me.open_files.unwrap_or(0) >= 1);
    // App Nap must be None (deleted wrong PROC_FLAG_PSUGID 0x2000 derivation)
    assert_eq!(me.app_nap, None);
    assert!(!me.name.is_empty());

    // Open FDs inspector on own process
    let fds = inspect_open_fds(my_pid, me.exe_path.as_deref()).expect("inspect own fds");
    assert!(!fds.is_empty(), "own process must have open FDs / cwd / txt");

    durations_us.sort_unstable();
    let p50_ms = durations_us[durations_us.len() / 2] as f64 / 1000.0;
    println!(
        "Telemetry sample benchmark ({} procs, {} cores): p50 = {:.2} ms, all = {:?} us, GPU = {} ({:.0}%)",
        rows.len(),
        snap.topology.total_cores,
        p50_ms,
        durations_us,
        snap.gpu.model_name,
        snap.gpu.device_util_pct
    );
    assert!(p50_ms < 50.0, "warm sample too slow: {p50_ms:.2} ms");
}
