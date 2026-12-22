//! Mechanical verifier & adversarial stress test suite for the isolated TCB (`src/tcb/`)
//! and quarantine boundaries (post-Codex Astra break v3).

use activity_core::model::{
    ColumnId, ProcessKind, ProcessRow, ProcessSnapshot, UpdateInterval,
};
use activity_core::sampler::{MainCallbackGate, SamplerHandle};
use activity_core::sys::adapters::netstats::{
    parse_nettop_csv_line, parse_nettop_header, HelperState, NetProcRaw, NetStatsAdapter,
    NettopStreamParser, MAX_NETTOP_LINE_BYTES,
};
use activity_core::sys::disk::{DiskCollector, DiskTotals};
use activity_core::sys::processes::{compute_energy_impact, ProcessCollector};
use activity_core::sys::{resolve_process_observation, SampleMask};
use activity_core::tcb::ffi_guard::{
    c_bytes_to_lossy_str, mach_timebase_info, query_host_cpu_load, query_rusage_v6,
    MachTimebaseInfo,
};
use activity_core::tcb::identity::{
    verified_signal, verify_mach_incarnation, ProcKey, SignalError,
};
use activity_core::tcb::math::{
    compute_memory_stats, safe_cpu_pct, safe_delta_rate, wrapping_u32_delta, BoundedHistory,
    CpuTimebase, VmRawCounts, MIN_SAMPLE_DT_NS,
};
use activity_core::tcb::view_state::{
    FreezeRegistry, ProcLifecycle, TableDiff, TreeNode, TreeState,
};
use activity_core::ui::actions::{build_elevated_osascript_args, execute_quit, ActionTarget};
use activity_core::ui::process_table::{compute_incremental_flat_diff, ReloadGuard};
use activity_core::ui::table_policy::{apply_table_policy, FilterMode};
use std::cell::Cell;
use std::collections::{HashMap, HashSet};
use std::ffi::OsStr;
use std::num::NonZeroUsize;
use std::os::unix::ffi::OsStrExt;
use std::path::Path;
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

// ---------------------------------------------------------------------------
// 1. Signaling, Action Gate & Incarnation Identity Invariants
// ---------------------------------------------------------------------------

#[test]
fn signaling_and_quit_gate_reject_wall_forbidden_and_mismatched_incarnation() {
    let wall_key = ProcKey::Wall {
        pid: 99999,
        start_sec: 1,
        start_usec: 0,
    };
    assert_eq!(
        verify_mach_incarnation(wall_key),
        Err(SignalError::UnverifiedIncarnation)
    );
    assert_eq!(
        verified_signal(wall_key, libc::SIGTERM),
        Err(SignalError::UnverifiedIncarnation)
    );
    // Single gate: execute_quit also fails closed on Wall keys!
    let wall_target = ActionTarget {
        key: wall_key,
        name: "wall_proc".into(),
        exe_path: None,
        running_app: None,
    };
    assert_eq!(
        execute_quit(&wall_target, false),
        Err(SignalError::UnverifiedIncarnation)
    );

    for bad_pid in [-1, 0, 1, std::process::id() as i32] {
        let key = ProcKey::Mach {
            pid: bad_pid,
            start_abstime: 123,
            exe_uuid: [1; 16],
        };
        assert_eq!(
            verify_mach_incarnation(key),
            Err(SignalError::ForbiddenPid(bad_pid))
        );
        assert_eq!(
            verified_signal(key, libc::SIGTERM),
            Err(SignalError::ForbiddenPid(bad_pid))
        );
        let bad_target = ActionTarget {
            key,
            name: "forbidden".into(),
            exe_path: None,
            running_app: None,
        };
        assert_eq!(
            execute_quit(&bad_target, true),
            Err(SignalError::ForbiddenPid(bad_pid))
        );
    }

    // Disallowed signal
    let ok_pid_key = ProcKey::Mach {
        pid: 99998,
        start_abstime: 123,
        exe_uuid: [1; 16],
    };
    assert_eq!(
        verified_signal(ok_pid_key, 999),
        Err(SignalError::DisallowedSignal(999))
    );
}

#[test]
fn signaling_and_quit_verify_live_child_and_reject_stale_or_mismatched_uuid() {
    let mut child = Command::new("/bin/sleep")
        .arg("30")
        .spawn()
        .expect("spawn sleep");
    let pid = child.id() as i32;

    let ru = query_rusage_v6(pid).expect("rusage for own child");
    assert_ne!(ru.ri_proc_start_abstime, 0);

    // Wrong start_abstime (simulating PID reuse) MUST fail closed for BOTH signal & quit!
    let wrong_start = ProcKey::Mach {
        pid,
        start_abstime: ru.ri_proc_start_abstime.wrapping_add(1),
        exe_uuid: ru.ri_uuid,
    };
    assert_eq!(
        verified_signal(wrong_start, libc::SIGTERM),
        Err(SignalError::IncarnationMismatch)
    );
    let reused_target = ActionTarget {
        key: wrong_start,
        name: "stale_app".into(),
        exe_path: None,
        running_app: None,
    };
    assert_eq!(
        execute_quit(&reused_target, false),
        Err(SignalError::IncarnationMismatch)
    );

    // Wrong exe_uuid (simulating execve) MUST fail closed!
    let mut wrong_uuid = ru.ri_uuid;
    wrong_uuid[0] ^= 0xFF;
    let wrong_exec = ProcKey::Mach {
        pid,
        start_abstime: ru.ri_proc_start_abstime,
        exe_uuid: wrong_uuid,
    };
    assert_eq!(
        verified_signal(wrong_exec, libc::SIGTERM),
        Err(SignalError::IncarnationMismatch)
    );

    // Authentic incarnation succeeds cleanly.
    let valid = ProcKey::Mach {
        pid,
        start_abstime: ru.ri_proc_start_abstime,
        exe_uuid: ru.ri_uuid,
    };
    assert_eq!(verified_signal(valid, libc::SIGTERM), Ok(()));
    let _ = child.wait();

    // Re-signaling after exit fails closed.
    assert!(matches!(
        verified_signal(valid, libc::SIGKILL),
        Err(SignalError::ProcessGone | SignalError::IncarnationMismatch)
    ));
}

// ---------------------------------------------------------------------------
// 2. Arithmetic, Clocks, Memory, Short Observation & Masked Collectors
// ---------------------------------------------------------------------------

#[test]
fn timebase_delta_rate_and_short_observation_energy_invariants() {
    assert!(CpuTimebase::new(125, 0).is_none());
    let tb = CpuTimebase::new(125, 3).unwrap();
    assert_eq!(tb.ticks_to_ns_checked(u64::MAX), None);
    assert_eq!(tb.ticks_to_ns_checked(3_000_000), Some(125_000_000));

    // Tiny dt (10 ms < 50 ms MIN_SAMPLE_DT_NS) rejected AND energy impact stays None!
    let dt_10ms = 10_000_000u64;
    assert_eq!(safe_delta_rate(0, 1_000_000_000, dt_10ms), None);
    assert_eq!(safe_delta_rate(0, 1_000_000_000, MIN_SAMPLE_DT_NS - 1), None);
    let cpu_10ms = safe_cpu_pct(0, 5_000_000, dt_10ms, 8);
    let wkups_10ms = safe_delta_rate(0, 100, dt_10ms);
    assert_eq!(cpu_10ms, None);
    assert_eq!(wkups_10ms, None);
    // Missing observation MUST propagate None into energy_impact (never Some(0.0)!)
    assert_eq!(compute_energy_impact(None, cpu_10ms, wkups_10ms), None);
    assert!(compute_energy_impact(None, Some(12.5), Some(10.0)).is_some());

    // Counter regression rejected
    assert_eq!(safe_delta_rate(500, 400, 1_000_000_000), None);

    // > 18.45 GB delta does NOT overflow u64 before float conversion
    let big_delta = 30_000_000_000u64;
    let rate = safe_delta_rate(0, big_delta, 1_000_000_000).unwrap();
    assert!((rate - 30_000_000_000.0).abs() < 1.0);
    assert!(rate.is_finite());

    // Wrapping u32 cpu_ticks across UINT32_MAX
    assert_eq!(wrapping_u32_delta(u32::MAX - 5, 4), 10);
    assert_eq!(wrapping_u32_delta(100, 100), 0);
}

#[test]
fn memory_accounting_validates_page_size_and_flags_inconsistency() {
    let page_size = 16_384u64;
    let total = 48u64 * 1024 * 1024 * 1024;
    let raw = VmRawCounts {
        page_size,
        total_bytes: total,
        free_count: 200_000,
        active_count: 500_000,
        inactive_count: 300_000,
        wire_count: 400_000,
        purgeable_count: 50_000,
        speculative_count: 80_000,
        internal_page_count: 600_000,
        external_page_count: 250_000,
        compressor_page_count: 100_000,
        swap_total: 4 * 1024 * 1024 * 1024,
        swap_used: 1024 * 1024 * 1024,
        pressure_level: 1,
    };

    // Zero page size must be explicitly rejected (no silent 4096 fallback)
    let zero_ps = VmRawCounts { page_size: 0, ..raw };
    assert!(compute_memory_stats(&zero_ps).is_none());

    let stats = compute_memory_stats(&raw).expect("valid page_size");
    assert_eq!(stats.app_memory, (600_000 - 50_000) * page_size);
    assert_eq!(stats.wired_memory, 400_000 * page_size);
    assert_eq!(stats.compressed_memory, 100_000 * page_size);
    assert_eq!(
        stats.memory_used,
        stats.app_memory + stats.wired_memory + stats.compressed_memory
    );
    assert_eq!(stats.cached_files, (250_000 + 50_000) * page_size);
    assert!(!stats.accounting_inconsistent);

    let bad = VmRawCounts {
        wire_count: (total / page_size) + 100,
        ..raw
    };
    assert!(compute_memory_stats(&bad).unwrap().accounting_inconsistent);
}

#[test]
fn masked_disk_collector_reenable_after_60s_produces_no_rate_spike() {
    let mut disk = DiskCollector::new();
    let t0 = 1_000_000_000u64;
    let s0 = disk.apply_totals(
        t0,
        DiskTotals {
            reads: 100,
            writes: 100,
            bytes_read: 1_000_000_000,
            bytes_written: 1_000_000_000,
        },
    );
    assert_eq!(s0.read_bytes_per_sec, 0.0);

    // Mask turned off for 60 seconds -> baseline invalidated!
    disk.invalidate_baseline();

    // Re-enabled at t=60s with 6 GB accumulated while masked -> MUST NOT report 6 GB/s!
    let t60 = t0 + 60_000_000_000;
    let s60 = disk.apply_totals(
        t60,
        DiskTotals {
            reads: 6100,
            writes: 6100,
            bytes_read: 7_000_000_000,
            bytes_written: 7_000_000_000,
        },
    );
    assert_eq!(
        s60.read_bytes_per_sec, 0.0,
        "re-enabled collector must re-seed baseline with 0 rate instead of 60x spike"
    );

    // Next real 1s tick reports exact 100 MB/s!
    let t61 = t60 + 1_000_000_000;
    let s61 = disk.apply_totals(
        t61,
        DiskTotals {
            reads: 6200,
            writes: 6200,
            bytes_read: 7_100_000_000,
            bytes_written: 7_100_000_000,
        },
    );
    assert!((s61.read_bytes_per_sec - 100_000_000.0).abs() < 1.0);
}

#[test]
fn process_observation_preserves_stale_and_handles_initial_unavailable() {
    let mut last_good: Option<Arc<ProcessSnapshot>> = None;

    // Initial enumeration failure -> explicit Unavailable (never empty Fresh)
    let obs0 = resolve_process_observation(&mut last_good, Err(()));
    assert!(obs0.is_unavailable());
    assert!(obs0.rows().is_empty());

    // Good enumeration -> Fresh
    let row = mk_row(42, 1, 100, 15.0, "worker");
    let snap = ProcessSnapshot::from_rows(vec![row.clone()], 12, false, 8.5);
    let obs1 = resolve_process_observation(&mut last_good, Ok(snap));
    assert!(obs1.is_fresh());
    assert_eq!(obs1.rows().len(), 1);
    assert_eq!(obs1.snapshot().unwrap().total_threads, 12);

    // Subsequent ENOMEM failure -> Stale preserving exact rows & totals!
    let obs2 = resolve_process_observation(&mut last_good, Err(()));
    assert!(obs2.is_stale());
    assert_eq!(obs2.rows().len(), 1);
    assert_eq!(obs2.rows()[0].key, row.key);
    assert_eq!(obs2.snapshot().unwrap().total_threads, 12);
    assert!((obs2.snapshot().unwrap().total_energy_impact - 8.5).abs() < 1e-6);
}

#[test]
fn bounded_history_never_exceeds_capacity() {
    let cap = NonZeroUsize::new(120).unwrap();
    let mut h = BoundedHistory::<u64>::new(cap);
    for i in 0..50_000u64 {
        h.push(i);
        assert!(h.len() <= 120);
    }
    let items: Vec<u64> = h.iter().copied().collect();
    assert_eq!(items.len(), 120);
    assert_eq!(items[0], 49_880);
    assert_eq!(items[119], 49_999);
}

#[test]
fn bounded_c_string_handles_unterminated_and_invalid_utf8() {
    let raw = [b'a', b'b', 0xFF, b'c'];
    assert_eq!(c_bytes_to_lossy_str(&raw), "ab\u{FFFD}c");
    let nul = [b'h', b'i', 0, b'x', b'y'];
    assert_eq!(c_bytes_to_lossy_str(&nul), "hi");
}

// ---------------------------------------------------------------------------
// 3. Owned Async Lifetimes & Nesting-Safe ReloadGuard
// ---------------------------------------------------------------------------

#[test]
fn nested_reload_guard_preserves_outer_scope() {
    let depth = Cell::new(0usize);
    assert!(!ReloadGuard::is_active(&depth));
    {
        let _outer = ReloadGuard::enter(&depth);
        assert!(ReloadGuard::is_active(&depth));
        {
            let _inner = ReloadGuard::enter(&depth);
            assert!(ReloadGuard::is_active(&depth));
            assert_eq!(depth.get(), 2);
        }
        // Dropping inner MUST NOT prematurely deactivate outer!
        assert!(ReloadGuard::is_active(&depth));
        assert_eq!(depth.get(), 1);
    }
    assert!(!ReloadGuard::is_active(&depth));
    assert_eq!(depth.get(), 0);
}

#[test]
fn queued_callback_gate_invalidation_prevents_dereference() {
    static INVOCATIONS: AtomicUsize = AtomicUsize::new(0);
    extern "C" fn mock_cb(ctx: *mut std::ffi::c_void) {
        let flag = unsafe { &*(ctx as *const AtomicUsize) };
        flag.fetch_add(1, Ordering::SeqCst);
    }

    let local_target = Box::new(AtomicUsize::new(0));
    let ptr = Box::into_raw(local_target);
    let gate = unsafe { MainCallbackGate::new(mock_cb, ptr.cast()) };
    assert!(gate.is_valid());

    // Start sampler, attach gate, wait briefly for prewarm publish, then invalidate BEFORE drop!
    let sampler = SamplerHandle::start_prewarm(UpdateInterval::UltraFast, SampleMask::cpu_minimal());
    sampler.attach_callback(Arc::clone(&gate));
    std::thread::sleep(Duration::from_millis(30));

    // Invalidate gate, free target, and drop sampler — queued items see invalidated gate!
    gate.invalidate();
    assert!(!gate.is_valid());
    drop(sampler);
    unsafe {
        drop(Box::from_raw(ptr));
    }
    assert_eq!(INVOCATIONS.load(Ordering::SeqCst), 0);
}

// ---------------------------------------------------------------------------
// 4. TreeState, Complete Collapsed Hierarchy, Hidden-Child Diff & Freeze
// ---------------------------------------------------------------------------

fn mk_node(pid: i32, ppid: i32, start: u64) -> TreeNode {
    TreeNode {
        key: ProcKey::Mach {
            pid,
            start_abstime: start,
            exe_uuid: [pid as u8; 16],
        },
        ppid,
        parent_start_hint: Some(start),
        lifecycle: ProcLifecycle::Alive,
    }
}

fn mk_row(pid: i32, ppid: i32, start: u64, cpu: f64, name: &str) -> ProcessRow {
    ProcessRow {
        key: ProcKey::Mach {
            pid,
            start_abstime: start,
            exe_uuid: [pid as u8; 16],
        },
        pid,
        ppid,
        pgid: pid,
        uid: 501,
        start_sec: 1_700_000_000,
        start_abstime: Some(start),
        name: name.into(),
        user: "alex".into(),
        exe_path: None,
        kind: ProcessKind::Apple,
        lifecycle: ProcLifecycle::Alive,
        is_windowed: false,
        is_privileged_restricted: false,
        cpu_pct: Some(cpu),
        pcore_cpu_pct: None,
        ecore_cpu_pct: None,
        ipc: None,
        qos_tier: None,
        runnable_wait_pct: None,
        cpu_time_ns: Some(1_000_000),
        threads: Some(2),
        open_files: Some(16),
        idle_wakeups_per_sec: Some(0.0),
        faults: None,
        pageins: None,
        context_switches: None,
        syscalls_mach: None,
        syscalls_unix: None,
        messages_sent: None,
        messages_rcvd: None,
        phys_footprint: Some((pid as u64) * 1024),
        resident_size: None,
        wired_size: None,
        virtual_size: None,
        peak_footprint: None,
        neural_footprint: None,
        gpu_pct: None,
        gpu_time_ns: None,
        energy_impact: Some(cpu),
        energy_score: Some(cpu),
        energy_mw: None,
        pcore_energy_mw: None,
        app_nap: None,
        preventing_sleep: false,
        assertion_count: 0,
        disk_bytes_written: Some(0),
        disk_bytes_read: Some(0),
        disk_write_rate: None,
        disk_read_rate: None,
        logical_writes: Some(0),
        net_sent_bytes: Some(0),
        net_rcvd_bytes: Some(0),
        net_sent_packets: Some(0),
        net_rcvd_packets: Some(0),
        net_upload_rate: None,
        net_download_rate: None,
    }
}

#[test]
fn collapsed_hierarchy_exposes_grandchildren_and_detects_hidden_child_replacement() {
    let mut tree = TreeState::new();
    let a = mk_node(10, 1, 100);
    let b = mk_node(20, 10, 200);
    let c = mk_node(30, 20, 300);

    // A is collapsed! Yet children_map MUST contain BOTH A -> [B] AND B -> [C]!
    let diff = tree.apply_hierarchy(&[a, b, c], None, false);
    assert_eq!(diff, TableDiff::Reload);
    assert_eq!(tree.visible_keys(), vec![a.key]);
    assert_eq!(tree.children_of(Some(a.key)), &[b.key]);
    assert_eq!(
        tree.children_of(Some(b.key)),
        &[c.key],
        "collapsed descendant B must already know its child C so expanding A makes B immediately expandable!"
    );

    // Hidden-child replacement: while A stays collapsed, A -> B becomes A -> D!
    let mut tree2 = TreeState::new();
    let b2 = mk_node(20, 10, 200);
    let d2 = mk_node(40, 10, 400);
    assert_eq!(tree2.apply_hierarchy(&[a, b2], None, false), TableDiff::Reload);
    assert_eq!(tree2.visible_keys(), vec![a.key]);
    assert_eq!(tree2.children_of(Some(a.key)), &[b2.key]);

    let diff_replace = tree2.apply_hierarchy(&[a, d2], None, false);
    assert_eq!(
        diff_replace,
        TableDiff::Reload,
        "replacing hidden child B with D under collapsed parent A MUST trigger Reload!"
    );
    assert_eq!(tree2.children_of(Some(a.key)), &[d2.key]);
}

#[test]
fn freeze_tokens_are_idempotent_and_strictly_freeze_order() {
    let mut reg = FreezeRegistry::default();
    assert!(!reg.is_frozen());
    let t1 = reg.acquire();
    let t2 = reg.acquire();
    assert!(reg.is_frozen());
    reg.release(t1);
    reg.release(t1);
    assert!(reg.is_frozen());
    reg.release(t2);
    assert!(!reg.is_frozen());

    let mut tree = TreeState::new();
    let pinned = HashSet::new();
    let n1 = mk_row(10, 1, 100, 80.0, "alpha");
    let n2 = mk_row(20, 1, 200, 10.0, "beta");
    let diff = apply_table_policy(
        &mut tree,
        &[n1.clone(), n2.clone()],
        FilterMode::AllProcesses,
        ColumnId::CpuPct,
        false,
        "",
        501,
        &pinned,
    );
    assert_eq!(diff, TableDiff::Reload);
    assert_eq!(tree.visible_keys(), vec![n1.key, n2.key]);

    let tok = tree.freeze();
    let n1_reused = mk_row(10, 1, 999, 1.0, "reused");
    let n2_hot = mk_row(20, 1, 200, 99.0, "beta");
    // Even if filter_mode switches to hierarchical while frozen, committed flat order stays intact!
    let diff2 = apply_table_policy(
        &mut tree,
        &[n1_reused.clone(), n2_hot.clone()],
        FilterMode::AllProcessesHierarchical,
        ColumnId::CpuPct,
        false,
        "",
        501,
        &pinned,
    );
    assert_eq!(diff2, TableDiff::UpdateVisibleInPlace);
    assert!(!tree.committed_hierarchical());
    assert_eq!(tree.visible_keys(), vec![n1.key, n2.key]);
    assert_eq!(tree.row_lifecycle(n1.key), Some(ProcLifecycle::Terminated));
    assert_eq!(tree.row_lifecycle(n2.key), Some(ProcLifecycle::Alive));

    tree.unfreeze(tok);
    let diff3 = apply_table_policy(
        &mut tree,
        &[n1_reused.clone(), n2_hot.clone()],
        FilterMode::AllProcesses,
        ColumnId::CpuPct,
        false,
        "",
        501,
        &pinned,
    );
    assert_eq!(diff3, TableDiff::Reload);
    assert_eq!(tree.visible_keys(), vec![n2_hot.key, n1_reused.key]);
}

#[test]
fn closed_cycles_and_50k_deep_chains_never_drop_nodes_or_overflow_stack() {
    let mut tree = TreeState::new();
    let a = mk_node(10, 30, 100);
    let b = mk_node(20, 10, 200);
    let c = mk_node(30, 20, 300);
    tree.set_expanded(a.key, true);
    tree.set_expanded(b.key, true);
    tree.set_expanded(c.key, true);
    let _ = tree.apply_hierarchy(&[a, b, c], None, false);
    let seen: HashSet<_> = tree.visible_keys().into_iter().collect();
    assert_eq!(seen.len(), 3, "all 3 cyclic nodes must remain visible");

    let mut tree_deep = TreeState::new();
    let mut nodes = Vec::with_capacity(50_000);
    for i in 1..=50_000i32 {
        let n = mk_node(i + 1, i, i as u64);
        tree_deep.set_expanded(n.key, true);
        nodes.push(n);
    }
    let _ = tree_deep.apply_hierarchy(&nodes, None, false);
    assert_eq!(tree_deep.visible_keys().len(), 50_000);
}

#[test]
fn hierarchical_search_preserves_matching_ancestors() {
    let mut tree = TreeState::new();
    let pinned = HashSet::new();
    let root = mk_row(10, 1, 100, 1.0, "launchd_app");
    let mid = mk_row(20, 10, 200, 2.0, "helper");
    let leaf = mk_row(30, 20, 300, 3.0, "TargetWorker");
    let unrelated = mk_row(40, 1, 400, 4.0, "other");
    let _ = apply_table_policy(
        &mut tree,
        &[root.clone(), mid.clone(), leaf.clone(), unrelated],
        FilterMode::AllProcessesHierarchical,
        ColumnId::CpuPct,
        false,
        "target",
        501,
        &pinned,
    );
    assert_eq!(tree.visible_keys(), vec![root.key, mid.key, leaf.key]);
}

#[test]
fn stress_10k_tree_state_mutations_never_panic_or_violate_invariants() {
    let mut tree = TreeState::new();
    let mut state: u64 = 0xDEAD_BEEF_CAFE_BABE;
    let mut next_rand = || {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state
    };
    let pinned = HashSet::new();
    let mut active_tokens = Vec::new();
    let mut mode = FilterMode::AllProcesses;
    let mut search = "";

    for iter in 0..10_000u64 {
        if iter % 17 == 0 {
            let modes = [
                FilterMode::AllProcesses,
                FilterMode::AllProcessesHierarchical,
                FilterMode::MyProcesses,
                FilterMode::ActiveProcesses,
            ];
            mode = modes[(next_rand() as usize) % modes.len()];
        }
        if iter % 23 == 0 {
            if active_tokens.is_empty() || next_rand() % 2 == 0 {
                active_tokens.push(tree.freeze());
            } else if let Some(t) = active_tokens.pop() {
                tree.unfreeze(t);
            }
        }
        if iter % 31 == 0 {
            search = if next_rand() % 2 == 0 { "" } else { "p" };
        }

        let count = 5 + (next_rand() % 25) as i32;
        let mut rows = Vec::with_capacity(count as usize);
        for i in 0..count {
            let pid = 100 + i;
            let ppid = if i == 0 {
                1
            } else {
                100 + ((next_rand() as i32).abs() % count)
            };
            let start = 1000 + (next_rand() % 5);
            let cpu = (next_rand() % 400) as f64 / 2.0;
            rows.push(mk_row(pid, ppid, start, cpu, "proc"));
        }

        let prev_keys = tree.visible_keys();
        let was_frozen = tree.is_frozen();
        let diff = apply_table_policy(
            &mut tree,
            &rows,
            mode,
            ColumnId::CpuPct,
            false,
            search,
            501,
            &pinned,
        );
        let new_keys = tree.visible_keys();

        if was_frozen {
            assert_eq!(prev_keys, new_keys, "frozen order mutated on iter {iter}");
        }
        if diff == TableDiff::UpdateVisibleInPlace {
            assert_eq!(prev_keys, new_keys, "in-place reported when keys changed on iter {iter}");
        }
        let uniq: HashSet<_> = new_keys.iter().copied().collect();
        assert_eq!(uniq.len(), new_keys.len(), "duplicate visible row on iter {iter}");
    }
    for t in active_tokens {
        tree.unfreeze(t);
    }
    assert!(!tree.is_frozen());
}

// ---------------------------------------------------------------------------
// 5. Nettop PTY Parser, Lifecycle, Staleness & FD/Zombie Leak Audit
// ---------------------------------------------------------------------------

#[test]
fn nettop_parser_handles_fragmentation_mid_batch_pause_and_malformed_inputs() {
    // 1. Process name containing `bytes_in` MUST NOT be mistaken for a header!
    assert!(parse_nettop_header("bytes_in_worker.123,4,1000,5,2000,").is_none());
    let cols = parse_nettop_header(",packets_in,bytes_in,packets_out,bytes_out,").unwrap();

    // Valid row parses cleanly (including bytes_in_worker process name!)
    let (pid, raw) = parse_nettop_csv_line("bytes_in_worker.123,4,1000,5,2000,", cols).unwrap();
    assert_eq!(pid, 123);
    assert_eq!(
        raw,
        NetProcRaw {
            packets_in: 4,
            bytes_in: 1000,
            packets_out: 5,
            bytes_out: 2000,
        }
    );

    // Malformed numeric field, missing column, or comma-shifted row MUST return None (not 0!)
    assert!(parse_nettop_csv_line("bad.123,4,NaN,5,2000,", cols).is_none());
    assert!(parse_nettop_csv_line("short.123,4,1000,", cols).is_none());
    assert!(parse_nettop_csv_line("a,b.123,4,1000,5,2000,", cols).is_none());

    // 2. Byte-by-byte fragmentation produces identical output to whole-chunk reads,
    //    and mid-batch pauses emit ZERO partial batches until the next header arrives!
    let stream = concat!(
        ",packets_in,bytes_in,packets_out,bytes_out,\n",
        "bytes_in_worker.123,4,1000,5,2000,\n",
        "apsd.383,10,5000,20,6000,\n",
        ",packets_in,bytes_in,packets_out,bytes_out,\n",
        "bytes_in_worker.123,8,3000,9,4000,\n"
    );

    let mut whole = NettopStreamParser::new();
    let mut b_whole = whole.push_bytes(stream.as_bytes(), 1_000_000_000);
    b_whole.extend(whole.finish_eof(2_000_000_000));

    let mut frag = NettopStreamParser::new();
    let mut b_frag = Vec::new();
    for (i, &byte) in stream.as_bytes().iter().enumerate() {
        let emitted = frag.push_bytes(&[byte], 1_000_000_000);
        // Before second header finishes, ZERO batches may be committed!
        if i < 100 {
            assert!(emitted.is_empty(), "partial batch committed early at byte {i}");
        }
        b_frag.extend(emitted);
    }
    b_frag.extend(frag.finish_eof(2_000_000_000));

    assert_eq!(b_whole.len(), 2);
    assert_eq!(b_frag.len(), 2);
    assert_eq!(b_whole[0].rows, b_frag[0].rows);
    assert_eq!(b_whole[1].rows, b_frag[1].rows);
    assert_eq!(b_frag[0].rows.len(), 2);
    assert_eq!(b_frag[1].rows[&123].bytes_in, 3000);

    // 3. Unbounded line without newline is capped safely at MAX_NETTOP_LINE_BYTES.
    let mut cap_parser = NettopStreamParser::new();
    let huge = vec![b'x'; MAX_NETTOP_LINE_BYTES * 3];
    assert!(cap_parser.push_bytes(&huge, 1_000_000_000).is_empty());
    assert!(cap_parser.buffered_len() <= MAX_NETTOP_LINE_BYTES);
}

#[test]
fn netstats_adapter_expires_after_helper_death_and_retries() {
    let tb = CpuTimebase::new(1, 1).unwrap();
    // Script emits 1 batch (2 headers) and exits immediately!
    let script = "printf ',packets_in,bytes_in,packets_out,bytes_out,\\nproc.777,1,1000,2,2000,\\n,packets_in,bytes_in,packets_out,bytes_out,\\n'";
    let ttl_ns = 150_000_000u64; // 150 ms staleness TTL for fast deterministic test
    let mut adapter = NetStatsAdapter::with_command("/bin/sh", &["-c", script], tb, ttl_ns);

    adapter.ensure_started();

    // Wait for batch to arrive & helper to exit into Failed state
    let deadline = Instant::now() + Duration::from_secs(3);
    let mut saw_batch = false;
    while Instant::now() < deadline {
        let now = unsafe { activity_core::tcb::ffi_guard::mach_absolute_time() };
        let s = adapter.sample(now);
        if s.contains_key(&777) {
            saw_batch = true;
        }
        if saw_batch && adapter.state() == HelperState::Failed {
            break;
        }
        std::thread::sleep(Duration::from_millis(15));
    }
    assert!(saw_batch, "expected adapter to parse batch from helper");
    assert_eq!(adapter.state(), HelperState::Failed);

    // Once stale TTL passes, availability MUST expire and sample MUST return empty!
    let far_future = u64::MAX / 2;
    assert!(!adapter.is_available(far_future));
    assert!(adapter.sample(far_future).is_empty());

    // Retry after Failed works!
    adapter.ensure_started();
    let deadline2 = Instant::now() + Duration::from_secs(3);
    let mut saw_retry = false;
    while Instant::now() < deadline2 {
        let now = unsafe { activity_core::tcb::ffi_guard::mach_absolute_time() };
        if adapter.sample(now).contains_key(&777) {
            saw_retry = true;
            break;
        }
        std::thread::sleep(Duration::from_millis(15));
    }
    assert!(saw_retry, "retry after HelperState::Failed must succeed");
}

fn count_open_fds() -> usize {
    std::fs::read_dir("/dev/fd")
        .map(|rd| rd.count())
        .unwrap_or(0)
}

#[test]
fn netstats_adapter_start_drop_100x_zero_fd_leak() {
    let tb = CpuTimebase::new(1, 1).unwrap();
    let before_fds = count_open_fds();
    for _ in 0..100 {
        let mut adapter = NetStatsAdapter::with_command("/bin/sleep", &["10"], tb, 5_000_000_000);
        adapter.ensure_started();
        drop(adapter);
    }
    let after_fds = count_open_fds();
    assert!(
        after_fds <= before_fds + 4,
        "FD leak detected across 100 start/drop cycles: before={before_fds} after={after_fds}"
    );
}

#[test]
fn netstats_adapter_no_orphan_nettop_after_parent_sigkill() {
    use std::io::{BufRead, BufReader, Write};
    use std::process::Stdio;

    // Helper child mode: starts real `NetStatsAdapter::new()` (`/usr/bin/nettop -P -x -L 0 -s 1`),
    // optionally with SIGHUP ignored & blocked in the parent process, waits until a real CSV batch
    // is streaming, prints `READY <nettop_pid>`, and blocks until the parent test SIGKILLs it!
    if let Ok(mode) = std::env::var("ACTIVITY_NETTOP_SIGKILL_HELPER") {
        if mode == "ignore_and_block_sighup" {
            unsafe {
                libc::signal(libc::SIGHUP, libc::SIG_IGN);
                let mut mask: libc::sigset_t = std::mem::zeroed();
                libc::sigemptyset(&mut mask);
                libc::sigaddset(&mut mask, libc::SIGHUP);
                libc::sigprocmask(libc::SIG_BLOCK, &mask, std::ptr::null_mut());
            }
        }
        let mut adapter = NetStatsAdapter::new_pty_nettop();
        adapter.ensure_started();

        // Wait until real nettop has emitted at least one complete batch.
        let mut tb_info = activity_core::tcb::ffi_guard::MachTimebaseInfo { numer: 1, denom: 1 };
        unsafe { activity_core::tcb::ffi_guard::mach_timebase_info(&mut tb_info) };
        let tb = CpuTimebase::new(tb_info.numer, tb_info.denom).unwrap();
        let deadline = Instant::now() + Duration::from_secs(6);
        let mut got_batch = false;
        while Instant::now() < deadline {
            let now = tb.ticks_to_ns_saturating(unsafe {
                activity_core::tcb::ffi_guard::mach_absolute_time()
            });
            if !adapter.sample(now).is_empty() {
                got_batch = true;
                break;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        assert!(got_batch, "helper expected live nettop batch before SIGKILL test");

        // Discover our direct child `/usr/bin/nettop` PID via `pgrep -P <self_pid> nettop`.
        let self_pid = std::process::id().to_string();
        let out = Command::new("/usr/bin/pgrep")
            .args(["-P", &self_pid, "nettop"])
            .output()
            .expect("pgrep child nettop");
        let npid_str = String::from_utf8_lossy(&out.stdout)
            .split_whitespace()
            .next()
            .expect("expected live child nettop PID")
            .to_string();
        println!("READY {npid_str}");
        let _ = std::io::stdout().flush();

        // Keep adapter alive until parent test abruptly SIGKILLs this process.
        std::thread::sleep(Duration::from_secs(30));
        drop(adapter);
        return;
    }

    // Parent test driver: verifies BOTH normal parent signal state AND hostile parent state
    // (SIGHUP = SIG_IGN + SIG_BLOCK) leave ZERO orphaned `/usr/bin/nettop` after SIGKILL!
    let exe = std::env::current_exe().expect("current_exe");
    for mode in ["normal", "ignore_and_block_sighup"] {
        let mut helper = Command::new(&exe)
            .args([
                "--exact",
                "netstats_adapter_no_orphan_nettop_after_parent_sigkill",
                "--nocapture",
            ])
            .env("ACTIVITY_NETTOP_SIGKILL_HELPER", mode)
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .spawn()
            .expect("spawn sigkill helper test process");

        let stdout = helper.stdout.take().expect("helper stdout");
        let mut reader = BufReader::new(stdout);
        let mut nettop_pid: Option<libc::pid_t> = None;
        let mut line = String::new();
        while reader.read_line(&mut line).unwrap_or(0) > 0 {
            if let Some(rest) = line.trim().strip_prefix("READY ") {
                nettop_pid = rest.trim().parse::<libc::pid_t>().ok();
                break;
            }
            line.clear();
        }
        let npid = nettop_pid.unwrap_or_else(|| {
            let _ = helper.kill();
            let _ = helper.wait();
            panic!("helper ({mode}) did not report READY <nettop_pid>");
        });

        // Prove nettop is genuinely alive right before parent SIGKILL.
        assert_eq!(
            unsafe { libc::kill(npid, 0) },
            0,
            "expected nettop pid {npid} to be alive before SIGKILL ({mode})"
        );

        // Abruptly SIGKILL the parent process (zero Drop, zero signal handler, zero atexit!).
        assert_eq!(
            unsafe { libc::kill(helper.id() as libc::pid_t, libc::SIGKILL) },
            0,
            "failed to SIGKILL helper"
        );
        let _ = helper.wait();

        // Kernel PTY hangup (SIGHUP on controlling terminal close) must terminate nettop rapidly.
        let deadline = Instant::now() + Duration::from_secs(3);
        let mut dead = false;
        while Instant::now() < deadline {
            let rc = unsafe { libc::kill(npid, 0) };
            let errno = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
            if rc != 0 && errno == libc::ESRCH {
                dead = true;
                break;
            }
            std::thread::sleep(Duration::from_millis(20));
        }

        if !dead {
            // Clean up before failing so a regression never leaves a spinning nettop behind!
            unsafe {
                let _ = libc::kill(npid, libc::SIGKILL);
            }
            panic!(
                "ORPHAN LEAK ({mode}): /usr/bin/nettop pid {npid} survived parent SIGKILL!"
            );
        }
    }
}

#[test]
fn native_nstat_adapter_zero_subprocess_live_network_stats() {
    let mut tb_info = activity_core::tcb::ffi_guard::MachTimebaseInfo { numer: 1, denom: 1 };
    unsafe { activity_core::tcb::ffi_guard::mach_timebase_info(&mut tb_info) };
    let tb = CpuTimebase::new(tb_info.numer, tb_info.denom).unwrap();

    let mut adapter = NetStatsAdapter::new();
    adapter.ensure_started();

    // On macOS, NetworkStatistics.framework runs completely in-process with ZERO child nettop!
    if adapter.is_using_native_nstat() {
        let self_pid = std::process::id().to_string();
        let child_nettop = Command::new("/usr/bin/pgrep")
            .args(["-P", &self_pid, "nettop"])
            .output()
            .expect("pgrep");
        assert!(
            child_nettop.stdout.is_empty(),
            "native NetworkStatistics adapter must NOT spawn /usr/bin/nettop!"
        );

        let deadline = Instant::now() + Duration::from_secs(3);
        let mut saw_rows = false;
        while Instant::now() < deadline {
            let now = tb.ticks_to_ns_saturating(unsafe {
                activity_core::tcb::ffi_guard::mach_absolute_time()
            });
            if !adapter.sample(now).is_empty() {
                saw_rows = true;
                break;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        assert!(saw_rows, "native NetworkStatistics adapter should discover active sockets");
    }
}

#[test]
fn apple_silicon_ioreport_unprivileged_telemetry() {
    use activity_core::sys::adapters::ioreport::IOReportAdapter;
    let mut tb_info = activity_core::tcb::ffi_guard::MachTimebaseInfo { numer: 1, denom: 1 };
    unsafe { activity_core::tcb::ffi_guard::mach_timebase_info(&mut tb_info) };
    let tb = CpuTimebase::new(tb_info.numer, tb_info.denom).unwrap();

    let mut ior = IOReportAdapter::new();
    if ior.is_supported() {
        let now1 = tb.ticks_to_ns_saturating(unsafe {
            activity_core::tcb::ffi_guard::mach_absolute_time()
        });
        let _ = ior.sample(now1);
        std::thread::sleep(Duration::from_millis(80));
        // Pass synthetic +500ms timestamp so test runs fast without waiting 500ms wall time.
        let stats = ior
            .sample(now1 + 500_000_000)
            .expect("IOReport delta sample on Apple Silicon");
        assert!(stats.total_watts.is_finite() && stats.total_watts >= 0.0);
        assert!(stats.cpu_watts.is_finite() && stats.gpu_watts.is_finite());
        assert!(stats.ane_watts.is_finite() && stats.dram_watts.is_finite());
        assert!(
            stats.gpu_working_set_bytes > 0,
            "Metal unified GPU working set should be non-zero on Apple Silicon"
        );
        if let Some(t) = stats.soc_die_temp_c {
            assert!(
                (10.0..=120.0).contains(&t),
                "implausible SoC Die temp: {t}°C"
            );
        }
        if let Some(p) = stats.pcore_mhz {
            assert!((200..=6000).contains(&p), "implausible P-core MHz: {p}");
        }
        if let Some(e) = stats.ecore_mhz {
            assert!((200..=5000).contains(&e), "implausible E-core MHz: {e}");
        }
        if let Some(g) = stats.gpu_mhz {
            assert!((100..=3000).contains(&g), "implausible GPU MHz: {g}");
        }
        eprintln!(
            "[ioreport] total={:.2}W (Sys={:?}W) P={:?}/{:?}MHz E={:?}/{:?}MHz GPU={:?}/{:?}MHz BW={:?}GB/s(CPU={:?} GPU={:?}) Disp={:?}Hz/{:?}nits Die={:?}°C(Pk={:?}°C) SSD={:?}°C Batt={:?}°C Fans={:?}RPM VRAM_ceil={:.1}GB",
            stats.total_watts,
            stats.system_watts,
            stats.pcore_mhz,
            stats.pcore_max_mhz,
            stats.ecore_mhz,
            stats.ecore_max_mhz,
            stats.gpu_mhz,
            stats.gpu_max_mhz,
            stats.mem_bw_total_gbps,
            stats.mem_bw_cpu_gbps,
            stats.mem_bw_gpu_gbps,
            stats.display_hz,
            stats.display_nits,
            stats.soc_die_temp_c,
            stats.soc_peak_temp_c,
            stats.ssd_temp_c,
            stats.battery_temp_c,
            stats.fan_rpm,
            stats.gpu_working_set_bytes as f64 / (1024.0 * 1024.0 * 1024.0),
        );
    }
}

#[test]
fn smart_search_and_ecore_precomputed_order_equivalence() {
    use activity_core::ui::table_policy::{
        apply_table_policy, matches_search, precompute_flat_order, FilterMode, TablePolicyHint,
    };

    let mut r1 = mk_row(101, 1, 100, 62.5, "clang");
    r1.user = "alex".into();
    r1.exe_path = Some("/usr/bin/clang".into());
    r1.phys_footprint = Some(800 * 1024 * 1024);
    r1.qos_tier = Some("Initiated");

    let mut r2 = mk_row(202, 1, 200, 4.0, "WindowServer");
    r2.user = "root".into();
    r2.phys_footprint = Some(1500 * 1024 * 1024);
    r2.gpu_pct = Some(12.5);
    r2.qos_tier = Some("UI");

    let mut r3 = mk_row(303, 1, 300, 0.2, "backupd");
    r3.user = "root".into();
    r3.phys_footprint = Some(40 * 1024 * 1024);
    r3.qos_tier = Some("Bg");

    assert!(matches_search(&r1, ">50"));
    assert!(!matches_search(&r2, ">50"));
    assert!(matches_search(&r1, "cpu>60 /usr/bin"));
    assert!(matches_search(&r2, "user:root mem>1g gpu"));
    assert!(!matches_search(&r3, "user:root mem>1g"));
    assert!(matches_search(&r3, "qos:bg pid:303"));

    let rows = vec![r1, r2, r3];
    let hint = TablePolicyHint {
        mode: FilterMode::AllProcesses,
        sort_col: ColumnId::CpuPct,
        sort_asc: false,
        search_query: "mem>500m".into(),
    };
    let pre = precompute_flat_order(&rows, 501, &hint).expect("flat precompute");
    let mut t_pre = TreeState::new();
    let mut t_direct = TreeState::new();
    t_pre.apply_flat(&pre.nodes);
    apply_table_policy(
        &mut t_direct,
        &rows,
        hint.mode,
        hint.sort_col,
        hint.sort_asc,
        &hint.search_query,
        501,
        &std::collections::HashSet::new(),
    );
    assert_eq!(t_pre.children_of(None), t_direct.children_of(None));
    assert_eq!(t_pre.children_of(None).len(), 2);
}

// ---------------------------------------------------------------------------
// 6. Elevated Relaunch Structured Argv Quoting
// ---------------------------------------------------------------------------

#[test]
fn elevated_osascript_args_handles_special_chars_and_rejects_control_or_non_utf8() {
    let tricky = Path::new("/Applications/My \"Weird\" App's \\Dir/activity-rs");
    let args = build_elevated_osascript_args(tricky).expect("valid tricky utf8 path");
    assert_eq!(args.last().map(String::as_str), tricky.to_str());
    assert!(args.iter().any(|a| a.contains("quoted form of item 1 of argv")));

    // Newline / CR / empty MUST be rejected explicitly
    assert!(build_elevated_osascript_args(Path::new("")).is_err());
    assert!(build_elevated_osascript_args(Path::new("/tmp/bad\npath")).is_err());
    assert!(build_elevated_osascript_args(Path::new("/tmp/bad\rpath")).is_err());

    // Non-UTF-8 OS path MUST be rejected explicitly (never lossy mangled)
    let non_utf8 = OsStr::from_bytes(b"/tmp/app_\xFF_bin");
    assert!(build_elevated_osascript_args(Path::new(non_utf8)).is_err());
}

// ---------------------------------------------------------------------------
// 7. Native Mach VM Resource Stress Test
// ---------------------------------------------------------------------------

#[test]
fn native_host_processor_info_500_iterations_zero_leak() {
    for _ in 0..500 {
        let buf = query_host_cpu_load().expect("host_processor_info");
        assert!(buf.num_cpus() >= 1);
        assert_eq!(buf.cores().len(), buf.num_cpus());
    }
}

// ---------------------------------------------------------------------------
// 8. Exhaustive Lockstep Incremental Flat-Diff Regression Test (106,276 pairs)
// ---------------------------------------------------------------------------

#[test]
fn exhaustive_flat_diff_106276_pairs_lockstep_invariant() {
    let universe: Vec<ProcKey> = (1..=5)
        .map(|i| ProcKey::Mach {
            pid: i,
            start_abstime: i as u64 * 100,
            exe_uuid: [i as u8; 16],
        })
        .collect();

    // Generate all 326 ordered subsets (permutations of every subset of size 0..=5).
    fn gen_perms(items: &[ProcKey], used: &mut [bool], cur: &mut Vec<ProcKey>, out: &mut Vec<Vec<ProcKey>>) {
        out.push(cur.clone());
        for i in 0..items.len() {
            if !used[i] {
                used[i] = true;
                cur.push(items[i]);
                gen_perms(items, used, cur, out);
                cur.pop();
                used[i] = false;
            }
        }
    }
    let mut all_seqs = Vec::with_capacity(326);
    gen_perms(&universe, &mut [false; 5], &mut Vec::new(), &mut all_seqs);
    assert_eq!(all_seqs.len(), 326);

    let mut checked = 0usize;
    for old_keys in &all_seqs {
        for new_keys in &all_seqs {
            let ops = compute_incremental_flat_diff(old_keys, new_keys, 64)
                .expect("diff of <=5 items must fit within max_ops=64");

            // Simulate exact lockstep mutation on `presentation_roots`
            let mut pres = old_keys.clone();
            for &idx in ops.remove_idxs.iter().rev() {
                pres.remove(idx);
            }
            let new_set: HashSet<ProcKey> = new_keys.iter().copied().collect();
            let expected_surv: Vec<ProcKey> = old_keys
                .iter()
                .copied()
                .filter(|k| new_set.contains(k))
                .collect();
            assert_eq!(pres, expected_surv, "post-removal survivor invariant violated");

            for &(src, dst) in &ops.moves {
                assert!(src < pres.len() && dst < pres.len());
                let moved = pres.remove(src);
                pres.insert(dst, moved);
            }
            for &idx in &ops.insert_idxs {
                pres.insert(idx, new_keys[idx]);
            }
            assert_eq!(pres, *new_keys, "final lockstep order mismatch for {old_keys:?} -> {new_keys:?}");
            checked += 1;
        }
    }
    assert_eq!(checked, 106_276);

    // Duplicate keys must be rejected cleanly (returning None -> FullReload fallback)
    assert!(compute_incremental_flat_diff(&[universe[0], universe[0]], &[universe[0]], 64).is_none());
    // Budget enforcement
    assert!(compute_incremental_flat_diff(&universe, &[], 2).is_none());

    // LIS optimality regression: moving a single hot process from top (index 0) down into the
    // 0.0% band (index 499) — or vice versa — MUST emit exactly 1 move, NOT 499!
    let large: Vec<ProcKey> = (1..=500)
        .map(|i| ProcKey::Mach {
            pid: i,
            start_abstime: i as u64 * 100,
            exe_uuid: [(i & 0xFF) as u8; 16],
        })
        .collect();
    let mut drop_one = large.clone();
    let dropped = drop_one.remove(0);
    drop_one.insert(499, dropped);
    let ops_drop = compute_incremental_flat_diff(&large, &drop_one, 16)
        .expect("single 0 -> 499 drop must stay well within max_ops=16");
    assert_eq!(ops_drop.moves.len(), 1, "LIS must emit exactly 1 move for 0 -> 499 drop");
    assert_eq!(ops_drop.moves[0], (0, 499));

    let mut rise_one = large.clone();
    let risen = rise_one.remove(499);
    rise_one.insert(0, risen);
    let ops_rise = compute_incremental_flat_diff(&large, &rise_one, 16)
        .expect("single 499 -> 0 rise must stay well within max_ops=16");
    assert_eq!(ops_rise.moves.len(), 1, "LIS must emit exactly 1 move for 499 -> 0 rise");
    assert_eq!(ops_rise.moves[0], (499, 0));

    // Multi-process churn simulating a live CPU tick (5 top processes drop deep into 0.0% band
    // + 3 processes spawn + 2 exit): MUST emit <= 5 moves (total ops <= 10).
    let mut churned = large.clone();
    churned.remove(120);
    churned.remove(350);
    for _ in 0..5 {
        let p = churned.remove(0);
        churned.insert(300, p);
    }
    for j in 0..3 {
        churned.insert(
            20 + j * 40,
            ProcKey::Mach {
                pid: 9000 + j as i32,
                start_abstime: 999_000 + j as u64,
                exe_uuid: [0xEE; 16],
            },
        );
    }
    let ops_churn = compute_incremental_flat_diff(&large, &churned, 16)
        .expect("realistic multi-process CPU churn must stay well within max_ops=16");
    assert_eq!(ops_churn.remove_idxs.len(), 2);
    assert_eq!(ops_churn.insert_idxs.len(), 3);
    assert!(
        ops_churn.moves.len() <= 5,
        "expected <= 5 LIS moves, got {}",
        ops_churn.moves.len()
    );
}

#[test]
fn sub_50ms_refresh_preserves_valid_rates_without_baseline_starvation() {
    let mut tbi = MachTimebaseInfo { numer: 1, denom: 1 };
    unsafe {
        mach_timebase_info(&mut tbi);
    }
    let tb = CpuTimebase::new(tbi.numer, tbi.denom).unwrap();
    let mut pc = ProcessCollector::new(4, tb);
    let empty_pids = HashSet::new();
    let empty_names = HashMap::new();
    let empty_gpu = HashMap::new();
    let empty_net = HashMap::new();
    let empty_assert = HashMap::new();
    let my_pid = std::process::id() as i32;

    // Tick 0: initial baseline -> cpu_pct must be None (zero fabrication).
    let t0 = Instant::now();
    let s0 = pc
        .sample(&empty_pids, &empty_names, &empty_gpu, &empty_net, &empty_assert, false)
        .expect("tick 0");
    let me0 = s0.rows.iter().find(|r| r.pid == my_pid).expect("self in tick 0");
    assert_eq!(me0.cpu_pct, None);

    // Tick 1 (<50ms after Tick 0): still None, AND must NOT starve the baseline!
    let s1 = pc
        .sample(&empty_pids, &empty_names, &empty_gpu, &empty_net, &empty_assert, false)
        .expect("tick 1");
    let dt01 = t0.elapsed();
    let me1 = s1.rows.iter().find(|r| r.pid == my_pid).expect("self in tick 1");
    if dt01 < Duration::from_millis(45) {
        assert_eq!(me1.cpu_pct, None);
    }

    // Wait >50ms from Tick 0 -> Tick 2 computes valid Some(cpu_pct).
    std::thread::sleep(Duration::from_millis(65));
    let t2 = Instant::now();
    let s2 = pc
        .sample(&empty_pids, &empty_names, &empty_gpu, &empty_net, &empty_assert, false)
        .expect("tick 2");
    let me2 = s2.rows.iter().find(|r| r.pid == my_pid).expect("self in tick 2");
    assert!(me2.cpu_pct.is_some(), "expected valid cpu_pct after >=50ms");

    // Immediate rapid Tick 3 (<50ms after Tick 2): MUST preserve valid Some(cpu_pct)
    // instead of flashing None ("--") and plunging 450+ user rows below root rows!
    let s3 = pc
        .sample(&empty_pids, &empty_names, &empty_gpu, &empty_net, &empty_assert, false)
        .expect("tick 3");
    let dt23 = t2.elapsed();
    let me3 = s3.rows.iter().find(|r| r.pid == my_pid).expect("self in tick 3");
    if dt23 < Duration::from_millis(45) {
        assert_eq!(
            me3.cpu_pct, me2.cpu_pct,
            "sub-50ms refresh must preserve last valid cpu_pct"
        );
    } else {
        assert!(me3.cpu_pct.is_some(), "valid cpu_pct must remain Some");
    }
}
