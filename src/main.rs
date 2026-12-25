use activity_core::model::{TabKind, UpdateInterval};
use activity_core::sampler::SamplerHandle;
use activity_core::sys::{SampleMask, TelemetryCollector};
use activity_core::ui::controller::{run_app, StartupConfig};
use activity_core::ui::prefs::Prefs;
use std::collections::{HashMap, HashSet};
use std::time::Duration;

fn run_bench_sample() {
    let mut col = TelemetryCollector::new();
    let empty_pids = HashSet::new();
    let empty_names = HashMap::new();
    let _ = col.sample_with_mask(&empty_pids, &empty_names, SampleMask::all());
    std::thread::sleep(Duration::from_millis(80));

    for (label, mask) in [
        ("SampleMask::all()        ", SampleMask::all()),
        ("SampleMask::cpu_minimal()", SampleMask::cpu_minimal()),
    ] {
        let mut totals = Vec::with_capacity(15);
        let mut last_t = col.last_timings;
        let mut nprocs = 0;
        for _ in 0..15 {
            let snap = col.sample_with_mask(&empty_pids, &empty_names, mask);
            nprocs = snap.process_rows().len();
            totals.push(col.last_timings.total_us);
            last_t = col.last_timings;
            std::thread::sleep(Duration::from_millis(60));
        }
        totals.sort_unstable();
        let p50 = totals[totals.len() / 2];
        let p95 = totals[(totals.len() * 95) / 100];
        println!(
            "{label}: p50={:.2}ms p95={:.2}ms ({nprocs} procs) | breakdown: procs={}us gpu={}us assert={}us cpu={}us mem={}us disk={}us net={}us eng={}us",
            p50 as f64 / 1000.0,
            p95 as f64 / 1000.0,
            last_t.procs_us,
            last_t.gpu_us,
            last_t.assertions_us,
            last_t.cpu_us,
            last_t.mem_us,
            last_t.disk_us,
            last_t.net_us,
            last_t.energy_us,
        );
    }
}

fn main() {
    let mut tab_override = None;
    let mut interval_override = None;
    let mut always_sample = false;

    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "-h" | "--help" => {
                println!(
                    "activity-rs — Ultra-fast native macOS Activity Monitor\n\n\
                     USAGE:\n  activity-rs [OPTIONS]\n\n\
                     OPTIONS:\n  \
                     --tab <cpu|memory|energy|disk|network>  Start on a specific tab\n  \
                     --interval <ms>                         Refresh interval (500, 1000, 2000, 5000)\n  \
                     --always-sample                         Keep sampling even when window is occluded/hidden\n  \
                     --bench-sample                          Print per-collector telemetry timings and exit\n  \
                     -h, --help                              Show this help\n  \
                     -V, --version                           Show version"
                );
                return;
            }
            #[cfg(feature = "ui-fuzzer")]
            "--fuzz-ui" => {
                let iters = args
                    .next()
                    .and_then(|v| v.parse::<usize>().ok())
                    .unwrap_or(600);
                activity_core::ui::fuzzer::run_ui_fuzz_suite(iters, 0xA11CE_F00D_u64);
                return;
            }
            #[cfg(feature = "ui-fuzzer")]
            "--demo-screenshot" => {
                let out = args
                    .next()
                    .unwrap_or_else(|| "assets/screenshot-cpu.png".to_string());
                activity_core::ui::fuzzer::render_synthetic_demo_screenshot(&out);
                return;
            }
            "--always-sample" => {
                always_sample = true;
            }
            "-V" | "--version" => {
                println!("activity-rs {}", env!("CARGO_PKG_VERSION"));
                return;
            }
            "--bench-sample" => {
                run_bench_sample();
                return;
            }
            "--tab" => {
                if let Some(v) = args.next() {
                    tab_override = match v.to_ascii_lowercase().as_str() {
                        "cpu" => Some(TabKind::Cpu),
                        "memory" | "mem" => Some(TabKind::Memory),
                        "energy" => Some(TabKind::Energy),
                        "disk" => Some(TabKind::Disk),
                        "network" | "net" => Some(TabKind::Network),
                        _ => None,
                    };
                }
            }
            "--interval" => {
                if let Some(v) = args.next() {
                    if let Ok(ms) = v.parse::<u64>() {
                        interval_override = Some(UpdateInterval::from_millis(ms));
                    }
                }
            }
            _ => {}
        }
    }

    // LINE-1 PRE-WARM: Start background telemetry baseline + 110ms burst BEFORE AppKit
    // window initialization so Frame 1 ALREADY displays real % CPU & all dimensions!
    let tab = tab_override.unwrap_or_else(Prefs::load_tab);
    let interval = interval_override.unwrap_or_else(Prefs::load_interval);
    let initial_mask = SampleMask {
        need_processes: true,
        need_per_proc_gpu: tab == TabKind::Cpu,
        need_sys_gpu: false,
        need_assertions: tab == TabKind::Energy,
        need_power: tab == TabKind::Energy,
        need_taskall: matches!(tab, TabKind::Cpu | TabKind::Memory),
        need_disk: tab == TabKind::Disk,
        need_network: tab == TabKind::Network,
    };
    let (sort_col, sort_asc) = Prefs::load_sort(tab);
    let initial_hint = activity_core::ui::table_policy::TablePolicyHint {
        mode: Prefs::load_filter_mode(),
        sort_col,
        sort_asc,
        search_query: String::new(),
    };
    let prewarmed = SamplerHandle::start_prewarm_with_hint(interval, initial_mask, Some(initial_hint));

    run_app(StartupConfig {
        tab,
        interval,
        prewarmed_sampler: Some(prewarmed),
        always_sample,
    });
}
