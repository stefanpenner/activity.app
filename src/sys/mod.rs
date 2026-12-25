//! Unified macOS TelemetryCollector with demand-driven `SampleMask`,
//! independent per-collector timestamps, and `ProcessObservation::{Fresh, Stale, Unavailable}`.

pub mod adapters;
pub mod cpu;
pub mod disk;
pub mod energy;
pub mod inspector;
pub mod memory;
pub mod network;
pub mod processes;

use crate::model::{
    CoreLoadSample, CpuTopology, DualPoint, GpuPoint, HistorySnapshot, PressurePoint,
    ProcessObservation, ProcessSnapshot, SystemEnergyStats, SystemSnapshot, HISTORY_LEN,
};
use crate::sys::adapters::gpu::GpuAdapter;
use crate::sys::adapters::ioreport::IOReportAdapter;
use crate::sys::adapters::netstats::NetStatsAdapter;
use crate::sys::cpu::{detect_topology, CpuCollector};
use crate::sys::disk::DiskCollector;
use crate::sys::energy::EnergyCollector;
use crate::sys::memory::MemoryCollector;
use crate::sys::network::NetworkCollector;
use crate::sys::processes::ProcessCollector;
use crate::tcb::ffi_guard::{mach_continuous_time, mach_timebase_info, MachTimebaseInfo};
use crate::tcb::math::{BoundedHistory, CpuTimebase, MemoryPressureLevel, MAX_SAMPLE_DT_NS};
use std::collections::{HashMap, HashSet};
use std::num::NonZeroUsize;
use std::sync::Arc;
use std::time::Instant;

/// Demand-driven bitmask controlling which optional collectors execute on a tick.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct SampleMask {
    pub need_processes: bool,
    pub need_per_proc_gpu: bool,
    pub need_sys_gpu: bool,
    pub need_assertions: bool,
    pub need_power: bool,
    pub need_taskall: bool,
    pub need_disk: bool,
    pub need_network: bool,
}

impl SampleMask {
    pub fn all() -> Self {
        Self {
            need_processes: true,
            need_per_proc_gpu: true,
            need_sys_gpu: true,
            need_assertions: true,
            need_power: true,
            need_taskall: true,
            need_disk: true,
            need_network: true,
        }
    }

    pub fn cpu_minimal() -> Self {
        Self {
            need_processes: true,
            need_per_proc_gpu: false,
            need_sys_gpu: false,
            need_assertions: false,
            need_power: false,
            need_taskall: true,
            need_disk: false,
            need_network: false,
        }
    }

    /// Host-only mask for hidden menu-bar/Dock-only telemetry (zero per-process enumeration).
    pub fn host_only() -> Self {
        Self {
            need_processes: false,
            need_per_proc_gpu: false,
            need_sys_gpu: false,
            need_assertions: false,
            need_power: false,
            need_taskall: false,
            need_disk: false,
            need_network: false,
        }
    }
}

#[derive(Copy, Clone, Debug, Default)]
pub struct SampleTimings {
    pub gpu_us: u64,
    pub assertions_us: u64,
    pub procs_us: u64,
    pub cpu_us: u64,
    pub mem_us: u64,
    pub disk_us: u64,
    pub net_us: u64,
    pub energy_us: u64,
    pub total_us: u64,
}

/// Pure state transition separating process enumeration validity from system telemetry.
/// On `Ok(ps)` updates `last_good` and returns `ProcessObservation::Fresh`.
/// On `Err(())` preserves `last_good` as `ProcessObservation::Stale`, or `Unavailable` if none.
pub fn resolve_process_observation(
    last_good: &mut Option<Arc<ProcessSnapshot>>,
    res: Result<ProcessSnapshot, ()>,
) -> ProcessObservation {
    match res {
        Ok(ps) => {
            let arc = Arc::new(ps);
            *last_good = Some(Arc::clone(&arc));
            ProcessObservation::Fresh(arc)
        }
        Err(()) => match last_good {
            Some(prev) => ProcessObservation::Stale(Arc::clone(prev)),
            None => ProcessObservation::Unavailable,
        },
    }
}

pub struct TelemetryCollector {
    topology: CpuTopology,
    timebase: CpuTimebase,
    is_elevated: bool,
    my_uid: u32,

    cpu: CpuCollector,
    memory: MemoryCollector,
    disk: DiskCollector,
    network: NetworkCollector,
    energy: EnergyCollector,
    gpu: GpuAdapter,
    ioreport: Option<IOReportAdapter>,
    netstats: NetStatsAdapter,
    processes: ProcessCollector,

    last_good_procs: Option<Arc<ProcessSnapshot>>,
    last_abs_ns: u64,
    last_cont_ns: u64,
    last_power_sample: Instant,
    cached_power: SystemEnergyStats,
    pub last_timings: SampleTimings,

    hist_cpu_total: BoundedHistory<CoreLoadSample>,
    hist_cpu_cores: Vec<BoundedHistory<CoreLoadSample>>,
    hist_mem_pressure: BoundedHistory<PressurePoint>,
    hist_energy: BoundedHistory<f32>,
    hist_battery: BoundedHistory<f32>,
    hist_disk_io: BoundedHistory<DualPoint>,
    hist_disk_data: BoundedHistory<DualPoint>,
    hist_net_packets: BoundedHistory<DualPoint>,
    hist_net_data: BoundedHistory<DualPoint>,
    hist_gpu: BoundedHistory<GpuPoint>,
    hist_soc_watts: BoundedHistory<f32>,
    hist_mem_bw_gbps: BoundedHistory<f32>,
}

impl TelemetryCollector {
    pub fn new() -> Self {
        let topology = detect_topology();
        let mut tb = MachTimebaseInfo { numer: 1, denom: 1 };
        unsafe {
            mach_timebase_info(&mut tb);
        }
        let timebase = CpuTimebase::new(tb.numer, tb.denom)
            .unwrap_or_else(|| CpuTimebase::new(1, 1).unwrap());

        let cap = NonZeroUsize::new(HISTORY_LEN).unwrap();
        let processes = ProcessCollector::new(topology.total_cores, timebase);
        let now_abs = processes.now_abs_ns();
        let now_cont = timebase.ticks_to_ns_saturating(unsafe { mach_continuous_time() });

        let hist_cpu_cores = (0..topology.total_cores)
            .map(|_| BoundedHistory::new(cap))
            .collect();

        Self {
            is_elevated: unsafe { libc::geteuid() == 0 },
            my_uid: unsafe { libc::getuid() },
            cpu: CpuCollector::new(),
            memory: MemoryCollector::new(),
            disk: DiskCollector::new(),
            network: NetworkCollector::new(),
            energy: EnergyCollector::new(),
            gpu: GpuAdapter::new(),
            ioreport: None,
            netstats: NetStatsAdapter::new(),
            processes,
            topology,
            timebase,
            last_good_procs: None,
            last_abs_ns: now_abs,
            last_cont_ns: now_cont,
            last_power_sample: Instant::now() - std::time::Duration::from_secs(60),
            cached_power: SystemEnergyStats::default(),
            last_timings: SampleTimings::default(),
            hist_cpu_total: BoundedHistory::new(cap),
            hist_cpu_cores,
            hist_mem_pressure: BoundedHistory::new(cap),
            hist_energy: BoundedHistory::new(cap),
            hist_battery: BoundedHistory::new(cap),
            hist_disk_io: BoundedHistory::new(cap),
            hist_disk_data: BoundedHistory::new(cap),
            hist_net_packets: BoundedHistory::new(cap),
            hist_net_data: BoundedHistory::new(cap),
            hist_gpu: BoundedHistory::new(cap),
            hist_soc_watts: BoundedHistory::new(cap),
            hist_mem_bw_gbps: BoundedHistory::new(cap),
        }
    }

    pub fn set_hold_exited_spikes(&mut self, enabled: bool) {
        self.processes.set_hold_exited_spikes(enabled);
    }

    pub fn enable_per_proc_network(&mut self) {
        self.netstats.ensure_started();
    }

    pub fn clear_cpu_history(&mut self) {
        self.hist_cpu_total.clear();
        for c in &mut self.hist_cpu_cores {
            c.clear();
        }
    }

    pub fn sample(
        &mut self,
        windowed_pids: &HashSet<i32>,
        app_names: &HashMap<i32, Arc<str>>,
    ) -> SystemSnapshot {
        self.sample_with_mask(windowed_pids, app_names, SampleMask::all())
    }

    pub fn sample_with_mask(
        &mut self,
        windowed_pids: &HashSet<i32>,
        app_names: &HashMap<i32, Arc<str>>,
        mask: SampleMask,
    ) -> SystemSnapshot {
        let t0 = Instant::now();
        let now_abs = self.processes.now_abs_ns();
        let now_cont = self
            .timebase
            .ticks_to_ns_saturating(unsafe { mach_continuous_time() });

        let dt_abs = now_abs.saturating_sub(self.last_abs_ns);
        let dt_cont = now_cont.saturating_sub(self.last_cont_ns);

        // Single discontinuity detector: invalidates baselines without touching masked collectors!
        let discontinuity =
            dt_abs > MAX_SAMPLE_DT_NS || dt_cont.saturating_sub(dt_abs) > 2_000_000_000;
        if discontinuity {
            self.cpu.invalidate_baseline();
            self.disk.invalidate_baseline();
            self.network.invalidate_baseline();
            self.gpu.invalidate_baseline();
            if let Some(ref mut ior) = self.ioreport {
                ior.invalidate_baseline();
            }
            self.netstats.invalidate_baseline(now_abs);
            self.processes.invalidate_baselines();
        }

        self.last_abs_ns = now_abs;
        self.last_cont_ns = now_cont;

        let tg = Instant::now();
        let (gpu_stats, gpu_per_proc) = self.gpu.sample(
            now_abs,
            mask.need_sys_gpu,
            mask.need_processes && mask.need_per_proc_gpu,
        );
        let gpu_us = tg.elapsed().as_micros() as u64;

        let net_avail = self.netstats.is_available(now_abs);
        let net_per_proc = if mask.need_processes && net_avail {
            self.netstats.sample(now_abs)
        } else {
            if !mask.need_processes {
                self.netstats.invalidate_baseline(now_abs);
            }
            HashMap::new()
        };

        let ta = Instant::now();
        let assertions = if mask.need_processes && mask.need_assertions {
            self.energy.sample_assertions()
        } else {
            HashMap::new()
        };
        let assertions_us = ta.elapsed().as_micros() as u64;

        let tp = Instant::now();
        let proc_obs = if mask.need_processes {
            let proc_res = self.processes.sample(
                windowed_pids,
                app_names,
                &gpu_per_proc,
                &net_per_proc,
                &assertions,
                mask.need_taskall,
            );
            resolve_process_observation(&mut self.last_good_procs, proc_res)
        } else {
            self.processes.invalidate_baselines();
            match &self.last_good_procs {
                Some(prev) => ProcessObservation::Stale(Arc::clone(prev)),
                None => ProcessObservation::Unavailable,
            }
        };
        let procs_us = tp.elapsed().as_micros() as u64;

        let (total_threads, threads_partial, total_processes, total_energy_impact) =
            match proc_obs.snapshot() {
                Some(ps) => (
                    Some(ps.total_threads),
                    ps.threads_partial,
                    Some(ps.rows.len()),
                    ps.total_energy_impact,
                ),
                None => (None, true, None, 0.0),
            };

        let tc = Instant::now();
        let cpu_stats = self
            .cpu
            .sample(total_threads, threads_partial, total_processes);
        let cpu_us = tc.elapsed().as_micros() as u64;

        let tm = Instant::now();
        let (mem_stats, mem_pressure_ratio_pct) = self.memory.sample();
        let mem_us = tm.elapsed().as_micros() as u64;

        let td = Instant::now();
        let disk_stats = if mask.need_disk {
            self.disk.sample(now_abs)
        } else {
            self.disk.invalidate_baseline();
            Default::default()
        };
        let disk_us = td.elapsed().as_micros() as u64;

        let tn = Instant::now();
        let net_stats = if mask.need_network {
            self.network.sample(now_abs, net_avail)
        } else {
            self.network.invalidate_baseline();
            Default::default()
        };
        let net_us = tn.elapsed().as_micros() as u64;

        let te = Instant::now();
        let energy_stats = if mask.need_power || self.last_power_sample.elapsed().as_secs() >= 10 {
            self.last_power_sample = Instant::now();
            self.cached_power = self.energy.sample_power(total_energy_impact);
            self.cached_power.clone()
        } else {
            let mut c = self.cached_power.clone();
            c.total_energy_impact = total_energy_impact;
            c
        };
        let soc_stats = if mask.need_power {
            let ior = self.ioreport.get_or_insert_with(IOReportAdapter::new);
            if ior.is_supported() {
                ior.sample(now_abs)
            } else {
                None
            }
        } else {
            if let Some(ref mut ior) = self.ioreport {
                ior.invalidate_baseline();
            }
            None
        };
        let energy_us = te.elapsed().as_micros() as u64;

        self.hist_cpu_total.push(CoreLoadSample {
            system_pct: cpu_stats.system_pct as f32,
            user_pct: cpu_stats.user_pct as f32,
        });
        for (i, sample) in cpu_stats.per_core.iter().enumerate() {
            if let Some(h) = self.hist_cpu_cores.get_mut(i) {
                h.push(*sample);
            }
        }
        let pl_code = match mem_stats.pressure_level {
            MemoryPressureLevel::Normal => 0,
            MemoryPressureLevel::Warning => 1,
            MemoryPressureLevel::Critical => 2,
        };
        self.hist_mem_pressure.push(PressurePoint {
            ratio_pct: mem_pressure_ratio_pct as f32,
            level: pl_code,
        });
        // Never append fabricated zero process-derived energy samples on stale/unavailable ticks!
        if proc_obs.is_fresh() {
            self.hist_energy.push(total_energy_impact as f32);
        }
        self.hist_battery.push(energy_stats.battery_pct as f32);
        if mask.need_disk {
            self.hist_disk_io.push(DualPoint {
                a: disk_stats.reads_per_sec as f32,
                b: disk_stats.writes_per_sec as f32,
            });
            self.hist_disk_data.push(DualPoint {
                a: disk_stats.read_bytes_per_sec as f32,
                b: disk_stats.write_bytes_per_sec as f32,
            });
        }
        if mask.need_network {
            self.hist_net_packets.push(DualPoint {
                a: net_stats.packets_in_per_sec as f32,
                b: net_stats.packets_out_per_sec as f32,
            });
            self.hist_net_data.push(DualPoint {
                a: net_stats.download_bytes_per_sec as f32,
                b: net_stats.upload_bytes_per_sec as f32,
            });
        }
        if mask.need_sys_gpu {
            self.hist_gpu.push(GpuPoint {
                device: gpu_stats.device_util_pct as f32,
                renderer: gpu_stats.renderer_util_pct as f32,
                tiler: gpu_stats.tiler_util_pct as f32,
            });
        }
        if let Some(soc) = soc_stats {
            if soc.total_watts.is_finite() && soc.total_watts >= 0.0 {
                self.hist_soc_watts.push(soc.total_watts as f32);
            }
            if let Some(bw) = soc.mem_bw_total_gbps {
                if bw.is_finite() && bw >= 0.0 {
                    self.hist_mem_bw_gbps.push(bw);
                }
            }
        }

        let history = HistorySnapshot {
            cpu_total: self.hist_cpu_total.to_vec(),
            cpu_per_core: self.hist_cpu_cores.iter().map(|h| h.to_vec()).collect(),
            memory_pressure: self.hist_mem_pressure.to_vec(),
            energy_impact: self.hist_energy.to_vec(),
            battery_pct: self.hist_battery.to_vec(),
            disk_io: self.hist_disk_io.to_vec(),
            disk_data: self.hist_disk_data.to_vec(),
            net_packets: self.hist_net_packets.to_vec(),
            net_data: self.hist_net_data.to_vec(),
            gpu: self.hist_gpu.to_vec(),
            soc_watts: self.hist_soc_watts.to_vec(),
            mem_bw_gbps: self.hist_mem_bw_gbps.to_vec(),
        };

        let total_us = t0.elapsed().as_micros() as u64;
        self.last_timings = SampleTimings {
            gpu_us,
            assertions_us,
            procs_us,
            cpu_us,
            mem_us,
            disk_us,
            net_us,
            energy_us,
            total_us,
        };

        SystemSnapshot {
            sample_duration_us: total_us,
            is_elevated: self.is_elevated,
            my_uid: self.my_uid,
            topology: self.topology.clone(),
            cpu: cpu_stats,
            memory: mem_stats,
            memory_pressure_ratio_pct: mem_pressure_ratio_pct,
            disk: disk_stats,
            network: net_stats,
            gpu: gpu_stats,
            energy: energy_stats,
            soc: soc_stats,
            processes: proc_obs,
            precomputed_flat: None,
            history,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{SampleMask, TelemetryCollector};
    use crate::model::ProcessObservation;
    use std::collections::{HashMap, HashSet};

    #[test]
    fn host_only_mask_skips_process_enumeration_and_preserves_stale_state() {
        let mut col = TelemetryCollector::new();
        let pids = HashSet::new();
        let names = HashMap::new();

        // Before any process sample, host_only yields Unavailable (never fabricated Fresh)
        let s0 = col.sample_with_mask(&pids, &names, SampleMask::host_only());
        assert!(matches!(s0.processes, ProcessObservation::Unavailable));
        assert!(s0.memory.total_memory > 0);
        assert!(s0.history.energy_impact.is_empty());

        // After a real process sample, subsequent host_only ticks preserve Stale without enumerating
        let s1 = col.sample_with_mask(&pids, &names, SampleMask::cpu_minimal());
        assert!(matches!(s1.processes, ProcessObservation::Fresh(_)));
        assert!(!s1.process_rows().is_empty());

        let s2 = col.sample_with_mask(&pids, &names, SampleMask::host_only());
        assert!(matches!(s2.processes, ProcessObservation::Stale(_)));
        assert_eq!(s2.history.energy_impact.len(), s1.history.energy_impact.len());
    }

    #[test]
    fn masked_power_and_processes_invalidate_baselines_with_no_stale_delta_on_resume() {
        let mut col = TelemetryCollector::new();
        let pids = HashSet::new();
        let names = HashMap::new();

        // Prime IOReport adapter via a power-enabled tick.
        let mut power_mask = SampleMask::host_only();
        power_mask.need_power = true;
        let _ = col.sample_with_mask(&pids, &names, power_mask);
        assert!(col.ioreport.is_some());

        // Mask off power & processes: both IOReport and NetStats baselines must be invalidated.
        let masked_snap = col.sample_with_mask(&pids, &names, SampleMask::host_only());
        assert!(masked_snap.soc.is_none());
        assert!(!col.netstats.is_available(col.last_abs_ns));

        // Immediately resuming need_power must reacquire a fresh baseline (soc == None),
        // never returning a stale delta from before the masked-off period.
        let resumed_power = col.sample_with_mask(&pids, &names, power_mask);
        assert!(resumed_power.soc.is_none());

        // Resuming need_processes must also start cleanly without stale netstats rates.
        let resumed_procs = col.sample_with_mask(&pids, &names, SampleMask::cpu_minimal());
        assert!(matches!(resumed_procs.processes, ProcessObservation::Fresh(_)));
    }
}
