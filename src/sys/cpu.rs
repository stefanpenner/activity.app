//! Per-core and aggregate CPU load collector with P-core/E-core topology discovery.

use crate::model::{CoreLoadSample, CpuTopology, SystemCpuStats};
use crate::tcb::ffi_guard::{
    query_host_cpu_load, CPU_STATE_IDLE, CPU_STATE_MAX, CPU_STATE_NICE, CPU_STATE_SYSTEM,
    CPU_STATE_USER,
};
use crate::tcb::math::wrapping_u32_delta;
use std::ffi::CString;

fn sysctl_u32(name: &str) -> Option<u32> {
    let cname = CString::new(name).ok()?;
    let mut val: u32 = 0;
    let mut len = std::mem::size_of::<u32>();
    let ret = unsafe {
        libc::sysctlbyname(
            cname.as_ptr(),
            (&mut val as *mut u32).cast(),
            &mut len,
            std::ptr::null_mut(),
            0,
        )
    };
    if ret == 0 { Some(val) } else { None }
}

fn sysctl_string(name: &str) -> Option<String> {
    let cname = CString::new(name).ok()?;
    let mut len: usize = 0;
    let ret = unsafe {
        libc::sysctlbyname(
            cname.as_ptr(),
            std::ptr::null_mut(),
            &mut len,
            std::ptr::null_mut(),
            0,
        )
    };
    if ret != 0 || len == 0 || len > 512 {
        return None;
    }
    let mut buf = vec![0u8; len];
    let ret2 = unsafe {
        libc::sysctlbyname(
            cname.as_ptr(),
            buf.as_mut_ptr().cast(),
            &mut len,
            std::ptr::null_mut(),
            0,
        )
    };
    if ret2 != 0 {
        return None;
    }
    Some(crate::tcb::ffi_guard::c_bytes_to_lossy_str(&buf[..len]))
}

pub fn detect_topology() -> CpuTopology {
    let total = sysctl_u32("hw.ncpu").unwrap_or(1).max(1) as usize;
    let perf = sysctl_u32("hw.perflevel0.logicalcpu").unwrap_or(0) as usize;
    let eff = sysctl_u32("hw.perflevel1.logicalcpu").unwrap_or(0) as usize;
    let perf_name = sysctl_string("hw.perflevel0.name").unwrap_or_else(|| "Performance".into());
    let eff_name = sysctl_string("hw.perflevel1.name").unwrap_or_else(|| "Efficiency".into());
    if perf + eff == total && perf > 0 {
        CpuTopology {
            total_cores: total,
            perf_cores: perf,
            eff_cores: eff,
            perf_name,
            eff_name,
        }
    } else {
        CpuTopology {
            total_cores: total,
            perf_cores: total,
            eff_cores: 0,
            perf_name: "Core".into(),
            eff_name: String::new(),
        }
    }
}

pub struct CpuCollector {
    prev_ticks: Vec<[u32; CPU_STATE_MAX]>,
}

impl CpuCollector {
    pub fn new() -> Self {
        let prev_ticks = query_host_cpu_load()
            .map(|b| b.cores().to_vec())
            .unwrap_or_default();
        Self { prev_ticks }
    }

    /// Invalidates the baseline without performing a syscall; re-seeds on next read.
    pub fn invalidate_baseline(&mut self) {
        self.prev_ticks.clear();
    }

    pub fn sample(
        &mut self,
        total_threads: Option<u64>,
        threads_partial: bool,
        total_processes: Option<usize>,
    ) -> SystemCpuStats {
        let Ok(buf) = query_host_cpu_load() else {
            return SystemCpuStats {
                system_pct: 0.0,
                user_pct: 0.0,
                idle_pct: 100.0,
                per_core: Vec::new(),
                total_threads,
                threads_partial,
                total_processes,
            };
        };

        let cores = buf.cores();
        if self.prev_ticks.len() != cores.len() {
            self.prev_ticks = cores.to_vec();
            return SystemCpuStats {
                system_pct: 0.0,
                user_pct: 0.0,
                idle_pct: 100.0,
                per_core: vec![CoreLoadSample::default(); cores.len()],
                total_threads,
                threads_partial,
                total_processes,
            };
        }

        let mut per_core = Vec::with_capacity(cores.len());
        let mut tot_user: u64 = 0;
        let mut tot_sys: u64 = 0;
        let mut tot_idle: u64 = 0;

        for (curr, prev) in cores.iter().zip(self.prev_ticks.iter()) {
            let du = wrapping_u32_delta(prev[CPU_STATE_USER], curr[CPU_STATE_USER]) as u64
                + wrapping_u32_delta(prev[CPU_STATE_NICE], curr[CPU_STATE_NICE]) as u64;
            let ds = wrapping_u32_delta(prev[CPU_STATE_SYSTEM], curr[CPU_STATE_SYSTEM]) as u64;
            let di = wrapping_u32_delta(prev[CPU_STATE_IDLE], curr[CPU_STATE_IDLE]) as u64;
            let sum = du + ds + di;
            if sum > 0 {
                let inv = 100.0 / (sum as f64);
                per_core.push(CoreLoadSample {
                    system_pct: (ds as f64 * inv) as f32,
                    user_pct: (du as f64 * inv) as f32,
                });
            } else {
                per_core.push(CoreLoadSample::default());
            }
            tot_user += du;
            tot_sys += ds;
            tot_idle += di;
        }

        self.prev_ticks.clear();
        self.prev_ticks.extend_from_slice(cores);

        let grand = tot_user + tot_sys + tot_idle;
        let (system_pct, user_pct, idle_pct) = if grand > 0 {
            let inv = 100.0 / (grand as f64);
            (
                tot_sys as f64 * inv,
                tot_user as f64 * inv,
                tot_idle as f64 * inv,
            )
        } else {
            (0.0, 0.0, 100.0)
        };

        SystemCpuStats {
            system_pct,
            user_pct,
            idle_pct,
            per_core,
            total_threads,
            threads_partial,
            total_processes,
        }
    }
}
