//! System VM memory & pressure collector using host_page_size, host_statistics64,
//! vm.swapusage, and kern.memorystatus_vm_pressure_level.
//! Note: `compute_memory_pressure_ratio_pct` is a non-TCB UI plotting heuristic.

use crate::tcb::ffi_guard::{
    host_page_size, host_statistics64, mach_host_self, mach_port_deallocate, mach_task_self,
    XswUsage, HOST_VM_INFO64, KERN_SUCCESS,
};
use crate::tcb::math::{
    compute_memory_stats, ComputedMemoryStats, MemoryPressureLevel, VmRawCounts,
};
use std::ffi::CString;
use std::mem::{size_of, MaybeUninit};

/// Documented UI plotting heuristic (outside `src/tcb/`) mapping kernel pressure level
/// and wired/compressed/swap proportions into `0.0..=100.0` for the Memory Pressure chart.
pub fn compute_memory_pressure_ratio_pct(stats: &ComputedMemoryStats) -> f64 {
    if stats.total_memory == 0 {
        return 0.0;
    }
    let weighted = stats
        .wired_memory
        .saturating_add(stats.compressed_memory.saturating_mul(2))
        .saturating_add(stats.swap_used) as f64;
    let base = (weighted / (stats.total_memory as f64) * 100.0).clamp(0.0, 100.0);
    match stats.pressure_level {
        MemoryPressureLevel::Critical => base.max(75.0),
        MemoryPressureLevel::Warning => base.max(45.0),
        MemoryPressureLevel::Normal => base.min(70.0),
    }
}

pub struct MemoryCollector {
    page_size: u64,
    total_bytes: u64,
    swap_name: CString,
    pressure_name: CString,
}

impl MemoryCollector {
    pub fn new() -> Self {
        let host = unsafe { mach_host_self() };
        let mut ps: usize = 0;
        let kr = unsafe { host_page_size(host, &mut ps) };
        unsafe {
            mach_port_deallocate(mach_task_self(), host);
        }
        // Validate acquired page_size explicitly; fall back to sysconf(_SC_PAGESIZE) if needed.
        let page_size = if kr == KERN_SUCCESS && ps > 0 {
            ps as u64
        } else {
            let sc = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
            if sc > 0 { sc as u64 } else { 0 }
        };

        let mut total_bytes: u64 = 0;
        let mut len = size_of::<u64>();
        let memsize_c = CString::new("hw.memsize").unwrap();
        unsafe {
            libc::sysctlbyname(
                memsize_c.as_ptr(),
                (&mut total_bytes as *mut u64).cast(),
                &mut len,
                std::ptr::null_mut(),
                0,
            );
        }

        Self {
            page_size,
            total_bytes,
            swap_name: CString::new("vm.swapusage").unwrap(),
            pressure_name: CString::new("kern.memorystatus_vm_pressure_level").unwrap(),
        }
    }

    pub fn sample(&self) -> (ComputedMemoryStats, f64) {
        let host = unsafe { mach_host_self() };
        let mut vm = MaybeUninit::<libc::vm_statistics64>::zeroed();
        let mut count = (size_of::<libc::vm_statistics64>() / size_of::<libc::integer_t>()) as u32;
        let kr = unsafe {
            host_statistics64(host, HOST_VM_INFO64, vm.as_mut_ptr().cast(), &mut count)
        };
        unsafe {
            mach_port_deallocate(mach_task_self(), host);
        }

        let vm = if kr == KERN_SUCCESS {
            unsafe { vm.assume_init() }
        } else {
            unsafe { MaybeUninit::<libc::vm_statistics64>::zeroed().assume_init() }
        };

        let mut xsw = MaybeUninit::<XswUsage>::zeroed();
        let mut xsw_len = size_of::<XswUsage>();
        let (swap_total, swap_used) = unsafe {
            if libc::sysctlbyname(
                self.swap_name.as_ptr(),
                xsw.as_mut_ptr().cast(),
                &mut xsw_len,
                std::ptr::null_mut(),
                0,
            ) == 0
                && xsw_len == size_of::<XswUsage>()
            {
                let s = xsw.assume_init();
                (s.xsu_total, s.xsu_used)
            } else {
                (0, 0)
            }
        };

        let mut pressure_level: i32 = 1;
        let mut pl_len = size_of::<i32>();
        unsafe {
            libc::sysctlbyname(
                self.pressure_name.as_ptr(),
                (&mut pressure_level as *mut i32).cast(),
                &mut pl_len,
                std::ptr::null_mut(),
                0,
            );
        }

        let stats = compute_memory_stats(&VmRawCounts {
            page_size: self.page_size,
            total_bytes: self.total_bytes,
            free_count: vm.free_count as u64,
            active_count: vm.active_count as u64,
            inactive_count: vm.inactive_count as u64,
            wire_count: vm.wire_count as u64,
            purgeable_count: vm.purgeable_count as u64,
            speculative_count: vm.speculative_count as u64,
            internal_page_count: vm.internal_page_count as u64,
            external_page_count: vm.external_page_count as u64,
            compressor_page_count: vm.compressor_page_count as u64,
            swap_total,
            swap_used,
            pressure_level,
        })
        .unwrap_or(ComputedMemoryStats {
            total_memory: self.total_bytes,
            app_memory: 0,
            wired_memory: 0,
            compressed_memory: 0,
            memory_used: 0,
            cached_files: 0,
            swap_total,
            swap_used,
            pressure_level: MemoryPressureLevel::Normal,
            accounting_inconsistent: true,
        });
        let ratio_pct = compute_memory_pressure_ratio_pct(&stats);
        (stats, ratio_pct)
    }
}
