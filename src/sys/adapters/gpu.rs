//! Isolated optional GPU telemetry adapter (`IOAccelerator` + `AGXDeviceUserClient`).
//! Best-effort enrichment outside `src/tcb/`; owns its own previous observation timestamp
//! and invalidates cleanly when masked off or across sleep/wake discontinuities.

use crate::model::SystemGpuStats;
use crate::tcb::ffi_guard::{
    c_bytes_to_lossy_str, CFArrayGetCount, CFArrayGetTypeID, CFArrayGetValueAtIndex,
    CFDictionaryGetTypeID, CFDictionaryGetValue, CFGetTypeID, CFNumberGetTypeID, CFNumberGetValue,
    CFStringGetCString, CFStringGetTypeID, CfOwned, IOIteratorNext,
    IORegistryEntryCreateCFProperty, IOServiceGetMatchingServices, IOServiceMatching, IoObject,
    KERN_SUCCESS, K_CF_NUMBER_SINT64_TYPE, K_CF_STRING_ENCODING_UTF8,
};
use crate::tcb::math::safe_cpu_pct;
use std::collections::HashMap;

pub struct GpuAdapter {
    key_perf: Option<CfOwned>,
    key_device_util: Option<CfOwned>,
    key_renderer_util: Option<CfOwned>,
    key_tiler_util: Option<CfOwned>,
    key_in_use_mem: Option<CfOwned>,
    key_alloc_mem: Option<CfOwned>,
    key_model: Option<CfOwned>,
    key_metal_name: Option<CfOwned>,
    key_creator: Option<CfOwned>,
    key_app_usage: Option<CfOwned>,
    key_accum_gpu: Option<CfOwned>,
    prev_proc_gpu: Option<(u64, HashMap<i32, u64>)>,
}

unsafe impl Send for GpuAdapter {}

impl GpuAdapter {
    pub fn new() -> Self {
        Self {
            key_perf: CfOwned::cf_string("PerformanceStatistics"),
            key_device_util: CfOwned::cf_string("Device Utilization %"),
            key_renderer_util: CfOwned::cf_string("Renderer Utilization %"),
            key_tiler_util: CfOwned::cf_string("Tiler Utilization %"),
            key_in_use_mem: CfOwned::cf_string("In use system memory"),
            key_alloc_mem: CfOwned::cf_string("Alloc system memory"),
            key_model: CfOwned::cf_string("model"),
            key_metal_name: CfOwned::cf_string("MetalPluginName"),
            key_creator: CfOwned::cf_string("IOUserClientCreator"),
            key_app_usage: CfOwned::cf_string("AppUsage"),
            key_accum_gpu: CfOwned::cf_string("accumulatedGPUTime"),
            prev_proc_gpu: None,
        }
    }

    pub fn invalidate_baseline(&mut self) {
        self.prev_proc_gpu = None;
    }

    /// Samples system-wide GPU utilization & memory plus optional per-PID `(gpu_pct, gpu_time_ns)`.
    /// Invalidates per-process baseline automatically whenever `need_per_proc` is false.
    pub fn sample(
        &mut self,
        now_abs_ns: u64,
        need_sys: bool,
        need_per_proc: bool,
    ) -> (SystemGpuStats, HashMap<i32, (Option<f64>, u64)>) {
        let sys = if need_sys {
            self.sample_system_gpu()
        } else {
            SystemGpuStats::default()
        };
        let per_proc = if need_per_proc {
            self.sample_per_process_gpu(now_abs_ns)
        } else {
            self.invalidate_baseline();
            HashMap::new()
        };
        (sys, per_proc)
    }

    fn sample_system_gpu(&self) -> SystemGpuStats {
        let mut out = SystemGpuStats::default();
        let Some(k_perf) = self.key_perf.as_ref() else {
            return out;
        };

        let matching = unsafe { IOServiceMatching(c"IOAccelerator".as_ptr()) };
        if matching.is_null() {
            return out;
        }
        let mut iter_raw: u32 = 0;
        if unsafe { IOServiceGetMatchingServices(0, matching, &mut iter_raw) } != KERN_SUCCESS {
            return out;
        }
        let Some(iter) = (unsafe { IoObject::from_raw(iter_raw) }) else {
            return out;
        };

        let dict_tid = unsafe { CFDictionaryGetTypeID() };
        let num_tid = unsafe { CFNumberGetTypeID() };
        let str_tid = unsafe { CFStringGetTypeID() };

        loop {
            let svc_raw = unsafe { IOIteratorNext(iter.raw()) };
            let Some(svc) = (unsafe { IoObject::from_raw(svc_raw) }) else {
                break;
            };
            let perf_ptr = unsafe {
                IORegistryEntryCreateCFProperty(svc.raw(), k_perf.as_ptr(), std::ptr::null(), 0)
            };
            let Some(perf_owned) = (unsafe { CfOwned::from_owned(perf_ptr) }) else {
                continue;
            };
            let perf = perf_owned.as_ptr();
            if unsafe { CFGetTypeID(perf) } != dict_tid {
                continue;
            }

            let read_prop_str = |key: &Option<CfOwned>| -> Option<String> {
                let p = unsafe {
                    IORegistryEntryCreateCFProperty(
                        svc.raw(),
                        key.as_ref()?.as_ptr(),
                        std::ptr::null(),
                        0,
                    )
                };
                let owned = unsafe { CfOwned::from_owned(p) }?;
                if unsafe { CFGetTypeID(owned.as_ptr()) } != str_tid {
                    return None;
                }
                let mut buf = [0u8; 128];
                if unsafe {
                    CFStringGetCString(
                        owned.as_ptr(),
                        buf.as_mut_ptr().cast(),
                        buf.len() as isize,
                        K_CF_STRING_ENCODING_UTF8,
                    )
                } != 0
                {
                    Some(c_bytes_to_lossy_str(&buf))
                } else {
                    None
                }
            };

            let read_i64 = |key: &Option<CfOwned>| -> Option<i64> {
                let v = unsafe { CFDictionaryGetValue(perf, key.as_ref()?.as_ptr()) };
                if v.is_null() || unsafe { CFGetTypeID(v) } != num_tid {
                    return None;
                }
                let mut n: i64 = 0;
                if unsafe {
                    CFNumberGetValue(v, K_CF_NUMBER_SINT64_TYPE, (&mut n as *mut i64).cast())
                } != 0
                {
                    Some(n)
                } else {
                    None
                }
            };

            out.available = true;
            if out.model_name.is_empty() {
                out.model_name = read_prop_str(&self.key_model)
                    .or_else(|| read_prop_str(&self.key_metal_name))
                    .unwrap_or_else(|| "Apple GPU".into());
            }
            if let Some(d) = read_i64(&self.key_device_util) {
                out.device_util_pct = out.device_util_pct.max((d as f64).clamp(0.0, 100.0));
            }
            if let Some(r) = read_i64(&self.key_renderer_util) {
                out.renderer_util_pct = out.renderer_util_pct.max((r as f64).clamp(0.0, 100.0));
            }
            if let Some(t) = read_i64(&self.key_tiler_util) {
                out.tiler_util_pct = out.tiler_util_pct.max((t as f64).clamp(0.0, 100.0));
            }
            if let Some(m) = read_i64(&self.key_in_use_mem) {
                if m > 0 {
                    out.in_use_memory_bytes = out.in_use_memory_bytes.saturating_add(m as u64);
                }
            }
            if let Some(m) = read_i64(&self.key_alloc_mem) {
                if m > 0 {
                    out.alloc_memory_bytes = out.alloc_memory_bytes.saturating_add(m as u64);
                }
            }
        }
        out
    }

    fn sample_per_process_gpu(&mut self, now_abs_ns: u64) -> HashMap<i32, (Option<f64>, u64)> {
        let mut curr_ns: HashMap<i32, u64> = HashMap::new();
        let (Some(k_creator), Some(k_usage), Some(k_accum)) = (
            self.key_creator.as_ref(),
            self.key_app_usage.as_ref(),
            self.key_accum_gpu.as_ref(),
        ) else {
            return HashMap::new();
        };

        let matching = unsafe { IOServiceMatching(c"AGXDeviceUserClient".as_ptr()) };
        if matching.is_null() {
            return HashMap::new();
        }
        let mut iter_raw: u32 = 0;
        if unsafe { IOServiceGetMatchingServices(0, matching, &mut iter_raw) } != KERN_SUCCESS {
            return HashMap::new();
        }
        let Some(iter) = (unsafe { IoObject::from_raw(iter_raw) }) else {
            return HashMap::new();
        };

        let str_tid = unsafe { CFStringGetTypeID() };
        let arr_tid = unsafe { CFArrayGetTypeID() };
        let dict_tid = unsafe { CFDictionaryGetTypeID() };
        let num_tid = unsafe { CFNumberGetTypeID() };
        let mut cbuf = [0u8; 128];

        loop {
            let cli_raw = unsafe { IOIteratorNext(iter.raw()) };
            let Some(cli) = (unsafe { IoObject::from_raw(cli_raw) }) else {
                break;
            };
            let usage_ptr = unsafe {
                IORegistryEntryCreateCFProperty(cli.raw(), k_usage.as_ptr(), std::ptr::null(), 0)
            };
            let Some(usage_owned) = (unsafe { CfOwned::from_owned(usage_ptr) }) else {
                continue;
            };
            let usage = usage_owned.as_ptr();
            if unsafe { CFGetTypeID(usage) } != arr_tid {
                continue;
            }
            let count = unsafe { CFArrayGetCount(usage) };
            if count <= 0 {
                continue;
            }
            let mut sum_ns: u64 = 0;
            for i in 0..count {
                let entry = unsafe { CFArrayGetValueAtIndex(usage, i) };
                if entry.is_null() || unsafe { CFGetTypeID(entry) } != dict_tid {
                    continue;
                }
                let val = unsafe { CFDictionaryGetValue(entry, k_accum.as_ptr()) };
                if val.is_null() || unsafe { CFGetTypeID(val) } != num_tid {
                    continue;
                }
                let mut t: i64 = 0;
                if unsafe {
                    CFNumberGetValue(val, K_CF_NUMBER_SINT64_TYPE, (&mut t as *mut i64).cast())
                } != 0
                    && t > 0
                {
                    sum_ns = sum_ns.saturating_add(t as u64);
                }
            }
            if sum_ns == 0 {
                continue;
            }
            let creator_ptr = unsafe {
                IORegistryEntryCreateCFProperty(cli.raw(), k_creator.as_ptr(), std::ptr::null(), 0)
            };
            let Some(creator_owned) = (unsafe { CfOwned::from_owned(creator_ptr) }) else {
                continue;
            };
            if unsafe { CFGetTypeID(creator_owned.as_ptr()) } != str_tid {
                continue;
            }
            if unsafe {
                CFStringGetCString(
                    creator_owned.as_ptr(),
                    cbuf.as_mut_ptr().cast(),
                    cbuf.len() as isize,
                    K_CF_STRING_ENCODING_UTF8,
                )
            } == 0
            {
                continue;
            }
            let Some(pid) = parse_creator_pid(&c_bytes_to_lossy_str(&cbuf)) else {
                continue;
            };
            let e = curr_ns.entry(pid).or_insert(0);
            *e = e.saturating_add(sum_ns);
        }

        let mut out = HashMap::with_capacity(curr_ns.len());
        let dt_opt = self
            .prev_proc_gpu
            .as_ref()
            .map(|(prev_ns, _)| now_abs_ns.saturating_sub(*prev_ns));
        for (&pid, &ns) in &curr_ns {
            let pct = match (&self.prev_proc_gpu, dt_opt) {
                (Some((_, prev_map)), Some(dt_ns)) => prev_map
                    .get(&pid)
                    .and_then(|&prev| safe_cpu_pct(prev, ns, dt_ns, 1)),
                _ => None,
            };
            out.insert(pid, (pct, ns));
        }
        self.prev_proc_gpu = Some((now_abs_ns, curr_ns));
        out
    }
}

fn parse_creator_pid(s: &str) -> Option<i32> {
    let rest = s.strip_prefix("pid ")?;
    let digits = rest.split(|c: char| !c.is_ascii_digit()).next()?;
    digits.parse::<i32>().ok().filter(|&p| p > 0)
}
