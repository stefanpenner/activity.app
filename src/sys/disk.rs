//! System-wide disk throughput & IOPS collector via IOKit IOBlockStorageDriver.
//! Owns its own previous observation timestamp (`prev_abs_ns`) and invalidates
//! cleanly when masked off or across sleep/wake discontinuities (zero rate spikes).

use crate::model::SystemDiskStats;
use crate::tcb::ffi_guard::{
    CFDictionaryGetTypeID, CFDictionaryGetValue, CFGetTypeID, CFNumberGetTypeID, CFNumberGetValue,
    CfOwned, IOIteratorNext, IORegistryEntryCreateCFProperty, IOServiceGetMatchingServices,
    IOServiceMatching, IoObject, KERN_SUCCESS, K_CF_NUMBER_SINT64_TYPE,
};
use crate::tcb::math::safe_delta_rate;

#[derive(Copy, Clone, Debug, Default)]
pub struct DiskTotals {
    pub reads: u64,
    pub writes: u64,
    pub bytes_read: u64,
    pub bytes_written: u64,
}

pub struct DiskCollector {
    key_stats: Option<CfOwned>,
    key_ops_read: Option<CfOwned>,
    key_ops_write: Option<CfOwned>,
    key_bytes_read: Option<CfOwned>,
    key_bytes_write: Option<CfOwned>,
    prev: Option<(u64, DiskTotals)>,
}

unsafe impl Send for DiskCollector {}

impl DiskCollector {
    pub fn new() -> Self {
        Self {
            key_stats: CfOwned::cf_string("Statistics"),
            key_ops_read: CfOwned::cf_string("Operations (Read)"),
            key_ops_write: CfOwned::cf_string("Operations (Write)"),
            key_bytes_read: CfOwned::cf_string("Bytes (Read)"),
            key_bytes_write: CfOwned::cf_string("Bytes (Write)"),
            prev: None,
        }
    }

    /// Invalidates baseline without touching IOKit; next enabled read seeds cleanly.
    pub fn invalidate_baseline(&mut self) {
        self.prev = None;
    }

    fn read_totals(&self) -> DiskTotals {
        let mut totals = DiskTotals::default();
        let (Some(k_stats), Some(k_or), Some(k_ow), Some(k_br), Some(k_bw)) = (
            self.key_stats.as_ref(),
            self.key_ops_read.as_ref(),
            self.key_ops_write.as_ref(),
            self.key_bytes_read.as_ref(),
            self.key_bytes_write.as_ref(),
        ) else {
            return totals;
        };

        let matching = unsafe { IOServiceMatching(c"IOBlockStorageDriver".as_ptr()) };
        if matching.is_null() {
            return totals;
        }
        let mut iter_raw: u32 = 0;
        let kr = unsafe { IOServiceGetMatchingServices(0, matching, &mut iter_raw) };
        if kr != KERN_SUCCESS {
            return totals;
        }
        let Some(iter) = (unsafe { IoObject::from_raw(iter_raw) }) else {
            return totals;
        };

        let dict_tid = unsafe { CFDictionaryGetTypeID() };
        let num_tid = unsafe { CFNumberGetTypeID() };

        loop {
            let drv_raw = unsafe { IOIteratorNext(iter.raw()) };
            let Some(drv) = (unsafe { IoObject::from_raw(drv_raw) }) else {
                break;
            };
            let stats_ptr = unsafe {
                IORegistryEntryCreateCFProperty(drv.raw(), k_stats.as_ptr(), std::ptr::null(), 0)
            };
            let Some(stats_owned) = (unsafe { CfOwned::from_owned(stats_ptr) }) else {
                continue;
            };
            let stats_dict = stats_owned.as_ptr();
            if unsafe { CFGetTypeID(stats_dict) } != dict_tid {
                continue;
            }

            let read_u64 = |key: &CfOwned| -> u64 {
                let v = unsafe { CFDictionaryGetValue(stats_dict, key.as_ptr()) };
                if v.is_null() || unsafe { CFGetTypeID(v) } != num_tid {
                    return 0;
                }
                let mut out: i64 = 0;
                let ok = unsafe {
                    CFNumberGetValue(v, K_CF_NUMBER_SINT64_TYPE, (&mut out as *mut i64).cast())
                };
                if ok != 0 && out > 0 { out as u64 } else { 0 }
            };

            totals.reads = totals.reads.saturating_add(read_u64(k_or));
            totals.writes = totals.writes.saturating_add(read_u64(k_ow));
            totals.bytes_read = totals.bytes_read.saturating_add(read_u64(k_br));
            totals.bytes_written = totals.bytes_written.saturating_add(read_u64(k_bw));
        }

        totals
    }

    pub fn sample(&mut self, now_abs_ns: u64) -> SystemDiskStats {
        let curr = self.read_totals();
        self.apply_totals(now_abs_ns, curr)
    }

    /// Pure deterministic rate calculation from `(now_abs_ns, DiskTotals)` using this
    /// collector's own `prev_abs_ns`. Exposed for mechanical mask-reenable verification.
    pub fn apply_totals(&mut self, now_abs_ns: u64, curr: DiskTotals) -> SystemDiskStats {
        let (reads_per_sec, writes_per_sec, read_bytes_per_sec, write_bytes_per_sec) =
            if let Some((prev_ns, prev)) = self.prev {
                let dt_ns = now_abs_ns.saturating_sub(prev_ns);
                (
                    safe_delta_rate(prev.reads, curr.reads, dt_ns).unwrap_or(0.0),
                    safe_delta_rate(prev.writes, curr.writes, dt_ns).unwrap_or(0.0),
                    safe_delta_rate(prev.bytes_read, curr.bytes_read, dt_ns).unwrap_or(0.0),
                    safe_delta_rate(prev.bytes_written, curr.bytes_written, dt_ns).unwrap_or(0.0),
                )
            } else {
                (0.0, 0.0, 0.0, 0.0)
            };

        let stats = SystemDiskStats {
            reads_in_ops: curr.reads,
            writes_out_ops: curr.writes,
            data_read_bytes: curr.bytes_read,
            data_written_bytes: curr.bytes_written,
            reads_per_sec,
            writes_per_sec,
            read_bytes_per_sec,
            write_bytes_per_sec,
        };
        self.prev = Some((now_abs_ns, curr));
        stats
    }
}
