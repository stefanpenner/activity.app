//! Battery / AC power source collector (`IOPSCopyPowerSourcesInfo`) and
//! per-process sleep-assertion map (`IOPMCopyAssertionsByProcess`).

use crate::model::SystemEnergyStats;
use crate::tcb::ffi_guard::{
    c_bytes_to_lossy_str, CFArrayGetCount, CFArrayGetTypeID, CFArrayGetValueAtIndex,
    CFBooleanGetTypeID, CFBooleanGetValue, CFDictionaryGetCount, CFDictionaryGetKeysAndValues,
    CFDictionaryGetTypeID, CFDictionaryGetValue, CFGetTypeID, CFNumberGetTypeID, CFNumberGetValue,
    CFStringGetCString, CFStringGetTypeID, CfOwned, IOPMCopyAssertionsByProcess,
    IOPSCopyPowerSourcesInfo, IOPSCopyPowerSourcesList, IOPSGetPowerSourceDescription, KERN_SUCCESS,
    K_CF_NUMBER_SINT64_TYPE, K_CF_STRING_ENCODING_UTF8,
};
use std::collections::HashMap;
use std::ffi::c_void;
use std::time::Instant;

pub struct EnergyCollector {
    key_cur_cap: Option<CfOwned>,
    key_max_cap: Option<CfOwned>,
    key_is_charging: Option<CfOwned>,
    key_is_charged: Option<CfOwned>,
    key_power_state: Option<CfOwned>,
    key_time_to_empty: Option<CfOwned>,
    key_time_to_full: Option<CfOwned>,
    key_assert_type: Option<CfOwned>,
    last_on_ac: Option<bool>,
    source_since: Instant,
}

unsafe impl Send for EnergyCollector {}

impl EnergyCollector {
    pub fn new() -> Self {
        Self {
            key_cur_cap: CfOwned::cf_string("Current Capacity"),
            key_max_cap: CfOwned::cf_string("Max Capacity"),
            key_is_charging: CfOwned::cf_string("Is Charging"),
            key_is_charged: CfOwned::cf_string("Is Charged"),
            key_power_state: CfOwned::cf_string("Power Source State"),
            key_time_to_empty: CfOwned::cf_string("Time to Empty"),
            key_time_to_full: CfOwned::cf_string("Time to Full Charge"),
            key_assert_type: CfOwned::cf_string("AssertType"),
            last_on_ac: None,
            source_since: Instant::now(),
        }
    }

    /// Returns map of `pid -> (preventing_sleep: bool, assertion_count: u32)`.
    pub fn sample_assertions(&self) -> HashMap<i32, (bool, u32)> {
        let mut out = HashMap::new();
        let mut raw_dict: *const c_void = std::ptr::null();
        let kr = unsafe { IOPMCopyAssertionsByProcess(&mut raw_dict) };
        if kr != KERN_SUCCESS || raw_dict.is_null() {
            return out;
        }
        let Some(dict) = (unsafe { CfOwned::from_owned(raw_dict) }) else {
            return out;
        };
        let dict_tid = unsafe { CFDictionaryGetTypeID() };
        let arr_tid = unsafe { CFArrayGetTypeID() };
        let num_tid = unsafe { CFNumberGetTypeID() };
        let str_tid = unsafe { CFStringGetTypeID() };
        if unsafe { CFGetTypeID(dict.as_ptr()) } != dict_tid {
            return out;
        }

        let count = unsafe { CFDictionaryGetCount(dict.as_ptr()) };
        if count <= 0 || count > 100_000 {
            return out;
        }
        let n = count as usize;
        let mut keys: Vec<*const c_void> = vec![std::ptr::null(); n];
        let mut vals: Vec<*const c_void> = vec![std::ptr::null(); n];
        unsafe {
            CFDictionaryGetKeysAndValues(dict.as_ptr(), keys.as_mut_ptr(), vals.as_mut_ptr());
        }

        let assert_key = self.key_assert_type.as_ref();
        for i in 0..n {
            let kp = keys[i];
            let vp = vals[i];
            if kp.is_null() || vp.is_null() {
                continue;
            }
            if unsafe { CFGetTypeID(kp) } != num_tid || unsafe { CFGetTypeID(vp) } != arr_tid {
                continue;
            }
            let mut pid64: i64 = 0;
            if unsafe {
                CFNumberGetValue(kp, K_CF_NUMBER_SINT64_TYPE, (&mut pid64 as *mut i64).cast())
            } == 0
            {
                continue;
            }
            let pid = pid64 as i32;
            let acount = unsafe { CFArrayGetCount(vp) };
            if acount <= 0 {
                continue;
            }
            let mut prevents_sleep = false;
            let mut buf = [0u8; 128];
            for j in 0..acount {
                let item = unsafe { CFArrayGetValueAtIndex(vp, j) };
                if item.is_null() || unsafe { CFGetTypeID(item) } != dict_tid {
                    continue;
                }
                if let Some(ak) = assert_key {
                    let t = unsafe { CFDictionaryGetValue(item, ak.as_ptr()) };
                    if !t.is_null() && unsafe { CFGetTypeID(t) } == str_tid {
                        if unsafe {
                            CFStringGetCString(
                                t,
                                buf.as_mut_ptr().cast(),
                                buf.len() as isize,
                                K_CF_STRING_ENCODING_UTF8,
                            )
                        } != 0
                        {
                            let s = c_bytes_to_lossy_str(&buf);
                            if s.contains("Prevent") && s.contains("Sleep")
                                || s == "NoIdleSleepAssertion"
                                || s == "NoDisplaySleepAssertion"
                            {
                                prevents_sleep = true;
                            }
                        }
                    }
                }
            }
            out.insert(pid, (prevents_sleep, acount as u32));
        }

        out
    }

    pub fn sample_power(&mut self, total_energy_impact: f64) -> SystemEnergyStats {
        let mut stats = SystemEnergyStats {
            total_energy_impact,
            ..Default::default()
        };

        let Some(blob) = (unsafe { CfOwned::from_owned(IOPSCopyPowerSourcesInfo()) }) else {
            return stats;
        };
        let Some(list) = (unsafe { CfOwned::from_owned(IOPSCopyPowerSourcesList(blob.as_ptr())) })
        else {
            return stats;
        };

        let arr_tid = unsafe { CFArrayGetTypeID() };
        let dict_tid = unsafe { CFDictionaryGetTypeID() };
        let num_tid = unsafe { CFNumberGetTypeID() };
        let bool_tid = unsafe { CFBooleanGetTypeID() };
        let str_tid = unsafe { CFStringGetTypeID() };

        if unsafe { CFGetTypeID(list.as_ptr()) } != arr_tid {
            return stats;
        }
        let count = unsafe { CFArrayGetCount(list.as_ptr()) };
        for idx in 0..count {
            let ps = unsafe { CFArrayGetValueAtIndex(list.as_ptr(), idx) };
            if ps.is_null() {
                continue;
            }
            let desc = unsafe { IOPSGetPowerSourceDescription(blob.as_ptr(), ps) };
            if desc.is_null() || unsafe { CFGetTypeID(desc) } != dict_tid {
                continue;
            }

            let read_i64 = |k: &Option<CfOwned>| -> Option<i64> {
                let v = unsafe { CFDictionaryGetValue(desc, k.as_ref()?.as_ptr()) };
                if v.is_null() || unsafe { CFGetTypeID(v) } != num_tid {
                    return None;
                }
                let mut out: i64 = 0;
                if unsafe {
                    CFNumberGetValue(v, K_CF_NUMBER_SINT64_TYPE, (&mut out as *mut i64).cast())
                } != 0
                {
                    Some(out)
                } else {
                    None
                }
            };
            let read_bool = |k: &Option<CfOwned>| -> bool {
                let Some(key) = k.as_ref() else { return false };
                let v = unsafe { CFDictionaryGetValue(desc, key.as_ptr()) };
                if v.is_null() || unsafe { CFGetTypeID(v) } != bool_tid {
                    return false;
                }
                unsafe { CFBooleanGetValue(v) != 0 }
            };
            let read_str = |k: &Option<CfOwned>| -> Option<String> {
                let v = unsafe { CFDictionaryGetValue(desc, k.as_ref()?.as_ptr()) };
                if v.is_null() || unsafe { CFGetTypeID(v) } != str_tid {
                    return None;
                }
                let mut buf = [0u8; 64];
                if unsafe {
                    CFStringGetCString(
                        v,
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

            if let (Some(cur), Some(max)) = (read_i64(&self.key_cur_cap), read_i64(&self.key_max_cap))
            {
                if max > 0 {
                    stats.has_battery = true;
                    stats.battery_pct = ((cur as f64) / (max as f64) * 100.0).clamp(0.0, 100.0);
                    stats.is_charging = read_bool(&self.key_is_charging);
                    stats.is_charged = read_bool(&self.key_is_charged);
                    stats.on_ac_power = read_str(&self.key_power_state)
                        .map(|s| s == "AC Power")
                        .unwrap_or(false);

                    let t_rem = if stats.on_ac_power {
                        read_i64(&self.key_time_to_full)
                    } else {
                        read_i64(&self.key_time_to_empty)
                    };
                    stats.time_remaining_mins = t_rem.filter(|&m| m >= 0);

                    if self.last_on_ac != Some(stats.on_ac_power) {
                        self.last_on_ac = Some(stats.on_ac_power);
                        self.source_since = Instant::now();
                    }
                    stats.time_on_current_source_secs = self.source_since.elapsed().as_secs();
                    break;
                }
            }
        }

        stats
    }
}
