//! Optional Apple Silicon hardware power & frequency adapter backed by `libIOReport.dylib`.
//!
//! Runs completely unprivileged (zero root required) via `dlopen("/usr/lib/libIOReport.dylib")`
//! and degrades gracefully to `None` on Intel Macs or virtualized environments.

use crate::model::AppleSiliconStats;
use crate::tcb::ffi_guard::{
    CFRelease, CFStringGetCString, CfOwned, K_CF_STRING_ENCODING_UTF8,
};
use block2::RcBlock;
use std::cell::RefCell;
use std::ffi::c_void;
use std::rc::Rc;

type CopyChannelsFn =
    unsafe extern "C" fn(*const c_void, *const c_void, u64, u64, u64) -> *const c_void;
type CreateSubscriptionFn = unsafe extern "C" fn(
    *mut c_void,
    *mut c_void,
    *mut *mut c_void,
    u64,
    *const c_void,
) -> *mut c_void;
type CreateSamplesFn =
    unsafe extern "C" fn(*mut c_void, *mut c_void, *const c_void) -> *const c_void;
type CreateSamplesDeltaFn =
    unsafe extern "C" fn(*const c_void, *const c_void, *const c_void) -> *const c_void;
type IterateFn = unsafe extern "C" fn(*const c_void, *const c_void);
type GetStrFn = unsafe extern "C" fn(*const c_void) -> *const c_void;
type GetSimpleFn = unsafe extern "C" fn(*const c_void, i32) -> i64;
type GetFormatFn = unsafe extern "C" fn(*const c_void) -> u8;

unsafe extern "C" {
    fn CFDictionaryCreateMutableCopy(
        allocator: *const c_void,
        capacity: isize,
        dict: *const c_void,
    ) -> *mut c_void;
}

struct IOReportApi {
    _lib: *mut c_void,
    copy_channels: CopyChannelsFn,
    create_subscription: CreateSubscriptionFn,
    create_samples: CreateSamplesFn,
    create_samples_delta: CreateSamplesDeltaFn,
    iterate: IterateFn,
    get_channel_name: GetStrFn,
    get_unit_label: GetStrFn,
    get_simple_int: GetSimpleFn,
    get_format: GetFormatFn,
}

unsafe impl Send for IOReportApi {}

impl IOReportApi {
    fn load() -> Option<Self> {
        let lib = unsafe { libc::dlopen(c"/usr/lib/libIOReport.dylib".as_ptr(), libc::RTLD_LAZY) };
        if lib.is_null() {
            return None;
        }
        macro_rules! sym {
            ($name:literal, $ty:ty) => {{
                let p = unsafe { libc::dlsym(lib, $name.as_ptr().cast()) };
                if p.is_null() {
                    return None;
                }
                unsafe { std::mem::transmute::<*mut c_void, $ty>(p) }
            }};
        }
        Some(Self {
            _lib: lib,
            copy_channels: sym!(c"IOReportCopyChannelsInGroup", CopyChannelsFn),
            create_subscription: sym!(c"IOReportCreateSubscription", CreateSubscriptionFn),
            create_samples: sym!(c"IOReportCreateSamples", CreateSamplesFn),
            create_samples_delta: sym!(c"IOReportCreateSamplesDelta", CreateSamplesDeltaFn),
            iterate: sym!(c"IOReportIterate", IterateFn),
            get_channel_name: sym!(c"IOReportChannelGetChannelName", GetStrFn),
            get_unit_label: sym!(c"IOReportChannelGetUnitLabel", GetStrFn),
            get_simple_int: sym!(c"IOReportSimpleGetIntegerValue", GetSimpleFn),
            get_format: sym!(c"IOReportChannelGetFormat", GetFormatFn),
        })
    }
}

pub struct IOReportAdapter {
    api: Option<IOReportApi>,
    subscription: *mut c_void,
    sub_channels: *mut c_void,
    prev_sample: Option<CfOwned>,
    prev_abs_ns: u64,
    last_stats: Option<AppleSiliconStats>,
}

unsafe impl Send for IOReportAdapter {}

impl IOReportAdapter {
    pub fn new() -> Self {
        let mut this = Self {
            api: None,
            subscription: std::ptr::null_mut(),
            sub_channels: std::ptr::null_mut(),
            prev_sample: None,
            prev_abs_ns: 0,
            last_stats: None,
        };
        let Some(api) = IOReportApi::load() else {
            return this;
        };
        let Some(group) = CfOwned::cf_string("Energy Model") else {
            return this;
        };
        let raw_ch = unsafe { (api.copy_channels)(group.as_ptr(), std::ptr::null(), 0, 0, 0) };
        let Some(ch) = (unsafe { CfOwned::from_owned(raw_ch) }) else {
            return this;
        };
        let mut_ch = unsafe { CFDictionaryCreateMutableCopy(std::ptr::null(), 0, ch.as_ptr()) };
        if mut_ch.is_null() {
            return this;
        }
        let mut out_sub_ch: *mut c_void = std::ptr::null_mut();
        let sub = unsafe {
            (api.create_subscription)(
                std::ptr::null_mut(),
                mut_ch,
                &mut out_sub_ch,
                0,
                std::ptr::null(),
            )
        };
        unsafe { CFRelease(mut_ch) };
        if sub.is_null() || out_sub_ch.is_null() {
            if !out_sub_ch.is_null() {
                unsafe { CFRelease(out_sub_ch) };
            }
            if !sub.is_null() {
                unsafe { CFRelease(sub) };
            }
            return this;
        }
        this.api = Some(api);
        this.subscription = sub;
        this.sub_channels = out_sub_ch;
        this
    }

    pub fn is_supported(&self) -> bool {
        self.api.is_some() && !self.subscription.is_null() && !self.sub_channels.is_null()
    }

    pub fn sample(&mut self, now_abs_ns: u64) -> Option<AppleSiliconStats> {
        let api = self.api.as_ref()?;
        if self.subscription.is_null() || self.sub_channels.is_null() {
            return None;
        }
        // Cache IOReport readings across rapid (<450ms) bursts BEFORE calling into IOKit,
        // while still sampling fresh hardware watts on every 0.5s/1s/2s/5s UI tick!
        let dt_ns = now_abs_ns.saturating_sub(self.prev_abs_ns);
        if self.prev_sample.is_some() && dt_ns < 450_000_000 {
            return self.last_stats;
        }
        let raw_cur =
            unsafe { (api.create_samples)(self.subscription, self.sub_channels, std::ptr::null()) };
        let cur = unsafe { CfOwned::from_owned(raw_cur) }?;

        let Some(prev) = self.prev_sample.as_ref() else {
            self.prev_sample = Some(cur);
            self.prev_abs_ns = now_abs_ns;
            return self.last_stats;
        };
        let dt_s = (dt_ns as f64) * 1e-9;
        let raw_delta =
            unsafe { (api.create_samples_delta)(prev.as_ptr(), cur.as_ptr(), std::ptr::null()) };
        self.prev_sample = Some(cur);
        self.prev_abs_ns = now_abs_ns;

        let delta = unsafe { CfOwned::from_owned(raw_delta) }?;

        #[derive(Default)]
        struct EnergyAccum {
            cpu_j: f64,
            gpu_j: f64,
            ane_j: f64,
            dram_j: f64,
            core_sum_j: f64,
            saw_cpu_agg: bool,
        }
        let acc = Rc::new(RefCell::new(EnergyAccum::default()));
        let acc_cb = Rc::clone(&acc);

        let get_name = api.get_channel_name;
        let get_unit = api.get_unit_label;
        let get_simple = api.get_simple_int;
        let get_format = api.get_format;

        let block = RcBlock::new(move |ch: *const c_void| -> i32 {
            if ch.is_null() {
                return 0;
            }
            // Format 1 == kIOReportFormatSimple
            if unsafe { get_format(ch) } != 1 {
                return 0;
            }
            let val = unsafe { get_simple(ch, 0) };
            if val <= 0 {
                return 0;
            }
            let mut unit_buf = [0u8; 32];
            let unit = cf_to_stack_str(unsafe { get_unit(ch) }, &mut unit_buf);
            let scale = match unit.trim() {
                "J" => 1.0,
                "mJ" => 1e-3,
                "uJ" | "µJ" => 1e-6,
                "nJ" => 1e-9,
                _ => return 0,
            };
            let mut name_buf = [0u8; 96];
            let name = cf_to_stack_str(unsafe { get_name(ch) }, &mut name_buf);
            let joules = (val as f64) * scale;
            let mut a = acc_cb.borrow_mut();
            if name == "CPU Energy" {
                a.cpu_j += joules;
                a.saw_cpu_agg = true;
            } else if name == "GPU Energy" {
                a.gpu_j += joules;
            } else if name.starts_with("ANE") && !name.contains("SRAM") {
                a.ane_j += joules;
            } else if name.starts_with("DRAM") {
                a.dram_j += joules;
            } else if (name.starts_with("EACC_CPU") || name.starts_with("PACC"))
                && !name.contains("SRAM")
            {
                a.core_sum_j += joules;
            }
            0
        });

        let block_ptr =
            (&*block as *const block2::Block<dyn Fn(*const c_void) -> i32>) as *const c_void;
        unsafe {
            (api.iterate)(delta.as_ptr(), block_ptr);
        }

        let a = acc.borrow();
        let cpu_j = if a.saw_cpu_agg && a.cpu_j > 0.0 {
            a.cpu_j
        } else {
            a.core_sum_j
        };
        let cpu_w = (cpu_j / dt_s).clamp(0.0, 250.0);
        let gpu_w = (a.gpu_j / dt_s).clamp(0.0, 250.0);
        let ane_w = (a.ane_j / dt_s).clamp(0.0, 100.0);
        let dram_w = (a.dram_j / dt_s).clamp(0.0, 100.0);
        let stats = AppleSiliconStats {
            cpu_watts: cpu_w,
            gpu_watts: gpu_w,
            ane_watts: ane_w,
            dram_watts: dram_w,
            total_watts: cpu_w + gpu_w + ane_w + dram_w,
        };
        self.last_stats = Some(stats);
        Some(stats)
    }
}

impl Drop for IOReportAdapter {
    fn drop(&mut self) {
        self.prev_sample = None;
        if !self.sub_channels.is_null() {
            unsafe { CFRelease(self.sub_channels) };
            self.sub_channels = std::ptr::null_mut();
        }
        if !self.subscription.is_null() {
            unsafe { CFRelease(self.subscription) };
            self.subscription = std::ptr::null_mut();
        }
    }
}

fn cf_to_stack_str<'a>(ptr: *const c_void, buf: &'a mut [u8]) -> &'a str {
    if ptr.is_null() || buf.is_empty() {
        return "";
    }
    let ok = unsafe {
        CFStringGetCString(
            ptr,
            buf.as_mut_ptr().cast(),
            buf.len() as isize,
            K_CF_STRING_ENCODING_UTF8,
        )
    };
    if ok == 0 {
        return "";
    }
    let nul = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
    std::str::from_utf8(&buf[..nul]).unwrap_or("")
}
