//! Optional zero-root Apple Silicon hardware telemetry adapter:
//! - Live SoC Power (CPU / GPU / ANE / DRAM Watts) via `libIOReport.dylib` ("Energy Model")
//! - Live E-Cluster, P-Cluster & GPU Clocks (MHz) via `libIOReport.dylib` DVFS P-states +
//!   IORegistry `AppleARMIODevice/pmgr` voltage-states tables (auto-scaling Hz vs kHz across M1–M4)
//! - Live SoC Die (avg & peak) and SSD/NAND Temperatures (°C) via `IOHIDEventSystemClient`
//! - Metal unified GPU working set ceiling via `MTLCreateSystemDefaultDevice`
//!
//! Degrades gracefully to `None` / partial fields on Intel Macs or VMs.

use crate::model::AppleSiliconStats;
use crate::tcb::ffi_guard::{
    CFArrayGetCount, CFArrayGetValueAtIndex, CFDictionaryGetValue, CFGetTypeID, CFRelease,
    CFStringGetCString, CfOwned, K_CF_STRING_ENCODING_UTF8,
};
use block2::RcBlock;
use objc2::msg_send;
use objc2::runtime::AnyObject;
use std::cell::RefCell;
use std::ffi::c_void;
use std::rc::Rc;

type CopyChannelsFn =
    unsafe extern "C" fn(*const c_void, *const c_void, u64, u64, u64) -> *const c_void;
type MergeChannelsFn = unsafe extern "C" fn(*mut c_void, *const c_void, *const c_void);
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
type StateCountFn = unsafe extern "C" fn(*const c_void) -> i32;
type StateNameFn = unsafe extern "C" fn(*const c_void, i32) -> *const c_void;
type StateResFn = unsafe extern "C" fn(*const c_void, i32) -> i64;

type IOHIDCreateFn = unsafe extern "C" fn(*const c_void) -> *mut c_void;
type IOHIDSetMatchFn = unsafe extern "C" fn(*mut c_void, *const c_void);
type IOHIDCopySvcsFn = unsafe extern "C" fn(*mut c_void) -> *const c_void;
type IOHIDCopyPropFn = unsafe extern "C" fn(*const c_void, *const c_void) -> *const c_void;
type IOHIDCopyEvtFn = unsafe extern "C" fn(*const c_void, i64, i32, i64) -> *const c_void;
type IOHIDGetFloatFn = unsafe extern "C" fn(*const c_void, i64) -> f64;
type MTLCreateFn = unsafe extern "C" fn() -> *mut AnyObject;

unsafe extern "C" {
    fn CFDictionaryCreateMutableCopy(
        allocator: *const c_void,
        capacity: isize,
        dict: *const c_void,
    ) -> *mut c_void;
    fn CFDictionaryCreate(
        allocator: *const c_void,
        keys: *const *const c_void,
        values: *const *const c_void,
        num_values: isize,
        key_callbacks: *const c_void,
        value_callbacks: *const c_void,
    ) -> *const c_void;
    fn CFNumberCreate(
        allocator: *const c_void,
        the_type: isize,
        value_ptr: *const c_void,
    ) -> *const c_void;
    static kCFTypeDictionaryKeyCallBacks: c_void;
    static kCFTypeDictionaryValueCallBacks: c_void;
    fn CFDataGetTypeID() -> usize;
    fn CFDataGetLength(the_data: *const c_void) -> isize;
    fn CFDataGetBytePtr(the_data: *const c_void) -> *const u8;
    fn IOServiceMatching(name: *const libc::c_char) -> *mut c_void;
    fn IOServiceGetMatchingServices(
        main_port: u32,
        matching: *mut c_void,
        existing: *mut u32,
    ) -> i32;
    fn IOIteratorNext(iterator: u32) -> u32;
    fn IOObjectRelease(object: u32) -> i32;
    fn IORegistryEntryGetName(entry: u32, name: *mut libc::c_char) -> i32;
    fn IORegistryEntryCreateCFProperties(
        entry: u32,
        properties: *mut *mut c_void,
        allocator: *const c_void,
        options: u32,
    ) -> i32;
}

struct IOReportApi {
    _lib: *mut c_void,
    copy_channels: CopyChannelsFn,
    merge_channels: MergeChannelsFn,
    create_subscription: CreateSubscriptionFn,
    create_samples: CreateSamplesFn,
    create_samples_delta: CreateSamplesDeltaFn,
    iterate: IterateFn,
    get_group: GetStrFn,
    get_channel_name: GetStrFn,
    get_unit_label: GetStrFn,
    get_simple_int: GetSimpleFn,
    get_format: GetFormatFn,
    state_count: StateCountFn,
    state_name: StateNameFn,
    state_residency: StateResFn,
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
            merge_channels: sym!(c"IOReportMergeChannels", MergeChannelsFn),
            create_subscription: sym!(c"IOReportCreateSubscription", CreateSubscriptionFn),
            create_samples: sym!(c"IOReportCreateSamples", CreateSamplesFn),
            create_samples_delta: sym!(c"IOReportCreateSamplesDelta", CreateSamplesDeltaFn),
            iterate: sym!(c"IOReportIterate", IterateFn),
            get_group: sym!(c"IOReportChannelGetGroup", GetStrFn),
            get_channel_name: sym!(c"IOReportChannelGetChannelName", GetStrFn),
            get_unit_label: sym!(c"IOReportChannelGetUnitLabel", GetStrFn),
            get_simple_int: sym!(c"IOReportSimpleGetIntegerValue", GetSimpleFn),
            get_format: sym!(c"IOReportChannelGetFormat", GetFormatFn),
            state_count: sym!(c"IOReportStateGetCount", StateCountFn),
            state_name: sym!(c"IOReportStateGetNameForIndex", StateNameFn),
            state_residency: sym!(c"IOReportStateGetResidency", StateResFn),
        })
    }
}

struct ThermalSensors {
    client: *mut c_void,
    copy_svcs: IOHIDCopySvcsFn,
    copy_prop: IOHIDCopyPropFn,
    copy_evt: IOHIDCopyEvtFn,
    get_float: IOHIDGetFloatFn,
    product_key: CfOwned,
}

unsafe impl Send for ThermalSensors {}

impl ThermalSensors {
    fn open() -> Option<Self> {
        let lib = unsafe {
            libc::dlopen(
                c"/System/Library/Frameworks/IOKit.framework/IOKit".as_ptr(),
                libc::RTLD_LAZY,
            )
        };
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
        let create = sym!(c"IOHIDEventSystemClientCreate", IOHIDCreateFn);
        let set_match = sym!(c"IOHIDEventSystemClientSetMatching", IOHIDSetMatchFn);
        let copy_svcs = sym!(c"IOHIDEventSystemClientCopyServices", IOHIDCopySvcsFn);
        let copy_prop = sym!(c"IOHIDServiceClientCopyProperty", IOHIDCopyPropFn);
        let copy_evt = sym!(c"IOHIDServiceClientCopyEvent", IOHIDCopyEvtFn);
        let get_float = sym!(c"IOHIDEventGetFloatValue", IOHIDGetFloatFn);

        let client = unsafe { create(std::ptr::null()) };
        if client.is_null() {
            return None;
        }
        let k_page = CfOwned::cf_string("PrimaryUsagePage")?;
        let k_usage = CfOwned::cf_string("PrimaryUsage")?;
        let page_val: i64 = 0xff00;
        let usage_val: i64 = 5;
        let v_page = unsafe {
            CfOwned::from_owned(CFNumberCreate(
                std::ptr::null(),
                4, // kCFNumberSInt64Type
                (&page_val as *const i64).cast(),
            ))
        }?;
        let v_usage = unsafe {
            CfOwned::from_owned(CFNumberCreate(
                std::ptr::null(),
                4,
                (&usage_val as *const i64).cast(),
            ))
        }?;
        let keys = [k_page.as_ptr(), k_usage.as_ptr()];
        let vals = [v_page.as_ptr(), v_usage.as_ptr()];
        let match_dict = unsafe {
            CfOwned::from_owned(CFDictionaryCreate(
                std::ptr::null(),
                keys.as_ptr(),
                vals.as_ptr(),
                2,
                &kCFTypeDictionaryKeyCallBacks as *const c_void,
                &kCFTypeDictionaryValueCallBacks as *const c_void,
            ))
        }?;
        unsafe { set_match(client, match_dict.as_ptr()) };

        let product_key = CfOwned::cf_string("Product")?;
        Some(Self {
            client,
            copy_svcs,
            copy_prop,
            copy_evt,
            get_float,
            product_key,
        })
    }

    fn read_temps(&self) -> (Option<f32>, Option<f32>, Option<f32>) {
        let raw_svcs = unsafe { (self.copy_svcs)(self.client) };
        let Some(svcs) = (unsafe { CfOwned::from_owned(raw_svcs) }) else {
            return (None, None, None);
        };
        let n = unsafe { CFArrayGetCount(svcs.as_ptr()) };
        if n <= 0 || n > 512 {
            return (None, None, None);
        }

        let mut die_sum = 0.0f64;
        let mut die_cnt = 0u32;
        let mut die_peak = 0.0f64;
        let mut ssd_sum = 0.0f64;
        let mut ssd_cnt = 0u32;

        let mut name_buf = [0u8; 64];
        for i in 0..n {
            let svc = unsafe { CFArrayGetValueAtIndex(svcs.as_ptr(), i) };
            if svc.is_null() {
                continue;
            }
            let raw_prod = unsafe { (self.copy_prop)(svc, self.product_key.as_ptr()) };
            let prod_owned = unsafe { CfOwned::from_owned(raw_prod) };
            let name = match prod_owned.as_ref() {
                Some(p) => cf_to_stack_str(p.as_ptr(), &mut name_buf),
                None => "",
            };
            let is_die = name.contains("tdie")
                || name.contains("SOC MTR")
                || name.starts_with("pACC")
                || name.starts_with("eACC");
            let is_ssd = name.contains("NAND") || name.contains("SSD");
            if !is_die && !is_ssd {
                continue;
            }
            // kIOHIDEventTypeTemperature = 15, field = (15 << 16)
            let ev = unsafe { (self.copy_evt)(svc, 15, 0, 0) };
            if ev.is_null() {
                continue;
            }
            let c = unsafe { (self.get_float)(ev, 15 << 16) };
            unsafe { CFRelease(ev) };
            if !c.is_finite() || !(5.0..=125.0).contains(&c) {
                continue;
            }
            if is_die {
                die_sum += c;
                die_cnt += 1;
                if c > die_peak {
                    die_peak = c;
                }
            } else if is_ssd {
                ssd_sum += c;
                ssd_cnt += 1;
            }
        }
        let die_avg = (die_cnt > 0).then(|| (die_sum / die_cnt as f64) as f32);
        let peak = (die_cnt > 0).then(|| die_peak as f32);
        let ssd_avg = (ssd_cnt > 0).then(|| (ssd_sum / ssd_cnt as f64) as f32);
        (die_avg, peak, ssd_avg)
    }
}

impl Drop for ThermalSensors {
    fn drop(&mut self) {
        if !self.client.is_null() {
            unsafe { CFRelease(self.client) };
            self.client = std::ptr::null_mut();
        }
    }
}

#[derive(Default)]
struct DvfsTables {
    ecore_mhz: Vec<u32>,
    pcore_mhz: Vec<u32>,
    gpu_mhz: Vec<u32>,
}

/// Reads static Apple Silicon DVFS MHz frequency tables from IORegistry `pmgr` (zero root).
/// Handles both Hz (M1/M2/M3 & GPU) and kHz (M4 CPU clusters) encodings automatically.
fn read_pmgr_dvfs_tables() -> DvfsTables {
    let mut out = DvfsTables::default();
    let matching = unsafe { IOServiceMatching(c"AppleARMIODevice".as_ptr()) };
    if matching.is_null() {
        return out;
    }
    let mut iter: u32 = 0;
    if unsafe { IOServiceGetMatchingServices(0, matching, &mut iter) } != 0 {
        return out;
    }
    let k_e = CfOwned::cf_string("voltage-states1-sram");
    let k_p = CfOwned::cf_string("voltage-states5-sram");
    let k_g = CfOwned::cf_string("voltage-states9");
    let data_tid = unsafe { CFDataGetTypeID() };

    let parse_table = |props: *const c_void, key: Option<&CfOwned>| -> Vec<u32> {
        let Some(k) = key else { return Vec::new() };
        let val = unsafe { CFDictionaryGetValue(props, k.as_ptr()) };
        if val.is_null() || unsafe { CFGetTypeID(val) != data_tid } {
            return Vec::new();
        }
        let len = unsafe { CFDataGetLength(val) };
        let ptr = unsafe { CFDataGetBytePtr(val) };
        if len < 8 || ptr.is_null() {
            return Vec::new();
        }
        let bytes = unsafe { std::slice::from_raw_parts(ptr, len as usize) };
        let mut freqs = Vec::with_capacity(bytes.len() / 8);
        for chunk in bytes.chunks_exact(8) {
            let raw = u32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
            let mhz = if raw >= 100_000_000 {
                raw / 1_000_000
            } else if raw >= 100_000 {
                raw / 1_000
            } else {
                0
            };
            if mhz > 0 {
                freqs.push(mhz);
            }
        }
        freqs
    };

    let mut name_buf = [0 as libc::c_char; 128];
    loop {
        let svc = unsafe { IOIteratorNext(iter) };
        if svc == 0 {
            break;
        }
        if unsafe { IORegistryEntryGetName(svc, name_buf.as_mut_ptr()) } == 0 {
            let name = unsafe { std::ffi::CStr::from_ptr(name_buf.as_ptr()) }.to_string_lossy();
            if name == "pmgr" {
                let mut raw_props: *mut c_void = std::ptr::null_mut();
                if unsafe {
                    IORegistryEntryCreateCFProperties(svc, &mut raw_props, std::ptr::null(), 0)
                } == 0
                {
                    if let Some(props) = unsafe { CfOwned::from_owned(raw_props) } {
                        out.ecore_mhz = parse_table(props.as_ptr(), k_e.as_ref());
                        out.pcore_mhz = parse_table(props.as_ptr(), k_p.as_ref());
                        out.gpu_mhz = parse_table(props.as_ptr(), k_g.as_ref());
                    }
                }
                unsafe { IOObjectRelease(svc) };
                break;
            }
        }
        unsafe { IOObjectRelease(svc) };
    }
    unsafe { IOObjectRelease(iter) };
    out
}

/// Queries Metal's unified GPU recommended max working set size once at init (zero root).
fn query_metal_working_set_bytes() -> u64 {
    let lib = unsafe {
        libc::dlopen(
            c"/System/Library/Frameworks/Metal.framework/Metal".as_ptr(),
            libc::RTLD_LAZY,
        )
    };
    if lib.is_null() {
        return 0;
    }
    let sym = unsafe { libc::dlsym(lib, c"MTLCreateSystemDefaultDevice".as_ptr()) };
    if sym.is_null() {
        return 0;
    }
    let create: MTLCreateFn = unsafe { std::mem::transmute(sym) };
    let dev = unsafe { create() };
    if dev.is_null() {
        return 0;
    }
    let bytes: u64 = unsafe { msg_send![dev, recommendedMaxWorkingSetSize] };
    unsafe {
        let _: () = msg_send![dev, release];
    }
    bytes
}

pub struct IOReportAdapter {
    api: Option<IOReportApi>,
    subscription: *mut c_void,
    sub_channels: *mut c_void,
    dvfs: Rc<DvfsTables>,
    thermals: Option<ThermalSensors>,
    gpu_working_set_bytes: u64,
    prev_sample: Option<CfOwned>,
    prev_abs_ns: u64,
    last_stats: Option<AppleSiliconStats>,
}

unsafe impl Send for IOReportAdapter {}

impl IOReportAdapter {
    pub fn new() -> Self {
        let dvfs = Rc::new(read_pmgr_dvfs_tables());
        let thermals = ThermalSensors::open();
        let gpu_working_set_bytes = query_metal_working_set_bytes();

        let mut this = Self {
            api: None,
            subscription: std::ptr::null_mut(),
            sub_channels: std::ptr::null_mut(),
            dvfs,
            thermals,
            gpu_working_set_bytes,
            prev_sample: None,
            prev_abs_ns: 0,
            last_stats: None,
        };
        let Some(api) = IOReportApi::load() else {
            return this;
        };
        let Some(grp_energy) = CfOwned::cf_string("Energy Model") else {
            return this;
        };
        let raw_energy =
            unsafe { (api.copy_channels)(grp_energy.as_ptr(), std::ptr::null(), 0, 0, 0) };
        let Some(ch_energy) = (unsafe { CfOwned::from_owned(raw_energy) }) else {
            return this;
        };
        let mut_ch =
            unsafe { CFDictionaryCreateMutableCopy(std::ptr::null(), 0, ch_energy.as_ptr()) };
        if mut_ch.is_null() {
            return this;
        }

        // Merge CPU Core Performance States & GPU Performance States for live MHz clocks!
        if let (Some(g_cpu), Some(s_cpu)) = (
            CfOwned::cf_string("CPU Stats"),
            CfOwned::cf_string("CPU Core Performance States"),
        ) {
            let raw = unsafe { (api.copy_channels)(g_cpu.as_ptr(), s_cpu.as_ptr(), 0, 0, 0) };
            if let Some(ch) = unsafe { CfOwned::from_owned(raw) } {
                unsafe { (api.merge_channels)(mut_ch, ch.as_ptr(), std::ptr::null()) };
            }
        }
        if let (Some(g_gpu), Some(s_gpu)) = (
            CfOwned::cf_string("GPU Stats"),
            CfOwned::cf_string("GPU Performance States"),
        ) {
            let raw = unsafe { (api.copy_channels)(g_gpu.as_ptr(), s_gpu.as_ptr(), 0, 0, 0) };
            if let Some(ch) = unsafe { CfOwned::from_owned(raw) } {
                unsafe { (api.merge_channels)(mut_ch, ch.as_ptr(), std::ptr::null()) };
            }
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
        // Cache readings across rapid (<450ms) bursts BEFORE calling into IOKit,
        // while sampling fresh Watts, MHz, and °C on every 0.5s/1s/2s/5s UI tick!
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
        struct Accum {
            cpu_j: f64,
            gpu_j: f64,
            ane_j: f64,
            dram_j: f64,
            core_sum_j: f64,
            saw_cpu_agg: bool,
            e_freq_num: f64,
            e_freq_den: f64,
            p_freq_num: f64,
            p_freq_den: f64,
            g_freq_num: f64,
            g_freq_den: f64,
        }
        let acc = Rc::new(RefCell::new(Accum::default()));
        let acc_cb = Rc::clone(&acc);
        let dvfs_cb = Rc::clone(&self.dvfs);

        let get_group = api.get_group;
        let get_name = api.get_channel_name;
        let get_unit = api.get_unit_label;
        let get_simple = api.get_simple_int;
        let get_format = api.get_format;
        let state_count = api.state_count;
        let state_name = api.state_name;
        let state_res = api.state_residency;

        let block = RcBlock::new(move |ch: *const c_void| -> i32 {
            if ch.is_null() {
                return 0;
            }
            let fmt = unsafe { get_format(ch) };
            let mut grp_buf = [0u8; 32];
            let grp = cf_to_stack_str(unsafe { get_group(ch) }, &mut grp_buf);

            // Format 1 == kIOReportFormatSimple (Energy Model counters)
            if fmt == 1 && grp == "Energy Model" {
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
                return 0;
            }

            // Format 2 == kIOReportFormatState (CPU/GPU DVFS P-state residencies -> live MHz)
            if fmt == 2 && (grp == "CPU Stats" || grp == "GPU Stats") {
                let mut name_buf = [0u8; 64];
                let ch_name = cf_to_stack_str(unsafe { get_name(ch) }, &mut name_buf);
                let (table, kind): (&[u32], u8) = if grp == "GPU Stats" && ch_name == "GPUPH" {
                    (&dvfs_cb.gpu_mhz, 2)
                } else if grp == "CPU Stats" && ch_name.starts_with("ECPU") {
                    (&dvfs_cb.ecore_mhz, 0)
                } else if grp == "CPU Stats" && ch_name.starts_with("PCPU") {
                    (&dvfs_cb.pcore_mhz, 1)
                } else {
                    return 0;
                };
                if table.is_empty() {
                    return 0;
                }
                let cnt = unsafe { state_count(ch) };
                if cnt <= 0 || cnt > 64 {
                    return 0;
                }
                let mut active_idx = 0usize;
                let mut sum_weighted = 0.0f64;
                let mut sum_res = 0.0f64;
                let mut st_buf = [0u8; 32];
                for i in 0..cnt {
                    let sname = cf_to_stack_str(unsafe { state_name(ch, i) }, &mut st_buf);
                    if sname == "IDLE" || sname == "DOWN" || sname == "OFF" {
                        continue;
                    }
                    let res = unsafe { state_res(ch, i) };
                    if let Some(&mhz) = table.get(active_idx) {
                        if res > 0 {
                            sum_weighted += (res as f64) * (mhz as f64);
                            sum_res += res as f64;
                        }
                    }
                    active_idx += 1;
                }
                if sum_res > 0.0 {
                    let mut a = acc_cb.borrow_mut();
                    match kind {
                        0 => {
                            a.e_freq_num += sum_weighted;
                            a.e_freq_den += sum_res;
                        }
                        1 => {
                            a.p_freq_num += sum_weighted;
                            a.p_freq_den += sum_res;
                        }
                        _ => {
                            a.g_freq_num += sum_weighted;
                            a.g_freq_den += sum_res;
                        }
                    }
                }
            }
            0
        });

        let block_ptr =
            (&*block as *const block2::Block<dyn Fn(*const c_void) -> i32>) as *const c_void;
        unsafe {
            (api.iterate)(delta.as_ptr(), block_ptr);
        }

        let (soc_die_temp_c, soc_peak_temp_c, ssd_temp_c) = self
            .thermals
            .as_ref()
            .map(|t| t.read_temps())
            .unwrap_or((None, None, None));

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

        let ecore_mhz = (a.e_freq_den > 0.0).then(|| (a.e_freq_num / a.e_freq_den).round() as u32);
        let pcore_mhz = (a.p_freq_den > 0.0).then(|| (a.p_freq_num / a.p_freq_den).round() as u32);
        let gpu_mhz = (a.g_freq_den > 0.0).then(|| (a.g_freq_num / a.g_freq_den).round() as u32);

        let stats = AppleSiliconStats {
            cpu_watts: cpu_w,
            gpu_watts: gpu_w,
            ane_watts: ane_w,
            dram_watts: dram_w,
            total_watts: cpu_w + gpu_w + ane_w + dram_w,
            ecore_mhz,
            pcore_mhz,
            gpu_mhz,
            soc_die_temp_c,
            soc_peak_temp_c,
            ssd_temp_c,
            gpu_working_set_bytes: self.gpu_working_set_bytes,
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
