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
    fn IOServiceGetMatchingService(main_port: u32, matching: *mut c_void) -> u32;
    fn IOServiceOpen(service: u32, owning_task: u32, r#type: u32, connect: *mut u32) -> i32;
    fn IOServiceClose(connect: u32) -> i32;
    fn IOConnectCallStructMethod(
        connection: u32,
        selector: u32,
        input_struct: *const c_void,
        input_struct_cnt: usize,
        output_struct: *mut c_void,
        output_struct_cnt: *mut usize,
    ) -> i32;
    static mach_task_self_: u32;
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

// ---------------------------------------------------------------------------
// Zero-Root AppleSMC Client (Fan RPM, Whole-System Wall Power `PSTR`, Battery °C)
// ---------------------------------------------------------------------------

struct SmcClient {
    conn: u32,
    fan_count: usize,
    fan_max_rpm: [Option<u32>; 2],
}

impl SmcClient {
    fn open() -> Option<Self> {
        let matching = unsafe { IOServiceMatching(c"AppleSMC".as_ptr()) };
        if matching.is_null() {
            return None;
        }
        let service = unsafe { IOServiceGetMatchingService(0, matching) };
        if service == 0 {
            return None;
        }
        let mut conn: u32 = 0;
        let kr = unsafe { IOServiceOpen(service, mach_task_self_, 0, &mut conn) };
        unsafe { IOObjectRelease(service) };
        if kr != 0 || conn == 0 {
            return None;
        }
        let mut client = Self {
            conn,
            fan_count: 0,
            fan_max_rpm: [None, None],
        };
        if let Some((dt, buf, sz)) = client.read_key_raw(*b"FNum") {
            if dt == *b"ui8 " && sz >= 1 {
                client.fan_count = (buf[0] as usize).min(2);
            }
        }
        if client.fan_count >= 1 {
            client.fan_max_rpm[0] = client
                .read_float(*b"F0Mx")
                .filter(|&v| v.is_finite() && v > 100.0 && v < 20_000.0)
                .map(|v| v.round() as u32);
        }
        if client.fan_count >= 2 {
            client.fan_max_rpm[1] = client
                .read_float(*b"F1Mx")
                .filter(|&v| v.is_finite() && v > 100.0 && v < 20_000.0)
                .map(|v| v.round() as u32);
        }
        Some(client)
    }

    fn read_key_raw(&self, key: [u8; 4]) -> Option<([u8; 4], [u8; 32], usize)> {
        let mut inp = [0u8; 80];
        let mut out = [0u8; 80];
        let fc = u32::from_be_bytes(key);
        inp[0..4].copy_from_slice(&fc.to_ne_bytes());
        inp[42] = 9; // kSMCGetKeyInfo
        let mut out_sz = 80usize;
        let kr1 = unsafe {
            IOConnectCallStructMethod(
                self.conn,
                2,
                inp.as_ptr().cast(),
                80,
                out.as_mut_ptr().cast(),
                &mut out_sz,
            )
        };
        if kr1 != 0 || out[40] != 0 {
            return None;
        }
        let sz = u32::from_ne_bytes([out[28], out[29], out[30], out[31]]) as usize;
        let dt_u32 = u32::from_ne_bytes([out[32], out[33], out[34], out[35]]);
        if sz == 0 || sz > 32 {
            return None;
        }
        let mut inp2 = [0u8; 80];
        let mut out2 = [0u8; 80];
        inp2[0..4].copy_from_slice(&inp[0..4]);
        inp2[28..32].copy_from_slice(&out[28..32]);
        inp2[42] = 5; // kSMCReadKey
        out_sz = 80;
        let kr2 = unsafe {
            IOConnectCallStructMethod(
                self.conn,
                2,
                inp2.as_ptr().cast(),
                80,
                out2.as_mut_ptr().cast(),
                &mut out_sz,
            )
        };
        if kr2 != 0 || out2[40] != 0 {
            return None;
        }
        let mut payload = [0u8; 32];
        payload[..sz].copy_from_slice(&out2[48..48 + sz]);
        Some((dt_u32.to_be_bytes(), payload, sz))
    }

    fn read_float(&self, key: [u8; 4]) -> Option<f32> {
        let (dt, buf, sz) = self.read_key_raw(key)?;
        if dt == *b"flt " && sz >= 4 {
            let v = f32::from_ne_bytes([buf[0], buf[1], buf[2], buf[3]]);
            return v.is_finite().then_some(v);
        }
        if dt == *b"fpe2" && sz >= 2 {
            let raw = u16::from_be_bytes([buf[0], buf[1]]);
            return Some((raw as f32) / 4.0);
        }
        if dt == *b"sp78" && sz >= 2 {
            let raw = i16::from_be_bytes([buf[0], buf[1]]);
            return Some((raw as f32) / 256.0);
        }
        None
    }

    fn read_snapshot(&self) -> (Option<f32>, [Option<u32>; 2], [Option<u32>; 2], Option<f32>) {
        let sys_w = self
            .read_float(*b"PSTR")
            .or_else(|| self.read_float(*b"PDTR"))
            .filter(|&w| w.is_finite() && (0.0..=500.0).contains(&w));
        let mut fans = [None, None];
        if self.fan_count >= 1 {
            fans[0] = self
                .read_float(*b"F0Ac")
                .filter(|&r| r.is_finite() && (0.0..=20_000.0).contains(&r))
                .map(|r| r.round() as u32);
        }
        if self.fan_count >= 2 {
            fans[1] = self
                .read_float(*b"F1Ac")
                .filter(|&r| r.is_finite() && (0.0..=20_000.0).contains(&r))
                .map(|r| r.round() as u32);
        }
        let batt_c = self
            .read_float(*b"TB0T")
            .filter(|&t| t.is_finite() && (5.0..=85.0).contains(&t));
        (sys_w, fans, self.fan_max_rpm, batt_c)
    }
}

impl Drop for SmcClient {
    fn drop(&mut self) {
        if self.conn != 0 {
            unsafe { IOServiceClose(self.conn) };
            self.conn = 0;
        }
    }
}

fn parse_gbps_bucket(sname: &str) -> f64 {
    let t = sname.trim();
    if let Some(num) = t.strip_suffix("GB/s") {
        return num.trim().parse::<f64>().unwrap_or(0.0).max(0.0);
    }
    if let Some(num) = t.strip_suffix("MB/s") {
        return (num.trim().parse::<f64>().unwrap_or(0.0).max(0.0)) * 1e-3;
    }
    0.0
}

pub struct IOReportAdapter {
    api: Option<IOReportApi>,
    subscription: *mut c_void,
    sub_channels: *mut c_void,
    dvfs: Rc<DvfsTables>,
    thermals: Option<ThermalSensors>,
    smc: Option<SmcClient>,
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
        let smc = SmcClient::open();
        let gpu_working_set_bytes = query_metal_working_set_bytes();

        let mut this = Self {
            api: None,
            subscription: std::ptr::null_mut(),
            sub_channels: std::ptr::null_mut(),
            dvfs,
            thermals,
            smc,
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

        // Merge CPU/GPU DVFS clocks, Unified Memory Bandwidth (PMP/DCS BW),
        // ProMotion Display Scanout (DCP), Backlight Nits, and GPU Throttler counters!
        for (grp, sub) in [
            ("CPU Stats", "CPU Core Performance States"),
            ("GPU Stats", "GPU Performance States"),
            ("GPU Stats", "GPU Throttler Counters"),
            ("PMP", "DCS BW"),
            ("DCP", "display stats"),
            ("backlight report", "brightness report"),
        ] {
            if let (Some(g_cf), Some(s_cf)) = (CfOwned::cf_string(grp), CfOwned::cf_string(sub)) {
                let raw = unsafe { (api.copy_channels)(g_cf.as_ptr(), s_cf.as_ptr(), 0, 0, 0) };
                if let Some(ch) = unsafe { CfOwned::from_owned(raw) } {
                    unsafe { (api.merge_channels)(mut_ch, ch.as_ptr(), std::ptr::null()) };
                }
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

    /// Discards any prior IOReport baseline and cached stats so the next sample after
    /// sleep, discontinuity, or masked-off power collection reacquires a fresh baseline
    /// instead of computing a stale delta across the gap.
    pub fn invalidate_baseline(&mut self) {
        self.prev_sample = None;
        self.prev_abs_ns = 0;
        self.last_stats = None;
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

        // Read instantaneous display brightness (MilliNits) from `cur` before storing it as `prev`.
        let nits_cell = Rc::new(RefCell::new(None::<f32>));
        let nits_cb = Rc::clone(&nits_cell);
        let get_group_abs = api.get_group;
        let get_name_abs = api.get_channel_name;
        let get_simple_abs = api.get_simple_int;
        let get_format_abs = api.get_format;
        let abs_block = RcBlock::new(move |ch: *const c_void| -> i32 {
            if ch.is_null() || unsafe { get_format_abs(ch) } != 1 {
                return 0;
            }
            let mut gb = [0u8; 32];
            if cf_to_stack_str(unsafe { get_group_abs(ch) }, &mut gb) == "backlight report" {
                let mut nb = [0u8; 48];
                if cf_to_stack_str(unsafe { get_name_abs(ch) }, &mut nb) == "MilliNits value" {
                    let v = unsafe { get_simple_abs(ch, 0) };
                    if (0..=5_000_000).contains(&v) {
                        *nits_cb.borrow_mut() = Some((v as f32) * 1e-3);
                    }
                }
            }
            0
        });
        let abs_ptr =
            (&*abs_block as *const block2::Block<dyn Fn(*const c_void) -> i32>) as *const c_void;
        unsafe {
            (api.iterate)(cur.as_ptr(), abs_ptr);
        }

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
            bw_total_gbps: Option<f64>,
            bw_cpu_gbps: f64,
            bw_cpu_seen: bool,
            bw_gpu_gbps: Option<f64>,
            bw_ane_gbps: f64,
            bw_ane_seen: bool,
            bw_media_gbps: f64,
            bw_media_seen: bool,
            dcp_frames: i64,
            dcp_seen: bool,
            gpu_throttle_events: u64,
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

            // Format 1 == kIOReportFormatSimple (Energy Model, DCP frame_count, GPU Throttler)
            if fmt == 1 {
                if grp == "Energy Model" {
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
                } else if grp == "DCP" {
                    let mut name_buf = [0u8; 48];
                    if cf_to_stack_str(unsafe { get_name(ch) }, &mut name_buf) == "frame_count" {
                        let val = unsafe { get_simple(ch, 0) };
                        if val >= 0 {
                            let mut a = acc_cb.borrow_mut();
                            a.dcp_frames = val;
                            a.dcp_seen = true;
                        }
                    }
                } else if grp == "GPU Stats" {
                    let mut name_buf = [0u8; 64];
                    if cf_to_stack_str(unsafe { get_name(ch) }, &mut name_buf)
                        == "Throttle Counter Total"
                    {
                        let val = unsafe { get_simple(ch, 0) };
                        if val > 0 {
                            acc_cb.borrow_mut().gpu_throttle_events = val as u64;
                        }
                    }
                }
                return 0;
            }

            // Format 2 == kIOReportFormatState (CPU/GPU DVFS clocks + PMP/DCS Unified Memory BW)
            if fmt == 2 && grp == "PMP" {
                let mut name_buf = [0u8; 64];
                let ch_name = cf_to_stack_str(unsafe { get_name(ch) }, &mut name_buf);
                let bucket_kind = if ch_name == "AMCC RD+WR" {
                    0u8
                } else if ch_name == "AGX RD+WR" {
                    1u8
                } else if (ch_name.starts_with("PACC") || ch_name.starts_with("EACC"))
                    && ch_name.ends_with("RD+WR")
                {
                    2u8
                } else if ch_name.starts_with("ANE") && ch_name.ends_with("RD+WR") {
                    3u8
                } else if (ch_name.starts_with("AVE")
                    || ch_name.starts_with("AVD")
                    || ch_name.starts_with("PRORES")
                    || ch_name.starts_with("JPEG"))
                    && ch_name.ends_with("RD+WR")
                {
                    4u8
                } else {
                    return 0;
                };
                let cnt = unsafe { state_count(ch) };
                if cnt <= 0 || cnt > 64 {
                    return 0;
                }
                let mut sum_weighted = 0.0f64;
                let mut sum_res = 0.0f64;
                let mut st_buf = [0u8; 32];
                for i in 0..cnt {
                    let res = unsafe { state_res(ch, i) };
                    if res <= 0 {
                        continue;
                    }
                    let sname = cf_to_stack_str(unsafe { state_name(ch, i) }, &mut st_buf);
                    let gbps = parse_gbps_bucket(sname);
                    sum_weighted += (res as f64) * gbps;
                    sum_res += res as f64;
                }
                if sum_res > 0.0 {
                    let avg_gbps = sum_weighted / sum_res;
                    let mut a = acc_cb.borrow_mut();
                    match bucket_kind {
                        0 => a.bw_total_gbps = Some(avg_gbps),
                        1 => a.bw_gpu_gbps = Some(avg_gbps),
                        2 => {
                            a.bw_cpu_gbps += avg_gbps;
                            a.bw_cpu_seen = true;
                        }
                        3 => {
                            a.bw_ane_gbps += avg_gbps;
                            a.bw_ane_seen = true;
                        }
                        _ => {
                            a.bw_media_gbps += avg_gbps;
                            a.bw_media_seen = true;
                        }
                    }
                }
                return 0;
            }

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
        let (system_watts, fan_rpm, fan_max_rpm, battery_temp_c) = self
            .smc
            .as_ref()
            .map(|s| s.read_snapshot())
            .unwrap_or((None, [None, None], [None, None], None));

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
        let display_hz = (a.dcp_seen && dt_s > 0.05)
            .then(|| ((a.dcp_frames as f64) / dt_s).clamp(0.0, 240.0) as f32);
        let display_nits = *nits_cell.borrow();

        let stats = AppleSiliconStats {
            cpu_watts: cpu_w,
            gpu_watts: gpu_w,
            ane_watts: ane_w,
            dram_watts: dram_w,
            total_watts: cpu_w + gpu_w + ane_w + dram_w,
            system_watts,
            ecore_mhz,
            ecore_max_mhz: self.dvfs.ecore_mhz.last().copied(),
            pcore_mhz,
            pcore_max_mhz: self.dvfs.pcore_mhz.last().copied(),
            gpu_mhz,
            gpu_max_mhz: self.dvfs.gpu_mhz.last().copied(),
            soc_die_temp_c,
            soc_peak_temp_c,
            ssd_temp_c,
            battery_temp_c,
            gpu_working_set_bytes: self.gpu_working_set_bytes,
            mem_bw_total_gbps: a.bw_total_gbps.map(|v| v as f32),
            mem_bw_cpu_gbps: a.bw_cpu_seen.then_some(a.bw_cpu_gbps as f32),
            mem_bw_gpu_gbps: a.bw_gpu_gbps.map(|v| v as f32),
            mem_bw_ane_gbps: a.bw_ane_seen.then_some(a.bw_ane_gbps as f32),
            mem_bw_media_gbps: a.bw_media_seen.then_some(a.bw_media_gbps as f32),
            display_hz,
            display_nits,
            fan_rpm,
            fan_max_rpm,
            gpu_throttle_events: a.gpu_throttle_events,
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

#[cfg(test)]
mod tests {
    use super::IOReportAdapter;
    use crate::model::AppleSiliconStats;
    use crate::tcb::ffi_guard::CfOwned;

    #[test]
    fn invalidate_baseline_clears_sample_timestamp_and_cached_stats() {
        let mut adapter = IOReportAdapter::new();
        adapter.prev_sample = CfOwned::cf_string("synthetic-baseline");
        adapter.prev_abs_ns = 123_456_789_000;
        adapter.last_stats = Some(AppleSiliconStats {
            cpu_watts: 12.5,
            gpu_watts: 4.0,
            ane_watts: 0.5,
            dram_watts: 1.5,
            total_watts: 18.5,
            ..Default::default()
        });

        adapter.invalidate_baseline();

        assert!(adapter.prev_sample.is_none());
        assert_eq!(adapter.prev_abs_ns, 0);
        assert!(adapter.last_stats.is_none());

        // If hardware IOReport is available on this host, the very next sample after
        // invalidation must only capture a fresh baseline and return None (no stale delta).
        if adapter.is_supported() {
            assert!(adapter.sample(200_000_000_000).is_none());
            assert!(adapter.prev_sample.is_some());
            assert_eq!(adapter.prev_abs_ns, 200_000_000_000);
        }
    }
}
