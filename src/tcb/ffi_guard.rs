//! Audited FFI layout boundary & RAII ownership wrappers for macOS kernel APIs.
//! Every consumed struct layout, alignment, and constant here is mechanically verified
//! against the installed macOS SDK headers by `tests/sdk_abi_verifier.rs`.
//! Note: layout checks establish binary ABI matching, not runtime flag semantics.

use std::ffi::c_void;
use std::mem::{size_of, MaybeUninit};
use std::ptr::NonNull;

pub const RUSAGE_INFO_V6: libc::c_int = 6;
pub const PROC_PIDLISTFDS: libc::c_int = 1;
pub const PROC_PIDTASKALLINFO: libc::c_int = 2;
pub const PROC_PIDTBSDINFO: libc::c_int = 3;
pub const PROC_PIDVNODEPATHINFO: libc::c_int = 9;
pub const PROC_PIDARCHINFO: libc::c_int = 19;
pub const PROC_PIDFDVNODEPATHINFO: libc::c_int = 2;
pub const PROC_PIDFDSOCKETINFO: libc::c_int = 3;
pub const PROC_PIDFDPIPEINFO: libc::c_int = 6;
pub const PROX_FDTYPE_VNODE: u32 = 1;
pub const PROX_FDTYPE_SOCKET: u32 = 2;
pub const PROX_FDTYPE_KQUEUE: u32 = 5;
pub const PROX_FDTYPE_PIPE: u32 = 6;
pub const PROX_FDTYPE_FSEVENTS: u32 = 7;
pub const CPU_STATE_USER: usize = 0;
pub const CPU_STATE_SYSTEM: usize = 1;
pub const CPU_STATE_IDLE: usize = 2;
pub const CPU_STATE_NICE: usize = 3;
pub const CPU_STATE_MAX: usize = 4;
pub const PROCESSOR_CPU_LOAD_INFO: libc::c_int = 2;
pub const HOST_VM_INFO64: libc::c_int = 4;
pub const KERN_SUCCESS: libc::c_int = 0;
pub const P_TRANSLATED: i32 = 0x0002_0000;
pub const SZOMB: i8 = 5;
pub const SSTOP: i8 = 4;
pub const CPU_TYPE_X86_64: i32 = 0x0100_0007;
pub const CPU_TYPE_ARM64: i32 = 0x0100_000C;
pub const NET_RT_IFLIST2: libc::c_int = 6;
pub const RTM_IFINFO2: u8 = 0x12;
pub const MAX_KERNEL_BUF_BYTES: usize = 64 * 1024 * 1024;
pub const K_CF_STRING_ENCODING_UTF8: u32 = 0x0800_0100;
pub const K_CF_NUMBER_SINT64_TYPE: isize = 4;

#[repr(C)]
#[derive(Copy, Clone, Debug)]
pub struct RusageInfoV6 {
    pub ri_uuid: [u8; 16],
    pub ri_user_time: u64,
    pub ri_system_time: u64,
    pub ri_pkg_idle_wkups: u64,
    pub ri_interrupt_wkups: u64,
    pub ri_pageins: u64,
    pub ri_wired_size: u64,
    pub ri_resident_size: u64,
    pub ri_phys_footprint: u64,
    pub ri_proc_start_abstime: u64,
    pub _pad_child: [u64; 7],
    pub ri_diskio_bytesread: u64,
    pub ri_diskio_byteswritten: u64,
    pub ri_cpu_time_qos: [u64; 6],
    pub _pad_qos_tail: [u64; 3],
    pub ri_logical_writes: u64,
    pub ri_lifetime_max_phys_footprint: u64,
    pub ri_instructions: u64,
    pub ri_cycles: u64,
    pub _pad_energy_billed: [u64; 3],
    pub ri_runnable_time: u64,
    pub ri_flags: u64,
    pub ri_user_ptime: u64,
    pub ri_system_ptime: u64,
    pub _pad_pcycles: [u64; 2],
    pub ri_energy_nj: u64,
    pub ri_penergy_nj: u64,
    pub _pad_secure: [u64; 2],
    pub ri_neural_footprint: u64,
    pub _pad_tail: [u64; 11],
}

#[repr(C)]
#[derive(Copy, Clone)]
pub struct ProcBsdInfo {
    pub pbi_flags: u32,
    pub pbi_status: u32,
    pub pbi_xstatus: u32,
    pub pbi_pid: u32,
    pub pbi_ppid: u32,
    pub pbi_uid: libc::uid_t,
    pub _pad_ids: [u32; 6],
    pub pbi_comm: [u8; 16],
    pub pbi_name: [u8; 32],
    pub pbi_nfiles: u32,
    pub pbi_pgid: u32,
    pub _pad_tty: [u32; 4],
    pub pbi_start_tvsec: u64,
    pub pbi_start_tvusec: u64,
}

#[repr(C)]
#[derive(Copy, Clone, Debug)]
pub struct ProcTaskInfo {
    pub pti_virtual_size: u64,
    pub pti_resident_size: u64,
    pub pti_total_user: u64,
    pub pti_total_system: u64,
    pub _pad_threads: [u64; 2],
    pub pti_policy: i32,
    pub pti_faults: i32,
    pub pti_pageins: i32,
    pub pti_cow_faults: i32,
    pub pti_messages_sent: i32,
    pub pti_messages_received: i32,
    pub pti_syscalls_mach: i32,
    pub pti_syscalls_unix: i32,
    pub pti_csw: i32,
    pub pti_threadnum: i32,
    pub pti_numrunning: i32,
    pub pti_priority: i32,
}

#[repr(C)]
#[derive(Copy, Clone)]
pub struct ProcTaskAllInfo {
    pub pbsd: ProcBsdInfo,
    pub ptinfo: ProcTaskInfo,
}

#[repr(C)]
#[derive(Copy, Clone, Debug)]
pub struct ProcArchInfo {
    pub p_cputype: i32,
    pub p_cpusubtype: i32,
}

#[repr(C)]
#[derive(Copy, Clone, Debug)]
pub struct ProcFdInfo {
    pub proc_fd: i32,
    pub proc_fdtype: u32,
}

#[repr(C)]
#[derive(Copy, Clone, Debug)]
pub struct XswUsage {
    pub xsu_total: u64,
    pub xsu_avail: u64,
    pub xsu_used: u64,
    pub xsu_pagesize: u32,
    pub xsu_encrypted: libc::c_int,
}

#[repr(C)]
#[derive(Copy, Clone, Debug)]
pub struct IfData64 {
    pub _pad0: [u8; 8],
    pub _pad1: [u32; 2],
    pub ifi_baudrate: u64,
    pub ifi_ipackets: u64,
    pub ifi_ierrors: u64,
    pub ifi_opackets: u64,
    pub _pad2: [u64; 2],
    pub ifi_ibytes: u64,
    pub ifi_obytes: u64,
    pub _pad3: [u64; 4],
    pub _pad4: [i32; 4],
}

#[repr(C, packed(4))]
#[derive(Copy, Clone, Debug)]
pub struct IfMsghdr2 {
    pub ifm_msglen: u16,
    pub ifm_version: u8,
    pub ifm_type: u8,
    pub ifm_addrs: i32,
    pub ifm_flags: i32,
    pub ifm_index: u16,
    pub _pad: u16,
    pub _pad_snd: [i32; 4],
    pub ifm_data: IfData64,
}

#[repr(C)]
#[derive(Copy, Clone)]
pub struct KinfoProc {
    pub p_starttime_sec: i64,
    pub p_starttime_usec: i32,
    pub _pad0: [u8; 20],
    pub p_flag: i32,
    pub p_stat: i8,
    pub _pad1: [u8; 3],
    pub p_pid: i32,
    pub _pad2: [u8; 199],
    pub p_comm: [u8; 17],
    pub _pad3: [u8; 160],
    pub cr_uid: u32,
    pub _pad4: [u8; 136],
    pub e_ppid: i32,
    pub e_pgid: i32,
    pub _pad5: [u8; 80],
}

impl KinfoProc {
    #[inline] pub fn pid(&self) -> i32 { self.p_pid }
    #[inline] pub fn ppid(&self) -> i32 { self.e_ppid }
    #[inline] pub fn pgid(&self) -> i32 { self.e_pgid }
    #[inline] pub fn uid(&self) -> u32 { self.cr_uid }
    #[inline] pub fn flag(&self) -> i32 { self.p_flag }
    #[inline] pub fn stat(&self) -> i8 { self.p_stat }
    #[inline] pub fn start_sec(&self) -> i64 { self.p_starttime_sec }
    #[inline] pub fn start_usec(&self) -> i32 { self.p_starttime_usec }
    pub fn comm(&self) -> String { c_bytes_to_lossy_str(&self.p_comm) }
}

#[repr(C)]
#[derive(Copy, Clone, Debug)]
pub struct MachTimebaseInfo {
    pub numer: u32,
    pub denom: u32,
}

unsafe extern "C" {
    pub fn proc_pid_rusage(pid: libc::c_int, flavor: libc::c_int, buffer: *mut *mut c_void) -> libc::c_int;
    pub fn proc_pidinfo(pid: libc::c_int, flavor: libc::c_int, arg: u64, buffer: *mut c_void, buffersize: libc::c_int) -> libc::c_int;
    pub fn proc_pidfdinfo(pid: libc::c_int, fd: libc::c_int, flavor: libc::c_int, buffer: *mut c_void, buffersize: libc::c_int) -> libc::c_int;
    pub fn proc_pidpath(pid: libc::c_int, buffer: *mut c_void, buffersize: u32) -> libc::c_int;
    pub fn mach_host_self() -> u32;
    pub fn mach_task_self() -> u32;
    pub fn mach_absolute_time() -> u64;
    pub fn mach_continuous_time() -> u64;
    pub fn mach_timebase_info(info: *mut MachTimebaseInfo) -> libc::c_int;
    pub fn host_page_size(host: u32, out_page_size: *mut usize) -> libc::c_int;
    pub fn host_statistics64(host_priv: u32, flavor: libc::c_int, out: *mut libc::c_int, cnt: *mut u32) -> libc::c_int;
    pub fn host_processor_info(host: u32, flavor: libc::c_int, out_n: *mut u32, out_p: *mut *mut libc::c_int, out_cnt: *mut u32) -> libc::c_int;
    pub fn vm_deallocate(target_task: u32, address: usize, size: usize) -> libc::c_int;
    pub fn mach_port_deallocate(task: u32, name: u32) -> libc::c_int;
}

#[link(name = "IOKit", kind = "framework")]
unsafe extern "C" {
    pub fn IOServiceMatching(name: *const libc::c_char) -> *mut c_void;
    pub fn IOServiceGetMatchingServices(main_port: u32, matching: *mut c_void, existing: *mut u32) -> libc::c_int;
    pub fn IOIteratorNext(iterator: u32) -> u32;
    pub fn IORegistryEntryCreateCFProperty(entry: u32, key: *const c_void, allocator: *const c_void, options: u32) -> *const c_void;
    pub fn IOObjectRelease(object: u32) -> libc::c_int;
    pub fn IOPSCopyPowerSourcesInfo() -> *const c_void;
    pub fn IOPSCopyPowerSourcesList(blob: *const c_void) -> *const c_void;
    pub fn IOPSGetPowerSourceDescription(blob: *const c_void, ps: *const c_void) -> *const c_void;
    pub fn IOPMCopyAssertionsByProcess(assertions: *mut *const c_void) -> libc::c_int;
}

#[link(name = "CoreFoundation", kind = "framework")]
unsafe extern "C" {
    pub fn CFRelease(cf: *const c_void);
    pub fn CFGetTypeID(cf: *const c_void) -> usize;
    pub fn CFDictionaryGetTypeID() -> usize;
    pub fn CFArrayGetTypeID() -> usize;
    pub fn CFStringGetTypeID() -> usize;
    pub fn CFNumberGetTypeID() -> usize;
    pub fn CFBooleanGetTypeID() -> usize;
    pub fn CFDictionaryGetValue(dict: *const c_void, key: *const c_void) -> *const c_void;
    pub fn CFDictionaryGetCount(dict: *const c_void) -> isize;
    pub fn CFDictionaryGetKeysAndValues(dict: *const c_void, keys: *mut *const c_void, values: *mut *const c_void);
    pub fn CFArrayGetCount(array: *const c_void) -> isize;
    pub fn CFArrayGetValueAtIndex(array: *const c_void, idx: isize) -> *const c_void;
    pub fn CFStringCreateWithBytes(alloc: *const c_void, bytes: *const u8, num_bytes: isize, encoding: u32, is_external: u8) -> *const c_void;
    pub fn CFStringGetCString(str_ref: *const c_void, buf: *mut libc::c_char, buf_size: isize, encoding: u32) -> u8;
    pub fn CFNumberGetValue(number: *const c_void, the_type: isize, value_ptr: *mut c_void) -> u8;
    pub fn CFBooleanGetValue(boolean: *const c_void) -> u8;
}

/// Owned CoreFoundation object (ONLY constructed from Copy/Create APIs; never borrowed Get APIs).
pub struct CfOwned(NonNull<c_void>);

impl CfOwned {
    /// # Safety
    /// `ptr` must be a retained (+1) CoreFoundation object owned by the caller.
    pub unsafe fn from_owned(ptr: *const c_void) -> Option<Self> {
        NonNull::new(ptr as *mut c_void).map(Self)
    }

    pub fn as_ptr(&self) -> *const c_void { self.0.as_ptr() as *const c_void }

    pub fn cf_string(s: &str) -> Option<Self> {
        let p = unsafe {
            CFStringCreateWithBytes(std::ptr::null(), s.as_ptr(), s.len() as isize, K_CF_STRING_ENCODING_UTF8, 0)
        };
        unsafe { Self::from_owned(p) }
    }
}

impl Drop for CfOwned {
    fn drop(&mut self) { unsafe { CFRelease(self.0.as_ptr() as *const c_void) }; }
}

/// Owned IOKit kernel object (services & iterators). Calls `IOObjectRelease` on drop.
pub struct IoObject(u32);

impl IoObject {
    /// # Safety
    /// `handle` must be an owned (+1) IOKit handle acquired by the caller and not adopted elsewhere.
    pub unsafe fn from_raw(handle: u32) -> Option<Self> {
        if handle == 0 { None } else { Some(Self(handle)) }
    }

    pub fn raw(&self) -> u32 { self.0 }
}

impl Drop for IoObject {
    fn drop(&mut self) { unsafe { IOObjectRelease(self.0); } }
}

/// RAII buffer for `host_processor_info(PROCESSOR_CPU_LOAD_INFO)`.
/// Stores exact byte length (`count * sizeof(c_int)`) for matching `vm_deallocate`.
pub struct ProcessorCpuLoadBuf {
    ptr: *mut libc::c_int,
    byte_len: usize,
    num_cpus: usize,
}

impl ProcessorCpuLoadBuf {
    pub fn num_cpus(&self) -> usize { self.num_cpus }

    pub fn cores(&self) -> &[[u32; CPU_STATE_MAX]] {
        if self.ptr.is_null() || self.num_cpus == 0 { return &[]; }
        unsafe { std::slice::from_raw_parts(self.ptr as *const [u32; CPU_STATE_MAX], self.num_cpus) }
    }
}

impl Drop for ProcessorCpuLoadBuf {
    fn drop(&mut self) {
        if !self.ptr.is_null() && self.byte_len > 0 {
            unsafe { vm_deallocate(mach_task_self(), self.ptr as usize, self.byte_len); }
        }
    }
}

pub fn query_host_cpu_load() -> Result<ProcessorCpuLoadBuf, libc::c_int> {
    let (mut num_cpus, mut info_ptr, mut info_cnt) = (0u32, std::ptr::null_mut(), 0u32);
    let host = unsafe { mach_host_self() };
    let kr = unsafe { host_processor_info(host, PROCESSOR_CPU_LOAD_INFO, &mut num_cpus, &mut info_ptr, &mut info_cnt) };
    unsafe { mach_port_deallocate(mach_task_self(), host); }
    if kr != KERN_SUCCESS { return Err(kr); }
    let byte_len = (info_cnt as usize).saturating_mul(size_of::<libc::c_int>());
    let needed = (num_cpus as usize).saturating_mul(CPU_STATE_MAX);
    if info_ptr.is_null() || (info_cnt as usize) < needed {
        if !info_ptr.is_null() && byte_len > 0 {
            unsafe { vm_deallocate(mach_task_self(), info_ptr as usize, byte_len); }
        }
        return Err(-1);
    }
    Ok(ProcessorCpuLoadBuf { ptr: info_ptr, byte_len, num_cpus: num_cpus as usize })
}

pub fn query_rusage_v6(pid: i32) -> Result<RusageInfoV6, i32> {
    let mut buf = MaybeUninit::<RusageInfoV6>::zeroed();
    let ret = unsafe { proc_pid_rusage(pid, RUSAGE_INFO_V6, buf.as_mut_ptr() as *mut *mut c_void) };
    if ret == 0 {
        Ok(unsafe { buf.assume_init() })
    } else {
        Err(std::io::Error::last_os_error().raw_os_error().unwrap_or(libc::EPERM))
    }
}

/// Requires `ret == 0` AND exact single-record return size from `KERN_PROC_PID`.
pub fn query_kinfo_pid(pid: i32) -> Result<KinfoProc, i32> {
    let mut mib = [libc::CTL_KERN, libc::KERN_PROC, libc::KERN_PROC_PID, pid];
    let mut out = MaybeUninit::<KinfoProc>::zeroed();
    let mut len = size_of::<KinfoProc>();
    let ret = unsafe {
        libc::sysctl(mib.as_mut_ptr(), mib.len() as u32, out.as_mut_ptr() as *mut c_void, &mut len, std::ptr::null_mut(), 0)
    };
    if ret != 0 {
        return Err(std::io::Error::last_os_error().raw_os_error().unwrap_or(libc::ESRCH));
    }
    if len != size_of::<KinfoProc>() {
        return Err(libc::ESRCH);
    }
    Ok(unsafe { out.assume_init() })
}

/// Bounded NUL-terminated + lossy UTF-8 decoder for fixed C byte buffers.
pub fn c_bytes_to_lossy_str(bytes: &[u8]) -> String {
    let end = bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len());
    String::from_utf8_lossy(&bytes[..end]).into_owned()
}
