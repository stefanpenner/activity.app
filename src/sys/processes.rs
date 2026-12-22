//! Full macOS process enumerator built on `sysctl(KERN_PROC_ALL)`,
//! `proc_pid_rusage(RUSAGE_INFO_V6)`, `proc_pidinfo(PROC_PIDTASKALLINFO)`,
//! and bounded per-incarnation static metadata caches.
//!
//! Telemetry Truth Fixes (Post-Astra v3):
//! - Returns `Result<ProcessSnapshot, ()>` (no empty-Vec fabrication on enumeration failure).
//! - Validates `actual_len <= kinfo_buf.len()` & `actual_len % rec_size == 0`, retrying after
//!   the final resize on `ENOMEM`.
//! - Samples `now_abs_ns()` adjacent to each `rusage` query (deleted 64-query timestamp hoisting).
//! - Verifies `kinfo`/`rusage` incarnation consistency before caching static metadata on miss.
//! - Preserves cache continuity across 1-tick transient `rusage` interruptions without EVER
//!   upgrading a `Wall` key into a `Mach` key.
//! - Propagates `None` into `energy_impact` when `cpu_pct.is_none()` (no `unwrap_or(0.0)`).
//! - Deletes wrong `AppNap` (`0x2000` = `PROC_FLAG_PSUGID`) derivation (`app_nap: None`).
//! - Exposes `pbi_nfiles` honestly as `open_files` and tracks `threads_partial`.

use crate::model::{ProcessKind, ProcessRow, ProcessSnapshot};
use crate::sys::adapters::netstats::NetProcSample;
use crate::tcb::ffi_guard::{
    mach_absolute_time, proc_pidinfo, proc_pidpath, query_kinfo_pid, query_rusage_v6, KinfoProc,
    ProcArchInfo, ProcTaskAllInfo, CPU_TYPE_ARM64, CPU_TYPE_X86_64, MAX_KERNEL_BUF_BYTES,
    PROC_PIDARCHINFO, PROC_PIDTASKALLINFO, P_TRANSLATED, SSTOP, SZOMB,
};
use crate::tcb::identity::ProcKey;
use crate::tcb::math::{
    safe_cpu_pct, safe_delta_rate, CpuTimebase, MAX_SAMPLE_DT_NS, MIN_SAMPLE_DT_NS,
};
use crate::tcb::view_state::ProcLifecycle;
use std::collections::{HashMap, HashSet};
use std::ffi::CStr;
use std::mem::{size_of, MaybeUninit};
use std::sync::Arc;

const MAX_UID_CACHE_ENTRIES: usize = 1024;

#[derive(Clone)]
struct CachedMeta {
    name: Arc<str>,
    exe_path: Option<Arc<str>>,
    kind: ProcessKind,
}

const QOS_TIER_LABELS: [&str; 6] = [
    "Default",   // 0: ri_cpu_time_qos_default
    "Bg",        // 1: ri_cpu_time_qos_background
    "Utility",   // 2: ri_cpu_time_qos_utility
    "Legacy",    // 3: ri_cpu_time_qos_legacy
    "Initiated", // 4: ri_cpu_time_qos_user_initiated
    "UI",        // 5: ri_cpu_time_qos_user_interactive
];

fn dominant_qos_tier(cur: &[u64; 6], prev: Option<&[u64; 6]>) -> Option<&'static str> {
    if let Some(p) = prev {
        let mut best_idx: Option<usize> = None;
        let mut best_delta = 0u64;
        for i in 0..6 {
            let d = cur[i].saturating_sub(p[i]);
            if d > best_delta {
                best_delta = d;
                best_idx = Some(i);
            }
        }
        if let Some(i) = best_idx {
            return Some(QOS_TIER_LABELS[i]);
        }
    }
    let mut best_idx: Option<usize> = None;
    let mut best_val = 0u64;
    for (i, &v) in cur.iter().enumerate() {
        if v > best_val {
            best_val = v;
            best_idx = Some(i);
        }
    }
    best_idx.map(|i| QOS_TIER_LABELS[i])
}

#[derive(Copy, Clone)]
struct PrevSample {
    read_abstime_ns: u64,
    cpu_total_ns: u64,
    pcore_total_ns: u64,
    qos_times: [u64; 6],
    runnable_time_ns: u64,
    instructions: u64,
    cycles: u64,
    idle_wakeups: u64,
    disk_read: u64,
    disk_written: u64,
    energy_nj: u64,
    penergy_nj: u64,
    last_cpu_pct: Option<f64>,
    last_pcore_cpu_pct: Option<f64>,
    last_ecore_cpu_pct: Option<f64>,
    last_ipc: Option<f64>,
    last_qos_tier: Option<&'static str>,
    last_runnable_wait_pct: Option<f64>,
    last_idle_wakeups_per_sec: Option<f64>,
    last_disk_read_rate: Option<f64>,
    last_disk_write_rate: Option<f64>,
    last_energy_mw: Option<f64>,
    last_pcore_energy_mw: Option<f64>,
    last_energy_impact: Option<f64>,
}

#[derive(Copy, Clone)]
struct CachedTaskFields {
    threads: u32,
    open_files: u32,
    faults: u64,
    context_switches: u64,
    virtual_size: u64,
    syscalls_mach: u64,
    syscalls_unix: u64,
    messages_sent: u64,
    messages_rcvd: u64,
}

/// Computes energy impact from hardware `energy_mw` or `(cpu_pct, idle_wakeups_per_sec)`.
/// Propagates `None` whenever neither hardware power nor valid CPU delta is available
/// (never fabricating `Some(0.0)` from missing observations on short intervals).
pub fn compute_energy_impact(
    energy_mw: Option<f64>,
    cpu_pct: Option<f64>,
    idle_wakeups_per_sec: Option<f64>,
) -> Option<f64> {
    if let Some(mw) = energy_mw {
        if mw > 0.0 {
            return Some(mw / 50.0);
        }
    }
    let c = cpu_pct?;
    let w = idle_wakeups_per_sec.unwrap_or(0.0) * 0.02;
    Some((c + w).max(0.0))
}

struct SpikeGhost {
    row: ProcessRow,
    expires_abs_ns: u64,
}

const SPIKE_GHOST_THRESHOLD_CPU: f64 = 15.0;
const SPIKE_GHOST_TTL_NS: u64 = 5_000_000_000;

pub struct ProcessCollector {
    timebase: CpuTimebase,
    num_cpus: usize,
    is_elevated: bool,
    my_uid: u32,
    tick_seq: u64,
    kinfo_buf: Vec<u8>,
    live_keys_scratch: HashSet<ProcKey>,
    uid_cache: HashMap<u32, Arc<str>>,
    meta_cache: HashMap<ProcKey, CachedMeta>,
    task_cache: HashMap<ProcKey, CachedTaskFields>,
    prev_samples: HashMap<ProcKey, PrevSample>,
    energy_score_accum: HashMap<ProcKey, f64>,
    /// Tracks `(pid, start_sec, start_usec) -> Mach key` so a single-tick transient `rusage`
    /// error preserves cache entries without EVER upgrading `Wall -> Mach` on the glitch tick.
    wall_to_recent_mach: HashMap<(i32, i64, i32), ProcKey>,
    /// Optional Transient Spike Catcher: holds recently exited high-CPU processes for 5s.
    hold_exited_spikes: bool,
    last_high_cpu_rows: HashMap<ProcKey, ProcessRow>,
    spike_ghosts: HashMap<ProcKey, SpikeGhost>,
}

impl ProcessCollector {
    pub fn new(num_cpus: usize, timebase: CpuTimebase) -> Self {
        Self {
            timebase,
            num_cpus: num_cpus.max(1),
            is_elevated: unsafe { libc::geteuid() == 0 },
            my_uid: unsafe { libc::getuid() },
            tick_seq: 0,
            kinfo_buf: vec![0u8; 768 * 1024],
            live_keys_scratch: HashSet::with_capacity(768),
            uid_cache: HashMap::new(),
            meta_cache: HashMap::new(),
            task_cache: HashMap::new(),
            prev_samples: HashMap::new(),
            energy_score_accum: HashMap::new(),
            wall_to_recent_mach: HashMap::new(),
            hold_exited_spikes: false,
            last_high_cpu_rows: HashMap::new(),
            spike_ghosts: HashMap::new(),
        }
    }

    pub fn set_hold_exited_spikes(&mut self, enabled: bool) {
        self.hold_exited_spikes = enabled;
        if !enabled {
            self.last_high_cpu_rows.clear();
            self.spike_ghosts.clear();
        }
    }

    pub fn invalidate_baselines(&mut self) {
        self.prev_samples.clear();
    }

    pub fn now_abs_ns(&self) -> u64 {
        let ticks = unsafe { mach_absolute_time() };
        self.timebase.ticks_to_ns_saturating(ticks)
    }

    fn resolve_user(&mut self, uid: u32) -> Arc<str> {
        if let Some(u) = self.uid_cache.get(&uid) {
            return Arc::clone(u);
        }
        let name: Arc<str> = unsafe {
            let mut pwd = MaybeUninit::<libc::passwd>::zeroed();
            let mut buf = [0u8; 1024];
            let mut res: *mut libc::passwd = std::ptr::null_mut();
            let rc = libc::getpwuid_r(
                uid,
                pwd.as_mut_ptr(),
                buf.as_mut_ptr().cast(),
                buf.len(),
                &mut res,
            );
            if rc == 0 && !res.is_null() && !(*res).pw_name.is_null() {
                let s = CStr::from_ptr((*res).pw_name).to_string_lossy();
                Arc::from(s.as_ref())
            } else {
                Arc::from(uid.to_string())
            }
        };
        if self.uid_cache.len() >= MAX_UID_CACHE_ENTRIES {
            self.uid_cache.clear();
        }
        self.uid_cache.insert(uid, Arc::clone(&name));
        name
    }

    /// Reusable-buffer `sysctl(KERN_PROC_ALL)` with validated return length and retry after
    /// the final `ENOMEM` resize.
    fn fetch_kinfo_all(&mut self) -> Result<usize, ()> {
        let mut mib = [libc::CTL_KERN, libc::KERN_PROC, libc::KERN_PROC_ALL, 0];
        let rec_size = size_of::<KinfoProc>();

        for attempt in 0..5 {
            if !self.kinfo_buf.is_empty() {
                let mut actual_len = self.kinfo_buf.len();
                let rc = unsafe {
                    libc::sysctl(
                        mib.as_mut_ptr(),
                        3,
                        self.kinfo_buf.as_mut_ptr().cast(),
                        &mut actual_len,
                        std::ptr::null_mut(),
                        0,
                    )
                };
                if rc == 0 {
                    if actual_len > self.kinfo_buf.len() || actual_len % rec_size != 0 {
                        return Err(());
                    }
                    return Ok(actual_len / rec_size);
                }
                let err = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
                if err != libc::ENOMEM {
                    return Err(());
                }
            }
            if attempt == 4 {
                break;
            }
            let mut len: usize = 0;
            let rc = unsafe {
                libc::sysctl(
                    mib.as_mut_ptr(),
                    3,
                    std::ptr::null_mut(),
                    &mut len,
                    std::ptr::null_mut(),
                    0,
                )
            };
            if rc != 0 || len == 0 || len > MAX_KERNEL_BUF_BYTES {
                return Err(());
            }
            let alloc = (len + (len / 4).max(rec_size * 32)).min(MAX_KERNEL_BUF_BYTES);
            self.kinfo_buf.resize(alloc, 0);
        }
        Err(())
    }

    /// Samples all system processes. Returns `Err(())` on enumeration failure so callers can
    /// preserve the last-good `ProcessSnapshot` (`ProcessObservation::Stale`) or report `Unavailable`.
    #[allow(clippy::too_many_arguments)]
    pub fn sample(
        &mut self,
        windowed_pids: &HashSet<i32>,
        app_names: &HashMap<i32, Arc<str>>,
        gpu_map: &HashMap<i32, (Option<f64>, u64)>,
        net_map: &HashMap<i32, NetProcSample>,
        assertions: &HashMap<i32, (bool, u32)>,
        need_taskall: bool,
    ) -> Result<ProcessSnapshot, ()> {
        let count = self.fetch_kinfo_all()?;
        let rec_size = size_of::<KinfoProc>();
        let mut rows = Vec::with_capacity(count);
        let mut live_keys = std::mem::take(&mut self.live_keys_scratch);
        live_keys.clear();
        let mut grace_retain_keys: HashSet<ProcKey> = HashSet::new();
        let mut next_wall_to_mach: HashMap<(i32, i64, i32), ProcKey> =
            HashMap::with_capacity(count);
        let mut total_threads: u64 = 0;
        let mut threads_partial = false;
        let mut total_energy_impact: f64 = 0.0;
        let mut path_buf = [0u8; 4096];

        self.tick_seq = self.tick_seq.wrapping_add(1);
        let tick_bucket = (self.tick_seq % 16) as i32;

        let kinfo_buf = std::mem::take(&mut self.kinfo_buf);
        let is_elevated = self.is_elevated;
        let my_uid = self.my_uid;

        for i in 0..count {
            let k: KinfoProc = unsafe {
                std::ptr::read_unaligned(kinfo_buf.as_ptr().add(i * rec_size) as *const KinfoProc)
            };
            let pid = k.pid();
            if pid <= 0 {
                continue;
            }
            let ppid = k.ppid();
            let pgid = k.pgid();
            let uid = k.uid();
            let start_sec = k.start_sec();
            let start_usec = k.start_usec();

            let lifecycle = match k.stat() {
                SZOMB => ProcLifecycle::Zombie,
                SSTOP => ProcLifecycle::Stopped,
                _ => ProcLifecycle::Alive,
            };

            let can_query_priv = is_elevated || uid == my_uid;
            let (rusage_res, read_abs_ns) = if lifecycle == ProcLifecycle::Zombie || !can_query_priv
            {
                (Err(libc::EPERM), 0u64)
            } else {
                let ru = query_rusage_v6(pid);
                let ts = self.now_abs_ns();
                (ru, ts)
            };

            let wall_tuple = (pid, start_sec, start_usec);
            let (key, start_abstime, is_restricted, recent_mach_hint) = match &rusage_res {
                Ok(ru) => {
                    let mk = ProcKey::Mach {
                        pid,
                        start_abstime: ru.ri_proc_start_abstime,
                        exe_uuid: ru.ri_uuid,
                    };
                    next_wall_to_mach.insert(wall_tuple, mk);
                    (mk, Some(ru.ri_proc_start_abstime), false, None)
                }
                Err(err) => {
                    // Never upgrade a Wall observation into a Mach identity!
                    // If rusage failed transiently on a previously-Mach process (not ESRCH),
                    // keep its prior Mach cache alive for this tick so Tick 3 resumes cleanly.
                    let hint = if *err != libc::ESRCH {
                        self.wall_to_recent_mach.get(&wall_tuple).copied()
                    } else {
                        None
                    };
                    if let Some(prior_mk) = hint {
                        grace_retain_keys.insert(prior_mk);
                        next_wall_to_mach.insert(wall_tuple, prior_mk);
                    }
                    (
                        ProcKey::Wall {
                            pid,
                            start_sec,
                            start_usec,
                        },
                        None,
                        lifecycle != ProcLifecycle::Zombie,
                        hint,
                    )
                }
            };

            // On first observation (cache miss) of a Mach key, confirm kinfo still matches
            // (start_sec, start_usec, uid) to avoid combining process A's kinfo with B's rusage.
            if rusage_res.is_ok() && !self.meta_cache.contains_key(&key) {
                match query_kinfo_pid(pid) {
                    Ok(k2)
                        if k2.start_sec() == start_sec
                            && k2.start_usec() == start_usec
                            && k2.uid() == uid => {}
                    _ => continue,
                }
            }

            live_keys.insert(key);
            let user = self.resolve_user(uid);

            let meta = if let Some(cached) = self
                .meta_cache
                .get(&key)
                .or_else(|| recent_mach_hint.and_then(|mk| self.meta_cache.get(&mk)))
            {
                cached.clone()
            } else {
                let exe_path: Option<Arc<str>> = if can_query_priv {
                    let plen = unsafe {
                        proc_pidpath(pid, path_buf.as_mut_ptr().cast(), path_buf.len() as u32)
                    };
                    if plen > 0 {
                        let s = String::from_utf8_lossy(&path_buf[..plen as usize]);
                        Some(Arc::from(s.as_ref()))
                    } else {
                        None
                    }
                } else {
                    None
                };

                let name: Arc<str> = if let Some(localized) = app_names.get(&pid) {
                    Arc::clone(localized)
                } else if let Some(ref p) = exe_path {
                    let base = p.rsplit('/').next().unwrap_or(p);
                    if base.is_empty() {
                        Arc::from(k.comm())
                    } else {
                        Arc::from(base)
                    }
                } else {
                    Arc::from(k.comm())
                };

                let kind = if (k.flag() & P_TRANSLATED) != 0 {
                    ProcessKind::Intel
                } else if can_query_priv {
                    let mut arch = MaybeUninit::<ProcArchInfo>::zeroed();
                    let ar = unsafe {
                        proc_pidinfo(
                            pid,
                            PROC_PIDARCHINFO,
                            0,
                            arch.as_mut_ptr().cast(),
                            size_of::<ProcArchInfo>() as i32,
                        )
                    };
                    if ar == size_of::<ProcArchInfo>() as i32 {
                        let a = unsafe { arch.assume_init() };
                        match a.p_cputype {
                            CPU_TYPE_ARM64 => ProcessKind::Apple,
                            CPU_TYPE_X86_64 => ProcessKind::Intel,
                            _ => ProcessKind::Unknown,
                        }
                    } else {
                        #[cfg(target_arch = "aarch64")]
                        {
                            ProcessKind::Apple
                        }
                        #[cfg(not(target_arch = "aarch64"))]
                        {
                            ProcessKind::Intel
                        }
                    }
                } else {
                    #[cfg(target_arch = "aarch64")]
                    {
                        ProcessKind::Apple
                    }
                    #[cfg(not(target_arch = "aarch64"))]
                    {
                        ProcessKind::Intel
                    }
                };

                let m = CachedMeta {
                    name,
                    exe_path,
                    kind,
                };
                self.meta_cache.insert(key, m.clone());
                m
            };

            let (mut cpu_pct, mut pcore_cpu_pct, mut ecore_cpu_pct, mut ipc, mut cpu_time_ns) =
                (None, None, None, None, None);
            let (mut qos_tier, mut runnable_wait_pct) = (None, None);
            let mut idle_wakeups_per_sec = None;
            let (mut phys_footprint, mut resident_size, mut wired_size) = (None, None, None);
            let (mut peak_footprint, mut neural_footprint, mut pageins) = (None, None, None);
            let (mut disk_bytes_written, mut disk_bytes_read, mut logical_writes) =
                (None, None, None);
            let (mut disk_write_rate, mut disk_read_rate) = (None, None);
            let (mut energy_mw, mut pcore_energy_mw, mut energy_impact, mut energy_score) =
                (None, None, None, None);
            let mut proc_was_active = false;

            if let Ok(ru) = rusage_res {
                let user_ns = self.timebase.ticks_to_ns_saturating(ru.ri_user_time);
                let sys_ns = self.timebase.ticks_to_ns_saturating(ru.ri_system_time);
                let total_cpu_ns = user_ns.saturating_add(sys_ns);
                let p_user_ns = self.timebase.ticks_to_ns_saturating(ru.ri_user_ptime);
                let p_sys_ns = self.timebase.ticks_to_ns_saturating(ru.ri_system_ptime);
                let total_pcore_ns = p_user_ns.saturating_add(p_sys_ns);
                let runnable_ns = self.timebase.ticks_to_ns_saturating(ru.ri_runnable_time);

                cpu_time_ns = Some(total_cpu_ns);
                phys_footprint = Some(ru.ri_phys_footprint);
                resident_size = Some(ru.ri_resident_size);
                wired_size = Some(ru.ri_wired_size);
                peak_footprint = Some(ru.ri_lifetime_max_phys_footprint);
                neural_footprint = if ru.ri_neural_footprint > 0 {
                    Some(ru.ri_neural_footprint)
                } else {
                    None
                };
                pageins = Some(ru.ri_pageins);
                disk_bytes_read = Some(ru.ri_diskio_bytesread);
                disk_bytes_written = Some(ru.ri_diskio_byteswritten);
                logical_writes = Some(ru.ri_logical_writes);

                let mut update_baseline = true;
                if let Some(prev) = self.prev_samples.get(&key).copied() {
                    proc_was_active = total_cpu_ns != prev.cpu_total_ns
                        || ru.ri_diskio_bytesread != prev.disk_read
                        || ru.ri_diskio_byteswritten != prev.disk_written;
                    let dt_ns = read_abs_ns.saturating_sub(prev.read_abstime_ns);
                    if dt_ns < MIN_SAMPLE_DT_NS {
                        // Sub-50ms rapid refresh (e.g. tab switch or Cmd+R burst): keep the
                        // existing baseline so rates are not starved AND preserve the <50ms-old
                        // last valid rates instead of flashing "--" and reordering 400+ rows.
                        update_baseline = false;
                        cpu_pct = prev.last_cpu_pct;
                        pcore_cpu_pct = prev.last_pcore_cpu_pct;
                        ecore_cpu_pct = prev.last_ecore_cpu_pct;
                        ipc = prev.last_ipc;
                        qos_tier = prev.last_qos_tier;
                        runnable_wait_pct = prev.last_runnable_wait_pct;
                        idle_wakeups_per_sec = prev.last_idle_wakeups_per_sec;
                        disk_read_rate = prev.last_disk_read_rate;
                        disk_write_rate = prev.last_disk_write_rate;
                        energy_mw = prev.last_energy_mw;
                        pcore_energy_mw = prev.last_pcore_energy_mw;
                        energy_impact = prev.last_energy_impact;
                        if let Some(impact) = energy_impact {
                            total_energy_impact += impact;
                        }
                        energy_score = self.energy_score_accum.get(&key).copied();
                    } else if dt_ns <= MAX_SAMPLE_DT_NS {
                        cpu_pct = safe_cpu_pct(prev.cpu_total_ns, total_cpu_ns, dt_ns, self.num_cpus);
                        pcore_cpu_pct =
                            safe_cpu_pct(prev.pcore_total_ns, total_pcore_ns, dt_ns, self.num_cpus);
                        ecore_cpu_pct = match (cpu_pct, pcore_cpu_pct) {
                            (Some(c), Some(p)) => Some((c - p).max(0.0)),
                            _ => None,
                        };
                        qos_tier = dominant_qos_tier(&ru.ri_cpu_time_qos, Some(&prev.qos_times));
                        runnable_wait_pct =
                            safe_cpu_pct(prev.runnable_time_ns, runnable_ns, dt_ns, self.num_cpus);
                        if ru.ri_instructions >= prev.instructions && ru.ri_cycles > prev.cycles {
                            let di = ru.ri_instructions - prev.instructions;
                            let dc = ru.ri_cycles - prev.cycles;
                            if dc >= 1000 {
                                let ratio = (di as f64) / (dc as f64);
                                if ratio.is_finite() && (0.0..=16.0).contains(&ratio) {
                                    ipc = Some(ratio);
                                }
                            }
                        }
                        idle_wakeups_per_sec =
                            safe_delta_rate(prev.idle_wakeups, ru.ri_pkg_idle_wkups, dt_ns);
                        disk_read_rate =
                            safe_delta_rate(prev.disk_read, ru.ri_diskio_bytesread, dt_ns);
                        disk_write_rate =
                            safe_delta_rate(prev.disk_written, ru.ri_diskio_byteswritten, dt_ns);

                        if ru.ri_energy_nj > 0 && prev.energy_nj > 0 {
                            if let Some(nj_per_sec) =
                                safe_delta_rate(prev.energy_nj, ru.ri_energy_nj, dt_ns)
                            {
                                energy_mw = Some(nj_per_sec * 1e-6);
                            }
                        }
                        if ru.ri_penergy_nj > 0 && prev.penergy_nj > 0 {
                            if let Some(nj_per_sec) =
                                safe_delta_rate(prev.penergy_nj, ru.ri_penergy_nj, dt_ns)
                            {
                                pcore_energy_mw = Some(nj_per_sec * 1e-6);
                            }
                        }

                        // Propagate None when neither energy_mw nor valid cpu_pct exists!
                        if let Some(impact) =
                            compute_energy_impact(energy_mw, cpu_pct, idle_wakeups_per_sec)
                        {
                            energy_impact = Some(impact);
                            total_energy_impact += impact;

                            let dt_secs = (dt_ns as f64) * 1e-9;
                            let entry = self.energy_score_accum.entry(key).or_insert(0.0);
                            let decay = (-dt_secs / 43_200.0).exp();
                            *entry = (*entry) * decay + impact * (dt_secs / 60.0);
                            energy_score = Some(*entry);
                        } else {
                            energy_score = self.energy_score_accum.get(&key).copied();
                        }
                    } else {
                        qos_tier = dominant_qos_tier(&ru.ri_cpu_time_qos, None);
                        energy_score = self.energy_score_accum.get(&key).copied();
                    }
                } else {
                    proc_was_active = true;
                    qos_tier = dominant_qos_tier(&ru.ri_cpu_time_qos, None);
                    energy_score = self.energy_score_accum.get(&key).copied();
                }

                if update_baseline {
                    self.prev_samples.insert(
                        key,
                        PrevSample {
                            read_abstime_ns: read_abs_ns,
                            cpu_total_ns: total_cpu_ns,
                            pcore_total_ns: total_pcore_ns,
                            qos_times: ru.ri_cpu_time_qos,
                            runnable_time_ns: runnable_ns,
                            instructions: ru.ri_instructions,
                            cycles: ru.ri_cycles,
                            idle_wakeups: ru.ri_pkg_idle_wkups,
                            disk_read: ru.ri_diskio_bytesread,
                            disk_written: ru.ri_diskio_byteswritten,
                            energy_nj: ru.ri_energy_nj,
                            penergy_nj: ru.ri_penergy_nj,
                            last_cpu_pct: cpu_pct,
                            last_pcore_cpu_pct: pcore_cpu_pct,
                            last_ecore_cpu_pct: ecore_cpu_pct,
                            last_ipc: ipc,
                            last_qos_tier: qos_tier,
                            last_runnable_wait_pct: runnable_wait_pct,
                            last_idle_wakeups_per_sec: idle_wakeups_per_sec,
                            last_disk_read_rate: disk_read_rate,
                            last_disk_write_rate: disk_write_rate,
                            last_energy_mw: energy_mw,
                            last_pcore_energy_mw: pcore_energy_mw,
                            last_energy_impact: energy_impact,
                        },
                    );
                }
            } else if recent_mach_hint.is_none() {
                self.prev_samples.remove(&key);
            }

            let task_fields: Option<CachedTaskFields> =
                if !is_restricted && lifecycle != ProcLifecycle::Zombie {
                    let cached = self.task_cache.get(&key).copied();
                    let should_query = need_taskall
                        && (cached.is_none() || proc_was_active || (pid % 16) == tick_bucket);
                    if should_query {
                        let mut ti = MaybeUninit::<ProcTaskAllInfo>::zeroed();
                        let r = unsafe {
                            proc_pidinfo(
                                pid,
                                PROC_PIDTASKALLINFO,
                                0,
                                ti.as_mut_ptr().cast(),
                                size_of::<ProcTaskAllInfo>() as i32,
                            )
                        };
                        if r == size_of::<ProcTaskAllInfo>() as i32 {
                            let ti = unsafe { ti.assume_init() };
                            let f = CachedTaskFields {
                                threads: ti.ptinfo.pti_threadnum.max(0) as u32,
                                open_files: ti.pbsd.pbi_nfiles,
                                faults: ti.ptinfo.pti_faults.max(0) as u64,
                                context_switches: ti.ptinfo.pti_csw.max(0) as u64,
                                virtual_size: ti.ptinfo.pti_virtual_size,
                                syscalls_mach: ti.ptinfo.pti_syscalls_mach.max(0) as u64,
                                syscalls_unix: ti.ptinfo.pti_syscalls_unix.max(0) as u64,
                                messages_sent: ti.ptinfo.pti_messages_sent.max(0) as u64,
                                messages_rcvd: ti.ptinfo.pti_messages_received.max(0) as u64,
                            };
                            self.task_cache.insert(key, f);
                            Some(f)
                        } else {
                            cached
                        }
                    } else {
                        cached
                    }
                } else {
                    None
                };

            let (
                threads,
                open_files,
                faults,
                context_switches,
                virtual_size,
                syscalls_mach,
                syscalls_unix,
                messages_sent,
                messages_rcvd,
            ) = if let Some(tf) = task_fields {
                total_threads = total_threads.saturating_add(tf.threads as u64);
                (
                    Some(tf.threads),
                    Some(tf.open_files),
                    Some(tf.faults),
                    Some(tf.context_switches),
                    Some(tf.virtual_size),
                    Some(tf.syscalls_mach),
                    Some(tf.syscalls_unix),
                    Some(tf.messages_sent),
                    Some(tf.messages_rcvd),
                )
            } else {
                if lifecycle != ProcLifecycle::Zombie {
                    threads_partial = true;
                }
                (None, None, None, None, None, None, None, None, None)
            };

            let (gpu_pct, gpu_time_ns) = match gpu_map.get(&pid) {
                Some(&(pct, ns)) => (pct, Some(ns)),
                None => (None, None),
            };

            let (
                net_sent_bytes,
                net_rcvd_bytes,
                net_sent_packets,
                net_rcvd_packets,
                net_upload_rate,
                net_download_rate,
            ) = match net_map.get(&pid) {
                Some(ns) => (
                    Some(ns.sent_bytes),
                    Some(ns.rcvd_bytes),
                    Some(ns.sent_packets),
                    Some(ns.rcvd_packets),
                    ns.upload_rate,
                    ns.download_rate,
                ),
                None => (None, None, None, None, None, None),
            };

            let (preventing_sleep, assertion_count) =
                assertions.get(&pid).copied().unwrap_or((false, 0));

            rows.push(ProcessRow {
                key,
                pid,
                ppid,
                pgid,
                uid,
                start_sec,
                start_abstime,
                name: meta.name,
                user,
                exe_path: meta.exe_path,
                kind: meta.kind,
                lifecycle,
                is_windowed: windowed_pids.contains(&pid),
                is_privileged_restricted: is_restricted,
                cpu_pct,
                pcore_cpu_pct,
                ecore_cpu_pct,
                ipc,
                qos_tier,
                runnable_wait_pct,
                cpu_time_ns,
                threads,
                open_files,
                idle_wakeups_per_sec,
                faults,
                pageins,
                context_switches,
                syscalls_mach,
                syscalls_unix,
                messages_sent,
                messages_rcvd,
                phys_footprint,
                resident_size,
                wired_size,
                virtual_size,
                peak_footprint,
                neural_footprint,
                gpu_pct,
                gpu_time_ns,
                energy_impact,
                energy_score,
                energy_mw,
                pcore_energy_mw,
                app_nap: None, // 0x2000 was PROC_FLAG_PSUGID, not App Nap
                preventing_sleep,
                assertion_count,
                disk_bytes_written,
                disk_bytes_read,
                disk_write_rate,
                disk_read_rate,
                logical_writes,
                net_sent_bytes,
                net_rcvd_bytes,
                net_sent_packets,
                net_rcvd_packets,
                net_upload_rate,
                net_download_rate,
            });
        }

        let keep = |k: &ProcKey| live_keys.contains(k) || grace_retain_keys.contains(k);
        self.meta_cache.retain(|k, _| keep(k));
        self.task_cache.retain(|k, _| keep(k));
        self.prev_samples.retain(|k, _| keep(k));
        self.energy_score_accum.retain(|k, _| keep(k));
        self.wall_to_recent_mach = next_wall_to_mach;
        self.kinfo_buf = kinfo_buf;

        // Optional Transient Spike Catcher: keep recently exited high-CPU processes dimmed
        // for 5s so short-lived compiler/worker bursts remain visible and inspectable.
        if self.hold_exited_spikes {
            let now_ns = self.now_abs_ns();
            for (k, mut old_row) in self.last_high_cpu_rows.drain() {
                if !live_keys.contains(&k) {
                    old_row.lifecycle = ProcLifecycle::Terminated;
                    self.spike_ghosts.insert(
                        k,
                        SpikeGhost {
                            row: old_row,
                            expires_abs_ns: now_ns.saturating_add(SPIKE_GHOST_TTL_NS),
                        },
                    );
                }
            }
            for r in &rows {
                if r.cpu_pct.unwrap_or(0.0) >= SPIKE_GHOST_THRESHOLD_CPU {
                    self.last_high_cpu_rows.insert(r.key, r.clone());
                }
            }
            self.spike_ghosts
                .retain(|k, g| !live_keys.contains(k) && now_ns < g.expires_abs_ns);
            for g in self.spike_ghosts.values() {
                rows.push(g.row.clone());
            }
        }

        self.live_keys_scratch = live_keys;

        Ok(ProcessSnapshot::from_rows(
            rows,
            total_threads,
            threads_partial,
            total_energy_impact,
        ))
    }
}
