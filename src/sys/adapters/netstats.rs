//! Isolated optional per-process network adapter backed by macOS `/usr/bin/nettop`.
//!
//! Ownership & Parser Guarantees (Post-Astra v3):
//! - Zero shared `child_pid` or `libc::kill` in `Drop` — worker exclusively owns `Child`
//!   and `std::os::fd::OwnedFd` (with verified `FD_CLOEXEC` on BOTH master & slave).
//! - Drops `Command` / slave FD immediately after `spawn` so PTY hangup behaves cleanly.
//! - Observable lifecycle (`Stopped -> Running -> Failed`) with retry & staleness expiry.
//! - Strict exact-column header validation (rejects process names like `bytes_in_worker.123`),
//!   bounded `line_buf` (64 KiB cap), zero silent `unwrap_or(0)` on malformed numeric cells,
//!   complete versioned batches stamped with producer `abs_ns` (no 40 ms partial batch commits).
//! - Consumer computes rates ONCE per distinct producer `gen` using producer `abs_ns` deltas.

use crate::sys::adapters::nstat_native::NativeNStatAdapter;
use crate::tcb::ffi_guard::{mach_absolute_time, mach_timebase_info, MachTimebaseInfo};
use crate::tcb::math::{safe_delta_rate, CpuTimebase};
use std::collections::HashMap;
use std::fs::File;
use std::io::Read;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::process::CommandExt;
use std::process::{Child, Command, Stdio};
use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc, Mutex,
};
use std::thread::{self, JoinHandle};

/// Maximum buffered bytes for a single unterminated line before discarding until `\n`.
pub const MAX_NETTOP_LINE_BYTES: usize = 64 * 1024;

/// Default staleness TTL (10 seconds) after which an unrefreshed batch expires.
pub const DEFAULT_NETSTATS_STALE_NS: u64 = 10_000_000_000;

#[derive(Copy, Clone, Debug, Default, Eq, PartialEq)]
pub struct NetProcRaw {
    pub bytes_in: u64,
    pub bytes_out: u64,
    pub packets_in: u64,
    pub packets_out: u64,
}

#[derive(Copy, Clone, Debug)]
pub struct NetProcSample {
    pub sent_bytes: u64,
    pub rcvd_bytes: u64,
    pub sent_packets: u64,
    pub rcvd_packets: u64,
    pub upload_rate: Option<f64>,
    pub download_rate: Option<f64>,
}

#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum HelperState {
    Stopped,
    Running,
    Failed,
}

#[derive(Clone, Debug)]
pub struct NetBatch {
    pub generation: u64,
    pub abs_ns: u64,
    pub rows: HashMap<i32, NetProcRaw>,
}

struct NetStatsShared {
    state: HelperState,
    latest: Option<Arc<NetBatch>>,
}

#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct NettopColumns {
    pub proc_idx: usize,
    pub packets_in_idx: usize,
    pub bytes_in_idx: usize,
    pub packets_out_idx: usize,
    pub bytes_out_idx: usize,
    pub min_fields: usize,
}

impl Default for NettopColumns {
    fn default() -> Self {
        Self {
            proc_idx: 0,
            packets_in_idx: 1,
            bytes_in_idx: 2,
            packets_out_idx: 3,
            bytes_out_idx: 4,
            min_fields: 5,
        }
    }
}

/// Validates a `nettop` CSV header line by exact column tokens.
/// Rejects process rows such as `bytes_in_worker.123,4,1000,5,2000,`.
pub fn parse_nettop_header(line: &str) -> Option<NettopColumns> {
    let fields: Vec<&str> = line.split(',').map(|s| s.trim()).collect();
    if fields.len() < 5 {
        return None;
    }
    let first = fields[0];
    // Real nettop headers start with empty process column (`,packets_in,...`) or `time,,packets_in,...`.
    let proc_idx = if first == "time" {
        if fields.get(1).copied() != Some("") && fields.get(1).copied() != Some("process") {
            return None;
        }
        1
    } else if first.is_empty() || first == "process" {
        0
    } else {
        return None;
    };

    let mut packets_in_idx = None;
    let mut bytes_in_idx = None;
    let mut packets_out_idx = None;
    let mut bytes_out_idx = None;
    for (i, &name) in fields.iter().enumerate() {
        match name {
            "packets_in" => packets_in_idx = Some(i),
            "bytes_in" => bytes_in_idx = Some(i),
            "packets_out" => packets_out_idx = Some(i),
            "bytes_out" => bytes_out_idx = Some(i),
            _ => {}
        }
    }

    let (pi, bi, po, bo) = (packets_in_idx?, bytes_in_idx?, packets_out_idx?, bytes_out_idx?);
    let max_idx = pi.max(bi).max(po).max(bo).max(proc_idx);
    Some(NettopColumns {
        proc_idx,
        packets_in_idx: pi,
        bytes_in_idx: bi,
        packets_out_idx: po,
        bytes_out_idx: bo,
        min_fields: max_idx + 1,
    })
}

/// Parses a single `nettop` CSV row strictly: rejects malformed/missing numeric cells
/// instead of silently inventing `0`.
pub fn parse_nettop_csv_line(line: &str, cols: NettopColumns) -> Option<(i32, NetProcRaw)> {
    let fields: Vec<&str> = line.split(',').collect();
    // Account for optional trailing comma emitted by nettop (`...,1108085,`).
    let effective_len = if fields.last().is_some_and(|s| s.trim().is_empty()) {
        fields.len() - 1
    } else {
        fields.len()
    };
    // If a process name contained an unescaped comma, effective_len > expected and numeric
    // columns shift; reject rather than misinterpreting shifted fields as valid numbers.
    if effective_len != cols.min_fields {
        return None;
    }

    let proc_field = fields.get(cols.proc_idx)?.trim();
    let pid_str = proc_field.rsplit('.').next()?;
    let pid: i32 = pid_str.parse().ok()?;
    if pid <= 0 {
        return None;
    }

    let parse_u64 = |idx: usize| -> Option<u64> {
        let s = fields.get(idx)?.trim();
        if s.is_empty() {
            return None;
        }
        s.parse::<u64>().ok()
    };

    Some((
        pid,
        NetProcRaw {
            packets_in: parse_u64(cols.packets_in_idx)?,
            bytes_in: parse_u64(cols.bytes_in_idx)?,
            packets_out: parse_u64(cols.packets_out_idx)?,
            bytes_out: parse_u64(cols.bytes_out_idx)?,
        },
    ))
}

/// Bounded streaming parser for `nettop` PTY output.
/// Emits complete, versioned batches strictly on header transitions or explicit `finish_eof`.
pub struct NettopStreamParser {
    line_buf: Vec<u8>,
    discard_until_newline: bool,
    cols: Option<NettopColumns>,
    batch: HashMap<i32, NetProcRaw>,
    next_gen: u64,
}

impl Default for NettopStreamParser {
    fn default() -> Self {
        Self::new()
    }
}

impl NettopStreamParser {
    pub fn new() -> Self {
        Self {
            line_buf: Vec::with_capacity(4096),
            discard_until_newline: false,
            cols: None,
            batch: HashMap::new(),
            next_gen: 1,
        }
    }

    pub fn current_columns(&self) -> Option<NettopColumns> {
        self.cols
    }

    pub fn buffered_len(&self) -> usize {
        self.line_buf.len()
    }

    /// Feeds raw bytes (arbitrary chunking, including 1-byte fragmentation) and returns
    /// any complete batches finalized by header transitions.
    pub fn push_bytes(&mut self, bytes: &[u8], now_abs_ns: u64) -> Vec<NetBatch> {
        let mut out = Vec::new();
        for &b in bytes {
            if self.discard_until_newline {
                if b == b'\n' {
                    self.discard_until_newline = false;
                }
                continue;
            }
            if b == b'\n' {
                if let Some(done) = self.process_buffered_line(now_abs_ns) {
                    out.push(done);
                }
                continue;
            }
            if self.line_buf.len() >= MAX_NETTOP_LINE_BYTES {
                self.line_buf.clear();
                self.discard_until_newline = true;
                continue;
            }
            self.line_buf.push(b);
        }
        out
    }

    /// Flushes any trailing unterminated line and emits the pending batch on EOF.
    pub fn finish_eof(&mut self, now_abs_ns: u64) -> Vec<NetBatch> {
        let mut out = Vec::new();
        if !self.discard_until_newline && !self.line_buf.is_empty() {
            if let Some(done) = self.process_buffered_line(now_abs_ns) {
                out.push(done);
            }
        }
        self.line_buf.clear();
        self.discard_until_newline = false;
        if !self.batch.is_empty() {
            let generation = self.next_gen;
            self.next_gen = self.next_gen.wrapping_add(1);
            out.push(NetBatch {
                generation,
                abs_ns: now_abs_ns,
                rows: std::mem::take(&mut self.batch),
            });
        }
        out
    }

    fn process_buffered_line(&mut self, now_abs_ns: u64) -> Option<NetBatch> {
        let line = String::from_utf8_lossy(&self.line_buf);
        let trimmed = line.trim();
        let result = if trimmed.is_empty() {
            None
        } else if let Some(parsed_cols) = parse_nettop_header(trimmed) {
            self.cols = Some(parsed_cols);
            if !self.batch.is_empty() {
                let generation = self.next_gen;
                self.next_gen = self.next_gen.wrapping_add(1);
                Some(NetBatch {
                    generation,
                    abs_ns: now_abs_ns,
                    rows: std::mem::take(&mut self.batch),
                })
            } else {
                None
            }
        } else if let Some(cols) = self.cols {
            if let Some((pid, raw)) = parse_nettop_csv_line(trimmed, cols) {
                let e = self.batch.entry(pid).or_default();
                e.bytes_in = e.bytes_in.saturating_add(raw.bytes_in);
                e.bytes_out = e.bytes_out.saturating_add(raw.bytes_out);
                e.packets_in = e.packets_in.saturating_add(raw.packets_in);
                e.packets_out = e.packets_out.saturating_add(raw.packets_out);
            }
            None
        } else {
            None
        };
        self.line_buf.clear();
        result
    }
}

/// Opens a PTY master/slave pair with atomic `O_CLOEXEC` on BOTH descriptors so no unrelated
/// `fork`/`exec` can ever inherit `master` and keep the PTY open after `activity-rs` exits.
fn open_pty_cloexec() -> Option<(OwnedFd, OwnedFd)> {
    let master_raw =
        unsafe { libc::posix_openpt(libc::O_RDWR | libc::O_NOCTTY | libc::O_CLOEXEC) };
    if master_raw < 0 {
        return None;
    }
    let master = unsafe { OwnedFd::from_raw_fd(master_raw) };
    if unsafe { libc::grantpt(master.as_raw_fd()) != 0 || libc::unlockpt(master.as_raw_fd()) != 0 }
    {
        return None;
    }
    let mut name_buf = [0u8; 128];
    if unsafe {
        libc::ioctl(
            master.as_raw_fd(),
            libc::TIOCPTYGNAME as _,
            name_buf.as_mut_ptr(),
        ) != 0
    } {
        return None;
    }
    let slave_raw = unsafe {
        libc::open(
            name_buf.as_ptr().cast::<libc::c_char>(),
            libc::O_RDWR | libc::O_NOCTTY | libc::O_CLOEXEC,
        )
    };
    if slave_raw < 0 {
        return None;
    }
    let slave = unsafe { OwnedFd::from_raw_fd(slave_raw) };
    Some((master, slave))
}

pub struct NetStatsAdapter {
    prefer_native_nstat: bool,
    native: Option<NativeNStatAdapter>,
    program: String,
    args: Vec<String>,
    timebase: CpuTimebase,
    stale_ttl_ns: u64,
    shared: Arc<Mutex<NetStatsShared>>,
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
    prev_batch: Option<Arc<NetBatch>>,
    last_consumed_gen: u64,
    last_samples: HashMap<i32, NetProcSample>,
    min_valid_abs_ns: u64,
}

impl NetStatsAdapter {
    /// Creates the default macOS per-process network adapter: prefers the zero-subprocess
    /// in-process `NetworkStatistics.framework` (`NStatManager`) engine, automatically
    /// falling back to the hardened controlling-PTY `/usr/bin/nettop` engine if unavailable.
    pub fn new() -> Self {
        let mut this = Self::new_pty_nettop();
        this.prefer_native_nstat = true;
        this
    }

    /// Creates an adapter explicitly backed by the hardened controlling-PTY `/usr/bin/nettop`
    /// subprocess (useful for fallback verification & SIGKILL regression testing).
    pub fn new_pty_nettop() -> Self {
        let mut tb = MachTimebaseInfo { numer: 1, denom: 1 };
        unsafe {
            mach_timebase_info(&mut tb);
        }
        let timebase = CpuTimebase::new(tb.numer, tb.denom)
            .unwrap_or_else(|| CpuTimebase::new(1, 1).unwrap());
        Self::with_command(
            "/usr/bin/nettop",
            &[
                "-P",
                "-x",
                "-L",
                "0",
                "-s",
                "1",
                "-J",
                "packets_in,bytes_in,packets_out,bytes_out",
            ],
            timebase,
            DEFAULT_NETSTATS_STALE_NS,
        )
    }

    pub fn with_command(
        program: &str,
        args: &[&str],
        timebase: CpuTimebase,
        stale_ttl_ns: u64,
    ) -> Self {
        Self {
            prefer_native_nstat: false,
            native: None,
            program: program.to_string(),
            args: args.iter().map(|s| s.to_string()).collect(),
            timebase,
            stale_ttl_ns,
            shared: Arc::new(Mutex::new(NetStatsShared {
                state: HelperState::Stopped,
                latest: None,
            })),
            stop: Arc::new(AtomicBool::new(false)),
            thread: None,
            prev_batch: None,
            last_consumed_gen: 0,
            last_samples: HashMap::new(),
            min_valid_abs_ns: 0,
        }
    }

    pub fn is_using_native_nstat(&self) -> bool {
        self.native.is_some()
    }

    pub fn state(&self) -> HelperState {
        if self.native.is_some() {
            return HelperState::Running;
        }
        self.shared
            .lock()
            .map(|g| g.state)
            .unwrap_or(HelperState::Failed)
    }

    /// Invalidates consumer baselines and rejects any pre-discontinuity batches.
    pub fn invalidate_baseline(&mut self, now_abs_ns: u64) {
        if let Some(ref mut n) = self.native {
            n.invalidate_baseline();
        }
        self.prev_batch = None;
        self.last_consumed_gen = 0;
        self.last_samples.clear();
        self.min_valid_abs_ns = now_abs_ns;
    }

    /// Starts (or retries after `Failed`) the per-process network engine.
    /// Prefers zero-subprocess `NetworkStatistics.framework` when enabled, otherwise
    /// launches the hardened controlling-PTY helper worker.
    pub fn ensure_started(&mut self) {
        if self.native.is_some() {
            return;
        }
        if self.prefer_native_nstat {
            if let Some(native) = NativeNStatAdapter::try_start() {
                self.native = Some(native);
                if let Ok(mut g) = self.shared.lock() {
                    g.state = HelperState::Running;
                }
                return;
            }
        }
        let cur_state = self.state();
        if cur_state == HelperState::Running {
            return;
        }
        // Reap any previously finished worker thread before restarting.
        if let Some(h) = self.thread.take() {
            let _ = h.join();
        }
        self.stop.store(false, Ordering::Release);
        if let Ok(mut g) = self.shared.lock() {
            g.state = HelperState::Running;
        }

        let shared = Arc::clone(&self.shared);
        let stop = Arc::clone(&self.stop);
        let program = self.program.clone();
        let args = self.args.clone();
        let timebase = self.timebase;

        self.thread = Some(thread::spawn(move || {
            let now_ns = || timebase.ticks_to_ns_saturating(unsafe { mach_absolute_time() });

            let Some((master_owned, slave_owned)) = open_pty_cloexec() else {
                if let Ok(mut g) = shared.lock() {
                    g.state = HelperState::Failed;
                }
                return;
            };

            let spawn_res: std::io::Result<Child> = {
                let mut cmd = Command::new(&program);
                cmd.args(&args)
                    .stdin(Stdio::null())
                    .stdout(Stdio::from(slave_owned))
                    .stderr(Stdio::null());
                unsafe {
                    cmd.pre_exec(|| {
                        // 1. Reset inherited signal handlers to SIG_DFL and unblock SIGHUP/SIGPIPE/
                        //    SIGTERM/SIGINT so even if the parent was started under `nohup` or
                        //    LaunchServices with SIGHUP=SIG_IGN/masked, kernel PTY hangup ALWAYS
                        //    terminates `nettop` instead of leaving a 140%-CPU orphan!
                        let mut unmask: libc::sigset_t = std::mem::zeroed();
                        libc::sigemptyset(&mut unmask);
                        for sig in [libc::SIGHUP, libc::SIGPIPE, libc::SIGTERM, libc::SIGINT] {
                            libc::signal(sig, libc::SIG_DFL);
                            libc::sigaddset(&mut unmask, sig);
                        }
                        libc::sigprocmask(libc::SIG_UNBLOCK, &unmask, std::ptr::null_mut());

                        // 2. Make the child a new session leader and attach the PTY slave (already
                        //    dup2'd onto STDOUT_FILENO before pre_exec) as its controlling terminal.
                        //    When `activity-rs` exits OR dies via SIGKILL/crash, XNU closes the
                        //    PTY master FD and immediately delivers SIGHUP to this process group!
                        if libc::setsid() == -1 {
                            return Err(std::io::Error::last_os_error());
                        }
                        if libc::ioctl(libc::STDOUT_FILENO, libc::TIOCSCTTY as _, 0) == -1 {
                            return Err(std::io::Error::last_os_error());
                        }
                        Ok(())
                    });
                }
                cmd.spawn()
                // `cmd` (and parent-side slave Stdio) is dropped IMMEDIATELY here!
            };

            let Ok(mut child) = spawn_res else {
                if let Ok(mut g) = shared.lock() {
                    g.state = HelperState::Failed;
                }
                return;
            };

            let mut master_file = File::from(master_owned);
            let master_fd = master_file.as_raw_fd();
            let mut raw_buf = [0u8; 4096];
            let mut parser = NettopStreamParser::new();

            let publish_batches = |batches: Vec<NetBatch>| {
                if let Some(last) = batches.into_iter().last() {
                    let arc = Arc::new(last);
                    if let Ok(mut g) = shared.lock() {
                        g.latest = Some(arc);
                    }
                }
            };

            let mut exited_unexpectedly = false;
            while !stop.load(Ordering::Acquire) {
                let mut pfd = libc::pollfd {
                    fd: master_fd,
                    events: libc::POLLIN,
                    revents: 0,
                };
                let prc = unsafe { libc::poll(&mut pfd, 1, 100) };
                if prc == 0 {
                    continue;
                }
                if prc < 0 {
                    let err = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
                    if err == libc::EINTR {
                        continue;
                    }
                    exited_unexpectedly = true;
                    break;
                }
                if (pfd.revents & (libc::POLLERR | libc::POLLNVAL)) != 0 {
                    exited_unexpectedly = true;
                    break;
                }
                if (pfd.revents & (libc::POLLIN | libc::POLLHUP)) != 0 {
                    match master_file.read(&mut raw_buf) {
                        Ok(0) => {
                            publish_batches(parser.finish_eof(now_ns()));
                            exited_unexpectedly = !stop.load(Ordering::Acquire);
                            break;
                        }
                        Ok(n) => {
                            let batches = parser.push_bytes(&raw_buf[..n], now_ns());
                            publish_batches(batches);
                        }
                        Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                        Err(_) => {
                            publish_batches(parser.finish_eof(now_ns()));
                            exited_unexpectedly = !stop.load(Ordering::Acquire);
                            break;
                        }
                    }
                }
            }

            // Worker exclusively closes master (triggering kernel PTY SIGHUP), kills the
            // child's entire process group, and reaps `Child`.
            drop(master_file);
            let pgid = child.id() as libc::pid_t;
            if pgid > 0 {
                unsafe {
                    let _ = libc::kill(-pgid, libc::SIGKILL);
                }
            }
            let _ = child.kill();
            let _ = child.wait();

            if let Ok(mut g) = shared.lock() {
                g.state = if stop.load(Ordering::Acquire) && !exited_unexpectedly {
                    HelperState::Stopped
                } else {
                    HelperState::Failed
                };
            }
        }));
    }

    pub fn is_available(&self, now_abs_ns: u64) -> bool {
        if self.native.is_some() {
            return true;
        }
        let Ok(g) = self.shared.lock() else {
            return false;
        };
        let Some(ref batch) = g.latest else {
            return false;
        };
        if batch.abs_ns < self.min_valid_abs_ns {
            return false;
        }
        now_abs_ns.saturating_sub(batch.abs_ns) <= self.stale_ttl_ns
    }

    /// Computes rates ONCE per distinct producer batch generation using producer timestamps.
    /// Returns an empty map once batches expire past `stale_ttl_ns` (e.g. after helper death).
    pub fn sample(&mut self, now_abs_ns: u64) -> HashMap<i32, NetProcSample> {
        if let Some(ref mut native) = self.native {
            return native.sample(now_abs_ns);
        }
        let batch_opt = self.shared.lock().ok().and_then(|g| g.latest.clone());
        let Some(batch) = batch_opt else {
            return HashMap::new();
        };
        if batch.abs_ns < self.min_valid_abs_ns
            || now_abs_ns.saturating_sub(batch.abs_ns) > self.stale_ttl_ns
        {
            self.last_samples.clear();
            return HashMap::new();
        }
        if batch.generation == self.last_consumed_gen && !self.last_samples.is_empty() {
            return self.last_samples.clone();
        }

        let mut out = HashMap::with_capacity(batch.rows.len());
        let dt_opt = self.prev_batch.as_ref().and_then(|prev| {
            if batch.abs_ns >= prev.abs_ns {
                Some(batch.abs_ns - prev.abs_ns)
            } else {
                None
            }
        });
        for (&pid, &curr) in &batch.rows {
            let (up, down) = match (&self.prev_batch, dt_opt) {
                (Some(prev), Some(dt_ns)) => match prev.rows.get(&pid) {
                    Some(&p) => (
                        safe_delta_rate(p.bytes_out, curr.bytes_out, dt_ns),
                        safe_delta_rate(p.bytes_in, curr.bytes_in, dt_ns),
                    ),
                    None => (None, None),
                },
                _ => (None, None),
            };
            out.insert(
                pid,
                NetProcSample {
                    sent_bytes: curr.bytes_out,
                    rcvd_bytes: curr.bytes_in,
                    sent_packets: curr.packets_out,
                    rcvd_packets: curr.packets_in,
                    upload_rate: up,
                    download_rate: down,
                },
            );
        }
        self.last_consumed_gen = batch.generation;
        self.prev_batch = Some(batch);
        self.last_samples = out.clone();
        out
    }
}

impl Drop for NetStatsAdapter {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(h) = self.thread.take() {
            let _ = h.join();
        }
    }
}
