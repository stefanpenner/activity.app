//! On-demand Process Inspector telemetry:
//! - Open Files and Ports (`PROC_PIDVNODEPATHINFO`, `PROC_PIDLISTFDS`,
//!   `PROC_PIDFDVNODEPATHINFO`, `PROC_PIDFDSOCKETINFO`, `PROC_PIDFDPIPEINFO`)
//! - Best-effort async stack sampling via Apple's `/usr/bin/sample`.

use crate::tcb::ffi_guard::{
    c_bytes_to_lossy_str, proc_pidfdinfo, proc_pidinfo, ProcFdInfo, PROC_PIDFDSOCKETINFO,
    PROC_PIDFDVNODEPATHINFO, PROC_PIDLISTFDS, PROC_PIDVNODEPATHINFO, PROX_FDTYPE_FSEVENTS,
    PROX_FDTYPE_KQUEUE, PROX_FDTYPE_PIPE, PROX_FDTYPE_SOCKET, PROX_FDTYPE_VNODE,
};
use std::mem::size_of;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::process::Command;

const VNODE_FDINFO_SIZE: usize = 1200;
const VNODE_FDINFO_PATH_OFF: usize = 176;
const VNODE_PATHINFO_SIZE: usize = 2352;
const VNODE_PATHINFO_CDIR_OFF: usize = 152;
const SOCKET_FDINFO_SIZE: usize = 792;
const SOCKET_FAMILY_OFF: usize = 184;
const SOCKET_KIND_OFF: usize = 256;
const SOCKET_PROTO_OFF: usize = 264;
const IN_FPORT_OFF: usize = 0;
const IN_LPORT_OFF: usize = 4;
const IN_VFLAG_OFF: usize = 24;
const IN_FADDR_OFF: usize = 32;
const IN_LADDR_OFF: usize = 48;
const TCP_STATE_OFF: usize = 80;
const UN_PATH_OFF: usize = 18;

const SOCKINFO_IN: i32 = 1;
const SOCKINFO_TCP: i32 = 2;
const SOCKINFO_UN: i32 = 3;
const INI_IPV4: u8 = 0x1;
const INI_IPV6: u8 = 0x2;

#[derive(Clone, Debug)]
pub struct OpenFdEntry {
    pub label: String,
    pub detail: String,
}

/// Lists current working directory, executable, and all open file descriptors / sockets for `pid`.
pub fn inspect_open_fds(pid: i32, exe_path: Option<&str>) -> Result<Vec<OpenFdEntry>, i32> {
    let mut entries = Vec::new();

    // cwd
    let mut vpi = vec![0u8; VNODE_PATHINFO_SIZE];
    let rc = unsafe {
        proc_pidinfo(
            pid,
            PROC_PIDVNODEPATHINFO,
            0,
            vpi.as_mut_ptr().cast(),
            vpi.len() as i32,
        )
    };
    if rc == VNODE_PATHINFO_SIZE as i32 {
        let cwd = c_bytes_to_lossy_str(&vpi[VNODE_PATHINFO_CDIR_OFF..VNODE_PATHINFO_CDIR_OFF + 1024]);
        if !cwd.is_empty() {
            entries.push(OpenFdEntry {
                label: "cwd".into(),
                detail: cwd,
            });
        }
    }

    if let Some(exe) = exe_path {
        entries.push(OpenFdEntry {
            label: "txt".into(),
            detail: exe.to_string(),
        });
    }

    // First query required byte size for PROC_PIDLISTFDS.
    let needed = unsafe { proc_pidinfo(pid, PROC_PIDLISTFDS, 0, std::ptr::null_mut(), 0) };
    if needed < 0 {
        return Err(std::io::Error::last_os_error()
            .raw_os_error()
            .unwrap_or(libc::EPERM));
    }
    if needed == 0 {
        return Ok(entries);
    }

    let max_bytes = (needed as usize + 64 * size_of::<ProcFdInfo>()).min(4 * 1024 * 1024);
    let count_cap = max_bytes / size_of::<ProcFdInfo>();
    let mut fds = vec![
        ProcFdInfo {
            proc_fd: 0,
            proc_fdtype: 0,
        };
        count_cap
    ];
    let filled = unsafe {
        proc_pidinfo(
            pid,
            PROC_PIDLISTFDS,
            0,
            fds.as_mut_ptr().cast(),
            (fds.len() * size_of::<ProcFdInfo>()) as i32,
        )
    };
    if filled < 0 {
        return Err(std::io::Error::last_os_error()
            .raw_os_error()
            .unwrap_or(libc::EPERM));
    }
    let fd_count = (filled as usize) / size_of::<ProcFdInfo>();

    let mut vbuf = vec![0u8; VNODE_FDINFO_SIZE];
    let mut sbuf = vec![0u8; SOCKET_FDINFO_SIZE];

    for fd_info in &fds[..fd_count] {
        let fd = fd_info.proc_fd;
        match fd_info.proc_fdtype {
            PROX_FDTYPE_VNODE => {
                vbuf.fill(0);
                let n = unsafe {
                    proc_pidfdinfo(
                        pid,
                        fd,
                        PROC_PIDFDVNODEPATHINFO,
                        vbuf.as_mut_ptr().cast(),
                        vbuf.len() as i32,
                    )
                };
                if n == VNODE_FDINFO_SIZE as i32 {
                    let path =
                        c_bytes_to_lossy_str(&vbuf[VNODE_FDINFO_PATH_OFF..VNODE_FDINFO_PATH_OFF + 1024]);
                    entries.push(OpenFdEntry {
                        label: format!("{fd}"),
                        detail: if path.is_empty() { "<vnode>".into() } else { path },
                    });
                }
            }
            PROX_FDTYPE_SOCKET => {
                sbuf.fill(0);
                let n = unsafe {
                    proc_pidfdinfo(
                        pid,
                        fd,
                        PROC_PIDFDSOCKETINFO,
                        sbuf.as_mut_ptr().cast(),
                        sbuf.len() as i32,
                    )
                };
                if n == SOCKET_FDINFO_SIZE as i32 {
                    let detail = decode_socket_info(&sbuf);
                    entries.push(OpenFdEntry {
                        label: format!("{fd}"),
                        detail,
                    });
                }
            }
            PROX_FDTYPE_PIPE => {
                entries.push(OpenFdEntry {
                    label: format!("{fd}"),
                    detail: "-> pipe".into(),
                });
            }
            PROX_FDTYPE_KQUEUE => {
                entries.push(OpenFdEntry {
                    label: format!("{fd}"),
                    detail: "kqueue".into(),
                });
            }
            PROX_FDTYPE_FSEVENTS => {
                entries.push(OpenFdEntry {
                    label: format!("{fd}"),
                    detail: "fsevents".into(),
                });
            }
            other => {
                entries.push(OpenFdEntry {
                    label: format!("{fd}"),
                    detail: format!("fd (type {other})"),
                });
            }
        }
    }

    // Surface bound listening sockets & active network connections right after cwd/txt!
    entries.sort_by_key(|e| match e.label.as_str() {
        "cwd" => 0u8,
        "txt" => 1u8,
        _ if e.detail.contains("(LISTEN)") => 2u8,
        _ if e.detail.starts_with("TCP ") || e.detail.starts_with("UDP ") => 3u8,
        _ => 4u8,
    });

    Ok(entries)
}

fn read_i32_ne(buf: &[u8], off: usize) -> i32 {
    i32::from_ne_bytes([buf[off], buf[off + 1], buf[off + 2], buf[off + 3]])
}

fn read_port_be_in_i32(buf: &[u8], off: usize) -> u16 {
    // insi_fport/insi_lport store network-byte-order port in low 16 bits of int.
    let raw = read_i32_ne(buf, off) as u16;
    u16::from_be(raw)
}

fn decode_socket_info(buf: &[u8]) -> String {
    let family = read_i32_ne(buf, SOCKET_FAMILY_OFF);
    let kind = read_i32_ne(buf, SOCKET_KIND_OFF);
    let p = SOCKET_PROTO_OFF;

    match kind {
        SOCKINFO_TCP | SOCKINFO_IN => {
            let proto = if kind == SOCKINFO_TCP { "TCP" } else { "UDP" };
            let vflag = buf[p + IN_VFLAG_OFF];
            let lport = read_port_be_in_i32(buf, p + IN_LPORT_OFF);
            let fport = read_port_be_in_i32(buf, p + IN_FPORT_OFF);

            let (laddr, faddr) = if (vflag & INI_IPV6) != 0 || family == libc::AF_INET6 {
                let mut lb = [0u8; 16];
                let mut fb = [0u8; 16];
                lb.copy_from_slice(&buf[p + IN_LADDR_OFF..p + IN_LADDR_OFF + 16]);
                fb.copy_from_slice(&buf[p + IN_FADDR_OFF..p + IN_FADDR_OFF + 16]);
                (
                    format!("[{}]", Ipv6Addr::from(lb)),
                    format!("[{}]", Ipv6Addr::from(fb)),
                )
            } else if (vflag & INI_IPV4) != 0 || family == libc::AF_INET {
                // in_4in6_addr places IPv4 in the last 4 bytes of the 16-byte union slot (offset +12).
                let l = Ipv4Addr::new(
                    buf[p + IN_LADDR_OFF + 12],
                    buf[p + IN_LADDR_OFF + 13],
                    buf[p + IN_LADDR_OFF + 14],
                    buf[p + IN_LADDR_OFF + 15],
                );
                let f = Ipv4Addr::new(
                    buf[p + IN_FADDR_OFF + 12],
                    buf[p + IN_FADDR_OFF + 13],
                    buf[p + IN_FADDR_OFF + 14],
                    buf[p + IN_FADDR_OFF + 15],
                );
                (l.to_string(), f.to_string())
            } else {
                ("*".into(), "*".into())
            };

            let state_str = if kind == SOCKINFO_TCP {
                match read_i32_ne(buf, p + TCP_STATE_OFF) {
                    0 => " (CLOSED)",
                    1 => " (LISTEN)",
                    2 => " (SYN_SENT)",
                    3 => " (SYN_RCVD)",
                    4 => " (ESTABLISHED)",
                    5 => " (CLOSE_WAIT)",
                    6 => " (FIN_WAIT_1)",
                    7 => " (CLOSING)",
                    8 => " (LAST_ACK)",
                    9 => " (FIN_WAIT_2)",
                    10 => " (TIME_WAIT)",
                    _ => "",
                }
            } else {
                ""
            };

            if fport == 0 {
                format!("{proto} {laddr}:{lport}{state_str}")
            } else {
                format!("{proto} {laddr}:{lport} -> {faddr}:{fport}{state_str}")
            }
        }
        SOCKINFO_UN => {
            let path = c_bytes_to_lossy_str(&buf[p + UN_PATH_OFF..p + UN_PATH_OFF + 104]);
            if path.is_empty() {
                "unix socket".into()
            } else {
                format!("unix {path}")
            }
        }
        _ => format!("socket (family={family}, kind={kind})"),
    }
}

/// Runs Apple's `/usr/bin/sample <pid> <secs> -mayDie` synchronously (call from a background thread).
/// Treated as best-effort diagnostic tooling outside the verified signaling TCB.
pub fn run_sample_command(pid: i32, duration_secs: u32) -> String {
    let output = Command::new("/usr/bin/sample")
        .args([&pid.to_string(), &duration_secs.to_string(), "-mayDie"])
        .output();
    format_command_output("/usr/bin/sample", output, "process may require elevated privileges")
}

/// Runs Apple's `/usr/bin/footprint --pid <pid> --swapped --wired --forkCorpse` and
/// `/usr/bin/vmmap -summary -forkCorpse <pid>` synchronously (call from a background thread).
/// Uses kernel corpse forking so the inspected process is never stalled.
pub fn run_footprint_vmmap_command(pid: i32) -> String {
    let pid_s = pid.to_string();
    let fp = Command::new("/usr/bin/footprint")
        .args(["--pid", &pid_s, "--swapped", "--wired", "--forkCorpse"])
        .output();
    let vm = Command::new("/usr/bin/vmmap")
        .args(["-summary", "-forkCorpse", &pid_s])
        .output();

    let fp_text = format_command_output(
        "/usr/bin/footprint",
        fp,
        "process may require elevated privileges or SIP opt-out",
    );
    let vm_text = format_command_output(
        "/usr/bin/vmmap",
        vm,
        "process may require elevated privileges or SIP opt-out",
    );
    format!(
        "=== MEMORY FOOTPRINT (footprint --swapped --wired --forkCorpse) ===\n{fp_text}\n\n=== VIRTUAL MEMORY SUMMARY (vmmap -summary -forkCorpse) ===\n{vm_text}"
    )
}

/// Captures an Xcode-compatible `.memgraph` snapshot using `/usr/bin/leaks --forkCorpse`
/// without stalling the target process.
pub fn run_memgraph_capture_command(pid: i32, out_path: &std::path::Path) -> Result<String, String> {
    let out_str = out_path
        .to_str()
        .ok_or_else(|| "Output path is not valid UTF-8.".to_string())?;
    let flag = format!("--outputGraph={out_str}");
    let output = Command::new("/usr/bin/leaks")
        .args(["--forkCorpse", &flag, &pid.to_string()])
        .output()
        .map_err(|e| format!("Failed to launch /usr/bin/leaks: {e}"))?;
    if out_path.exists() {
        let stdout = String::from_utf8_lossy(&output.stdout).trim().to_string();
        Ok(if stdout.is_empty() {
            format!("Saved memory graph to {out_str}")
        } else {
            stdout
        })
    } else {
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
        let stdout = String::from_utf8_lossy(&output.stdout).trim().to_string();
        let detail = if !stderr.is_empty() {
            stderr
        } else if !stdout.is_empty() {
            stdout
        } else {
            format!("exited with status {}", output.status)
        };
        Err(detail)
    }
}

/// Captures live macOS power assertions, sleep blockers, thermal state, and battery status
/// using zero-root `/usr/bin/pmset`.
pub fn run_power_assertions_command() -> String {
    let assertions = Command::new("/usr/bin/pmset")
        .args(["-g", "assertions"])
        .output();
    let therm = Command::new("/usr/bin/pmset").args(["-g", "therm"]).output();
    let batt = Command::new("/usr/bin/pmset").args(["-g", "batt"]).output();

    let a_txt = format_command_output("/usr/bin/pmset -g assertions", assertions, "unavailable");
    let t_txt = format_command_output("/usr/bin/pmset -g therm", therm, "unavailable");
    let b_txt = format_command_output("/usr/bin/pmset -g batt", batt, "unavailable");

    format!(
        "=== POWER ASSERTIONS & SLEEP BLOCKERS (pmset -g assertions) ===\n{a_txt}\n\n=== THERMAL & PERFORMANCE WARNINGS (pmset -g therm) ===\n{t_txt}\n\n=== BATTERY & POWER SOURCE (pmset -g batt) ===\n{b_txt}"
    )
}

/// Captures the last 5 minutes of macOS Unified Logs for a specific PID via `/usr/bin/log`.
pub fn run_recent_logs_command(pid: i32) -> String {
    let pred = format!("processID == {pid}");
    let output = Command::new("/usr/bin/log")
        .args([
            "show",
            "--last",
            "5m",
            "--predicate",
            &pred,
            "--style",
            "compact",
            "--color",
            "none",
        ])
        .output();
    format_command_output(
        "/usr/bin/log show",
        output,
        "no unified log entries for this process in the last 5 minutes",
    )
}

/// Builds verified arguments for `/usr/bin/log stream` live tailing of a single PID.
pub fn build_log_stream_args(pid: i32) -> Vec<String> {
    vec![
        "stream".to_string(),
        "--process".to_string(),
        pid.to_string(),
        "--style".to_string(),
        "compact".to_string(),
        "--color".to_string(),
        "none".to_string(),
        "--level".to_string(),
        "info".to_string(),
    ]
}

/// Owned, leak-free handle to a running `/usr/bin/log stream` subprocess.
/// Stopping or dropping guarantees `SIGTERM` -> `SIGKILL` + `wait()` with zero orphan processes.
pub struct LogStreamHandle {
    stop: std::sync::Arc<std::sync::atomic::AtomicBool>,
    child_pid: std::sync::Arc<std::sync::atomic::AtomicI32>,
}

impl LogStreamHandle {
    pub fn start<F>(pid: i32, on_chunk: F) -> std::io::Result<Self>
    where
        F: FnMut(String) + Send + 'static,
    {
        use std::io::{BufRead, BufReader};
        use std::process::Stdio;
        use std::sync::atomic::{AtomicBool, AtomicI32, Ordering};
        use std::sync::{Arc, Mutex};
        use std::time::{Duration, Instant};

        let args = build_log_stream_args(pid);
        let mut child = Command::new("/usr/bin/log")
            .args(&args)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()?;

        let cpid = child.id() as i32;
        let stop = Arc::new(AtomicBool::new(false));
        let child_pid = Arc::new(AtomicI32::new(cpid));
        let stdout = child.stdout.take();

        let pending = Arc::new(Mutex::new(String::new()));
        let reader_stop = Arc::clone(&stop);
        let reader_pending = Arc::clone(&pending);
        let reader_cpid = Arc::clone(&child_pid);

        // Reader thread drains lines from `/usr/bin/log stream` and reaps the child cleanly on exit.
        let _ = std::thread::Builder::new()
            .name(format!("log-stream-rx-{pid}"))
            .spawn(move || {
                if let Some(out) = stdout {
                    let mut br = BufReader::new(out);
                    let mut line = String::new();
                    while !reader_stop.load(Ordering::Acquire) {
                        line.clear();
                        match br.read_line(&mut line) {
                            Ok(0) | Err(_) => break,
                            Ok(_) => {
                                if let Ok(mut buf) = reader_pending.lock() {
                                    // Bound single-flush backlog to 256 KB so chatty apps never stall UI
                                    if buf.len() < 262_144 {
                                        buf.push_str(&line);
                                    }
                                }
                            }
                        }
                    }
                }
                let _ = child.kill();
                let _ = child.wait();
                reader_cpid.store(0, Ordering::Release);
            });

        // Coalescing flusher thread delivers batches every ~100 ms so high-volume logs stay smooth.
        let flusher_stop = Arc::clone(&stop);
        let flusher_pending = Arc::clone(&pending);
        let flusher_cpid = Arc::clone(&child_pid);
        let _ = std::thread::Builder::new()
            .name(format!("log-stream-tx-{pid}"))
            .spawn(move || {
                let mut cb = on_chunk;
                let mut last_flush = Instant::now();
                loop {
                    std::thread::sleep(Duration::from_millis(80));
                    let chunk = flusher_pending
                        .lock()
                        .ok()
                        .and_then(|mut b| {
                            if b.is_empty() {
                                None
                            } else {
                                Some(std::mem::take(&mut *b))
                            }
                        });
                    if let Some(text) = chunk {
                        cb(text);
                        last_flush = Instant::now();
                    }
                    if flusher_stop.load(Ordering::Acquire)
                        || (flusher_cpid.load(Ordering::Acquire) == 0
                            && last_flush.elapsed() > Duration::from_millis(200))
                    {
                        break;
                    }
                }
            });

        Ok(Self { stop, child_pid })
    }

    pub fn pid(&self) -> i32 {
        self.child_pid.load(std::sync::atomic::Ordering::Acquire)
    }

    pub fn stop(&self) {
        use std::sync::atomic::Ordering;
        self.stop.store(true, Ordering::Release);
        let cpid = self.child_pid.load(Ordering::Acquire);
        if cpid > 1 {
            unsafe {
                libc::kill(cpid, libc::SIGTERM);
                libc::kill(cpid, libc::SIGKILL);
            }
        }
    }
}

impl Drop for LogStreamHandle {
    fn drop(&mut self) {
        self.stop();
    }
}

/// Inspects code signature, hardened runtime, Team ID, and entitlements for an executable
/// via `/usr/bin/codesign -dvvv --entitlements -`.
pub fn run_codesign_entitlements_command(exe_path: &str) -> String {
    let output = Command::new("/usr/bin/codesign")
        .args(["-dvvv", "--entitlements", "-", exe_path])
        .output();
    match output {
        Ok(out) => {
            // `codesign -dvvv` writes signature metadata to stderr and entitlements XML to stdout.
            let sig = String::from_utf8_lossy(&out.stderr).trim().to_string();
            let ent = String::from_utf8_lossy(&out.stdout).trim().to_string();
            let mut body = String::new();
            body.push_str("=== CODE SIGNATURE (codesign -dvvv) ===\n");
            if sig.is_empty() {
                body.push_str("(no signature details returned)\n");
            } else {
                body.push_str(&sig);
                body.push('\n');
            }
            body.push_str("\n=== ENTITLEMENTS (--entitlements -) ===\n");
            if ent.is_empty() {
                body.push_str("(none / unsigned)\n");
            } else {
                body.push_str(&ent);
                body.push('\n');
            }
            body
        }
        Err(e) => format!("Failed to launch /usr/bin/codesign: {e}"),
    }
}

/// Runs `/usr/bin/heap -s -forkCorpse <pid>` to summarize top ObjC/Swift/C++ heap classes
/// by total allocation size without pausing the target process.
pub fn run_heap_summary_command(pid: i32) -> String {
    let output = Command::new("/usr/bin/heap")
        .args(["-s", "-forkCorpse", &pid.to_string()])
        .output();
    format_command_output(
        "/usr/bin/heap -s -forkCorpse",
        output,
        "process may require elevated privileges or SIP opt-out",
    )
}

/// Lists all TCP listening sockets across processes via `/usr/sbin/lsof -nP -iTCP -sTCP:LISTEN`.
pub fn run_listening_ports_command() -> String {
    let output = Command::new("/usr/sbin/lsof")
        .args(["-nP", "-iTCP", "-sTCP:LISTEN"])
        .output();
    let txt = format_command_output(
        "/usr/sbin/lsof -nP -iTCP -sTCP:LISTEN",
        output,
        "no listening TCP sockets visible for current user",
    );
    format!("=== LISTENING TCP PORTS (lsof -nP -iTCP -sTCP:LISTEN) ===\n{txt}")
}

/// Runs Apple's built-in `/usr/bin/networkQuality -v` throughput & Responsiveness (RPM) test.
pub fn run_network_quality_command() -> String {
    let output = Command::new("/usr/bin/networkQuality").args(["-v"]).output();
    format_command_output(
        "/usr/bin/networkQuality -v",
        output,
        "network unavailable or offline",
    )
}

/// Lists LaunchAgents & user background services via `/bin/launchctl list`, sorted with
/// actively running jobs first, then failed non-zero exit statuses, then idle labels.
pub fn run_launchctl_services_command() -> String {
    let output = Command::new("/bin/launchctl").args(["list"]).output();
    match output {
        Ok(out) if out.status.success() => {
            let raw = String::from_utf8_lossy(&out.stdout);
            let mut lines = raw.lines();
            let header = lines.next().unwrap_or("PID\tStatus\tLabel");
            let mut running = Vec::new();
            let mut failed = Vec::new();
            let mut idle = Vec::new();
            for line in lines {
                let mut cols = line.split('\t');
                let pid = cols.next().unwrap_or("-");
                let status = cols.next().unwrap_or("0");
                if pid != "-" {
                    running.push(line);
                } else if status != "0" {
                    failed.push(line);
                } else {
                    idle.push(line);
                }
            }
            let mut out_s = format!(
                "=== LAUNCHD SERVICES (running: {}, exited non-zero: {}, idle: {}) ===\n",
                running.len(),
                failed.len(),
                idle.len()
            );
            out_s.push_str(header);
            out_s.push('\n');
            out_s.push_str("\n--- Running ---\n");
            for l in &running {
                out_s.push_str(l);
                out_s.push('\n');
            }
            if !failed.is_empty() {
                out_s.push_str("\n--- Last Exit Non-Zero ---\n");
                for l in &failed {
                    out_s.push_str(l);
                    out_s.push('\n');
                }
            }
            out_s.push_str("\n--- Idle / On-Demand ---\n");
            for l in &idle {
                out_s.push_str(l);
                out_s.push('\n');
            }
            out_s
        }
        other => format_command_output("/bin/launchctl list", other, "unavailable"),
    }
}

/// Curated Xcode Instruments templates verified on macOS 27 / Xcode 27 `xctrace`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InstrumentsTemplate {
    TimeProfiler,
    Allocations,
    Leaks,
    MetalSystemTrace,
    SystemTrace,
    AnimationHitches,
    SwiftConcurrency,
}

impl InstrumentsTemplate {
    pub const ALL: &'static [Self] = &[
        Self::TimeProfiler,
        Self::Allocations,
        Self::Leaks,
        Self::MetalSystemTrace,
        Self::SystemTrace,
        Self::AnimationHitches,
        Self::SwiftConcurrency,
    ];

    pub fn from_tag(tag: isize) -> Option<Self> {
        Self::ALL.get(tag as usize).copied()
    }

    pub fn tag(self) -> isize {
        match self {
            Self::TimeProfiler => 0,
            Self::Allocations => 1,
            Self::Leaks => 2,
            Self::MetalSystemTrace => 3,
            Self::SystemTrace => 4,
            Self::AnimationHitches => 5,
            Self::SwiftConcurrency => 6,
        }
    }

    pub fn template_name(self) -> &'static str {
        match self {
            Self::TimeProfiler => "Time Profiler",
            Self::Allocations => "Allocations",
            Self::Leaks => "Leaks",
            Self::MetalSystemTrace => "Metal System Trace",
            Self::SystemTrace => "System Trace",
            Self::AnimationHitches => "Animation Hitches",
            Self::SwiftConcurrency => "Swift Concurrency",
        }
    }

    pub fn duration_secs(self) -> f64 {
        match self {
            Self::MetalSystemTrace | Self::SystemTrace => 5.0,
            _ => 10.0,
        }
    }

    pub fn duration_flag(self) -> &'static str {
        match self {
            Self::MetalSystemTrace | Self::SystemTrace => "5s",
            _ => "10s",
        }
    }

    pub fn menu_label(self) -> String {
        format!("{} ({})…", self.template_name(), self.duration_flag())
    }

    pub fn file_slug(self) -> &'static str {
        match self {
            Self::TimeProfiler => "time-profiler",
            Self::Allocations => "allocations",
            Self::Leaks => "leaks",
            Self::MetalSystemTrace => "metal-trace",
            Self::SystemTrace => "system-trace",
            Self::AnimationHitches => "hitches",
            Self::SwiftConcurrency => "swift-concurrency",
        }
    }

    /// Returns `true` for Instruments templates (`Allocations`, `Leaks`) that inject
    /// `liboainject.dylib` into the target process via `task_for_pid` rather than
    /// sampling purely from the kernel (`ktrace` / PMU).
    pub fn requires_process_injection(self) -> bool {
        matches!(self, Self::Allocations | Self::Leaks)
    }
}

/// Code-signing / SIP attach eligibility for Instruments templates that require
/// in-process library injection (`Allocations`, `Leaks`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AttachEligibility {
    /// Process carries `CS_GET_TASK_ALLOW` — `Allocations`/`Leaks` can attach directly.
    Debuggable,
    /// Process is SIP-restricted (`CS_RESTRICT` or `CS_PLATFORM_BINARY` without `CS_GET_TASK_ALLOW`).
    SipRestricted,
    /// Process uses Hardened Runtime (`CS_RUNTIME`) without `com.apple.security.get-task-allow`.
    HardenedRuntime,
    /// Non-hardened binary without `com.apple.security.get-task-allow` (requires `DevToolsSecurity -enable` or debug signing).
    MissingGetTaskAllow,
    /// Could not query code-signing flags (e.g. different UID or process exited).
    Unknown,
}

/// Pure classifier for macOS `<System/sys/codesign.h>` `CS_OPS_STATUS` flags.
pub fn classify_cs_flags(flags: u32) -> AttachEligibility {
    const CS_GET_TASK_ALLOW: u32 = 0x0000_0004;
    const CS_RESTRICT: u32 = 0x0000_0800;
    const CS_RUNTIME: u32 = 0x0001_0000;
    const CS_PLATFORM_BINARY: u32 = 0x0400_0000;

    if (flags & CS_GET_TASK_ALLOW) != 0 {
        AttachEligibility::Debuggable
    } else if (flags & (CS_RESTRICT | CS_PLATFORM_BINARY)) != 0 {
        AttachEligibility::SipRestricted
    } else if (flags & CS_RUNTIME) != 0 {
        AttachEligibility::HardenedRuntime
    } else {
        AttachEligibility::MissingGetTaskAllow
    }
}

/// Queries live macOS code-signing flags for `pid` via kernel `csops(CS_OPS_STATUS)`
/// with zero subprocesses and zero privileges.
pub fn query_attach_eligibility(pid: i32) -> AttachEligibility {
    const CS_OPS_STATUS: u32 = 0;
    unsafe extern "C" {
        fn csops(
            pid: libc::pid_t,
            ops: u32,
            useraddr: *mut libc::c_void,
            usersize: usize,
        ) -> libc::c_int;
    }
    if pid <= 0 {
        return AttachEligibility::Unknown;
    }
    let mut flags: u32 = 0;
    let rc = unsafe {
        csops(
            pid,
            CS_OPS_STATUS,
            (&mut flags as *mut u32).cast(),
            std::mem::size_of::<u32>(),
        )
    };
    if rc == 0 {
        classify_cs_flags(flags)
    } else {
        AttachEligibility::Unknown
    }
}

/// Cleans and deduplicates noisy `xctrace` failure diagnostics (which often repeat
/// `* [Error] Failed to attach to target process` 3+ times).
pub fn format_xctrace_error(raw: &str) -> String {
    let clean = strip_ansi_escapes(raw);
    let mut seen: Vec<String> = Vec::new();
    let mut out_lines: Vec<&str> = Vec::new();
    for line in clean.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty()
            || trimmed.starts_with("Recording failed with errors")
            || trimmed.starts_with("Output file saved as:")
            || trimmed.starts_with("Run issues were detected")
        {
            continue;
        }
        let norm = trimmed
            .trim_start_matches('*')
            .trim()
            .trim_end_matches('.')
            .to_ascii_lowercase();
        if seen.iter().any(|s| s == &norm) {
            continue;
        }
        seen.push(norm);
        out_lines.push(trimmed);
    }
    if out_lines.is_empty() {
        clean.trim().to_string()
    } else {
        out_lines.join("\n")
    }
}

/// Returns true if Apple's `xctrace` (Xcode / Instruments CLI) is installed and ready.
pub fn is_xctrace_available() -> bool {
    std::path::Path::new("/usr/bin/xctrace").exists()
        && std::path::Path::new("/Applications/Xcode.app/Contents/Applications/Instruments.app")
            .exists()
}

/// Builds verified `/usr/bin/xctrace record` arguments for the chosen Instruments template.
pub fn build_xctrace_record_args(
    pid: i32,
    template: InstrumentsTemplate,
    out_path: &std::path::Path,
) -> Result<Vec<String>, &'static str> {
    let out_str = out_path
        .to_str()
        .ok_or("Trace output path is not valid UTF-8.")?;
    Ok(vec![
        "record".to_string(),
        "--template".to_string(),
        template.template_name().to_string(),
        "--attach".to_string(),
        pid.to_string(),
        "--time-limit".to_string(),
        template.duration_flag().to_string(),
        "--output".to_string(),
        out_str.to_string(),
        "--no-prompt".to_string(),
        "--quiet".to_string(),
    ])
}

/// Runs a command with a shared `child_pid` slot so a UI Cancel button can terminate
/// the subprocess cleanly (`SIGTERM` -> `SIGKILL`) while `wait_with_output()` reaps it.
pub fn run_command_cancellable(
    program: &str,
    args: &[String],
    child_pid_slot: &std::sync::Arc<std::sync::atomic::AtomicI32>,
    cancelled: &std::sync::Arc<std::sync::atomic::AtomicBool>,
) -> std::io::Result<std::process::Output> {
    use std::process::Stdio;
    use std::sync::atomic::Ordering;

    if cancelled.load(Ordering::Acquire) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::Interrupted,
            "Cancelled by user",
        ));
    }
    let child = Command::new(program)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    let pid = child.id() as i32;
    child_pid_slot.store(pid, Ordering::Release);
    if cancelled.load(Ordering::Acquire) && pid > 1 {
        unsafe {
            libc::kill(pid, libc::SIGTERM);
        }
    }
    let out = child.wait_with_output();
    child_pid_slot.store(0, Ordering::Release);
    out
}

/// Records a `.trace` bundle for the chosen Instruments template via `/usr/bin/xctrace`
/// with cancellation support via `child_pid_slot` + `cancelled`.
pub fn run_xctrace_profile_cancellable(
    pid: i32,
    template: InstrumentsTemplate,
    out_path: &std::path::Path,
    child_pid_slot: &std::sync::Arc<std::sync::atomic::AtomicI32>,
    cancelled: &std::sync::Arc<std::sync::atomic::AtomicBool>,
) -> Result<(), String> {
    let args = build_xctrace_record_args(pid, template, out_path).map_err(|e| e.to_string())?;
    let output = run_command_cancellable("/usr/bin/xctrace", &args, child_pid_slot, cancelled)
        .map_err(|e| format!("Failed to launch /usr/bin/xctrace: {e}"))?;
    if cancelled.load(std::sync::atomic::Ordering::Acquire) {
        let _ = std::fs::remove_dir_all(out_path);
        return Err("Cancelled".to_string());
    }
    if output.status.success() && out_path.exists() {
        Ok(())
    } else {
        // Remove any broken/partial .trace bundle xctrace wrote on attach failure.
        let _ = std::fs::remove_dir_all(out_path);
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
        let stdout = String::from_utf8_lossy(&output.stdout).trim().to_string();
        let detail = if !stderr.is_empty() {
            stderr
        } else if !stdout.is_empty() {
            stdout
        } else {
            format!("xctrace exited with status {}", output.status)
        };
        Err(format_xctrace_error(&detail))
    }
}

/// Captures an Xcode-compatible `.memgraph` snapshot with cancellation support.
pub fn run_memgraph_capture_cancellable(
    pid: i32,
    out_path: &std::path::Path,
    child_pid_slot: &std::sync::Arc<std::sync::atomic::AtomicI32>,
    cancelled: &std::sync::Arc<std::sync::atomic::AtomicBool>,
) -> Result<String, String> {
    let out_str = out_path
        .to_str()
        .ok_or_else(|| "Output path is not valid UTF-8.".to_string())?;
    let args = vec![
        "--forkCorpse".to_string(),
        format!("--outputGraph={out_str}"),
        pid.to_string(),
    ];
    let output = run_command_cancellable("/usr/bin/leaks", &args, child_pid_slot, cancelled)
        .map_err(|e| format!("Failed to launch /usr/bin/leaks: {e}"))?;
    if cancelled.load(std::sync::atomic::Ordering::Acquire) {
        let _ = std::fs::remove_file(out_path);
        return Err("Cancelled".to_string());
    }
    if out_path.exists() {
        let stdout = String::from_utf8_lossy(&output.stdout).trim().to_string();
        Ok(if stdout.is_empty() {
            format!("Saved memory graph to {out_str}")
        } else {
            stdout
        })
    } else {
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
        let stdout = String::from_utf8_lossy(&output.stdout).trim().to_string();
        let detail = if !stderr.is_empty() {
            stderr
        } else if !stdout.is_empty() {
            stdout
        } else {
            format!("exited with status {}", output.status)
        };
        Err(detail)
    }
}

/// Records a `.trace` bundle for the chosen Instruments template via `/usr/bin/xctrace`.
pub fn run_xctrace_profile_command(
    pid: i32,
    template: InstrumentsTemplate,
    out_path: &std::path::Path,
) -> Result<(), String> {
    let args = build_xctrace_record_args(pid, template, out_path).map_err(|e| e.to_string())?;
    let output = Command::new("/usr/bin/xctrace")
        .args(&args)
        .output()
        .map_err(|e| format!("Failed to launch /usr/bin/xctrace: {e}"))?;
    if output.status.success() && out_path.exists() {
        Ok(())
    } else {
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
        let stdout = String::from_utf8_lossy(&output.stdout).trim().to_string();
        let detail = if !stderr.is_empty() {
            stderr
        } else if !stdout.is_empty() {
            stdout
        } else {
            format!("xctrace exited with status {}", output.status)
        };
        Err(detail)
    }
}

fn format_command_output(
    label: &str,
    output: std::io::Result<std::process::Output>,
    empty_hint: &str,
) -> String {
    match output {
        Ok(out) => {
            let mut text = String::from_utf8_lossy(&out.stdout).into_owned();
            if !out.stderr.is_empty() {
                let err = String::from_utf8_lossy(&out.stderr);
                if !text.is_empty() {
                    text.push_str("\n--- stderr ---\n");
                }
                text.push_str(&err);
            }
            if text.trim().is_empty() {
                format!("No output returned from {label} ({empty_hint}).")
            } else {
                text
            }
        }
        Err(e) => format!("Failed to launch {label}: {e}"),
    }
}

/// Sanitizes a process name for safe inclusion in a `/tmp` diagnostic filename.
pub fn sanitize_filename_component(raw: &str) -> String {
    let cleaned: String = raw
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '.' {
                c
            } else {
                '_'
            }
        })
        .take(48)
        .collect();
    let trimmed = cleaned.trim_matches(|c| c == '.' || c == '_');
    if trimmed.is_empty() {
        "process".to_string()
    } else {
        trimmed.to_string()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DiagnosticKind {
    Spindump,
    Tailspin,
    SystemDiagnostics,
    SpotlightDiagnostics,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PrivilegedDiagnosticSpec {
    pub kind: DiagnosticKind,
    pub binary_path: &'static str,
    pub title: &'static str,
    pub info: String,
    pub shell_cmd: String,
    pub reveal_path: Option<std::path::PathBuf>,
}

/// Builds a verified macOS 27 command specification for privileged system diagnostics.
/// Uses absolute binary paths, verified flags (`-noTarget` + `-o` for `spindump`,
/// positional path for `tailspin save`, `-u` for `sysdiagnose`, `-f /tmp` for `mddiagnose`),
/// and returns any output path to reveal in Finder as the logged-in user after completion.
pub fn build_privileged_diagnostic_spec(
    kind: DiagnosticKind,
    timestamp_secs: u64,
) -> PrivilegedDiagnosticSpec {
    match kind {
        DiagnosticKind::Spindump => {
            let out_path = std::path::PathBuf::from(format!(
                "/private/tmp/activity-spindump-{timestamp_secs}.txt"
            ));
            let shell_cmd = format!(
                "/usr/sbin/spindump -noTarget 5 10 -o '{}'",
                out_path.display()
            );
            PrivilegedDiagnosticSpec {
                kind,
                binary_path: "/usr/sbin/spindump",
                title: "Run System-Wide Spindump?",
                info: format!(
                    "Captures a 5-second system-wide user & kernel callstack trace to {} and reveals it in Finder. Administrator privileges are required.",
                    out_path.display()
                ),
                shell_cmd,
                reveal_path: Some(out_path),
            }
        }
        DiagnosticKind::Tailspin => {
            let out_path = std::path::PathBuf::from(format!(
                "/private/tmp/activity-tailspin-{timestamp_secs}.tailspin"
            ));
            // Never call `tailspin enable` if already enabled — re-applying config resets
            // the kernel ring buffer and causes `tailspin save` to fail (< 0.5s minimum).
            let shell_cmd = format!(
                "if ! /usr/bin/tailspin info | /usr/bin/grep -q 'has been enabled'; then /usr/bin/tailspin enable && /bin/sleep 2; fi && /usr/bin/tailspin save -r 'Activity.app capture' '{}'",
                out_path.display()
            );
            PrivilegedDiagnosticSpec {
                kind,
                binary_path: "/usr/bin/tailspin",
                title: "Capture Tailspin Flight Recorder?",
                info: format!(
                    "Dumps macOS's kernel flight recorder ring buffer (enables tailspin and records 2s if previously disabled) to {} and reveals it in Finder (double-click to open in Instruments). Administrator privileges are required.",
                    out_path.display()
                ),
                shell_cmd,
                reveal_path: Some(out_path),
            }
        }
        DiagnosticKind::SpotlightDiagnostics => PrivilegedDiagnosticSpec {
            kind,
            binary_path: "/usr/bin/mddiagnose",
            title: "Run Spotlight Diagnostics?",
            // Do NOT pass `-f /tmp`: on macOS 27 APFS firmlinks `/tmp` resolves to `/.resolve/1/tmp/`
            // and causes `mddiagnose` to fail with exit 255. Passing `-f /private/var/tmp` (mddiagnose's
            // canonical default) avoids the symlink completely and reveals the archive in Finder.
            info: "Runs Apple's /usr/bin/mddiagnose utility, writes the diagnostic archive to /private/var/tmp, and reveals it in Finder when complete. Administrator privileges are required.".to_string(),
            shell_cmd: "/usr/bin/mddiagnose -f /private/var/tmp".to_string(),
            reveal_path: None,
        },
        DiagnosticKind::SystemDiagnostics => PrivilegedDiagnosticSpec {
            kind,
            binary_path: "/usr/bin/sysdiagnose",
            title: "Run System Diagnostics?",
            info: "Runs Apple's /usr/bin/sysdiagnose utility (takes 1–3 minutes) and reveals the archive in /private/var/tmp when complete. Administrator privileges are required.".to_string(),
            shell_cmd: "/usr/bin/sysdiagnose -u".to_string(),
            reveal_path: None,
        },
    }
}

/// Builds structured `osascript` argv that passes `shell_cmd` as `item 1 of argv`
/// (zero AppleScript string-quoting injection).
pub fn build_privileged_osascript_args(shell_cmd: &str) -> Result<Vec<String>, &'static str> {
    if shell_cmd.is_empty() {
        return Err("Diagnostic command is empty.");
    }
    if shell_cmd.bytes().any(|b| b == 0 || b == b'\n' || b == b'\r') {
        return Err("Diagnostic command contains unsupported control characters.");
    }
    Ok(vec![
        "-e".to_string(),
        "on run argv".to_string(),
        "-e".to_string(),
        "do shell script (item 1 of argv) with administrator privileges".to_string(),
        "-e".to_string(),
        "end run".to_string(),
        "--".to_string(),
        shell_cmd.to_string(),
    ])
}

/// Returns true when `osascript` stderr indicates the user intentionally dismissed
/// the macOS administrator authorization prompt (`-128` / `User canceled`).
pub fn is_osascript_user_canceled(stderr: &str) -> bool {
    stderr.contains("(-128)") || stderr.contains("User canceled")
}

/// Strips ANSI CSI escape sequences (e.g. `\x1b[1;31m`, `\x1b[0m`) from CLI error output
/// so native AppKit alerts display clean readable text.
pub fn strip_ansi_escapes(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\x1b' && chars.peek() == Some(&'[') {
            chars.next();
            for seq in chars.by_ref() {
                if ('@'..='~').contains(&seq) {
                    break;
                }
            }
        } else {
            out.push(c);
        }
    }
    out
}
