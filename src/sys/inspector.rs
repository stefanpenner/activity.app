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
            if text.is_empty() {
                "No sample output returned (process may require elevated privileges).".into()
            } else {
                text
            }
        }
        Err(e) => format!("Failed to launch /usr/bin/sample: {e}"),
    }
}
