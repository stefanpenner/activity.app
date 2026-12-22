//! Typed process incarnation identity & single fail-closed destructive-action gate.
//!
//! Physics floor: BSD signaling (`kill(2)`) and AppKit termination are PID-addressed.
//! Revalidating `(ri_proc_start_abstime, ri_uuid)` immediately before delivery narrows
//! stale-target windows and enforces forbidden-PID/signal policies, while a narrow
//! check-to-use PID-reuse window remains inherent to XNU's BSD signaling API.

use crate::tcb::ffi_guard::{query_kinfo_pid, query_rusage_v6, SZOMB};

/// Uniquely identifies an observed process incarnation without conflating clock epochs.
///
/// - `Mach`: Observed via `proc_pid_rusage(V6)` (`start_abstime` + 16-byte `exe_uuid`).
///   Required for destructive actions (Quit, Force Quit, Send Signal).
/// - `Wall`: Observed via `kinfo_proc` when `proc_pid_rusage` is unavailable (e.g. `EPERM`).
///   Display/tree identity only; `verify_mach_incarnation` and `verified_signal` fail closed.
#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash)]
pub enum ProcKey {
    Mach {
        pid: i32,
        start_abstime: u64,
        exe_uuid: [u8; 16],
    },
    Wall {
        pid: i32,
        start_sec: i64,
        start_usec: i32,
    },
}

impl ProcKey {
    #[inline]
    pub fn pid(self) -> i32 {
        match self {
            ProcKey::Mach { pid, .. } | ProcKey::Wall { pid, .. } => pid,
        }
    }

    /// True if this key was captured from `proc_pid_rusage(V6)` (describes captured key only).
    #[inline]
    pub fn is_mach_verified(self) -> bool {
        matches!(self, ProcKey::Mach { .. })
    }
}

#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum SignalError {
    /// Key was not captured from an authenticated Mach incarnation.
    UnverifiedIncarnation,
    /// PID is invalid (`<= 1`) or refers to `activity-rs` itself.
    ForbiddenPid(i32),
    /// Signal is not on the explicit allowlist.
    DisallowedSignal(i32),
    /// Process already exited or became a zombie.
    ProcessGone,
    /// PID was reused or executed a different binary since capture.
    IncarnationMismatch,
    /// Kernel rejected verification or `kill()` (e.g. `EPERM`, `ENOMEM`).
    OsError(i32),
}

impl SignalError {
    pub fn message(self) -> &'static str {
        match self {
            SignalError::UnverifiedIncarnation => {
                "Insufficient privileges to verify process identity."
            }
            SignalError::ForbiddenPid(_) => "Refusing to signal system/self PID.",
            SignalError::DisallowedSignal(_) => "Signal is not permitted.",
            SignalError::ProcessGone => "Process has already exited.",
            SignalError::IncarnationMismatch => {
                "Process exited, was replaced, or executed a different binary."
            }
            SignalError::OsError(libc::EPERM) => "Operation not permitted.",
            SignalError::OsError(libc::ESRCH) => "No such process.",
            SignalError::OsError(_) => "Failed to verify or signal process.",
        }
    }
}

pub const ALLOWED_SIGNALS: &[i32] = &[
    libc::SIGTERM,
    libc::SIGKILL,
    libc::SIGQUIT,
    libc::SIGINT,
    libc::SIGHUP,
    libc::SIGSTOP,
    libc::SIGCONT,
    libc::SIGALRM,
    libc::SIGUSR1,
    libc::SIGUSR2,
    libc::SIGABRT,
    libc::SIGINFO,
];

fn validate_mach_key(key: ProcKey) -> Result<(i32, u64, [u8; 16]), SignalError> {
    let (pid, expected_start, expected_uuid) = match key {
        ProcKey::Mach {
            pid,
            start_abstime,
            exe_uuid,
        } => (pid, start_abstime, exe_uuid),
        ProcKey::Wall { .. } => return Err(SignalError::UnverifiedIncarnation),
    };
    let self_pid = std::process::id() as i32;
    if pid <= 1 || pid == self_pid {
        return Err(SignalError::ForbiddenPid(pid));
    }
    Ok((pid, expected_start, expected_uuid))
}

fn map_os_err(err: i32) -> SignalError {
    if err == libc::ESRCH {
        SignalError::ProcessGone
    } else {
        SignalError::OsError(err)
    }
}

/// Single destructive-action target verification gate shared by both `verified_signal`
/// and AppKit `NSRunningApplication` termination.
///
/// Rejects `Wall` keys, `pid <= 1`, self PID, zombies, exited processes, kernel query
/// errors (preserving non-`ESRCH` errors), and `(start_abstime, exe_uuid)` mismatches.
pub fn verify_mach_incarnation(key: ProcKey) -> Result<i32, SignalError> {
    let (pid, expected_start, expected_uuid) = validate_mach_key(key)?;
    let kinfo = query_kinfo_pid(pid).map_err(map_os_err)?;
    if kinfo.stat() == SZOMB {
        return Err(SignalError::ProcessGone);
    }
    let ru = query_rusage_v6(pid).map_err(map_os_err)?;
    if ru.ri_proc_start_abstime != expected_start || ru.ri_uuid != expected_uuid {
        return Err(SignalError::IncarnationMismatch);
    }
    Ok(pid)
}

/// Fail-closed BSD process signaling gate built on `verify_mach_incarnation`.
pub fn verified_signal(key: ProcKey, sig: i32) -> Result<(), SignalError> {
    validate_mach_key(key)?;
    if !ALLOWED_SIGNALS.contains(&sig) {
        return Err(SignalError::DisallowedSignal(sig));
    }
    let pid = verify_mach_incarnation(key)?;
    let ret = unsafe { libc::kill(pid, sig) };
    if ret == 0 {
        Ok(())
    } else {
        let err = std::io::Error::last_os_error()
            .raw_os_error()
            .unwrap_or(libc::EPERM);
        Err(map_os_err(err))
    }
}
