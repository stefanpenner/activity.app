//! Integration & contract verifier for all Actions (`•••`) diagnostic tools:
//! - Verifies every referenced macOS binary exists and is executable.
//! - Verifies exact CLI flags for `spindump`, `tailspin`, `sysdiagnose`, `mddiagnose`
//!   (regression guards against invalid `-file`, PID-vs-`-noTarget`, and redundant `open /tmp`).
//! - Verifies `osascript` `on run argv` construction and `-128` cancel detection.
//! - Runs live zero-root end-to-end execution tests for `footprint + vmmap`, `pmset`,
//!   `sample`, and `leaks --forkCorpse --outputGraph` against a real child process.

use activity_core::sys::inspector::{
    build_privileged_diagnostic_spec, build_privileged_osascript_args, is_osascript_user_canceled,
    run_footprint_vmmap_command, run_memgraph_capture_command, run_power_assertions_command,
    run_sample_command, sanitize_filename_component, DiagnosticKind,
};
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::Command;

fn assert_executable(path: &str) {
    let p = Path::new(path);
    assert!(p.exists(), "expected macOS diagnostic binary to exist: {path}");
    let meta = std::fs::metadata(p).expect("stat diagnostic binary");
    assert!(
        meta.permissions().mode() & 0o111 != 0,
        "expected executable bit on {path}"
    );
}

#[test]
fn all_diagnostic_binaries_exist_and_specs_use_valid_macos_flags() {
    for bin in [
        "/usr/sbin/spindump",
        "/usr/bin/tailspin",
        "/usr/bin/sysdiagnose",
        "/usr/bin/mddiagnose",
        "/usr/bin/sample",
        "/usr/bin/footprint",
        "/usr/bin/vmmap",
        "/usr/bin/leaks",
        "/usr/bin/pmset",
        "/usr/bin/osascript",
    ] {
        assert_executable(bin);
    }

    let spin = build_privileged_diagnostic_spec(DiagnosticKind::Spindump, 1700000001);
    assert_eq!(spin.binary_path, "/usr/sbin/spindump");
    assert!(
        spin.shell_cmd.contains("/usr/sbin/spindump -noTarget 5 10 -o "),
        "spindump must use -noTarget and -o (never bare PID 5 or -file): {}",
        spin.shell_cmd
    );
    assert!(!spin.shell_cmd.contains("-file"), "spindump must not pass invalid -file flag");
    assert!(!spin.shell_cmd.contains("open "), "Finder reveal must happen as logged-in user, not root");
    assert_eq!(
        spin.reveal_path.as_deref(),
        Some(Path::new("/tmp/activity-spindump-1700000001.txt"))
    );

    let tail = build_privileged_diagnostic_spec(DiagnosticKind::Tailspin, 1700000002);
    assert_eq!(tail.binary_path, "/usr/bin/tailspin");
    assert!(tail.shell_cmd.contains("/usr/bin/tailspin enable"));
    assert!(tail.shell_cmd.contains("/usr/bin/tailspin save -r "));
    assert!(!tail.shell_cmd.contains(" -o "), "tailspin save takes a positional output path, not -o");
    assert_eq!(
        tail.reveal_path.as_deref(),
        Some(Path::new("/tmp/activity-tailspin-1700000002.tailspin"))
    );

    let sysd = build_privileged_diagnostic_spec(DiagnosticKind::SystemDiagnostics, 1700000003);
    assert_eq!(sysd.binary_path, "/usr/bin/sysdiagnose");
    assert_eq!(sysd.shell_cmd, "/usr/bin/sysdiagnose -u");
    assert!(sysd.reveal_path.is_none());

    let spot = build_privileged_diagnostic_spec(DiagnosticKind::SpotlightDiagnostics, 1700000004);
    assert_eq!(spot.binary_path, "/usr/bin/mddiagnose");
    assert_eq!(spot.shell_cmd, "/usr/bin/mddiagnose -f /tmp");
    assert!(!spot.shell_cmd.contains("open "), "mddiagnose reveals its archive itself");
    assert!(spot.reveal_path.is_none());

    // Structured osascript argv avoids AppleScript string injection and rejects control chars
    let osa = build_privileged_osascript_args(&spin.shell_cmd).expect("valid osascript args");
    assert_eq!(osa[1], "on run argv");
    assert_eq!(osa[3], "do shell script (item 1 of argv) with administrator privileges");
    assert_eq!(osa.last().map(String::as_str), Some(spin.shell_cmd.as_str()));
    assert!(build_privileged_osascript_args("").is_err());
    assert!(build_privileged_osascript_args("echo hi\nrm -rf /").is_err());
    assert!(build_privileged_osascript_args("echo hi\0").is_err());

    assert!(is_osascript_user_canceled("execution error: User canceled. (-128)"));
    assert!(is_osascript_user_canceled("User canceled"));
    assert!(!is_osascript_user_canceled("execution error: spindump: invalid option"));

    assert_eq!(sanitize_filename_component("Cyberpunk 2077.app"), "Cyberpunk_2077.app");
    assert_eq!(sanitize_filename_component("../../evil/name"), "evil_name");
    assert_eq!(sanitize_filename_component("..."), "process");
}

#[test]
fn live_zero_root_diagnostics_work_end_to_end() {
    // 1. Power assertions & sleep blockers (instant, zero-root)
    let pm = run_power_assertions_command();
    assert!(
        pm.contains("Assertion status system-wide:"),
        "expected real pmset assertions output, got:\n{pm}"
    );
    assert!(
        pm.contains("POWER ASSERTIONS & SLEEP BLOCKERS") && pm.contains("BATTERY & POWER SOURCE"),
        "expected structured power diagnostic sections"
    );

    // Spawn a benign non-hardened child process to test footprint, vmmap, sample, and memgraph
    let mut child = Command::new("/bin/sleep")
        .arg("15")
        .spawn()
        .expect("spawn /bin/sleep");
    let pid = child.id() as i32;
    // Brief pause so execve finishes into /bin/sleep
    std::thread::sleep(std::time::Duration::from_millis(60));

    // 2. Memory Footprint & VM Map (corpse-forked, zero-root)
    let fp_vm = run_footprint_vmmap_command(pid);
    assert!(
        fp_vm.contains("Footprint:") && fp_vm.contains("Physical footprint:"),
        "expected real footprint + vmmap output for child pid {pid}, got:\n{fp_vm}"
    );

    // 3. Memory Graph (.memgraph) capture via leaks --forkCorpse
    let memgraph_path = std::path::PathBuf::from(format!(
        "/tmp/activity-rs-test-{pid}.memgraph"
    ));
    let _ = std::fs::remove_file(&memgraph_path);
    let mg_res = run_memgraph_capture_command(pid, &memgraph_path);
    assert!(
        mg_res.is_ok() && memgraph_path.exists(),
        "expected real .memgraph capture for child pid {pid}, got: {mg_res:?}"
    );
    let mg_size = std::fs::metadata(&memgraph_path).map(|m| m.len()).unwrap_or(0);
    let _ = std::fs::remove_file(&memgraph_path);
    assert!(mg_size > 10_000, "expected non-trivial .memgraph file, got {mg_size} bytes");

    // 4. Process Sample (1s)
    let sample_out = run_sample_command(pid, 1);
    assert!(
        sample_out.contains("Call graph:"),
        "expected real /usr/bin/sample call graph for child pid {pid}, got:\n{sample_out}"
    );

    let _ = child.kill();
    let _ = child.wait();
}
