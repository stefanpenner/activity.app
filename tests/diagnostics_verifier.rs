//! Integration & contract verifier for all Actions (`•••`) diagnostic tools:
//! - Verifies every referenced macOS binary exists and is executable.
//! - Verifies exact CLI flags for `spindump`, `tailspin`, `sysdiagnose`, `mddiagnose`
//!   (regression guards against invalid `-file`, PID-vs-`-noTarget`, and redundant `open /tmp`).
//! - Verifies `osascript` `on run argv` construction and `-128` cancel detection.
//! - Runs live zero-root end-to-end execution tests for `footprint + vmmap`, `pmset`,
//!   `sample`, and `leaks --forkCorpse --outputGraph` against a real child process.

use activity_core::sys::inspector::{
    build_log_stream_args, build_privileged_diagnostic_spec, build_privileged_osascript_args,
    build_xctrace_record_args, classify_cs_flags, format_xctrace_error, is_osascript_user_canceled,
    is_xctrace_available, query_attach_eligibility, run_codesign_entitlements_command,
    run_footprint_vmmap_command, run_heap_summary_command, run_launchctl_services_command,
    run_listening_ports_command, run_memgraph_capture_command, run_power_assertions_command,
    run_recent_logs_command, run_sample_command, sanitize_filename_component, strip_ansi_escapes,
    AttachEligibility, DiagnosticKind, InstrumentsTemplate, LogStreamHandle,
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
        "/usr/bin/heap",
        "/usr/bin/leaks",
        "/usr/bin/pmset",
        "/usr/bin/log",
        "/usr/bin/codesign",
        "/usr/sbin/lsof",
        "/usr/bin/networkQuality",
        "/bin/launchctl",
        "/usr/bin/osascript",
    ] {
        assert_executable(bin);
    }

    let installed_templates = if is_xctrace_available() {
        Command::new("/usr/bin/xctrace")
            .args(["list", "templates"])
            .output()
            .ok()
            .map(|o| String::from_utf8_lossy(&o.stdout).into_owned())
    } else {
        None
    };

    for &tpl in InstrumentsTemplate::ALL {
        assert_eq!(InstrumentsTemplate::from_tag(tpl.tag()), Some(tpl));
        let xc = build_xctrace_record_args(1234, tpl, Path::new("/private/tmp/test.trace"))
            .expect("xctrace args");
        assert_eq!(
            xc,
            vec![
                "record",
                "--template",
                tpl.template_name(),
                "--attach",
                "1234",
                "--time-limit",
                tpl.duration_flag(),
                "--output",
                "/private/tmp/test.trace",
                "--no-prompt",
                "--quiet",
            ]
        );
        if let Some(ref list) = installed_templates {
            assert!(
                list.lines().any(|l| l.trim() == tpl.template_name()),
                "Instruments template {:?} missing from `xctrace list templates`!",
                tpl.template_name()
            );
        }
    }

    // Verify injection requirement & csops attach-eligibility classification
    assert!(InstrumentsTemplate::Allocations.requires_process_injection());
    assert!(InstrumentsTemplate::Leaks.requires_process_injection());
    assert!(!InstrumentsTemplate::TimeProfiler.requires_process_injection());
    assert!(!InstrumentsTemplate::SystemTrace.requires_process_injection());
    assert!(!InstrumentsTemplate::MetalSystemTrace.requires_process_injection());
    assert!(!InstrumentsTemplate::AnimationHitches.requires_process_injection());
    assert!(!InstrumentsTemplate::SwiftConcurrency.requires_process_injection());

    assert_eq!(classify_cs_flags(0x2200_0205), AttachEligibility::Debuggable);
    assert_eq!(classify_cs_flags(0x2201_0305), AttachEligibility::Debuggable);
    assert_eq!(classify_cs_flags(0x2201_0301), AttachEligibility::HardenedRuntime);
    assert_eq!(classify_cs_flags(0x2601_5b11), AttachEligibility::SipRestricted);
    assert_eq!(classify_cs_flags(0x2200_0201), AttachEligibility::MissingGetTaskAllow);
    assert_eq!(query_attach_eligibility(1), AttachEligibility::SipRestricted);
    assert_ne!(
        query_attach_eligibility(std::process::id() as i32),
        AttachEligibility::Unknown
    );
    assert_eq!(query_attach_eligibility(-1), AttachEligibility::Unknown);

    let dedup = format_xctrace_error(
        "Run issues were detected (trace is still ready to be viewed):\n\
         * [Error] Failed to attach to target: Failed to attach to target process.\n\
         * [Error] Failed to attach to target process\n\
         \t* [Error] Failed to attach to target process.\n\
         Recording failed with errors. Saving output file...\n\
         Output file saved as: foo.trace",
    );
    assert_eq!(dedup.lines().count(), 2, "expected deduplicated xctrace error, got:\n{dedup}");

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
        Some(Path::new("/private/tmp/activity-spindump-1700000001.txt"))
    );

    let tail = build_privileged_diagnostic_spec(DiagnosticKind::Tailspin, 1700000002);
    assert_eq!(tail.binary_path, "/usr/bin/tailspin");
    assert!(
        tail.shell_cmd.contains("tailspin info") && tail.shell_cmd.contains("/bin/sleep 2"),
        "tailspin must avoid resetting an already-enabled ring buffer and wait >=2s on first enable: {}",
        tail.shell_cmd
    );
    assert!(tail.shell_cmd.contains("/usr/bin/tailspin save -r "));
    assert!(!tail.shell_cmd.contains(" -o "), "tailspin save takes a positional output path, not -o");
    assert_eq!(
        tail.reveal_path.as_deref(),
        Some(Path::new("/private/tmp/activity-tailspin-1700000002.tailspin"))
    );

    assert_eq!(
        strip_ansi_escapes("\x1b[1;31mERROR:\x1b[0m unable to save"),
        "ERROR: unable to save"
    );

    let sysd = build_privileged_diagnostic_spec(DiagnosticKind::SystemDiagnostics, 1700000003);
    assert_eq!(sysd.binary_path, "/usr/bin/sysdiagnose");
    assert_eq!(sysd.shell_cmd, "/usr/bin/sysdiagnose -u");
    assert!(sysd.reveal_path.is_none());

    let spot = build_privileged_diagnostic_spec(DiagnosticKind::SpotlightDiagnostics, 1700000004);
    assert_eq!(spot.binary_path, "/usr/bin/mddiagnose");
    assert_eq!(spot.shell_cmd, "/usr/bin/mddiagnose -f /private/var/tmp");
    assert!(
        !spot.shell_cmd.contains(" /tmp"),
        "mddiagnose must not target /tmp symlink (breaks on APFS /.resolve/1/tmp)"
    );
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

    // 5. Heap summary (-s -forkCorpse)
    let heap_out = run_heap_summary_command(pid);
    assert!(
        heap_out.contains("Physical footprint:") && heap_out.contains("Analysis Tool:   /usr/bin/heap"),
        "expected real /usr/bin/heap output for child pid {pid}, got:\n{heap_out}"
    );

    // 6. Code signature & entitlements
    let cs_out = run_codesign_entitlements_command("/bin/sleep");
    assert!(
        cs_out.contains("Identifier=com.apple.sleep") && cs_out.contains("=== ENTITLEMENTS"),
        "expected real codesign output for /bin/sleep, got:\n{cs_out}"
    );

    // 7. Recent Unified Logs (5m)
    let log_out = run_recent_logs_command(pid);
    assert!(
        !log_out.contains("Failed to launch /usr/bin/log"),
        "expected /usr/bin/log show to execute cleanly, got:\n{log_out}"
    );

    // 8. Listening Network Ports
    let lsof_out = run_listening_ports_command();
    assert!(
        lsof_out.contains("LISTENING TCP PORTS") && !lsof_out.contains("Failed to launch"),
        "expected lsof listening ports output, got:\n{lsof_out}"
    );

    // 9. LaunchAgents & Services (sorted with Running first)
    let lc_out = run_launchctl_services_command();
    assert!(
        lc_out.contains("=== LAUNCHD SERVICES") && lc_out.contains("--- Running ---"),
        "expected sorted launchctl services output, got:\n{lc_out}"
    );

    // 10. Live Unified Log Stream (starts, delivers header chunk, and kills/reaps cleanly on drop)
    assert_eq!(
        build_log_stream_args(pid),
        vec![
            "stream",
            "--process",
            &pid.to_string(),
            "--style",
            "compact",
            "--color",
            "none",
            "--level",
            "info",
        ]
    );
    let received = std::sync::Arc::new(std::sync::Mutex::new(String::new()));
    let rx_clone = std::sync::Arc::clone(&received);
    let stream = LogStreamHandle::start(pid, move |chunk| {
        if let Ok(mut g) = rx_clone.lock() {
            g.push_str(&chunk);
        }
    })
    .expect("start /usr/bin/log stream");
    let stream_pid = stream.pid();
    assert!(stream_pid > 1, "expected live /usr/bin/log stream child pid");
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(3);
    while std::time::Instant::now() < deadline {
        if received
            .lock()
            .map(|g| g.contains("Filtering the log data"))
            .unwrap_or(false)
        {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    let got = received.lock().map(|g| g.clone()).unwrap_or_default();
    assert!(
        got.contains("Filtering the log data"),
        "expected /usr/bin/log stream initial output within 3s, got: {got:?}"
    );
    drop(stream);
    // Confirm child process is terminated & reaped with zero orphan left behind
    let kill_deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
    let mut alive = true;
    while std::time::Instant::now() < kill_deadline {
        if unsafe { libc::kill(stream_pid, 0) } != 0 {
            alive = false;
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(25));
    }
    assert!(
        !alive,
        "orphan /usr/bin/log stream process (pid={stream_pid}) survived LogStreamHandle drop!"
    );

    let _ = child.kill();
    let _ = child.wait();
}

#[test]
fn syntax_highlighter_utf16_safety_semantics_and_speed() {
    use activity_core::ui::viewer_theme::{compute_highlight_spans, HighlightKind, TokenStyle};

    let cases: &[(HighlightKind, &str, TokenStyle)] = &[
        (
            HighlightKind::UnifiedLogs,
            "Timestamp Ty Process[PID:TID]\n2026-12-22 07:13:44.123 E  App[123:456] [com.apple.test:cat] 🔥 failed — timeout…\n--- Live tail attached ---\n",
            TokenStyle::Red,
        ),
        (
            HighlightKind::Sample,
            "Call graph:\n    + ! : 620 my_hot_fn (in AppKit) + 44 [0x188840c20]\n",
            TokenStyle::Red,
        ),
        (
            HighlightKind::Memory,
            "=== MEMORY FOOTPRINT ===\n 7.92 GB   512 MB   176 KB   IOAccelerator\n",
            TokenStyle::Red,
        ),
        (
            HighlightKind::Codesign,
            "Authority=Developer ID Application: Example\n<key>com.apple.security.cs.allow-jit</key>\n<true/>\n",
            TokenStyle::Purple,
        ),
        (
            HighlightKind::ListeningPorts,
            "COMMAND PID USER FD TYPE DEVICE SIZE/OFF NODE NAME\nnode 4321 dev 12u IPv4 0x123 0t0 TCP 127.0.0.1:3000 (LISTEN)\n",
            TokenStyle::Green,
        ),
        (
            HighlightKind::PowerAndLaunchd,
            "=== LAUNCHD SERVICES ===\n--- Running ---\n1234\t0\tcom.example.agent\n-\t78\tcom.example.broken\n   PreventUserIdleDisplaySleep 1\n",
            TokenStyle::Amber,
        ),
        (
            HighlightKind::OpenFiles,
            "   txt  /Applications/Activity.app/Contents/MacOS/activity-rs\n    12  tcp 127.0.0.1:8080 (LISTEN)\n    14  unix /var/run/syslog\n",
            TokenStyle::Green,
        ),
    ];

    for &(kind, sample, expected_style) in cases {
        let total_u16 = sample.encode_utf16().count();
        let spans = compute_highlight_spans(kind, sample);
        assert!(!spans.is_empty(), "expected highlight spans for {kind:?}");
        assert!(
            spans.iter().any(|s| s.style == expected_style),
            "expected {expected_style:?} span for {kind:?}, got {spans:?}"
        );
        for sp in &spans {
            assert!(
                sp.utf16_start + sp.utf16_len <= total_u16,
                "UTF-16 range out of bounds for {kind:?}: {sp:?} > {total_u16}"
            );
        }
    }

    // Performance budget: 5,000 log lines (~450 KB) tokenized in well under 25 ms
    let mut big = String::with_capacity(480_000);
    for i in 0..5_000 {
        if i % 20 == 0 {
            big.push_str("2026-12-22 07:13:44.123 E  WindowServer[312:9901] [com.apple.SkyLight:gpu] frame drop detected\n");
        } else {
            big.push_str("2026-12-22 07:13:44.124 Df activity-rs[94349:1024] [com.apple.AppKit:layout] update tick completed\n");
        }
    }
    let t0 = std::time::Instant::now();
    let big_spans = compute_highlight_spans(HighlightKind::UnifiedLogs, &big);
    let elapsed_ms = t0.elapsed().as_secs_f64() * 1000.0;
    assert!(!big_spans.is_empty());
    assert!(
        elapsed_ms < 25.0,
        "syntax highlighter too slow on 5,000 log lines: {elapsed_ms:.2} ms"
    );
}
