//! Real AppKit UI Interaction Fuzzer integration test.
//!
//! Launches the compiled `activity-rs` binary in `--fuzz-ui 600` mode (on the real OS
//! main thread, off-screen via `NSApplicationActivationPolicy::Prohibited` with a 2-second
//! hang watchdog) so every tab transition, column toggle, sort, filter, search, pause,
//! context/dynamic menu, cell copy, inspector, monitor, and CoreGraphics redraw is
//! mechanically verified against freezes, panics, UB, and state desync.

use std::process::Command;

#[test]
fn appkit_ui_interaction_fuzzer_zero_freezes_or_panics() {
    let bin = env!("CARGO_BIN_EXE_activity-rs");
    let out = Command::new(bin)
        .args(["--fuzz-ui", "1000"])
        .output()
        .expect("failed to launch activity-rs --fuzz-ui");

    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        out.status.success(),
        "AppKit UI fuzzer failed (status={:?}):\n--- STDOUT ---\n{stdout}\n--- STDERR ---\n{stderr}",
        out.status
    );
    assert!(
        stdout.contains("UI_FUZZ_PASS:"),
        "Expected UI_FUZZ_PASS marker in stdout:\n{stdout}\n--- STDERR ---\n{stderr}"
    );
}
