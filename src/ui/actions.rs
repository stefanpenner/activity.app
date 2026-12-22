//! Immutable-target process actions (Quit, Force Quit, Send Signal, Reveal in Finder,
//! Sample Viewer, Relaunch Elevated).
//!
//! Safety Contract:
//! - Every destructive action receives an immutable `ActionTarget` captured at initiation.
//! - Quit, Force Quit (including `NSRunningApplication::terminate`/`forceTerminate`),
//!   and Send Signal ALL pass through the single TCB `verify_mach_incarnation` gate.
//! - `relaunch_elevated` passes the executable path via `osascript` `on run argv` +
//!   `quoted form of item 1 of argv` (zero nested string escaping) and reaps children.
//! - `SampleViewerWindow` carries `ProcKey` + request generation (never bare PID refresh).

use crate::model::ProcessRow;
use crate::sys::inspector::{
    build_privileged_diagnostic_spec, build_privileged_osascript_args, is_osascript_user_canceled,
    run_codesign_entitlements_command, run_footprint_vmmap_command, run_heap_summary_command,
    run_launchctl_services_command, run_listening_ports_command, run_memgraph_capture_command,
    run_network_quality_command, run_power_assertions_command, run_recent_logs_command,
    run_sample_command, run_xctrace_profile_command, sanitize_filename_component,
    strip_ansi_escapes, DiagnosticKind, InstrumentsTemplate, LogStreamHandle,
};
use crate::tcb::identity::{verified_signal, verify_mach_incarnation, ProcKey, SignalError};
use crate::ui::viewer_theme::{
    append_styled_chunk, set_styled_document, style_viewer_canvas, HighlightKind,
};
use objc2::rc::Retained;
use objc2::runtime::ProtocolObject;
use objc2::{define_class, msg_send, sel, DeclaredClass, MainThreadOnly, Message};
use objc2_app_kit::{
    NSAlert, NSAlertFirstButtonReturn, NSAlertSecondButtonReturn, NSAlertStyle,
    NSBackingStoreType, NSBezelStyle, NSButton, NSColor, NSFocusRingType, NSFont,
    NSFontWeightSemibold, NSLineBreakMode, NSModalResponseOK, NSPanel, NSPopUpButton,
    NSRunningApplication, NSSavePanel, NSScrollView, NSTextAlignment, NSTextField, NSTextView,
    NSView, NSWindow, NSWindowDelegate, NSWindowStyleMask, NSWorkspace,
};
use objc2_core_foundation::{CGPoint, CGRect, CGSize};
use objc2_foundation::{
    MainThreadMarker, NSArray, NSNotification, NSObject, NSObjectProtocol, NSRange, NSRect,
    NSSize, NSString, NSURL,
};
use std::cell::{Cell, RefCell};
use std::path::Path;
use std::process::Command;
use std::sync::{
    atomic::{AtomicBool, AtomicU64, Ordering},
    Arc, Mutex,
};

/// Immutable target captured at action initiation (never re-resolved by PID/selection later).
#[derive(Clone)]
pub struct ActionTarget {
    pub key: ProcKey,
    pub name: Arc<str>,
    pub exe_path: Option<Arc<str>>,
    pub running_app: Option<Retained<NSRunningApplication>>,
}

impl ActionTarget {
    /// Captures an immutable target from a displayed row.
    /// Only attaches `NSRunningApplication` if the row's `ProcKey::Mach` incarnation
    /// currently matches the live process, preventing PID-reuse misattribution at capture.
    pub fn capture_from_row(row: &ProcessRow) -> Self {
        let running_app = if row.is_windowed {
            match verify_mach_incarnation(row.key) {
                Ok(pid) => NSRunningApplication::runningApplicationWithProcessIdentifier(pid)
                    .filter(|app| {
                        app.processIdentifier() == pid
                            && !app.isTerminated()
                            && verify_mach_incarnation(row.key).ok() == Some(pid)
                    }),
                Err(_) => None,
            }
        } else {
            None
        };
        Self {
            key: row.key,
            name: Arc::clone(&row.name),
            exe_path: row.exe_path.clone(),
            running_app,
        }
    }
}

/// Shows macOS Activity Monitor's Quit / Force Quit confirmation dialog for immutable targets.
pub fn confirm_and_quit_targets(mtm: MainThreadMarker, targets: &[ActionTarget]) {
    if targets.is_empty() {
        return;
    }

    let alert = NSAlert::new(mtm);
    alert.setAlertStyle(NSAlertStyle::Warning);

    if targets.len() == 1 {
        let t = &targets[0];
        alert.setMessageText(&NSString::from_str(&format!(
            "Are you sure you want to quit “{}”?",
            t.name
        )));
        alert.setInformativeText(&NSString::from_str(&format!(
            "PID {} — Choose Quit to ask the process to exit cleanly, or Force Quit to terminate it immediately.",
            t.key.pid()
        )));
    } else {
        alert.setMessageText(&NSString::from_str(&format!(
            "Are you sure you want to quit {} processes?",
            targets.len()
        )));
        let list = targets
            .iter()
            .take(8)
            .map(|t| format!("• {} ({})", t.name, t.key.pid()))
            .collect::<Vec<_>>()
            .join("\n");
        alert.setInformativeText(&NSString::from_str(&list));
    }

    alert.addButtonWithTitle(&NSString::from_str("Quit"));
    alert.addButtonWithTitle(&NSString::from_str("Force Quit"));
    alert.addButtonWithTitle(&NSString::from_str("Cancel"));

    let resp = alert.runModal();
    if resp != NSAlertFirstButtonReturn && resp != NSAlertSecondButtonReturn {
        return;
    }
    let force = resp == NSAlertSecondButtonReturn;

    let mut errors = Vec::new();
    for t in targets {
        if let Err(e) = execute_quit(t, force) {
            errors.push(format!("{} ({}): {}", t.name, t.key.pid(), e.message()));
        }
    }
    if !errors.is_empty() {
        let err_alert = NSAlert::new(mtm);
        err_alert.setAlertStyle(NSAlertStyle::Critical);
        err_alert.setMessageText(&NSString::from_str(if force {
            "Could not force quit process."
        } else {
            "Could not quit process."
        }));
        err_alert.setInformativeText(&NSString::from_str(&errors.join("\n")));
        err_alert.runModal();
    }
}

/// Single-gate Quit / Force Quit execution.
/// Always validates `verify_mach_incarnation(target.key)` FIRST — rejecting `Wall`,
/// PID <= 1, self PID, zombies, exited processes, and PID reuse even when a retained
/// `NSRunningApplication` handle is present.
pub fn execute_quit(target: &ActionTarget, force: bool) -> Result<(), SignalError> {
    let verified_pid = verify_mach_incarnation(target.key)?;
    if let Some(ref app) = target.running_app {
        if app.processIdentifier() == verified_pid && !app.isTerminated() {
            let ok = if force {
                app.forceTerminate()
            } else {
                app.terminate()
            };
            if ok {
                return Ok(());
            }
        }
    }
    verified_signal(
        target.key,
        if force { libc::SIGKILL } else { libc::SIGTERM },
    )
}

const SIGNAL_CHOICES: &[(&str, i32)] = &[
    ("Terminate (SIGTERM)", libc::SIGTERM),
    ("Kill (SIGKILL)", libc::SIGKILL),
    ("Interrupt (SIGINT)", libc::SIGINT),
    ("Hangup (SIGHUP)", libc::SIGHUP),
    ("Quit (SIGQUIT)", libc::SIGQUIT),
    ("Stop (SIGSTOP)", libc::SIGSTOP),
    ("Continue (SIGCONT)", libc::SIGCONT),
    ("Abort (SIGABRT)", libc::SIGABRT),
    ("Alarm (SIGALRM)", libc::SIGALRM),
    ("User Defined 1 (SIGUSR1)", libc::SIGUSR1),
    ("User Defined 2 (SIGUSR2)", libc::SIGUSR2),
    ("Information Request (SIGINFO)", libc::SIGINFO),
];

/// Shows macOS Activity Monitor's "Send Signal to Process…" dialog.
pub fn prompt_and_send_signal(mtm: MainThreadMarker, targets: &[ActionTarget]) {
    if targets.is_empty() {
        return;
    }
    let alert = NSAlert::new(mtm);
    alert.setAlertStyle(NSAlertStyle::Informational);
    if targets.len() == 1 {
        alert.setMessageText(&NSString::from_str(&format!(
            "Send Signal to “{}” ({})",
            targets[0].name,
            targets[0].key.pid()
        )));
    } else {
        alert.setMessageText(&NSString::from_str(&format!(
            "Send Signal to {} Processes",
            targets.len()
        )));
    }
    alert.setInformativeText(&NSString::from_str(
        "Select a POSIX signal to send to the selected process(es):",
    ));

    let popup = NSPopUpButton::initWithFrame_pullsDown(
        mtm.alloc(),
        CGRect::new(CGPoint::new(0.0, 0.0), CGSize::new(260.0, 26.0)),
        false,
    );
    for &(label, _) in SIGNAL_CHOICES {
        popup.addItemWithTitle(&NSString::from_str(label));
    }
    alert.setAccessoryView(Some(&popup));
    alert.addButtonWithTitle(&NSString::from_str("Send"));
    alert.addButtonWithTitle(&NSString::from_str("Cancel"));

    if alert.runModal() != NSAlertFirstButtonReturn {
        return;
    }
    let idx = popup.indexOfSelectedItem().max(0) as usize;
    let sig = SIGNAL_CHOICES
        .get(idx)
        .map(|&(_, s)| s)
        .unwrap_or(libc::SIGTERM);

    let mut errors = Vec::new();
    for t in targets {
        if let Err(e) = verified_signal(t.key, sig) {
            errors.push(format!("{} ({}): {}", t.name, t.key.pid(), e.message()));
        }
    }
    if !errors.is_empty() {
        let err_alert = NSAlert::new(mtm);
        err_alert.setAlertStyle(NSAlertStyle::Critical);
        err_alert.setMessageText(&NSString::from_str("Failed to send signal."));
        err_alert.setInformativeText(&NSString::from_str(&errors.join("\n")));
        err_alert.runModal();
    }
}

pub fn reveal_in_finder(exe_path: Option<&str>) {
    let Some(path) = exe_path else { return };
    let url = NSURL::fileURLWithPath(&NSString::from_str(path));
    let arr = NSArray::from_retained_slice(&[url]);
    NSWorkspace::sharedWorkspace().activateFileViewerSelectingURLs(&arr);
}

#[derive(Clone)]
enum DiagnosticViewerMode {
    Sample(ProcKey),
    FootprintVmmap(ProcKey),
    HeapSummary(ProcKey),
    RecentLogs(ProcKey),
    Codesign(String),
    ListeningPorts,
    PowerAssertions,
    NetworkQuality,
    LaunchctlServices,
}

impl DiagnosticViewerMode {
    fn highlight_kind(&self) -> HighlightKind {
        match self {
            Self::Sample(_) => HighlightKind::Sample,
            Self::FootprintVmmap(_) | Self::HeapSummary(_) => HighlightKind::Memory,
            Self::RecentLogs(_) => HighlightKind::UnifiedLogs,
            Self::Codesign(_) => HighlightKind::Codesign,
            Self::ListeningPorts => HighlightKind::ListeningPorts,
            Self::PowerAssertions | Self::NetworkQuality | Self::LaunchctlServices => {
                HighlightKind::PowerAndLaunchd
            }
        }
    }

    fn window_title(&self, name: &str) -> String {
        match self {
            Self::Sample(k) => format!("Sample of {name} ({})", k.pid()),
            Self::FootprintVmmap(k) => format!("Memory Footprint & VM Map — {name} ({})", k.pid()),
            Self::HeapSummary(k) => format!("Heap Allocations — {name} ({})", k.pid()),
            Self::RecentLogs(k) => format!("Unified Logs (Live Tail) — {name} ({})", k.pid()),
            Self::Codesign(_) => format!("Code Signature & Entitlements — {name}"),
            Self::ListeningPorts => "Listening Network Ports".to_string(),
            Self::PowerAssertions => "Power Assertions & Sleep Blockers".to_string(),
            Self::NetworkQuality => "Network Quality & Responsiveness (RPM)".to_string(),
            Self::LaunchctlServices => "LaunchAgents & Background Services".to_string(),
        }
    }

    fn default_filename(&self, name: &str) -> String {
        match self {
            Self::Sample(k) => format!("Sample of {name} ({}).txt", k.pid()),
            Self::FootprintVmmap(k) => format!("Footprint of {name} ({}).txt", k.pid()),
            Self::HeapSummary(k) => format!("Heap of {name} ({}).txt", k.pid()),
            Self::RecentLogs(k) => format!("Logs of {name} ({}).txt", k.pid()),
            Self::Codesign(_) => format!("Codesign of {name}.txt"),
            Self::ListeningPorts => "Listening Ports.txt".to_string(),
            Self::PowerAssertions => "Power Assertions.txt".to_string(),
            Self::NetworkQuality => "Network Quality.txt".to_string(),
            Self::LaunchctlServices => "LaunchAgents.txt".to_string(),
        }
    }

    fn loading_message(&self, name: &str) -> String {
        match self {
            Self::Sample(k) => format!("Sampling {name} (PID {}) for 2 seconds… Please wait.", k.pid()),
            Self::FootprintVmmap(k) => format!(
                "Inspecting memory footprint & VM map for {name} (PID {}) via kernel corpse…",
                k.pid()
            ),
            Self::HeapSummary(k) => format!(
                "Scanning top ObjC / Swift / C++ heap classes for {name} (PID {}) via kernel corpse…",
                k.pid()
            ),
            Self::RecentLogs(k) => format!(
                "Loading last 5m of macOS Unified Logs and attaching live stream for {name} (PID {})…",
                k.pid()
            ),
            Self::Codesign(p) => format!("Inspecting code signature & entitlements for {p}…"),
            Self::ListeningPorts => "Listing listening TCP sockets (lsof -nP -iTCP -sTCP:LISTEN)…".to_string(),
            Self::PowerAssertions => "Reading macOS power assertions & thermal state…".to_string(),
            Self::NetworkQuality => "Running Apple networkQuality throughput & RPM test (~5–10 seconds)…".to_string(),
            Self::LaunchctlServices => "Listing user LaunchAgents & services (launchctl list)…".to_string(),
        }
    }

    fn run_blocking(&self) -> String {
        match self {
            Self::Sample(key) => match verify_sample_target(*key) {
                Ok(pid) => run_sample_command(pid, 2),
                Err(msg) => format!("Cannot sample process (PID {}): {msg}", key.pid()),
            },
            Self::FootprintVmmap(key) => match verify_sample_target(*key) {
                Ok(pid) => run_footprint_vmmap_command(pid),
                Err(msg) => format!("Cannot inspect footprint (PID {}): {msg}", key.pid()),
            },
            Self::HeapSummary(key) => match verify_sample_target(*key) {
                Ok(pid) => run_heap_summary_command(pid),
                Err(msg) => format!("Cannot inspect heap (PID {}): {msg}", key.pid()),
            },
            Self::RecentLogs(key) => run_recent_logs_command(key.pid()),
            Self::Codesign(path) => run_codesign_entitlements_command(path),
            Self::ListeningPorts => run_listening_ports_command(),
            Self::PowerAssertions => run_power_assertions_command(),
            Self::NetworkQuality => run_network_quality_command(),
            Self::LaunchctlServices => run_launchctl_services_command(),
        }
    }
}

pub struct SampleViewerHandlerIvars {
    mode: DiagnosticViewerMode,
    name: String,
    latest_gen: Arc<AtomicU64>,
    alive: Arc<AtomicBool>,
    paused: Cell<bool>,
    live_stream: Arc<Mutex<Option<LogStreamHandle>>>,
    scroll_view: RefCell<Option<Retained<NSScrollView>>>,
    text_view: RefCell<Option<Retained<NSTextView>>>,
    pause_btn: RefCell<Option<Retained<NSButton>>>,
    status_lbl: RefCell<Option<Retained<NSTextField>>>,
}

define_class!(
    #[unsafe(super(NSObject))]
    #[thread_kind = MainThreadOnly]
    #[ivars = SampleViewerHandlerIvars]
    pub struct SampleViewerHandler;

    unsafe impl NSObjectProtocol for SampleViewerHandler {}

    unsafe impl NSWindowDelegate for SampleViewerHandler {
        #[unsafe(method(windowWillClose:))]
        fn window_will_close(&self, _note: &NSNotification) {
            self.stop_live_stream();
        }
    }

    impl SampleViewerHandler {
        #[unsafe(method(copySample:))]
        fn copy_sample(&self, _sender: Option<&objc2::runtime::AnyObject>) {
            let tv_opt = self.ivars().text_view.borrow().clone();
            if let Some(tv) = tv_opt {
                copy_string_to_pasteboard(&tv.string().to_string());
            }
        }

        #[unsafe(method(saveSample:))]
        fn save_sample(&self, _sender: Option<&objc2::runtime::AnyObject>) {
            let mtm = MainThreadMarker::from(self);
            let tv_opt = self.ivars().text_view.borrow().clone();
            let Some(tv) = tv_opt else { return };
            let text = tv.string().to_string();
            let sp = NSSavePanel::savePanel(mtm);
            let fname = self.ivars().mode.default_filename(&self.ivars().name);
            sp.setNameFieldStringValue(&NSString::from_str(&fname));
            if sp.runModal() == NSModalResponseOK {
                if let Some(url) = sp.URL() {
                    if let Some(path) = url.path() {
                        let _ = std::fs::write(path.to_string(), text);
                    }
                }
            }
        }

        #[unsafe(method(refreshSample:))]
        fn refresh_sample(&self, _sender: Option<&objc2::runtime::AnyObject>) {
            let tv_opt = self.ivars().text_view.borrow().clone();
            let Some(tv) = tv_opt else { return };
            let mode = self.ivars().mode.clone();
            let generation = self.ivars().latest_gen.fetch_add(1, Ordering::AcqRel) + 1;
            set_styled_document(&tv, mode.highlight_kind(), &mode.loading_message(&self.ivars().name));
            spawn_diagnostic_into_textview(tv, mode, generation, Arc::clone(&self.ivars().latest_gen));
        }

        #[unsafe(method(toggleTailPause:))]
        fn toggle_tail_pause(&self, _sender: Option<&objc2::runtime::AnyObject>) {
            let DiagnosticViewerMode::RecentLogs(key) = self.ivars().mode else {
                return;
            };
            let now_paused = !self.ivars().paused.get();
            self.ivars().paused.set(now_paused);
            if now_paused {
                self.ivars().latest_gen.fetch_add(1, Ordering::AcqRel);
                if let Ok(mut guard) = self.ivars().live_stream.lock() {
                    if let Some(h) = guard.take() {
                        h.stop();
                    }
                }
                if let Some(ref b) = *self.ivars().pause_btn.borrow() {
                    b.setTitle(&NSString::from_str("Resume Tail"));
                }
                if let Some(ref l) = *self.ivars().status_lbl.borrow() {
                    l.setStringValue(&NSString::from_str("Paused"));
                    l.setTextColor(Some(&NSColor::secondaryLabelColor()));
                }
            } else {
                let Some(tv) = self.ivars().text_view.borrow().clone() else {
                    return;
                };
                let Some(sv) = self.ivars().scroll_view.borrow().clone() else {
                    return;
                };
                let generation = self.ivars().latest_gen.fetch_add(1, Ordering::AcqRel) + 1;
                if let Some(ref b) = *self.ivars().pause_btn.borrow() {
                    b.setTitle(&NSString::from_str("Pause Tail"));
                }
                if let Some(ref l) = *self.ivars().status_lbl.borrow() {
                    l.setStringValue(&NSString::from_str("● Live"));
                    l.setTextColor(Some(&NSColor::systemGreenColor()));
                }
                append_text_smart_scroll(
                    &tv,
                    &sv,
                    "\n--- Resumed live tail ---\n",
                );
                start_live_log_stream_only(
                    key.pid(),
                    tv,
                    sv,
                    generation,
                    Arc::clone(&self.ivars().latest_gen),
                    Arc::clone(&self.ivars().alive),
                    Arc::clone(&self.ivars().live_stream),
                );
            }
        }

        #[unsafe(method(clearLogs:))]
        fn clear_logs(&self, _sender: Option<&objc2::runtime::AnyObject>) {
            if let Some(ref tv) = *self.ivars().text_view.borrow() {
                tv.setString(&NSString::from_str(""));
            }
        }
    }
);

impl SampleViewerHandler {
    #[allow(clippy::too_many_arguments)]
    fn new(
        mtm: MainThreadMarker,
        mode: DiagnosticViewerMode,
        name: String,
        latest_gen: Arc<AtomicU64>,
        alive: Arc<AtomicBool>,
        live_stream: Arc<Mutex<Option<LogStreamHandle>>>,
        sv: Retained<NSScrollView>,
        tv: Retained<NSTextView>,
        pause_btn: Option<Retained<NSButton>>,
        status_lbl: Option<Retained<NSTextField>>,
    ) -> Retained<Self> {
        let this = mtm.alloc::<Self>().set_ivars(SampleViewerHandlerIvars {
            mode,
            name,
            latest_gen,
            alive,
            paused: Cell::new(false),
            live_stream,
            scroll_view: RefCell::new(Some(sv)),
            text_view: RefCell::new(Some(tv)),
            pause_btn: RefCell::new(pause_btn),
            status_lbl: RefCell::new(status_lbl),
        });
        unsafe { msg_send![super(this), init] }
    }

    pub(crate) fn stop_live_stream(&self) {
        self.ivars().alive.store(false, Ordering::Release);
        self.ivars().latest_gen.fetch_add(1, Ordering::AcqRel);
        if let Ok(mut guard) = self.ivars().live_stream.lock() {
            if let Some(h) = guard.take() {
                h.stop();
            }
        }
    }
}

const MAX_LOG_UTF16_CHARS: usize = 1_500_000;
const TRIM_LOG_UTF16_CHARS: usize = 300_000;

fn append_text_smart_scroll(tv: &NSTextView, sv: &NSScrollView, chunk: &str) {
    if chunk.is_empty() {
        return;
    }
    let vis = sv.documentVisibleRect();
    let doc_b = tv.bounds();
    let at_bottom =
        doc_b.size.height <= vis.size.height + 28.0 || (vis.origin.y + vis.size.height) >= doc_b.size.height - 28.0;

    let cur_len = tv.string().length();
    if cur_len > MAX_LOG_UTF16_CHARS {
        let trim_len = TRIM_LOG_UTF16_CHARS.min(cur_len);
        tv.replaceCharactersInRange_withString(
            NSRange::new(0, trim_len),
            &NSString::from_str("… (older log lines trimmed) …\n"),
        );
    }
    append_styled_chunk(tv, HighlightKind::UnifiedLogs, chunk);
    if at_bottom {
        let new_len = tv.string().length();
        tv.scrollRangeToVisible(NSRange::new(new_len, 0));
    }
}

fn dispatch_log_chunk_to_main(
    tv_raw: usize,
    sv_raw: usize,
    generation: u64,
    latest_gen: Arc<AtomicU64>,
    alive: Arc<AtomicBool>,
    replace_all: bool,
    chunk: String,
) {
    struct LogChunk {
        tv_raw: usize,
        sv_raw: usize,
        generation: u64,
        latest_gen: Arc<AtomicU64>,
        alive: Arc<AtomicBool>,
        replace_all: bool,
        chunk: String,
    }
    extern "C" fn apply_log_chunk(ctx: *mut std::ffi::c_void) {
        objc2::rc::autoreleasepool(|_| {
            let msg = unsafe { Box::from_raw(ctx as *mut LogChunk) };
            let tv: Retained<NSTextView> =
                unsafe { Retained::from_raw(msg.tv_raw as *mut NSTextView).unwrap() };
            let sv: Retained<NSScrollView> =
                unsafe { Retained::from_raw(msg.sv_raw as *mut NSScrollView).unwrap() };
            if !msg.alive.load(Ordering::Acquire)
                || msg.generation != msg.latest_gen.load(Ordering::Acquire)
            {
                return;
            }
            if msg.replace_all {
                set_styled_document(&tv, HighlightKind::UnifiedLogs, &msg.chunk);
                let new_len = tv.string().length();
                tv.scrollRangeToVisible(NSRange::new(new_len, 0));
            } else {
                append_text_smart_scroll(&tv, &sv, &msg.chunk);
            }
        });
    }
    unsafe extern "C" {
        static _dispatch_main_q: std::ffi::c_void;
        fn dispatch_async_f(
            queue: *const std::ffi::c_void,
            context: *mut std::ffi::c_void,
            work: extern "C" fn(*mut std::ffi::c_void),
        );
    }
    let boxed = Box::new(LogChunk {
        tv_raw,
        sv_raw,
        generation,
        latest_gen,
        alive,
        replace_all,
        chunk,
    });
    unsafe {
        dispatch_async_f(
            &_dispatch_main_q as *const std::ffi::c_void,
            Box::into_raw(boxed).cast(),
            apply_log_chunk,
        );
    }
}

fn start_live_log_stream_only(
    pid: i32,
    text_view: Retained<NSTextView>,
    scroll_view: Retained<NSScrollView>,
    generation: u64,
    latest_gen: Arc<AtomicU64>,
    alive: Arc<AtomicBool>,
    live_stream: Arc<Mutex<Option<LogStreamHandle>>>,
) {
    let tv_ptr = Retained::as_ptr(&text_view) as usize;
    let sv_ptr = Retained::as_ptr(&scroll_view) as usize;
    let cb_gen = Arc::clone(&latest_gen);
    let cb_alive = Arc::clone(&alive);
    // Keep one retained ref for the closure; drop when stream stops.
    struct SendPtrs {
        tv: usize,
        sv: usize,
    }
    let _keep_alive_tv = Retained::into_raw(text_view) as usize;
    let _keep_alive_sv = Retained::into_raw(scroll_view) as usize;
    impl Drop for SendPtrs {
        fn drop(&mut self) {
            struct ReleaseCtx {
                tv: usize,
                sv: usize,
            }
            extern "C" fn release_on_main(ctx: *mut std::ffi::c_void) {
                objc2::rc::autoreleasepool(|_| {
                    let r = unsafe { Box::from_raw(ctx as *mut ReleaseCtx) };
                    let _: Option<Retained<NSTextView>> =
                        unsafe { Retained::from_raw(r.tv as *mut NSTextView) };
                    let _: Option<Retained<NSScrollView>> =
                        unsafe { Retained::from_raw(r.sv as *mut NSScrollView) };
                });
            }
            unsafe extern "C" {
                static _dispatch_main_q: std::ffi::c_void;
                fn dispatch_async_f(
                    queue: *const std::ffi::c_void,
                    context: *mut std::ffi::c_void,
                    work: extern "C" fn(*mut std::ffi::c_void),
                );
            }
            let b = Box::new(ReleaseCtx {
                tv: self.tv,
                sv: self.sv,
            });
            unsafe {
                dispatch_async_f(
                    &_dispatch_main_q as *const std::ffi::c_void,
                    Box::into_raw(b).cast(),
                    release_on_main,
                );
            }
        }
    }
    let holder = SendPtrs {
        tv: _keep_alive_tv,
        sv: _keep_alive_sv,
    };

    let started = LogStreamHandle::start(pid, move |chunk| {
        let _ = &holder;
        if !cb_alive.load(Ordering::Acquire) || generation != cb_gen.load(Ordering::Acquire) {
            return;
        }
        let tv_ref: &NSTextView = unsafe { &*(tv_ptr as *const NSTextView) };
        let sv_ref: &NSScrollView = unsafe { &*(sv_ptr as *const NSScrollView) };
        let tv_owned = Retained::into_raw(tv_ref.retain()) as usize;
        let sv_owned = Retained::into_raw(sv_ref.retain()) as usize;
        dispatch_log_chunk_to_main(
            tv_owned,
            sv_owned,
            generation,
            Arc::clone(&cb_gen),
            Arc::clone(&cb_alive),
            false,
            chunk,
        );
    });

    if let Ok(handle) = started {
        if let Ok(mut guard) = live_stream.lock() {
            if let Some(old) = guard.replace(handle) {
                old.stop();
            }
        }
    }
}

fn spawn_backfill_and_live_tail(
    pid: i32,
    text_view: Retained<NSTextView>,
    scroll_view: Retained<NSScrollView>,
    generation: u64,
    latest_gen: Arc<AtomicU64>,
    alive: Arc<AtomicBool>,
    live_stream: Arc<Mutex<Option<LogStreamHandle>>>,
) {
    let tv_raw = Retained::into_raw(text_view.clone()) as usize;
    let sv_raw = Retained::into_raw(scroll_view.clone()) as usize;
    let bf_gen = Arc::clone(&latest_gen);
    let bf_alive = Arc::clone(&alive);
    let bf_stream = Arc::clone(&live_stream);

    // Run 5-minute backfill on background thread, then attach live `log stream` on main thread.
    let tv_raw_stream = Retained::into_raw(text_view) as usize;
    let sv_raw_stream = Retained::into_raw(scroll_view) as usize;
    std::thread::spawn(move || {
        let recent = run_recent_logs_command(pid);
        let initial = format!(
            "{}\n\n--- Live tail attached (/usr/bin/log stream --process {pid} --level info) ---\n",
            recent.trim_end()
        );
        dispatch_log_chunk_to_main(
            tv_raw,
            sv_raw,
            generation,
            Arc::clone(&bf_gen),
            Arc::clone(&bf_alive),
            true,
            initial,
        );

        struct StartStreamCtx {
            pid: i32,
            tv_raw: usize,
            sv_raw: usize,
            generation: u64,
            latest_gen: Arc<AtomicU64>,
            alive: Arc<AtomicBool>,
            live_stream: Arc<Mutex<Option<LogStreamHandle>>>,
        }
        extern "C" fn start_stream_on_main(ctx: *mut std::ffi::c_void) {
            objc2::rc::autoreleasepool(|_| {
                let s = unsafe { Box::from_raw(ctx as *mut StartStreamCtx) };
                let tv: Retained<NSTextView> =
                    unsafe { Retained::from_raw(s.tv_raw as *mut NSTextView).unwrap() };
                let sv: Retained<NSScrollView> =
                    unsafe { Retained::from_raw(s.sv_raw as *mut NSScrollView).unwrap() };
                if !s.alive.load(Ordering::Acquire)
                    || s.generation != s.latest_gen.load(Ordering::Acquire)
                {
                    return;
                }
                start_live_log_stream_only(
                    s.pid,
                    tv,
                    sv,
                    s.generation,
                    s.latest_gen,
                    s.alive,
                    s.live_stream,
                );
            });
        }
        unsafe extern "C" {
            static _dispatch_main_q: std::ffi::c_void;
            fn dispatch_async_f(
                queue: *const std::ffi::c_void,
                context: *mut std::ffi::c_void,
                work: extern "C" fn(*mut std::ffi::c_void),
            );
        }
        let ctx = Box::new(StartStreamCtx {
            pid,
            tv_raw: tv_raw_stream,
            sv_raw: sv_raw_stream,
            generation,
            latest_gen: bf_gen,
            alive: bf_alive,
            live_stream: bf_stream,
        });
        unsafe {
            dispatch_async_f(
                &_dispatch_main_q as *const std::ffi::c_void,
                Box::into_raw(ctx).cast(),
                start_stream_on_main,
            );
        }
    });
}

fn verify_sample_target(key: ProcKey) -> Result<i32, &'static str> {
    match key {
        ProcKey::Mach { .. } => verify_mach_incarnation(key).map_err(|e| e.message()),
        ProcKey::Wall {
            pid,
            start_sec,
            start_usec,
        } => {
            if pid <= 0 {
                return Err("Invalid PID.");
            }
            let kinfo = crate::tcb::ffi_guard::query_kinfo_pid(pid)
                .map_err(|_| "Process has already exited.")?;
            if kinfo.start_sec() != start_sec || kinfo.start_usec() != start_usec {
                return Err("Process exited or PID was reused.");
            }
            Ok(pid)
        }
    }
}

fn spawn_diagnostic_into_textview(
    text_view: Retained<NSTextView>,
    mode: DiagnosticViewerMode,
    generation: u64,
    latest_gen: Arc<AtomicU64>,
) {
    let tv_raw = Retained::into_raw(text_view) as usize;
    let kind = mode.highlight_kind();
    std::thread::spawn(move || {
        let output = mode.run_blocking();
        struct SampleDone {
            tv_raw: usize,
            kind: HighlightKind,
            generation: u64,
            latest_gen: Arc<AtomicU64>,
            text: String,
        }
        extern "C" fn apply_sample(ctx: *mut std::ffi::c_void) {
            objc2::rc::autoreleasepool(|_| {
                let done = unsafe { Box::from_raw(ctx as *mut SampleDone) };
                let tv: Retained<NSTextView> =
                    unsafe { Retained::from_raw(done.tv_raw as *mut NSTextView).unwrap() };
                if done.generation == done.latest_gen.load(Ordering::Acquire) {
                    set_styled_document(&tv, done.kind, &done.text);
                }
            });
        }
        unsafe extern "C" {
            static _dispatch_main_q: std::ffi::c_void;
            fn dispatch_async_f(
                queue: *const std::ffi::c_void,
                context: *mut std::ffi::c_void,
                work: extern "C" fn(*mut std::ffi::c_void),
            );
        }
        let boxed = Box::new(SampleDone {
            tv_raw,
            kind,
            generation,
            latest_gen,
            text: output,
        });
        unsafe {
            dispatch_async_f(
                &_dispatch_main_q as *const std::ffi::c_void,
                Box::into_raw(boxed).cast(),
                apply_sample,
            );
        }
    });
}

struct SampleViewerRootIvars {
    scroll: RefCell<Option<Retained<NSScrollView>>>,
    text_view: RefCell<Option<Retained<NSTextView>>>,
    refresh_btn: RefCell<Option<Retained<NSButton>>>,
    clear_btn: RefCell<Option<Retained<NSButton>>>,
    status_lbl: RefCell<Option<Retained<NSTextField>>>,
    copy_btn: RefCell<Option<Retained<NSButton>>>,
    save_btn: RefCell<Option<Retained<NSButton>>>,
}

define_class!(
    #[unsafe(super(NSView))]
    #[thread_kind = MainThreadOnly]
    #[ivars = SampleViewerRootIvars]
    struct SampleViewerRootView;

    impl SampleViewerRootView {
        #[unsafe(method(layout))]
        fn layout_view(&self) {
            let _: () = unsafe { msg_send![super(self), layout] };
            self.apply_layout();
        }

        #[unsafe(method(resizeSubviewsWithOldSize:))]
        fn resize_subviews(&self, _old: NSSize) {
            self.apply_layout();
        }
    }
);

impl SampleViewerRootView {
    fn new(mtm: MainThreadMarker, frame: NSRect) -> Retained<Self> {
        let this = mtm.alloc::<Self>().set_ivars(SampleViewerRootIvars {
            scroll: RefCell::new(None),
            text_view: RefCell::new(None),
            refresh_btn: RefCell::new(None),
            clear_btn: RefCell::new(None),
            status_lbl: RefCell::new(None),
            copy_btn: RefCell::new(None),
            save_btn: RefCell::new(None),
        });
        let v: Retained<Self> = unsafe { msg_send![super(this), initWithFrame: frame] };
        v.setAutoresizesSubviews(false);
        v
    }

    fn apply_layout(&self) {
        let b = self.bounds();
        let w = b.size.width;
        let h = b.size.height;
        let footer_h = 44.0;
        if let Some(ref s) = *self.ivars().scroll.borrow() {
            s.setFrame(CGRect::new(
                CGPoint::new(0.0, footer_h),
                CGSize::new(w.max(120.0), (h - footer_h).max(80.0)),
            ));
            let cw = s.contentSize().width.max(120.0);
            if let Some(ref tv) = *self.ivars().text_view.borrow() {
                let mut tf = tv.frame();
                if (tf.size.width - cw).abs() > 0.5 {
                    tf.size.width = cw;
                    tv.setFrame(tf);
                }
            }
        }
        let has_clear = self.ivars().clear_btn.borrow().is_some();
        let left_btn_w = if has_clear { 100.0 } else { 88.0 };
        if let Some(ref rb) = *self.ivars().refresh_btn.borrow() {
            rb.setFrame(CGRect::new(CGPoint::new(12.0, 8.0), CGSize::new(left_btn_w, 28.0)));
        }
        let min_copy_x = if has_clear { 260.0 } else { 112.0 };
        let copy_x = (w - 196.0).max(min_copy_x);
        if let Some(ref cl) = *self.ivars().clear_btn.borrow() {
            cl.setFrame(CGRect::new(CGPoint::new(118.0, 8.0), CGSize::new(60.0, 28.0)));
        }
        if let Some(ref st) = *self.ivars().status_lbl.borrow() {
            let sx = 186.0;
            let sw = (copy_x - sx - 8.0).max(40.0);
            st.setFrame(CGRect::new(CGPoint::new(sx, 14.0), CGSize::new(sw, 16.0)));
        }
        if let Some(ref cb) = *self.ivars().copy_btn.borrow() {
            cb.setFrame(CGRect::new(
                CGPoint::new(copy_x, 8.0),
                CGSize::new(84.0, 28.0),
            ));
        }
        if let Some(ref sb) = *self.ivars().save_btn.borrow() {
            sb.setFrame(CGRect::new(
                CGPoint::new((w - 104.0).max(copy_x + 92.0), 8.0),
                CGSize::new(92.0, 28.0),
            ));
        }
    }
}

pub struct SampleViewerWindow {
    pub panel: Retained<NSPanel>,
    handler: Retained<SampleViewerHandler>,
}

impl Drop for SampleViewerWindow {
    fn drop(&mut self) {
        self.handler.stop_live_stream();
        self.panel.setDelegate(None);
    }
}

/// Opens a scrollable monospaced Sample Viewer panel keyed by `ProcKey` + request generation.
pub fn open_sample_viewer(mtm: MainThreadMarker, key: ProcKey, name: &str) -> SampleViewerWindow {
    open_diagnostic_viewer(mtm, DiagnosticViewerMode::Sample(key), name)
}

/// Opens a zero-root Memory Footprint & VM Map viewer (`footprint` + `vmmap --forkCorpse`).
pub fn open_footprint_viewer(mtm: MainThreadMarker, key: ProcKey, name: &str) -> SampleViewerWindow {
    open_diagnostic_viewer(mtm, DiagnosticViewerMode::FootprintVmmap(key), name)
}

/// Opens a zero-root Heap Allocations viewer (`heap -s -forkCorpse`).
pub fn open_heap_viewer(mtm: MainThreadMarker, key: ProcKey, name: &str) -> SampleViewerWindow {
    open_diagnostic_viewer(mtm, DiagnosticViewerMode::HeapSummary(key), name)
}

/// Opens a zero-root Unified Logs viewer for the last 5 minutes of the target PID.
pub fn open_recent_logs_viewer(mtm: MainThreadMarker, key: ProcKey, name: &str) -> SampleViewerWindow {
    open_diagnostic_viewer(mtm, DiagnosticViewerMode::RecentLogs(key), name)
}

/// Opens a zero-root Code Signature & Entitlements viewer (`codesign -dvvv --entitlements -`).
pub fn open_codesign_viewer(mtm: MainThreadMarker, exe_path: &str, name: &str) -> SampleViewerWindow {
    open_diagnostic_viewer(mtm, DiagnosticViewerMode::Codesign(exe_path.to_string()), name)
}

/// Opens an instant zero-root Listening Network Ports viewer (`lsof -nP -iTCP -sTCP:LISTEN`).
pub fn open_listening_ports_viewer(mtm: MainThreadMarker) -> SampleViewerWindow {
    open_diagnostic_viewer(mtm, DiagnosticViewerMode::ListeningPorts, "System")
}

/// Opens an instant zero-root Power Assertions & Sleep Blockers viewer (`pmset -g assertions/therm/batt`).
pub fn open_power_assertions_viewer(mtm: MainThreadMarker) -> SampleViewerWindow {
    open_diagnostic_viewer(mtm, DiagnosticViewerMode::PowerAssertions, "System")
}

/// Opens an Apple Network Quality & Responsiveness (RPM) viewer (`networkQuality -v`).
pub fn open_network_quality_viewer(mtm: MainThreadMarker) -> SampleViewerWindow {
    open_diagnostic_viewer(mtm, DiagnosticViewerMode::NetworkQuality, "System")
}

/// Opens a sorted LaunchAgents & Background Services viewer (`launchctl list`).
pub fn open_launchctl_viewer(mtm: MainThreadMarker) -> SampleViewerWindow {
    open_diagnostic_viewer(mtm, DiagnosticViewerMode::LaunchctlServices, "System")
}

/// Records a `.trace` using the chosen Xcode Instruments template via `/usr/bin/xctrace`
/// and opens it directly in Instruments.
pub fn record_instruments_for_target(
    mtm: MainThreadMarker,
    key: ProcKey,
    name: &str,
    template: InstrumentsTemplate,
) {
    let safe_name = sanitize_filename_component(name);
    let ts = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let out_path = std::path::PathBuf::from(format!(
        "/private/tmp/Activity-{safe_name}-{}-{}-{ts}.trace",
        template.file_slug(),
        key.pid()
    ));

    let alert = NSAlert::new(mtm);
    alert.setMessageText(&NSString::from_str(&format!(
        "Record {} ({}) for “{name}”?",
        template.template_name(),
        template.duration_flag()
    )));
    alert.setInformativeText(&NSString::from_str(&format!(
        "Runs /usr/bin/xctrace ({}) for {}, saves {}, and opens it in Instruments.",
        template.template_name(),
        template.duration_flag(),
        out_path.display()
    )));
    alert.addButtonWithTitle(&NSString::from_str("Record"));
    alert.addButtonWithTitle(&NSString::from_str("Cancel"));
    if alert.runModal() != NSAlertFirstButtonReturn {
        return;
    }

    let proc_name = name.to_string();
    let tpl_name = template.template_name();
    std::thread::spawn(move || {
        let res = match verify_sample_target(key) {
            Ok(pid) => run_xctrace_profile_command(pid, template, &out_path).map(|()| out_path),
            Err(msg) => Err(msg.to_string()),
        };
        dispatch_diagnostic_open_or_reveal(
            format!("Instruments {tpl_name} Failed ({proc_name})"),
            res,
        );
    });
}

fn dispatch_diagnostic_open_or_reveal(
    error_title: String,
    result: Result<std::path::PathBuf, String>,
) {
    struct OpenResult {
        error_title: String,
        result: Result<std::path::PathBuf, String>,
    }
    extern "C" fn on_open_done(ctx: *mut std::ffi::c_void) {
        objc2::rc::autoreleasepool(|_| {
            let done = unsafe { Box::from_raw(ctx as *mut OpenResult) };
            match done.result {
                Ok(path) => {
                    if path.exists() {
                        if let Some(s) = path.to_str() {
                            let url = NSURL::fileURLWithPath(&NSString::from_str(s));
                            if !NSWorkspace::sharedWorkspace().openURL(&url) {
                                reveal_in_finder(Some(s));
                            }
                        }
                    }
                }
                Err(msg) => {
                    if let Some(mtm) = MainThreadMarker::new() {
                        let err_alert = NSAlert::new(mtm);
                        err_alert.setAlertStyle(NSAlertStyle::Critical);
                        err_alert.setMessageText(&NSString::from_str(&done.error_title));
                        let clean_msg = strip_ansi_escapes(&msg);
                        err_alert.setInformativeText(&NSString::from_str(&clean_msg));
                        err_alert.runModal();
                    }
                }
            }
        });
    }
    unsafe extern "C" {
        static _dispatch_main_q: std::ffi::c_void;
        fn dispatch_async_f(
            queue: *const std::ffi::c_void,
            context: *mut std::ffi::c_void,
            work: extern "C" fn(*mut std::ffi::c_void),
        );
    }
    let boxed = Box::new(OpenResult {
        error_title,
        result,
    });
    unsafe {
        dispatch_async_f(
            &_dispatch_main_q as *const std::ffi::c_void,
            Box::into_raw(boxed).cast(),
            on_open_done,
        );
    }
}

fn open_diagnostic_viewer(
    mtm: MainThreadMarker,
    mode: DiagnosticViewerMode,
    name: &str,
) -> SampleViewerWindow {
    let w = 780.0;
    let h = 540.0;
    let rect = CGRect::new(CGPoint::new(180.0, 140.0), CGSize::new(w, h));
    let style = NSWindowStyleMask::Titled
        | NSWindowStyleMask::Closable
        | NSWindowStyleMask::Resizable
        | NSWindowStyleMask::Miniaturizable;
    let panel = NSPanel::initWithContentRect_styleMask_backing_defer(
        mtm.alloc(),
        rect,
        style,
        NSBackingStoreType::Buffered,
        false,
    );
    panel.setTitle(&NSString::from_str(&mode.window_title(name)));
    let is_live_logs = matches!(mode, DiagnosticViewerMode::RecentLogs(_));
    panel.setContentMinSize(CGSize::new(if is_live_logs { 460.0 } else { 360.0 }, 240.0));
    unsafe { panel.setReleasedWhenClosed(false) };

    let root = SampleViewerRootView::new(mtm, CGRect::new(CGPoint::ZERO, rect.size));

    let footer_h = 44.0;
    let scroll = NSScrollView::initWithFrame(
        mtm.alloc(),
        CGRect::new(CGPoint::new(0.0, footer_h), CGSize::new(w, h - footer_h)),
    );
    scroll.setHasVerticalScroller(true);
    scroll.setHasHorizontalScroller(true);

    let text_view = NSTextView::initWithFrame(
        mtm.alloc(),
        CGRect::new(CGPoint::ZERO, CGSize::new(w, h - footer_h)),
    );
    text_view.setEditable(false);
    text_view.setSelectable(true);
    text_view.setUsesFindBar(true);
    style_viewer_canvas(&scroll, &text_view);
    set_styled_document(&text_view, mode.highlight_kind(), &mode.loading_message(name));
    scroll.setDocumentView(Some(&text_view));
    root.addSubview(&scroll);

    let latest_gen = Arc::new(AtomicU64::new(1));
    let alive = Arc::new(AtomicBool::new(true));
    let live_stream: Arc<Mutex<Option<LogStreamHandle>>> = Arc::new(Mutex::new(None));

    let status_lbl = if is_live_logs {
        let l = NSTextField::labelWithString(&NSString::from_str("● Live"), mtm);
        l.setFont(Some(&NSFont::systemFontOfSize_weight(11.0, unsafe {
            NSFontWeightSemibold
        })));
        l.setTextColor(Some(&NSColor::systemGreenColor()));
        l.setAlignment(NSTextAlignment::Left);
        l.setUsesSingleLineMode(true);
        l.setLineBreakMode(NSLineBreakMode::ByTruncatingTail);
        l.setFocusRingType(NSFocusRingType::None);
        root.addSubview(&l);
        Some(l)
    } else {
        None
    };

    let handler = SampleViewerHandler::new(
        mtm,
        mode.clone(),
        name.to_string(),
        Arc::clone(&latest_gen),
        Arc::clone(&alive),
        Arc::clone(&live_stream),
        scroll.clone(),
        text_view.clone(),
        None,
        status_lbl.clone(),
    );
    let h_obj: &objc2::runtime::AnyObject = handler.as_ref();

    let mk_btn = |title: &str, act: objc2::runtime::Sel| {
        let b = unsafe {
            NSButton::buttonWithTitle_target_action(
                &NSString::from_str(title),
                Some(h_obj),
                Some(act),
                mtm,
            )
        };
        b.setBezelStyle(NSBezelStyle::Push);
        root.addSubview(&b);
        b
    };
    let left_btn = if is_live_logs {
        let b = mk_btn("Pause Tail", sel!(toggleTailPause:));
        *handler.ivars().pause_btn.borrow_mut() = Some(b.clone());
        b
    } else {
        mk_btn("Refresh", sel!(refreshSample:))
    };
    let clear_btn = if is_live_logs {
        Some(mk_btn("Clear", sel!(clearLogs:)))
    } else {
        None
    };
    let copy_btn = mk_btn("Copy", sel!(copySample:));
    let save_btn = mk_btn("Save…", sel!(saveSample:));

    *root.ivars().scroll.borrow_mut() = Some(scroll.clone());
    *root.ivars().text_view.borrow_mut() = Some(text_view.clone());
    *root.ivars().refresh_btn.borrow_mut() = Some(left_btn);
    *root.ivars().clear_btn.borrow_mut() = clear_btn;
    *root.ivars().status_lbl.borrow_mut() = status_lbl;
    *root.ivars().copy_btn.borrow_mut() = Some(copy_btn);
    *root.ivars().save_btn.borrow_mut() = Some(save_btn);
    root.apply_layout();

    panel.setContentView(Some(&root));
    panel.setDelegate(Some(ProtocolObject::from_ref(&*handler)));
    panel.makeKeyAndOrderFront(None);

    if let DiagnosticViewerMode::RecentLogs(key) = mode {
        spawn_backfill_and_live_tail(
            key.pid(),
            text_view,
            scroll,
            1,
            latest_gen,
            alive,
            live_stream,
        );
    } else {
        spawn_diagnostic_into_textview(text_view, mode, 1, latest_gen);
    }
    SampleViewerWindow { panel, handler }
}

/// Captures an Xcode-compatible `.memgraph` snapshot using `/usr/bin/leaks --forkCorpse`
/// on a background thread and reveals the saved file in Finder (or shows an error alert).
pub fn capture_memgraph_for_target(mtm: MainThreadMarker, key: ProcKey, name: &str) {
    let safe_name = sanitize_filename_component(name);
    let ts = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let out_path = std::path::PathBuf::from(format!(
        "/private/tmp/Activity-{safe_name}-{}-{ts}.memgraph",
        key.pid()
    ));

    let alert = NSAlert::new(mtm);
    alert.setMessageText(&NSString::from_str(&format!(
        "Capture Memory Graph for “{name}”?"
    )));
    alert.setInformativeText(&NSString::from_str(&format!(
        "Uses a kernel corpse fork (zero process pause) to save an Xcode Memory Graph to {} and reveal it in Finder.",
        out_path.display()
    )));
    alert.addButtonWithTitle(&NSString::from_str("Capture"));
    alert.addButtonWithTitle(&NSString::from_str("Cancel"));
    if alert.runModal() != NSAlertFirstButtonReturn {
        return;
    }

    let proc_name = name.to_string();
    std::thread::spawn(move || {
        let res = match verify_sample_target(key) {
            Ok(pid) => run_memgraph_capture_command(pid, &out_path).map(|_| out_path),
            Err(msg) => Err(msg.to_string()),
        };
        dispatch_diagnostic_completion(
            format!("Memory Graph Failed ({proc_name})"),
            res.map(Some),
        );
    });
}

fn dispatch_diagnostic_completion(
    error_title: String,
    result: Result<Option<std::path::PathBuf>, String>,
) {
    struct DiagResult {
        error_title: String,
        result: Result<Option<std::path::PathBuf>, String>,
    }
    extern "C" fn on_diag_done(ctx: *mut std::ffi::c_void) {
        objc2::rc::autoreleasepool(|_| {
            let done = unsafe { Box::from_raw(ctx as *mut DiagResult) };
            match done.result {
                Ok(Some(path)) => {
                    if path.exists() {
                        reveal_in_finder(path.to_str());
                    }
                }
                Ok(None) => {}
                Err(msg) => {
                    if let Some(mtm) = MainThreadMarker::new() {
                        let err_alert = NSAlert::new(mtm);
                        err_alert.setAlertStyle(NSAlertStyle::Critical);
                        err_alert.setMessageText(&NSString::from_str(&done.error_title));
                        let clean_msg = strip_ansi_escapes(&msg);
                        err_alert.setInformativeText(&NSString::from_str(&clean_msg));
                        err_alert.runModal();
                    }
                }
            }
        });
    }
    unsafe extern "C" {
        static _dispatch_main_q: std::ffi::c_void;
        fn dispatch_async_f(
            queue: *const std::ffi::c_void,
            context: *mut std::ffi::c_void,
            work: extern "C" fn(*mut std::ffi::c_void),
        );
    }
    let boxed = Box::new(DiagResult {
        error_title,
        result,
    });
    unsafe {
        dispatch_async_f(
            &_dispatch_main_q as *const std::ffi::c_void,
            Box::into_raw(boxed).cast(),
            on_diag_done,
        );
    }
}

/// Spawns a child command and reaps it on a lightweight background thread so dropped
/// `Child` handles never leak zombie processes.
fn spawn_and_reap(mut cmd: Command) -> std::io::Result<()> {
    let mut child = cmd.spawn()?;
    let _ = std::thread::Builder::new()
        .name("child-reaper".into())
        .spawn(move || {
            let _ = child.wait();
        });
    Ok(())
}

/// Builds structured `osascript` argv for elevated relaunch without nested shell/AppleScript
/// string escaping. Passes `exe` as `item 1 of argv` and uses AppleScript's `quoted form of`.
pub fn build_elevated_osascript_args(exe: &Path) -> Result<Vec<String>, &'static str> {
    let s = exe
        .to_str()
        .ok_or("Executable path is not valid UTF-8 and cannot be safely passed to osascript.")?;
    if s.is_empty() {
        return Err("Executable path is empty.");
    }
    if s.bytes().any(|b| b == 0 || b == b'\n' || b == b'\r') {
        return Err("Executable path contains unsupported control characters.");
    }
    Ok(vec![
        "-e".to_string(),
        "on run argv".to_string(),
        "-e".to_string(),
        "do shell script (quoted form of item 1 of argv) & \" >/dev/null 2>&1 &\" with administrator privileges".to_string(),
        "-e".to_string(),
        "end run".to_string(),
        "--".to_string(),
        s.to_string(),
    ])
}

/// Verified macOS privileged diagnostic actions (`Spindump`, `Tailspin`, `System Diagnostics…`,
/// `Spotlight Diagnostics…`). Uses structured `osascript` `on run argv`, reveals output files as
/// the logged-in user, stays quiet on user auth cancel (`-128`), and surfaces real errors via alert.
pub fn run_diagnostics_dialog(mtm: MainThreadMarker, kind: DiagnosticKind) {
    let ts = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let spec = build_privileged_diagnostic_spec(kind, ts);
    let args = match build_privileged_osascript_args(&spec.shell_cmd) {
        Ok(a) => a,
        Err(msg) => {
            let err_alert = NSAlert::new(mtm);
            err_alert.setAlertStyle(NSAlertStyle::Critical);
            err_alert.setMessageText(&NSString::from_str(spec.title));
            err_alert.setInformativeText(&NSString::from_str(msg));
            err_alert.runModal();
            return;
        }
    };

    let alert = NSAlert::new(mtm);
    alert.setMessageText(&NSString::from_str(spec.title));
    alert.setInformativeText(&NSString::from_str(&spec.info));
    alert.addButtonWithTitle(&NSString::from_str("Run"));
    alert.addButtonWithTitle(&NSString::from_str("Cancel"));
    if alert.runModal() != NSAlertFirstButtonReturn {
        return;
    }

    let err_title = format!("{} Failed", spec.title.trim_end_matches('?'));
    let reveal_path = spec.reveal_path;
    std::thread::spawn(move || {
        let out = Command::new("/usr/bin/osascript").args(&args).output();
        let res = match out {
            Ok(o) if o.status.success() => Ok(reveal_path),
            Ok(o) => {
                let stderr = String::from_utf8_lossy(&o.stderr).trim().to_string();
                if is_osascript_user_canceled(&stderr) {
                    Ok(None)
                } else {
                    let stdout = String::from_utf8_lossy(&o.stdout).trim().to_string();
                    let detail = if !stderr.is_empty() {
                        stderr
                    } else if !stdout.is_empty() {
                        stdout
                    } else {
                        format!("Diagnostic exited with status {}", o.status)
                    };
                    Err(detail)
                }
            }
            Err(e) => Err(format!("Failed to launch /usr/bin/osascript: {e}")),
        };
        dispatch_diagnostic_completion(err_title, res);
    });
}

/// Opt-in elevation via macOS Authorization prompt (relaunches the current binary elevated).
pub fn relaunch_elevated(mtm: MainThreadMarker) {
    let Ok(exe) = std::env::current_exe() else {
        return;
    };
    let args = match build_elevated_osascript_args(&exe) {
        Ok(a) => a,
        Err(msg) => {
            let err_alert = NSAlert::new(mtm);
            err_alert.setAlertStyle(NSAlertStyle::Critical);
            err_alert.setMessageText(&NSString::from_str("Cannot Relaunch Elevated"));
            err_alert.setInformativeText(&NSString::from_str(msg));
            err_alert.runModal();
            return;
        }
    };
    let alert = NSAlert::new(mtm);
    alert.setMessageText(&NSString::from_str("Relaunch Activity Monitor Elevated?"));
    alert.setInformativeText(&NSString::from_str(
        "Running elevated allows reading full CPU, Memory, Disk, and Open File metrics for root-owned system processes (such as WindowServer and kernel_task). macOS will prompt for your administrator password.",
    ));
    alert.addButtonWithTitle(&NSString::from_str("Relaunch Elevated"));
    alert.addButtonWithTitle(&NSString::from_str("Cancel"));
    if alert.runModal() != NSAlertFirstButtonReturn {
        return;
    }

    let mut cmd = Command::new("/usr/bin/osascript");
    cmd.args(&args);
    let _ = spawn_and_reap(cmd);
}

pub fn copy_string_to_pasteboard(text: &str) {
    let pb = objc2_app_kit::NSPasteboard::generalPasteboard();
    pb.clearContents();
    let ns = NSString::from_str(text);
    let _ = pb.setString_forType(&ns, unsafe { objc2_app_kit::NSPasteboardTypeString });
}

pub fn show_about_panel(mtm: MainThreadMarker, binary_info: &str) {
    let alert = NSAlert::new(mtm);
    alert.setMessageText(&NSString::from_str("Activity Monitor (activity-rs)"));
    alert.setInformativeText(&NSString::from_str(binary_info));
    alert.runModal();
}

#[allow(dead_code)]
pub fn close_window(w: &NSWindow) {
    w.close();
}
