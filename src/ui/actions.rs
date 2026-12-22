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
use crate::sys::inspector::run_sample_command;
use crate::tcb::identity::{verified_signal, verify_mach_incarnation, ProcKey, SignalError};
use objc2::rc::Retained;
use objc2::{define_class, msg_send, sel, DeclaredClass, MainThreadOnly};
use objc2_app_kit::{
    NSAlert, NSAlertFirstButtonReturn, NSAlertSecondButtonReturn, NSAlertStyle,
    NSBackingStoreType, NSBezelStyle, NSButton, NSFont, NSModalResponseOK, NSPanel, NSPopUpButton,
    NSRunningApplication, NSSavePanel, NSScrollView, NSTextView, NSView, NSWindow,
    NSWindowStyleMask, NSWorkspace,
};
use objc2_core_foundation::{CGPoint, CGRect, CGSize};
use objc2_foundation::{MainThreadMarker, NSArray, NSObject, NSRect, NSSize, NSString, NSURL};
use std::cell::RefCell;
use std::path::Path;
use std::process::Command;
use std::sync::{
    atomic::{AtomicU64, Ordering},
    Arc,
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

pub struct SampleViewerHandlerIvars {
    key: ProcKey,
    name: String,
    latest_gen: Arc<AtomicU64>,
    text_view: RefCell<Option<Retained<NSTextView>>>,
}

define_class!(
    #[unsafe(super(NSObject))]
    #[thread_kind = MainThreadOnly]
    #[ivars = SampleViewerHandlerIvars]
    pub struct SampleViewerHandler;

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
            sp.setNameFieldStringValue(&NSString::from_str(&format!(
                "Sample of {} ({}).txt",
                self.ivars().name,
                self.ivars().key.pid()
            )));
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
            let key = self.ivars().key;
            let generation = self.ivars().latest_gen.fetch_add(1, Ordering::AcqRel) + 1;
            tv.setString(&NSString::from_str(&format!(
                "Sampling {} (PID {}) for 2 seconds… Please wait.",
                self.ivars().name,
                key.pid()
            )));
            spawn_sample_into_textview(tv, key, generation, Arc::clone(&self.ivars().latest_gen));
        }
    }
);

impl SampleViewerHandler {
    fn new(
        mtm: MainThreadMarker,
        key: ProcKey,
        name: String,
        latest_gen: Arc<AtomicU64>,
        tv: Retained<NSTextView>,
    ) -> Retained<Self> {
        let this = mtm.alloc::<Self>().set_ivars(SampleViewerHandlerIvars {
            key,
            name,
            latest_gen,
            text_view: RefCell::new(Some(tv)),
        });
        unsafe { msg_send![super(this), init] }
    }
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

fn spawn_sample_into_textview(
    text_view: Retained<NSTextView>,
    key: ProcKey,
    generation: u64,
    latest_gen: Arc<AtomicU64>,
) {
    let tv_raw = Retained::into_raw(text_view) as usize;
    std::thread::spawn(move || {
        let output = match verify_sample_target(key) {
            Ok(pid) => run_sample_command(pid, 2),
            Err(msg) => format!("Cannot sample process (PID {}): {msg}", key.pid()),
        };
        struct SampleDone {
            tv_raw: usize,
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
                    tv.setString(&NSString::from_str(&done.text));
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
        if let Some(ref rb) = *self.ivars().refresh_btn.borrow() {
            rb.setFrame(CGRect::new(CGPoint::new(12.0, 8.0), CGSize::new(88.0, 28.0)));
        }
        if let Some(ref cb) = *self.ivars().copy_btn.borrow() {
            cb.setFrame(CGRect::new(
                CGPoint::new((w - 196.0).max(112.0), 8.0),
                CGSize::new(84.0, 28.0),
            ));
        }
        if let Some(ref sb) = *self.ivars().save_btn.borrow() {
            sb.setFrame(CGRect::new(
                CGPoint::new((w - 104.0).max(204.0), 8.0),
                CGSize::new(92.0, 28.0),
            ));
        }
    }
}

pub struct SampleViewerWindow {
    pub panel: Retained<NSPanel>,
    _handler: Retained<SampleViewerHandler>,
}

/// Opens a scrollable monospaced Sample Viewer panel keyed by `ProcKey` + request generation.
pub fn open_sample_viewer(mtm: MainThreadMarker, key: ProcKey, name: &str) -> SampleViewerWindow {
    let pid = key.pid();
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
    panel.setTitle(&NSString::from_str(&format!("Sample of {name} ({pid})")));
    panel.setContentMinSize(CGSize::new(360.0, 240.0));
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
    text_view.setFont(Some(&NSFont::monospacedSystemFontOfSize_weight(11.0, 0.0)));
    text_view.setString(&NSString::from_str(&format!(
        "Sampling {} (PID {}) for 2 seconds… Please wait.",
        name, pid
    )));
    scroll.setDocumentView(Some(&text_view));
    root.addSubview(&scroll);

    let latest_gen = Arc::new(AtomicU64::new(1));
    let handler = SampleViewerHandler::new(
        mtm,
        key,
        name.to_string(),
        Arc::clone(&latest_gen),
        text_view.clone(),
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
    let refresh_btn = mk_btn("Refresh", sel!(refreshSample:));
    let copy_btn = mk_btn("Copy", sel!(copySample:));
    let save_btn = mk_btn("Save…", sel!(saveSample:));

    *root.ivars().scroll.borrow_mut() = Some(scroll);
    *root.ivars().text_view.borrow_mut() = Some(text_view.clone());
    *root.ivars().refresh_btn.borrow_mut() = Some(refresh_btn);
    *root.ivars().copy_btn.borrow_mut() = Some(copy_btn);
    *root.ivars().save_btn.borrow_mut() = Some(save_btn);
    root.apply_layout();

    panel.setContentView(Some(&root));
    panel.makeKeyAndOrderFront(None);

    spawn_sample_into_textview(text_view, key, 1, latest_gen);
    SampleViewerWindow {
        panel,
        _handler: handler,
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

/// Oracle diagnostic actions (`Spindump`, `System Diagnostics…`, `Spotlight Diagnostics…`).
pub fn run_diagnostics_dialog(mtm: MainThreadMarker, kind: &str) {
    let (title, info, shell_cmd) = match kind {
        "spindump" => (
            "Run Spindump?",
            "Spindump captures a system-wide stack trace of all processes to /tmp/activity-rs-spindump.txt and reveals it in Finder. Administrator privileges are required.",
            "spindump 5 10 -file /tmp/activity-rs-spindump.txt && open -R /tmp/activity-rs-spindump.txt",
        ),
        "spotlight" => (
            "Run Spotlight Diagnostics?",
            "Spotlight Diagnostics runs mddiagnose and reveals the generated archive in Finder.",
            "mddiagnose -f /tmp && open /tmp",
        ),
        _ => (
            "Run System Diagnostics?",
            "System Diagnostics runs Apple's sysdiagnose utility and displays the resulting archive in Finder when complete. Administrator privileges are required.",
            "sysdiagnose -u",
        ),
    };
    let alert = NSAlert::new(mtm);
    alert.setMessageText(&NSString::from_str(title));
    alert.setInformativeText(&NSString::from_str(info));
    alert.addButtonWithTitle(&NSString::from_str("Run"));
    alert.addButtonWithTitle(&NSString::from_str("Cancel"));
    if alert.runModal() != NSAlertFirstButtonReturn {
        return;
    }
    let script = format!(
        "do shell script \"{}\" with administrator privileges",
        shell_cmd
    );
    let mut cmd = Command::new("/usr/bin/osascript");
    cmd.args(["-e", &script]);
    let _ = spawn_and_reap(cmd);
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
