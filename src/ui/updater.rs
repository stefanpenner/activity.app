//! Zero-link-dependency runtime loader for Sparkle 2 (`Sparkle.framework`).
//!
//! When running inside a bundled `Activity.app` that embeds
//! `Contents/Frameworks/Sparkle.framework`, loads `Sparkle` via `dlopen` after Frame 1
//! (so startup latency is never impacted) and instantiates `SPUStandardUpdaterController`.
//! When running via `cargo run`, `cargo test`, or headless fuzzing without the framework,
//! degrades cleanly to a no-op with zero overhead.

use objc2::rc::Retained;
use objc2::runtime::{AnyClass, AnyObject};
use objc2::msg_send;
use objc2_foundation::NSBundle;
use std::ffi::CString;

pub struct SparkleUpdater {
    controller: Option<Retained<AnyObject>>,
}

impl SparkleUpdater {
    /// Attempts to load `Sparkle.framework` from `Contents/Frameworks/` and start
    /// `SPUStandardUpdaterController`. Returns a no-op updater if not bundled.
    pub fn start_if_bundled() -> Self {
        let bundle = NSBundle::mainBundle();
        let Some(fw_dir) = bundle.privateFrameworksPath() else {
            return Self { controller: None };
        };
        let dylib_path = format!("{}/Sparkle.framework/Sparkle", fw_dir);
        if !std::path::Path::new(&dylib_path).exists() {
            return Self { controller: None };
        }
        let Ok(c_path) = CString::new(dylib_path) else {
            return Self { controller: None };
        };
        let handle = unsafe { libc::dlopen(c_path.as_ptr(), libc::RTLD_NOW | libc::RTLD_LOCAL) };
        if handle.is_null() {
            return Self { controller: None };
        }
        let Some(cls) = AnyClass::get(c"SPUStandardUpdaterController") else {
            return Self { controller: None };
        };
        let raw: *mut AnyObject = unsafe {
            let alloc: *mut AnyObject = msg_send![cls, alloc];
            if alloc.is_null() {
                return Self { controller: None };
            }
            msg_send![
                alloc,
                initWithStartingUpdater: true,
                updaterDelegate: std::ptr::null::<AnyObject>(),
                userDriverDelegate: std::ptr::null::<AnyObject>()
            ]
        };
        let controller = unsafe { Retained::from_raw(raw) };
        Self { controller }
    }

    pub fn is_available(&self) -> bool {
        self.controller.is_some()
    }

    pub fn check_for_updates(&self) {
        if let Some(ref ctrl) = self.controller {
            unsafe {
                let _: () = msg_send![&**ctrl, checkForUpdates: std::ptr::null::<AnyObject>()];
            }
        }
    }
}
