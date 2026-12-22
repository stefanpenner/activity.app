//! Zero-link-dependency runtime loader for Sparkle 2 (`Sparkle.framework`).
//!
//! When running inside a bundled `Activity.app` that embeds
//! `Contents/Frameworks/Sparkle.framework` and configures a live `SUFeedURL` +
//! `SUPublicEDKey` in `Info.plist`, loads `Sparkle.framework` via `NSBundle`
//! after Frame 1 (so startup latency is never impacted) and instantiates
//! `SPUStandardUpdaterController`. When running via `cargo run`, `cargo test`,
//! or headless fuzzing without the framework, degrades cleanly to a no-op.

use objc2::msg_send;
use objc2::rc::Retained;
use objc2::runtime::{AnyClass, AnyObject, Bool};
use objc2_foundation::{NSBundle, NSString};
use std::path::PathBuf;

const ED_KEY_PLACEHOLDER: &str = "ACTIVITY_APP_SPARKLE_PUBLIC_ED_KEY_PLACEHOLDER";

fn plist_string(bundle: &NSBundle, key: &str) -> Option<String> {
    let key_ns = NSString::from_str(key);
    let val: Option<Retained<AnyObject>> =
        unsafe { msg_send![bundle, objectForInfoDictionaryKey: &*key_ns] };
    let val = val?;
    let cls = AnyClass::get(c"NSString")?;
    let is_str: Bool = unsafe { msg_send![&*val, isKindOfClass: cls] };
    if !is_str.as_bool() {
        return None;
    }
    let ns_str: &NSString = unsafe { &*(Retained::as_ptr(&val) as *const NSString) };
    Some(ns_str.to_string())
}

fn is_valid_feed_url(url: &str) -> bool {
    let trimmed = url.trim();
    trimmed.starts_with("https://")
        && trimmed.len() > "https://a.b".len()
        && !trimmed.contains('<')
        && !trimmed.contains('>')
}

fn is_live_ed_key(key: &str) -> bool {
    let trimmed = key.trim();
    !trimmed.is_empty()
        && trimmed != ED_KEY_PLACEHOLDER
        && !trimmed.starts_with("PLACEHOLDER")
        && !trimmed.contains('<')
}

pub struct SparkleUpdater {
    controller: Option<Retained<AnyObject>>,
}

impl SparkleUpdater {
    /// Attempts to load `Sparkle.framework` from `Contents/Frameworks/` via `NSBundle`
    /// and start `SPUStandardUpdaterController` when both `SUFeedURL` and a live
    /// `SUPublicEDKey` are present in `Info.plist`. Returns a no-op updater otherwise.
    pub fn start_if_bundled() -> Self {
        let bundle = NSBundle::mainBundle();
        if plist_string(&bundle, "SUFeedURL")
            .filter(|u| is_valid_feed_url(u))
            .is_none()
        {
            return Self { controller: None };
        }
        if plist_string(&bundle, "SUPublicEDKey")
            .filter(|k| is_live_ed_key(k))
            .is_none()
        {
            return Self { controller: None };
        }

        let mut spu_cls = AnyClass::get(c"SPUStandardUpdaterController");
        if spu_cls.is_none() {
            if let Some(fw_dir) = bundle.privateFrameworksPath() {
                let sparkle_fw = PathBuf::from(fw_dir.to_string()).join("Sparkle.framework");
                if sparkle_fw.exists() {
                    let path_ns = NSString::from_str(&sparkle_fw.to_string_lossy());
                    if let Some(sp_bundle) = NSBundle::bundleWithPath(&path_ns) {
                        if unsafe { sp_bundle.load() } {
                            spu_cls = AnyClass::get(c"SPUStandardUpdaterController");
                        }
                    }
                }
            }
        }

        let Some(cls) = spu_cls else {
            return Self { controller: None };
        };
        let raw: *mut AnyObject = unsafe {
            let alloc: *mut AnyObject = msg_send![cls, alloc];
            if alloc.is_null() {
                return Self { controller: None };
            }
            msg_send![
                alloc,
                initWithStartingUpdater: Bool::YES,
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
