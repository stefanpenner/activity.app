//! Optional native macOS menu bar mini-meter (`NSStatusBar` / `NSStatusItem`).
//!
//! Disabled by default (zero memory & zero CPU overhead when off). When enabled via
//! `View -> Menu Bar Meter`, displays compact monospaced live CPU % (plus Apple Silicon
//! SoC package Watts when available) in the macOS menu bar with a dropdown summary menu.

use crate::format::{format_bytes_mem, format_pct_with_symbol};
use crate::model::SystemSnapshot;
use objc2::rc::Retained;
use objc2::runtime::AnyObject;
use objc2::{msg_send, sel};
use objc2_app_kit::{NSFont, NSFontWeightMedium, NSMenu, NSMenuItem, NSStatusBar, NSStatusItem};
use objc2_foundation::{MainThreadMarker, NSString};

pub struct MenuBarMeter {
    item: Option<Retained<NSStatusItem>>,
    cpu_item: Option<Retained<NSMenuItem>>,
    mem_item: Option<Retained<NSMenuItem>>,
    soc_item: Option<Retained<NSMenuItem>>,
}

impl MenuBarMeter {
    pub fn new() -> Self {
        Self {
            item: None,
            cpu_item: None,
            mem_item: None,
            soc_item: None,
        }
    }

    pub fn is_enabled(&self) -> bool {
        self.item.is_some()
    }

    pub fn set_enabled(
        &mut self,
        mtm: MainThreadMarker,
        enabled: bool,
        target: &AnyObject,
    ) {
        if enabled == self.item.is_some() {
            return;
        }
        if !enabled {
            self.disable();
            return;
        }

        let bar = NSStatusBar::systemStatusBar();
        // NSVariableStatusItemLength == -1.0
        let status_item = bar.statusItemWithLength(-1.0);
        if let Some(btn) = status_item.button(mtm) {
            btn.setFont(Some(&NSFont::monospacedDigitSystemFontOfSize_weight(
                12.0,
                unsafe { NSFontWeightMedium },
            )));
            btn.setTitle(&NSString::from_str("CPU --%"));
        }

        let menu = NSMenu::initWithTitle(mtm.alloc(), &NSString::from_str("Activity"));
        let mk_info = |title: &str| -> Retained<NSMenuItem> {
            let mi = unsafe {
                NSMenuItem::initWithTitle_action_keyEquivalent(
                    mtm.alloc(),
                    &NSString::from_str(title),
                    None,
                    &NSString::from_str(""),
                )
            };
            mi.setEnabled(false);
            menu.addItem(&mi);
            mi
        };

        let cpu_item = mk_info("CPU: --");
        let mem_item = mk_info("Memory: --");
        let soc_item = mk_info("SoC Power: --");
        menu.addItem(&NSMenuItem::separatorItem(mtm));

        let open_mi = unsafe {
            NSMenuItem::initWithTitle_action_keyEquivalent(
                mtm.alloc(),
                &NSString::from_str("Open Activity Monitor"),
                Some(sel!(menuShowMainWindow:)),
                &NSString::from_str(""),
            )
        };
        unsafe { open_mi.setTarget(Some(target)) };
        menu.addItem(&open_mi);

        let hide_mi = unsafe {
            NSMenuItem::initWithTitle_action_keyEquivalent(
                mtm.alloc(),
                &NSString::from_str("Hide Menu Bar Meter"),
                Some(sel!(menuToggleMenuBarMeter:)),
                &NSString::from_str(""),
            )
        };
        unsafe { hide_mi.setTarget(Some(target)) };
        menu.addItem(&hide_mi);

        status_item.setMenu(Some(&menu));
        self.item = Some(status_item);
        self.cpu_item = Some(cpu_item);
        self.mem_item = Some(mem_item);
        self.soc_item = Some(soc_item);
    }

    pub fn disable(&mut self) {
        if let Some(item) = self.item.take() {
            let bar = NSStatusBar::systemStatusBar();
            bar.removeStatusItem(&item);
        }
        self.cpu_item = None;
        self.mem_item = None;
        self.soc_item = None;
    }

    pub fn update(&self, mtm: MainThreadMarker, snap: &SystemSnapshot) {
        let Some(ref status_item) = self.item else {
            return;
        };
        let cpu_total = (snap.cpu.user_pct + snap.cpu.system_pct).clamp(0.0, 100.0);
        let title = if let Some(soc) = snap.soc {
            if soc.total_watts.is_finite() && soc.total_watts >= 0.05 {
                format!("{cpu_total:4.1}% · {:.1}W", soc.total_watts)
            } else {
                format!("CPU {cpu_total:4.1}%")
            }
        } else {
            format!("CPU {cpu_total:4.1}%")
        };
        if let Some(btn) = status_item.button(mtm) {
            btn.setTitle(&NSString::from_str(&title));
            // Keep macOS template rendering crisp without extra shadows
            unsafe {
                let _: () = msg_send![&*btn, setNeedsDisplay: true];
            }
        }
        if let Some(ref mi) = self.cpu_item {
            mi.setTitle(&NSString::from_str(&format!(
                "CPU: {} (Sys {} · User {})",
                format_pct_with_symbol(cpu_total as f64),
                format_pct_with_symbol(snap.cpu.system_pct as f64),
                format_pct_with_symbol(snap.cpu.user_pct as f64),
            )));
        }
        if let Some(ref mi) = self.mem_item {
            mi.setTitle(&NSString::from_str(&format!(
                "Memory: {} / {}",
                format_bytes_mem(snap.memory.memory_used),
                format_bytes_mem(snap.memory.total_memory),
            )));
        }
        if let Some(ref mi) = self.soc_item {
            if let Some(soc) = snap.soc {
                mi.setTitle(&NSString::from_str(&format!(
                    "Apple Silicon: {:.2}W (CPU {:.2}W · GPU {:.2}W · ANE {:.2}W)",
                    soc.total_watts, soc.cpu_watts, soc.gpu_watts, soc.ane_watts
                )));
                mi.setHidden(false);
            } else {
                mi.setHidden(true);
            }
        }
    }
}

impl Drop for MenuBarMeter {
    fn drop(&mut self) {
        self.disable();
    }
}
