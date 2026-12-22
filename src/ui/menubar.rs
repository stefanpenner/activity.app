//! Optional native macOS menu bar mini-meter (`NSStatusBar` / `NSStatusItem`).
//!
//! Disabled by default (zero memory & zero CPU overhead when off). When enabled via
//! `View -> Menu Bar Meter`, displays a crisp 2x Retina CoreGraphics CPU mini-sparkline
//! alongside compact monospaced live CPU % (plus Apple Silicon SoC Watts, P/E/GPU MHz
//! clocks, and Die °C in the dropdown menu).

use crate::format::{format_bytes_mem, format_pct_with_symbol};
use crate::model::{CoreLoadSample, SystemSnapshot};
use objc2::rc::Retained;
use objc2::runtime::AnyObject;
use objc2::{msg_send, sel};
use objc2_app_kit::{
    NSCellImagePosition, NSFont, NSFontWeightMedium, NSImage, NSMenu, NSMenuItem, NSStatusBar,
    NSStatusItem,
};
use objc2_core_foundation::CGSize;
use objc2_foundation::{MainThreadMarker, NSString};
use std::ffi::c_void;

unsafe extern "C" {
    fn CGColorSpaceCreateDeviceRGB() -> *mut c_void;
    fn CGColorSpaceRelease(space: *mut c_void);
    fn CGBitmapContextCreate(
        data: *mut c_void,
        width: usize,
        height: usize,
        bits_per_component: usize,
        bytes_per_row: usize,
        space: *mut c_void,
        bitmap_info: u32,
    ) -> *mut c_void;
    fn CGBitmapContextCreateImage(context: *mut c_void) -> *mut c_void;
    fn CGContextRelease(context: *mut c_void);
    fn CGImageRelease(image: *mut c_void);
}

/// Renders a crisp 30×14pt (60×28px 2x Retina) template `NSImage` mini-sparkline
/// directly in a stack RGBA buffer — zero deprecated `lockFocus()`, zero heap bitmap churn,
/// and native automatic light/dark menu bar tinting via `setTemplate(true)`.
fn render_cpu_sparkline_image(
    mtm: MainThreadMarker,
    history: &[CoreLoadSample],
) -> Option<Retained<NSImage>> {
    const W: usize = 60;
    const H: usize = 28;
    // kCGImageAlphaPremultipliedLast (1) | kCGBitmapByteOrder32Big (0)
    const BITMAP_INFO: u32 = 1;

    let mut pixels = [0u8; W * H * 4];

    // Helper: set premultiplied black pixel with given alpha (template images use alpha channel)
    let mut put = |x: usize, y: usize, a: u8| {
        if x < W && y < H {
            // CoreGraphics bitmap origin is top-left in raw memory when drawing via CGImage
            let idx = (y * W + x) * 4;
            pixels[idx] = 0;
            pixels[idx + 1] = 0;
            pixels[idx + 2] = 0;
            pixels[idx + 3] = a;
        }
    };

    // Crisp 2px-rounded 1px hairline border (alpha 95)
    for x in 2..(W - 2) {
        put(x, 0, 95);
        put(x, H - 1, 95);
    }
    for y in 2..(H - 2) {
        put(0, y, 95);
        put(W - 1, y, 95);
    }
    for &(cx, cy) in &[(1, 1), (W - 2, 1), (1, H - 2), (W - 2, H - 2)] {
        put(cx, cy, 85);
    }

    // Plot last 27 samples across 2px-wide columns inside the inner frame (x = 3..57, y = 3..25)
    let cols = 27usize;
    let inner_h = H - 6;
    let start = history.len().saturating_sub(cols);
    let slice = &history[start..];
    let x_offset = cols.saturating_sub(slice.len());

    for (i, sample) in slice.iter().enumerate() {
        let tot = (sample.user_pct + sample.system_pct).clamp(0.0, 100.0);
        let sys = sample.system_pct.clamp(0.0, 100.0);
        let bar_h = ((tot / 100.0) * (inner_h as f32)).round() as usize;
        let sys_h = ((sys / 100.0) * (inner_h as f32)).round() as usize;
        let x0 = 3 + (x_offset + i) * 2;
        for row in 0..bar_h.min(inner_h) {
            let y = (H - 4) - row;
            // Slightly denser alpha for kernel/system portion, clean translucent for user
            let a = if row < sys_h { 245 } else { 195 };
            put(x0, y, a);
            put(x0 + 1, y, a);
        }
        // Baseline 1px tick so idle graph stays legible
        if bar_h == 0 {
            put(x0, H - 4, 55);
            put(x0 + 1, H - 4, 55);
        }
    }

    unsafe {
        let cs = CGColorSpaceCreateDeviceRGB();
        if cs.is_null() {
            return None;
        }
        let ctx = CGBitmapContextCreate(
            pixels.as_mut_ptr().cast(),
            W,
            H,
            8,
            W * 4,
            cs,
            BITMAP_INFO,
        );
        CGColorSpaceRelease(cs);
        if ctx.is_null() {
            return None;
        }
        let cg_img = CGBitmapContextCreateImage(ctx);
        CGContextRelease(ctx);
        if cg_img.is_null() {
            return None;
        }
        let img: Option<Retained<NSImage>> = msg_send![
            mtm.alloc::<NSImage>(),
            initWithCGImage: cg_img,
            size: CGSize::new((W as f64) * 0.5, (H as f64) * 0.5)
        ];
        CGImageRelease(cg_img);
        if let Some(ref im) = img {
            im.setTemplate(true);
        }
        img
    }
}

pub struct MenuBarMeter {
    item: Option<Retained<NSStatusItem>>,
    cpu_item: Option<Retained<NSMenuItem>>,
    mem_item: Option<Retained<NSMenuItem>>,
    soc_item: Option<Retained<NSMenuItem>>,
    silicon_item: Option<Retained<NSMenuItem>>,
}

impl MenuBarMeter {
    pub fn new() -> Self {
        Self {
            item: None,
            cpu_item: None,
            mem_item: None,
            soc_item: None,
            silicon_item: None,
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
            btn.setImagePosition(NSCellImagePosition::ImageLeading);
            if let Some(img) = render_cpu_sparkline_image(mtm, &[]) {
                btn.setImage(Some(&img));
            }
            btn.setTitle(&NSString::from_str(" --%"));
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
        let silicon_item = mk_info("Clocks & Temps: --");
        silicon_item.setHidden(true);
        menu.addItem(&NSMenuItem::separatorItem(mtm));

        let hud_mi = unsafe {
            NSMenuItem::initWithTitle_action_keyEquivalent(
                mtm.alloc(),
                &NSString::from_str("Apple Silicon HUD"),
                Some(sel!(menuShowAppleSiliconHud:)),
                &NSString::from_str(""),
            )
        };
        unsafe { hud_mi.setTarget(Some(target)) };
        menu.addItem(&hud_mi);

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
        self.silicon_item = Some(silicon_item);
    }

    pub fn disable(&mut self) {
        if let Some(item) = self.item.take() {
            let bar = NSStatusBar::systemStatusBar();
            bar.removeStatusItem(&item);
        }
        self.cpu_item = None;
        self.mem_item = None;
        self.soc_item = None;
        self.silicon_item = None;
    }

    pub fn update(&self, mtm: MainThreadMarker, snap: &SystemSnapshot) {
        let Some(ref status_item) = self.item else {
            return;
        };
        let cpu_total = (snap.cpu.user_pct + snap.cpu.system_pct).clamp(0.0, 100.0);
        let title = if let Some(soc) = snap.soc {
            if soc.total_watts.is_finite() && soc.total_watts >= 0.05 {
                format!(" {cpu_total:4.1}% · {:.1}W", soc.total_watts)
            } else {
                format!(" {cpu_total:4.1}%")
            }
        } else {
            format!(" {cpu_total:4.1}%")
        };
        if let Some(btn) = status_item.button(mtm) {
            if let Some(img) = render_cpu_sparkline_image(mtm, &snap.history.cpu_total) {
                btn.setImage(Some(&img));
            }
            btn.setTitle(&NSString::from_str(&title));
            // Keep macOS template rendering crisp without extra shadows
            unsafe {
                let _: () = msg_send![&*btn, setNeedsDisplay: true];
            }
        }
        if let Some(ref mi) = self.cpu_item {
            mi.setTitle(&NSString::from_str(&format!(
                "CPU: {} (Sys {} · User {})",
                format_pct_with_symbol(cpu_total),
                format_pct_with_symbol(snap.cpu.system_pct),
                format_pct_with_symbol(snap.cpu.user_pct),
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
                let clean = |w: f64| if w.is_finite() && w >= 0.0 { w } else { 0.0 };
                mi.setTitle(&NSString::from_str(&format!(
                    "SoC Power: {:.2}W (CPU {:.2}W · GPU {:.2}W · ANE {:.2}W)",
                    clean(soc.total_watts),
                    clean(soc.cpu_watts),
                    clean(soc.gpu_watts),
                    clean(soc.ane_watts),
                )));
                mi.setHidden(false);
            } else {
                mi.setHidden(true);
            }
        }
        if let Some(ref mi) = self.silicon_item {
            if let Some(soc) = snap.soc {
                let mut parts: Vec<String> = Vec::with_capacity(6);
                if let Some(p) = soc.pcore_mhz {
                    parts.push(format!("P {p}MHz"));
                }
                if let Some(e) = soc.ecore_mhz {
                    parts.push(format!("E {e}MHz"));
                }
                if let Some(bw) = soc.mem_bw_total_gbps.filter(|v| v.is_finite() && *v > 0.1) {
                    parts.push(format!("{bw:.1}GB/s"));
                }
                if let Some(t) = soc.soc_die_temp_c.filter(|v| v.is_finite()) {
                    parts.push(format!("Die {t:.1}°C"));
                }
                if let Some(f0) = soc.fan_rpm[0] {
                    parts.push(format!("Fan {f0}RPM"));
                }
                if let Some(hz) = soc.display_hz.filter(|v| v.is_finite() && *v >= 1.0) {
                    parts.push(format!("{hz:.0}Hz"));
                }
                if !parts.is_empty() {
                    mi.setTitle(&NSString::from_str(&parts.join(" · ")));
                    mi.setHidden(false);
                } else {
                    mi.setHidden(true);
                }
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
