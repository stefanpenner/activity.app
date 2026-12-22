//! Pixel-identical single-canvas opaque Retina CoreGraphics unified 3-column bottom card
//! matching macOS 27.0 Activity Monitor across all 5 tabs (`CPU`, `Memory`, `Energy`, `Disk`, `Network`).
//!
//! Zero per-frame ObjC attribute allocations: all `NSDictionary` + `NSMutableParagraphStyle`
//! attribute sets are pre-built once at startup, and the entire footer renders inside one
//! opaque `NSView` (zero extra `CALayer` IOSurfaces, plus native Disk/Network `NSPopUpButton`s).

use crate::format::*;
use crate::model::{SystemSnapshot, TabKind};
use crate::ui::graphs::{draw_graph_with_phase, GraphData};
use objc2::rc::Retained;
use objc2::runtime::AnyObject;
use objc2::{define_class, msg_send, sel, DeclaredClass, MainThreadOnly};
use objc2_app_kit::{
    NSAutoresizingMaskOptions, NSColor, NSColorSpace, NSControlSize, NSFont, NSFontAttributeName,
    NSFontWeightRegular, NSFontWeightSemibold, NSForegroundColorAttributeName, NSGraphicsContext,
    NSLineBreakMode, NSMutableParagraphStyle, NSParagraphStyleAttributeName, NSPopUpButton,
    NSTextAlignment, NSView,
};
use objc2_core_foundation::{CGPoint, CGRect, CGSize};
use objc2_core_graphics::CGContext;
use objc2_foundation::{MainThreadMarker, NSDictionary, NSRect, NSString};
use std::cell::RefCell;
use std::sync::Arc;

struct FooterDrawState {
    tab: TabKind,
    disk_show_data: bool,
    net_show_data: bool,
    smooth_phase: f64,
    snap: Option<Arc<SystemSnapshot>>,
}

#[inline]
fn rects_intersect(a: CGRect, b: CGRect) -> bool {
    a.origin.x < b.origin.x + b.size.width
        && a.origin.x + a.size.width > b.origin.x
        && a.origin.y < b.origin.y + b.size.height
        && a.origin.y + a.size.height > b.origin.y
}

pub struct BottomFooterViewIvars {
    state: RefCell<FooterDrawState>,
    attrs_key_left: Retained<NSDictionary<NSString, AnyObject>>,
    attrs_val_right: Retained<NSDictionary<NSString, AnyObject>>,
    attrs_val_red: Retained<NSDictionary<NSString, AnyObject>>,
    attrs_val_blue: Retained<NSDictionary<NSString, AnyObject>>,
    attrs_cap_center: Retained<NSDictionary<NSString, AnyObject>>,
}

fn make_text_attrs(
    font: &NSFont,
    color: &NSColor,
    align: NSTextAlignment,
) -> Retained<NSDictionary<NSString, AnyObject>> {
    let para = NSMutableParagraphStyle::new();
    para.setAlignment(align);
    para.setLineBreakMode(NSLineBreakMode::ByTruncatingTail);
    let keys: &[&NSString] = unsafe {
        &[
            NSFontAttributeName,
            NSForegroundColorAttributeName,
            NSParagraphStyleAttributeName,
        ]
    };
    let f_obj: &AnyObject = font.as_ref();
    let c_obj: &AnyObject = color.as_ref();
    let p_obj: &AnyObject = para.as_ref();
    let vals: &[&AnyObject] = &[f_obj, c_obj, p_obj];
    NSDictionary::from_slices(keys, vals)
}

fn fill_rounded_rect(ctx: &CGContext, rect: CGRect, radius: f64) {
    let x = rect.origin.x;
    let y = rect.origin.y;
    let w = rect.size.width;
    let h = rect.size.height;
    let r = radius.min(w * 0.5).min(h * 0.5);
    CGContext::begin_path(Some(ctx));
    CGContext::move_to_point(Some(ctx), x + r, y);
    CGContext::add_line_to_point(Some(ctx), x + w - r, y);
    CGContext::add_arc_to_point(Some(ctx), x + w, y, x + w, y + r, r);
    CGContext::add_line_to_point(Some(ctx), x + w, y + h - r);
    CGContext::add_arc_to_point(Some(ctx), x + w, y + h, x + w - r, y + h, r);
    CGContext::add_line_to_point(Some(ctx), x + r, y + h);
    CGContext::add_arc_to_point(Some(ctx), x, y + h, x, y + h - r, r);
    CGContext::add_line_to_point(Some(ctx), x, y + r);
    CGContext::add_arc_to_point(Some(ctx), x, y, x + r, y, r);
    CGContext::close_path(Some(ctx));
}

fn is_dark_appearance() -> bool {
    let bg = NSColor::windowBackgroundColor();
    if let Some(rgb) = bg.colorUsingColorSpace(&NSColorSpace::sRGBColorSpace()) {
        let (mut r, mut g, mut b, mut a) = (0.0, 0.0, 0.0, 1.0);
        unsafe {
            rgb.getRed_green_blue_alpha(&mut r, &mut g, &mut b, &mut a);
        }
        return (r + g + b) < 1.5;
    }
    true
}

#[derive(Copy, Clone)]
enum ValTint {
    Normal,
    Red,
    Blue,
}

define_class!(
    #[unsafe(super(NSView))]
    #[thread_kind = MainThreadOnly]
    #[ivars = BottomFooterViewIvars]
    pub struct BottomFooterView;

    impl BottomFooterView {
        #[unsafe(method(isOpaque))]
        fn is_opaque(&self) -> bool {
            true
        }

        #[unsafe(method(drawRect:))]
        fn draw_rect(&self, dirty: NSRect) {
            let bounds = self.bounds();
            if bounds.size.width <= 20.0 || bounds.size.height <= 20.0 {
                return;
            }
            let Some(gc) = NSGraphicsContext::currentContext() else {
                return;
            };
            let ctx = gc.CGContext();
            let dark = is_dark_appearance();

            let (tab, disk_data, net_data, smooth_phase, snap_opt) = {
                let st = self.ivars().state.borrow();
                (st.tab, st.disk_show_data, st.net_show_data, st.smooth_phase, st.snap.clone())
            };

            // Apple Activity Monitor fixed-width horizontally centered 3-zone card
            // (580pt for CPU/Memory/Energy, 590pt for Disk/Network; height 90pt, y=14pt, radius=5.5pt)
            let target_w = match tab {
                TabKind::Disk | TabKind::Network => 590.0,
                _ => 580.0,
            };
            let card_w = (bounds.size.width - 28.0).clamp(360.0, target_w);
            let card_x = ((bounds.size.width - card_w) * 0.5).floor();
            let card_h = (bounds.size.height - 27.0).clamp(60.0, 90.0);
            let card = CGRect::new(CGPoint::new(card_x, 14.0), CGSize::new(card_w, card_h));

            // Fast-path: if `dirty` lies strictly inside the card interior (e.g., 120 Hz smooth
            // graph scroll), skip painting the outer margins, top separator, and rounded border!
            let dirty_inside_card = dirty.origin.x >= card.origin.x + 1.0
                && dirty.origin.y >= card.origin.y + 1.0
                && (dirty.origin.x + dirty.size.width) <= (card.origin.x + card.size.width - 1.0)
                && (dirty.origin.y + dirty.size.height) <= (card.origin.y + card.size.height - 1.0);

            if !dirty_inside_card {
                // Match Apple Activity Monitor footer background rgb(36,35,36) in Dark Mode
                if dark {
                    CGContext::set_rgb_fill_color(Some(&ctx), 0.141, 0.137, 0.141, 1.0);
                    CGContext::fill_rect(Some(&ctx), bounds);
                } else {
                    NSColor::controlBackgroundColor().setFill();
                    objc2_app_kit::NSBezierPath::fillRect(bounds);
                }

                // Crisp 1pt top separator hairline matching Apple's rgb(166,166,166)
                let sep_rect = CGRect::new(
                    CGPoint::new(0.0, bounds.size.height - 1.0),
                    CGSize::new(bounds.size.width, 1.0),
                );
                if rects_intersect(dirty, sep_rect) {
                    if dark {
                        CGContext::set_rgb_fill_color(Some(&ctx), 0.651, 0.651, 0.651, 1.0);
                    } else {
                        CGContext::set_rgb_fill_color(Some(&ctx), 0.55, 0.55, 0.55, 1.0);
                    }
                    CGContext::fill_rect(Some(&ctx), sep_rect);
                }
            }

            // Raised card inner fill matching Apple's rgb(45,44,45) in Dark Mode
            CGContext::save_g_state(Some(&ctx));
            if !dirty_inside_card {
                fill_rounded_rect(&ctx, card, 6.0);
                CGContext::clip(Some(&ctx));
            }
            if dark {
                CGContext::set_rgb_fill_color(Some(&ctx), 0.176, 0.173, 0.176, 1.0);
            } else {
                CGContext::set_rgb_fill_color(Some(&ctx), 0.975, 0.975, 0.975, 1.0);
            }
            CGContext::fill_rect(Some(&ctx), if dirty_inside_card { dirty } else { card });
            self.draw_tab_contents(
                &ctx,
                card,
                dirty,
                dark,
                tab,
                disk_data,
                net_data,
                smooth_phase,
                snap_opt.as_deref(),
            );
            CGContext::restore_g_state(Some(&ctx));

            if !dirty_inside_card {
                // Crisp 1pt rounded card border matching Apple's rgb(166,166,166)
                let border = CGRect::new(
                    CGPoint::new(card.origin.x + 0.5, card.origin.y + 0.5),
                    CGSize::new((card.size.width - 1.0).max(0.0), (card.size.height - 1.0).max(0.0)),
                );
                fill_rounded_rect(&ctx, border, 6.0);
                if dark {
                    CGContext::set_rgb_stroke_color(Some(&ctx), 0.651, 0.651, 0.651, 1.0);
                } else {
                    CGContext::set_rgb_stroke_color(Some(&ctx), 0.55, 0.55, 0.55, 1.0);
                }
                CGContext::set_line_width(Some(&ctx), 1.0);
                CGContext::stroke_path(Some(&ctx));
            }
        }
    }
);

impl BottomFooterView {
    pub fn new(mtm: MainThreadMarker, frame: CGRect, initial_tab: TabKind) -> Retained<Self> {
        let key_font = NSFont::systemFontOfSize_weight(11.5, unsafe { NSFontWeightRegular });
        let val_font = NSFont::monospacedDigitSystemFontOfSize_weight(11.5, unsafe {
            NSFontWeightRegular
        });
        let cap_font = NSFont::systemFontOfSize_weight(9.5, unsafe { NSFontWeightSemibold });

        let lbl = NSColor::labelColor();
        let sec = NSColor::secondaryLabelColor();
        // Exact Apple Activity Monitor dark/light vibrant red rgb(255,65,69) & sky-blue rgb(57,212,255)
        let red = NSColor::colorWithSRGBRed_green_blue_alpha(1.0, 0.255, 0.271, 1.0);
        let blue = NSColor::colorWithSRGBRed_green_blue_alpha(0.224, 0.831, 1.0, 1.0);

        let this = mtm.alloc::<Self>().set_ivars(BottomFooterViewIvars {
            state: RefCell::new(FooterDrawState {
                tab: initial_tab,
                disk_show_data: false,
                net_show_data: false,
                smooth_phase: 0.0,
                snap: None,
            }),
            attrs_key_left: make_text_attrs(&key_font, &lbl, NSTextAlignment::Left),
            attrs_val_right: make_text_attrs(&val_font, &lbl, NSTextAlignment::Right),
            attrs_val_red: make_text_attrs(&val_font, &red, NSTextAlignment::Right),
            attrs_val_blue: make_text_attrs(&val_font, &blue, NSTextAlignment::Right),
            attrs_cap_center: make_text_attrs(&cap_font, &sec, NSTextAlignment::Center),
        });
        unsafe { msg_send![super(this), initWithFrame: frame] }
    }

    fn draw_str(
        text: &str,
        rect: CGRect,
        attrs: &NSDictionary<NSString, AnyObject>,
    ) {
        let ns = NSString::from_str(text);
        unsafe {
            let _: () = msg_send![&*ns, drawInRect: rect, withAttributes: attrs];
        }
    }

    fn draw_v_divider(ctx: &CGContext, x: f64, card: CGRect, dark: bool) {
        if dark {
            CGContext::set_rgb_fill_color(Some(ctx), 0.651, 0.651, 0.651, 1.0);
        } else {
            CGContext::set_rgb_fill_color(Some(ctx), 0.55, 0.55, 0.55, 1.0);
        }
        CGContext::fill_rect(
            Some(ctx),
            CGRect::new(
                CGPoint::new(x.floor(), card.origin.y + 0.5),
                CGSize::new(1.0, (card.size.height - 1.0).max(0.0)),
            ),
        );
    }

    fn draw_v_divider_with_left_notch(ctx: &CGContext, x: f64, notch_y: f64, card: CGRect, dark: bool) {
        let xr = x.floor() + 0.5;
        let notch_half_h = 7.0;
        let notch_w = 6.5;
        CGContext::begin_path(Some(ctx));
        CGContext::move_to_point(Some(ctx), xr, card.origin.y + 0.5);
        CGContext::add_line_to_point(Some(ctx), xr, notch_y - notch_half_h);
        CGContext::add_line_to_point(Some(ctx), xr - notch_w, notch_y);
        CGContext::add_line_to_point(Some(ctx), xr, notch_y + notch_half_h);
        CGContext::add_line_to_point(Some(ctx), xr, card.origin.y + card.size.height - 0.5);
        if dark {
            CGContext::set_rgb_stroke_color(Some(ctx), 0.651, 0.651, 0.651, 1.0);
        } else {
            CGContext::set_rgb_stroke_color(Some(ctx), 0.55, 0.55, 0.55, 1.0);
        }
        CGContext::set_line_width(Some(ctx), 1.0);
        CGContext::stroke_path(Some(ctx));
    }

    fn draw_h_divider(ctx: &CGContext, x: f64, y: f64, w: f64, dark: bool) {
        if dark {
            CGContext::set_rgb_fill_color(Some(ctx), 0.651, 0.651, 0.651, 1.0);
        } else {
            CGContext::set_rgb_fill_color(Some(ctx), 0.55, 0.55, 0.55, 1.0);
        }
        CGContext::fill_rect(
            Some(ctx),
            CGRect::new(CGPoint::new(x, y.round()), CGSize::new(w.max(0.0), 1.0)),
        );
    }

    fn draw_row(
        &self,
        ctx: &CGContext,
        dirty: CGRect,
        zone_x: f64,
        zone_w: f64,
        y: f64,
        key: &str,
        val: &str,
        tint: ValTint,
        divider_below: bool,
        dark: bool,
    ) {
        let row_rect = CGRect::new(CGPoint::new(zone_x, y - 3.0), CGSize::new(zone_w, 20.0));
        if !rects_intersect(dirty, row_rect) {
            return;
        }
        let pad = 10.0;
        let inner_w = (zone_w - pad * 2.0).max(40.0);
        let key_w = (inner_w * 0.63).min(116.0);
        let val_w = inner_w - key_w;
        let iv = self.ivars();
        let val_attrs = match tint {
            ValTint::Normal => &iv.attrs_val_right,
            ValTint::Red => &iv.attrs_val_red,
            ValTint::Blue => &iv.attrs_val_blue,
        };
        Self::draw_str(
            key,
            CGRect::new(CGPoint::new(zone_x + pad, y), CGSize::new(key_w, 15.0)),
            &iv.attrs_key_left,
        );
        Self::draw_str(
            val,
            CGRect::new(CGPoint::new(zone_x + pad + key_w, y), CGSize::new(val_w, 15.0)),
            val_attrs,
        );
        if divider_below {
            Self::draw_h_divider(ctx, zone_x + pad, y - 2.0, inner_w, dark);
        }
    }

    fn draw_zone_header(
        &self,
        ctx: &CGContext,
        dirty: CGRect,
        x: f64,
        w: f64,
        card: CGRect,
        title: &str,
        dark: bool,
    ) {
        let hdr_rect = CGRect::new(
            CGPoint::new(x, card.origin.y + card.size.height - 25.0),
            CGSize::new(w, 25.0),
        );
        if !rects_intersect(dirty, hdr_rect) {
            return;
        }
        let cap_y = card.origin.y + card.size.height - 20.5;
        Self::draw_str(
            title,
            CGRect::new(CGPoint::new(x + 6.0, cap_y), CGSize::new((w - 12.0).max(20.0), 14.0)),
            &self.ivars().attrs_cap_center,
        );
        Self::draw_h_divider(ctx, x + 10.0, card.origin.y + card.size.height - 24.0, (w - 20.0).max(0.0), dark);
    }

    #[allow(clippy::too_many_arguments)]
    fn draw_tab_contents(
        &self,
        ctx: &CGContext,
        card: CGRect,
        dirty: CGRect,
        dark: bool,
        tab: TabKind,
        disk_data: bool,
        net_data: bool,
        smooth_phase: f64,
        snap: Option<&SystemSnapshot>,
    ) {
        let cx = card.origin.x;
        let cy = card.origin.y;
        let cw = card.size.width;
        let ch = card.size.height;

        match tab {
            TabKind::Cpu => {
                // Exact Apple Activity Monitor CPU card: 198 | 184 | 198 inside 580pt centered card
                let side_w = (cw * 0.341).round();
                let mid_w = (cw - side_w * 2.0).max(120.0);
                let x1 = cx + side_w;
                let x2 = x1 + mid_w;

                Self::draw_v_divider(ctx, x1, card, dark);
                Self::draw_v_divider(ctx, x2, card, dark);

                let (sys, usr, idle, threads, procs, hist) = if let Some(s) = snap {
                    let threads_str = match s.cpu.total_threads {
                        Some(t) => format_count(t),
                        None => NO_VALUE.into(),
                    };
                    let procs_str = match s.cpu.total_processes {
                        Some(p) => format_count(p as u64),
                        None => NO_VALUE.into(),
                    };
                    (
                        format_pct_with_symbol(s.cpu.system_pct),
                        format_pct_with_symbol(s.cpu.user_pct),
                        format_pct_with_symbol(s.cpu.idle_pct),
                        threads_str,
                        procs_str,
                        s.history.cpu_total.clone(),
                    )
                } else {
                    (
                        NO_VALUE.into(),
                        NO_VALUE.into(),
                        NO_VALUE.into(),
                        NO_VALUE.into(),
                        NO_VALUE.into(),
                        Vec::new(),
                    )
                };

                self.draw_row(ctx, dirty, cx, side_w, cy + ch - 23.0, "System:", &sys, ValTint::Red, true, dark);
                self.draw_row(ctx, dirty, cx, side_w, cy + ch - 43.0, "User:", &usr, ValTint::Blue, true, dark);
                self.draw_row(ctx, dirty, cx, side_w, cy + ch - 63.0, "Idle:", &idle, ValTint::Normal, false, dark);

                self.draw_zone_header(ctx, dirty, x1, mid_w, card, "CPU LOAD", dark);
                draw_graph_with_phase(
                    ctx,
                    CGRect::new(
                        CGPoint::new(x1 + 1.0, cy + 1.0),
                        CGSize::new((mid_w - 2.0).max(20.0), (ch - 26.0).max(16.0)),
                    ),
                    &GraphData::CpuStacked(hist),
                    false,
                    smooth_phase,
                );

                self.draw_row(ctx, dirty, x2, side_w, cy + ch - 23.0, "Threads:", &threads, ValTint::Normal, true, dark);
                self.draw_row(ctx, dirty, x2, side_w, cy + ch - 43.0, "Processes:", &procs, ValTint::Normal, true, dark);
            }
            TabKind::Memory => {
                // Exact Apple Activity Monitor Memory card: x1=415.5, x2=607.5 inside 222..802 card
                let left_w = (cw * 0.3336).round();
                let mid_w = (cw * 0.3310).round();
                let right_w = (cw - left_w - mid_w).max(120.0);
                let x1 = cx + left_w;
                let x2 = x1 + mid_w;

                Self::draw_v_divider(ctx, x1, card, dark);
                // Apple's iconic `<` callout notch pointing left into `Memory Used:` (y = cy + ch - 36.0 = 68.0)
                Self::draw_v_divider_with_left_notch(ctx, x2, cy + ch - 36.0, card, dark);

                let (phys, used, cached, swap, app, wired, comp, hist) = if let Some(s) = snap {
                    (
                        format_bytes_mem(s.memory.total_memory),
                        format_bytes_mem(s.memory.memory_used),
                        format_bytes_mem(s.memory.cached_files),
                        format_bytes_mem(s.memory.swap_used),
                        format_bytes_mem(s.memory.app_memory),
                        format_bytes_mem(s.memory.wired_memory),
                        format_bytes_mem(s.memory.compressed_memory),
                        s.history.memory_pressure.clone(),
                    )
                } else {
                    (
                        NO_VALUE.into(),
                        NO_VALUE.into(),
                        NO_VALUE.into(),
                        NO_VALUE.into(),
                        NO_VALUE.into(),
                        NO_VALUE.into(),
                        NO_VALUE.into(),
                        Vec::new(),
                    )
                };

                self.draw_zone_header(ctx, dirty, cx, left_w, card, "MEMORY PRESSURE", dark);
                draw_graph_with_phase(
                    ctx,
                    CGRect::new(
                        CGPoint::new(cx + 1.0, cy + 1.0),
                        CGSize::new((left_w - 2.0).max(20.0), (ch - 26.0).max(16.0)),
                    ),
                    &GraphData::MemoryPressure(hist),
                    false,
                    smooth_phase,
                );

                // Middle zone: 4 rows at exact measured Apple Y coordinates (dividers at 79, 59, 39)
                self.draw_row(ctx, dirty, x1, mid_w, cy + ch - 23.0, "Physical Memory:", &phys, ValTint::Normal, true, dark);
                self.draw_row(ctx, dirty, x1, mid_w, cy + ch - 43.0, "Memory Used:", &used, ValTint::Normal, true, dark);
                self.draw_row(ctx, dirty, x1, mid_w, cy + ch - 63.0, "Cached Files:", &cached, ValTint::Normal, true, dark);
                self.draw_row(ctx, dirty, x1, mid_w, cy + ch - 83.0, "Swap Used:", &swap, ValTint::Normal, false, dark);

                // Right zone: 3 rows vertically centered at exact Apple Y coordinates (69, 51, 33), ZERO dividers
                self.draw_row(ctx, dirty, x2, right_w, cy + ch - 35.0, "App Memory:", &app, ValTint::Normal, false, dark);
                self.draw_row(ctx, dirty, x2, right_w, cy + ch - 53.0, "Wired Memory:", &wired, ValTint::Normal, false, dark);
                self.draw_row(ctx, dirty, x2, right_w, cy + ch - 71.0, "Compressed:", &comp, ValTint::Normal, false, dark);
            }
            TabKind::Energy => {
                // Exact Apple Activity Monitor Energy card:
                // Left: ENERGY IMPACT | Middle: Battery stats (rows 1..3) | Right: BATTERY (Last 12 hours)
                let side_w = (cw * 0.341).round();
                let mid_w = (cw - side_w * 2.0).max(120.0);
                let x1 = cx + side_w;
                let x2 = x1 + mid_w;

                Self::draw_v_divider(ctx, x1, card, dark);
                Self::draw_v_divider(ctx, x2, card, dark);

                let (e_hist, b_hist, charge, rem_k, rem_v, src_k, src_v) = if let Some(s) = snap {
                    if s.energy.has_battery {
                        let charge = format!("{:.0}%", s.energy.battery_pct);
                        let (rk, rv, sk) = if s.energy.on_ac_power {
                            if s.energy.is_charged {
                                ("Power status:", "Charged".to_string(), "Time on AC:")
                            } else if let Some(m) = s.energy.time_remaining_mins {
                                ("Time until full:", format_duration_hm((m as u64) * 60), "Time on AC:")
                            } else {
                                ("Power status:", "Charging".to_string(), "Time on AC:")
                            }
                        } else {
                            let rv = s
                                .energy
                                .time_remaining_mins
                                .map(|m| format_duration_hm((m as u64) * 60))
                                .unwrap_or_else(|| "Calculating…".into());
                            ("Time remaining:", rv, "Time on battery:")
                        };
                        (
                            s.history.energy_impact.clone(),
                            s.history.battery_pct.clone(),
                            charge,
                            rk,
                            rv,
                            sk,
                            format_duration_hm(s.energy.time_on_current_source_secs),
                        )
                    } else {
                        (
                            s.history.energy_impact.clone(),
                            s.history.battery_pct.clone(),
                            "AC Power".into(),
                            "Power status:",
                            NO_VALUE.into(),
                            "Time on AC:",
                            NO_VALUE.into(),
                        )
                    }
                } else {
                    (
                        Vec::new(),
                        Vec::new(),
                        NO_VALUE.into(),
                        "Time remaining:",
                        NO_VALUE.into(),
                        "Time on AC:",
                        NO_VALUE.into(),
                    )
                };

                self.draw_zone_header(ctx, dirty, cx, side_w, card, "ENERGY IMPACT", dark);
                draw_graph_with_phase(
                    ctx,
                    CGRect::new(
                        CGPoint::new(cx + 1.0, cy + 1.0),
                        CGSize::new((side_w - 2.0).max(20.0), (ch - 25.0).max(16.0)),
                    ),
                    &GraphData::SingleArea {
                        values: e_hist,
                        fixed_max: None,
                        r: 0.96,
                        g: 0.65,
                        b: 0.14,
                    },
                    false,
                    smooth_phase,
                );

                // Middle zone: optional Apple Silicon IOReport live SoC Watts + battery stats!
                if let Some(soc) = snap
                    .and_then(|s| s.soc)
                    .filter(|s| s.total_watts.is_finite() && s.total_watts >= 0.01)
                {
                    let soc_val = format!("{:.1} W", soc.total_watts);
                    self.draw_row(ctx, dirty, x1, mid_w, cy + ch - 23.0, "SoC power:", &soc_val, ValTint::Blue, true, dark);
                }
                self.draw_row(ctx, dirty, x1, mid_w, cy + ch - 43.0, "Remaining charge:", &charge, ValTint::Normal, true, dark);
                self.draw_row(ctx, dirty, x1, mid_w, cy + ch - 63.0, rem_k, &rem_v, ValTint::Normal, true, dark);
                self.draw_row(ctx, dirty, x1, mid_w, cy + ch - 83.0, src_k, &src_v, ValTint::Normal, false, dark);

                // Right zone: full-width green BATTERY (Last 12 hours) graph
                self.draw_zone_header(ctx, dirty, x2, side_w, card, "BATTERY (Last 12 hours)", dark);
                draw_graph_with_phase(
                    ctx,
                    CGRect::new(
                        CGPoint::new(x2 + 1.0, cy + 1.0),
                        CGSize::new((side_w - 2.0).max(20.0), (ch - 26.0).max(16.0)),
                    ),
                    &GraphData::SingleArea {
                        values: b_hist,
                        fixed_max: Some(100.0),
                        r: 0.22,
                        g: 0.80,
                        b: 0.36,
                    },
                    false,
                    smooth_phase,
                );
            }
            TabKind::Disk => {
                // Exact Apple Activity Monitor Disk card: 196 | 197 | 196 inside 589pt centered card
                let side_w = (cw * 0.333).round();
                let mid_w = (cw - side_w * 2.0).max(120.0);
                let x1 = cx + side_w;
                let x2 = x1 + mid_w;

                Self::draw_v_divider(ctx, x1, card, dark);
                Self::draw_v_divider(ctx, x2, card, dark);
                Self::draw_h_divider(ctx, x1 + 10.0, cy + ch - 24.0, (mid_w - 20.0).max(0.0), dark);

                let (ri, wo, ris, wos, dr, dw, drs, dws, pts) = if let Some(s) = snap {
                    (
                        format_count(s.disk.reads_in_ops),
                        format_count(s.disk.writes_out_ops),
                        format_count(s.disk.reads_per_sec.max(0.0).round() as u64),
                        format_count(s.disk.writes_per_sec.max(0.0).round() as u64),
                        format_bytes_si(s.disk.data_read_bytes),
                        format_bytes_si(s.disk.data_written_bytes),
                        format_bytes_si(s.disk.read_bytes_per_sec.max(0.0) as u64),
                        format_bytes_si(s.disk.write_bytes_per_sec.max(0.0) as u64),
                        if disk_data {
                            s.history.disk_data.clone()
                        } else {
                            s.history.disk_io.clone()
                        },
                    )
                } else {
                    (
                        NO_VALUE.into(),
                        NO_VALUE.into(),
                        NO_VALUE.into(),
                        NO_VALUE.into(),
                        NO_VALUE.into(),
                        NO_VALUE.into(),
                        NO_VALUE.into(),
                        NO_VALUE.into(),
                        Vec::new(),
                    )
                };

                // Match Apple tinting: rate rows (/sec) carry blue/red for the active graph mode!
                let io_in_tint = if !disk_data { ValTint::Blue } else { ValTint::Normal };
                let io_out_tint = if !disk_data { ValTint::Red } else { ValTint::Normal };
                let data_in_tint = if disk_data { ValTint::Blue } else { ValTint::Normal };
                let data_out_tint = if disk_data { ValTint::Red } else { ValTint::Normal };

                self.draw_row(ctx, dirty, cx, side_w, cy + ch - 23.0, "Reads in:", &ri, ValTint::Normal, true, dark);
                self.draw_row(ctx, dirty, cx, side_w, cy + ch - 43.0, "Writes out:", &wo, ValTint::Normal, true, dark);
                self.draw_row(ctx, dirty, cx, side_w, cy + ch - 63.0, "Reads in/sec:", &ris, io_in_tint, true, dark);
                self.draw_row(ctx, dirty, cx, side_w, cy + ch - 83.0, "Writes out/sec:", &wos, io_out_tint, false, dark);

                draw_graph_with_phase(
                    ctx,
                    CGRect::new(
                        CGPoint::new(x1 + 1.0, cy + 1.0),
                        CGSize::new((mid_w - 2.0).max(20.0), (ch - 26.0).max(16.0)),
                    ),
                    &GraphData::DualSeries {
                        points: pts,
                        a_rgb: (0.224, 0.831, 1.0),
                        b_rgb: (1.0, 0.255, 0.271),
                    },
                    false,
                    smooth_phase,
                );

                self.draw_row(ctx, dirty, x2, side_w, cy + ch - 23.0, "Data read:", &dr, ValTint::Normal, true, dark);
                self.draw_row(ctx, dirty, x2, side_w, cy + ch - 43.0, "Data written:", &dw, ValTint::Normal, true, dark);
                self.draw_row(ctx, dirty, x2, side_w, cy + ch - 63.0, "Data read/sec:", &drs, data_in_tint, true, dark);
                self.draw_row(ctx, dirty, x2, side_w, cy + ch - 83.0, "Data written/sec:", &dws, data_out_tint, false, dark);
            }
            TabKind::Network => {
                // Exact Apple Activity Monitor Network card: 196 | 197 | 196 inside 589pt centered card
                let side_w = (cw * 0.333).round();
                let mid_w = (cw - side_w * 2.0).max(120.0);
                let x1 = cx + side_w;
                let x2 = x1 + mid_w;

                Self::draw_v_divider(ctx, x1, card, dark);
                Self::draw_v_divider(ctx, x2, card, dark);
                Self::draw_h_divider(ctx, x1 + 10.0, cy + ch - 24.0, (mid_w - 20.0).max(0.0), dark);

                let (pi, po, pis, pos, rcvd, sent, down, up, pts) = if let Some(s) = snap {
                    (
                        format_count(s.network.packets_in),
                        format_count(s.network.packets_out),
                        format_count(s.network.packets_in_per_sec.max(0.0).round() as u64),
                        format_count(s.network.packets_out_per_sec.max(0.0).round() as u64),
                        format_bytes_si(s.network.data_received_bytes),
                        format_bytes_si(s.network.data_sent_bytes),
                        format_rate_si(s.network.download_bytes_per_sec),
                        format_rate_si(s.network.upload_bytes_per_sec),
                        if net_data {
                            s.history.net_data.clone()
                        } else {
                            s.history.net_packets.clone()
                        },
                    )
                } else {
                    (
                        NO_VALUE.into(),
                        NO_VALUE.into(),
                        NO_VALUE.into(),
                        NO_VALUE.into(),
                        NO_VALUE.into(),
                        NO_VALUE.into(),
                        NO_VALUE.into(),
                        NO_VALUE.into(),
                        Vec::new(),
                    )
                };

                let pkt_in_tint = if !net_data { ValTint::Blue } else { ValTint::Normal };
                let pkt_out_tint = if !net_data { ValTint::Red } else { ValTint::Normal };
                let data_in_tint = if net_data { ValTint::Blue } else { ValTint::Normal };
                let data_out_tint = if net_data { ValTint::Red } else { ValTint::Normal };

                self.draw_row(ctx, dirty, cx, side_w, cy + ch - 23.0, "Packets in:", &pi, ValTint::Normal, true, dark);
                self.draw_row(ctx, dirty, cx, side_w, cy + ch - 43.0, "Packets out:", &po, ValTint::Normal, true, dark);
                self.draw_row(ctx, dirty, cx, side_w, cy + ch - 63.0, "Packets in/sec:", &pis, pkt_in_tint, true, dark);
                self.draw_row(ctx, dirty, cx, side_w, cy + ch - 83.0, "Packets out/sec:", &pos, pkt_out_tint, false, dark);

                draw_graph_with_phase(
                    ctx,
                    CGRect::new(
                        CGPoint::new(x1 + 1.0, cy + 1.0),
                        CGSize::new((mid_w - 2.0).max(20.0), (ch - 26.0).max(16.0)),
                    ),
                    &GraphData::DualSeries {
                        points: pts,
                        a_rgb: (0.224, 0.831, 1.0),
                        b_rgb: (1.0, 0.255, 0.271),
                    },
                    false,
                    smooth_phase,
                );

                self.draw_row(ctx, dirty, x2, side_w, cy + ch - 23.0, "Data received:", &rcvd, ValTint::Normal, true, dark);
                self.draw_row(ctx, dirty, x2, side_w, cy + ch - 43.0, "Data sent:", &sent, ValTint::Normal, true, dark);
                self.draw_row(ctx, dirty, x2, side_w, cy + ch - 63.0, "Download:", &down, data_in_tint, true, dark);
                self.draw_row(ctx, dirty, x2, side_w, cy + ch - 83.0, "Upload:", &up, data_out_tint, false, dark);
            }
        }
    }
}

pub struct BottomPanel {
    pub root: Retained<BottomFooterView>,
    disk_popup: Retained<NSPopUpButton>,
    net_popup: Retained<NSPopUpButton>,
}

impl BottomPanel {
    pub fn new(mtm: MainThreadMarker, width: f64, target: &AnyObject, initial_tab: TabKind) -> Self {
        let h = 117.0;
        let frame = CGRect::new(CGPoint::ZERO, CGSize::new(width, h));
        let root = BottomFooterView::new(mtm, frame, initial_tab);
        crate::ui::optimize_non_hdr_layer(&root);
        root.setAutoresizingMask(
            NSAutoresizingMaskOptions::ViewWidthSizable | NSAutoresizingMaskOptions::ViewMaxYMargin,
        );

        // Native NSPopUpButton snugly centered inside the card's middle header bar for Disk (IO / DATA)
        let disk_popup = NSPopUpButton::initWithFrame_pullsDown(
            mtm.alloc(),
            CGRect::new(CGPoint::new(width * 0.5 - 26.0, 81.5), CGSize::new(52.0, 20.0)),
            false,
        );
        disk_popup.setBordered(false);
        disk_popup.setControlSize(NSControlSize::Small);
        disk_popup.setFont(Some(&NSFont::systemFontOfSize_weight(9.5, unsafe {
            NSFontWeightSemibold
        })));
        disk_popup.addItemWithTitle(&NSString::from_str("IO"));
        disk_popup.addItemWithTitle(&NSString::from_str("DATA"));
        disk_popup.setAutoresizingMask(
            NSAutoresizingMaskOptions::ViewMinXMargin | NSAutoresizingMaskOptions::ViewMaxXMargin,
        );
        unsafe {
            disk_popup.setTarget(Some(target));
            disk_popup.setAction(Some(sel!(diskGraphPopupChanged:)));
        }
        root.addSubview(&disk_popup);

        // Native NSPopUpButton snugly centered inside the card's middle header bar for Network (PACKETS / DATA)
        let net_popup = NSPopUpButton::initWithFrame_pullsDown(
            mtm.alloc(),
            CGRect::new(CGPoint::new(width * 0.5 - 39.0, 81.5), CGSize::new(78.0, 20.0)),
            false,
        );
        net_popup.setBordered(false);
        net_popup.setControlSize(NSControlSize::Small);
        net_popup.setFont(Some(&NSFont::systemFontOfSize_weight(9.5, unsafe {
            NSFontWeightSemibold
        })));
        net_popup.addItemWithTitle(&NSString::from_str("PACKETS"));
        net_popup.addItemWithTitle(&NSString::from_str("DATA"));
        net_popup.setAutoresizingMask(
            NSAutoresizingMaskOptions::ViewMinXMargin | NSAutoresizingMaskOptions::ViewMaxXMargin,
        );
        unsafe {
            net_popup.setTarget(Some(target));
            net_popup.setAction(Some(sel!(netGraphPopupChanged:)));
        }
        root.addSubview(&net_popup);

        let panel = Self {
            root,
            disk_popup,
            net_popup,
        };
        panel.set_tab(initial_tab);
        panel
    }

    pub fn set_tab(&self, tab: TabKind) {
        self.root.ivars().state.borrow_mut().tab = tab;
        self.disk_popup.setHidden(tab != TabKind::Disk);
        self.net_popup.setHidden(tab != TabKind::Network);
        self.root.setNeedsDisplay(true);
    }

    pub fn set_disk_show_data(&self, show_data: bool) {
        self.root.ivars().state.borrow_mut().disk_show_data = show_data;
        self.disk_popup.selectItemAtIndex(if show_data { 1 } else { 0 });
        self.root.setNeedsDisplay(true);
    }

    pub fn set_net_show_data(&self, show_data: bool) {
        self.root.ivars().state.borrow_mut().net_show_data = show_data;
        self.net_popup.selectItemAtIndex(if show_data { 1 } else { 0 });
        self.root.setNeedsDisplay(true);
    }

    pub fn update(&self, snap: &Arc<SystemSnapshot>) {
        let tab = {
            let mut st = self.root.ivars().state.borrow_mut();
            st.snap = Some(Arc::clone(snap));
            st.smooth_phase = 0.0;
            st.tab
        };
        let b = self.root.bounds();
        let target_w = match tab {
            TabKind::Disk | TabKind::Network => 590.0,
            _ => 580.0,
        };
        let card_w = (b.size.width - 28.0).clamp(360.0, target_w);
        let card_x = ((b.size.width - card_w) * 0.5).floor();
        let card_h = (b.size.height - 27.0).clamp(60.0, 90.0);
        // Only invalidate the centered card rect (never the static outer margins or top hairline).
        self.root.setNeedsDisplayInRect(CGRect::new(
            CGPoint::new(card_x, 14.0),
            CGSize::new(card_w, card_h),
        ));
    }

    /// Updates ProMotion 120 Hz sub-interval smooth scroll phase and dirties ONLY the
    /// centered graph rectangle (skipping all 15 CoreText `NSStringDrawing` text draws at 120 Hz!).
    pub fn set_smooth_phase(&self, phase: f64) {
        let tab = {
            let mut st = self.root.ivars().state.borrow_mut();
            st.smooth_phase = phase.clamp(0.0, 1.0);
            st.tab
        };
        let b = self.root.bounds();
        let target_w = match tab {
            TabKind::Disk | TabKind::Network => 590.0,
            _ => 580.0,
        };
        let card_w = (b.size.width - 28.0).clamp(360.0, target_w);
        let card_x = ((b.size.width - card_w) * 0.5).floor();
        let card_h = (b.size.height - 27.0).clamp(60.0, 90.0);
        let graph_rect = match tab {
            TabKind::Memory => {
                let left_w = (card_w * 0.3336).round();
                CGRect::new(
                    CGPoint::new(card_x + 1.5, 15.0),
                    CGSize::new((left_w - 3.0).max(20.0), (card_h - 26.0).max(16.0)),
                )
            }
            TabKind::Energy => {
                // Energy has graphs on left & right with battery text in the middle; dirty only the 2 graphs!
                let side_w = (card_w * 0.341).round();
                let mid_w = (card_w - side_w * 2.0).max(120.0);
                self.root.setNeedsDisplayInRect(CGRect::new(
                    CGPoint::new(card_x + 1.5, 15.0),
                    CGSize::new((side_w - 3.0).max(20.0), (card_h - 26.0).max(16.0)),
                ));
                self.root.setNeedsDisplayInRect(CGRect::new(
                    CGPoint::new(card_x + side_w + mid_w + 1.5, 15.0),
                    CGSize::new((side_w - 3.0).max(20.0), (card_h - 26.0).max(16.0)),
                ));
                return;
            }
            _ => {
                let side_w = (card_w * 0.341).round();
                let mid_w = (card_w - side_w * 2.0).max(120.0);
                CGRect::new(
                    CGPoint::new(card_x + side_w + 1.0, 15.0),
                    CGSize::new((mid_w - 2.0).max(20.0), (card_h - 26.0).max(16.0)),
                )
            }
        };
        self.root.setNeedsDisplayInRect(graph_rect);
    }
}
