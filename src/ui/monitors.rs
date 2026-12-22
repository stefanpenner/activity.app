//! Floating auxiliary monitor windows matching macOS Activity Monitor's Window menu:
//! - CPU Usage (`Cmd+2`): Compact per-core vertical segmented meters (P/E cluster grouped)
//! - CPU History (`Cmd+3`): Grid of per-core scrolling System/User graphs
//! - GPU History (`Cmd+4`): Scrolling GPU Device/Renderer/Tiler graph + Model & Memory
//! - Apple Silicon HUD (`Cmd+5`): Translucent HUD with live SoC Watts, P/E/GPU MHz clocks,
//!   52-sensor Die & SSD °C temperatures, thermal state, and Metal Unified GPU working set.
//! + Live CoreGraphics Dock Tile updater.

use crate::format::{format_bytes_mem, format_pct_with_symbol};
use crate::model::{CpuTopology, DockIconMode, SystemSnapshot};
use crate::ui::graphs::{GraphData, GraphView};
use objc2::rc::Retained;
use objc2::{define_class, msg_send, DeclaredClass, MainThreadOnly};
use objc2_app_kit::{
    NSApplication, NSAutoresizingMaskOptions, NSBackingStoreType, NSColor, NSFloatingWindowLevel,
    NSFont, NSFontWeightBold, NSFontWeightMedium, NSFontWeightRegular, NSFontWeightSemibold,
    NSGraphicsContext, NSNormalWindowLevel, NSPanel, NSTextAlignment, NSTextField, NSView,
    NSVisualEffectBlendingMode, NSVisualEffectMaterial, NSVisualEffectState, NSVisualEffectView,
    NSWindowStyleMask,
};
use objc2_core_foundation::{CGPoint, CGRect, CGSize};
use objc2_core_graphics::CGContext;
use objc2_foundation::{MainThreadMarker, NSProcessInfo, NSProcessInfoThermalState, NSRect, NSString};
use std::cell::Cell;

struct HudBarIvars {
    fraction: Cell<f64>,
    rgb: Cell<(f64, f64, f64)>,
}

define_class!(
    #[unsafe(super(NSView))]
    #[thread_kind = MainThreadOnly]
    #[ivars = HudBarIvars]
    struct HudBarView;

    impl HudBarView {
        #[unsafe(method(isOpaque))]
        fn is_opaque(&self) -> bool {
            false
        }

        #[unsafe(method(drawRect:))]
        fn draw_rect(&self, _dirty: NSRect) {
            let b = self.bounds();
            if b.size.width <= 2.0 || b.size.height <= 2.0 {
                return;
            }
            let Some(gc) = NSGraphicsContext::currentContext() else {
                return;
            };
            let ctx = gc.CGContext();
            let r = (b.size.height * 0.5).min(4.0);

            // Track
            CGContext::set_rgb_fill_color(Some(&ctx), 0.5, 0.5, 0.55, 0.22);
            fill_pill(&ctx, b, r);

            // Fill
            let frac = self.ivars().fraction.get().clamp(0.0, 1.0);
            if frac > 0.005 {
                let fw = (b.size.width * frac).max(b.size.height);
                let fill_rect = CGRect::new(b.origin, CGSize::new(fw.min(b.size.width), b.size.height));
                let (cr, cg, cb) = self.ivars().rgb.get();
                CGContext::set_rgb_fill_color(Some(&ctx), cr, cg, cb, 0.92);
                fill_pill(&ctx, fill_rect, r);
            }
        }
    }
);

impl HudBarView {
    fn new(mtm: MainThreadMarker, frame: NSRect, rgb: (f64, f64, f64)) -> Retained<Self> {
        let this = mtm.alloc::<Self>().set_ivars(HudBarIvars {
            fraction: Cell::new(0.0),
            rgb: Cell::new(rgb),
        });
        let v: Retained<Self> = unsafe { msg_send![super(this), initWithFrame: frame] };
        crate::ui::optimize_non_hdr_layer(&v);
        v
    }

    fn set_fraction(&self, frac: f64, rgb: Option<(f64, f64, f64)>) {
        self.ivars()
            .fraction
            .set(if frac.is_finite() { frac.clamp(0.0, 1.0) } else { 0.0 });
        if let Some(c) = rgb {
            self.ivars().rgb.set(c);
        }
        self.setNeedsDisplay(true);
    }
}

fn fill_pill(ctx: &CGContext, rect: CGRect, radius: f64) {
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
    CGContext::fill_path(Some(ctx));
}

struct AppleSiliconHud {
    panel: Retained<NSPanel>,
    chip_lbl: Retained<NSTextField>,
    thermal_lbl: Retained<NSTextField>,
    watts_total_lbl: Retained<NSTextField>,
    watts_split_lbl: Retained<NSTextField>,
    watts_graph: Retained<GraphView>,
    pcore_clk_lbl: Retained<NSTextField>,
    ecore_clk_lbl: Retained<NSTextField>,
    gpu_clk_lbl: Retained<NSTextField>,
    die_temp_lbl: Retained<NSTextField>,
    ssd_temp_lbl: Retained<NSTextField>,
    vram_val_lbl: Retained<NSTextField>,
    vram_bar: Retained<HudBarView>,
}

pub struct AuxiliaryMonitors {
    cpu_usage_panel: Option<(Retained<NSPanel>, Retained<GraphView>, Retained<NSTextField>)>,
    cpu_history_panel: Option<(Retained<NSPanel>, Vec<Retained<GraphView>>)>,
    gpu_history_panel: Option<(Retained<NSPanel>, Retained<GraphView>, Retained<NSTextField>)>,
    apple_silicon_hud: Option<AppleSiliconHud>,
    dock_graph: Option<Retained<GraphView>>,
    keep_on_top: bool,
}

impl AuxiliaryMonitors {
    pub fn new(keep_on_top: bool) -> Self {
        Self {
            cpu_usage_panel: None,
            cpu_history_panel: None,
            gpu_history_panel: None,
            apple_silicon_hud: None,
            dock_graph: None,
            keep_on_top,
        }
    }

    pub fn has_visible_monitor(&self) -> bool {
        self.cpu_usage_panel.as_ref().is_some_and(|(p, _, _)| p.isVisible())
            || self.cpu_history_panel.as_ref().is_some_and(|(p, _)| p.isVisible())
            || self.gpu_history_panel.as_ref().is_some_and(|(p, _, _)| p.isVisible())
            || self.is_apple_silicon_hud_visible()
    }

    pub fn is_gpu_history_visible(&self) -> bool {
        self.gpu_history_panel.as_ref().is_some_and(|(p, _, _)| p.isVisible())
    }

    pub fn is_apple_silicon_hud_visible(&self) -> bool {
        self.apple_silicon_hud.as_ref().is_some_and(|h| h.panel.isVisible())
    }

    pub fn close_all(&self) {
        if let Some((ref p, _, _)) = self.cpu_usage_panel {
            p.orderOut(None);
        }
        if let Some((ref p, _)) = self.cpu_history_panel {
            p.orderOut(None);
        }
        if let Some((ref p, _, _)) = self.gpu_history_panel {
            p.orderOut(None);
        }
        if let Some(ref hud) = self.apple_silicon_hud {
            hud.panel.orderOut(None);
        }
    }

    pub fn set_keep_on_top(&mut self, keep: bool) {
        self.keep_on_top = keep;
        let level = if keep {
            NSFloatingWindowLevel
        } else {
            NSNormalWindowLevel
        };
        if let Some((ref p, _, _)) = self.cpu_usage_panel {
            p.setLevel(level);
        }
        if let Some((ref p, _)) = self.cpu_history_panel {
            p.setLevel(level);
        }
        if let Some(ref hud) = self.apple_silicon_hud {
            hud.panel.setLevel(NSFloatingWindowLevel);
        }
    }

    pub fn show_cpu_usage(&mut self, mtm: MainThreadMarker, topo: &CpuTopology) -> Retained<NSPanel> {
        if let Some((ref p, _, _)) = self.cpu_usage_panel {
            return p.clone();
        }
        let w = (topo.total_cores as f64 * 18.0 + 40.0).clamp(240.0, 520.0);
        let h = 150.0;
        let rect = CGRect::new(CGPoint::new(100.0, 620.0), CGSize::new(w, h));
        let style = NSWindowStyleMask::Titled
            | NSWindowStyleMask::Closable
            | NSWindowStyleMask::Resizable
            | NSWindowStyleMask::UtilityWindow;
        let panel = NSPanel::initWithContentRect_styleMask_backing_defer(
            mtm.alloc(),
            rect,
            style,
            NSBackingStoreType::Buffered,
            false,
        );
        panel.setTitle(&NSString::from_str("CPU Usage"));
        unsafe { panel.setReleasedWhenClosed(false) };
        panel.setLevel(if self.keep_on_top {
            NSFloatingWindowLevel
        } else {
            NSNormalWindowLevel
        });

        let root = NSView::initWithFrame(mtm.alloc(), CGRect::new(CGPoint::ZERO, rect.size));
        let graph = GraphView::new(
            mtm,
            CGRect::new(CGPoint::new(10.0, 26.0), CGSize::new(w - 20.0, h - 36.0)),
            GraphData::CoreBars {
                cores: Vec::new(),
                perf_cores: topo.perf_cores,
                compact_dock: false,
            },
            true,
        );
        graph.setAutoresizingMask(
            NSAutoresizingMaskOptions::ViewWidthSizable
                | NSAutoresizingMaskOptions::ViewHeightSizable,
        );
        root.addSubview(&graph);

        let caption_text = if topo.eff_cores > 0 {
            format!(
                "{} {}  |  {} {}",
                topo.perf_cores, topo.perf_name, topo.eff_cores, topo.eff_name
            )
        } else {
            format!("{} Cores", topo.total_cores)
        };
        let caption = NSTextField::labelWithString(&NSString::from_str(&caption_text), mtm);
        caption.setFrame(CGRect::new(CGPoint::new(10.0, 5.0), CGSize::new(w - 20.0, 16.0)));
        caption.setFont(Some(&NSFont::monospacedDigitSystemFontOfSize_weight(
            10.5,
            unsafe { NSFontWeightSemibold },
        )));
        caption.setTextColor(Some(&NSColor::secondaryLabelColor()));
        caption.setAlignment(NSTextAlignment::Center);
        caption.setAutoresizingMask(NSAutoresizingMaskOptions::ViewWidthSizable);
        root.addSubview(&caption);

        panel.setContentView(Some(&root));
        let ret = panel.clone();
        self.cpu_usage_panel = Some((panel, graph, caption));
        ret
    }

    pub fn show_cpu_history(&mut self, mtm: MainThreadMarker, topo: &CpuTopology) -> Retained<NSPanel> {
        if let Some((ref p, _)) = self.cpu_history_panel {
            return p.clone();
        }
        let n = topo.total_cores.max(1);
        let cols = if n <= 4 { 2 } else if n <= 8 { 2 } else { 4 };
        let rows = (n + cols - 1) / cols;
        let cell_w = 190.0;
        let cell_h = 84.0;
        let pad = 10.0;
        let w = (cols as f64) * cell_w + pad * 2.0;
        let h = (rows as f64) * cell_h + pad * 2.0;

        let rect = CGRect::new(CGPoint::new(120.0, 260.0), CGSize::new(w, h));
        let style = NSWindowStyleMask::Titled
            | NSWindowStyleMask::Closable
            | NSWindowStyleMask::Resizable
            | NSWindowStyleMask::UtilityWindow;
        let panel = NSPanel::initWithContentRect_styleMask_backing_defer(
            mtm.alloc(),
            rect,
            style,
            NSBackingStoreType::Buffered,
            false,
        );
        panel.setTitle(&NSString::from_str("CPU History"));
        unsafe { panel.setReleasedWhenClosed(false) };
        panel.setLevel(if self.keep_on_top {
            NSFloatingWindowLevel
        } else {
            NSNormalWindowLevel
        });

        let root = NSView::initWithFrame(mtm.alloc(), CGRect::new(CGPoint::ZERO, rect.size));
        let mut graphs = Vec::with_capacity(n);

        for i in 0..n {
            let r = i / cols;
            let c = i % cols;
            let x = pad + (c as f64) * cell_w + 4.0;
            let y = h - pad - ((r + 1) as f64) * cell_h + 4.0;

            let cluster = if topo.eff_cores > 0 {
                if i < topo.perf_cores {
                    format!("Core {} — {}", i + 1, topo.perf_name)
                } else {
                    format!("Core {} — {}", i + 1, topo.eff_name)
                }
            } else {
                format!("Core {}", i + 1)
            };

            let lbl = NSTextField::labelWithString(&NSString::from_str(&cluster), mtm);
            lbl.setFrame(CGRect::new(
                CGPoint::new(x, y + cell_h - 22.0),
                CGSize::new(cell_w - 10.0, 14.0),
            ));
            lbl.setFont(Some(&NSFont::systemFontOfSize_weight(10.0, unsafe {
                NSFontWeightSemibold
            })));
            lbl.setTextColor(Some(&NSColor::secondaryLabelColor()));
            root.addSubview(&lbl);

            let gv = GraphView::new(
                mtm,
                CGRect::new(CGPoint::new(x, y), CGSize::new(cell_w - 10.0, cell_h - 24.0)),
                GraphData::CpuStacked(Vec::new()),
                true,
            );
            root.addSubview(&gv);
            graphs.push(gv);
        }

        panel.setContentView(Some(&root));
        let ret = panel.clone();
        self.cpu_history_panel = Some((panel, graphs));
        ret
    }

    pub fn show_gpu_history(&mut self, mtm: MainThreadMarker) -> Retained<NSPanel> {
        if let Some((ref p, _, _)) = self.gpu_history_panel {
            return p.clone();
        }
        let w = 440.0;
        let h = 190.0;
        let rect = CGRect::new(CGPoint::new(160.0, 220.0), CGSize::new(w, h));
        let style = NSWindowStyleMask::Titled
            | NSWindowStyleMask::Closable
            | NSWindowStyleMask::Resizable
            | NSWindowStyleMask::UtilityWindow;
        let panel = NSPanel::initWithContentRect_styleMask_backing_defer(
            mtm.alloc(),
            rect,
            style,
            NSBackingStoreType::Buffered,
            false,
        );
        panel.setTitle(&NSString::from_str("GPU History"));
        unsafe { panel.setReleasedWhenClosed(false) };

        let root = NSView::initWithFrame(mtm.alloc(), CGRect::new(CGPoint::ZERO, rect.size));
        let header = NSTextField::labelWithString(&NSString::from_str("GPU"), mtm);
        header.setFrame(CGRect::new(CGPoint::new(12.0, h - 28.0), CGSize::new(w - 24.0, 18.0)));
        header.setFont(Some(&NSFont::monospacedDigitSystemFontOfSize_weight(
            11.5,
            unsafe { NSFontWeightSemibold },
        )));
        header.setAutoresizingMask(
            NSAutoresizingMaskOptions::ViewWidthSizable
                | NSAutoresizingMaskOptions::ViewMinYMargin,
        );
        root.addSubview(&header);

        let gv = GraphView::new(
            mtm,
            CGRect::new(CGPoint::new(12.0, 12.0), CGSize::new(w - 24.0, h - 46.0)),
            GraphData::GpuHistory(Vec::new()),
            true,
        );
        gv.setAutoresizingMask(
            NSAutoresizingMaskOptions::ViewWidthSizable
                | NSAutoresizingMaskOptions::ViewHeightSizable,
        );
        root.addSubview(&gv);

        panel.setContentView(Some(&root));
        let ret = panel.clone();
        self.gpu_history_panel = Some((panel, gv, header));
        ret
    }

    pub fn show_apple_silicon_hud(&mut self, mtm: MainThreadMarker) -> Retained<NSPanel> {
        if let Some(ref hud) = self.apple_silicon_hud {
            return hud.panel.clone();
        }
        let w = 392.0;
        let h = 286.0;
        let rect = CGRect::new(CGPoint::new(200.0, 260.0), CGSize::new(w, h));
        let style = NSWindowStyleMask::Titled
            | NSWindowStyleMask::Closable
            | NSWindowStyleMask::UtilityWindow;
        let panel = NSPanel::initWithContentRect_styleMask_backing_defer(
            mtm.alloc(),
            rect,
            style,
            NSBackingStoreType::Buffered,
            false,
        );
        panel.setTitle(&NSString::from_str("Apple Silicon HUD"));
        unsafe { panel.setReleasedWhenClosed(false) };
        panel.setLevel(NSFloatingWindowLevel);
        panel.setMovableByWindowBackground(true);

        // Native translucent HUD backdrop (automatically inherits macOS Liquid Glass styling)
        let root = NSVisualEffectView::initWithFrame(
            mtm.alloc(),
            CGRect::new(CGPoint::ZERO, rect.size),
        );
        root.setMaterial(NSVisualEffectMaterial::HUDWindow);
        root.setBlendingMode(NSVisualEffectBlendingMode::BehindWindow);
        root.setState(NSVisualEffectState::Active);

        let mk_lbl = |text: &str, x: f64, y: f64, lw: f64, lh: f64, size: f64, weight: f64, align: NSTextAlignment, secondary: bool| {
            let l = NSTextField::labelWithString(&NSString::from_str(text), mtm);
            l.setFrame(CGRect::new(CGPoint::new(x, y), CGSize::new(lw, lh)));
            l.setFont(Some(&NSFont::monospacedDigitSystemFontOfSize_weight(size, weight)));
            l.setAlignment(align);
            let color = if secondary {
                NSColor::secondaryLabelColor()
            } else {
                NSColor::labelColor()
            };
            l.setTextColor(Some(&color));
            root.addSubview(&l);
            l
        };

        let pad = 14.0;
        let inner_w = w - pad * 2.0;

        // Top row: Chip title + Thermal state indicator
        let chip_lbl = mk_lbl(
            "Apple Silicon",
            pad,
            h - 28.0,
            inner_w - 110.0,
            18.0,
            13.0,
            unsafe { NSFontWeightSemibold },
            NSTextAlignment::Left,
            false,
        );
        let thermal_lbl = mk_lbl(
            "Thermal: Nominal",
            w - pad - 118.0,
            h - 27.0,
            118.0,
            16.0,
            11.0,
            unsafe { NSFontWeightSemibold },
            NSTextAlignment::Right,
            false,
        );

        // Power header + breakdown
        let watts_total_lbl = mk_lbl(
            "-- W",
            pad,
            h - 56.0,
            96.0,
            24.0,
            19.0,
            unsafe { NSFontWeightBold },
            NSTextAlignment::Left,
            false,
        );
        let watts_split_lbl = mk_lbl(
            "CPU --  GPU --  ANE --  DRAM --",
            pad + 94.0,
            h - 51.0,
            inner_w - 94.0,
            15.0,
            10.5,
            unsafe { NSFontWeightMedium },
            NSTextAlignment::Right,
            true,
        );

        // Live SoC Package Power Graph
        let watts_graph = GraphView::new(
            mtm,
            CGRect::new(CGPoint::new(pad, h - 134.0), CGSize::new(inner_w, 72.0)),
            GraphData::SingleArea {
                values: Vec::new(),
                fixed_max: None,
                r: 1.0,
                g: 0.62,
                b: 0.04,
            },
            true,
        );
        root.addSubview(&watts_graph);

        // Clocks section (left column) & Sensors section (right column)
        let col_w = (inner_w - 12.0) * 0.5;
        let right_x = pad + col_w + 12.0;
        let _clk_hdr = mk_lbl(
            "LIVE SILICON CLOCKS",
            pad,
            h - 156.0,
            col_w,
            13.0,
            9.5,
            unsafe { NSFontWeightSemibold },
            NSTextAlignment::Left,
            true,
        );
        let pcore_clk_lbl = mk_lbl(
            "P-Cluster: -- MHz",
            pad,
            h - 174.0,
            col_w,
            16.0,
            11.5,
            unsafe { NSFontWeightMedium },
            NSTextAlignment::Left,
            false,
        );
        let ecore_clk_lbl = mk_lbl(
            "E-Cluster: -- MHz",
            pad,
            h - 192.0,
            col_w,
            16.0,
            11.5,
            unsafe { NSFontWeightMedium },
            NSTextAlignment::Left,
            false,
        );
        let gpu_clk_lbl = mk_lbl(
            "GPU Core:  -- MHz",
            pad,
            h - 210.0,
            col_w,
            16.0,
            11.5,
            unsafe { NSFontWeightMedium },
            NSTextAlignment::Left,
            false,
        );

        let _temp_hdr = mk_lbl(
            "THERMAL SENSORS",
            right_x,
            h - 156.0,
            col_w,
            13.0,
            9.5,
            unsafe { NSFontWeightSemibold },
            NSTextAlignment::Left,
            true,
        );
        let die_temp_lbl = mk_lbl(
            "SoC Die: -- °C",
            right_x,
            h - 174.0,
            col_w,
            16.0,
            11.5,
            unsafe { NSFontWeightMedium },
            NSTextAlignment::Left,
            false,
        );
        let ssd_temp_lbl = mk_lbl(
            "SSD NAND: -- °C",
            right_x,
            h - 192.0,
            col_w,
            16.0,
            11.5,
            unsafe { NSFontWeightMedium },
            NSTextAlignment::Left,
            false,
        );
        let _hint_lbl = mk_lbl(
            "Zero-root IOReport + HID",
            right_x,
            h - 210.0,
            col_w,
            15.0,
            10.0,
            unsafe { NSFontWeightRegular },
            NSTextAlignment::Left,
            true,
        );

        // Metal Unified GPU Working Set bar
        let _vram_hdr = mk_lbl(
            "METAL UNIFIED GPU WORKING SET",
            pad,
            40.0,
            inner_w * 0.58,
            13.0,
            9.5,
            unsafe { NSFontWeightSemibold },
            NSTextAlignment::Left,
            true,
        );
        let vram_val_lbl = mk_lbl(
            "-- / --",
            pad + inner_w * 0.55,
            39.0,
            inner_w * 0.45,
            15.0,
            11.0,
            unsafe { NSFontWeightMedium },
            NSTextAlignment::Right,
            false,
        );
        let vram_bar = HudBarView::new(
            mtm,
            CGRect::new(CGPoint::new(pad, 20.0), CGSize::new(inner_w, 10.0)),
            (0.20, 0.58, 0.98),
        );
        root.addSubview(&vram_bar);

        panel.setContentView(Some(&root));
        let ret = panel.clone();
        self.apple_silicon_hud = Some(AppleSiliconHud {
            panel,
            chip_lbl,
            thermal_lbl,
            watts_total_lbl,
            watts_split_lbl,
            watts_graph,
            pcore_clk_lbl,
            ecore_clk_lbl,
            gpu_clk_lbl,
            die_temp_lbl,
            ssd_temp_lbl,
            vram_val_lbl,
            vram_bar,
        });
        ret
    }

    pub fn update(&mut self, mtm: MainThreadMarker, snap: &SystemSnapshot, dock_mode: DockIconMode) {
        if let Some((ref panel, ref graph, ref caption)) = self.cpu_usage_panel {
            if panel.isVisible() {
                graph.set_data(GraphData::CoreBars {
                    cores: snap.cpu.per_core.clone(),
                    perf_cores: snap.topology.perf_cores,
                    compact_dock: false,
                });
                let total = snap.cpu.system_pct + snap.cpu.user_pct;
                let text = if snap.topology.eff_cores > 0 {
                    format!(
                        "{} {}  |  {} {}  •  Total {}",
                        snap.topology.perf_cores,
                        snap.topology.perf_name,
                        snap.topology.eff_cores,
                        snap.topology.eff_name,
                        format_pct_with_symbol(total)
                    )
                } else {
                    format!("Total {}", format_pct_with_symbol(total))
                };
                caption.setStringValue(&NSString::from_str(&text));
            }
        }

        if let Some((ref panel, ref graphs)) = self.cpu_history_panel {
            if panel.isVisible() {
                for (i, gv) in graphs.iter().enumerate() {
                    if let Some(hist) = snap.history.cpu_per_core.get(i) {
                        gv.set_data(GraphData::CpuStacked(hist.clone()));
                    }
                }
            }
        }

        if let Some((ref panel, ref graph, ref header)) = self.gpu_history_panel {
            if panel.isVisible() {
                graph.set_data(GraphData::GpuHistory(snap.history.gpu.clone()));
                let text = if snap.gpu.available {
                    format!(
                        "{}  •  Device {:.0}%  Renderer {:.0}%  Tiler {:.0}%  •  In Use {}",
                        snap.gpu.model_name,
                        snap.gpu.device_util_pct,
                        snap.gpu.renderer_util_pct,
                        snap.gpu.tiler_util_pct,
                        format_bytes_mem(snap.gpu.in_use_memory_bytes)
                    )
                } else {
                    "GPU telemetry unavailable".into()
                };
                header.setStringValue(&NSString::from_str(&text));
            }
        }

        if let Some(ref hud) = self.apple_silicon_hud {
            if hud.panel.isVisible() {
                let chip_name = if snap.gpu.available && !snap.gpu.model_name.is_empty() {
                    &snap.gpu.model_name
                } else {
                    "Apple Silicon"
                };
                let chip_str = if snap.topology.eff_cores > 0 {
                    format!(
                        "{chip_name} · {}P+{}E",
                        snap.topology.perf_cores, snap.topology.eff_cores
                    )
                } else {
                    format!("{chip_name} · {}C", snap.topology.total_cores)
                };
                hud.chip_lbl.setStringValue(&NSString::from_str(&chip_str));

                let thermal_state = NSProcessInfo::processInfo().thermalState();
                let (th_text, th_color) = match thermal_state {
                    NSProcessInfoThermalState::Nominal => ("● Nominal", NSColor::systemGreenColor()),
                    NSProcessInfoThermalState::Fair => ("● Fair", NSColor::systemYellowColor()),
                    NSProcessInfoThermalState::Serious => ("▲ Serious", NSColor::systemOrangeColor()),
                    NSProcessInfoThermalState::Critical => ("▲ Critical", NSColor::systemRedColor()),
                    _ => ("● Normal", NSColor::secondaryLabelColor()),
                };
                hud.thermal_lbl.setStringValue(&NSString::from_str(th_text));
                hud.thermal_lbl.setTextColor(Some(&th_color));

                if let Some(soc) = snap.soc {
                    let clean = |w: f64| if w.is_finite() && w >= 0.0 { w } else { 0.0 };
                    let tot = clean(soc.total_watts);
                    let cw = clean(soc.cpu_watts);
                    let gw = clean(soc.gpu_watts);
                    let aw = clean(soc.ane_watts);
                    let dw = clean(soc.dram_watts);
                    hud.watts_total_lbl
                        .setStringValue(&NSString::from_str(&format!("{tot:.1} W")));
                    hud.watts_split_lbl.setStringValue(&NSString::from_str(&format!(
                        "CPU {cw:.1}W  GPU {gw:.1}W  ANE {aw:.1}W  DRAM {dw:.1}W"
                    )));

                    let fmt_mhz = |prefix: &str, mhz: Option<u32>| match mhz {
                        Some(m) => format!("{prefix}{m} MHz"),
                        None => format!("{prefix}-- MHz"),
                    };
                    hud.pcore_clk_lbl
                        .setStringValue(&NSString::from_str(&fmt_mhz("P-Cluster: ", soc.pcore_mhz)));
                    hud.ecore_clk_lbl
                        .setStringValue(&NSString::from_str(&fmt_mhz("E-Cluster: ", soc.ecore_mhz)));
                    hud.gpu_clk_lbl
                        .setStringValue(&NSString::from_str(&fmt_mhz("GPU Core:  ", soc.gpu_mhz)));

                    let die_str = match (soc.soc_die_temp_c, soc.soc_peak_temp_c) {
                        (Some(avg), Some(pk)) if avg.is_finite() && pk.is_finite() => {
                            format!("Die: {avg:.1}°C (Pk {pk:.0}°C)")
                        }
                        (Some(avg), _) if avg.is_finite() => format!("SoC Die: {avg:.1}°C"),
                        _ => "SoC Die: -- °C".into(),
                    };
                    hud.die_temp_lbl.setStringValue(&NSString::from_str(&die_str));

                    let ssd_str = match soc.ssd_temp_c {
                        Some(t) if t.is_finite() => format!("SSD NAND: {t:.1}°C"),
                        _ => "SSD NAND: -- °C".into(),
                    };
                    hud.ssd_temp_lbl.setStringValue(&NSString::from_str(&ssd_str));

                    let ceiling = soc.gpu_working_set_bytes.max(snap.memory.total_memory / 2);
                    let in_use = snap.gpu.in_use_memory_bytes;
                    let frac = if ceiling > 0 {
                        (in_use as f64) / (ceiling as f64)
                    } else {
                        0.0
                    };
                    let bar_rgb = if frac > 0.85 {
                        (0.95, 0.27, 0.23)
                    } else if frac > 0.65 {
                        (1.0, 0.62, 0.04)
                    } else {
                        (0.20, 0.58, 0.98)
                    };
                    hud.vram_bar.set_fraction(frac, Some(bar_rgb));
                    hud.vram_val_lbl.setStringValue(&NSString::from_str(&format!(
                        "{} / {}",
                        format_bytes_mem(in_use),
                        format_bytes_mem(ceiling),
                    )));
                } else {
                    hud.watts_total_lbl.setStringValue(&NSString::from_str("-- W"));
                    hud.watts_split_lbl
                        .setStringValue(&NSString::from_str("IOReport telemetry unavailable"));
                }

                hud.watts_graph.set_data(GraphData::SingleArea {
                    values: snap.history.soc_watts.clone(),
                    fixed_max: None,
                    r: 1.0,
                    g: 0.62,
                    b: 0.04,
                });
            }
        }

        self.update_dock_tile(mtm, snap, dock_mode);
    }

    pub fn update_dock_tile(
        &mut self,
        mtm: MainThreadMarker,
        snap: &SystemSnapshot,
        mode: DockIconMode,
    ) {
        let app = NSApplication::sharedApplication(mtm);
        let tile = app.dockTile();
        if mode == DockIconMode::ApplicationIcon {
            if self.dock_graph.is_some() {
                tile.setContentView(None);
                self.dock_graph = None;
                tile.display();
            }
            return;
        }

        let data = match mode {
            DockIconMode::CpuUsage => GraphData::CoreBars {
                cores: snap.cpu.per_core.clone(),
                perf_cores: snap.topology.perf_cores,
                compact_dock: true,
            },
            DockIconMode::CpuHistory => GraphData::CpuStacked(snap.history.cpu_total.clone()),
            DockIconMode::NetworkUsage => GraphData::DualSeries {
                points: snap.history.net_data.clone(),
                a_rgb: (0.16, 0.56, 0.98),
                b_rgb: (0.95, 0.27, 0.23),
            },
            DockIconMode::DiskActivity => GraphData::DualSeries {
                points: snap.history.disk_data.clone(),
                a_rgb: (0.16, 0.56, 0.98),
                b_rgb: (0.95, 0.27, 0.23),
            },
            DockIconMode::ApplicationIcon => unreachable!(),
        };

        let gv = self.dock_graph.get_or_insert_with(|| {
            let v = GraphView::new(
                mtm,
                CGRect::new(CGPoint::ZERO, CGSize::new(128.0, 128.0)),
                data.clone(),
                true,
            );
            tile.setContentView(Some(&v));
            v
        });
        gv.set_data(data);
        tile.display();
    }
}
