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
    NSApplication, NSBackingStoreType, NSColor, NSFloatingWindowLevel, NSFocusRingType, NSFont,
    NSFontWeightBold, NSFontWeightMedium, NSFontWeightRegular, NSFontWeightSemibold,
    NSGraphicsContext, NSLineBreakMode, NSNormalWindowLevel, NSPanel, NSTextAlignment, NSTextField,
    NSView, NSVisualEffectBlendingMode, NSVisualEffectMaterial, NSVisualEffectState,
    NSVisualEffectView, NSWindowStyleMask,
};
use objc2_core_foundation::{CGPoint, CGRect, CGSize};
use objc2_core_graphics::CGContext;
use objc2_foundation::{
    MainThreadMarker, NSProcessInfo, NSProcessInfoThermalState, NSRect, NSSize, NSString,
};
use std::cell::{Cell, RefCell};

fn single_line_tail(lbl: &NSTextField) {
    lbl.setUsesSingleLineMode(true);
    lbl.setLineBreakMode(NSLineBreakMode::ByTruncatingTail);
    lbl.setFocusRingType(NSFocusRingType::None);
}

// ---------------------------------------------------------------------------
// Deterministic layout containers for resizable monitor windows
// ---------------------------------------------------------------------------

struct CpuUsageRootIvars {
    graph: RefCell<Option<Retained<GraphView>>>,
    caption: RefCell<Option<Retained<NSTextField>>>,
}

define_class!(
    #[unsafe(super(NSView))]
    #[thread_kind = MainThreadOnly]
    #[ivars = CpuUsageRootIvars]
    struct CpuUsageRootView;

    impl CpuUsageRootView {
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

impl CpuUsageRootView {
    fn new(mtm: MainThreadMarker, frame: NSRect) -> Retained<Self> {
        let this = mtm.alloc::<Self>().set_ivars(CpuUsageRootIvars {
            graph: RefCell::new(None),
            caption: RefCell::new(None),
        });
        let v: Retained<Self> = unsafe { msg_send![super(this), initWithFrame: frame] };
        v.setAutoresizesSubviews(false);
        v
    }

    fn apply_layout(&self) {
        let b = self.bounds();
        let w = b.size.width;
        let h = b.size.height;
        if let Some(ref c) = *self.ivars().caption.borrow() {
            c.setFrame(CGRect::new(
                CGPoint::new(10.0, 6.0),
                CGSize::new((w - 20.0).max(40.0), 16.0),
            ));
        }
        if let Some(ref g) = *self.ivars().graph.borrow() {
            g.setFrame(CGRect::new(
                CGPoint::new(10.0, 26.0),
                CGSize::new((w - 20.0).max(40.0), (h - 36.0).max(40.0)),
            ));
        }
    }
}

struct CpuHistoryGridIvars {
    cols: usize,
    rows: usize,
    cells: RefCell<Vec<(Retained<NSTextField>, Retained<GraphView>)>>,
}

define_class!(
    #[unsafe(super(NSView))]
    #[thread_kind = MainThreadOnly]
    #[ivars = CpuHistoryGridIvars]
    struct CpuHistoryGridView;

    impl CpuHistoryGridView {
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

impl CpuHistoryGridView {
    fn new(mtm: MainThreadMarker, frame: NSRect, cols: usize, rows: usize) -> Retained<Self> {
        let this = mtm.alloc::<Self>().set_ivars(CpuHistoryGridIvars {
            cols: cols.max(1),
            rows: rows.max(1),
            cells: RefCell::new(Vec::new()),
        });
        let v: Retained<Self> = unsafe { msg_send![super(this), initWithFrame: frame] };
        v.setAutoresizesSubviews(false);
        v
    }

    fn apply_layout(&self) {
        let b = self.bounds();
        let cols = self.ivars().cols;
        let rows = self.ivars().rows;
        let pad = 10.0;
        let gap_x = 8.0;
        let gap_y = 8.0;
        let cell_w = ((b.size.width - pad * 2.0 - gap_x * ((cols - 1) as f64)) / (cols as f64))
            .max(60.0);
        let cell_h = ((b.size.height - pad * 2.0 - gap_y * ((rows - 1) as f64)) / (rows as f64))
            .max(36.0);
        let lbl_h = 14.0;
        let lbl_gap = 2.0;
        let graph_h = (cell_h - lbl_h - lbl_gap).max(16.0);

        for (i, (lbl, gv)) in self.ivars().cells.borrow().iter().enumerate() {
            let r = i / cols;
            let c = i % cols;
            let x = pad + (c as f64) * (cell_w + gap_x);
            let cell_top = b.size.height - pad - (r as f64) * (cell_h + gap_y);
            lbl.setFrame(CGRect::new(
                CGPoint::new(x, cell_top - lbl_h),
                CGSize::new(cell_w, lbl_h),
            ));
            gv.setFrame(CGRect::new(
                CGPoint::new(x, cell_top - cell_h),
                CGSize::new(cell_w, graph_h),
            ));
        }
    }
}

struct GpuHistoryRootIvars {
    header: RefCell<Option<Retained<NSTextField>>>,
    graph: RefCell<Option<Retained<GraphView>>>,
}

define_class!(
    #[unsafe(super(NSView))]
    #[thread_kind = MainThreadOnly]
    #[ivars = GpuHistoryRootIvars]
    struct GpuHistoryRootView;

    impl GpuHistoryRootView {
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

impl GpuHistoryRootView {
    fn new(mtm: MainThreadMarker, frame: NSRect) -> Retained<Self> {
        let this = mtm.alloc::<Self>().set_ivars(GpuHistoryRootIvars {
            header: RefCell::new(None),
            graph: RefCell::new(None),
        });
        let v: Retained<Self> = unsafe { msg_send![super(this), initWithFrame: frame] };
        v.setAutoresizesSubviews(false);
        v
    }

    fn apply_layout(&self) {
        let b = self.bounds();
        let w = b.size.width;
        let h = b.size.height;
        if let Some(ref hdr) = *self.ivars().header.borrow() {
            hdr.setFrame(CGRect::new(
                CGPoint::new(12.0, (h - 28.0).max(12.0)),
                CGSize::new((w - 24.0).max(80.0), 18.0),
            ));
        }
        if let Some(ref g) = *self.ivars().graph.borrow() {
            g.setFrame(CGRect::new(
                CGPoint::new(12.0, 12.0),
                CGSize::new((w - 24.0).max(80.0), (h - 46.0).max(40.0)),
            ));
        }
    }
}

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

struct HudPowerRailIvars {
    rails: Cell<[f64; 4]>, // [cpu, gpu, ane, dram] watts
}

define_class!(
    #[unsafe(super(NSView))]
    #[thread_kind = MainThreadOnly]
    #[ivars = HudPowerRailIvars]
    struct HudPowerRailView;

    impl HudPowerRailView {
        #[unsafe(method(isOpaque))]
        fn is_opaque(&self) -> bool {
            false
        }

        #[unsafe(method(drawRect:))]
        fn draw_rect(&self, _dirty: NSRect) {
            let b = self.bounds();
            if b.size.width <= 4.0 || b.size.height <= 2.0 {
                return;
            }
            let Some(gc) = NSGraphicsContext::currentContext() else {
                return;
            };
            let ctx = gc.CGContext();
            let r = (b.size.height * 0.5).min(4.0);
            CGContext::set_rgb_fill_color(Some(&ctx), 0.5, 0.5, 0.55, 0.20);
            fill_pill(&ctx, b, r);

            let vals = self.ivars().rails.get();
            let total: f64 = vals.iter().copied().sum();
            if !total.is_finite() || total <= 0.01 {
                return;
            }
            // CPU Blue, GPU Purple, ANE Green, DRAM Orange
            const COLORS: [(f64, f64, f64); 4] = [
                (0.20, 0.58, 0.98),
                (0.75, 0.35, 0.95),
                (0.19, 0.82, 0.35),
                (1.00, 0.62, 0.04),
            ];
            let mut x = b.origin.x;
            for (i, &w) in vals.iter().enumerate() {
                if w <= 0.005 {
                    continue;
                }
                let seg_w = (w / total) * b.size.width;
                if seg_w < 1.5 {
                    continue;
                }
                let rect = CGRect::new(
                    CGPoint::new(x, b.origin.y),
                    CGSize::new((seg_w - 1.0).max(1.5).min(b.origin.x + b.size.width - x), b.size.height),
                );
                let (cr, cg, cb) = COLORS[i];
                CGContext::set_rgb_fill_color(Some(&ctx), cr, cg, cb, 0.94);
                fill_pill(&ctx, rect, r.min(rect.size.width * 0.5));
                x += seg_w;
            }
        }
    }
);

impl HudPowerRailView {
    fn new(mtm: MainThreadMarker, frame: NSRect) -> Retained<Self> {
        let this = mtm.alloc::<Self>().set_ivars(HudPowerRailIvars {
            rails: Cell::new([0.0; 4]),
        });
        let v: Retained<Self> = unsafe { msg_send![super(this), initWithFrame: frame] };
        crate::ui::optimize_non_hdr_layer(&v);
        v
    }

    fn set_rails(&self, cpu: f64, gpu: f64, ane: f64, dram: f64) {
        let clean = |v: f64| if v.is_finite() && v > 0.0 { v } else { 0.0 };
        self.ivars()
            .rails
            .set([clean(cpu), clean(gpu), clean(ane), clean(dram)]);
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
    display_lbl: Retained<NSTextField>,
    watts_total_lbl: Retained<NSTextField>,
    watts_split_lbl: Retained<NSTextField>,
    power_rail_bar: Retained<HudPowerRailView>,
    watts_graph: Retained<GraphView>,
    core_bars: Retained<GraphView>,
    pcore_clk_lbl: Retained<NSTextField>,
    pcore_bar: Retained<HudBarView>,
    ecore_clk_lbl: Retained<NSTextField>,
    ecore_bar: Retained<HudBarView>,
    gpu_clk_lbl: Retained<NSTextField>,
    gpu_bar: Retained<HudBarView>,
    bw_val_lbl: Retained<NSTextField>,
    bw_bar: Retained<HudBarView>,
    vram_val_lbl: Retained<NSTextField>,
    vram_bar: Retained<HudBarView>,
    sensors_lbl: Retained<NSTextField>,
    fans_lbl: Retained<NSTextField>,
    top_procs_lbl: Retained<NSTextField>,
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
        panel.setContentMinSize(CGSize::new(240.0, 110.0));
        unsafe { panel.setReleasedWhenClosed(false) };
        panel.setLevel(if self.keep_on_top {
            NSFloatingWindowLevel
        } else {
            NSNormalWindowLevel
        });

        let root = CpuUsageRootView::new(mtm, CGRect::new(CGPoint::ZERO, rect.size));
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
        caption.setFont(Some(&NSFont::monospacedDigitSystemFontOfSize_weight(
            10.5,
            unsafe { NSFontWeightSemibold },
        )));
        caption.setTextColor(Some(&NSColor::secondaryLabelColor()));
        caption.setAlignment(NSTextAlignment::Center);
        single_line_tail(&caption);
        root.addSubview(&caption);

        *root.ivars().graph.borrow_mut() = Some(graph.clone());
        *root.ivars().caption.borrow_mut() = Some(caption.clone());
        root.apply_layout();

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
        let gap = 8.0;
        let w = (cols as f64) * cell_w + pad * 2.0 + gap * ((cols - 1) as f64);
        let h = (rows as f64) * cell_h + pad * 2.0 + gap * ((rows - 1) as f64);
        let min_w = (cols as f64) * 110.0 + pad * 2.0 + gap * ((cols - 1) as f64);
        let min_h = (rows as f64) * 54.0 + pad * 2.0 + gap * ((rows - 1) as f64);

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
        panel.setContentMinSize(CGSize::new(min_w, min_h));
        unsafe { panel.setReleasedWhenClosed(false) };
        panel.setLevel(if self.keep_on_top {
            NSFloatingWindowLevel
        } else {
            NSNormalWindowLevel
        });

        let root = CpuHistoryGridView::new(mtm, CGRect::new(CGPoint::ZERO, rect.size), cols, rows);
        let mut graphs = Vec::with_capacity(n);

        for i in 0..n {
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
            lbl.setFont(Some(&NSFont::systemFontOfSize_weight(10.0, unsafe {
                NSFontWeightSemibold
            })));
            lbl.setTextColor(Some(&NSColor::secondaryLabelColor()));
            single_line_tail(&lbl);
            root.addSubview(&lbl);

            let gv = GraphView::new(
                mtm,
                CGRect::new(CGPoint::ZERO, CGSize::new(cell_w, cell_h - 16.0)),
                GraphData::CpuStacked(Vec::new()),
                true,
            );
            root.addSubview(&gv);
            root.ivars().cells.borrow_mut().push((lbl, gv.clone()));
            graphs.push(gv);
        }
        root.apply_layout();

        panel.setContentView(Some(&root));
        let ret = panel.clone();
        self.cpu_history_panel = Some((panel, graphs));
        ret
    }

    pub fn show_gpu_history(&mut self, mtm: MainThreadMarker) -> Retained<NSPanel> {
        if let Some((ref p, _, _)) = self.gpu_history_panel {
            return p.clone();
        }
        let w = 480.0;
        let h = 200.0;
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
        panel.setContentMinSize(CGSize::new(340.0, 150.0));
        unsafe { panel.setReleasedWhenClosed(false) };

        let root = GpuHistoryRootView::new(mtm, CGRect::new(CGPoint::ZERO, rect.size));
        let header = NSTextField::labelWithString(&NSString::from_str("GPU"), mtm);
        header.setFont(Some(&NSFont::monospacedDigitSystemFontOfSize_weight(
            11.5,
            unsafe { NSFontWeightSemibold },
        )));
        single_line_tail(&header);
        root.addSubview(&header);

        let gv = GraphView::new(
            mtm,
            CGRect::new(CGPoint::new(12.0, 12.0), CGSize::new(w - 24.0, h - 46.0)),
            GraphData::GpuHistory(Vec::new()),
            true,
        );
        root.addSubview(&gv);

        *root.ivars().header.borrow_mut() = Some(header.clone());
        *root.ivars().graph.borrow_mut() = Some(gv.clone());
        root.apply_layout();

        panel.setContentView(Some(&root));
        let ret = panel.clone();
        self.gpu_history_panel = Some((panel, gv, header));
        ret
    }

    pub fn show_apple_silicon_hud(&mut self, mtm: MainThreadMarker) -> Retained<NSPanel> {
        if let Some(ref hud) = self.apple_silicon_hud {
            return hud.panel.clone();
        }
        let w = 456.0;
        let h = 510.0;
        let rect = CGRect::new(CGPoint::new(200.0, 180.0), CGSize::new(w, h));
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
        panel.setContentMinSize(CGSize::new(w, h));
        panel.setContentMaxSize(CGSize::new(w, h));
        unsafe { panel.setReleasedWhenClosed(false) };
        panel.setLevel(NSFloatingWindowLevel);
        panel.setMovableByWindowBackground(true);

        // Authentic macOS 26/27 Liquid Glass (`NSGlassEffectView`) backdrop when available,
        // with graceful native `NSVisualEffectView` (`HUDWindow`) fallback on macOS 14/15.
        let content_frame = CGRect::new(CGPoint::ZERO, rect.size);
        let glass_cls = objc2::runtime::AnyClass::get(c"NSGlassEffectView");
        let (root_for_panel, root): (Retained<NSView>, Retained<NSView>) =
            if let Some(cls) = glass_cls {
                let raw_glass: *mut NSView = unsafe {
                    let alloc: *mut objc2::runtime::AnyObject = msg_send![cls, alloc];
                    msg_send![alloc, initWithFrame: content_frame]
                };
                if let Some(glass_obj) = unsafe { Retained::from_raw(raw_glass) } {
                    let inner = NSView::initWithFrame(mtm.alloc(), content_frame);
                    unsafe {
                        let _: () = msg_send![&*glass_obj, setCornerRadius: 14.0f64];
                        let _: () = msg_send![&*glass_obj, setStyle: 0isize];
                        let _: () = msg_send![&*glass_obj, setContentView: &*inner];
                    }
                    (glass_obj, inner)
                } else {
                    let vfx = NSVisualEffectView::initWithFrame(mtm.alloc(), content_frame);
                    vfx.setMaterial(NSVisualEffectMaterial::HUDWindow);
                    vfx.setBlendingMode(NSVisualEffectBlendingMode::BehindWindow);
                    vfx.setState(NSVisualEffectState::Active);
                    let v: Retained<NSView> = Retained::into_super(vfx);
                    (v.clone(), v)
                }
            } else {
                let vfx = NSVisualEffectView::initWithFrame(mtm.alloc(), content_frame);
                vfx.setMaterial(NSVisualEffectMaterial::HUDWindow);
                vfx.setBlendingMode(NSVisualEffectBlendingMode::BehindWindow);
                vfx.setState(NSVisualEffectState::Active);
                let v: Retained<NSView> = Retained::into_super(vfx);
                (v.clone(), v)
            };

        let mk_lbl = |text: &str,
                      x: f64,
                      y: f64,
                      lw: f64,
                      lh: f64,
                      size: f64,
                      weight: f64,
                      align: NSTextAlignment,
                      secondary: bool| {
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
            single_line_tail(&l);
            root.addSubview(&l);
            l
        };

        let pad = 14.0;
        let inner_w = w - pad * 2.0; // 428.0

        // Top Header: Chip name + Thermal state pill (8pt horizontal gap) + Display strip
        let chip_lbl = mk_lbl(
            "Apple Silicon",
            pad,
            482.0,
            inner_w - 120.0,
            18.0,
            13.0,
            unsafe { NSFontWeightSemibold },
            NSTextAlignment::Left,
            false,
        );
        let thermal_lbl = mk_lbl(
            "● Nominal",
            w - pad - 112.0,
            483.0,
            112.0,
            16.0,
            11.0,
            unsafe { NSFontWeightSemibold },
            NSTextAlignment::Right,
            false,
        );
        let display_lbl = mk_lbl(
            "ProMotion -- Hz · -- nits",
            pad,
            466.0,
            inner_w,
            14.0,
            10.0,
            unsafe { NSFontWeightRegular },
            NSTextAlignment::Left,
            true,
        );

        // Power Deck: Full-width Total Watts + Full-width 4-Rail Breakdown + Segmented Bar + Power Graph
        let watts_total_lbl = mk_lbl(
            "-- W",
            pad,
            436.0,
            inner_w,
            24.0,
            17.0,
            unsafe { NSFontWeightBold },
            NSTextAlignment::Left,
            false,
        );
        let watts_split_lbl = mk_lbl(
            "CPU -- · GPU -- · ANE -- · DRAM --",
            pad,
            420.0,
            inner_w,
            14.0,
            10.0,
            unsafe { NSFontWeightMedium },
            NSTextAlignment::Left,
            true,
        );
        let power_rail_bar = HudPowerRailView::new(
            mtm,
            CGRect::new(CGPoint::new(pad, 408.0), CGSize::new(inner_w, 7.0)),
        );
        root.addSubview(&power_rail_bar);

        let watts_graph = GraphView::new(
            mtm,
            CGRect::new(CGPoint::new(pad, 342.0), CGSize::new(inner_w, 60.0)),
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

        // Live Per-Core P+E Cluster Mini-Meter
        let _cores_hdr = mk_lbl(
            "LIVE PER-CORE UTILIZATION (P-CORES · E-CORES)",
            pad,
            322.0,
            inner_w,
            13.0,
            9.5,
            unsafe { NSFontWeightSemibold },
            NSTextAlignment::Left,
            true,
        );
        let core_bars = GraphView::new(
            mtm,
            CGRect::new(CGPoint::new(pad, 278.0), CGSize::new(inner_w, 40.0)),
            GraphData::CoreBars {
                cores: Vec::new(),
                perf_cores: 0,
                compact_dock: false,
            },
            true,
        );
        root.addSubview(&core_bars);

        // Live Silicon Clocks (3 Horizontal Meter Gauges scaled to pmgr max DVFS clocks)
        let _clk_hdr = mk_lbl(
            "LIVE SILICON DVFS CLOCKS",
            pad,
            258.0,
            inner_w,
            13.0,
            9.5,
            unsafe { NSFontWeightSemibold },
            NSTextAlignment::Left,
            true,
        );
        let pcore_clk_lbl = mk_lbl(
            "P-Cluster: -- MHz",
            pad,
            240.0,
            inner_w,
            15.0,
            11.0,
            unsafe { NSFontWeightMedium },
            NSTextAlignment::Left,
            false,
        );
        let pcore_bar = HudBarView::new(
            mtm,
            CGRect::new(CGPoint::new(pad, 231.0), CGSize::new(inner_w, 6.0)),
            (0.20, 0.58, 0.98),
        );
        root.addSubview(&pcore_bar);

        let ecore_clk_lbl = mk_lbl(
            "E-Cluster: -- MHz",
            pad,
            211.0,
            inner_w,
            15.0,
            11.0,
            unsafe { NSFontWeightMedium },
            NSTextAlignment::Left,
            false,
        );
        let ecore_bar = HudBarView::new(
            mtm,
            CGRect::new(CGPoint::new(pad, 202.0), CGSize::new(inner_w, 6.0)),
            (0.19, 0.82, 0.35),
        );
        root.addSubview(&ecore_bar);

        let gpu_clk_lbl = mk_lbl(
            "GPU Core:  -- MHz",
            pad,
            182.0,
            inner_w,
            15.0,
            11.0,
            unsafe { NSFontWeightMedium },
            NSTextAlignment::Left,
            false,
        );
        let gpu_bar = HudBarView::new(
            mtm,
            CGRect::new(CGPoint::new(pad, 173.0), CGSize::new(inner_w, 6.0)),
            (0.75, 0.35, 0.95),
        );
        root.addSubview(&gpu_bar);

        // Unified Memory Bandwidth (PMP/DCS BW) — non-overlapping 8pt gap between header & value
        let _bw_hdr = mk_lbl(
            "MEMORY BANDWIDTH",
            pad,
            150.0,
            134.0,
            13.0,
            9.5,
            unsafe { NSFontWeightSemibold },
            NSTextAlignment::Left,
            true,
        );
        let bw_val_lbl = mk_lbl(
            "-- GB/s",
            pad + 142.0,
            149.0,
            inner_w - 142.0,
            15.0,
            10.5,
            unsafe { NSFontWeightMedium },
            NSTextAlignment::Right,
            false,
        );
        let bw_bar = HudBarView::new(
            mtm,
            CGRect::new(CGPoint::new(pad, 138.0), CGSize::new(inner_w, 7.0)),
            (0.22, 0.83, 0.98),
        );
        root.addSubview(&bw_bar);

        // Metal GPU Working Set — non-overlapping 8pt gap between header & value
        let _vram_hdr = mk_lbl(
            "METAL GPU WORKING SET",
            pad,
            115.0,
            172.0,
            13.0,
            9.5,
            unsafe { NSFontWeightSemibold },
            NSTextAlignment::Left,
            true,
        );
        let vram_val_lbl = mk_lbl(
            "-- / --",
            pad + 180.0,
            114.0,
            inner_w - 180.0,
            15.0,
            10.5,
            unsafe { NSFontWeightMedium },
            NSTextAlignment::Right,
            false,
        );
        let vram_bar = HudBarView::new(
            mtm,
            CGRect::new(CGPoint::new(pad, 103.0), CGSize::new(inner_w, 7.0)),
            (0.20, 0.58, 0.98),
        );
        root.addSubview(&vram_bar);

        // Thermals, Active Cooling & Top-3 Consumers Cockpit Strip
        let _th_hdr = mk_lbl(
            "THERMAL SENSORS & COOLING",
            pad,
            78.0,
            inner_w,
            13.0,
            9.5,
            unsafe { NSFontWeightSemibold },
            NSTextAlignment::Left,
            true,
        );
        let sensors_lbl = mk_lbl(
            "Die -- °C  ·  SSD -- °C  ·  Batt -- °C",
            pad,
            59.0,
            inner_w,
            15.0,
            11.0,
            unsafe { NSFontWeightMedium },
            NSTextAlignment::Left,
            false,
        );
        let fans_lbl = mk_lbl(
            "Cooling Fans: --",
            pad,
            40.0,
            inner_w,
            15.0,
            10.5,
            unsafe { NSFontWeightRegular },
            NSTextAlignment::Left,
            true,
        );
        let top_procs_lbl = mk_lbl(
            "Top CPU: --",
            pad,
            16.0,
            inner_w,
            16.0,
            10.5,
            unsafe { NSFontWeightMedium },
            NSTextAlignment::Left,
            false,
        );

        panel.setContentView(Some(&root_for_panel));
        let ret = panel.clone();
        self.apple_silicon_hud = Some(AppleSiliconHud {
            panel,
            chip_lbl,
            thermal_lbl,
            display_lbl,
            watts_total_lbl,
            watts_split_lbl,
            power_rail_bar,
            watts_graph,
            core_bars,
            pcore_clk_lbl,
            pcore_bar,
            ecore_clk_lbl,
            ecore_bar,
            gpu_clk_lbl,
            gpu_bar,
            bw_val_lbl,
            bw_bar,
            vram_val_lbl,
            vram_bar,
            sensors_lbl,
            fans_lbl,
            top_procs_lbl,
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

                    // ProMotion Hz + Display Nits header strip
                    let disp_str = match (soc.display_hz, soc.display_nits) {
                        (Some(hz), Some(nits)) if hz.is_finite() && nits.is_finite() => {
                            format!("Display: {:.0} Hz ProMotion · {:.0} nits", hz, nits)
                        }
                        (Some(hz), _) if hz.is_finite() => format!("Display: {:.0} Hz ProMotion", hz),
                        (_, Some(nits)) if nits.is_finite() => format!("Display: {:.0} nits", nits),
                        _ => "Zero-root IOReport · IOHID · AppleSMC · Metal".into(),
                    };
                    hud.display_lbl.setStringValue(&NSString::from_str(&disp_str));

                    let total_str = match soc.system_watts {
                        Some(sw) if sw.is_finite() && sw > 0.1 => {
                            format!("{tot:.1}W SoC  ({sw:.1}W Sys)")
                        }
                        _ => format!("{tot:.1} W SoC"),
                    };
                    hud.watts_total_lbl
                        .setStringValue(&NSString::from_str(&total_str));
                    hud.watts_split_lbl.setStringValue(&NSString::from_str(&format!(
                        "CPU {cw:.1} · GPU {gw:.1} · ANE {aw:.1} · DRAM {dw:.1}W"
                    )));
                    hud.power_rail_bar.set_rails(cw, gw, aw, dw);

                    let fmt_clk = |prefix: &str, mhz: Option<u32>, max_mhz: Option<u32>, extra: &str| -> (String, f64) {
                        match (mhz, max_mhz) {
                            (Some(m), Some(mx)) if mx > 0 => (
                                format!("{prefix}{m} / {mx} MHz ({:.0}%){extra}", (m as f64 / mx as f64 * 100.0).min(100.0)),
                                (m as f64) / (mx as f64),
                            ),
                            (Some(m), _) => (format!("{prefix}{m} MHz{extra}"), (m as f64) / 4500.0),
                            _ => (format!("{prefix}-- MHz"), 0.0),
                        }
                    };
                    let (p_str, p_frac) = fmt_clk("P-Cluster: ", soc.pcore_mhz, soc.pcore_max_mhz, "");
                    hud.pcore_clk_lbl.setStringValue(&NSString::from_str(&p_str));
                    hud.pcore_bar.set_fraction(p_frac, None);

                    let (e_str, e_frac) = fmt_clk("E-Cluster: ", soc.ecore_mhz, soc.ecore_max_mhz, "");
                    hud.ecore_clk_lbl.setStringValue(&NSString::from_str(&e_str));
                    hud.ecore_bar.set_fraction(e_frac, None);

                    let g_extra = if soc.gpu_throttle_events > 0 { "  ▲ Throttled" } else { "" };
                    let (g_str, g_frac) = fmt_clk("GPU Core:  ", soc.gpu_mhz, soc.gpu_max_mhz, g_extra);
                    hud.gpu_clk_lbl.setStringValue(&NSString::from_str(&g_str));
                    hud.gpu_bar.set_fraction(
                        g_frac,
                        Some(if soc.gpu_throttle_events > 0 {
                            (1.0, 0.45, 0.15)
                        } else {
                            (0.75, 0.35, 0.95)
                        }),
                    );

                    // Unified Memory Bandwidth (GB/s across CPU / GPU / ANE / Media Engine)
                    if let Some(bw) = soc.mem_bw_total_gbps.filter(|v| v.is_finite() && *v >= 0.0) {
                        let c_bw = soc.mem_bw_cpu_gbps.filter(|v| v.is_finite()).unwrap_or(0.0);
                        let g_bw = soc.mem_bw_gpu_gbps.filter(|v| v.is_finite()).unwrap_or(0.0);
                        let a_bw = soc.mem_bw_ane_gbps.filter(|v| v.is_finite()).unwrap_or(0.0);
                        let m_bw = soc.mem_bw_media_gbps.filter(|v| v.is_finite()).unwrap_or(0.0);
                        let mut extra = String::new();
                        if a_bw >= 0.1 {
                            extra.push_str(&format!(" · ANE {a_bw:.1}"));
                        }
                        if m_bw >= 0.1 {
                            extra.push_str(&format!(" · Media {m_bw:.1}"));
                        }
                        hud.bw_val_lbl.setStringValue(&NSString::from_str(&format!(
                            "{bw:.1} GB/s (CPU {c_bw:.1} · GPU {g_bw:.1}{extra})"
                        )));
                        // Scale dynamically: smooth visual response from idle (0..120 GB/s) up to peak
                        let bw_scale = snap
                            .history
                            .mem_bw_gbps
                            .iter()
                            .copied()
                            .fold(100.0f32, f32::max)
                            .max(100.0) as f64;
                        hud.bw_bar.set_fraction((bw as f64) / bw_scale, None);
                    } else {
                        hud.bw_val_lbl.setStringValue(&NSString::from_str("-- GB/s"));
                        hud.bw_bar.set_fraction(0.0, None);
                    }

                    // Metal Unified GPU Working Set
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

                    // Thermals + Dual Fan RPM Strip
                    let die_part = match (soc.soc_die_temp_c, soc.soc_peak_temp_c) {
                        (Some(avg), Some(pk)) if avg.is_finite() && pk.is_finite() => {
                            format!("Die {avg:.1}°C (Pk {pk:.0}°C)")
                        }
                        (Some(avg), _) if avg.is_finite() => format!("Die {avg:.1}°C"),
                        _ => "Die --°C".into(),
                    };
                    let ssd_part = match soc.ssd_temp_c {
                        Some(t) if t.is_finite() => format!("SSD {t:.1}°C"),
                        _ => "SSD --°C".into(),
                    };
                    let batt_part = match soc.battery_temp_c {
                        Some(t) if t.is_finite() => format!("Batt {t:.1}°C"),
                        _ => String::new(),
                    };
                    let sensors_str = if batt_part.is_empty() {
                        format!("{die_part}  ·  {ssd_part}")
                    } else {
                        format!("{die_part}  ·  {ssd_part}  ·  {batt_part}")
                    };
                    hud.sensors_lbl.setStringValue(&NSString::from_str(&sensors_str));

                    let fan_str = match (soc.fan_rpm[0], soc.fan_rpm[1]) {
                        (Some(f0), Some(f1)) => {
                            let pct = soc.fan_max_rpm[0]
                                .filter(|&mx| mx > 0)
                                .map(|mx| format!(" ({:.0}%)", ((f0.max(f1) as f64) / (mx as f64) * 100.0).min(100.0)))
                                .unwrap_or_default();
                            format!("Cooling Fans: {f0} / {f1} RPM{pct}")
                        }
                        (Some(f0), None) => format!("Cooling Fan: {f0} RPM"),
                        _ => "Cooling: Fanless / Passive".into(),
                    };
                    hud.fans_lbl.setStringValue(&NSString::from_str(&fan_str));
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
                hud.core_bars.set_data(GraphData::CoreBars {
                    cores: snap.cpu.per_core.clone(),
                    perf_cores: snap.topology.perf_cores,
                    compact_dock: false,
                });

                // Live Top-3 CPU Consumers Cockpit Strip (O(N) top-3 scan, zero sort alloc!)
                let mut top3: [Option<(&str, f64)>; 3] = [None; 3];
                for r in snap.process_rows() {
                    let Some(c) = r.cpu_pct.filter(|v| v.is_finite() && *v >= 0.1) else {
                        continue;
                    };
                    for slot in 0..3 {
                        if top3[slot].is_none_or(|(_, best)| c > best) {
                            for shift in (slot + 1..3).rev() {
                                top3[shift] = top3[shift - 1];
                            }
                            top3[slot] = Some((r.name.as_ref(), c));
                            break;
                        }
                    }
                }
                let mut top_parts = Vec::with_capacity(3);
                for (name, c) in top3.into_iter().flatten() {
                    let short: String = name.chars().take(14).collect();
                    top_parts.push(format!("{short} {c:.0}%"));
                }
                let top_str = if top_parts.is_empty() {
                    "Top CPU: Idle".into()
                } else {
                    format!("Top: {}", top_parts.join(" · "))
                };
                hud.top_procs_lbl.setStringValue(&NSString::from_str(&top_str));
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
