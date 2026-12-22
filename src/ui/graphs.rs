//! Retina-sharp native CoreGraphics chart views styled directly after macOS
//! Activity Monitor's recessed dark-bordered graphs and live Dock tile meters.

use crate::model::{CoreLoadSample, DualPoint, GpuPoint, PressurePoint, HISTORY_LEN};
use objc2::rc::Retained;
use objc2::{define_class, msg_send, DeclaredClass, MainThreadOnly};
use objc2_app_kit::{NSColor, NSGraphicsContext, NSView};
use objc2_core_foundation::{CGPoint, CGRect, CGSize};
use objc2_core_graphics::CGContext;
use objc2_foundation::{MainThreadMarker, NSRect};
use std::cell::RefCell;

#[derive(Clone)]
pub enum GraphData {
    /// CPU Load: stacked System (red) + User (blue) over 0..100%.
    CpuStacked(Vec<CoreLoadSample>),
    /// Memory Pressure: dynamic green/amber/red area over 0..100%.
    MemoryPressure(Vec<PressurePoint>),
    /// Single-series area (Energy Impact or Battery %).
    SingleArea {
        values: Vec<f32>,
        fixed_max: Option<f32>,
        r: f64,
        g: f64,
        b: f64,
    },
    /// Dual-series overlaid graph (Disk Reads/Writes or Network In/Out).
    DualSeries {
        points: Vec<DualPoint>,
        a_rgb: (f64, f64, f64),
        b_rgb: (f64, f64, f64),
    },
    /// GPU History: Device / Renderer / Tiler utilization over 0..100%.
    GpuHistory(Vec<GpuPoint>),
    /// Per-core live vertical segmented bars (CPU Usage floating panel & Dock icon).
    CoreBars {
        cores: Vec<CoreLoadSample>,
        perf_cores: usize,
        compact_dock: bool,
    },
}

pub struct GraphViewIvars {
    data: RefCell<GraphData>,
    recessed: bool,
}

define_class!(
    #[unsafe(super(NSView))]
    #[thread_kind = MainThreadOnly]
    #[ivars = GraphViewIvars]
    pub struct GraphView;

    impl GraphView {
        #[unsafe(method(isOpaque))]
        fn is_opaque(&self) -> bool {
            false
        }

        #[unsafe(method(drawRect:))]
        fn draw_rect(&self, _dirty: NSRect) {
            let bounds = self.bounds();
            if bounds.size.width <= 1.0 || bounds.size.height <= 1.0 {
                return;
            }
            let Some(gc) = NSGraphicsContext::currentContext() else {
                return;
            };
            let ctx = gc.CGContext();
            let data = self.ivars().data.borrow().clone();
            let recessed = self.ivars().recessed;
            draw_graph(&ctx, bounds, &data, recessed);
        }
    }
);

impl GraphView {
    pub fn new(mtm: MainThreadMarker, frame: NSRect, initial: GraphData, recessed: bool) -> Retained<Self> {
        let this = mtm.alloc::<Self>().set_ivars(GraphViewIvars {
            data: RefCell::new(initial),
            recessed,
        });
        let view: Retained<Self> = unsafe { msg_send![super(this), initWithFrame: frame] };
        crate::ui::optimize_non_hdr_layer(&view);
        view
    }

    pub fn set_data(&self, data: GraphData) {
        *self.ivars().data.borrow_mut() = data;
        self.setNeedsDisplay(true);
    }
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

fn draw_recessed_background(ctx: &CGContext, rect: CGRect) {
    // Crisp dark/light-aware recessed graph well matching macOS Activity Monitor.
    CGContext::save_g_state(Some(ctx));
    fill_rounded_rect(ctx, rect, 4.0);
    CGContext::clip(Some(ctx));

    let bg = NSColor::textBackgroundColor();
    if let Some(rgb) = bg.colorUsingColorSpace(&objc2_app_kit::NSColorSpace::sRGBColorSpace()) {
        let mut r = 0.0;
        let mut g = 0.0;
        let mut b = 0.0;
        let mut a = 1.0;
        unsafe {
            rgb.getRed_green_blue_alpha(&mut r, &mut g, &mut b, &mut a);
        }
        // Subtle dark/light well tint
        let is_dark = (r + g + b) < 1.5;
        if is_dark {
            CGContext::set_rgb_fill_color(Some(ctx), 0.09, 0.095, 0.105, 0.92);
        } else {
            CGContext::set_rgb_fill_color(Some(ctx), 0.96, 0.965, 0.975, 0.95);
        }
        CGContext::fill_rect(Some(ctx), rect);

        // Subtle horizontal 25%/50%/75% gridlines
        if is_dark {
            CGContext::set_rgb_stroke_color(Some(ctx), 1.0, 1.0, 1.0, 0.07);
        } else {
            CGContext::set_rgb_stroke_color(Some(ctx), 0.0, 0.0, 0.0, 0.07);
        }
        CGContext::set_line_width(Some(ctx), 0.5);
        for frac in [0.25, 0.5, 0.75] {
            let y = rect.origin.y + rect.size.height * frac;
            CGContext::begin_path(Some(ctx));
            CGContext::move_to_point(Some(ctx), rect.origin.x, y);
            CGContext::add_line_to_point(Some(ctx), rect.origin.x + rect.size.width, y);
            CGContext::stroke_path(Some(ctx));
        }
    }
    CGContext::restore_g_state(Some(ctx));

    // Crisp 1px border
    let inset = CGRect::new(
        CGPoint::new(rect.origin.x + 0.5, rect.origin.y + 0.5),
        CGSize::new((rect.size.width - 1.0).max(0.0), (rect.size.height - 1.0).max(0.0)),
    );
    fill_rounded_rect(ctx, inset, 4.0);
    CGContext::set_rgb_stroke_color(Some(ctx), 0.5, 0.5, 0.55, 0.35);
    CGContext::set_line_width(Some(ctx), 1.0);
    CGContext::stroke_path(Some(ctx));
}

pub fn draw_graph(ctx: &CGContext, rect: CGRect, data: &GraphData, recessed: bool) {
    draw_graph_with_phase(ctx, rect, data, recessed, 0.0);
}

/// Renders a chart with optional ProMotion 120 Hz sub-interval horizontal scroll phase
/// (`phase` in `0.0..1.0`). When `phase == 0.0`, rendering is pixel-identical to stepped mode.
pub fn draw_graph_with_phase(
    ctx: &CGContext,
    rect: CGRect,
    data: &GraphData,
    recessed: bool,
    phase: f64,
) {
    if recessed {
        draw_recessed_background(ctx, rect);
    }

    let pad = if recessed { 2.0 } else { 1.0 };
    let plot = CGRect::new(
        CGPoint::new(rect.origin.x + pad, rect.origin.y + pad),
        CGSize::new(
            (rect.size.width - pad * 2.0).max(1.0),
            (rect.size.height - pad * 2.0).max(1.0),
        ),
    );

    CGContext::save_g_state(Some(ctx));
    fill_rounded_rect(ctx, plot, 2.5);
    CGContext::clip(Some(ctx));

    let phase = phase.clamp(0.0, 1.0);
    let smooth_shift = if phase > 0.0 && !matches!(data, GraphData::CoreBars { .. }) {
        let dx = plot.size.width / (HISTORY_LEN as f64);
        CGContext::translate_ctm(Some(ctx), -phase * dx, 0.0);
        dx
    } else {
        0.0
    };
    let shifted_plot = CGRect::new(
        plot.origin,
        CGSize::new(plot.size.width + smooth_shift, plot.size.height),
    );

    match data {
        GraphData::CpuStacked(samples) => draw_cpu_stacked(ctx, shifted_plot, samples),
        GraphData::MemoryPressure(points) => draw_memory_pressure(ctx, shifted_plot, points),
        GraphData::SingleArea {
            values,
            fixed_max,
            r,
            g,
            b,
        } => draw_single_area(ctx, shifted_plot, values, *fixed_max, *r, *g, *b),
        GraphData::DualSeries {
            points,
            a_rgb,
            b_rgb,
        } => draw_dual_series(ctx, shifted_plot, points, *a_rgb, *b_rgb),
        GraphData::GpuHistory(points) => draw_gpu_history(ctx, shifted_plot, points),
        GraphData::CoreBars {
            cores,
            perf_cores,
            compact_dock,
        } => draw_core_bars(ctx, plot, cores, *perf_cores, *compact_dock),
    }

    CGContext::restore_g_state(Some(ctx));
}

fn draw_cpu_stacked(ctx: &CGContext, plot: CGRect, samples: &[CoreLoadSample]) {
    if samples.is_empty() {
        return;
    }
    let slots = HISTORY_LEN.max(samples.len()) as f64;
    let dx = plot.size.width / slots;
    let start_slot = (slots as usize).saturating_sub(samples.len());
    let x_for = |idx: usize| -> f64 {
        if samples.len() == 1 {
            plot.origin.x + plot.size.width - dx.max(2.0)
        } else if idx == samples.len() - 1 {
            plot.origin.x + plot.size.width
        } else {
            plot.origin.x + ((start_slot + idx) as f64) * dx
        }
    };

    // Match Apple Activity Monitor CPU LOAD: stacked continuous filled polygons with crisp top strokes!
    // 1. User (top stacked polygon: 0 .. sys+usr) in Apple electric cyan-blue rgb(57, 212, 255)
    CGContext::begin_path(Some(ctx));
    let x0 = x_for(0);
    CGContext::move_to_point(Some(ctx), x0, plot.origin.y);
    for (i, s) in samples.iter().enumerate() {
        let tot = (s.system_pct.clamp(0.0, 100.0) + s.user_pct.clamp(0.0, 100.0)).clamp(0.0, 100.0) as f64;
        let x = x_for(i);
        let y = plot.origin.y + (tot / 100.0) * plot.size.height;
        CGContext::add_line_to_point(Some(ctx), x, y);
        if samples.len() == 1 {
            CGContext::add_line_to_point(Some(ctx), plot.origin.x + plot.size.width, y);
        }
    }
    CGContext::add_line_to_point(Some(ctx), plot.origin.x + plot.size.width, plot.origin.y);
    CGContext::close_path(Some(ctx));
    CGContext::set_rgb_fill_color(Some(ctx), 0.224, 0.831, 1.0, 0.28);
    CGContext::fill_path(Some(ctx));

    CGContext::begin_path(Some(ctx));
    for (i, s) in samples.iter().enumerate() {
        let tot = (s.system_pct.clamp(0.0, 100.0) + s.user_pct.clamp(0.0, 100.0)).clamp(0.0, 100.0) as f64;
        let x = x_for(i);
        let y = plot.origin.y + (tot / 100.0) * plot.size.height;
        if i == 0 {
            CGContext::move_to_point(Some(ctx), x, y);
        } else {
            CGContext::add_line_to_point(Some(ctx), x, y);
        }
        if samples.len() == 1 {
            CGContext::add_line_to_point(Some(ctx), plot.origin.x + plot.size.width, y);
        }
    }
    CGContext::set_rgb_stroke_color(Some(ctx), 0.224, 0.831, 1.0, 0.95);
    CGContext::set_line_width(Some(ctx), 1.0);
    CGContext::stroke_path(Some(ctx));

    // 2. System (bottom polygon: 0 .. sys) in Apple crimson red rgb(255, 65, 69)
    CGContext::begin_path(Some(ctx));
    CGContext::move_to_point(Some(ctx), x0, plot.origin.y);
    for (i, s) in samples.iter().enumerate() {
        let sys = s.system_pct.clamp(0.0, 100.0) as f64;
        let x = x_for(i);
        let y = plot.origin.y + (sys / 100.0) * plot.size.height;
        CGContext::add_line_to_point(Some(ctx), x, y);
        if samples.len() == 1 {
            CGContext::add_line_to_point(Some(ctx), plot.origin.x + plot.size.width, y);
        }
    }
    CGContext::add_line_to_point(Some(ctx), plot.origin.x + plot.size.width, plot.origin.y);
    CGContext::close_path(Some(ctx));
    CGContext::set_rgb_fill_color(Some(ctx), 1.0, 0.255, 0.271, 0.35);
    CGContext::fill_path(Some(ctx));

    CGContext::begin_path(Some(ctx));
    for (i, s) in samples.iter().enumerate() {
        let sys = s.system_pct.clamp(0.0, 100.0) as f64;
        let x = x_for(i);
        let y = plot.origin.y + (sys / 100.0) * plot.size.height;
        if i == 0 {
            CGContext::move_to_point(Some(ctx), x, y);
        } else {
            CGContext::add_line_to_point(Some(ctx), x, y);
        }
        if samples.len() == 1 {
            CGContext::add_line_to_point(Some(ctx), plot.origin.x + plot.size.width, y);
        }
    }
    CGContext::set_rgb_stroke_color(Some(ctx), 1.0, 0.255, 0.271, 0.95);
    CGContext::set_line_width(Some(ctx), 1.0);
    CGContext::stroke_path(Some(ctx));
}

fn draw_memory_pressure(ctx: &CGContext, plot: CGRect, points: &[PressurePoint]) {
    if points.is_empty() {
        return;
    }
    let slots = HISTORY_LEN.max(points.len()) as f64;
    let dx = plot.size.width / slots;
    let start_slot = (slots as usize).saturating_sub(points.len());
    let latest_level = points.last().map(|p| p.level).unwrap_or(0);
    let (r, g, b) = match latest_level {
        2 => (1.0, 0.255, 0.271), // Critical red
        1 => (0.96, 0.72, 0.12),  // Warning amber
        _ => (0.22, 0.80, 0.36),  // Normal green (matches Apple Memory Pressure)
    };
    let x_for = |idx: usize| -> f64 {
        if points.len() == 1 {
            plot.origin.x + plot.size.width - dx.max(3.0)
        } else if idx == points.len() - 1 {
            plot.origin.x + plot.size.width
        } else {
            plot.origin.x + ((start_slot + idx) as f64) * dx
        }
    };

    // Match Apple Memory Pressure: right-aligned scrolling green polygon with crisp 1pt stroke.
    let x0 = x_for(0);
    CGContext::begin_path(Some(ctx));
    CGContext::move_to_point(Some(ctx), x0, plot.origin.y);
    for (i, p) in points.iter().enumerate() {
        let x = x_for(i);
        let h = ((p.ratio_pct.clamp(4.0, 100.0) as f64) / 100.0) * plot.size.height;
        CGContext::add_line_to_point(Some(ctx), x, plot.origin.y + h);
        if points.len() == 1 {
            CGContext::add_line_to_point(Some(ctx), plot.origin.x + plot.size.width, plot.origin.y + h);
        }
    }
    CGContext::add_line_to_point(Some(ctx), plot.origin.x + plot.size.width, plot.origin.y);
    CGContext::close_path(Some(ctx));
    CGContext::set_rgb_fill_color(Some(ctx), r, g, b, 0.26);
    CGContext::fill_path(Some(ctx));

    CGContext::begin_path(Some(ctx));
    for (i, p) in points.iter().enumerate() {
        let x = x_for(i);
        let h = ((p.ratio_pct.clamp(4.0, 100.0) as f64) / 100.0) * plot.size.height;
        if i == 0 {
            CGContext::move_to_point(Some(ctx), x, plot.origin.y + h);
        } else {
            CGContext::add_line_to_point(Some(ctx), x, plot.origin.y + h);
        }
        if points.len() == 1 {
            CGContext::add_line_to_point(Some(ctx), plot.origin.x + plot.size.width, plot.origin.y + h);
        }
    }
    CGContext::set_rgb_stroke_color(Some(ctx), r, g, b, 0.95);
    CGContext::set_line_width(Some(ctx), 1.0);
    CGContext::stroke_path(Some(ctx));
}

fn draw_single_area(
    ctx: &CGContext,
    plot: CGRect,
    values: &[f32],
    fixed_max: Option<f32>,
    r: f64,
    g: f64,
    b: f64,
) {
    if values.is_empty() {
        return;
    }
    let max_val = fixed_max.unwrap_or_else(|| {
        values
            .iter()
            .copied()
            .fold(10.0f32, |acc, v| if v.is_finite() { acc.max(v) } else { acc })
            * 1.15
    });
    let denom = max_val.max(1e-3) as f64;
    let slots = HISTORY_LEN.max(values.len()) as f64;
    let dx = plot.size.width / slots;
    let start_slot = (slots as usize).saturating_sub(values.len());
    let full_span = fixed_max.is_some();

    let first_y = plot.origin.y + ((values[0].max(0.0) as f64) / denom).clamp(0.0, 1.0) * plot.size.height;
    let x0 = if full_span {
        plot.origin.x
    } else {
        plot.origin.x + (start_slot as f64) * dx
    };

    CGContext::begin_path(Some(ctx));
    CGContext::move_to_point(Some(ctx), x0, plot.origin.y);
    if full_span {
        CGContext::add_line_to_point(Some(ctx), plot.origin.x, first_y);
    }
    for (i, &v) in values.iter().enumerate() {
        let x = if i == values.len() - 1 {
            plot.origin.x + plot.size.width
        } else {
            plot.origin.x + ((start_slot + i) as f64) * dx
        };
        let y = plot.origin.y + ((v.max(0.0) as f64) / denom).clamp(0.0, 1.0) * plot.size.height;
        CGContext::add_line_to_point(Some(ctx), x, y);
    }
    CGContext::add_line_to_point(Some(ctx), plot.origin.x + plot.size.width, plot.origin.y);
    CGContext::close_path(Some(ctx));
    CGContext::set_rgb_fill_color(Some(ctx), r, g, b, 0.28);
    CGContext::fill_path(Some(ctx));

    CGContext::begin_path(Some(ctx));
    if full_span {
        CGContext::move_to_point(Some(ctx), plot.origin.x, first_y);
    }
    for (i, &v) in values.iter().enumerate() {
        let x = if i == values.len() - 1 {
            plot.origin.x + plot.size.width
        } else {
            plot.origin.x + ((start_slot + i) as f64) * dx
        };
        let y = plot.origin.y + ((v.max(0.0) as f64) / denom).clamp(0.0, 1.0) * plot.size.height;
        if i == 0 && !full_span {
            CGContext::move_to_point(Some(ctx), x, y);
        } else {
            CGContext::add_line_to_point(Some(ctx), x, y);
        }
    }
    CGContext::set_rgb_stroke_color(Some(ctx), r, g, b, 0.95);
    CGContext::set_line_width(Some(ctx), 1.0);
    CGContext::stroke_path(Some(ctx));
}

fn draw_dual_series(
    ctx: &CGContext,
    plot: CGRect,
    points: &[DualPoint],
    a_rgb: (f64, f64, f64),
    b_rgb: (f64, f64, f64),
) {
    if points.is_empty() {
        return;
    }
    let mut peak = 1.0f32;
    for p in points {
        if p.a.is_finite() {
            peak = peak.max(p.a);
        }
        if p.b.is_finite() {
            peak = peak.max(p.b);
        }
    }
    let denom = (peak as f64) * 1.15;
    let slots = HISTORY_LEN.max(points.len()) as f64;
    let dx = plot.size.width / slots;
    let start_slot = (slots as usize).saturating_sub(points.len());

    let draw_one = |get: fn(&DualPoint) -> f32, (r, g, b): (f64, f64, f64)| {
        CGContext::begin_path(Some(ctx));
        let x0 = plot.origin.x + (start_slot as f64) * dx;
        CGContext::move_to_point(Some(ctx), x0, plot.origin.y);
        for (i, p) in points.iter().enumerate() {
            let x = plot.origin.x + ((start_slot + i) as f64) * dx;
            let y = plot.origin.y + ((get(p).max(0.0) as f64) / denom).clamp(0.0, 1.0) * plot.size.height;
            CGContext::add_line_to_point(Some(ctx), x, y);
        }
        let x_end = plot.origin.x + ((start_slot + points.len() - 1) as f64) * dx;
        CGContext::add_line_to_point(Some(ctx), x_end, plot.origin.y);
        CGContext::close_path(Some(ctx));
        CGContext::set_rgb_fill_color(Some(ctx), r, g, b, 0.25);
        CGContext::fill_path(Some(ctx));

        CGContext::begin_path(Some(ctx));
        for (i, p) in points.iter().enumerate() {
            let x = plot.origin.x + ((start_slot + i) as f64) * dx;
            let y = plot.origin.y + ((get(p).max(0.0) as f64) / denom).clamp(0.0, 1.0) * plot.size.height;
            if i == 0 {
                CGContext::move_to_point(Some(ctx), x, y);
            } else {
                CGContext::add_line_to_point(Some(ctx), x, y);
            }
        }
        CGContext::set_rgb_stroke_color(Some(ctx), r, g, b, 0.95);
        CGContext::set_line_width(Some(ctx), 1.4);
        CGContext::stroke_path(Some(ctx));
    };

    draw_one(|p| p.a, a_rgb);
    draw_one(|p| p.b, b_rgb);
}

fn draw_gpu_history(ctx: &CGContext, plot: CGRect, points: &[GpuPoint]) {
    if points.is_empty() {
        return;
    }
    let slots = HISTORY_LEN.max(points.len()) as f64;
    let dx = plot.size.width / slots;
    let start_slot = (slots as usize).saturating_sub(points.len());
    let bar_w = (dx + 0.3).max(1.2);

    for (i, p) in points.iter().enumerate() {
        let x = plot.origin.x + ((start_slot + i) as f64) * dx;
        let dh = ((p.device.clamp(0.0, 100.0) as f64) / 100.0) * plot.size.height;
        if dh > 0.3 {
            CGContext::set_rgb_fill_color(Some(ctx), 0.16, 0.62, 0.96, 0.65);
            CGContext::fill_rect(
                Some(ctx),
                CGRect::new(CGPoint::new(x, plot.origin.y), CGSize::new(bar_w, dh)),
            );
        }
    }
    // Renderer line overlay (green)
    CGContext::begin_path(Some(ctx));
    for (i, p) in points.iter().enumerate() {
        let x = plot.origin.x + ((start_slot + i) as f64) * dx;
        let y = plot.origin.y + ((p.renderer.clamp(0.0, 100.0) as f64) / 100.0) * plot.size.height;
        if i == 0 {
            CGContext::move_to_point(Some(ctx), x, y);
        } else {
            CGContext::add_line_to_point(Some(ctx), x, y);
        }
    }
    CGContext::set_rgb_stroke_color(Some(ctx), 0.25, 0.85, 0.45, 0.95);
    CGContext::set_line_width(Some(ctx), 1.3);
    CGContext::stroke_path(Some(ctx));
}

fn draw_core_bars(
    ctx: &CGContext,
    plot: CGRect,
    cores: &[CoreLoadSample],
    perf_cores: usize,
    compact_dock: bool,
) {
    if cores.is_empty() {
        return;
    }
    let n = cores.len();
    let has_split = perf_cores > 0 && perf_cores < n;
    let gap = if compact_dock { 2.0 } else { 4.0 };
    let cluster_gap = if has_split {
        if compact_dock { 5.0 } else { 10.0 }
    } else {
        0.0
    };
    let total_gaps = gap * (n.saturating_sub(1) as f64) + cluster_gap;
    let col_w = ((plot.size.width - total_gaps) / (n as f64)).max(2.0);
    let segments = if compact_dock { 12usize } else { 18usize };
    let seg_gap = 1.5;
    let seg_h = ((plot.size.height - seg_gap * (segments.saturating_sub(1) as f64))
        / (segments as f64))
        .max(1.5);

    let mut x = plot.origin.x;
    for (idx, c) in cores.iter().enumerate() {
        if has_split && idx == perf_cores {
            // Subtle divider line between Performance and Efficiency clusters
            let div_x = x + cluster_gap * 0.45;
            CGContext::set_rgb_stroke_color(Some(ctx), 0.6, 0.6, 0.65, 0.35);
            CGContext::set_line_width(Some(ctx), 1.0);
            CGContext::begin_path(Some(ctx));
            CGContext::move_to_point(Some(ctx), div_x, plot.origin.y + 2.0);
            CGContext::add_line_to_point(Some(ctx), div_x, plot.origin.y + plot.size.height - 2.0);
            CGContext::stroke_path(Some(ctx));
            x += cluster_gap;
        }

        let sys_segs = ((c.system_pct.clamp(0.0, 100.0) / 100.0) * (segments as f32)).round() as usize;
        let tot_segs = (((c.system_pct + c.user_pct).clamp(0.0, 100.0) / 100.0) * (segments as f32))
            .round() as usize;

        let is_perf_core = has_split && idx < perf_cores;
        for s in 0..segments {
            let y = plot.origin.y + (s as f64) * (seg_h + seg_gap);
            if s < sys_segs {
                CGContext::set_rgb_fill_color(Some(ctx), 0.95, 0.27, 0.23, 0.95);
            } else if s < tot_segs {
                if is_perf_core && !compact_dock {
                    // Performance cores: Apple electric cyan-blue; Efficiency cores: Apple green
                    CGContext::set_rgb_fill_color(Some(ctx), 0.22, 0.74, 0.98, 0.95);
                } else {
                    CGContext::set_rgb_fill_color(Some(ctx), 0.20, 0.78, 0.35, 0.95);
                }
            } else {
                CGContext::set_rgb_fill_color(Some(ctx), 0.45, 0.48, 0.52, 0.20);
            }
            CGContext::fill_rect(
                Some(ctx),
                CGRect::new(CGPoint::new(x, y), CGSize::new(col_w, seg_h)),
            );
        }

        x += col_w + gap;
    }
}
