//! Floating auxiliary monitor windows matching macOS Activity Monitor's Window menu:
//! - CPU Usage (`Cmd+2`): Compact per-core vertical segmented meters (P/E cluster grouped)
//! - CPU History (`Cmd+3`): Grid of per-core scrolling System/User graphs
//! - GPU History (`Cmd+4`): Scrolling GPU Device/Renderer/Tiler graph + Model & Memory
//! + Live CoreGraphics Dock Tile updater.

use crate::format::{format_bytes_mem, format_pct_with_symbol};
use crate::model::{CpuTopology, DockIconMode, SystemSnapshot};
use crate::ui::graphs::{GraphData, GraphView};
use objc2::rc::Retained;
use objc2_app_kit::{
    NSApplication, NSAutoresizingMaskOptions, NSBackingStoreType, NSColor, NSFloatingWindowLevel,
    NSFont, NSFontWeightSemibold, NSNormalWindowLevel, NSPanel, NSTextAlignment, NSTextField,
    NSView, NSWindowStyleMask,
};
use objc2_core_foundation::{CGPoint, CGRect, CGSize};
use objc2_foundation::{MainThreadMarker, NSString};

pub struct AuxiliaryMonitors {
    cpu_usage_panel: Option<(Retained<NSPanel>, Retained<GraphView>, Retained<NSTextField>)>,
    cpu_history_panel: Option<(Retained<NSPanel>, Vec<Retained<GraphView>>)>,
    gpu_history_panel: Option<(Retained<NSPanel>, Retained<GraphView>, Retained<NSTextField>)>,
    dock_graph: Option<Retained<GraphView>>,
    keep_on_top: bool,
}

impl AuxiliaryMonitors {
    pub fn new(keep_on_top: bool) -> Self {
        Self {
            cpu_usage_panel: None,
            cpu_history_panel: None,
            gpu_history_panel: None,
            dock_graph: None,
            keep_on_top,
        }
    }

    pub fn has_visible_monitor(&self) -> bool {
        self.cpu_usage_panel.as_ref().is_some_and(|(p, _, _)| p.isVisible())
            || self.cpu_history_panel.as_ref().is_some_and(|(p, _)| p.isVisible())
            || self.gpu_history_panel.as_ref().is_some_and(|(p, _, _)| p.isVisible())
    }

    pub fn is_gpu_history_visible(&self) -> bool {
        self.gpu_history_panel.as_ref().is_some_and(|(p, _, _)| p.isVisible())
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
