//! Multi-instance live-updating Process Inspector matching macOS Activity Monitor's
//! `ProcessInspector.nib` (Header + Memory / Statistics / Open Files & Ports + Sample / Quit).

use crate::format::*;
use crate::model::{ProcessRow, SystemSnapshot};
use crate::sys::inspector::inspect_open_fds;
use crate::tcb::identity::ProcKey;
use crate::ui::actions::{copy_string_to_pasteboard, ActionTarget};
use crate::ui::graphs::{GraphData, GraphView};
use crate::ui::table_policy::contains_ascii_icase;
use objc2::rc::Retained;
use objc2::runtime::AnyObject;
use objc2::sel;
use objc2_app_kit::{
    NSAutoresizingMaskOptions, NSBackingStoreType, NSBezelStyle, NSButton, NSColor, NSFont,
    NSFontWeightSemibold, NSImage, NSImageView, NSPanel, NSScrollView, NSSearchField, NSTabView,
    NSTabViewItem, NSTextAlignment, NSTextField, NSTextView, NSView, NSWindowStyleMask,
};
use objc2_core_foundation::{CGPoint, CGRect, CGSize};
use objc2_foundation::{MainThreadMarker, NSString};

fn kv_pair(
    mtm: MainThreadMarker,
    parent: &NSView,
    y: f64,
    label: &str,
) -> Retained<NSTextField> {
    let kl = NSTextField::labelWithString(&NSString::from_str(label), mtm);
    kl.setFrame(CGRect::new(CGPoint::new(12.0, y), CGSize::new(170.0, 17.0)));
    kl.setFont(Some(&NSFont::systemFontOfSize(12.0)));
    kl.setTextColor(Some(&NSColor::secondaryLabelColor()));
    kl.setAlignment(NSTextAlignment::Right);
    parent.addSubview(&kl);

    let vl = NSTextField::labelWithString(&NSString::from_str(NO_VALUE), mtm);
    vl.setFrame(CGRect::new(CGPoint::new(190.0, y), CGSize::new(220.0, 17.0)));
    vl.setFont(Some(&NSFont::monospacedDigitSystemFontOfSize_weight(12.0, 0.0)));
    vl.setSelectable(true);
    parent.addSubview(&vl);
    vl
}

pub struct InspectorWindow {
    pub key: ProcKey,
    pub target: ActionTarget,
    pub parent_pid: i32,
    pub panel: Retained<NSPanel>,
    title_lbl: Retained<NSTextField>,
    parent_btn: Retained<NSButton>,
    pgid_lbl: Retained<NSTextField>,
    user_lbl: Retained<NSTextField>,
    path_lbl: Retained<NSTextField>,
    cpu_sparkline: Retained<GraphView>,
    cpu_hist: Vec<f32>,

    // Memory tab
    m_phys: Retained<NSTextField>,
    m_real: Retained<NSTextField>,
    m_virt: Retained<NSTextField>,
    m_wired: Retained<NSTextField>,
    m_peak: Retained<NSTextField>,
    m_neural: Retained<NSTextField>,
    m_faults: Retained<NSTextField>,
    m_pageins: Retained<NSTextField>,

    // Statistics tab
    s_cpu: Retained<NSTextField>,
    s_cputime: Retained<NSTextField>,
    s_threads: Retained<NSTextField>,
    s_ports: Retained<NSTextField>,
    s_wakeups: Retained<NSTextField>,
    s_csw: Retained<NSTextField>,
    s_mach_sys: Retained<NSTextField>,
    s_unix_sys: Retained<NSTextField>,
    s_msgs: Retained<NSTextField>,
    s_disk: Retained<NSTextField>,
    s_gpu: Retained<NSTextField>,
    s_assert: Retained<NSTextField>,

    // Open Files and Ports tab
    fds_view: Retained<NSTextView>,
    fds_filter: Retained<NSSearchField>,
    fds_cached_lines: Vec<String>,
    fds_refresh_tick: u32,
}

impl InspectorWindow {
    pub fn open(
        mtm: MainThreadMarker,
        row: &ProcessRow,
        parent_name: Option<&str>,
        icon: Option<&NSImage>,
        action_owner: &AnyObject,
        window_tag: isize,
    ) -> Self {
        let target = ActionTarget::capture_from_row(row);
        let w = 440.0;
        let h = 480.0;
        let offset = ((window_tag % 8) as f64) * 24.0;
        let rect = CGRect::new(
            CGPoint::new(260.0 + offset, 180.0 - offset),
            CGSize::new(w, h),
        );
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
        panel.setTitle(&NSString::from_str(&format!("{} ({})", row.name, row.pid)));
        unsafe { panel.setReleasedWhenClosed(false) };

        let root = NSView::initWithFrame(mtm.alloc(), CGRect::new(CGPoint::ZERO, rect.size));

        // --- Header ---
        let icon_view = NSImageView::initWithFrame(
            mtm.alloc(),
            CGRect::new(CGPoint::new(16.0, h - 54.0), CGSize::new(36.0, 36.0)),
        );
        if let Some(img) = icon {
            icon_view.setImage(Some(img));
        }
        icon_view.setAutoresizingMask(NSAutoresizingMaskOptions::ViewMinYMargin);
        root.addSubview(&icon_view);

        let title_lbl = NSTextField::labelWithString(
            &NSString::from_str(&format!("{} ({})", row.name, row.pid)),
            mtm,
        );
        title_lbl.setFrame(CGRect::new(CGPoint::new(62.0, h - 38.0), CGSize::new(w - 196.0, 20.0)));
        title_lbl.setFont(Some(&NSFont::systemFontOfSize_weight(14.0, unsafe {
            NSFontWeightSemibold
        })));
        title_lbl.setAutoresizingMask(
            NSAutoresizingMaskOptions::ViewWidthSizable | NSAutoresizingMaskOptions::ViewMinYMargin,
        );
        root.addSubview(&title_lbl);

        // Live per-process Retina CPU % sparkline in header right
        let cpu_sparkline = GraphView::new(
            mtm,
            CGRect::new(CGPoint::new(w - 126.0, h - 54.0), CGSize::new(112.0, 34.0)),
            GraphData::SingleArea {
                values: Vec::new(),
                fixed_max: None,
                r: 0.224,
                g: 0.831,
                b: 1.0,
            },
            true,
        );
        cpu_sparkline.setAutoresizingMask(
            NSAutoresizingMaskOptions::ViewMinXMargin | NSAutoresizingMaskOptions::ViewMinYMargin,
        );
        root.addSubview(&cpu_sparkline);

        // Parent Process clickable link
        let pl = NSTextField::labelWithString(&NSString::from_str("Parent Process:"), mtm);
        pl.setFrame(CGRect::new(CGPoint::new(14.0, h - 78.0), CGSize::new(112.0, 16.0)));
        pl.setFont(Some(&NSFont::systemFontOfSize(11.5)));
        pl.setTextColor(Some(&NSColor::secondaryLabelColor()));
        pl.setAlignment(NSTextAlignment::Right);
        pl.setAutoresizingMask(NSAutoresizingMaskOptions::ViewMinYMargin);
        root.addSubview(&pl);

        let parent_title = match parent_name {
            Some(pn) => format!("{pn} ({})", row.ppid),
            None => format!("PID {}", row.ppid),
        };
        let parent_btn = unsafe {
            NSButton::buttonWithTitle_target_action(
                &NSString::from_str(&parent_title),
                Some(action_owner),
                Some(sel!(inspectorInspectParent:)),
                mtm,
            )
        };
        parent_btn.setBordered(false);
        parent_btn.setTag(window_tag);
        parent_btn.setFrame(CGRect::new(CGPoint::new(132.0, h - 80.0), CGSize::new(280.0, 18.0)));
        parent_btn.setAlignment(NSTextAlignment::Left);
        parent_btn.setFont(Some(&NSFont::systemFontOfSize(11.5)));
        parent_btn.setAutoresizingMask(NSAutoresizingMaskOptions::ViewMinYMargin);
        root.addSubview(&parent_btn);

        let mk_hdr = |y: f64, key: &str, val: &str| {
            let k = NSTextField::labelWithString(&NSString::from_str(key), mtm);
            k.setFrame(CGRect::new(CGPoint::new(14.0, y), CGSize::new(112.0, 16.0)));
            k.setFont(Some(&NSFont::systemFontOfSize(11.5)));
            k.setTextColor(Some(&NSColor::secondaryLabelColor()));
            k.setAlignment(NSTextAlignment::Right);
            k.setAutoresizingMask(NSAutoresizingMaskOptions::ViewMinYMargin);
            root.addSubview(&k);

            let v = NSTextField::labelWithString(&NSString::from_str(val), mtm);
            v.setFrame(CGRect::new(CGPoint::new(132.0, y), CGSize::new(w - 150.0, 16.0)));
            v.setFont(Some(&NSFont::systemFontOfSize(11.5)));
            v.setSelectable(true);
            v.setAutoresizingMask(
                NSAutoresizingMaskOptions::ViewWidthSizable
                    | NSAutoresizingMaskOptions::ViewMinYMargin,
            );
            root.addSubview(&v);
            v
        };

        let pgid_lbl = mk_hdr(h - 98.0, "Process Group:", &format!("{}", row.pgid));
        let user_lbl = mk_hdr(h - 118.0, "User:", &format!("{} ({})", row.user, row.uid));
        let path_lbl = mk_hdr(
            h - 138.0,
            "Executable Path:",
            row.exe_path.as_deref().unwrap_or(NO_VALUE),
        );

        // --- 3-Tab View ---
        let tabs = NSTabView::initWithFrame(
            mtm.alloc(),
            CGRect::new(CGPoint::new(12.0, 48.0), CGSize::new(w - 24.0, h - 196.0)),
        );
        tabs.setAutoresizingMask(
            NSAutoresizingMaskOptions::ViewWidthSizable
                | NSAutoresizingMaskOptions::ViewHeightSizable,
        );

        // Tab 1: Memory
        let mem_v = NSView::initWithFrame(
            mtm.alloc(),
            CGRect::new(CGPoint::ZERO, CGSize::new(w - 36.0, 240.0)),
        );
        let m_phys = kv_pair(mtm, &mem_v, 206.0, "Memory (Phys Footprint):");
        let m_real = kv_pair(mtm, &mem_v, 182.0, "Real Memory Size:");
        let m_virt = kv_pair(mtm, &mem_v, 158.0, "Virtual Memory Size:");
        let m_wired = kv_pair(mtm, &mem_v, 134.0, "Wired Memory:");
        let m_peak = kv_pair(mtm, &mem_v, 110.0, "Peak Memory:");
        let m_neural = kv_pair(mtm, &mem_v, 86.0, "Neural Footprint:");
        let m_faults = kv_pair(mtm, &mem_v, 62.0, "Faults:");
        let m_pageins = kv_pair(mtm, &mem_v, 38.0, "Page Ins:");
        let tab_mem = unsafe { NSTabViewItem::initWithIdentifier(mtm.alloc(), None) };
        tab_mem.setLabel(&NSString::from_str("Memory"));
        tab_mem.setView(Some(&mem_v));
        tabs.addTabViewItem(&tab_mem);

        // Tab 2: Statistics
        let stat_v = NSView::initWithFrame(
            mtm.alloc(),
            CGRect::new(CGPoint::ZERO, CGSize::new(w - 36.0, 240.0)),
        );
        let s_cpu = kv_pair(mtm, &stat_v, 219.0, "% CPU:");
        let s_cputime = kv_pair(mtm, &stat_v, 200.0, "CPU Time:");
        let s_threads = kv_pair(mtm, &stat_v, 181.0, "Threads:");
        let s_ports = kv_pair(mtm, &stat_v, 162.0, "Open Files (FD Table):");
        let s_wakeups = kv_pair(mtm, &stat_v, 143.0, "Idle Wake Ups/sec:");
        let s_csw = kv_pair(mtm, &stat_v, 124.0, "Context Switches:");
        let s_mach_sys = kv_pair(mtm, &stat_v, 105.0, "Mach System Calls:");
        let s_unix_sys = kv_pair(mtm, &stat_v, 86.0, "Unix System Calls:");
        let s_msgs = kv_pair(mtm, &stat_v, 67.0, "Mach Msgs Sent/Rcvd:");
        let s_disk = kv_pair(mtm, &stat_v, 48.0, "Disk Read / Written:");
        let s_gpu = kv_pair(mtm, &stat_v, 29.0, "GPU % / Time:");
        let s_assert = kv_pair(mtm, &stat_v, 10.0, "Power Assertions:");
        let tab_stat = unsafe { NSTabViewItem::initWithIdentifier(mtm.alloc(), None) };
        tab_stat.setLabel(&NSString::from_str("Statistics"));
        tab_stat.setView(Some(&stat_v));
        tabs.addTabViewItem(&tab_stat);

        // Tab 3: Open Files and Ports (with live filter box + Copy & Refresh buttons!)
        let fds_container = NSView::initWithFrame(
            mtm.alloc(),
            CGRect::new(CGPoint::ZERO, CGSize::new(w - 36.0, 240.0)),
        );
        let fds_filter = NSSearchField::initWithFrame(
            mtm.alloc(),
            CGRect::new(CGPoint::new(4.0, 212.0), CGSize::new(w - 178.0, 22.0)),
        );
        fds_filter.setPlaceholderString(Some(&NSString::from_str("Filter open files & ports…")));
        fds_filter.setTag(window_tag);
        fds_filter.setAutoresizingMask(
            NSAutoresizingMaskOptions::ViewWidthSizable | NSAutoresizingMaskOptions::ViewMinYMargin,
        );
        unsafe {
            fds_filter.setTarget(Some(action_owner));
            fds_filter.setAction(Some(sel!(inspectorFilterFds:)));
        }
        fds_container.addSubview(&fds_filter);

        let fds_copy_btn = unsafe {
            NSButton::buttonWithTitle_target_action(
                &NSString::from_str("Copy"),
                Some(action_owner),
                Some(sel!(inspectorCopyFds:)),
                mtm,
            )
        };
        fds_copy_btn.setBezelStyle(NSBezelStyle::Push);
        fds_copy_btn.setTag(window_tag);
        fds_copy_btn.setFrame(CGRect::new(CGPoint::new(w - 168.0, 210.0), CGSize::new(58.0, 24.0)));
        fds_copy_btn.setAutoresizingMask(
            NSAutoresizingMaskOptions::ViewMinXMargin | NSAutoresizingMaskOptions::ViewMinYMargin,
        );
        fds_container.addSubview(&fds_copy_btn);

        let fds_ref_btn = unsafe {
            NSButton::buttonWithTitle_target_action(
                &NSString::from_str("Refresh"),
                Some(action_owner),
                Some(sel!(inspectorRefreshFds:)),
                mtm,
            )
        };
        fds_ref_btn.setBezelStyle(NSBezelStyle::Push);
        fds_ref_btn.setTag(window_tag);
        fds_ref_btn.setFrame(CGRect::new(CGPoint::new(w - 106.0, 210.0), CGSize::new(66.0, 24.0)));
        fds_ref_btn.setAutoresizingMask(
            NSAutoresizingMaskOptions::ViewMinXMargin | NSAutoresizingMaskOptions::ViewMinYMargin,
        );
        fds_container.addSubview(&fds_ref_btn);

        let fds_scroll = NSScrollView::initWithFrame(
            mtm.alloc(),
            CGRect::new(CGPoint::new(0.0, 0.0), CGSize::new(w - 36.0, 206.0)),
        );
        fds_scroll.setHasVerticalScroller(true);
        fds_scroll.setHasHorizontalScroller(true);
        fds_scroll.setAutoresizingMask(
            NSAutoresizingMaskOptions::ViewWidthSizable
                | NSAutoresizingMaskOptions::ViewHeightSizable,
        );
        let fds_view = NSTextView::initWithFrame(
            mtm.alloc(),
            CGRect::new(CGPoint::ZERO, CGSize::new(w - 40.0, 206.0)),
        );
        fds_view.setEditable(false);
        fds_view.setSelectable(true);
        fds_view.setFont(Some(&NSFont::monospacedSystemFontOfSize_weight(10.5, 0.0)));
        fds_scroll.setDocumentView(Some(&fds_view));
        fds_container.addSubview(&fds_scroll);

        let tab_fds = unsafe { NSTabViewItem::initWithIdentifier(mtm.alloc(), None) };
        tab_fds.setLabel(&NSString::from_str("Open Files and Ports"));
        tab_fds.setView(Some(&fds_container));
        tabs.addTabViewItem(&tab_fds);

        root.addSubview(&tabs);

        // --- Footer buttons ---
        let sample_btn = unsafe {
            NSButton::buttonWithTitle_target_action(
                &NSString::from_str("Sample"),
                Some(action_owner),
                Some(sel!(inspectorSample:)),
                mtm,
            )
        };
        sample_btn.setBezelStyle(NSBezelStyle::Push);
        sample_btn.setTag(window_tag);
        sample_btn.setFrame(CGRect::new(CGPoint::new(14.0, 12.0), CGSize::new(86.0, 28.0)));
        root.addSubview(&sample_btn);

        let finder_btn = unsafe {
            NSButton::buttonWithTitle_target_action(
                &NSString::from_str("Show in Finder"),
                Some(action_owner),
                Some(sel!(inspectorRevealFinder:)),
                mtm,
            )
        };
        finder_btn.setBezelStyle(NSBezelStyle::Push);
        finder_btn.setTag(window_tag);
        finder_btn.setFrame(CGRect::new(CGPoint::new(108.0, 12.0), CGSize::new(118.0, 28.0)));
        root.addSubview(&finder_btn);

        let quit_btn = unsafe {
            NSButton::buttonWithTitle_target_action(
                &NSString::from_str("Quit"),
                Some(action_owner),
                Some(sel!(inspectorQuit:)),
                mtm,
            )
        };
        quit_btn.setBezelStyle(NSBezelStyle::Push);
        quit_btn.setTag(window_tag);
        quit_btn.setFrame(CGRect::new(CGPoint::new(w - 98.0, 12.0), CGSize::new(84.0, 28.0)));
        quit_btn.setAutoresizingMask(NSAutoresizingMaskOptions::ViewMinXMargin);
        root.addSubview(&quit_btn);

        panel.setContentView(Some(&root));
        panel.makeKeyAndOrderFront(None);

        let mut insp = Self {
            key: row.key,
            target,
            parent_pid: row.ppid,
            panel,
            title_lbl,
            parent_btn,
            pgid_lbl,
            user_lbl,
            path_lbl,
            cpu_sparkline,
            cpu_hist: Vec::with_capacity(60),
            m_phys,
            m_real,
            m_virt,
            m_wired,
            m_peak,
            m_neural,
            m_faults,
            m_pageins,
            s_cpu,
            s_cputime,
            s_threads,
            s_ports,
            s_wakeups,
            s_csw,
            s_mach_sys,
            s_unix_sys,
            s_msgs,
            s_disk,
            s_gpu,
            s_assert,
            fds_view,
            fds_filter,
            fds_cached_lines: Vec::new(),
            fds_refresh_tick: 0,
        };
        insp.apply_row(row);
        insp.refresh_fds(row.pid, row.exe_path.as_deref());
        insp
    }

    pub fn update_from_snapshot(&mut self, snap: &SystemSnapshot) {
        if !self.panel.isVisible() {
            return;
        }
        if snap.processes.is_unavailable() {
            return;
        }
        if let Some(row) = snap.process_rows().iter().find(|p| p.key == self.key) {
            self.apply_row(row);
            if snap.processes.is_fresh() {
                self.fds_refresh_tick = self.fds_refresh_tick.wrapping_add(1);
                if self.fds_refresh_tick % 5 == 0 {
                    self.refresh_fds(row.pid, row.exe_path.as_deref());
                }
            }
        } else if snap.processes.is_fresh() {
            let term = format!("{} ({}) (Terminated)", self.target.name, self.key.pid());
            self.title_lbl.setStringValue(&NSString::from_str(&term));
            self.panel.setTitle(&NSString::from_str(&term));
        }
    }

    fn apply_row(&mut self, r: &ProcessRow) {
        let _ = (&self.parent_btn, &self.pgid_lbl, &self.user_lbl, &self.path_lbl);
        if let Some(c) = r.cpu_pct.filter(|v| v.is_finite() && *v >= 0.0) {
            if self.cpu_hist.len() >= 60 {
                self.cpu_hist.remove(0);
            }
            self.cpu_hist.push(c as f32);
            self.cpu_sparkline.set_data(GraphData::SingleArea {
                values: self.cpu_hist.clone(),
                fixed_max: None,
                r: 0.224,
                g: 0.831,
                b: 1.0,
            });
        }
        self.m_phys.setStringValue(&NSString::from_str(
            &r.phys_footprint.map(format_bytes_mem).unwrap_or_else(|| NO_VALUE.into()),
        ));
        self.m_real.setStringValue(&NSString::from_str(
            &r.resident_size.map(format_bytes_mem).unwrap_or_else(|| NO_VALUE.into()),
        ));
        self.m_virt.setStringValue(&NSString::from_str(
            &r.virtual_size.map(format_bytes_mem).unwrap_or_else(|| NO_VALUE.into()),
        ));
        self.m_wired.setStringValue(&NSString::from_str(
            &r.wired_size.map(format_bytes_mem).unwrap_or_else(|| NO_VALUE.into()),
        ));
        self.m_peak.setStringValue(&NSString::from_str(
            &r.peak_footprint.map(format_bytes_mem).unwrap_or_else(|| NO_VALUE.into()),
        ));
        self.m_neural.setStringValue(&NSString::from_str(
            &r.neural_footprint.map(format_bytes_mem).unwrap_or_else(|| NO_VALUE.into()),
        ));
        self.m_faults.setStringValue(&NSString::from_str(
            &r.faults.map(format_count).unwrap_or_else(|| NO_VALUE.into()),
        ));
        self.m_pageins.setStringValue(&NSString::from_str(
            &r.pageins.map(format_count).unwrap_or_else(|| NO_VALUE.into()),
        ));

        self.s_cpu.setStringValue(&NSString::from_str(
            &r.cpu_pct.map(format_pct).unwrap_or_else(|| NO_VALUE.into()),
        ));
        self.s_cputime.setStringValue(&NSString::from_str(
            &r.cpu_time_ns.map(format_cpu_time).unwrap_or_else(|| NO_VALUE.into()),
        ));
        self.s_threads.setStringValue(&NSString::from_str(
            &r.threads.map(|v| format_count(v as u64)).unwrap_or_else(|| NO_VALUE.into()),
        ));
        self.s_ports.setStringValue(&NSString::from_str(
            &r.open_files
                .map(|v| format_count(v as u64))
                .unwrap_or_else(|| NO_VALUE.into()),
        ));
        self.s_wakeups.setStringValue(&NSString::from_str(
            &r.idle_wakeups_per_sec.map(format_ops_rate).unwrap_or_else(|| NO_VALUE.into()),
        ));
        self.s_csw.setStringValue(&NSString::from_str(
            &r.context_switches.map(format_count).unwrap_or_else(|| NO_VALUE.into()),
        ));
        self.s_mach_sys.setStringValue(&NSString::from_str(
            &r.syscalls_mach.map(format_count).unwrap_or_else(|| NO_VALUE.into()),
        ));
        self.s_unix_sys.setStringValue(&NSString::from_str(
            &r.syscalls_unix.map(format_count).unwrap_or_else(|| NO_VALUE.into()),
        ));
        let msgs = match (r.messages_sent, r.messages_rcvd) {
            (Some(s), Some(rc)) => format!("{} / {}", format_count(s), format_count(rc)),
            _ => NO_VALUE.into(),
        };
        self.s_msgs.setStringValue(&NSString::from_str(&msgs));
        let disk = match (r.disk_bytes_read, r.disk_bytes_written) {
            (Some(rd), Some(wr)) => format!("{} / {}", format_bytes_si(rd), format_bytes_si(wr)),
            _ => NO_VALUE.into(),
        };
        self.s_disk.setStringValue(&NSString::from_str(&disk));
        let gpu = match (r.gpu_pct, r.gpu_time_ns) {
            (Some(p), Some(t)) => format!("{}% / {}", format_pct(p), format_cpu_time(t)),
            (None, Some(t)) => format!("-- / {}", format_cpu_time(t)),
            _ => NO_VALUE.into(),
        };
        self.s_gpu.setStringValue(&NSString::from_str(&gpu));
        let assert_str = if r.preventing_sleep {
            format!("{} (Preventing Sleep)", r.assertion_count)
        } else {
            format!("{}", r.assertion_count)
        };
        self.s_assert.setStringValue(&NSString::from_str(&assert_str));
    }

    pub fn refresh_fds(&mut self, pid: i32, exe_path: Option<&str>) {
        self.fds_cached_lines = match inspect_open_fds(pid, exe_path) {
            Ok(list) if !list.is_empty() => list
                .into_iter()
                .map(|e| format!("{:>6}  {}", e.label, e.detail))
                .collect(),
            Ok(_) => vec!["No open files or ports.".into()],
            Err(libc::EPERM) => vec![
                "Open files and ports unavailable without elevated privileges (EPERM).".into(),
                "Use Actions → Relaunch Elevated… to inspect root-owned processes.".into(),
            ],
            Err(_) => vec!["Process exited or unavailable.".into()],
        };
        self.apply_fd_filter();
    }

    pub fn apply_fd_filter(&self) {
        let q = self.fds_filter.stringValue().to_string();
        let trimmed = q.trim();
        let text = if trimmed.is_empty() {
            self.fds_cached_lines.join("\n")
        } else {
            self.fds_cached_lines
                .iter()
                .filter(|line| contains_ascii_icase(line, trimmed))
                .cloned()
                .collect::<Vec<_>>()
                .join("\n")
        };
        self.fds_view.setString(&NSString::from_str(&text));
    }

    pub fn copy_visible_fds(&self) {
        copy_string_to_pasteboard(&self.fds_view.string().to_string());
    }
}
