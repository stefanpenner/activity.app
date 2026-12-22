//! Multi-instance live-updating Process Inspector matching macOS Activity Monitor's
//! `ProcessInspector.nib` (Header + Memory / Statistics / Open Files & Ports + Sample / Quit).
//!
//! Uses deterministic `layout` / `resizeSubviewsWithOldSize:` container views rather than
//! incremental `autoresizingMask` deltas so margins never drift or overlap across any
//! resize sequence (min, narrow, tall, fullscreen, or shrink-then-grow).

use crate::format::*;
use crate::model::{ProcessRow, SystemSnapshot};
use crate::sys::inspector::inspect_open_fds;
use crate::tcb::identity::ProcKey;
use crate::ui::actions::{copy_string_to_pasteboard, ActionTarget};
use crate::ui::graphs::{GraphData, GraphView};
use crate::ui::table_policy::contains_ascii_icase;
use objc2::rc::Retained;
use objc2::runtime::AnyObject;
use objc2::{define_class, msg_send, sel, DeclaredClass, MainThreadOnly};
use objc2_app_kit::{
    NSBackingStoreType, NSBezelStyle, NSButton, NSColor, NSFocusRingType, NSFont,
    NSFontWeightSemibold, NSImage, NSImageView, NSLineBreakMode, NSPanel, NSScrollView,
    NSSearchField, NSTabView, NSTabViewItem, NSTextAlignment, NSTextField, NSTextView, NSView,
    NSWindowStyleMask,
};
use objc2_core_foundation::{CGPoint, CGRect, CGSize};
use objc2_foundation::{MainThreadMarker, NSRect, NSSize, NSString};
use std::cell::RefCell;

fn configure_single_line_label(lbl: &NSTextField, mode: NSLineBreakMode) {
    lbl.setUsesSingleLineMode(true);
    lbl.setLineBreakMode(mode);
    lbl.setFocusRingType(NSFocusRingType::None);
}

// ---------------------------------------------------------------------------
// Deterministic top-anchored key/value grid for Memory & Statistics tabs
// ---------------------------------------------------------------------------

struct InspectorKvGridIvars {
    rows: RefCell<Vec<(Retained<NSTextField>, Retained<NSTextField>)>>,
    row_step: f64,
    top_pad: f64,
}

define_class!(
    #[unsafe(super(NSView))]
    #[thread_kind = MainThreadOnly]
    #[ivars = InspectorKvGridIvars]
    struct InspectorKvGridView;

    impl InspectorKvGridView {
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

impl InspectorKvGridView {
    fn new(mtm: MainThreadMarker, frame: NSRect, row_step: f64, top_pad: f64) -> Retained<Self> {
        let this = mtm.alloc::<Self>().set_ivars(InspectorKvGridIvars {
            rows: RefCell::new(Vec::new()),
            row_step,
            top_pad,
        });
        let v: Retained<Self> = unsafe { msg_send![super(this), initWithFrame: frame] };
        v.setAutoresizesSubviews(false);
        v.setClipsToBounds(true);
        v
    }

    fn add_row(&self, mtm: MainThreadMarker, label: &str) -> Retained<NSTextField> {
        let kl = NSTextField::labelWithString(&NSString::from_str(label), mtm);
        kl.setFont(Some(&NSFont::systemFontOfSize(12.0)));
        kl.setTextColor(Some(&NSColor::secondaryLabelColor()));
        kl.setAlignment(NSTextAlignment::Right);
        configure_single_line_label(&kl, NSLineBreakMode::ByTruncatingTail);
        self.addSubview(&kl);

        let vl = NSTextField::labelWithString(&NSString::from_str(NO_VALUE), mtm);
        vl.setFont(Some(&NSFont::monospacedDigitSystemFontOfSize_weight(12.0, 0.0)));
        vl.setSelectable(true);
        configure_single_line_label(&vl, NSLineBreakMode::ByTruncatingTail);
        self.addSubview(&vl);

        self.ivars().rows.borrow_mut().push((kl, vl.clone()));
        vl
    }

    fn apply_layout(&self) {
        let b = self.bounds();
        let pad_l = 12.0;
        let pad_r = 12.0;
        let key_w = 172.0;
        let val_x = pad_l + key_w + 8.0;
        let val_w = (b.size.width - val_x - pad_r).max(80.0);
        let row_h = 17.0;
        let step = self.ivars().row_step;
        let mut y = b.size.height - self.ivars().top_pad - row_h;

        for (k, v) in self.ivars().rows.borrow().iter() {
            k.setFrame(CGRect::new(CGPoint::new(pad_l, y), CGSize::new(key_w, row_h)));
            v.setFrame(CGRect::new(CGPoint::new(val_x, y), CGSize::new(val_w, row_h)));
            y -= step;
        }
    }
}

// ---------------------------------------------------------------------------
// Deterministic layout for Open Files and Ports tab
// ---------------------------------------------------------------------------

struct InspectorFdsViewIvars {
    filter: RefCell<Option<Retained<NSSearchField>>>,
    copy_btn: RefCell<Option<Retained<NSButton>>>,
    ref_btn: RefCell<Option<Retained<NSButton>>>,
    scroll: RefCell<Option<Retained<NSScrollView>>>,
    text_view: RefCell<Option<Retained<NSTextView>>>,
}

define_class!(
    #[unsafe(super(NSView))]
    #[thread_kind = MainThreadOnly]
    #[ivars = InspectorFdsViewIvars]
    struct InspectorFdsView;

    impl InspectorFdsView {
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

impl InspectorFdsView {
    fn new(mtm: MainThreadMarker, frame: NSRect) -> Retained<Self> {
        let this = mtm.alloc::<Self>().set_ivars(InspectorFdsViewIvars {
            filter: RefCell::new(None),
            copy_btn: RefCell::new(None),
            ref_btn: RefCell::new(None),
            scroll: RefCell::new(None),
            text_view: RefCell::new(None),
        });
        let v: Retained<Self> = unsafe { msg_send![super(this), initWithFrame: frame] };
        v.setAutoresizesSubviews(false);
        v.setClipsToBounds(true);
        v
    }

    fn apply_layout(&self) {
        let b = self.bounds();
        let w = b.size.width;
        let h = b.size.height;
        let pad = 6.0;
        let gap = 6.0;
        let ref_w = 68.0;
        let copy_w = 58.0;
        let bar_h = 24.0;
        let bar_y = (h - pad - bar_h).max(0.0);

        let ref_x = (w - pad - ref_w).max(pad);
        let copy_x = (ref_x - gap - copy_w).max(pad);
        let filter_w = (copy_x - gap - pad).max(80.0);

        if let Some(ref f) = *self.ivars().filter.borrow() {
            f.setFrame(CGRect::new(
                CGPoint::new(pad, bar_y + 1.0),
                CGSize::new(filter_w, 22.0),
            ));
        }
        if let Some(ref c) = *self.ivars().copy_btn.borrow() {
            c.setFrame(CGRect::new(
                CGPoint::new(copy_x, bar_y),
                CGSize::new(copy_w, bar_h),
            ));
        }
        if let Some(ref r) = *self.ivars().ref_btn.borrow() {
            r.setFrame(CGRect::new(
                CGPoint::new(ref_x, bar_y),
                CGSize::new(ref_w, bar_h),
            ));
        }
        let scroll_h = (bar_y - 6.0).max(40.0);
        if let Some(ref s) = *self.ivars().scroll.borrow() {
            s.setFrame(CGRect::new(
                CGPoint::new(pad, pad),
                CGSize::new((w - pad * 2.0).max(80.0), (scroll_h - pad).max(40.0)),
            ));
            let content_w = s.contentSize().width.max(80.0);
            if let Some(ref tv) = *self.ivars().text_view.borrow() {
                let mut tf = tv.frame();
                if (tf.size.width - content_w).abs() > 0.5 {
                    tf.size.width = content_w;
                    tv.setFrame(tf);
                }
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Deterministic Inspector Root View (Header + NSTabView + Footer)
// ---------------------------------------------------------------------------

struct InspectorRootViews {
    icon_view: Retained<NSImageView>,
    title_lbl: Retained<NSTextField>,
    cpu_sparkline: Retained<GraphView>,
    parent_key: Retained<NSTextField>,
    parent_btn: Retained<NSButton>,
    pgid_key: Retained<NSTextField>,
    pgid_val: Retained<NSTextField>,
    user_key: Retained<NSTextField>,
    user_val: Retained<NSTextField>,
    path_key: Retained<NSTextField>,
    path_val: Retained<NSTextField>,
    #[allow(dead_code)]
    tabs: Retained<NSTabView>,
    sample_btn: Retained<NSButton>,
    finder_btn: Retained<NSButton>,
    quit_btn: Retained<NSButton>,
}

struct InspectorRootIvars {
    views: RefCell<Option<InspectorRootViews>>,
}

define_class!(
    #[unsafe(super(NSView))]
    #[thread_kind = MainThreadOnly]
    #[ivars = InspectorRootIvars]
    struct InspectorRootView;

    impl InspectorRootView {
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

impl InspectorRootView {
    fn new(mtm: MainThreadMarker, frame: NSRect) -> Retained<Self> {
        let this = mtm.alloc::<Self>().set_ivars(InspectorRootIvars {
            views: RefCell::new(None),
        });
        let v: Retained<Self> = unsafe { msg_send![super(this), initWithFrame: frame] };
        v.setAutoresizesSubviews(false);
        v
    }

    fn apply_layout(&self) {
        let borrow = self.ivars().views.borrow();
        let Some(ref v) = *borrow else { return };
        let b = self.bounds();
        let w = b.size.width;
        let h = b.size.height;

        // Header top row: icon (left) + title (middle) + CPU sparkline (right)
        let spark_w = 112.0;
        let spark_h = 34.0;
        let spark_x = (w - 14.0 - spark_w).max(200.0);
        v.icon_view.setFrame(CGRect::new(
            CGPoint::new(16.0, h - 52.0),
            CGSize::new(36.0, 36.0),
        ));
        v.cpu_sparkline.setFrame(CGRect::new(
            CGPoint::new(spark_x, h - 50.0),
            CGSize::new(spark_w, spark_h),
        ));
        let title_x = 60.0;
        let title_w = (spark_x - title_x - 10.0).max(80.0);
        v.title_lbl.setFrame(CGRect::new(
            CGPoint::new(title_x, h - 42.0),
            CGSize::new(title_w, 20.0),
        ));

        // Header metadata rows (y = h - 76, h - 96, h - 116, h - 136)
        let key_x = 14.0;
        let key_w = 112.0;
        let val_x = 132.0;
        let val_w = (w - val_x - 16.0).max(100.0);

        v.parent_key.setFrame(CGRect::new(
            CGPoint::new(key_x, h - 76.0),
            CGSize::new(key_w, 16.0),
        ));
        v.parent_btn.setFrame(CGRect::new(
            CGPoint::new(val_x, h - 77.0),
            CGSize::new(val_w, 18.0),
        ));
        v.pgid_key.setFrame(CGRect::new(
            CGPoint::new(key_x, h - 96.0),
            CGSize::new(key_w, 16.0),
        ));
        v.pgid_val.setFrame(CGRect::new(
            CGPoint::new(val_x, h - 96.0),
            CGSize::new(val_w, 16.0),
        ));
        v.user_key.setFrame(CGRect::new(
            CGPoint::new(key_x, h - 116.0),
            CGSize::new(key_w, 16.0),
        ));
        v.user_val.setFrame(CGRect::new(
            CGPoint::new(val_x, h - 116.0),
            CGSize::new(val_w, 16.0),
        ));
        v.path_key.setFrame(CGRect::new(
            CGPoint::new(key_x, h - 136.0),
            CGSize::new(key_w, 16.0),
        ));
        v.path_val.setFrame(CGRect::new(
            CGPoint::new(val_x, h - 136.0),
            CGSize::new(val_w, 16.0),
        ));

        // TabView strictly below header (10pt gap below path_val at h - 136) and above footer (48pt)
        let tab_bottom = 48.0;
        let tab_top = h - 146.0;
        let tab_h = (tab_top - tab_bottom).max(120.0);
        v.tabs.setFrame(CGRect::new(
            CGPoint::new(12.0, tab_bottom),
            CGSize::new((w - 24.0).max(200.0), tab_h),
        ));

        // Footer buttons
        v.sample_btn.setFrame(CGRect::new(
            CGPoint::new(14.0, 12.0),
            CGSize::new(86.0, 28.0),
        ));
        v.finder_btn.setFrame(CGRect::new(
            CGPoint::new(108.0, 12.0),
            CGSize::new(118.0, 28.0),
        ));
        v.quit_btn.setFrame(CGRect::new(
            CGPoint::new((w - 98.0).max(236.0), 12.0),
            CGSize::new(84.0, 28.0),
        ));
    }
}

pub struct InspectorWindow {
    pub key: ProcKey,
    pub target: ActionTarget,
    pub parent_pid: i32,
    pub panel: Retained<NSPanel>,
    #[allow(dead_code)]
    tabs: Retained<NSTabView>,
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
        let w = 520.0;
        let h = 520.0;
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
        panel.setContentMinSize(CGSize::new(480.0, 500.0));
        unsafe { panel.setReleasedWhenClosed(false) };

        let root = InspectorRootView::new(mtm, CGRect::new(CGPoint::ZERO, rect.size));

        // --- Header ---
        let icon_view = NSImageView::initWithFrame(
            mtm.alloc(),
            CGRect::new(CGPoint::new(16.0, h - 52.0), CGSize::new(36.0, 36.0)),
        );
        if let Some(img) = icon {
            icon_view.setImage(Some(img));
        }
        root.addSubview(&icon_view);

        let title_lbl = NSTextField::labelWithString(
            &NSString::from_str(&format!("{} ({})", row.name, row.pid)),
            mtm,
        );
        title_lbl.setFont(Some(&NSFont::systemFontOfSize_weight(14.0, unsafe {
            NSFontWeightSemibold
        })));
        configure_single_line_label(&title_lbl, NSLineBreakMode::ByTruncatingTail);
        root.addSubview(&title_lbl);

        // Live per-process Retina CPU % sparkline in header right
        let cpu_sparkline = GraphView::new(
            mtm,
            CGRect::new(CGPoint::new(w - 126.0, h - 50.0), CGSize::new(112.0, 34.0)),
            GraphData::SingleArea {
                values: Vec::new(),
                fixed_max: None,
                r: 0.224,
                g: 0.831,
                b: 1.0,
            },
            true,
        );
        root.addSubview(&cpu_sparkline);

        // Parent Process clickable link
        let parent_key = NSTextField::labelWithString(&NSString::from_str("Parent Process:"), mtm);
        parent_key.setFont(Some(&NSFont::systemFontOfSize(11.5)));
        parent_key.setTextColor(Some(&NSColor::secondaryLabelColor()));
        parent_key.setAlignment(NSTextAlignment::Right);
        configure_single_line_label(&parent_key, NSLineBreakMode::ByTruncatingTail);
        root.addSubview(&parent_key);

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
        parent_btn.setFocusRingType(NSFocusRingType::None);
        parent_btn.setLineBreakMode(NSLineBreakMode::ByTruncatingTail);
        parent_btn.setTag(window_tag);
        parent_btn.setAlignment(NSTextAlignment::Left);
        parent_btn.setFont(Some(&NSFont::systemFontOfSize(11.5)));
        root.addSubview(&parent_btn);

        let mk_hdr = |key: &str, val: &str, trunc: NSLineBreakMode| {
            let k = NSTextField::labelWithString(&NSString::from_str(key), mtm);
            k.setFont(Some(&NSFont::systemFontOfSize(11.5)));
            k.setTextColor(Some(&NSColor::secondaryLabelColor()));
            k.setAlignment(NSTextAlignment::Right);
            configure_single_line_label(&k, NSLineBreakMode::ByTruncatingTail);
            root.addSubview(&k);

            let v = NSTextField::labelWithString(&NSString::from_str(val), mtm);
            v.setFont(Some(&NSFont::systemFontOfSize(11.5)));
            v.setSelectable(true);
            configure_single_line_label(&v, trunc);
            root.addSubview(&v);
            (k, v)
        };

        let (pgid_key, pgid_lbl) = mk_hdr(
            "Process Group:",
            &format!("{}", row.pgid),
            NSLineBreakMode::ByTruncatingTail,
        );
        let (user_key, user_lbl) = mk_hdr(
            "User:",
            &format!("{} ({})", row.user, row.uid),
            NSLineBreakMode::ByTruncatingTail,
        );
        let exe_text = row.exe_path.as_deref().unwrap_or(NO_VALUE);
        let (path_key, path_lbl) = mk_hdr(
            "Executable Path:",
            exe_text,
            NSLineBreakMode::ByTruncatingMiddle,
        );
        if let Some(ref full_path) = row.exe_path {
            path_lbl.setToolTip(Some(&NSString::from_str(full_path)));
        }

        // --- 3-Tab View ---
        let tabs = NSTabView::initWithFrame(
            mtm.alloc(),
            CGRect::new(CGPoint::new(12.0, 48.0), CGSize::new(w - 24.0, h - 194.0)),
        );
        tabs.setClipsToBounds(true);

        // Tab 1: Memory (8 rows, top-anchored)
        let mem_v = InspectorKvGridView::new(
            mtm,
            CGRect::new(CGPoint::ZERO, CGSize::new(w - 44.0, 280.0)),
            24.0,
            14.0,
        );
        let m_phys = mem_v.add_row(mtm, "Memory (Phys Footprint):");
        let m_real = mem_v.add_row(mtm, "Real Memory Size:");
        let m_virt = mem_v.add_row(mtm, "Virtual Memory Size:");
        let m_wired = mem_v.add_row(mtm, "Wired Memory:");
        let m_peak = mem_v.add_row(mtm, "Peak Memory:");
        let m_neural = mem_v.add_row(mtm, "Neural Footprint:");
        let m_faults = mem_v.add_row(mtm, "Faults:");
        let m_pageins = mem_v.add_row(mtm, "Page Ins:");
        mem_v.apply_layout();
        let tab_mem = unsafe { NSTabViewItem::initWithIdentifier(mtm.alloc(), None) };
        tab_mem.setLabel(&NSString::from_str("Memory"));
        tab_mem.setView(Some(&mem_v));
        tabs.addTabViewItem(&tab_mem);

        // Tab 2: Statistics (12 rows, top-anchored, fits comfortably at min height 500pt)
        let stat_v = InspectorKvGridView::new(
            mtm,
            CGRect::new(CGPoint::ZERO, CGSize::new(w - 44.0, 280.0)),
            20.0,
            12.0,
        );
        let s_cpu = stat_v.add_row(mtm, "% CPU:");
        let s_cputime = stat_v.add_row(mtm, "CPU Time:");
        let s_threads = stat_v.add_row(mtm, "Threads:");
        let s_ports = stat_v.add_row(mtm, "Open Files (FD Table):");
        let s_wakeups = stat_v.add_row(mtm, "Idle Wake Ups/sec:");
        let s_csw = stat_v.add_row(mtm, "Context Switches:");
        let s_mach_sys = stat_v.add_row(mtm, "Mach System Calls:");
        let s_unix_sys = stat_v.add_row(mtm, "Unix System Calls:");
        let s_msgs = stat_v.add_row(mtm, "Mach Msgs Sent/Rcvd:");
        let s_disk = stat_v.add_row(mtm, "Disk Read / Written:");
        let s_gpu = stat_v.add_row(mtm, "GPU % / Time:");
        let s_assert = stat_v.add_row(mtm, "Power Assertions:");
        stat_v.apply_layout();
        let tab_stat = unsafe { NSTabViewItem::initWithIdentifier(mtm.alloc(), None) };
        tab_stat.setLabel(&NSString::from_str("Statistics"));
        tab_stat.setView(Some(&stat_v));
        tabs.addTabViewItem(&tab_stat);

        // Tab 3: Open Files and Ports (deterministic top toolbar + resizable scroll/text view)
        let fds_container = InspectorFdsView::new(
            mtm,
            CGRect::new(CGPoint::ZERO, CGSize::new(w - 44.0, 280.0)),
        );
        let fds_filter = NSSearchField::initWithFrame(
            mtm.alloc(),
            CGRect::new(CGPoint::new(6.0, 250.0), CGSize::new(260.0, 22.0)),
        );
        fds_filter.setPlaceholderString(Some(&NSString::from_str("Filter open files & ports…")));
        fds_filter.setTag(window_tag);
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
        fds_container.addSubview(&fds_ref_btn);

        let fds_scroll = NSScrollView::initWithFrame(
            mtm.alloc(),
            CGRect::new(CGPoint::new(6.0, 6.0), CGSize::new(w - 56.0, 238.0)),
        );
        fds_scroll.setHasVerticalScroller(true);
        fds_scroll.setHasHorizontalScroller(true);
        let fds_view = NSTextView::initWithFrame(
            mtm.alloc(),
            CGRect::new(CGPoint::ZERO, CGSize::new(w - 60.0, 238.0)),
        );
        fds_view.setEditable(false);
        fds_view.setSelectable(true);
        fds_view.setUsesFindBar(true);
        crate::ui::viewer_theme::style_viewer_canvas(&fds_scroll, &fds_view);
        fds_view.setFont(Some(&NSFont::monospacedSystemFontOfSize_weight(10.5, 0.0)));
        fds_scroll.setDocumentView(Some(&fds_view));
        fds_container.addSubview(&fds_scroll);

        *fds_container.ivars().filter.borrow_mut() = Some(fds_filter.clone());
        *fds_container.ivars().copy_btn.borrow_mut() = Some(fds_copy_btn);
        *fds_container.ivars().ref_btn.borrow_mut() = Some(fds_ref_btn);
        *fds_container.ivars().scroll.borrow_mut() = Some(fds_scroll);
        *fds_container.ivars().text_view.borrow_mut() = Some(fds_view.clone());
        fds_container.apply_layout();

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
        root.addSubview(&quit_btn);

        *root.ivars().views.borrow_mut() = Some(InspectorRootViews {
            icon_view,
            title_lbl: title_lbl.clone(),
            cpu_sparkline: cpu_sparkline.clone(),
            parent_key,
            parent_btn: parent_btn.clone(),
            pgid_key,
            pgid_val: pgid_lbl.clone(),
            user_key,
            user_val: user_lbl.clone(),
            path_key,
            path_val: path_lbl.clone(),
            tabs: tabs.clone(),
            sample_btn,
            finder_btn,
            quit_btn,
        });
        root.apply_layout();

        panel.setContentView(Some(&root));
        panel.makeKeyAndOrderFront(None);
        // Prevent AppKit from drawing a focus ring box around the Parent Process link on open.
        let _ = panel.makeFirstResponder(None);

        let mut insp = Self {
            key: row.key,
            target,
            parent_pid: row.ppid,
            panel,
            tabs,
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

    #[cfg(feature = "ui-fuzzer")]
    pub fn select_tab_for_test(&self, idx: isize) {
        self.tabs.selectTabViewItemAtIndex(idx);
    }

    #[cfg(feature = "ui-fuzzer")]
    pub fn tabs_view_for_test(&self) -> Retained<NSTabView> {
        self.tabs.clone()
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
        crate::ui::viewer_theme::set_styled_document(
            &self.fds_view,
            crate::ui::viewer_theme::HighlightKind::OpenFiles,
            &text,
        );
    }

    pub fn copy_visible_fds(&self) {
        copy_string_to_pasteboard(&self.fds_view.string().to_string());
    }
}
