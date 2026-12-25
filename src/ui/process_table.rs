//! Zero-subview cell-based native `NSOutlineView` process table.
//!
//! Safety & Consistency Contract (Post-Astra v3 + Zero-Flicker Incremental Flat Updates):
//! - Lockstep-synchronized incremental flat updates (`removeItems` -> LIS-minimal `moveItem`
//!   -> `insertItems`) inside `beginUpdates`/`endUpdates` (`EffectNone`, `duration = 0`),
//!   mutating `presentation_roots` before every AppKit call and verifying visible boundary
//!   items (`itemAtRow:`) before taking the incremental path; falls back to guarded
//!   `reloadData()` on hierarchy changes, large reorders, or any boundary mismatch.
//! - Exact per-visible-row presentation hashing (formatted strings + lifecycle + dim + icon)
//!   so off-screen churn invalidates zero visible rows.
//! - Unified `freeze_locked` / `unfreeze_locked` backed by retained `Arc<ProcessSnapshot>`
//!   (zero per-row cloning; menu and pause freezes share identical semantics).
//! - Nesting-safe `ReloadGuard` using a depth counter (`Cell<usize>`).
//! - Strict borrow discipline: NEVER hold a `RefCell` borrow across AppKit calls.
//! - Local `Retained<NSImage>` acquired in `ProcessNameCell::drawInteriorWithFrame:inView:`.
//! - Unified `reconcile_selection` after every structural reload (explicitly clears both
//!   native and stored selection when all selected incarnations exit).

use crate::format::{format_bytes_mem, format_bytes_si, format_cpu_time};
use crate::model::{
    ColumnId, ProcessObservation, ProcessRow, ProcessSnapshot, SystemSnapshot, TabKind,
};
use crate::sampler::MainCallbackGate;
use crate::sys::SampleMask;
use crate::tcb::identity::ProcKey;
use crate::tcb::view_state::{FreezeToken, ProcLifecycle, TableDiff, TreeState};
use crate::ui::actions::ActionTarget;
use crate::ui::prefs::Prefs;
use crate::ui::table_policy::{apply_table_policy, FilterMode, TablePolicyHint};
use objc2::rc::{autoreleasepool, Retained};
use objc2::runtime::{AnyObject, Bool};
use objc2::{define_class, msg_send, sel, DeclaredClass, MainThreadOnly};
use objc2_app_kit::{
    NSAnimationContext, NSAutoresizingMaskOptions, NSCell, NSColor, NSControlSize,
    NSControlTextEditingDelegate, NSFont, NSFontWeightRegular, NSImage, NSLineBreakMode, NSMenu,
    NSMenuDelegate, NSMenuItem, NSOutlineView, NSOutlineViewDataSource, NSOutlineViewDelegate,
    NSScrollView, NSTableColumn, NSTableColumnResizingOptions, NSTableViewAnimationOptions,
    NSTableViewColumnAutoresizingStyle, NSTableViewGridLineStyle,
    NSTableViewSelectionHighlightStyle, NSTableViewStyle, NSTextAlignment, NSTextFieldCell,
    NSView, NSWorkspace,
};
use objc2_core_foundation::{CGPoint, CGRect, CGSize};
use objc2_foundation::{
    MainThreadMarker, NSNotFound, NSNotification, NSObject, NSObjectProtocol, NSRect, NSString,
};
use std::cell::{Cell, RefCell};
use std::collections::{HashMap, HashSet};
use std::ffi::c_void;
use std::hash::{DefaultHasher, Hash, Hasher};
use std::sync::{Arc, Mutex};

// ---------------------------------------------------------------------------
// Stable Retained Objective-C Outline Item (Immutable ProcKey Identity)
// ---------------------------------------------------------------------------

pub struct ProcessItemIvars {
    key: ProcKey,
}

define_class!(
    #[unsafe(super(NSObject))]
    #[thread_kind = MainThreadOnly]
    #[ivars = ProcessItemIvars]
    pub struct ProcessItem;

    unsafe impl NSObjectProtocol for ProcessItem {
        #[unsafe(method(hash))]
        fn hash_objc(&self) -> usize {
            let mut h = DefaultHasher::new();
            self.ivars().key.hash(&mut h);
            h.finish() as usize
        }

        #[unsafe(method(isEqual:))]
        fn is_equal_objc(&self, other: Option<&AnyObject>) -> Bool {
            let eq = match other.and_then(|o| o.downcast_ref::<ProcessItem>()) {
                Some(item) => self.ivars().key == item.ivars().key,
                None => false,
            };
            Bool::new(eq)
        }
    }
);

impl ProcessItem {
    pub fn new(mtm: MainThreadMarker, key: ProcKey) -> Retained<Self> {
        let this = mtm.alloc::<Self>().set_ivars(ProcessItemIvars { key });
        unsafe { msg_send![super(this), init] }
    }

    #[inline]
    pub fn key(&self) -> ProcKey {
        self.ivars().key
    }
}

// ---------------------------------------------------------------------------
// Zero-Subview Icon+Text NSTextFieldCell for the Process Name Column
//
// ZERO Rust ivars! AppKit's `NSCell::copyWithZone:` uses bitwise `NSCopyObject`.
// Icon is stored via Objective-C associated object (`OBJC_ASSOCIATION_RETAIN_NONATOMIC`),
// and `drawInteriorWithFrame:inView:` acquires a strong local `Retained<NSImage>` before
// invoking `drawInRect:` so reentrant invalidation cannot free the image mid-draw.
// ---------------------------------------------------------------------------

unsafe extern "C" {
    fn objc_setAssociatedObject(
        object: *const AnyObject,
        key: *const std::ffi::c_void,
        value: *const AnyObject,
        policy: usize,
    );
    fn objc_getAssociatedObject(
        object: *const AnyObject,
        key: *const std::ffi::c_void,
    ) -> *const AnyObject;
}

const OBJC_ASSOCIATION_RETAIN_NONATOMIC: usize = 1;
static ROW_ICON_ASSOC_KEY: u8 = 0;

define_class!(
    #[unsafe(super(NSTextFieldCell))]
    #[thread_kind = MainThreadOnly]
    pub struct ProcessNameCell;

    impl ProcessNameCell {
        #[unsafe(method(drawInteriorWithFrame:inView:))]
        fn draw_interior(&self, frame: NSRect, control_view: &NSView) {
            let icon_ptr = unsafe {
                objc_getAssociatedObject(
                    (self as *const ProcessNameCell).cast(),
                    (&ROW_ICON_ASSOC_KEY as *const u8).cast(),
                )
            };
            let local_icon: Option<Retained<NSImage>> = if icon_ptr.is_null() {
                None
            } else {
                unsafe { Retained::retain(icon_ptr as *mut NSImage) }
            };
            if let Some(ref img) = local_icon {
                let icon_size = 16.0;
                let y = frame.origin.y + ((frame.size.height - icon_size) * 0.5).floor();
                let icon_rect = CGRect::new(
                    CGPoint::new(frame.origin.x + 2.0, y),
                    CGSize::new(icon_size, icon_size),
                );
                img.drawInRect(icon_rect);
            }
            let shift = 22.0;
            let text_h = 17.0;
            let text_y = frame.origin.y + ((frame.size.height - text_h) * 0.5).floor();
            let text_rect = CGRect::new(
                CGPoint::new(frame.origin.x + shift, text_y),
                CGSize::new((frame.size.width - shift - 2.0).max(0.0), text_h),
            );
            unsafe {
                let _: () = msg_send![super(self), drawInteriorWithFrame: text_rect, inView: control_view];
            }
        }
    }
);

define_class!(
    #[unsafe(super(NSTextFieldCell))]
    #[thread_kind = MainThreadOnly]
    pub struct CenteredTextCell;

    impl CenteredTextCell {
        #[unsafe(method(drawInteriorWithFrame:inView:))]
        fn draw_interior(&self, frame: NSRect, control_view: &NSView) {
            let text_h = 17.0;
            let text_y = frame.origin.y + ((frame.size.height - text_h) * 0.5).floor();
            let text_rect = CGRect::new(
                CGPoint::new(frame.origin.x, text_y),
                CGSize::new(frame.size.width, text_h),
            );
            unsafe {
                let _: () = msg_send![super(self), drawInteriorWithFrame: text_rect, inView: control_view];
            }
        }
    }
);

impl CenteredTextCell {
    pub fn new(mtm: MainThreadMarker) -> Retained<Self> {
        let this = mtm.alloc::<Self>().set_ivars(());
        let cell: Retained<Self> =
            unsafe { msg_send![super(this), initTextCell: &*NSString::from_str("")] };
        cell.setEditable(false);
        cell.setSelectable(false);
        cell.setLineBreakMode(NSLineBreakMode::ByTruncatingTail);
        cell.setUsesSingleLineMode(true);
        cell
    }
}

impl ProcessNameCell {
    pub fn new(mtm: MainThreadMarker) -> Retained<Self> {
        let this = mtm.alloc::<Self>().set_ivars(());
        let cell: Retained<Self> =
            unsafe { msg_send![super(this), initTextCell: &*NSString::from_str("")] };
        cell.setEditable(false);
        cell.setSelectable(false);
        cell.setLineBreakMode(NSLineBreakMode::ByTruncatingTail);
        cell.setUsesSingleLineMode(true);
        cell
    }

    pub fn set_row_icon(&self, icon: Option<&NSImage>) {
        let val_ptr: *const AnyObject = match icon {
            Some(img) => (img as *const NSImage).cast(),
            None => std::ptr::null(),
        };
        unsafe {
            objc_setAssociatedObject(
                (self as *const ProcessNameCell).cast(),
                (&ROW_ICON_ASSOC_KEY as *const u8).cast(),
                val_ptr,
                OBJC_ASSOCIATION_RETAIN_NONATOMIC,
            );
        }
    }
}

/// Nesting-safe RAII reload guard backed by a depth counter (`Cell<usize>`).
/// Releasing an inner guard never prematurely clears an active outer guard.
pub struct ReloadGuard<'a>(&'a Cell<usize>);

impl<'a> ReloadGuard<'a> {
    pub fn enter(depth: &'a Cell<usize>) -> Self {
        depth.set(depth.get().saturating_add(1));
        Self(depth)
    }

    #[inline]
    pub fn is_active(depth: &Cell<usize>) -> bool {
        depth.get() > 0
    }
}

impl Drop for ReloadGuard<'_> {
    fn drop(&mut self) {
        self.0.set(self.0.get().saturating_sub(1));
    }
}

// ---------------------------------------------------------------------------
// Zero-Copy Snapshot Table State & Bounded 16x16 Icon Cache
// ---------------------------------------------------------------------------

#[derive(Copy, Clone, Default)]
pub struct DeltaBaseline {
    cpu_time_ns: u64,
    phys_footprint: u64,
    disk_written: u64,
    disk_read: u64,
    net_sent: u64,
    net_rcvd: u64,
}

struct StaticCellStrings {
    no_value: Retained<NSString>,
    apple: Retained<NSString>,
    intel: Retained<NSString>,
    yes: Retained<NSString>,
    no: Retained<NSString>,
    zero: Retained<NSString>,
    zero_1: Retained<NSString>,
    zero_2: Retained<NSString>,
    zero_bytes: Retained<NSString>,
}

impl StaticCellStrings {
    fn new() -> Self {
        Self {
            no_value: NSString::from_str("--"),
            apple: NSString::from_str("Apple"),
            intel: NSString::from_str("Intel"),
            yes: NSString::from_str("Yes"),
            no: NSString::from_str("No"),
            zero: NSString::from_str("0"),
            zero_1: NSString::from_str("0.0"),
            zero_2: NSString::from_str("0.00"),
            zero_bytes: NSString::from_str("0 bytes"),
        }
    }

    fn get_cached(&self, s: &str) -> Option<Retained<NSString>> {
        match s {
            "--" => Some(self.no_value.clone()),
            "Apple" => Some(self.apple.clone()),
            "Intel" => Some(self.intel.clone()),
            "Yes" => Some(self.yes.clone()),
            "No" => Some(self.no.clone()),
            "0" => Some(self.zero.clone()),
            "0.0" => Some(self.zero_1.clone()),
            "0.00" => Some(self.zero_2.clone()),
            "0 bytes" => Some(self.zero_bytes.clone()),
            _ => None,
        }
    }
}

pub struct TableState {
    pub tab: TabKind,
    pub columns: Vec<ColumnId>,
    pub sort_col: ColumnId,
    pub sort_asc: bool,
    pub filter_mode: FilterMode,
    pub search_query: String,
    pub pinned_selected: HashSet<ProcKey>,
    pub tree: TreeState,
    /// Zero-copy live process population (carries its own E-core-built `idx_by_key`).
    pub live_procs: Option<Arc<ProcessSnapshot>>,
    /// Retained `Arc<ProcessSnapshot>` captured once on freeze entry (zero row or map cloning!).
    pub frozen_procs: Option<Arc<ProcessSnapshot>>,
    pub items_by_key: HashMap<ProcKey, Retained<ProcessItem>>,
    pub selected_keys: Vec<ProcKey>,
    pub icon_cache: HashMap<String, Retained<NSImage>>,
    pub pending_icons: HashSet<String>,
    pub menu_freeze_token: Option<FreezeToken>,
    pub menu_targets: Vec<ActionTarget>,
    pub label_color: Retained<NSColor>,
    pub secondary_color: Retained<NSColor>,
    pub show_deltas: bool,
    pub delta_baselines: HashMap<ProcKey, DeltaBaseline>,
    pub needs_full_reload: bool,
    /// Lockstep-synchronized root key list read by `NSOutlineViewDataSource` in flat mode.
    /// Mutated step-by-step in exact lockstep with `removeItems`/`moveItem`/`insertItems`.
    presentation_roots: Vec<ProcKey>,
    presentation_is_hier: bool,
    /// Exact per-cell presentation fingerprints `(row_meta_hash, col_hashes)` per visible `ProcKey`.
    /// Allows surgical single-cell (`frameOfCellAtColumn_row`) invalidation instead of repainting
    /// all 10 columns when only `% CPU` changed!
    last_exact_cell_hashes: HashMap<ProcKey, (u64, Vec<u64>)>,
    /// Instrumentation counters for mechanical zero-flicker regression tests.
    pub full_reload_count: u64,
    pub last_full_reload_reason: &'static str,
    pub incremental_update_count: u64,
    pub invalidated_row_count: u64,
    static_strings: StaticCellStrings,
    user_ns_cache: HashMap<Arc<str>, Retained<NSString>>,
    name_ns_cache: HashMap<Arc<str>, Retained<NSString>>,
    /// Zero-allocation NSTableColumn pointer -> ColumnId cache (rebuilt in `rebuild_columns`).
    col_id_cache: HashMap<usize, ColumnId>,
}

impl TableState {
    fn new(tab: TabKind) -> Self {
        let columns = Prefs::load_columns(tab);
        let (sort_col, sort_asc) = Prefs::load_sort(tab);
        let filter_mode = Prefs::load_filter_mode();
        Self {
            tab,
            columns,
            sort_col,
            sort_asc,
            filter_mode,
            search_query: String::new(),
            pinned_selected: HashSet::new(),
            tree: TreeState::new(),
            live_procs: None,
            frozen_procs: None,
            items_by_key: HashMap::with_capacity(768),
            selected_keys: Vec::new(),
            icon_cache: HashMap::new(),
            pending_icons: HashSet::new(),
            menu_freeze_token: None,
            menu_targets: Vec::new(),
            label_color: NSColor::labelColor(),
            secondary_color: NSColor::secondaryLabelColor(),
            show_deltas: false,
            delta_baselines: HashMap::new(),
            needs_full_reload: true,
            presentation_roots: Vec::new(),
            presentation_is_hier: false,
            last_exact_cell_hashes: HashMap::new(),
            full_reload_count: 0,
            last_full_reload_reason: "none",
            incremental_update_count: 0,
            invalidated_row_count: 0,
            static_strings: StaticCellStrings::new(),
            user_ns_cache: HashMap::new(),
            name_ns_cache: HashMap::with_capacity(512),
            col_id_cache: HashMap::with_capacity(16),
        }
    }

    #[inline]
    fn resolve_col_id(&self, col_obj: &NSTableColumn) -> Option<ColumnId> {
        let ptr = (col_obj as *const NSTableColumn) as usize;
        if let Some(&cid) = self.col_id_cache.get(&ptr) {
            return Some(cid);
        }
        ColumnId::from_id(&col_obj.identifier().to_string())
    }

    #[inline]
    pub fn datasource_children_of(&self, parent: Option<ProcKey>) -> &[ProcKey] {
        if !self.presentation_is_hier && parent.is_none() {
            &self.presentation_roots
        } else {
            self.tree.children_of(parent)
        }
    }

    /// Single unified freeze entry used by pause, context menus, and modal actions.
    pub fn freeze_locked(&mut self) -> FreezeToken {
        if !self.tree.is_frozen() {
            self.frozen_procs = self.live_procs.clone();
        }
        self.tree.freeze()
    }

    /// Single unified freeze release; clears retained frozen snapshot only when last token releases.
    pub fn unfreeze_locked(&mut self, token: FreezeToken) {
        self.tree.unfreeze(token);
        if !self.tree.is_frozen() {
            self.frozen_procs = None;
        }
    }

    pub fn row_ref(&self, key: ProcKey) -> Option<&ProcessRow> {
        if let Some(ref ps) = self.live_procs {
            if let Some(&idx) = ps.idx_by_key.get(&key) {
                if let Some(r) = ps.rows.get(idx) {
                    return Some(r);
                }
            }
        }
        if let Some(ref ps) = self.frozen_procs {
            if let Some(&idx) = ps.idx_by_key.get(&key) {
                if let Some(r) = ps.rows.get(idx) {
                    return Some(r);
                }
            }
        }
        None
    }

    pub fn effective_lifecycle(&self, key: ProcKey) -> ProcLifecycle {
        self.tree
            .row_lifecycle(key)
            .or_else(|| self.row_ref(key).map(|r| r.lifecycle))
            .unwrap_or(ProcLifecycle::Terminated)
    }

    pub fn format_cell_for(&self, key: ProcKey, col: ColumnId) -> String {
        let Some(row) = self.row_ref(key) else {
            return crate::format::NO_VALUE.to_string();
        };
        if col == ColumnId::ProcessName {
            return match self.effective_lifecycle(key) {
                ProcLifecycle::Zombie => format!("{} (Zombie)", row.name),
                ProcLifecycle::Terminated => format!("{} (Terminated)", row.name),
                _ => row.name.to_string(),
            };
        }
        let base = row.format_cell(col);
        if !self.show_deltas {
            return base;
        }
        let Some(bl) = self.delta_baselines.get(&key) else {
            return base;
        };
        match col {
            ColumnId::Memory => {
                if let Some(cur) = row.phys_footprint {
                    let diff = cur as i64 - bl.phys_footprint as i64;
                    if diff > 0 {
                        return format!("{base} (+{})", format_bytes_mem(diff as u64));
                    } else if diff < 0 {
                        return format!("{base} (-{})", format_bytes_mem((-diff) as u64));
                    }
                }
            }
            ColumnId::CpuTime => {
                if let Some(cur) = row.cpu_time_ns {
                    let d = cur.saturating_sub(bl.cpu_time_ns);
                    if d > 0 {
                        return format!("{base} (+{})", format_cpu_time(d));
                    }
                }
            }
            ColumnId::BytesWritten => {
                if let Some(cur) = row.disk_bytes_written {
                    let d = cur.saturating_sub(bl.disk_written);
                    if d > 0 {
                        return format!("{base} (+{})", format_bytes_si(d));
                    }
                }
            }
            ColumnId::BytesRead => {
                if let Some(cur) = row.disk_bytes_read {
                    let d = cur.saturating_sub(bl.disk_read);
                    if d > 0 {
                        return format!("{base} (+{})", format_bytes_si(d));
                    }
                }
            }
            ColumnId::SentBytes => {
                if let Some(cur) = row.net_sent_bytes {
                    let d = cur.saturating_sub(bl.net_sent);
                    if d > 0 {
                        return format!("{base} (+{})", format_bytes_si(d));
                    }
                }
            }
            ColumnId::RcvdBytes => {
                if let Some(cur) = row.net_rcvd_bytes {
                    let d = cur.saturating_sub(bl.net_rcvd);
                    if d > 0 {
                        return format!("{base} (+{})", format_bytes_si(d));
                    }
                }
            }
            _ => {}
        }
        base
    }

    pub fn format_cell_ns(&mut self, key: ProcKey, col: ColumnId) -> Retained<NSString> {
        match col {
            ColumnId::User => {
                if let Some(user_arc) = self.row_ref(key).map(|r| Arc::clone(&r.user)) {
                    return self
                        .user_ns_cache
                        .entry(user_arc.clone())
                        .or_insert_with(|| NSString::from_str(&user_arc))
                        .clone();
                }
                return self.static_strings.no_value.clone();
            }
            ColumnId::ProcessName => {
                let lc = self.effective_lifecycle(key);
                if matches!(lc, ProcLifecycle::Alive | ProcLifecycle::Stopped) {
                    if let Some(name_arc) = self.row_ref(key).map(|r| Arc::clone(&r.name)) {
                        if self.name_ns_cache.len() > 2048 {
                            self.name_ns_cache.clear();
                        }
                        return self
                            .name_ns_cache
                            .entry(name_arc.clone())
                            .or_insert_with(|| NSString::from_str(&name_arc))
                            .clone();
                    }
                    return self.static_strings.no_value.clone();
                }
            }
            ColumnId::Kind => {
                return match self.row_ref(key).map(|r| r.kind) {
                    Some(crate::model::ProcessKind::Apple) => self.static_strings.apple.clone(),
                    Some(crate::model::ProcessKind::Intel) => self.static_strings.intel.clone(),
                    _ => self.static_strings.no_value.clone(),
                };
            }
            ColumnId::PreventingSleep => {
                return match self.row_ref(key).map(|r| r.preventing_sleep) {
                    Some(true) => self.static_strings.yes.clone(),
                    Some(false) => self.static_strings.no.clone(),
                    None => self.static_strings.no_value.clone(),
                };
            }
            ColumnId::AppNap => {
                return match self.row_ref(key).and_then(|r| r.app_nap) {
                    Some(true) => self.static_strings.yes.clone(),
                    Some(false) => self.static_strings.no.clone(),
                    None => self.static_strings.no_value.clone(),
                };
            }
            // Zero-heap-alloc stack formatting for high-churn numeric columns!
            ColumnId::CpuPct
            | ColumnId::GpuPct
            | ColumnId::PcoreCpuPct
            | ColumnId::EcoreCpuPct
            | ColumnId::RunnableWait => {
                if !self.show_deltas {
                    let val = self.row_ref(key).and_then(|r| match col {
                        ColumnId::CpuPct => r.cpu_pct,
                        ColumnId::GpuPct => r.gpu_pct,
                        ColumnId::PcoreCpuPct => r.pcore_cpu_pct,
                        ColumnId::EcoreCpuPct => r.ecore_cpu_pct,
                        ColumnId::RunnableWait => r.runnable_wait_pct,
                        _ => None,
                    });
                    return match val {
                        None => self.static_strings.no_value.clone(),
                        Some(v) if !v.is_finite() || v <= 0.04 => self.static_strings.zero_1.clone(),
                        Some(v) => format_stack_f64_1(v),
                    };
                }
            }
            ColumnId::Pid | ColumnId::Ppid => {
                if let Some(v) = self.row_ref(key).map(|r| {
                    if col == ColumnId::Pid { r.pid } else { r.ppid }
                }) {
                    return format_stack_i32(v);
                }
                return self.static_strings.no_value.clone();
            }
            ColumnId::Threads => {
                if let Some(v) = self.row_ref(key).and_then(|r| r.threads) {
                    if v < 1000 {
                        return format_stack_i32(v as i32);
                    }
                } else {
                    return self.static_strings.no_value.clone();
                }
            }
            _ => {}
        }
        let text = self.format_cell_for(key, col);
        if let Some(cached) = self.static_strings.get_cached(&text) {
            return cached;
        }
        NSString::from_str(&text)
    }

    fn cache_icon(&mut self, bundle_path: String, img: Retained<NSImage>) {
        if self.icon_cache.len() > 256 {
            self.icon_cache.clear();
        }
        self.icon_cache.insert(bundle_path, img);
    }
}

fn app_bundle_path(exe_path: Option<&str>) -> Option<&str> {
    let path_key = exe_path?;
    let idx = path_key.find(".app/Contents/")?;
    Some(&path_key[..idx + 4])
}

/// Zero-heap-allocation formatter for 1-decimal percentage strings directly into `NSString`.
#[inline]
fn format_stack_f64_1(v: f64) -> Retained<NSString> {
    use std::io::Write;
    let mut buf = [0u8; 32];
    let mut cur = std::io::Cursor::new(&mut buf[..]);
    let _ = write!(cur, "{v:.1}");
    let len = cur.position() as usize;
    let s = unsafe { std::str::from_utf8_unchecked(&buf[..len]) };
    NSString::from_str(s)
}

/// Zero-heap-allocation formatter for small integer columns (`PID`, `PPID`, `Threads`) directly into `NSString`.
#[inline]
fn format_stack_i32(v: i32) -> Retained<NSString> {
    use std::io::Write;
    let mut buf = [0u8; 16];
    let mut cur = std::io::Cursor::new(&mut buf[..]);
    let _ = write!(cur, "{v}");
    let len = cur.position() as usize;
    let s = unsafe { std::str::from_utf8_unchecked(&buf[..len]) };
    NSString::from_str(s)
}

/// Fetches a native 16pt Retina app bundle icon strictly OUTSIDE any `RefCell` borrow.
/// Avoids deprecated `lockFocus()` software bitmap rasterization so Frame 1 stays instant
/// and crisp at 2x Retina with zero extra `CG Image` / `NSCachedImageRep` memory bloat.
fn load_16pt_bundle_icon_unlocked(bundle_path: &str) -> Retained<NSImage> {
    autoreleasepool(|_| {
        let ws = NSWorkspace::sharedWorkspace();
        let raw = ws.iconForFile(&NSString::from_str(bundle_path));
        raw.setSize(CGSize::new(16.0, 16.0));
        raw
    })
}

unsafe extern "C" {
    fn dispatch_get_global_queue(identifier: libc::c_long, flags: libc::c_ulong) -> *mut c_void;
    fn dispatch_async_f(queue: *const c_void, context: *mut c_void, work: extern "C" fn(*mut c_void));
}

const QOS_CLASS_USER_INITIATED: libc::c_long = 0x19;

struct AsyncIconJob {
    bundle_path: String,
    ready_icons: Arc<Mutex<Vec<(String, usize)>>>,
    gate: Arc<MainCallbackGate>,
}

extern "C" fn load_icon_worker(ctx: *mut c_void) {
    if ctx.is_null() {
        return;
    }
    let job = unsafe { Box::from_raw(ctx as *mut AsyncIconJob) };
    let img = load_16pt_bundle_icon_unlocked(&job.bundle_path);
    let raw = Retained::into_raw(img) as usize;
    let should_notify = if let Ok(mut q) = job.ready_icons.lock() {
        q.push((job.bundle_path, raw));
        true
    } else {
        unsafe {
            drop(Retained::from_raw(raw as *mut NSImage));
        }
        false
    };
    if should_notify {
        job.gate.enqueue_on_main_queue();
    }
}

extern "C" fn icon_ready_on_main(ctx: *mut c_void) {
    if ctx.is_null() {
        return;
    }
    let del = unsafe { &*(ctx as *const ProcessTableDelegate) };
    del.drain_ready_icons_on_main();
}

// ---------------------------------------------------------------------------
// NSOutlineView DataSource & Delegate
// ---------------------------------------------------------------------------

pub struct TableDelegateIvars {
    pub state: RefCell<TableState>,
    pub in_reload_depth: Cell<usize>,
    pub outline_ref: RefCell<Option<Retained<NSOutlineView>>>,
    pub controller_target: Cell<*const AnyObject>,
    ready_icons: Arc<Mutex<Vec<(String, usize)>>>,
    icon_gate: RefCell<Option<Arc<MainCallbackGate>>>,
}

impl Drop for TableDelegateIvars {
    fn drop(&mut self) {
        if let Some(gate) = self.icon_gate.borrow_mut().take() {
            gate.invalidate();
        }
        if let Ok(mut q) = self.ready_icons.lock() {
            for (_, raw) in q.drain(..) {
                if raw != 0 {
                    unsafe {
                        drop(Retained::from_raw(raw as *mut NSImage));
                    }
                }
            }
        }
    }
}

define_class!(
    #[unsafe(super(NSObject))]
    #[thread_kind = MainThreadOnly]
    #[ivars = TableDelegateIvars]
    pub struct ProcessTableDelegate;

    unsafe impl NSObjectProtocol for ProcessTableDelegate {}

    unsafe impl NSOutlineViewDataSource for ProcessTableDelegate {
        #[unsafe(method(outlineView:numberOfChildrenOfItem:))]
        fn number_of_children(&self, _ov: &NSOutlineView, item: Option<&AnyObject>) -> isize {
            let parent = item.and_then(|o| o.downcast_ref::<ProcessItem>()).map(|p| p.key());
            let st = self.ivars().state.borrow();
            st.datasource_children_of(parent).len() as isize
        }

        #[unsafe(method(outlineView:isItemExpandable:))]
        fn is_item_expandable(&self, _ov: &NSOutlineView, item: &AnyObject) -> Bool {
            let exp = match item.downcast_ref::<ProcessItem>() {
                Some(pi) => {
                    let st = self.ivars().state.borrow();
                    st.presentation_is_hier && !st.tree.children_of(Some(pi.key())).is_empty()
                }
                None => false,
            };
            Bool::new(exp)
        }

        #[unsafe(method_id(outlineView:child:ofItem:))]
        fn child_of_item(
            &self,
            _ov: &NSOutlineView,
            index: isize,
            item: Option<&AnyObject>,
        ) -> Retained<AnyObject> {
            self.child_of_item_impl(index, item)
        }

        #[unsafe(method_id(outlineView:objectValueForTableColumn:byItem:))]
        fn object_value_for_column(
            &self,
            _ov: &NSOutlineView,
            table_column: Option<&NSTableColumn>,
            item: Option<&AnyObject>,
        ) -> Option<Retained<AnyObject>> {
            self.object_value_impl(table_column, item)
        }
    }

    unsafe impl NSControlTextEditingDelegate for ProcessTableDelegate {}

    unsafe impl NSOutlineViewDelegate for ProcessTableDelegate {
        #[unsafe(method(outlineView:willDisplayCell:forTableColumn:item:))]
        fn will_display_cell(
            &self,
            _ov: &NSOutlineView,
            cell: &AnyObject,
            table_column: Option<&NSTableColumn>,
            item: &AnyObject,
        ) {
            let Some(col_obj) = table_column else { return };
            let Some(pi) = item.downcast_ref::<ProcessItem>() else {
                return;
            };
            let key = pi.key();

            // Read state & drop borrow BEFORE any AppKit/GCD call!
            let (col, cached_icon, spawn_bundle, color) = {
                let mut st = self.ivars().state.borrow_mut();
                let Some(col) = st.resolve_col_id(col_obj) else {
                    return;
                };
                let (exe_opt, is_dim) = match st.row_ref(key) {
                    Some(row) => (
                        if col == ColumnId::ProcessName {
                            row.exe_path.clone()
                        } else {
                            None
                        },
                        row.is_privileged_restricted
                            || st.effective_lifecycle(key) == ProcLifecycle::Terminated,
                    ),
                    None => (None, true),
                };
                let (cached_ic, miss_bundle) = if col == ColumnId::ProcessName {
                    if let Some(bp) = app_bundle_path(exe_opt.as_deref()) {
                        if let Some(img) = st.icon_cache.get(bp) {
                            (Some(img.clone()), None)
                        } else if st.pending_icons.insert(bp.to_string()) {
                            (None, Some(bp.to_string()))
                        } else {
                            (None, None)
                        }
                    } else {
                        (None, None)
                    }
                } else {
                    (None, None)
                };
                let c = if is_dim && col != ColumnId::ProcessName {
                    st.secondary_color.clone()
                } else {
                    st.label_color.clone()
                };
                (col, cached_ic, miss_bundle, c)
            };

            // Zero-blocking Frame-1 async bundle icon fetch on USER_INITIATED GCD queue!
            // Never blocks main thread on synchronous `iconservicesagent` XPC round-trips.
            if let Some(bp) = spawn_bundle {
                let gate_opt = self.ivars().icon_gate.borrow().clone();
                if let Some(gate) = gate_opt {
                    let job = Box::new(AsyncIconJob {
                        bundle_path: bp,
                        ready_icons: Arc::clone(&self.ivars().ready_icons),
                        gate,
                    });
                    let q = unsafe { dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0) };
                    unsafe {
                        dispatch_async_f(q, Box::into_raw(job).cast(), load_icon_worker);
                    }
                } else {
                    let img = load_16pt_bundle_icon_unlocked(&bp);
                    let mut st = self.ivars().state.borrow_mut();
                    st.pending_icons.remove(&bp);
                    st.cache_icon(bp, img);
                }
            }

            if col == ColumnId::ProcessName {
                if let Some(pcell) = cell.downcast_ref::<ProcessNameCell>() {
                    pcell.set_row_icon(cached_icon.as_deref());
                }
            }
            if let Some(tfc) = cell.downcast_ref::<NSTextFieldCell>() {
                tfc.setTextColor(Some(&color));
            }
        }

        #[unsafe(method(outlineViewSelectionDidChange:))]
        fn selection_did_change(&self, _note: &NSNotification) {
            if ReloadGuard::is_active(&self.ivars().in_reload_depth) {
                return;
            }
            let ov_opt = self.ivars().outline_ref.borrow().clone();
            let Some(ov) = ov_opt else { return };
            let keys = read_selected_keys_from_outline(&ov);
            self.ivars().state.borrow_mut().selected_keys = keys;
        }

        #[unsafe(method(outlineViewItemDidExpand:))]
        fn item_did_expand(&self, note: &NSNotification) {
            if ReloadGuard::is_active(&self.ivars().in_reload_depth) {
                return;
            }
            if let Some(key) = extract_item_key_from_notification(note) {
                self.ivars()
                    .state
                    .borrow_mut()
                    .tree
                    .set_expanded(key, true);
            }
        }

        #[unsafe(method(outlineViewItemDidCollapse:))]
        fn item_did_collapse(&self, note: &NSNotification) {
            if ReloadGuard::is_active(&self.ivars().in_reload_depth) {
                return;
            }
            if let Some(key) = extract_item_key_from_notification(note) {
                self.ivars()
                    .state
                    .borrow_mut()
                    .tree
                    .set_expanded(key, false);
            }
        }

        #[unsafe(method(outlineView:didClickTableColumn:))]
        fn did_click_column(&self, ov: &NSOutlineView, col_obj: &NSTableColumn) {
            let col_id_str = col_obj.identifier().to_string();
            let Some(col) = ColumnId::from_id(&col_id_str) else {
                return;
            };
            {
                let mut st = self.ivars().state.borrow_mut();
                if st.sort_col == col {
                    st.sort_asc = !st.sort_asc;
                } else {
                    st.sort_col = col;
                    st.sort_asc =
                        matches!(col, ColumnId::ProcessName | ColumnId::User | ColumnId::Kind);
                }
                let sort_col = st.sort_col;
                let sort_asc = st.sort_asc;
                let tab = st.tab;
                Prefs::save_sort(tab, sort_col, sort_asc);
            }
            self.update_sort_indicator(ov);
            let target = self.ivars().controller_target.get();
            if !target.is_null() {
                unsafe {
                    let _: () = msg_send![target, reapplyCurrentSnapshot: std::ptr::null::<AnyObject>()];
                }
            }
        }
    }

    unsafe impl NSMenuDelegate for ProcessTableDelegate {
        #[unsafe(method(menuWillOpen:))]
        fn menu_will_open(&self, menu: &NSMenu) {
            let ov_opt = self.ivars().outline_ref.borrow().clone();
            let Some(ov) = ov_opt else { return };

            // 1. Read AppKit outline state BEFORE borrowing TableState.
            let clicked = ov.clickedRow();
            let mut candidate_keys = Vec::new();
            if clicked >= 0 {
                let selected_set = ov.selectedRowIndexes();
                if selected_set.containsIndex(clicked as usize) && selected_set.count() > 1 {
                    let mut idx = selected_set.firstIndex();
                    while idx != NSNotFound as usize {
                        if let Some(item) = ov.itemAtRow(idx as isize) {
                            if let Some(pi) = item.downcast_ref::<ProcessItem>() {
                                candidate_keys.push(pi.key());
                            }
                        }
                        idx = selected_set.indexGreaterThanIndex(idx);
                    }
                } else if let Some(item) = ov.itemAtRow(clicked) {
                    if let Some(pi) = item.downcast_ref::<ProcessItem>() {
                        candidate_keys.push(pi.key());
                    }
                }
            }

            // 2. Acquire unified freeze (retaining Arc<ProcessSnapshot>) & extract rows; drop borrow!
            let candidate_rows: Vec<ProcessRow> = {
                let mut st = self.ivars().state.borrow_mut();
                if st.menu_freeze_token.is_none() {
                    let tok = st.freeze_locked();
                    st.menu_freeze_token = Some(tok);
                }
                candidate_keys
                    .into_iter()
                    .filter_map(|k| st.row_ref(k).cloned())
                    .collect()
            };

            // 3. Capture ActionTargets (may call NSRunningApplication) OUTSIDE any RefCell borrow!
            let captured: Vec<ActionTarget> = candidate_rows
                .iter()
                .map(ActionTarget::capture_from_row)
                .collect();
            let has_targets = !captured.is_empty();
            self.ivars().state.borrow_mut().menu_targets = captured;

            let count = menu.numberOfItems();
            for i in 0..count {
                if let Some(mi) = menu.itemAtIndex(i) {
                    if !mi.isSeparatorItem() {
                        mi.setEnabled(has_targets);
                    }
                }
            }
        }

        #[unsafe(method(menuDidClose:))]
        fn menu_did_close(&self, _menu: &NSMenu) {
            let mut st = self.ivars().state.borrow_mut();
            if let Some(tok) = st.menu_freeze_token.take() {
                st.unfreeze_locked(tok);
            }
        }
    }
);

impl ProcessTableDelegate {
    pub fn new(
        mtm: MainThreadMarker,
        tab: TabKind,
        controller_target: *const AnyObject,
    ) -> Retained<Self> {
        let this = mtm.alloc::<Self>().set_ivars(TableDelegateIvars {
            state: RefCell::new(TableState::new(tab)),
            in_reload_depth: Cell::new(0),
            outline_ref: RefCell::new(None),
            controller_target: Cell::new(controller_target),
            ready_icons: Arc::new(Mutex::new(Vec::new())),
            icon_gate: RefCell::new(None),
        });
        let obj: Retained<Self> = unsafe { msg_send![super(this), init] };
        let gate = unsafe {
            MainCallbackGate::new(icon_ready_on_main, (&*obj as *const Self) as *mut c_void)
        };
        *obj.ivars().icon_gate.borrow_mut() = Some(gate);
        obj
    }

    fn drain_ready_icons_on_main(&self) {
        let items: Vec<(String, usize)> = match self.ivars().ready_icons.lock() {
            Ok(mut q) => std::mem::take(&mut *q),
            Err(_) => return,
        };
        if items.is_empty() {
            return;
        }
        {
            let mut st = self.ivars().state.borrow_mut();
            for (bp, raw) in items {
                st.pending_icons.remove(&bp);
                if raw != 0 {
                    if let Some(img) = unsafe { Retained::from_raw(raw as *mut NSImage) } {
                        st.cache_icon(bp, img);
                    }
                }
            }
        }
        // Surgically repaint ONLY Column 0 (Process Name icon cell) of visible rows!
        if let Some(ov) = self.ivars().outline_ref.borrow().clone() {
            let vis = ov.rowsInRect(ov.visibleRect());
            let n_rows = ov.numberOfRows();
            let n_cols = ov.numberOfColumns();
            if n_cols > 0 && vis.length > 0 {
                let end = (vis.location + vis.length).min(n_rows.max(0) as usize);
                for r in vis.location..end {
                    let rect = ov.frameOfCellAtColumn_row(0, r as isize);
                    ov.setNeedsDisplayInRect(rect);
                }
            }
        }
    }

    fn child_of_item_impl(&self, index: isize, item: Option<&AnyObject>) -> Retained<AnyObject> {
        let parent = item
            .and_then(|o| o.downcast_ref::<ProcessItem>())
            .map(|p| p.key());
        let mtm = MainThreadMarker::from(self);

        // Look up key & cached item under short borrow; construct ProcessItem OUTSIDE borrow!
        let (key_opt, cached_opt) = {
            let st = self.ivars().state.borrow();
            let key = usize::try_from(index)
                .ok()
                .and_then(|u| st.datasource_children_of(parent).get(u).copied());
            let cached = key.and_then(|k| st.items_by_key.get(&k).cloned());
            (key, cached)
        };

        if let Some(item_obj) = cached_opt {
            let ns_obj: Retained<NSObject> = Retained::into_super(item_obj);
            return ns_obj.into();
        }

        if let Some(k) = key_opt {
            let created = ProcessItem::new(mtm, k);
            self.ivars()
                .state
                .borrow_mut()
                .items_by_key
                .insert(k, created.clone());
            let ns_obj: Retained<NSObject> = Retained::into_super(created);
            return ns_obj.into();
        }

        // Model-consistency diagnostic: NEVER fabricate a fake PID-0 ProcessItem.
        // Mark needs_full_reload so the next pass reconciles, and return a non-ProcessItem sentinel.
        eprintln!(
            "[activity-rs] outlineView:child:{index}:ofItem:{parent:?} out of bounds; scheduling reload"
        );
        self.ivars().state.borrow_mut().needs_full_reload = true;
        let sentinel = NSObject::new();
        sentinel.into()
    }

    fn object_value_impl(
        &self,
        table_column: Option<&NSTableColumn>,
        item: Option<&AnyObject>,
    ) -> Option<Retained<AnyObject>> {
        let col_obj = table_column?;
        let pi = item?.downcast_ref::<ProcessItem>()?;
        let mut st = self.ivars().state.borrow_mut();
        let col = st.resolve_col_id(col_obj)?;
        let ns_str = st.format_cell_ns(pi.key(), col);
        let ns_obj: Retained<NSObject> = Retained::into_super(ns_str);
        Some(ns_obj.into())
    }

    pub fn update_sort_indicator(&self, ov: &NSOutlineView) {
        let (sort_col, sort_asc) = {
            let st = self.ivars().state.borrow();
            (st.sort_col, st.sort_asc)
        };
        let cols = ov.tableColumns();
        for i in 0..cols.count() {
            let c = cols.objectAtIndex(i);
            let is_sorted = c.identifier().to_string() == sort_col.id();
            if is_sorted {
                let img = NSImage::imageNamed(&NSString::from_str(if sort_asc {
                    "NSAscendingSortIndicator"
                } else {
                    "NSDescendingSortIndicator"
                }));
                ov.setIndicatorImage_inTableColumn(img.as_deref(), &c);
            } else {
                ov.setIndicatorImage_inTableColumn(None, &c);
            }
        }
    }
}

fn read_selected_keys_from_outline(ov: &NSOutlineView) -> Vec<ProcKey> {
    let set = ov.selectedRowIndexes();
    if set.count() == 0 {
        return Vec::new();
    }
    let mut keys = Vec::with_capacity(set.count());
    let mut idx = set.firstIndex();
    while idx != NSNotFound as usize {
        if let Some(item) = ov.itemAtRow(idx as isize) {
            if let Some(pi) = item.downcast_ref::<ProcessItem>() {
                keys.push(pi.key());
            }
        }
        idx = set.indexGreaterThanIndex(idx);
    }
    keys
}

fn extract_item_key_from_notification(note: &NSNotification) -> Option<ProcKey> {
    let user_info = note.userInfo()?;
    let k = NSString::from_str("NSObject");
    let obj = user_info.objectForKey(&k)?;
    obj.downcast_ref::<ProcessItem>().map(|p| p.key())
}

// ---------------------------------------------------------------------------
// Public ProcessTable Controller Wrapper
// ---------------------------------------------------------------------------

pub struct ProcessTable {
    pub scroll: Retained<NSScrollView>,
    pub outline: Retained<NSOutlineView>,
    pub delegate: Retained<ProcessTableDelegate>,
}

impl ProcessTable {
    pub fn new(
        mtm: MainThreadMarker,
        frame: CGRect,
        tab: TabKind,
        controller_target: &AnyObject,
    ) -> Self {
        let scroll = NSScrollView::initWithFrame(mtm.alloc(), frame);
        scroll.setHasVerticalScroller(true);
        scroll.setHasHorizontalScroller(true);
        scroll.setAutohidesScrollers(true);
        scroll.setAutoresizingMask(
            NSAutoresizingMaskOptions::ViewWidthSizable
                | NSAutoresizingMaskOptions::ViewHeightSizable,
        );

        let outline =
            NSOutlineView::initWithFrame(mtm.alloc(), CGRect::new(CGPoint::ZERO, frame.size));
        outline.setUsesAlternatingRowBackgroundColors(true);
        outline.setRowHeight(24.0);
        outline.setAllowsMultipleSelection(true);
        outline.setAllowsColumnReordering(true);
        outline.setAllowsColumnResizing(true);
        outline.setStyle(NSTableViewStyle::Inset);
        outline.setColumnAutoresizingStyle(
            NSTableViewColumnAutoresizingStyle::FirstColumnOnlyAutoresizingStyle,
        );
        outline.setSelectionHighlightStyle(NSTableViewSelectionHighlightStyle::Regular);
        outline.setGridStyleMask(NSTableViewGridLineStyle::empty());
        unsafe {
            outline.setDoubleAction(Some(sel!(tableDoubleClick:)));
            outline.setTarget(Some(controller_target));
        }

        let delegate =
            ProcessTableDelegate::new(mtm, tab, controller_target as *const AnyObject);
        *delegate.ivars().outline_ref.borrow_mut() = Some(outline.clone());

        unsafe {
            outline.setDataSource(Some(objc2::runtime::ProtocolObject::from_ref(&*delegate)));
            outline.setDelegate(Some(objc2::runtime::ProtocolObject::from_ref(&*delegate)));
        }

        let menu = NSMenu::initWithTitle(mtm.alloc(), &NSString::from_str("Process"));
        menu.setAutoenablesItems(false);
        menu.setDelegate(Some(objc2::runtime::ProtocolObject::from_ref(&*delegate)));
        let add_to = |m: &NSMenu, title: &str, action: objc2::runtime::Sel| {
            let mi = unsafe {
                NSMenuItem::initWithTitle_action_keyEquivalent(
                    mtm.alloc(),
                    &NSString::from_str(title),
                    Some(action),
                    &NSString::from_str(""),
                )
            };
            unsafe { mi.setTarget(Some(controller_target)) };
            m.addItem(&mi);
        };
        add_to(&menu, "Inspect Process", sel!(contextInspect:));
        add_to(&menu, "Sample Process (2s)", sel!(contextSample:));
        add_to(&menu, "Unified Logs (Live Tail)", sel!(contextRecentLogs:));
        add_to(&menu, "Code Signature & Entitlements", sel!(contextCodesign:));
        let mem_sub = NSMenu::initWithTitle(mtm.alloc(), &NSString::from_str("Memory"));
        add_to(&mem_sub, "Memory Footprint & VM Map", sel!(contextFootprint:));
        add_to(&mem_sub, "Heap Allocations (Top Classes)", sel!(contextHeap:));
        add_to(&mem_sub, "Capture Memory Graph (.memgraph)…", sel!(contextMemgraph:));
        let mem_item = unsafe {
            NSMenuItem::initWithTitle_action_keyEquivalent(
                mtm.alloc(),
                &NSString::from_str("Memory"),
                None,
                &NSString::from_str(""),
            )
        };
        mem_item.setSubmenu(Some(&mem_sub));
        menu.addItem(&mem_item);
        if crate::sys::inspector::is_xctrace_available() {
            let inst_sub =
                NSMenu::initWithTitle(mtm.alloc(), &NSString::from_str("Profile in Instruments"));
            for &tpl in crate::sys::inspector::InstrumentsTemplate::ALL {
                let mi = unsafe {
                    NSMenuItem::initWithTitle_action_keyEquivalent(
                        mtm.alloc(),
                        &NSString::from_str(&tpl.menu_label()),
                        Some(sel!(contextInstruments:)),
                        &NSString::from_str(""),
                    )
                };
                mi.setTag(tpl.tag());
                unsafe { mi.setTarget(Some(controller_target)) };
                inst_sub.addItem(&mi);
            }
            let inst_item = unsafe {
                NSMenuItem::initWithTitle_action_keyEquivalent(
                    mtm.alloc(),
                    &NSString::from_str("Profile in Instruments"),
                    None,
                    &NSString::from_str(""),
                )
            };
            inst_item.setSubmenu(Some(&inst_sub));
            menu.addItem(&inst_item);
        }
        menu.addItem(&NSMenuItem::separatorItem(mtm));
        add_to(&menu, "Quit / Force Quit…", sel!(contextQuit:));
        add_to(&menu, "Send Signal to Process…", sel!(contextSendSignal:));
        menu.addItem(&NSMenuItem::separatorItem(mtm));
        add_to(&menu, "Show in Finder", sel!(contextRevealFinder:));
        add_to(&menu, "Copy PID", sel!(contextCopyPid:));
        add_to(&menu, "Copy Executable Path", sel!(contextCopyPath:));
        unsafe { outline.setMenu(Some(&menu)) };

        scroll.setDocumentView(Some(&outline));

        let table = Self {
            scroll,
            outline,
            delegate,
        };
        table.rebuild_columns(mtm, controller_target);
        table
    }

    pub fn detach_delegates(&self) {
        if let Some(gate) = self.delegate.ivars().icon_gate.borrow_mut().take() {
            gate.invalidate();
        }
        self.delegate.ivars().controller_target.set(std::ptr::null());
        unsafe {
            self.outline.setDataSource(None);
            self.outline.setDelegate(None);
            self.outline.setTarget(None);
        }
        *self.delegate.ivars().outline_ref.borrow_mut() = None;
    }

    #[allow(clippy::too_many_arguments)]
    pub fn compute_sample_mask(
        &self,
        main_visible: bool,
        has_inspector: bool,
        gpu_history_open: bool,
        apple_silicon_hud_open: bool,
        dock_needs_disk: bool,
        dock_needs_net: bool,
        menubar_needs_soc: bool,
    ) -> SampleMask {
        let st = self.delegate.ivars().state.borrow();
        compute_sample_mask_pure(
            st.tab,
            st.filter_mode,
            &st.columns,
            main_visible,
            has_inspector,
            gpu_history_open,
            apple_silicon_hud_open,
            dock_needs_disk,
            dock_needs_net,
            menubar_needs_soc,
        )
    }

    pub fn active_columns(&self) -> Vec<ColumnId> {
        self.delegate.ivars().state.borrow().columns.clone()
    }

    pub fn set_tab(&self, mtm: MainThreadMarker, tab: TabKind, controller_target: &AnyObject) {
        {
            let mut st = self.delegate.ivars().state.borrow_mut();
            st.tab = tab;
            st.columns = Prefs::load_columns(tab);
            let (sc, asc) = Prefs::load_sort(tab);
            st.sort_col = sc;
            st.sort_asc = asc;
            st.last_exact_cell_hashes.clear();
            st.needs_full_reload = true;
        }
        self.rebuild_columns(mtm, controller_target);
    }

    pub fn toggle_column(
        &self,
        mtm: MainThreadMarker,
        col: ColumnId,
        controller_target: &AnyObject,
    ) {
        if col == ColumnId::ProcessName {
            return;
        }
        {
            let mut st = self.delegate.ivars().state.borrow_mut();
            if let Some(pos) = st.columns.iter().position(|&c| c == col) {
                st.columns.remove(pos);
            } else {
                st.columns.push(col);
            }
            let tab = st.tab;
            let cols = st.columns.clone();
            st.last_exact_cell_hashes.clear();
            st.needs_full_reload = true;
            Prefs::save_columns(tab, &cols);
        }
        self.rebuild_columns(mtm, controller_target);
    }

    pub fn toggle_show_deltas(&self) -> bool {
        let enabled = {
            let mut st = self.delegate.ivars().state.borrow_mut();
            st.show_deltas = !st.show_deltas;
            st.delta_baselines.clear();
            if st.show_deltas {
                if let Some(ps) = st.live_procs.clone() {
                    for r in ps.rows.iter() {
                        st.delta_baselines.insert(
                            r.key,
                            DeltaBaseline {
                                cpu_time_ns: r.cpu_time_ns.unwrap_or(0),
                                phys_footprint: r.phys_footprint.unwrap_or(0),
                                disk_written: r.disk_bytes_written.unwrap_or(0),
                                disk_read: r.disk_bytes_read.unwrap_or(0),
                                net_sent: r.net_sent_bytes.unwrap_or(0),
                                net_rcvd: r.net_rcvd_bytes.unwrap_or(0),
                            },
                        );
                    }
                }
            }
            st.last_exact_cell_hashes.clear();
            st.needs_full_reload = true;
            st.show_deltas
        };
        self.outline.setNeedsDisplayInRect(self.outline.visibleRect());
        enabled
    }

    pub fn is_showing_deltas(&self) -> bool {
        self.delegate.ivars().state.borrow().show_deltas
    }

    pub fn rebuild_columns(&self, mtm: MainThreadMarker, controller_target: &AnyObject) {
        let _guard = ReloadGuard::enter(&self.delegate.ivars().in_reload_depth);

        let (cols, tab) = {
            let mut st = self.delegate.ivars().state.borrow_mut();
            st.needs_full_reload = true;
            (st.columns.clone(), st.tab)
        };

        // Keep/reuse permanent ProcessName outline column; remove only non-outline columns.
        let existing_cols = self.outline.tableColumns();
        let mut to_remove: Vec<Retained<NSTableColumn>> = Vec::with_capacity(existing_cols.count());
        let mut kept_outline_col: Option<Retained<NSTableColumn>> = None;
        for i in 0..existing_cols.count() {
            let c = existing_cols.objectAtIndex(i);
            if c.identifier().to_string() == ColumnId::ProcessName.id() && kept_outline_col.is_none()
            {
                kept_outline_col = Some(c);
            } else {
                to_remove.push(c);
            }
        }
        for c in to_remove.into_iter().rev() {
            self.outline.removeTableColumn(&c);
        }

        let cell_font = NSFont::monospacedDigitSystemFontOfSize_weight(13.0, unsafe {
            NSFontWeightRegular
        });

        let outline_col = if let Some(existing_oc) = kept_outline_col {
            existing_oc.setTitle(&NSString::from_str(ColumnId::ProcessName.title()));
            existing_oc.setHeaderToolTip(Some(&NSString::from_str(
                ColumnId::ProcessName.tooltip(),
            )));
            existing_oc
        } else {
            let tc = NSTableColumn::initWithIdentifier(
                mtm.alloc(),
                &NSString::from_str(ColumnId::ProcessName.id()),
            );
            tc.setTitle(&NSString::from_str(ColumnId::ProcessName.title()));
            tc.setHeaderToolTip(Some(&NSString::from_str(ColumnId::ProcessName.tooltip())));
            tc.setWidth(ColumnId::ProcessName.default_width());
            tc.setMinWidth(48.0);
            tc.setEditable(false);
            tc.setResizingMask(
                NSTableColumnResizingOptions::UserResizingMask
                    | NSTableColumnResizingOptions::AutoresizingMask,
            );
            let pcell = ProcessNameCell::new(mtm);
            pcell.setFont(Some(&cell_font));
            pcell.setAlignment(NSTextAlignment::Left);
            unsafe {
                let _: () = msg_send![&*tc, setDataCell: &*pcell];
            }
            let hdr: Retained<NSCell> = unsafe { msg_send![&*tc, headerCell] };
            hdr.setAlignment(NSTextAlignment::Left);
            hdr.setControlSize(NSControlSize::Small);
            self.outline.addTableColumn(&tc);
            tc
        };
        unsafe { self.outline.setOutlineTableColumn(Some(&outline_col)) };

        for &cid in &cols {
            if cid == ColumnId::ProcessName {
                continue;
            }
            let tc =
                NSTableColumn::initWithIdentifier(mtm.alloc(), &NSString::from_str(cid.id()));
            tc.setTitle(&NSString::from_str(cid.title()));
            tc.setHeaderToolTip(Some(&NSString::from_str(cid.tooltip())));
            tc.setWidth(cid.default_width());
            tc.setMinWidth(48.0);
            tc.setEditable(false);
            tc.setResizingMask(
                NSTableColumnResizingOptions::UserResizingMask
                    | NSTableColumnResizingOptions::AutoresizingMask,
            );
            let tcell = CenteredTextCell::new(mtm);
            tcell.setFont(Some(&cell_font));
            tcell.setAlignment(if cid.is_right_aligned() {
                NSTextAlignment::Right
            } else {
                NSTextAlignment::Left
            });
            unsafe {
                let _: () = msg_send![&*tc, setDataCell: &*tcell];
            }

            let hdr: Retained<NSCell> = unsafe { msg_send![&*tc, headerCell] };
            hdr.setAlignment(if cid.is_right_aligned() {
                NSTextAlignment::Right
            } else {
                NSTextAlignment::Left
            });
            hdr.setControlSize(NSControlSize::Small);
            self.outline.addTableColumn(&tc);
        }

        let p_idx = self
            .outline
            .columnWithIdentifier(&NSString::from_str(ColumnId::ProcessName.id()));
        if p_idx > 0 {
            self.outline.moveColumn_toColumn(p_idx, 0);
        }

        // Populate zero-allocation NSTableColumn pointer -> ColumnId lookup cache
        {
            let mut st = self.delegate.ivars().state.borrow_mut();
            st.col_id_cache.clear();
            let all_cols = self.outline.tableColumns();
            for i in 0..all_cols.count() {
                let c = all_cols.objectAtIndex(i);
                if let Some(cid) = ColumnId::from_id(&c.identifier().to_string()) {
                    st.col_id_cache.insert((&*c as *const NSTableColumn) as usize, cid);
                }
            }
        }

        if let Some(hv) = self.outline.headerView() {
            let hmenu = NSMenu::initWithTitle(mtm.alloc(), &NSString::from_str("Columns"));
            for &avail in tab.available_columns() {
                if avail == ColumnId::ProcessName {
                    continue;
                }
                let mi = unsafe {
                    NSMenuItem::initWithTitle_action_keyEquivalent(
                        mtm.alloc(),
                        &NSString::from_str(avail.title()),
                        Some(sel!(toggleColumnFromMenu:)),
                        &NSString::from_str(""),
                    )
                };
                unsafe { mi.setRepresentedObject(Some(&NSString::from_str(avail.id()))) };
                mi.setState(if cols.contains(&avail) { 1 } else { 0 });
                unsafe { mi.setTarget(Some(controller_target)) };
                hmenu.addItem(&mi);
            }
            unsafe { hv.setMenu(Some(&hmenu)) };
        }

        self.outline.sizeToFit();
        self.delegate.update_sort_indicator(&self.outline);
    }

    pub fn set_filter_mode(&self, mode: FilterMode) {
        let selected = read_selected_keys_from_outline(&self.outline);
        let mut st = self.delegate.ivars().state.borrow_mut();
        if mode == FilterMode::SelectedProcesses {
            st.pinned_selected.clear();
            st.pinned_selected.extend(selected);
        }
        st.filter_mode = mode;
        Prefs::save_filter_mode(mode);
    }

    pub fn set_search_query(&self, query: &str) {
        let mut st = self.delegate.ivars().state.borrow_mut();
        st.search_query.clear();
        st.search_query.push_str(query.trim());
    }

    pub fn freeze(&self) -> FreezeToken {
        self.delegate.ivars().state.borrow_mut().freeze_locked()
    }

    pub fn unfreeze(&self, token: FreezeToken) {
        self.delegate.ivars().state.borrow_mut().unfreeze_locked(token);
    }

    fn ensure_items_unlocked(&self, mtm: MainThreadMarker, keys: &[ProcKey]) -> Vec<Retained<ProcessItem>> {
        let mut missing = Vec::new();
        {
            let st = self.delegate.ivars().state.borrow();
            for &k in keys {
                if !st.items_by_key.contains_key(&k) {
                    missing.push(k);
                }
            }
        }
        if !missing.is_empty() {
            let created: Vec<(ProcKey, Retained<ProcessItem>)> = missing
                .into_iter()
                .map(|k| (k, ProcessItem::new(mtm, k)))
                .collect();
            let mut st = self.delegate.ivars().state.borrow_mut();
            for (k, item) in created {
                st.items_by_key.entry(k).or_insert(item);
            }
        }
        let st = self.delegate.ivars().state.borrow();
        keys.iter()
            .filter_map(|k| st.items_by_key.get(k).cloned())
            .collect()
    }

    /// Unified selection reconciliation called after every structural reload.
    /// Explicitly clears both native `selectedRowIndexes` and `selected_keys` when no
    /// previously selected incarnations remain visible.
    fn reconcile_selection(&self, selected: &[ProcKey]) {
        if selected.is_empty() {
            if self.outline.selectedRowIndexes().count() > 0 {
                unsafe { self.outline.deselectAll(None) };
            }
            self.delegate.ivars().state.borrow_mut().selected_keys.clear();
            return;
        }
        let items_to_find: Vec<(ProcKey, Retained<ProcessItem>)> = {
            let st = self.delegate.ivars().state.borrow();
            selected
                .iter()
                .filter_map(|&k| st.items_by_key.get(&k).map(|it| (k, it.clone())))
                .collect()
        };
        let mut restored_rows = Vec::new();
        let mut surviving_keys = Vec::new();
        for (k, item) in &items_to_find {
            let r = unsafe { self.outline.rowForItem(Some(item)) };
            if r >= 0 {
                restored_rows.push(r as usize);
                surviving_keys.push(*k);
            }
        }
        if restored_rows.is_empty() {
            if self.outline.selectedRowIndexes().count() > 0 {
                unsafe { self.outline.deselectAll(None) };
            }
        } else {
            let set = objc2_foundation::NSMutableIndexSet::indexSet();
            for r in restored_rows {
                set.addIndex(r);
            }
            self.outline
                .selectRowIndexes_byExtendingSelection(&set, false);
        }
        self.delegate.ivars().state.borrow_mut().selected_keys = surviving_keys;
    }

    /// Computes visible cells whose exact rendered presentation changed since last draw
    /// and updates `st.last_exact_cell_hashes`.
    /// Returns `(row_index, None)` when the whole row changed (new row / lifecycle / icon)
    /// or `(row_index, Some(changed_col_indices))` for surgical per-cell invalidation.
    fn collect_dirty_visible_cells(
        st: &mut TableState,
        visible_range: objc2_foundation::NSRange,
    ) -> Vec<(isize, Option<Vec<isize>>)> {
        let mut dirty = Vec::new();
        if visible_range.length == 0 {
            return dirty;
        }
        let vis_len = st.tree.visible_rows().len();
        if visible_range.location >= vis_len {
            return dirty;
        }
        let end = visible_range
            .location
            .saturating_add(visible_range.length)
            .min(vis_len);
        let cols = st.columns.clone();
        let keys: Vec<(usize, ProcKey)> = (visible_range.location..end)
            .map(|i| (i, st.tree.visible_rows()[i].key))
            .collect();
        let mut updates: Vec<(ProcKey, u64, Vec<u64>)> = Vec::new();
        for (r_idx, key) in keys {
            let (meta_h, col_hashes) = hash_visible_cells_exact(st, key, &cols);
            match st.last_exact_cell_hashes.get(&key) {
                Some((prev_meta, prev_cols))
                    if *prev_meta == meta_h && prev_cols.len() == col_hashes.len() =>
                {
                    let mut changed_cols = Vec::new();
                    for (c_idx, (&old_h, &new_h)) in
                        prev_cols.iter().zip(col_hashes.iter()).enumerate()
                    {
                        if old_h != new_h {
                            changed_cols.push(c_idx as isize);
                        }
                    }
                    if !changed_cols.is_empty() {
                        updates.push((key, meta_h, col_hashes));
                        dirty.push((r_idx as isize, Some(changed_cols)));
                    }
                }
                _ => {
                    updates.push((key, meta_h, col_hashes));
                    dirty.push((r_idx as isize, None));
                }
            }
        }
        for (k, mh, ch) in updates {
            st.last_exact_cell_hashes.insert(k, (mh, ch));
        }
        dirty
    }

    pub fn apply_snapshot(&self, mtm: MainThreadMarker, snap: &Arc<SystemSnapshot>) {
        // Read AppKit viewport & boundary items BEFORE borrowing TableState.
        let visible_rect = self.outline.visibleRect();
        let visible_range = self.outline.rowsInRect(visible_rect);
        let outline_row_count = self.outline.numberOfRows();
        let first_row_key = if outline_row_count > 0 {
            self.outline
                .itemAtRow(0)
                .and_then(|o| o.downcast_ref::<ProcessItem>().map(|p| p.key()))
        } else {
            None
        };
        let last_vis_idx = visible_range
            .location
            .saturating_add(visible_range.length)
            .saturating_sub(1);
        let last_vis_key = if outline_row_count > 0 && (last_vis_idx as isize) < outline_row_count {
            self.outline
                .itemAtRow(last_vis_idx as isize)
                .and_then(|o| o.downcast_ref::<ProcessItem>().map(|p| p.key()))
        } else {
            None
        };

        enum ApplyPlan {
            InPlace(Vec<(isize, Option<Vec<isize>>)>),
            IncrementalFlat {
                ops: FlatDiffOps,
                new_flat_keys: Vec<ProcKey>,
                inserted_keys: Vec<ProcKey>,
                selected: Vec<ProcKey>,
                _keep_prev_procs: Option<Arc<ProcessSnapshot>>,
            },
            FullReload {
                is_hier: bool,
                new_flat_keys: Vec<ProcKey>,
                expanded_keys: Vec<ProcKey>,
                selected: Vec<ProcKey>,
            },
        }

        let plan = {
            let mut st_guard = self.delegate.ivars().state.borrow_mut();
            let st = &mut *st_guard;
            let forced_reload = std::mem::take(&mut st.needs_full_reload);

            let (ps_opt, rows): (Option<Arc<ProcessSnapshot>>, &[ProcessRow]) = match &snap.processes
            {
                ProcessObservation::Fresh(ps) | ProcessObservation::Stale(ps) => {
                    (Some(Arc::clone(ps)), ps.rows.as_ref())
                }
                ProcessObservation::Unavailable => (None, &[]),
            };

            let mode = st.filter_mode;
            let sort_col = st.sort_col;
            let sort_asc = st.sort_asc;
            let search = st.search_query.clone();
            let pinned = st.pinned_selected.clone();

            // Zero P-core sort/filter fast path: reuse E-core sampler's pre-sorted flat order!
            let cur_hint_hash = TablePolicyHint {
                mode,
                sort_col,
                sort_asc,
                search_query: search.clone(),
            }
            .hint_hash();
            let mut diff = if !st.tree.is_frozen()
                && !mode.is_hierarchical()
                && mode != FilterMode::SelectedProcesses
            {
                if let Some(ref pre) = snap.precomputed_flat {
                    if pre.hint_hash == cur_hint_hash {
                        st.tree.apply_flat(&pre.nodes)
                    } else {
                        apply_table_policy(
                            &mut st.tree,
                            rows,
                            mode,
                            sort_col,
                            sort_asc,
                            &search,
                            snap.my_uid,
                            &pinned,
                        )
                    }
                } else {
                    apply_table_policy(
                        &mut st.tree,
                        rows,
                        mode,
                        sort_col,
                        sort_asc,
                        &search,
                        snap.my_uid,
                        &pinned,
                    )
                }
            } else {
                apply_table_policy(
                    &mut st.tree,
                    rows,
                    mode,
                    sort_col,
                    sort_asc,
                    &search,
                    snap.my_uid,
                    &pinned,
                )
            };
            if forced_reload {
                diff = TableDiff::Reload;
            }

            let prev_procs = st.live_procs.clone();
            st.live_procs = ps_opt;

            if !st.tree.is_frozen() {
                if let Some(ref ps) = st.live_procs {
                    if st.show_deltas {
                        st.delta_baselines.retain(|k, _| ps.idx_by_key.contains_key(k));
                    }
                    st.last_exact_cell_hashes
                        .retain(|k, _| ps.idx_by_key.contains_key(k));
                } else {
                    st.delta_baselines.clear();
                    st.last_exact_cell_hashes.clear();
                }
            }

            let is_hier = st.tree.committed_hierarchical();
            let new_flat_keys: Vec<ProcKey> = if !is_hier {
                st.tree.children_of(None).to_vec()
            } else {
                Vec::new()
            };

            // Verify strong synchronization evidence before taking zero-flicker incremental path!
            let boundary_synced = !st.presentation_roots.is_empty()
                && outline_row_count == st.presentation_roots.len() as isize
                && first_row_key == st.presentation_roots.first().copied()
                && (last_vis_key.is_none()
                    || last_vis_key == st.presentation_roots.get(last_vis_idx).copied());

            if diff == TableDiff::UpdateVisibleInPlace && (is_hier || boundary_synced || new_flat_keys.is_empty()) {
                if !st.tree.is_frozen() {
                    if let Some(ref ps) = st.live_procs {
                        st.items_by_key.retain(|k, _| ps.idx_by_key.contains_key(k));
                    } else {
                        st.items_by_key.clear();
                    }
                }
                let dirty = Self::collect_dirty_visible_cells(st, visible_range);
                ApplyPlan::InPlace(dirty)
            } else if !forced_reload
                && !is_hier
                && !st.presentation_is_hier
                && !new_flat_keys.is_empty()
                && boundary_synced
            {
                if let Some(ops) = compute_incremental_flat_diff(&st.presentation_roots, &new_flat_keys, 128) {
                    let inserted_keys: Vec<ProcKey> =
                        ops.insert_idxs.iter().map(|&i| new_flat_keys[i]).collect();
                    let selected = st.selected_keys.clone();
                    ApplyPlan::IncrementalFlat {
                        ops,
                        new_flat_keys,
                        inserted_keys,
                        selected,
                        _keep_prev_procs: prev_procs,
                    }
                } else {
                    if !st.tree.is_frozen() {
                        if let Some(ref ps) = st.live_procs {
                            st.items_by_key.retain(|k, _| ps.idx_by_key.contains_key(k));
                        } else {
                            st.items_by_key.clear();
                        }
                    }
                    st.last_full_reload_reason = "diff_exceeded_max_ops";
                    let selected = st.selected_keys.clone();
                    ApplyPlan::FullReload {
                        is_hier,
                        new_flat_keys,
                        expanded_keys: Vec::new(),
                        selected,
                    }
                }
            } else {
                if !st.tree.is_frozen() {
                    if let Some(ref ps) = st.live_procs {
                        st.items_by_key.retain(|k, _| ps.idx_by_key.contains_key(k));
                    } else {
                        st.items_by_key.clear();
                    }
                }
                st.last_full_reload_reason = if forced_reload {
                    "forced_reload"
                } else if is_hier || st.presentation_is_hier {
                    "hierarchy"
                } else if new_flat_keys.is_empty() {
                    "empty"
                } else if !boundary_synced {
                    "boundary_unsynced"
                } else {
                    "other"
                };
                let expanded_keys = if is_hier {
                    st.tree
                        .visible_rows()
                        .iter()
                        .filter(|r| r.is_expanded)
                        .map(|r| r.key)
                        .collect()
                } else {
                    Vec::new()
                };
                let selected = st.selected_keys.clone();
                ApplyPlan::FullReload {
                    is_hier,
                    new_flat_keys,
                    expanded_keys,
                    selected,
                }
            }
        };

        match plan {
            ApplyPlan::InPlace(dirty_rows) => {
                let n_rows = self.outline.numberOfRows();
                let n_cols = self.outline.numberOfColumns();
                let mut invalidated = 0u64;
                for (r, cols_opt) in dirty_rows {
                    if r >= 0 && r < n_rows {
                        match cols_opt {
                            Some(cols) => {
                                for c in cols {
                                    if c >= 0 && c < n_cols {
                                        let rect = self.outline.frameOfCellAtColumn_row(c, r);
                                        self.outline.setNeedsDisplayInRect(rect);
                                    }
                                }
                            }
                            None => {
                                let rect = self.outline.rectOfRow(r);
                                self.outline.setNeedsDisplayInRect(rect);
                            }
                        }
                        invalidated += 1;
                    }
                }
                self.delegate.ivars().state.borrow_mut().invalidated_row_count += invalidated;
            }
            ApplyPlan::IncrementalFlat {
                ops,
                new_flat_keys,
                inserted_keys,
                selected,
                _keep_prev_procs,
            } => {
                // Pre-create ProcessItem handles for all inserted keys OUTSIDE any borrow/update!
                let _ = self.ensure_items_unlocked(mtm, &inserted_keys);

                // Convert LIS-minimal `(remove_idxs, moves, insert_idxs)` into a 2-batch
                // `EffectNone` update (`removeItemsAtIndexes` + `insertItemsAtIndexes`).
                // Why? On macOS `NSTableViewStyle::Inset`, `moveItemAtIndex:inParent:toIndex:inParent:`
                // has no `withAnimation:` flag and forces AppKit to allocate temporary
                // `NSWrapperCellView` backing layers + IOSurfaces and perform TWO full
                // `CA::Transaction::commit()` passes per tick! Batching displaced keys with
                // `EffectNone` preserves the exact LIS-stationary rows and scroll offset with
                // ZERO `NSWrapperCellView` churn and ZERO `reloadData()`.
                let (batch_remove_idxs, batch_insert_idxs) = {
                    let st = self.delegate.ivars().state.borrow();
                    let old_keys = &st.presentation_roots;
                    if ops.moves.is_empty() {
                        (ops.remove_idxs.clone(), ops.insert_idxs.clone())
                    } else {
                        let mut sim = old_keys.clone();
                        for &idx in ops.remove_idxs.iter().rev() {
                            sim.remove(idx);
                        }
                        let mut moved_keys: HashSet<ProcKey> =
                            HashSet::with_capacity(ops.moves.len());
                        for &(src, dst) in &ops.moves {
                            let k = sim.remove(src);
                            moved_keys.insert(k);
                            sim.insert(dst, k);
                        }
                        let old_set: HashSet<ProcKey> = old_keys.iter().copied().collect();
                        let new_set: HashSet<ProcKey> = new_flat_keys.iter().copied().collect();
                        let rem: Vec<usize> = old_keys
                            .iter()
                            .enumerate()
                            .filter_map(|(i, k)| {
                                (!new_set.contains(k) || moved_keys.contains(k)).then_some(i)
                            })
                            .collect();
                        let ins: Vec<usize> = new_flat_keys
                            .iter()
                            .enumerate()
                            .filter_map(|(i, k)| {
                                (!old_set.contains(k) || moved_keys.contains(k)).then_some(i)
                            })
                            .collect();
                        (rem, ins)
                    }
                };

                let _guard = ReloadGuard::enter(&self.delegate.ivars().in_reload_depth);
                NSAnimationContext::beginGrouping();
                let ctx = NSAnimationContext::currentContext();
                ctx.setDuration(0.0);
                ctx.setAllowsImplicitAnimation(false);

                self.outline.beginUpdates();

                // Step 1: Single batched EffectNone removal of exited + displaced keys
                if !batch_remove_idxs.is_empty() {
                    {
                        let mut st = self.delegate.ivars().state.borrow_mut();
                        for &idx in batch_remove_idxs.iter().rev() {
                            st.presentation_roots.remove(idx);
                        }
                    }
                    let set = objc2_foundation::NSMutableIndexSet::indexSet();
                    for &idx in &batch_remove_idxs {
                        set.addIndex(idx);
                    }
                    unsafe {
                        self.outline.removeItemsAtIndexes_inParent_withAnimation(
                            &set,
                            None,
                            NSTableViewAnimationOptions::EffectNone,
                        );
                    }
                }

                // Step 2: Single batched EffectNone insertion of new + displaced keys
                if !batch_insert_idxs.is_empty() {
                    {
                        let mut st = self.delegate.ivars().state.borrow_mut();
                        for &idx in &batch_insert_idxs {
                            st.presentation_roots.insert(idx, new_flat_keys[idx]);
                        }
                        debug_assert_eq!(st.presentation_roots, new_flat_keys);
                    }
                    let set = objc2_foundation::NSMutableIndexSet::indexSet();
                    for &idx in &batch_insert_idxs {
                        set.addIndex(idx);
                    }
                    unsafe {
                        self.outline.insertItemsAtIndexes_inParent_withAnimation(
                            &set,
                            None,
                            NSTableViewAnimationOptions::EffectNone,
                        );
                    }
                }

                self.outline.endUpdates();

                // Prune removed ProcessItems AFTER endUpdates() has finished referencing them!
                let live_set: HashSet<ProcKey> = new_flat_keys.iter().copied().collect();
                {
                    let mut st = self.delegate.ivars().state.borrow_mut();
                    st.incremental_update_count += 1;
                    if !st.tree.is_frozen() {
                        st.items_by_key.retain(|k, _| live_set.contains(k));
                    }
                }

                // Unified selection reconciliation inside the same zero-duration transaction
                // so even a displaced selected row never flashes unselected for a single frame!
                let surviving_selected: Vec<ProcKey> = selected
                    .into_iter()
                    .filter(|k| live_set.contains(k))
                    .collect();
                let native_selected = read_selected_keys_from_outline(&self.outline);
                if native_selected != surviving_selected {
                    self.reconcile_selection(&surviving_selected);
                } else {
                    self.delegate.ivars().state.borrow_mut().selected_keys = surviving_selected;
                }

                NSAnimationContext::endGrouping();

                // Invalidate ONLY visible cells whose exact rendered appearance changed
                // (and weren't already freshly inserted & marked dirty by `endUpdates()`).
                let post_vis = self.outline.rowsInRect(self.outline.visibleRect());
                let dirty_rows = {
                    let mut st = self.delegate.ivars().state.borrow_mut();
                    Self::collect_dirty_visible_cells(&mut st, post_vis)
                };
                let n_rows = self.outline.numberOfRows();
                let n_cols = self.outline.numberOfColumns();
                let mut invalidated = 0u64;
                for (r, cols_opt) in dirty_rows {
                    if r >= 0 && r < n_rows && batch_insert_idxs.binary_search(&(r as usize)).is_err() {
                        match cols_opt {
                            Some(cols) => {
                                for c in cols {
                                    if c >= 0 && c < n_cols {
                                        let rect = self.outline.frameOfCellAtColumn_row(c, r);
                                        self.outline.setNeedsDisplayInRect(rect);
                                    }
                                }
                            }
                            None => {
                                let rect = self.outline.rectOfRow(r);
                                self.outline.setNeedsDisplayInRect(rect);
                            }
                        }
                        invalidated += 1;
                    }
                }
                self.delegate.ivars().state.borrow_mut().invalidated_row_count += invalidated;
            }
            ApplyPlan::FullReload {
                is_hier,
                new_flat_keys,
                expanded_keys,
                selected,
            } => {
                let expanded_items = if is_hier {
                    self.ensure_items_unlocked(mtm, &expanded_keys)
                } else {
                    Vec::new()
                };

                {
                    let mut st = self.delegate.ivars().state.borrow_mut();
                    st.presentation_is_hier = is_hier;
                    st.presentation_roots = new_flat_keys;
                    st.full_reload_count += 1;
                    st.last_exact_cell_hashes.clear();
                }

                let _guard = ReloadGuard::enter(&self.delegate.ivars().in_reload_depth);
                NSAnimationContext::beginGrouping();
                let ctx = NSAnimationContext::currentContext();
                ctx.setDuration(0.0);
                ctx.setAllowsImplicitAnimation(false);

                self.outline.reloadData();

                if is_hier {
                    for item in &expanded_items {
                        unsafe { self.outline.expandItem(Some(item)) };
                    }
                }

                self.reconcile_selection(&selected);
                NSAnimationContext::endGrouping();

                // Seed exact visible cell hashes after full reload so subsequent quiet ticks repaint 0 cells!
                let post_vis = self.outline.rowsInRect(self.outline.visibleRect());
                let mut st = self.delegate.ivars().state.borrow_mut();
                let _ = Self::collect_dirty_visible_cells(&mut st, post_vis);
            }
        }
    }

    pub fn capture_selected_targets(&self) -> Vec<ActionTarget> {
        let rows = self.capture_selected_rows();
        rows.iter().map(ActionTarget::capture_from_row).collect()
    }

    pub fn current_policy_hint(&self) -> TablePolicyHint {
        let st = self.delegate.ivars().state.borrow();
        TablePolicyHint {
            mode: st.filter_mode,
            sort_col: st.sort_col,
            sort_asc: st.sort_asc,
            search_query: st.search_query.clone(),
        }
    }

    /// Formats all currently selected rows across visible columns as clean TSV for `Cmd+C`.
    pub fn copy_selected_tsv(&self) -> Option<String> {
        let keys = read_selected_keys_from_outline(&self.outline);
        if keys.is_empty() {
            return None;
        }
        let st = self.delegate.ivars().state.borrow();
        let mut out = String::with_capacity(keys.len() * 96);
        for (i, col) in st.columns.iter().enumerate() {
            if i > 0 {
                out.push('\t');
            }
            out.push_str(col.title());
        }
        out.push('\n');
        for key in keys {
            for (i, &col) in st.columns.iter().enumerate() {
                if i > 0 {
                    out.push('\t');
                }
                out.push_str(&st.format_cell_for(key, col));
            }
            out.push('\n');
        }
        Some(out)
    }

    pub fn capture_selected_rows(&self) -> Vec<ProcessRow> {
        let keys = read_selected_keys_from_outline(&self.outline);
        let st = self.delegate.ivars().state.borrow();
        keys.into_iter()
            .filter_map(|k| st.row_ref(k).cloned())
            .collect()
    }

    pub fn take_menu_targets(&self) -> Vec<ActionTarget> {
        self.delegate.ivars().state.borrow().menu_targets.clone()
    }

    pub fn row_for_key(&self, key: ProcKey) -> Option<ProcessRow> {
        self.delegate.ivars().state.borrow().row_ref(key).cloned()
    }

    pub fn row_for_pid(&self, pid: i32) -> Option<ProcessRow> {
        let st = self.delegate.ivars().state.borrow();
        if let Some(ref ps) = st.live_procs {
            if let Some(r) = ps.rows.iter().find(|r| r.pid == pid) {
                return Some(r.clone());
            }
        }
        if let Some(ref ps) = st.frozen_procs {
            if let Some(r) = ps.rows.iter().find(|r| r.pid == pid) {
                return Some(r.clone());
            }
        }
        None
    }

    pub fn icon_for_row(&self, row: &ProcessRow) -> Option<Retained<NSImage>> {
        let bp = app_bundle_path(row.exe_path.as_deref())?;
        if let Some(img) = self.delegate.ivars().state.borrow().icon_cache.get(bp) {
            return Some(img.clone());
        }
        let img = load_16pt_bundle_icon_unlocked(bp);
        self.delegate
            .ivars()
            .state
            .borrow_mut()
            .cache_icon(bp.to_string(), img.clone());
        Some(img)
    }

    pub fn clicked_row_target(&self) -> Option<ProcessRow> {
        let clicked = self.outline.clickedRow();
        if clicked < 0 {
            return None;
        }
        let item = self.outline.itemAtRow(clicked)?;
        let pi = item.downcast_ref::<ProcessItem>()?;
        self.row_for_key(pi.key())
    }

    /// Reads the actual native `NSOutlineView` item sequence (`itemAtRow:`) for verification.
    pub fn outline_visible_keys(&self) -> Vec<ProcKey> {
        let n = self.outline.numberOfRows().max(0);
        let mut out = Vec::with_capacity(n as usize);
        for r in 0..n {
            if let Some(item) = self.outline.itemAtRow(r) {
                if let Some(pi) = item.downcast_ref::<ProcessItem>() {
                    out.push(pi.key());
                }
            }
        }
        out
    }
}

#[inline]
fn hash_single_cell_exact(
    st: &TableState,
    key: ProcKey,
    row: &ProcessRow,
    col: ColumnId,
    deltas: bool,
) -> u64 {
    let mut h = DefaultHasher::new();
    if !deltas {
        match col {
            ColumnId::ProcessName => {
                row.name.as_ref().hash(&mut h);
                return h.finish();
            }
            ColumnId::User => {
                row.user.as_ref().hash(&mut h);
                return h.finish();
            }
            ColumnId::Kind => {
                (row.kind as u8).hash(&mut h);
                return h.finish();
            }
            ColumnId::Pid => {
                row.pid.hash(&mut h);
                return h.finish();
            }
            ColumnId::Ppid => {
                row.ppid.hash(&mut h);
                return h.finish();
            }
            ColumnId::Threads => {
                row.threads.hash(&mut h);
                return h.finish();
            }
            ColumnId::OpenFiles => {
                row.open_files.hash(&mut h);
                return h.finish();
            }
            ColumnId::PreventingSleep => {
                row.preventing_sleep.hash(&mut h);
                return h.finish();
            }
            ColumnId::AppNap => {
                row.app_nap.hash(&mut h);
                return h.finish();
            }
            ColumnId::CpuPct
            | ColumnId::GpuPct
            | ColumnId::PcoreCpuPct
            | ColumnId::EcoreCpuPct
            | ColumnId::RunnableWait => {
                let v = match col {
                    ColumnId::CpuPct => row.cpu_pct,
                    ColumnId::GpuPct => row.gpu_pct,
                    ColumnId::PcoreCpuPct => row.pcore_cpu_pct,
                    ColumnId::EcoreCpuPct => row.ecore_cpu_pct,
                    ColumnId::RunnableWait => row.runnable_wait_pct,
                    _ => None,
                };
                let q: i64 = match v {
                    Some(f) if f.is_finite() => (f.max(0.0) * 10.0).round() as i64,
                    _ => -1,
                };
                q.hash(&mut h);
                return h.finish();
            }
            ColumnId::QosTier => {
                row.qos_tier.hash(&mut h);
                return h.finish();
            }
            ColumnId::PcoreEnergyMw => {
                let q: i64 = match row.pcore_energy_mw {
                    Some(f) if f.is_finite() => f.round() as i64,
                    _ => -1,
                };
                q.hash(&mut h);
                return h.finish();
            }
            ColumnId::LogicalWrites => {
                row.logical_writes.hash(&mut h);
                return h.finish();
            }
            ColumnId::Ipc => {
                let q: i64 = match row.ipc {
                    Some(f) if f.is_finite() => (f.max(0.0) * 100.0).round() as i64,
                    _ => -1,
                };
                q.hash(&mut h);
                return h.finish();
            }
            ColumnId::IdleWakeUps => {
                let q: i64 = match row.idle_wakeups_per_sec {
                    Some(f) if f.is_finite() => (f.max(0.0) * 10.0).round() as i64,
                    _ => -1,
                };
                q.hash(&mut h);
                return h.finish();
            }
            ColumnId::CpuTime | ColumnId::GpuTime => {
                let raw = if col == ColumnId::CpuTime {
                    row.cpu_time_ns
                } else {
                    row.gpu_time_ns
                };
                raw.map(|ns| ns / 10_000_000).hash(&mut h);
                return h.finish();
            }
            _ => {}
        }
    }
    st.format_cell_for(key, col).hash(&mut h);
    h.finish()
}

/// Computes `(row_meta_hash, per_column_hashes)` so unchanged columns are NEVER repainted!
fn hash_visible_cells_exact(st: &TableState, key: ProcKey, cols: &[ColumnId]) -> (u64, Vec<u64>) {
    let mut mh = DefaultHasher::new();
    st.effective_lifecycle(key).hash(&mut mh);
    let Some(row) = st.row_ref(key) else {
        0u8.hash(&mut mh);
        return (mh.finish(), Vec::new());
    };
    row.is_privileged_restricted.hash(&mut mh);
    row.exe_path.as_deref().hash(&mut mh);
    let deltas = st.show_deltas;
    let mut ch = Vec::with_capacity(cols.len());
    for &col in cols {
        ch.push(hash_single_cell_exact(st, key, row, col, deltas));
    }
    (mh.finish(), ch)
}

/// Exact presentation fingerprint for a single visible row (every formatted column string,
/// effective lifecycle, restricted-dim flag, and icon path).
pub fn hash_visible_row_exact(st: &TableState, key: ProcKey, cols: &[ColumnId]) -> u64 {
    let (meta, ch) = hash_visible_cells_exact(st, key, cols);
    let mut h = DefaultHasher::new();
    meta.hash(&mut h);
    ch.hash(&mut h);
    h.finish()
}

/// Lockstep 3-phase flat diff operations transforming `old_keys` into `new_keys`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FlatDiffOps {
    /// Sorted ascending indices to remove from `old_keys`.
    pub remove_idxs: Vec<usize>,
    /// Sequential `(src, dst)` moves applied to the post-removal survivor sequence.
    pub moves: Vec<(usize, usize)>,
    /// Sorted ascending final indices in `new_keys` to insert into the moved survivor sequence.
    pub insert_idxs: Vec<usize>,
}

/// Computes a provably minimal 3-phase incremental diff (`removals`, LIS-minimal `moves`,
/// `insertions`) transforming unique `old_keys` into unique `new_keys`.
///
/// Using the Longest Increasing Subsequence (LIS) of the surviving keys guarantees that
/// moving a single process from rank `0` down into the `0.0%` band (e.g. `0 -> 200`) emits
/// **1** move instead of `200`, keeping live `% CPU` ticks strictly off `reloadData()`.
/// Returns `None` if total edits exceed `max_ops`.
pub fn compute_incremental_flat_diff(
    old_keys: &[ProcKey],
    new_keys: &[ProcKey],
    max_ops: usize,
) -> Option<FlatDiffOps> {
    let old_set: HashSet<ProcKey> = old_keys.iter().copied().collect();
    let new_set: HashSet<ProcKey> = new_keys.iter().copied().collect();
    if old_set.len() != old_keys.len() || new_set.len() != new_keys.len() {
        return None;
    }

    let mut remove_idxs = Vec::new();
    let mut cur = Vec::with_capacity(old_keys.len());
    for (i, &k) in old_keys.iter().enumerate() {
        if new_set.contains(&k) {
            cur.push(k);
        } else {
            remove_idxs.push(i);
        }
    }

    let mut insert_idxs = Vec::new();
    let mut target_surv = Vec::with_capacity(cur.len());
    for (i, &k) in new_keys.iter().enumerate() {
        if old_set.contains(&k) {
            target_surv.push(k);
        } else {
            insert_idxs.push(i);
        }
    }

    let base_ops = remove_idxs.len() + insert_idxs.len();
    if base_ops > max_ops {
        return None;
    }

    let m = cur.len();
    let mut moves = Vec::new();
    if m > 1 && cur != target_surv {
        let mut target_pos: HashMap<ProcKey, usize> = HashMap::with_capacity(m);
        for (i, &k) in target_surv.iter().enumerate() {
            target_pos.insert(k, i);
        }

        // O(m log m) patience-sorting LIS on `seq[i] = target_pos[cur[i]]`.
        let mut tails: Vec<usize> = Vec::with_capacity(m);
        let mut prev_in_lis: Vec<Option<usize>> = vec![None; m];
        let mut seq: Vec<usize> = Vec::with_capacity(m);
        for (i, &k) in cur.iter().enumerate() {
            let v = target_pos[&k];
            seq.push(v);
            let pos = tails.partition_point(|&ti| seq[ti] < v);
            if pos > 0 {
                prev_in_lis[i] = Some(tails[pos - 1]);
            }
            if pos == tails.len() {
                tails.push(i);
            } else {
                tails[pos] = i;
            }
        }

        let min_moves = m - tails.len();
        if base_ops + min_moves > max_ops {
            return None;
        }

        // Elements in the LIS are already in strictly ascending target order.
        let mut in_place: Vec<bool> = vec![false; m];
        let mut cur_idx = tails.last().copied();
        while let Some(ci) = cur_idx {
            in_place[seq[ci]] = true;
            cur_idx = prev_in_lis[ci];
        }

        // Move each non-LIS element into its exact position relative to placed elements.
        moves.reserve(min_moves);
        for (target_idx, &want) in target_surv.iter().enumerate() {
            if in_place[target_idx] {
                continue;
            }
            let src = cur.iter().position(|&k| k == want)?;
            cur.remove(src);
            let dst = if target_idx == 0 {
                0
            } else {
                let prev_key = target_surv[target_idx - 1];
                cur.iter().position(|&k| k == prev_key)? + 1
            };
            cur.insert(dst, want);
            in_place[target_idx] = true;
            if src != dst {
                moves.push((src, dst));
            }
        }
    }

    Some(FlatDiffOps {
        remove_idxs,
        moves,
        insert_idxs,
    })
}

/// Pure demand-driven `SampleMask` computation from table state and visible UI surfaces.
///
/// When `main_visible` is `false` (main window hidden or occluded), per-process enumeration
/// and main-window tab collectors are gated off unless an Inspector window or the Apple Silicon
/// HUD (which displays Top Processes) is visible. Hidden menu-bar and Dock-only modes only
/// sample host-level counters.
#[allow(clippy::too_many_arguments)]
pub fn compute_sample_mask_pure(
    tab: TabKind,
    filter: FilterMode,
    cols: &[ColumnId],
    main_visible: bool,
    has_inspector: bool,
    gpu_history_open: bool,
    apple_silicon_hud_open: bool,
    dock_needs_disk: bool,
    dock_needs_net: bool,
    menubar_needs_soc: bool,
) -> SampleMask {
    let need_processes = main_visible || has_inspector || apple_silicon_hud_open;
    let need_per_proc_gpu = has_inspector
        || (main_visible
            && (filter == FilterMode::GpuProcesses
                || cols.contains(&ColumnId::GpuPct)
                || cols.contains(&ColumnId::GpuTime)));
    let need_sys_gpu = gpu_history_open || apple_silicon_hud_open;
    let need_assertions = has_inspector
        || (main_visible
            && (tab == TabKind::Energy || cols.contains(&ColumnId::PreventingSleep)));
    let need_power = (main_visible && tab == TabKind::Energy)
        || menubar_needs_soc
        || apple_silicon_hud_open;
    let need_taskall = has_inspector
        || (main_visible
            && (tab == TabKind::Cpu
                || tab == TabKind::Memory
                || cols.contains(&ColumnId::Threads)
                || cols.contains(&ColumnId::OpenFiles)
                || cols.contains(&ColumnId::Faults)
                || cols.contains(&ColumnId::ContextSwitches)));
    let need_disk = (main_visible && tab == TabKind::Disk) || dock_needs_disk;
    let need_network = (main_visible && tab == TabKind::Network) || dock_needs_net;

    SampleMask {
        need_processes,
        need_per_proc_gpu,
        need_sys_gpu,
        need_assertions,
        need_power,
        need_taskall,
        need_disk,
        need_network,
    }
}

#[cfg(test)]
mod tests {
    use super::compute_sample_mask_pure;
    use crate::model::{ColumnId, TabKind};
    use crate::ui::table_policy::FilterMode;

    #[test]
    fn hidden_menubar_only_gates_off_process_enumeration() {
        let cols = [
            ColumnId::ProcessName,
            ColumnId::CpuPct,
            ColumnId::GpuPct,
            ColumnId::Threads,
            ColumnId::PreventingSleep,
        ];
        let mask = compute_sample_mask_pure(
            TabKind::Energy,
            FilterMode::GpuProcesses,
            &cols,
            false, // main_visible
            false, // has_inspector
            false, // gpu_history_open
            false, // apple_silicon_hud_open
            false, // dock_needs_disk
            false, // dock_needs_net
            true,  // menubar_needs_soc
        );
        assert!(!mask.need_processes);
        assert!(!mask.need_per_proc_gpu);
        assert!(!mask.need_sys_gpu);
        assert!(!mask.need_assertions);
        assert!(!mask.need_taskall);
        assert!(!mask.need_disk);
        assert!(!mask.need_network);
        assert!(mask.need_power);
    }

    #[test]
    fn hidden_dock_only_samples_only_required_host_metrics() {
        let cols = [ColumnId::ProcessName, ColumnId::CpuPct, ColumnId::Threads];

        // Dock CPU Usage / CPU History: host CPU only, zero processes/disk/net/power
        let cpu_dock = compute_sample_mask_pure(
            TabKind::Cpu,
            FilterMode::AllProcesses,
            &cols,
            false,
            false,
            false,
            false,
            false,
            false,
            false,
        );
        assert!(!cpu_dock.need_processes);
        assert!(!cpu_dock.need_taskall);
        assert!(!cpu_dock.need_disk);
        assert!(!cpu_dock.need_network);
        assert!(!cpu_dock.need_power);

        // Dock Disk Activity: host disk only, zero processes
        let disk_dock = compute_sample_mask_pure(
            TabKind::Cpu,
            FilterMode::AllProcesses,
            &cols,
            false,
            false,
            false,
            false,
            true,
            false,
            false,
        );
        assert!(!disk_dock.need_processes);
        assert!(disk_dock.need_disk);
        assert!(!disk_dock.need_network);

        // Dock Network Usage: host network only, zero processes
        let net_dock = compute_sample_mask_pure(
            TabKind::Cpu,
            FilterMode::AllProcesses,
            &cols,
            false,
            false,
            false,
            false,
            false,
            true,
            false,
        );
        assert!(!net_dock.need_processes);
        assert!(!net_dock.need_disk);
        assert!(net_dock.need_network);
    }

    #[test]
    fn main_window_or_inspector_or_hud_enables_processes() {
        let cols = [ColumnId::ProcessName, ColumnId::CpuPct, ColumnId::GpuPct];

        // Main window visible on CPU tab
        let main_vis = compute_sample_mask_pure(
            TabKind::Cpu,
            FilterMode::AllProcesses,
            &cols,
            true,
            false,
            false,
            false,
            false,
            false,
            false,
        );
        assert!(main_vis.need_processes);
        assert!(main_vis.need_taskall);
        assert!(main_vis.need_per_proc_gpu);

        // Main window hidden, Inspector open
        let inspector = compute_sample_mask_pure(
            TabKind::Disk,
            FilterMode::AllProcesses,
            &[],
            false,
            true,
            false,
            false,
            false,
            false,
            false,
        );
        assert!(inspector.need_processes);
        assert!(inspector.need_per_proc_gpu);
        assert!(inspector.need_assertions);
        assert!(inspector.need_taskall);
        assert!(!inspector.need_disk);

        // Main window hidden, Apple Silicon HUD open (shows top processes + GPU + SoC power)
        let hud = compute_sample_mask_pure(
            TabKind::Cpu,
            FilterMode::AllProcesses,
            &[],
            false,
            false,
            false,
            true,
            false,
            false,
            false,
        );
        assert!(hud.need_processes);
        assert!(hud.need_sys_gpu);
        assert!(hud.need_power);
    }
}

