//! Main AppKit application controller:
//! - Overlapped Line-1 Pre-Warm Sampler -> Frame 1 already shows live % CPU & all dimensions!
//! - Event-driven NSWorkspace launch/terminate notifications (0% steady polling)
//! - Occlusion / Hide / Miniaturize 0.00% idle sleep
//! - Demand-driven SampleMask synced to active tab/columns/monitors/inspectors
//! - 100% macOS 27.0 Oracle Menu Bar (`Activity Monitor | File | Edit | View | Window | Help`),
//!   live `menuNeedsUpdate:` checkmarks, `View -> Columns`, full `Actions (•••)` popup,
//!   right-click Dock Icon menu (`applicationDockMenu:`), and Search Recent Searches popup!

use crate::model::{ColumnId, DockIconMode, SystemSnapshot, TabKind, UpdateInterval};
use crate::sampler::{MainCallbackGate, SamplerHandle};
use crate::sys::inspector::{is_xctrace_available, DiagnosticKind, InstrumentsTemplate};
use crate::tcb::view_state::FreezeToken;
use crate::ui::actions::{
    capture_memgraph_for_target, confirm_and_quit_targets, copy_string_to_pasteboard,
    open_codesign_viewer, open_footprint_viewer, open_heap_viewer, open_launchctl_viewer,
    open_listening_ports_viewer, open_network_quality_viewer, open_power_assertions_viewer,
    open_recent_logs_viewer, open_sample_viewer, prompt_and_send_signal,
    record_instruments_for_target, relaunch_elevated, reveal_in_finder, run_diagnostics_dialog,
    show_about_panel, ActionTarget, SampleViewerWindow,
};
use crate::ui::bottom_panel::BottomPanel;
use crate::ui::inspector_window::InspectorWindow;
use crate::ui::menubar::MenuBarMeter;
use crate::ui::monitors::AuxiliaryMonitors;
use crate::ui::prefs::Prefs;
use crate::ui::process_table::ProcessTable;
use crate::ui::table_policy::FilterMode;
use crate::ui::updater::SparkleUpdater;
use objc2::rc::{autoreleasepool, Retained};
use objc2::runtime::{AnyObject, ProtocolObject};
use objc2::{define_class, msg_send, sel, DeclaredClass, MainThreadOnly};
use objc2_app_kit::{
    NSAnimationContext, NSApplication, NSApplicationActivationPolicy, NSApplicationDelegate,
    NSAutoresizingMaskOptions, NSBackingStoreType, NSBezelStyle, NSButton, NSColor, NSColorSpace,
    NSControlTextEditingDelegate, NSEventModifierFlags, NSImage, NSMenu, NSMenuDelegate,
    NSMenuItem, NSMenuToolbarItem, NSPopUpButton, NSSearchField, NSSearchFieldDelegate,
    NSSearchToolbarItem, NSSegmentStyle, NSSegmentedControl, NSTextFieldDelegate,
    NSTitlebarSeparatorStyle, NSToolbar, NSToolbarDelegate, NSToolbarItem, NSView, NSWindow,
    NSWindowDelegate, NSWindowOcclusionState, NSWindowStyleMask, NSWindowToolbarStyle, NSWorkspace,
    NSWorkspaceDidLaunchApplicationNotification, NSWorkspaceDidTerminateApplicationNotification,
    NSScrollViewDidEndLiveScrollNotification, NSScrollViewWillStartLiveScrollNotification,
};
use objc2_core_foundation::{CGPoint, CGRect, CGSize};
use objc2_foundation::{
    MainThreadMarker, NSArray, NSNotification, NSNotificationCenter, NSObject, NSObjectProtocol,
    NSProcessInfo, NSProcessInfoPowerStateDidChangeNotification,
    NSProcessInfoThermalState, NSProcessInfoThermalStateDidChangeNotification, NSRunLoop,
    NSRunLoopCommonModes, NSString,
};
use std::cell::RefCell;
use std::collections::{HashMap, HashSet};
use std::ffi::c_void;
use std::rc::Rc;
use std::sync::{Arc, Mutex};
use std::time::Instant;

#[repr(C)]
#[derive(Copy, Clone)]
struct CAFrameRateRange {
    minimum: f32,
    maximum: f32,
    preferred: f32,
}

unsafe impl objc2::encode::Encode for CAFrameRateRange {
    const ENCODING: objc2::encode::Encoding = objc2::encode::Encoding::Struct(
        "CAFrameRateRange",
        &[f32::ENCODING, f32::ENCODING, f32::ENCODING],
    );
}

const TB_STOP: &str = "ActivityStop";
const TB_INSPECT: &str = "ActivityInspect";
const TB_ACTIONS: &str = "ActivityActions";
const TB_TABS: &str = "ActivityTabs";
const TB_SEARCH: &str = "ActivitySearch";

const MENU_TAG_VIEW: isize = 1001;
const MENU_TAG_COLUMNS: isize = 1002;
const MENU_TAG_FREQ: isize = 1003;
const MENU_TAG_DOCK: isize = 1004;
const MENU_TAG_WINDOW: isize = 1005;

pub struct StartupConfig {
    pub tab: TabKind,
    pub interval: UpdateInterval,
    pub prewarmed_sampler: Option<SamplerHandle>,
    pub always_sample: bool,
}

struct ControllerState {
    window: Option<Retained<NSWindow>>,
    table: Option<Rc<ProcessTable>>,
    bottom: Option<Rc<BottomPanel>>,
    tab_control: Option<Retained<NSSegmentedControl>>,
    search_field: Option<Retained<NSSearchField>>,
    search_item: Option<Retained<NSSearchToolbarItem>>,
    actions_menu: Option<Retained<NSMenu>>,
    columns_submenu: Option<Retained<NSMenu>>,
    sampler: Option<SamplerHandle>,
    callback_gate: Option<Arc<MainCallbackGate>>,
    latest_snap: Option<Arc<SystemSnapshot>>,
    snap_count: u64,
    next_inspector_tag: isize,
    active_tab: TabKind,
    filter_mode: FilterMode,
    interval: UpdateInterval,
    dock_mode: DockIconMode,
    paused: bool,
    pause_freeze_token: Option<FreezeToken>,
    keep_cpu_on_top: bool,
    smooth_graphs: bool,
    menubar_meter_enabled: bool,
    hold_exited_spikes: bool,
    last_subtitle: String,
    display_link: Option<Retained<AnyObject>>,
    last_snap_time: Instant,
    in_live_scroll: bool,
    deferred_scroll_snap: Option<Arc<SystemSnapshot>>,
    app_active: bool,
    app_hidden: bool,
    main_occluded: bool,
    low_power_mode: bool,
    last_monitor_visibility: (bool, bool, bool),
    always_sample: bool,
    headless_fuzz: bool,
}

/// Pure predicate controlling whether the 15–120 Hz `CADisplayLink` should run.
/// Active ONLY when smooth graphs are enabled (outside headless fuzz), the app is
/// focused (`app_active`), unpaused, not hidden, the main window is not occluded,
/// and macOS Low Power Mode is off.
pub fn should_run_display_link(
    smooth_graphs: bool,
    headless_fuzz: bool,
    app_active: bool,
    paused: bool,
    app_hidden: bool,
    main_occluded: bool,
    low_power_mode: bool,
) -> bool {
    smooth_graphs
        && !headless_fuzz
        && app_active
        && !paused
        && !app_hidden
        && !main_occluded
        && !low_power_mode
}

/// Invalidates and clears the registered main-queue notification gates in place,
/// ensuring any already-enqueued GCD blocks referencing them become no-ops on teardown.
fn invalidate_notification_gates(
    thermal_gate: &Mutex<Option<Arc<MainCallbackGate>>>,
    workspace_gate: &Mutex<Option<Arc<MainCallbackGate>>>,
) {
    if let Ok(mut tg) = thermal_gate.lock()
        && let Some(gate) = tg.take()
    {
        gate.invalidate();
    }
    if let Ok(mut wg) = workspace_gate.lock()
        && let Some(gate) = wg.take()
    {
        gate.invalidate();
    }
}

pub struct AppControllerIvars {
    state: RefCell<ControllerState>,
    monitors: RefCell<Option<AuxiliaryMonitors>>,
    menubar: RefCell<MenuBarMeter>,
    updater: RefCell<Option<SparkleUpdater>>,
    inspectors: RefCell<HashMap<isize, Rc<RefCell<InspectorWindow>>>>,
    sample_windows: RefCell<Vec<Rc<SampleViewerWindow>>>,
    /// Thread-safe main-queue trampolines for system notifications (`NSProcessInfo` thermal/power
    /// and `NSWorkspace` launch/terminate), ensuring zero `RefCell` or AppKit access off main.
    thermal_gate: Mutex<Option<Arc<MainCallbackGate>>>,
    workspace_gate: Mutex<Option<Arc<MainCallbackGate>>>,
}

define_class!(
    #[unsafe(super(NSObject))]
    #[thread_kind = MainThreadOnly]
    #[ivars = AppControllerIvars]
    pub struct AppController;

    unsafe impl NSObjectProtocol for AppController {}

    unsafe impl NSApplicationDelegate for AppController {
        #[unsafe(method(applicationWillFinishLaunching:))]
        fn will_finish_launching(&self, _note: &NSNotification) {
            let mtm = MainThreadMarker::from(self);
            self.setup_ui(mtm);
        }

        #[unsafe(method(applicationDidFinishLaunching:))]
        fn did_finish_launching(&self, _note: &NSNotification) {
            let mtm = MainThreadMarker::from(self);
            self.finish_post_launch_setup(mtm);
        }

        #[unsafe(method(applicationShouldTerminateAfterLastWindowClosed:))]
        fn should_terminate_after_last_closed(&self, _app: &NSApplication) -> bool {
            !self.ivars().menubar.borrow().is_enabled()
        }

        #[unsafe(method(applicationShouldHandleReopen:hasVisibleWindows:))]
        fn should_handle_reopen(&self, _app: &NSApplication, has_visible_windows: bool) -> bool {
            if !has_visible_windows {
                unsafe {
                    let _: () = msg_send![self, menuShowMainWindow: std::ptr::null::<AnyObject>()];
                }
            }
            true
        }

        #[unsafe(method(applicationDidHide:))]
        fn did_hide(&self, _note: &NSNotification) {
            self.ivars().state.borrow_mut().app_hidden = true;
            self.sync_idle_and_mask();
        }

        #[unsafe(method(applicationDidUnhide:))]
        fn did_unhide(&self, _note: &NSNotification) {
            self.ivars().state.borrow_mut().app_hidden = false;
            self.sync_idle_and_mask();
        }

        #[unsafe(method(applicationDidBecomeActive:))]
        fn did_become_active(&self, _note: &NSNotification) {
            let should_refresh = {
                let mut st = self.ivars().state.borrow_mut();
                let was_inactive = !st.app_active;
                st.app_active = true;
                was_inactive && !st.paused && !st.app_hidden && !st.main_occluded
            };
            self.sync_idle_and_mask();
            if should_refresh
                && let Some(ref sampler) = self.ivars().state.borrow().sampler
            {
                sampler.refresh_now();
            }
        }

        #[unsafe(method(applicationDidResignActive:))]
        fn did_resign_active(&self, _note: &NSNotification) {
            self.ivars().state.borrow_mut().app_active = false;
            self.sync_idle_and_mask();
        }

        #[unsafe(method(applicationWillTerminate:))]
        fn will_terminate(&self, _note: &NSNotification) {
            let ws_nc = NSWorkspace::sharedWorkspace().notificationCenter();
            let def_nc = NSNotificationCenter::defaultCenter();
            unsafe {
                ws_nc.removeObserver(self);
                def_nc.removeObserver(self);
            }
            self.ivars().menubar.borrow_mut().disable();
            invalidate_notification_gates(
                &self.ivars().thermal_gate,
                &self.ivars().workspace_gate,
            );
            let (win, table, dl) = {
                let mut st = self.ivars().state.borrow_mut();
                if let Some(gate) = st.callback_gate.take() {
                    gate.invalidate();
                }
                st.sampler.take();
                st.deferred_scroll_snap = None;
                (st.window.clone(), st.table.clone(), st.display_link.take())
            };
            if let Some(link) = dl {
                unsafe {
                    let _: () = msg_send![&*link, invalidate];
                }
            }
            if let Some(t) = table {
                t.detach_delegates();
            }
            if let Some(w) = win {
                w.setDelegate(None);
            }
        }

        #[unsafe(method_id(applicationDockMenu:))]
        fn dock_menu(&self, _sender: &NSApplication) -> Option<Retained<NSMenu>> {
            Some(self.build_dock_menu(MainThreadMarker::from(self)))
        }
    }

    unsafe impl NSWindowDelegate for AppController {
        #[unsafe(method(windowDidChangeOcclusionState:))]
        fn window_did_change_occlusion(&self, _note: &NSNotification) {
            let occluded = {
                let st = self.ivars().state.borrow();
                st.window
                    .as_ref()
                    .map(|w| !w.occlusionState().contains(NSWindowOcclusionState::Visible))
                    .unwrap_or(false)
            };
            self.ivars().state.borrow_mut().main_occluded = occluded;
            self.sync_idle_and_mask();
        }

        #[unsafe(method(windowDidMiniaturize:))]
        fn window_did_miniaturize(&self, _note: &NSNotification) {
            self.ivars().state.borrow_mut().main_occluded = true;
            self.sync_idle_and_mask();
        }

        #[unsafe(method(windowDidDeminiaturize:))]
        fn window_did_deminiaturize(&self, _note: &NSNotification) {
            self.ivars().state.borrow_mut().main_occluded = false;
            self.sync_idle_and_mask();
        }
    }

    unsafe impl NSMenuDelegate for AppController {
        #[unsafe(method(menuNeedsUpdate:))]
        fn menu_needs_update(&self, menu: &NSMenu) {
            let mtm = MainThreadMarker::from(self);
            self.sync_dynamic_menu(mtm, menu);
        }
    }

    unsafe impl NSToolbarDelegate for AppController {
        #[unsafe(method_id(toolbarDefaultItemIdentifiers:))]
        fn toolbar_default_ids(&self, _tb: &NSToolbar) -> Retained<NSArray<NSString>> {
            self.toolbar_ids_impl()
        }

        #[unsafe(method_id(toolbarAllowedItemIdentifiers:))]
        fn toolbar_allowed_ids(&self, _tb: &NSToolbar) -> Retained<NSArray<NSString>> {
            self.toolbar_ids_impl()
        }

        #[unsafe(method_id(toolbar:itemForItemIdentifier:willBeInsertedIntoToolbar:))]
        fn toolbar_item(
            &self,
            _tb: &NSToolbar,
            item_id: &NSString,
            _flag: bool,
        ) -> Option<Retained<NSToolbarItem>> {
            self.toolbar_item_impl(item_id)
        }
    }

    unsafe impl NSControlTextEditingDelegate for AppController {
        #[unsafe(method(controlTextDidChange:))]
        fn search_text_changed(&self, _note: &NSNotification) {
            let mtm = MainThreadMarker::from(self);
            let q = {
                let st = self.ivars().state.borrow();
                st.search_field
                    .as_ref()
                    .map(|sf| sf.stringValue().to_string())
                    .unwrap_or_default()
            };
            {
                let st = self.ivars().state.borrow();
                if let Some(ref t) = st.table {
                    t.set_search_query(&q);
                }
            }
            self.reapply_snapshot_now(mtm);
        }
    }

    unsafe impl NSTextFieldDelegate for AppController {}
    unsafe impl NSSearchFieldDelegate for AppController {}

    // --- Objective-C Target/Action Handlers ---
    impl AppController {
        #[unsafe(method(workspaceAppsChanged:))]
        fn on_workspace_apps_changed(&self, _note: &NSNotification) {
            let gate_opt = self
                .ivars()
                .workspace_gate
                .lock()
                .ok()
                .and_then(|g| g.clone());
            if let Some(gate) = gate_opt {
                gate.enqueue_on_main_queue();
            }
        }

        #[unsafe(method(tabChanged:))]
        fn action_tab_changed(&self, sender: &NSSegmentedControl) {
            let idx = sender.selectedSegment().max(0) as usize;
            let mtm = MainThreadMarker::from(self);
            self.switch_tab(mtm, TabKind::from_index(idx));
        }

        #[unsafe(method(selectTabFromMenu:))]
        fn action_select_tab_menu(&self, sender: &NSMenuItem) {
            let mtm = MainThreadMarker::from(self);
            let tag = sender.tag();
            let idx = if (4000..=4004).contains(&tag) {
                (tag - 4000) as usize
            } else {
                tag.max(0) as usize
            };
            self.switch_tab(mtm, TabKind::from_index(idx));
        }

        #[unsafe(method(nextTab:))]
        fn action_next_tab(&self, _sender: Option<&AnyObject>) {
            let mtm = MainThreadMarker::from(self);
            let cur = self.ivars().state.borrow().active_tab as usize;
            self.switch_tab(mtm, TabKind::from_index((cur + 1) % 5));
        }

        #[unsafe(method(prevTab:))]
        fn action_prev_tab(&self, _sender: Option<&AnyObject>) {
            let mtm = MainThreadMarker::from(self);
            let cur = self.ivars().state.borrow().active_tab as usize;
            self.switch_tab(mtm, TabKind::from_index((cur + 4) % 5));
        }

        #[unsafe(method(focusSearch:))]
        fn action_focus_search(&self, _sender: Option<&AnyObject>) {
            let (win, sf, sitem) = {
                let st = self.ivars().state.borrow();
                (
                    st.window.clone(),
                    st.search_field.clone(),
                    st.search_item.clone(),
                )
            };
            if let Some(item) = sitem {
                item.beginSearchInteraction();
            }
            if let (Some(w), Some(s)) = (win, sf) {
                w.makeFirstResponder(Some(&s));
            }
        }

        #[unsafe(method(reapplyCurrentSnapshot:))]
        fn action_reapply(&self, _sender: Option<&AnyObject>) {
            let mtm = MainThreadMarker::from(self);
            self.reapply_snapshot_now(mtm);
        }

        #[unsafe(method(diskGraphPopupChanged:))]
        fn action_disk_popup(&self, sender: &NSPopUpButton) {
            let show_data = sender.indexOfSelectedItem() == 1;
            let bottom = self.ivars().state.borrow().bottom.clone();
            if let Some(b) = bottom {
                b.set_disk_show_data(show_data);
            }
        }

        #[unsafe(method(netGraphPopupChanged:))]
        fn action_net_popup(&self, sender: &NSPopUpButton) {
            let show_data = sender.indexOfSelectedItem() == 1;
            let bottom = self.ivars().state.borrow().bottom.clone();
            if let Some(b) = bottom {
                b.set_net_show_data(show_data);
            }
        }

        #[unsafe(method(toolbarStop:))]
        fn action_toolbar_stop(&self, _sender: Option<&AnyObject>) {
            let mtm = MainThreadMarker::from(self);
            let (targets, freeze_tok) = self.capture_selected_and_freeze();
            confirm_and_quit_targets(mtm, &targets);
            self.unfreeze_opt(freeze_tok);
        }

        #[unsafe(method(toolbarInspect:))]
        fn action_toolbar_inspect(&self, _sender: Option<&AnyObject>) {
            let mtm = MainThreadMarker::from(self);
            let rows = {
                let st = self.ivars().state.borrow();
                st.table
                    .as_ref()
                    .map(|t| t.capture_selected_rows())
                    .unwrap_or_default()
            };
            for r in rows {
                self.open_inspector_for_row(mtm, &r);
            }
        }

        #[unsafe(method(toolbarActions:))]
        fn action_toolbar_actions(&self, sender: Option<&NSButton>) {
            let (menu, headless) = {
                let st = self.ivars().state.borrow();
                (st.actions_menu.clone(), st.headless_fuzz)
            };
            if let (Some(m), Some(btn)) = (menu, sender) {
                if !headless {
                    let pt = CGPoint::new(0.0, btn.bounds().size.height + 4.0);
                    m.popUpMenuPositioningItem_atLocation_inView(None, pt, Some(btn));
                }
            }
        }

        #[unsafe(method(tableDoubleClick:))]
        fn action_table_double_click(&self, _sender: Option<&AnyObject>) {
            let mtm = MainThreadMarker::from(self);
            let row = {
                let st = self.ivars().state.borrow();
                st.table.as_ref().and_then(|t| t.clicked_row_target())
            };
            if let Some(r) = row {
                self.open_inspector_for_row(mtm, &r);
            }
        }

        // --- Row Context Menu Handlers (Immutable Captured `menu_targets`) ---
        #[unsafe(method(contextInspect:))]
        fn action_ctx_inspect(&self, _sender: Option<&AnyObject>) {
            let mtm = MainThreadMarker::from(self);
            let rows: Vec<_> = {
                let st = self.ivars().state.borrow();
                let Some(ref t) = st.table else { return };
                t.take_menu_targets()
                    .into_iter()
                    .filter_map(|tgt| t.row_for_key(tgt.key))
                    .collect()
            };
            for r in rows {
                self.open_inspector_for_row(mtm, &r);
            }
        }

        #[unsafe(method(contextQuit:))]
        fn action_ctx_quit(&self, _sender: Option<&AnyObject>) {
            let mtm = MainThreadMarker::from(self);
            let (targets, tok) = {
                let st = self.ivars().state.borrow();
                let Some(ref t) = st.table else { return };
                (t.take_menu_targets(), Some(t.freeze()))
            };
            confirm_and_quit_targets(mtm, &targets);
            self.unfreeze_opt(tok);
        }

        #[unsafe(method(contextSendSignal:))]
        fn action_ctx_signal(&self, _sender: Option<&AnyObject>) {
            let mtm = MainThreadMarker::from(self);
            let (targets, tok) = {
                let st = self.ivars().state.borrow();
                let Some(ref t) = st.table else { return };
                (t.take_menu_targets(), Some(t.freeze()))
            };
            prompt_and_send_signal(mtm, &targets);
            self.unfreeze_opt(tok);
        }

        #[unsafe(method(contextSample:))]
        fn action_ctx_sample(&self, _sender: Option<&AnyObject>) {
            let mtm = MainThreadMarker::from(self);
            let targets = {
                let st = self.ivars().state.borrow();
                st.table
                    .as_ref()
                    .map(|t| t.take_menu_targets())
                    .unwrap_or_default()
            };
            if let Some(t) = targets.first() {
                let w = Rc::new(open_sample_viewer(mtm, t.key, &t.name));
                self.ivars().sample_windows.borrow_mut().push(w);
            }
        }

        #[unsafe(method(contextFootprint:))]
        fn action_ctx_footprint(&self, _sender: Option<&AnyObject>) {
            let mtm = MainThreadMarker::from(self);
            let headless = self.ivars().state.borrow().headless_fuzz;
            let targets = {
                let st = self.ivars().state.borrow();
                st.table
                    .as_ref()
                    .map(|t| t.take_menu_targets())
                    .unwrap_or_default()
            };
            if let Some(t) = targets.first() {
                let w = Rc::new(open_footprint_viewer(mtm, t.key, &t.name));
                if headless {
                    w.panel.orderOut(None);
                }
                self.ivars().sample_windows.borrow_mut().push(w);
            }
        }

        #[unsafe(method(contextMemgraph:))]
        fn action_ctx_memgraph(&self, _sender: Option<&AnyObject>) {
            let mtm = MainThreadMarker::from(self);
            if self.ivars().state.borrow().headless_fuzz {
                return;
            }
            let targets = {
                let st = self.ivars().state.borrow();
                st.table
                    .as_ref()
                    .map(|t| t.take_menu_targets())
                    .unwrap_or_default()
            };
            if let Some(t) = targets.first() {
                capture_memgraph_for_target(mtm, t.key, &t.name);
            }
        }

        #[unsafe(method(contextHeap:))]
        fn action_ctx_heap(&self, _sender: Option<&AnyObject>) {
            let mtm = MainThreadMarker::from(self);
            let headless = self.ivars().state.borrow().headless_fuzz;
            let targets = {
                let st = self.ivars().state.borrow();
                st.table
                    .as_ref()
                    .map(|t| t.take_menu_targets())
                    .unwrap_or_default()
            };
            if let Some(t) = targets.first() {
                let w = Rc::new(open_heap_viewer(mtm, t.key, &t.name));
                if headless {
                    w.panel.orderOut(None);
                }
                self.ivars().sample_windows.borrow_mut().push(w);
            }
        }

        #[unsafe(method(contextRecentLogs:))]
        fn action_ctx_recent_logs(&self, _sender: Option<&AnyObject>) {
            let mtm = MainThreadMarker::from(self);
            let headless = self.ivars().state.borrow().headless_fuzz;
            let targets = {
                let st = self.ivars().state.borrow();
                st.table
                    .as_ref()
                    .map(|t| t.take_menu_targets())
                    .unwrap_or_default()
            };
            if let Some(t) = targets.first() {
                let w = Rc::new(open_recent_logs_viewer(mtm, t.key, &t.name));
                if headless {
                    w.panel.orderOut(None);
                }
                self.ivars().sample_windows.borrow_mut().push(w);
            }
        }

        #[unsafe(method(contextCodesign:))]
        fn action_ctx_codesign(&self, _sender: Option<&AnyObject>) {
            let mtm = MainThreadMarker::from(self);
            let headless = self.ivars().state.borrow().headless_fuzz;
            let targets = {
                let st = self.ivars().state.borrow();
                st.table
                    .as_ref()
                    .map(|t| t.take_menu_targets())
                    .unwrap_or_default()
            };
            if let Some(t) = targets.first() {
                if let Some(ref exe) = t.exe_path {
                    let w = Rc::new(open_codesign_viewer(mtm, exe, &t.name));
                    if headless {
                        w.panel.orderOut(None);
                    }
                    self.ivars().sample_windows.borrow_mut().push(w);
                }
            }
        }

        #[unsafe(method(contextInstruments:))]
        fn action_ctx_instruments(&self, sender: Option<&NSMenuItem>) {
            let mtm = MainThreadMarker::from(self);
            if self.ivars().state.borrow().headless_fuzz {
                return;
            }
            let template = sender
                .and_then(|mi| InstrumentsTemplate::from_tag(mi.tag()))
                .unwrap_or(InstrumentsTemplate::TimeProfiler);
            let targets = {
                let st = self.ivars().state.borrow();
                st.table
                    .as_ref()
                    .map(|t| t.take_menu_targets())
                    .unwrap_or_default()
            };
            if let Some(t) = targets.first() {
                record_instruments_for_target(mtm, t.key, &t.name, template);
            }
        }

        #[unsafe(method(contextRevealFinder:))]
        fn action_ctx_reveal(&self, _sender: Option<&AnyObject>) {
            let targets = {
                let st = self.ivars().state.borrow();
                st.table
                    .as_ref()
                    .map(|t| t.take_menu_targets())
                    .unwrap_or_default()
            };
            if let Some(t) = targets.first() {
                reveal_in_finder(t.exe_path.as_deref());
            }
        }

        #[unsafe(method(contextCopyPid:))]
        fn action_ctx_copy_pid(&self, _sender: Option<&AnyObject>) {
            let targets = {
                let st = self.ivars().state.borrow();
                st.table
                    .as_ref()
                    .map(|t| t.take_menu_targets())
                    .unwrap_or_default()
            };
            if let Some(t) = targets.first() {
                copy_string_to_pasteboard(&t.key.pid().to_string());
            }
        }

        #[unsafe(method(contextCopyPath:))]
        fn action_ctx_copy_path(&self, _sender: Option<&AnyObject>) {
            let targets = {
                let st = self.ivars().state.borrow();
                st.table
                    .as_ref()
                    .map(|t| t.take_menu_targets())
                    .unwrap_or_default()
            };
            if let Some(t) = targets.first() {
                if let Some(ref p) = t.exe_path {
                    copy_string_to_pasteboard(p);
                }
            }
        }

        // --- Menu & Diagnostics Actions ---
        #[unsafe(method(menuSendSignal:))]
        fn action_menu_signal(&self, _sender: Option<&AnyObject>) {
            let mtm = MainThreadMarker::from(self);
            let (targets, tok) = self.capture_selected_and_freeze();
            prompt_and_send_signal(mtm, &targets);
            self.unfreeze_opt(tok);
        }

        #[unsafe(method(menuSampleSelected:))]
        fn action_menu_sample(&self, _sender: Option<&AnyObject>) {
            let mtm = MainThreadMarker::from(self);
            let targets = {
                let st = self.ivars().state.borrow();
                st.table
                    .as_ref()
                    .map(|t| t.capture_selected_targets())
                    .unwrap_or_default()
            };
            if let Some(t) = targets.first() {
                let w = Rc::new(open_sample_viewer(mtm, t.key, &t.name));
                self.ivars().sample_windows.borrow_mut().push(w);
            }
        }

        #[unsafe(method(menuFootprintSelected:))]
        fn action_menu_footprint(&self, _sender: Option<&AnyObject>) {
            let mtm = MainThreadMarker::from(self);
            let headless = self.ivars().state.borrow().headless_fuzz;
            let targets = {
                let st = self.ivars().state.borrow();
                st.table
                    .as_ref()
                    .map(|t| t.capture_selected_targets())
                    .unwrap_or_default()
            };
            if let Some(t) = targets.first() {
                let w = Rc::new(open_footprint_viewer(mtm, t.key, &t.name));
                if headless {
                    w.panel.orderOut(None);
                }
                self.ivars().sample_windows.borrow_mut().push(w);
            }
        }

        #[unsafe(method(menuCaptureMemgraph:))]
        fn action_menu_memgraph(&self, _sender: Option<&AnyObject>) {
            let mtm = MainThreadMarker::from(self);
            if self.ivars().state.borrow().headless_fuzz {
                return;
            }
            let targets = {
                let st = self.ivars().state.borrow();
                st.table
                    .as_ref()
                    .map(|t| t.capture_selected_targets())
                    .unwrap_or_default()
            };
            if let Some(t) = targets.first() {
                capture_memgraph_for_target(mtm, t.key, &t.name);
            }
        }

        #[unsafe(method(menuHeapSelected:))]
        fn action_menu_heap(&self, _sender: Option<&AnyObject>) {
            let mtm = MainThreadMarker::from(self);
            let headless = self.ivars().state.borrow().headless_fuzz;
            let targets = {
                let st = self.ivars().state.borrow();
                st.table
                    .as_ref()
                    .map(|t| t.capture_selected_targets())
                    .unwrap_or_default()
            };
            if let Some(t) = targets.first() {
                let w = Rc::new(open_heap_viewer(mtm, t.key, &t.name));
                if headless {
                    w.panel.orderOut(None);
                }
                self.ivars().sample_windows.borrow_mut().push(w);
            }
        }

        #[unsafe(method(menuRecentLogsSelected:))]
        fn action_menu_recent_logs(&self, _sender: Option<&AnyObject>) {
            let mtm = MainThreadMarker::from(self);
            let headless = self.ivars().state.borrow().headless_fuzz;
            let targets = {
                let st = self.ivars().state.borrow();
                st.table
                    .as_ref()
                    .map(|t| t.capture_selected_targets())
                    .unwrap_or_default()
            };
            if let Some(t) = targets.first() {
                let w = Rc::new(open_recent_logs_viewer(mtm, t.key, &t.name));
                if headless {
                    w.panel.orderOut(None);
                }
                self.ivars().sample_windows.borrow_mut().push(w);
            }
        }

        #[unsafe(method(menuCodesignSelected:))]
        fn action_menu_codesign(&self, _sender: Option<&AnyObject>) {
            let mtm = MainThreadMarker::from(self);
            let headless = self.ivars().state.borrow().headless_fuzz;
            let targets = {
                let st = self.ivars().state.borrow();
                st.table
                    .as_ref()
                    .map(|t| t.capture_selected_targets())
                    .unwrap_or_default()
            };
            if let Some(t) = targets.first() {
                if let Some(ref exe) = t.exe_path {
                    let w = Rc::new(open_codesign_viewer(mtm, exe, &t.name));
                    if headless {
                        w.panel.orderOut(None);
                    }
                    self.ivars().sample_windows.borrow_mut().push(w);
                }
            }
        }

        #[unsafe(method(menuInstrumentsSelected:))]
        fn action_menu_instruments(&self, sender: Option<&NSMenuItem>) {
            let mtm = MainThreadMarker::from(self);
            if self.ivars().state.borrow().headless_fuzz {
                return;
            }
            let template = sender
                .and_then(|mi| InstrumentsTemplate::from_tag(mi.tag()))
                .unwrap_or(InstrumentsTemplate::TimeProfiler);
            let targets = {
                let st = self.ivars().state.borrow();
                st.table
                    .as_ref()
                    .map(|t| t.capture_selected_targets())
                    .unwrap_or_default()
            };
            if let Some(t) = targets.first() {
                record_instruments_for_target(mtm, t.key, &t.name, template);
            }
        }

        #[unsafe(method(menuListeningPorts:))]
        fn action_listening_ports(&self, _sender: Option<&AnyObject>) {
            let mtm = MainThreadMarker::from(self);
            let headless = self.ivars().state.borrow().headless_fuzz;
            let w = Rc::new(open_listening_ports_viewer(mtm));
            if headless {
                w.panel.orderOut(None);
            }
            self.ivars().sample_windows.borrow_mut().push(w);
        }

        #[unsafe(method(menuPowerAssertions:))]
        fn action_power_assertions(&self, _sender: Option<&AnyObject>) {
            let mtm = MainThreadMarker::from(self);
            let headless = self.ivars().state.borrow().headless_fuzz;
            let w = Rc::new(open_power_assertions_viewer(mtm));
            if headless {
                w.panel.orderOut(None);
            }
            self.ivars().sample_windows.borrow_mut().push(w);
        }

        #[unsafe(method(menuNetworkQuality:))]
        fn action_network_quality(&self, _sender: Option<&AnyObject>) {
            let mtm = MainThreadMarker::from(self);
            let headless = self.ivars().state.borrow().headless_fuzz;
            let w = Rc::new(open_network_quality_viewer(mtm));
            if headless {
                w.panel.orderOut(None);
            }
            self.ivars().sample_windows.borrow_mut().push(w);
        }

        #[unsafe(method(menuLaunchctlServices:))]
        fn action_launchctl_services(&self, _sender: Option<&AnyObject>) {
            let mtm = MainThreadMarker::from(self);
            let headless = self.ivars().state.borrow().headless_fuzz;
            let w = Rc::new(open_launchctl_viewer(mtm));
            if headless {
                w.panel.orderOut(None);
            }
            self.ivars().sample_windows.borrow_mut().push(w);
        }

        #[unsafe(method(menuRunSpindump:))]
        fn action_spindump(&self, _sender: Option<&AnyObject>) {
            run_diagnostics_dialog(MainThreadMarker::from(self), DiagnosticKind::Spindump);
        }

        #[unsafe(method(menuRunTailspin:))]
        fn action_tailspin(&self, _sender: Option<&AnyObject>) {
            run_diagnostics_dialog(MainThreadMarker::from(self), DiagnosticKind::Tailspin);
        }

        #[unsafe(method(menuRunSysDiag:))]
        fn action_sys_diag(&self, _sender: Option<&AnyObject>) {
            run_diagnostics_dialog(
                MainThreadMarker::from(self),
                DiagnosticKind::SystemDiagnostics,
            );
        }

        #[unsafe(method(menuRunSpotlightDiag:))]
        fn action_spotlight_diag(&self, _sender: Option<&AnyObject>) {
            run_diagnostics_dialog(
                MainThreadMarker::from(self),
                DiagnosticKind::SpotlightDiagnostics,
            );
        }

        #[unsafe(method(menuRevealSelected:))]
        fn action_menu_reveal(&self, _sender: Option<&AnyObject>) {
            let targets = {
                let st = self.ivars().state.borrow();
                st.table
                    .as_ref()
                    .map(|t| t.capture_selected_targets())
                    .unwrap_or_default()
            };
            if let Some(t) = targets.first() {
                reveal_in_finder(t.exe_path.as_deref());
            }
        }

        #[unsafe(method(menuRelaunchElevated:))]
        fn action_relaunch_elevated(&self, _sender: Option<&AnyObject>) {
            relaunch_elevated(MainThreadMarker::from(self));
        }

        #[unsafe(method(menuToggleDeltas:))]
        fn action_toggle_deltas(&self, _sender: Option<&AnyObject>) {
            let table = self.ivars().state.borrow().table.clone();
            if let Some(t) = table {
                t.toggle_show_deltas();
            }
            self.update_window_subtitle();
        }

        #[unsafe(method(menuToggleSmoothGraphs:))]
        fn action_toggle_smooth_graphs(&self, _sender: Option<&AnyObject>) {
            let enabled = {
                let mut st = self.ivars().state.borrow_mut();
                st.smooth_graphs = !st.smooth_graphs;
                st.smooth_graphs
            };
            Prefs::save_smooth_graphs(enabled);
            if !enabled {
                if let Some(b) = self.ivars().state.borrow().bottom.clone() {
                    b.set_smooth_phase(0.0);
                }
            }
            self.sync_display_link();
        }

        #[unsafe(method(copy:))]
        fn action_copy_selected_rows(&self, _sender: Option<&AnyObject>) {
            let tsv = {
                let table = self.ivars().state.borrow().table.clone();
                table.and_then(|t| t.copy_selected_tsv())
            };
            if let Some(text) = tsv {
                let pb = objc2_app_kit::NSPasteboard::generalPasteboard();
                pb.clearContents();
                pb.setString_forType(&NSString::from_str(&text), unsafe {
                    objc2_app_kit::NSPasteboardTypeString
                });
            }
        }

        #[unsafe(method(menuToggleHoldExitedSpikes:))]
        fn action_toggle_hold_exited_spikes(&self, _sender: Option<&AnyObject>) {
            let enabled = {
                let mut st = self.ivars().state.borrow_mut();
                st.hold_exited_spikes = !st.hold_exited_spikes;
                let en = st.hold_exited_spikes;
                if let Some(ref s) = st.sampler {
                    s.set_hold_exited_spikes(en);
                }
                en
            };
            Prefs::save_hold_exited_spikes(enabled);
        }

        #[unsafe(method(menuToggleMenuBarMeter:))]
        fn action_toggle_menubar_meter(&self, _sender: Option<&AnyObject>) {
            let mtm = MainThreadMarker::from(self);
            let owner: &AnyObject = self.as_ref();
            let (enabled, snap) = {
                let mut st = self.ivars().state.borrow_mut();
                st.menubar_meter_enabled = !st.menubar_meter_enabled;
                (st.menubar_meter_enabled, st.latest_snap.clone())
            };
            Prefs::save_menubar_meter(enabled);
            {
                let mut mb = self.ivars().menubar.borrow_mut();
                mb.set_enabled(mtm, enabled, owner);
                if enabled {
                    if let Some(ref s) = snap {
                        mb.update(mtm, s);
                    }
                }
            }
            self.sync_idle_and_mask();
        }

        #[unsafe(method(displayLinkTick:))]
        fn on_display_link_tick(&self, _sender: &AnyObject) {
            let (phase, bottom) = {
                let st = self.ivars().state.borrow();
                if !should_run_display_link(
                    st.smooth_graphs,
                    st.headless_fuzz,
                    st.app_active,
                    st.paused,
                    st.app_hidden,
                    st.main_occluded,
                    st.low_power_mode,
                ) {
                    return;
                }
                let iv_s = (st.interval.millis() as f64) * 1e-3;
                let p = (st.last_snap_time.elapsed().as_secs_f64() / iv_s.max(0.25)).clamp(0.0, 0.99);
                (p, st.bottom.clone())
            };
            if let Some(b) = bottom {
                b.set_smooth_phase(phase);
            }
        }

        #[unsafe(method(scrollWillStartLiveScroll:))]
        fn on_scroll_will_start(&self, _note: &NSNotification) {
            self.ivars().state.borrow_mut().in_live_scroll = true;
        }

        #[unsafe(method(scrollDidEndLiveScroll:))]
        fn on_scroll_did_end(&self, _note: &NSNotification) {
            let mtm = MainThreadMarker::from(self);
            let deferred = {
                let mut st = self.ivars().state.borrow_mut();
                st.in_live_scroll = false;
                st.deferred_scroll_snap.take()
            };
            if let Some(snap) = deferred {
                self.apply_snapshot_to_ui(mtm, &snap);
            }
        }

        #[unsafe(method(systemPowerOrThermalChanged:))]
        fn on_system_power_or_thermal_changed(&self, _note: &NSNotification) {
            // `NSProcessInfoThermalStateDidChangeNotification` & `PowerStateDidChangeNotification`
            // are posted by `libsystem_notify` on a background GCD worker thread!
            // Bounce strictly to `_dispatch_main_q` via our thread-safe `MainCallbackGate`
            // without touching any `RefCell` or AppKit API on this thread.
            let gate_opt = self
                .ivars()
                .thermal_gate
                .lock()
                .ok()
                .and_then(|g| g.clone());
            if let Some(gate) = gate_opt {
                gate.enqueue_on_main_queue();
            }
        }

        #[unsafe(method(menuFilterMode:))]
        fn action_filter_mode(&self, sender: &NSMenuItem) {
            let mtm = MainThreadMarker::from(self);
            let mode = match sender.tag() {
                1 => FilterMode::AllProcessesHierarchical,
                2 => FilterMode::MyProcesses,
                3 => FilterMode::SystemProcesses,
                4 => FilterMode::OtherUsersProcesses,
                5 => FilterMode::ActiveProcesses,
                6 => FilterMode::InactiveProcesses,
                7 => FilterMode::WindowedProcesses,
                8 => FilterMode::SelectedProcesses,
                9 => FilterMode::GpuProcesses,
                10 => FilterMode::RecentActiveApps,
                _ => FilterMode::AllProcesses,
            };
            let table = {
                let mut st = self.ivars().state.borrow_mut();
                st.filter_mode = mode;
                st.table.clone()
            };
            if let Some(t) = table {
                t.set_filter_mode(mode);
            }
            self.update_window_subtitle();
            self.sync_idle_and_mask();
            self.reapply_snapshot_now(mtm);
        }

        #[unsafe(method(toggleColumnFromMenu:))]
        fn action_toggle_col(&self, sender: &NSMenuItem) {
            let mtm = MainThreadMarker::from(self);
            let Some(rep) = sender.representedObject() else {
                return;
            };
            let Some(ns_str) = rep.downcast_ref::<NSString>() else {
                return;
            };
            let Some(col) = ColumnId::from_id(&ns_str.to_string()) else {
                return;
            };
            let owner: &AnyObject = self.as_ref();
            let table = self.ivars().state.borrow().table.clone();
            if let Some(t) = table {
                t.toggle_column(mtm, col, owner);
            }
            self.sync_idle_and_mask();
            self.reapply_snapshot_now(mtm);
        }

        #[unsafe(method(menuResetColumns:))]
        fn action_reset_columns(&self, _sender: Option<&AnyObject>) {
            let mtm = MainThreadMarker::from(self);
            Prefs::reset_all_columns();
            let tab = self.ivars().state.borrow().active_tab;
            self.switch_tab(mtm, tab);
        }

        #[unsafe(method(menuUpdateInterval:))]
        fn action_update_interval(&self, sender: &NSMenuItem) {
            let iv = UpdateInterval::from_millis(sender.tag().max(500) as u64);
            Prefs::save_interval(iv);
            let mut st = self.ivars().state.borrow_mut();
            st.interval = iv;
            if let Some(ref s) = st.sampler {
                s.set_interval(iv);
            }
        }

        #[unsafe(method(menuTogglePause:))]
        fn action_toggle_pause(&self, _sender: Option<&AnyObject>) {
            let (paused, table, existing_tok) = {
                let mut st = self.ivars().state.borrow_mut();
                st.paused = !st.paused;
                let p = st.paused;
                if let Some(ref s) = st.sampler {
                    s.set_paused(p);
                }
                (p, st.table.clone(), st.pause_freeze_token.take())
            };
            if let Some(t) = table {
                if paused {
                    let tok = existing_tok.unwrap_or_else(|| t.freeze());
                    self.ivars().state.borrow_mut().pause_freeze_token = Some(tok);
                } else if let Some(tok) = existing_tok {
                    t.unfreeze(tok);
                }
            }
            self.sync_display_link();
            self.update_window_subtitle();
        }

        #[unsafe(method(menuRefreshNow:))]
        fn action_refresh_now(&self, _sender: Option<&AnyObject>) {
            if let Some(ref s) = self.ivars().state.borrow().sampler {
                s.refresh_now();
            }
        }

        #[unsafe(method(menuClearCpuHistory:))]
        fn action_clear_cpu_history(&self, _sender: Option<&AnyObject>) {
            if let Some(ref s) = self.ivars().state.borrow().sampler {
                s.clear_cpu_history();
            }
        }

        #[unsafe(method(menuDockIconMode:))]
        fn action_dock_mode(&self, sender: &NSMenuItem) {
            let mtm = MainThreadMarker::from(self);
            let mode = DockIconMode::from_i64(sender.tag() as i64);
            Prefs::save_dock_mode(mode);
            let snap = {
                let mut st = self.ivars().state.borrow_mut();
                st.dock_mode = mode;
                st.latest_snap.clone()
            };
            if let Some(s) = snap {
                self.with_monitors(|mon| mon.update_dock_tile(mtm, &s, mode));
            }
            self.sync_idle_and_mask();
        }

        #[unsafe(method(menuShowMainWindow:))]
        fn action_show_main(&self, _sender: Option<&AnyObject>) {
            let mtm = MainThreadMarker::from(self);
            let (win, headless) = {
                let mut st = self.ivars().state.borrow_mut();
                st.main_occluded = false;
                (st.window.clone(), st.headless_fuzz)
            };
            if !headless {
                let app = NSApplication::sharedApplication(mtm);
                #[allow(deprecated)]
                app.activateIgnoringOtherApps(true);
                if let Some(w) = win {
                    w.makeKeyAndOrderFront(None);
                }
            }
            self.sync_idle_and_mask();
        }

        #[unsafe(method(menuShowCpuUsage:))]
        fn action_show_cpu_usage(&self, _sender: Option<&AnyObject>) {
            let mtm = MainThreadMarker::from(self);
            let (topo, snap, dm, headless) = {
                let st = self.ivars().state.borrow();
                let topo = st
                    .latest_snap
                    .as_ref()
                    .map(|s| s.topology.clone())
                    .unwrap_or_else(crate::sys::cpu::detect_topology);
                (topo, st.latest_snap.clone(), st.dock_mode, st.headless_fuzz)
            };
            let panel = self.with_monitors(|mon| {
                let p = mon.show_cpu_usage(mtm, &topo);
                if let Some(ref s) = snap {
                    mon.update(mtm, s, dm);
                }
                p
            });
            if let Some(panel) = panel {
                if !headless {
                    panel.makeKeyAndOrderFront(None);
                } else {
                    panel.orderBack(None);
                }
            }
            self.sync_idle_and_mask();
        }

        #[unsafe(method(menuShowCpuHistory:))]
        fn action_show_cpu_history(&self, _sender: Option<&AnyObject>) {
            let mtm = MainThreadMarker::from(self);
            let (topo, snap, dm, headless) = {
                let st = self.ivars().state.borrow();
                let topo = st
                    .latest_snap
                    .as_ref()
                    .map(|s| s.topology.clone())
                    .unwrap_or_else(crate::sys::cpu::detect_topology);
                (topo, st.latest_snap.clone(), st.dock_mode, st.headless_fuzz)
            };
            let panel = self.with_monitors(|mon| {
                let p = mon.show_cpu_history(mtm, &topo);
                if let Some(ref s) = snap {
                    mon.update(mtm, s, dm);
                }
                p
            });
            if let Some(panel) = panel {
                if !headless {
                    panel.makeKeyAndOrderFront(None);
                } else {
                    panel.orderBack(None);
                }
            }
            self.sync_idle_and_mask();
        }

        #[unsafe(method(menuShowGpuHistory:))]
        fn action_show_gpu_history(&self, _sender: Option<&AnyObject>) {
            let mtm = MainThreadMarker::from(self);
            let (snap, dm, headless) = {
                let st = self.ivars().state.borrow();
                (st.latest_snap.clone(), st.dock_mode, st.headless_fuzz)
            };
            let panel = self.with_monitors(|mon| {
                let p = mon.show_gpu_history(mtm);
                if let Some(ref s) = snap {
                    mon.update(mtm, s, dm);
                }
                p
            });
            if let Some(panel) = panel {
                if !headless {
                    panel.makeKeyAndOrderFront(None);
                } else {
                    panel.orderBack(None);
                }
            }
            self.sync_idle_and_mask();
        }

        #[unsafe(method(menuShowAppleSiliconHud:))]
        fn action_show_apple_silicon_hud(&self, _sender: Option<&AnyObject>) {
            let mtm = MainThreadMarker::from(self);
            let (snap, dm, headless) = {
                let st = self.ivars().state.borrow();
                (st.latest_snap.clone(), st.dock_mode, st.headless_fuzz)
            };
            let panel = self.with_monitors(|mon| {
                let p = mon.show_apple_silicon_hud(mtm);
                if let Some(ref s) = snap {
                    mon.update(mtm, s, dm);
                }
                p
            });
            if let Some(panel) = panel {
                if !headless {
                    panel.makeKeyAndOrderFront(None);
                } else {
                    panel.orderBack(None);
                }
            }
            self.sync_idle_and_mask();
            if let Some(ref sampler) = self.ivars().state.borrow().sampler {
                sampler.refresh_now();
            }
        }

        #[unsafe(method(menuToggleKeepCpuOnTop:))]
        fn action_keep_cpu_on_top(&self, _sender: Option<&AnyObject>) {
            let k = {
                let mut st = self.ivars().state.borrow_mut();
                st.keep_cpu_on_top = !st.keep_cpu_on_top;
                st.keep_cpu_on_top
            };
            Prefs::save_keep_cpu_on_top(k);
            self.with_monitors(|mon| mon.set_keep_on_top(k));
        }

        #[unsafe(method(menuCheckForUpdates:))]
        fn action_check_for_updates(&self, _sender: Option<&AnyObject>) {
            let headless = self.ivars().state.borrow().headless_fuzz;
            if headless {
                return;
            }
            let checked = self
                .ivars()
                .updater
                .borrow()
                .as_ref()
                .is_some_and(|u| {
                    if u.is_available() {
                        u.check_for_updates();
                        true
                    } else {
                        false
                    }
                });
            if !checked {
                let mtm = MainThreadMarker::from(self);
                show_about_panel(
                    mtm,
                    "Sparkle auto-updates are available when running from the bundled Activity.app.",
                );
            }
        }

        #[unsafe(method(menuAbout:))]
        fn action_about(&self, _sender: Option<&AnyObject>) {
            let mtm = MainThreadMarker::from(self);
            let info = {
                let st = self.ivars().state.borrow();
                let sample_ms = st
                    .latest_snap
                    .as_ref()
                    .map(|s| format!("{:.2} ms", s.sample_duration_us as f64 / 1000.0))
                    .unwrap_or_else(|| "--".into());
                let priv_mode = if unsafe { libc::geteuid() == 0 } {
                    "Elevated (root)"
                } else {
                    "Standard user"
                };
                let ver = env!("CARGO_PKG_VERSION");
                format!(
                    "Activity.app v{ver}\nUltra-fast native Rust + AppKit Activity Monitor for macOS.\n\nMode: {priv_mode}\nLast full sample: {sample_ms}\nCore TCB: isolated, SDK ABI-verified, zero-misclick."
                )
            };
            show_about_panel(mtm, &info);
        }

        // --- Process Inspector Button Actions ---
        #[unsafe(method(inspectorQuit:))]
        fn action_inspector_quit(&self, sender: &NSButton) {
            let mtm = MainThreadMarker::from(self);
            let tag = sender.tag();
            let insp_rc = self.ivars().inspectors.borrow().get(&tag).cloned();
            let target = insp_rc.map(|r| r.borrow().target.clone());
            if let Some(t) = target {
                let table = self.ivars().state.borrow().table.clone();
                let tok = table.as_ref().map(|tb| tb.freeze());
                confirm_and_quit_targets(mtm, &[t]);
                self.unfreeze_opt(tok);
            }
        }

        #[unsafe(method(inspectorSample:))]
        fn action_inspector_sample(&self, sender: &NSButton) {
            let mtm = MainThreadMarker::from(self);
            let tag = sender.tag();
            let insp_rc = self.ivars().inspectors.borrow().get(&tag).cloned();
            let target = insp_rc.map(|r| r.borrow().target.clone());
            if let Some(t) = target {
                let w = Rc::new(open_sample_viewer(mtm, t.key, &t.name));
                self.ivars().sample_windows.borrow_mut().push(w);
            }
        }

        #[unsafe(method(inspectorRevealFinder:))]
        fn action_inspector_reveal(&self, sender: &NSButton) {
            let tag = sender.tag();
            let insp_rc = self.ivars().inspectors.borrow().get(&tag).cloned();
            let path = insp_rc.and_then(|r| r.borrow().target.exe_path.clone());
            reveal_in_finder(path.as_deref());
        }

        #[unsafe(method(inspectorInspectParent:))]
        fn action_inspector_parent(&self, sender: &NSButton) {
            let mtm = MainThreadMarker::from(self);
            let tag = sender.tag();
            let insp_rc = self.ivars().inspectors.borrow().get(&tag).cloned();
            let ppid = insp_rc.map(|r| r.borrow().parent_pid).unwrap_or(0);
            let parent_row = if ppid > 0 {
                let table = self.ivars().state.borrow().table.clone();
                table.and_then(|t| t.row_for_pid(ppid))
            } else {
                None
            };
            if let Some(r) = parent_row {
                self.open_inspector_for_row(mtm, &r);
            }
        }

        #[unsafe(method(inspectorFilterFds:))]
        fn action_inspector_filter_fds(&self, sender: &NSSearchField) {
            let tag = sender.tag();
            let insp_rc = self.ivars().inspectors.borrow().get(&tag).cloned();
            if let Some(insp) = insp_rc {
                insp.borrow().apply_fd_filter();
            }
        }

        #[unsafe(method(inspectorCopyFds:))]
        fn action_inspector_copy_fds(&self, sender: &NSButton) {
            let tag = sender.tag();
            let insp_rc = self.ivars().inspectors.borrow().get(&tag).cloned();
            if let Some(insp) = insp_rc {
                insp.borrow().copy_visible_fds();
            }
        }

        #[unsafe(method(inspectorRefreshFds:))]
        fn action_inspector_refresh_fds(&self, sender: &NSButton) {
            let tag = sender.tag();
            let insp_rc = self.ivars().inspectors.borrow().get(&tag).cloned();
            if let Some(insp_rc) = insp_rc {
                let (pid, exe) = {
                    let insp = insp_rc.borrow();
                    (insp.key.pid(), insp.target.exe_path.clone())
                };
                if let Ok(mut insp) = insp_rc.try_borrow_mut() {
                    insp.refresh_fds(pid, exe.as_deref());
                }
            }
        }
    }
);

impl AppController {
    fn toolbar_ids_impl(&self) -> Retained<NSArray<NSString>> {
        // Exact Apple Activity Monitor toolbar order with zero extra flex spacers
        // so [(x)(i)] sits at x≈255pt, [••• ⌄] at x≈338pt, tabs span 390..761pt,
        // and NSSearchToolbarItem stays expanded in its native Liquid Glass capsule!
        NSArray::from_retained_slice(&[
            NSString::from_str(TB_STOP),
            NSString::from_str(TB_INSPECT),
            NSString::from_str(TB_ACTIONS),
            NSString::from_str(TB_TABS),
            NSString::from_str(TB_SEARCH),
        ])
    }

    fn toolbar_item_impl(&self, item_id: &NSString) -> Option<Retained<NSToolbarItem>> {
        let mtm = MainThreadMarker::from(self);
        let id_str = item_id.to_string();
        let item = NSToolbarItem::initWithItemIdentifier(mtm.alloc(), item_id);
        let owner: &AnyObject = self.as_ref();

        match id_str.as_str() {
            TB_STOP => {
                item.setLabel(&NSString::from_str("Stop"));
                item.setToolTip(Some(&NSString::from_str(
                    "Quit or Force Quit selected process (⌥⌘Q)",
                )));
                let btn =
                    make_symbol_button(mtm, "xmark.octagon", "Stop", owner, sel!(toolbarStop:));
                item.setView(Some(&btn));
            }
            TB_INSPECT => {
                item.setLabel(&NSString::from_str("Inspector"));
                item.setToolTip(Some(&NSString::from_str("Inspect selected process (⌘I)")));
                let btn =
                    make_symbol_button(mtm, "info.circle", "Info", owner, sel!(toolbarInspect:));
                item.setView(Some(&btn));
            }
            TB_ACTIONS => {
                // Native macOS NSMenuToolbarItem renders Apple's exact `••• ⌄` pill with chevron!
                let m_item = NSMenuToolbarItem::initWithItemIdentifier(mtm.alloc(), item_id);
                m_item.setLabel(&NSString::from_str("Actions"));
                m_item.setToolTip(Some(&NSString::from_str(
                    "System diagnostics & process actions",
                )));
                m_item.setShowsIndicator(true);
                if let Some(img) = NSImage::imageWithSystemSymbolName_accessibilityDescription(
                    &NSString::from_str("ellipsis.circle"),
                    Some(&NSString::from_str("Actions")),
                ) {
                    m_item.setImage(Some(&img));
                }
                if let Some(menu) = self.ivars().state.borrow().actions_menu.clone() {
                    m_item.setMenu(&menu);
                }
                return Some(Retained::into_super(m_item));
            }
            TB_TABS => {
                item.setLabel(&NSString::from_str("Categories"));
                let seg = self.ivars().state.borrow().tab_control.clone();
                if let Some(s) = seg {
                    item.setView(Some(&s));
                }
            }
            TB_SEARCH => {
                // Native macOS NSSearchToolbarItem gives Apple's exact Liquid Glass search capsule!
                // Disable macOS 26/27 compact circular-button collapse so it stays expanded like Apple's.
                let s_item = NSSearchToolbarItem::initWithItemIdentifier(mtm.alloc(), item_id);
                s_item.setLabel(&NSString::from_str("Search"));
                s_item.setToolTip(Some(&NSString::from_str(
                    "Show only processes containing the string specified (⌘F)",
                )));
                if let Some(sf) = self.ivars().state.borrow().search_field.clone() {
                    s_item.setSearchField(&sf);
                }
                s_item.setPreferredWidthForSearchField(244.0);
                unsafe {
                    let obj: &AnyObject = s_item.as_ref();
                    let sel_allows = sel!(setAllowsButtonRepresentation:);
                    let responds_allows: bool = msg_send![obj, respondsToSelector: sel_allows];
                    if responds_allows {
                        let _: () = msg_send![obj, setAllowsButtonRepresentation: false];
                    }
                    let sel_compact = sel!(setPrefersCompactRepresentation:);
                    let responds_compact: bool = msg_send![obj, respondsToSelector: sel_compact];
                    if responds_compact {
                        let _: () = msg_send![obj, setPrefersCompactRepresentation: false];
                    }
                }
                self.ivars().state.borrow_mut().search_item = Some(s_item.clone());
                return Some(Retained::into_super(s_item));
            }
            _ => return None,
        }
        Some(item)
    }

    pub fn new(mtm: MainThreadMarker, mut startup: StartupConfig) -> Retained<Self> {
        let filter_mode = Prefs::load_filter_mode();
        let dock_mode = Prefs::load_dock_mode();
        let keep_cpu_on_top = Prefs::load_keep_cpu_on_top();
        let smooth_graphs = Prefs::load_smooth_graphs();
        let menubar_meter_enabled = Prefs::load_menubar_meter();
        let hold_exited_spikes = Prefs::load_hold_exited_spikes();
        let sampler = startup.prewarmed_sampler.take();

        let this = mtm.alloc::<Self>().set_ivars(AppControllerIvars {
            state: RefCell::new(ControllerState {
                window: None,
                table: None,
                bottom: None,
                tab_control: None,
                search_field: None,
                search_item: None,
                actions_menu: None,
                columns_submenu: None,
                sampler,
                callback_gate: None,
                latest_snap: None,
                snap_count: 0,
                next_inspector_tag: 1,
                active_tab: startup.tab,
                filter_mode,
                interval: startup.interval,
                dock_mode,
                paused: false,
                pause_freeze_token: None,
                keep_cpu_on_top,
                smooth_graphs,
                menubar_meter_enabled,
                hold_exited_spikes,
                last_subtitle: String::new(),
                display_link: None,
                last_snap_time: Instant::now(),
                in_live_scroll: false,
                deferred_scroll_snap: None,
                app_active: true,
                app_hidden: false,
                main_occluded: false,
                low_power_mode: false,
                last_monitor_visibility: (false, false, false),
                always_sample: startup.always_sample,
                headless_fuzz: false,
            }),
            monitors: RefCell::new(Some(AuxiliaryMonitors::new(keep_cpu_on_top))),
            menubar: RefCell::new(MenuBarMeter::new()),
            updater: RefCell::new(None),
            inspectors: RefCell::new(HashMap::new()),
            sample_windows: RefCell::new(Vec::new()),
            thermal_gate: Mutex::new(None),
            workspace_gate: Mutex::new(None),
        });
        unsafe { msg_send![super(this), init] }
    }

    fn setup_ui(&self, mtm: MainThreadMarker) {
        let owner: &AnyObject = self.as_ref();
        let active_tab = self.ivars().state.borrow().active_tab;

        // 1. Main Window FIRST so it appears on screen as fast as physically possible!
        let w = 1040.0;
        let h = 660.0;
        let rect = CGRect::new(CGPoint::new(160.0, 140.0), CGSize::new(w, h));
        let style = NSWindowStyleMask::Titled
            | NSWindowStyleMask::Closable
            | NSWindowStyleMask::Miniaturizable
            | NSWindowStyleMask::Resizable
            | NSWindowStyleMask::FullSizeContentView;
        let window = unsafe {
            NSWindow::initWithContentRect_styleMask_backing_defer(
                mtm.alloc(),
                rect,
                style,
                NSBackingStoreType::Buffered,
                false,
            )
        };
        window.setTitle(&NSString::from_str("Activity Monitor"));
        unsafe { window.setReleasedWhenClosed(false) };
        window.setMinSize(CGSize::new(820.0, 440.0));
        window.setToolbarStyle(NSWindowToolbarStyle::Unified);
        window.setTitlebarSeparatorStyle(NSTitlebarSeparatorStyle::None);
        window.setTitlebarAppearsTransparent(true);
        // Match Apple's seamless rgb(30,30,30) dark titlebar + table header (zero seam at y=52pt!)
        let is_dark = NSColor::windowBackgroundColor()
            .colorUsingColorSpace(&NSColorSpace::sRGBColorSpace())
            .map(|rgb| {
                let (mut r, mut g, mut b, mut a) = (0.0, 0.0, 0.0, 1.0);
                unsafe { rgb.getRed_green_blue_alpha(&mut r, &mut g, &mut b, &mut a) };
                (r + g + b) < 1.5
            })
            .unwrap_or(true);
        if is_dark {
            window.setBackgroundColor(Some(&NSColor::colorWithSRGBRed_green_blue_alpha(
                30.0 / 255.0,
                30.0 / 255.0,
                30.0 / 255.0,
                1.0,
            )));
        }
        window.setFrameAutosaveName(&NSString::from_str("ActivityRSMainWindow"));
        window.setDelegate(Some(ProtocolObject::from_ref(self)));

        // 2. Toolbar Controls (Segmented Tabs + Clean Search Field + Actions Menu)
        let labels = NSArray::from_retained_slice(&[
            NSString::from_str("CPU"),
            NSString::from_str("Memory"),
            NSString::from_str("Energy"),
            NSString::from_str("Disk"),
            NSString::from_str("Network"),
        ]);
        let seg = unsafe {
            NSSegmentedControl::segmentedControlWithLabels_trackingMode_target_action(
                &labels,
                objc2_app_kit::NSSegmentSwitchTracking::SelectOne,
                Some(owner),
                Some(sel!(tabChanged:)),
                mtm,
            )
        };
        seg.setSegmentStyle(NSSegmentStyle::Automatic);
        // Match Apple's exact measured segmented control width (~358pt segments inside ~371pt glass pill)
        for (idx, width) in [(0, 66.0), (1, 76.0), (2, 72.0), (3, 62.0), (4, 82.0)] {
            seg.setWidth_forSegment(width, idx);
        }
        seg.setSelectedSegment(active_tab as isize);

        let search = NSSearchField::initWithFrame(
            mtm.alloc(),
            CGRect::new(CGPoint::ZERO, CGSize::new(220.0, 24.0)),
        );
        search.setPlaceholderString(Some(&NSString::from_str("Search")));
        unsafe { search.setDelegate(Some(ProtocolObject::from_ref(self))) };

        // Clean, zero-redundancy Actions (•••) Popup Menu with native macOS 14+ section headers
        // and crisp submenus (Memory ▸, Apple Diagnostics ▸). Quit stays on the dedicated (x) button.
        let actions_menu = NSMenu::initWithTitle(mtm.alloc(), &NSString::from_str("Actions"));
        let add_to = |menu: &NSMenu, title: &str, action: objc2::runtime::Sel| {
            let mi = unsafe {
                NSMenuItem::initWithTitle_action_keyEquivalent(
                    mtm.alloc(),
                    &NSString::from_str(title),
                    Some(action),
                    &NSString::from_str(""),
                )
            };
            unsafe { mi.setTarget(Some(owner)) };
            menu.addItem(&mi);
        };
        let add_section = |menu: &NSMenu, title: &str| {
            let hdr = NSMenuItem::sectionHeaderWithTitle(&NSString::from_str(title), mtm);
            menu.addItem(&hdr);
        };
        let add_submenu = |parent: &NSMenu, title: &str, sub: &NSMenu| {
            let mi = unsafe {
                NSMenuItem::initWithTitle_action_keyEquivalent(
                    mtm.alloc(),
                    &NSString::from_str(title),
                    None,
                    &NSString::from_str(""),
                )
            };
            mi.setSubmenu(Some(sub));
            parent.addItem(&mi);
        };

        add_section(&actions_menu, "Selected Process");
        add_to(&actions_menu, "Inspect Process", sel!(toolbarInspect:));
        add_to(&actions_menu, "Sample Process (2s)", sel!(menuSampleSelected:));
        add_to(&actions_menu, "Unified Logs (Live Tail)", sel!(menuRecentLogsSelected:));
        add_to(&actions_menu, "Code Signature & Entitlements", sel!(menuCodesignSelected:));
        let mem_sub = NSMenu::initWithTitle(mtm.alloc(), &NSString::from_str("Memory"));
        add_to(&mem_sub, "Memory Footprint & VM Map", sel!(menuFootprintSelected:));
        add_to(&mem_sub, "Heap Allocations (Top Classes)", sel!(menuHeapSelected:));
        add_to(&mem_sub, "Capture Memory Graph (.memgraph)…", sel!(menuCaptureMemgraph:));
        add_submenu(&actions_menu, "Memory", &mem_sub);
        if is_xctrace_available() {
            let inst_sub =
                NSMenu::initWithTitle(mtm.alloc(), &NSString::from_str("Profile in Instruments"));
            for &tpl in InstrumentsTemplate::ALL {
                let mi = unsafe {
                    NSMenuItem::initWithTitle_action_keyEquivalent(
                        mtm.alloc(),
                        &NSString::from_str(&tpl.menu_label()),
                        Some(sel!(menuInstrumentsSelected:)),
                        &NSString::from_str(""),
                    )
                };
                mi.setTag(tpl.tag());
                unsafe { mi.setTarget(Some(owner)) };
                inst_sub.addItem(&mi);
            }
            add_submenu(&actions_menu, "Profile in Instruments", &inst_sub);
        }
        add_to(&actions_menu, "Send Signal to Process…", sel!(menuSendSignal:));
        add_to(&actions_menu, "Show in Finder", sel!(menuRevealSelected:));

        actions_menu.addItem(&NSMenuItem::separatorItem(mtm));
        add_section(&actions_menu, "System");
        add_to(&actions_menu, "Listening Network Ports", sel!(menuListeningPorts:));
        add_to(&actions_menu, "Power Assertions & Sleep Blockers", sel!(menuPowerAssertions:));
        add_to(&actions_menu, "Network Quality (RPM)", sel!(menuNetworkQuality:));
        add_to(&actions_menu, "LaunchAgents & Services", sel!(menuLaunchctlServices:));

        let diag_sub = NSMenu::initWithTitle(mtm.alloc(), &NSString::from_str("Apple Diagnostics"));
        add_to(&diag_sub, "Spindump (System-Wide)…", sel!(menuRunSpindump:));
        add_to(&diag_sub, "Tailspin Flight Recorder…", sel!(menuRunTailspin:));
        add_to(&diag_sub, "System Diagnostics (sysdiagnose)…", sel!(menuRunSysDiag:));
        add_to(&diag_sub, "Spotlight Diagnostics (mddiagnose)…", sel!(menuRunSpotlightDiag:));
        add_submenu(&actions_menu, "Apple Diagnostics", &diag_sub);

        if unsafe { libc::geteuid() != 0 } {
            actions_menu.addItem(&NSMenuItem::separatorItem(mtm));
            add_to(&actions_menu, "Relaunch Elevated (Root Metrics)…", sel!(menuRelaunchElevated:));
        }

        // 3. Root Layout: ProcessTable (top, flexible) + Single-Canvas BottomFooterView (117pt)
        let content_bounds = window
            .contentView()
            .map(|v| v.bounds())
            .unwrap_or(CGRect::new(CGPoint::ZERO, CGSize::new(w, h)));
        let bottom_h = 117.0;
        let table_h = (content_bounds.size.height - bottom_h).max(200.0);

        let root_view = NSView::initWithFrame(mtm.alloc(), content_bounds);
        root_view.setAutoresizingMask(
            NSAutoresizingMaskOptions::ViewWidthSizable
                | NSAutoresizingMaskOptions::ViewHeightSizable,
        );

        let table = ProcessTable::new(
            mtm,
            CGRect::new(
                CGPoint::new(0.0, bottom_h),
                CGSize::new(content_bounds.size.width, table_h),
            ),
            active_tab,
            owner,
        );
        let bottom = BottomPanel::new(mtm, content_bounds.size.width, owner, active_tab);

        root_view.addSubview(&table.scroll);
        root_view.addSubview(&bottom.root);
        window.setContentView(Some(&root_view));

        {
            let mut st = self.ivars().state.borrow_mut();
            st.tab_control = Some(seg);
            st.search_field = Some(search);
            st.actions_menu = Some(actions_menu);
            st.table = Some(Rc::new(table));
            st.bottom = Some(Rc::new(bottom));
            st.window = Some(window.clone());
        }

        let toolbar = NSToolbar::initWithIdentifier(
            mtm.alloc(),
            &NSString::from_str("ActivityMonitorMainToolbar"),
        );
        toolbar.setDelegate(Some(ProtocolObject::from_ref(self)));
        toolbar.setDisplayMode(objc2_app_kit::NSToolbarDisplayMode::IconOnly);
        toolbar.setAllowsUserCustomization(false);
        window.setToolbar(Some(&toolbar));

        self.update_window_subtitle();

        // Attach owned MainCallbackGate to pre-warmed SamplerHandle BEFORE showing window.
        let self_ptr = (self as *const AppController) as *mut c_void;
        let gate = unsafe { MainCallbackGate::new(on_snapshot_ready_trampoline, self_ptr) };
        {
            let mut st = self.ivars().state.borrow_mut();
            st.callback_gate = Some(Arc::clone(&gate));
            if let Some(ref s) = st.sampler {
                if active_tab == TabKind::Network {
                    s.enable_per_proc_network();
                }
                s.attach_callback(gate);
            }
        }
        // Apply any already-ready prewarmed snapshot immediately before showing window!
        self.on_snapshot_ready();

        let headless = self.ivars().state.borrow().headless_fuzz;
        if !headless {
            window.makeKeyAndOrderFront(None);
            let app = NSApplication::sharedApplication(mtm);
            #[allow(deprecated)]
            app.activateIgnoringOtherApps(true);
            window.displayIfNeeded();
            // Flush CoreAnimation immediately so Frame 1 reaches WindowServer before
            // AppKit finishes `_customizeMainMenu` / `applicationDidFinishLaunching:`.
            unsafe {
                if let Some(cls) = objc2::runtime::AnyClass::get(c"CATransaction") {
                    let _: () = msg_send![cls, flush];
                }
            }
        } else {
            window.orderBack(None);
            self.finish_post_launch_setup(mtm);
        }
    }

    /// Deferred post-Frame-1 setup (menu bar + NSWorkspace IPC) so Frame 1 reaches WindowServer
    /// without blocking on `runningApplications()` IPC or menu item construction.
    fn finish_post_launch_setup(&self, mtm: MainThreadMarker) {
        self.build_main_menu(mtm);

        // Sync Apple Silicon Low Power Mode + Thermal State & register OS observers.
        let lpm = NSProcessInfo::processInfo().isLowPowerModeEnabled();
        let (headless, menubar_on, scroll_opt, snap_opt) = {
            let mut st = self.ivars().state.borrow_mut();
            st.low_power_mode = lpm;
            if let Some(ref s) = st.sampler {
                s.set_low_power_mode(lpm);
            }
            (
                st.headless_fuzz,
                st.menubar_meter_enabled,
                st.table.as_ref().map(|t| t.scroll.clone()),
                st.latest_snap.clone(),
            )
        };
        if !headless {
            *self.ivars().updater.borrow_mut() = Some(SparkleUpdater::start_if_bundled());
        }
        if !headless && menubar_on {
            let owner: &AnyObject = self.as_ref();
            let mut mb = self.ivars().menubar.borrow_mut();
            mb.set_enabled(mtm, true, owner);
            if let Some(ref s) = snap_opt {
                mb.update(mtm, s);
            }
        }

        let self_ptr = (self as *const AppController) as *mut c_void;
        let t_gate = unsafe { MainCallbackGate::new(on_thermal_or_power_trampoline, self_ptr) };
        if let Ok(mut tg) = self.ivars().thermal_gate.lock() {
            *tg = Some(t_gate);
        }
        let w_gate = unsafe { MainCallbackGate::new(on_workspace_apps_trampoline, self_ptr) };
        if let Ok(mut wg) = self.ivars().workspace_gate.lock() {
            *wg = Some(w_gate);
        }

        let def_nc = NSNotificationCenter::defaultCenter();
        unsafe {
            def_nc.addObserver_selector_name_object(
                self,
                sel!(systemPowerOrThermalChanged:),
                Some(NSProcessInfoThermalStateDidChangeNotification),
                None,
            );
            def_nc.addObserver_selector_name_object(
                self,
                sel!(systemPowerOrThermalChanged:),
                Some(NSProcessInfoPowerStateDidChangeNotification),
                None,
            );
            if let Some(ref scroll) = scroll_opt {
                let scroll_obj: &AnyObject = scroll.as_ref();
                def_nc.addObserver_selector_name_object(
                    self,
                    sel!(scrollWillStartLiveScroll:),
                    Some(NSScrollViewWillStartLiveScrollNotification),
                    Some(scroll_obj),
                );
                def_nc.addObserver_selector_name_object(
                    self,
                    sel!(scrollDidEndLiveScroll:),
                    Some(NSScrollViewDidEndLiveScrollNotification),
                    Some(scroll_obj),
                );
            }
        }

        self.sync_idle_and_mask();
        self.sync_display_link();
        self.update_window_subtitle();

        let (wpids, anames) = collect_workspace_apps();
        if let Some(ref s) = self.ivars().state.borrow().sampler {
            s.update_workspace_apps(wpids, anames);
        }
        let ws_nc = NSWorkspace::sharedWorkspace().notificationCenter();
        unsafe {
            ws_nc.addObserver_selector_name_object(
                self,
                sel!(workspaceAppsChanged:),
                Some(NSWorkspaceDidLaunchApplicationNotification),
                None,
            );
            ws_nc.addObserver_selector_name_object(
                self,
                sel!(workspaceAppsChanged:),
                Some(NSWorkspaceDidTerminateApplicationNotification),
                None,
            );
        }
    }

    fn build_main_menu(&self, mtm: MainThreadMarker) {
        let app = NSApplication::sharedApplication(mtm);
        let owner: &AnyObject = self.as_ref();
        let del_proto = ProtocolObject::from_ref(self);

        let menubar = NSMenu::initWithTitle(mtm.alloc(), &NSString::from_str(""));

        let add_menu = |title: &str, tag: isize| -> Retained<NSMenu> {
            let item = unsafe {
                NSMenuItem::initWithTitle_action_keyEquivalent(
                    mtm.alloc(),
                    &NSString::from_str(title),
                    None,
                    &NSString::from_str(""),
                )
            };
            let sub = NSMenu::initWithTitle(mtm.alloc(), &NSString::from_str(title));
            if tag != 0 {
                item.setTag(tag);
                sub.setDelegate(Some(del_proto));
            }
            item.setSubmenu(Some(&sub));
            menubar.addItem(&item);
            sub
        };

        let mk_item = |menu: &NSMenu,
                       title: &str,
                       action: objc2::runtime::Sel,
                       key: &str,
                       mods: Option<NSEventModifierFlags>,
                       tag: isize,
                       target_obj: Option<&AnyObject>| {
            let mi = unsafe {
                NSMenuItem::initWithTitle_action_keyEquivalent(
                    mtm.alloc(),
                    &NSString::from_str(title),
                    Some(action),
                    &NSString::from_str(key),
                )
            };
            if let Some(m) = mods {
                mi.setKeyEquivalentModifierMask(m);
            }
            mi.setTag(tag);
            unsafe { mi.setTarget(target_obj) };
            menu.addItem(&mi);
            mi
        };

        // 1. Activity Monitor (App Menu)
        let app_menu = add_menu("Activity Monitor", 0);
        mk_item(&app_menu, "About Activity Monitor", sel!(menuAbout:), "", None, 0, Some(owner));
        mk_item(&app_menu, "Check for Updates…", sel!(menuCheckForUpdates:), "", None, 0, Some(owner));
        app_menu.addItem(&NSMenuItem::separatorItem(mtm));
        mk_item(&app_menu, "Reset Columns to Default", sel!(menuResetColumns:), "", None, 0, Some(owner));
        if unsafe { libc::geteuid() != 0 } {
            mk_item(
                &app_menu,
                "Relaunch Elevated (Root Metrics)…",
                sel!(menuRelaunchElevated:),
                "",
                None,
                0,
                Some(owner),
            );
        }
        app_menu.addItem(&NSMenuItem::separatorItem(mtm));
        mk_item(&app_menu, "Hide Activity Monitor", sel!(hide:), "h", None, 0, None);
        mk_item(
            &app_menu,
            "Hide Others",
            sel!(hideOtherApplications:),
            "h",
            Some(NSEventModifierFlags::Command | NSEventModifierFlags::Option),
            0,
            None,
        );
        mk_item(&app_menu, "Show All", sel!(unhideAllApplications:), "", None, 0, None);
        app_menu.addItem(&NSMenuItem::separatorItem(mtm));
        mk_item(&app_menu, "Quit Activity Monitor", sel!(terminate:), "q", None, 0, None);

        // 2. File Menu
        let file_menu = add_menu("File", 0);
        mk_item(&file_menu, "Close", sel!(performClose:), "w", None, 0, None);

        // 3. Edit Menu
        let edit_menu = add_menu("Edit", 0);
        mk_item(&edit_menu, "Cut", sel!(cut:), "x", None, 0, None);
        mk_item(&edit_menu, "Copy", sel!(copy:), "c", None, 0, None);
        mk_item(&edit_menu, "Paste", sel!(paste:), "v", None, 0, None);
        mk_item(&edit_menu, "Select All", sel!(selectAll:), "a", None, 0, None);
        edit_menu.addItem(&NSMenuItem::separatorItem(mtm));
        mk_item(&edit_menu, "Find…", sel!(focusSearch:), "f", None, 0, Some(owner));

        // 4. View Menu (Complete macOS 27.0 Oracle Items + Dynamic Checkmarks!)
        let view_menu = add_menu("View", MENU_TAG_VIEW);
        let filters = [
            ("All Processes", 0),
            ("All Processes, Hierarchically", 1),
            ("My Processes", 2),
            ("System Processes", 3),
            ("Other Users' Processes", 4),
            ("Active Processes", 5),
            ("Inactive Processes", 6),
            ("Windowed Processes", 7),
            ("Selected Processes", 8),
            ("GPU Processes", 9),
            ("Recent Active Apps", 10),
        ];
        for (title, tag) in filters {
            mk_item(&view_menu, title, sel!(menuFilterMode:), "", None, tag, Some(owner));
        }
        view_menu.addItem(&NSMenuItem::separatorItem(mtm));

        // Columns submenu (dynamically rebuilt per active tab!)
        let cols_item = unsafe {
            NSMenuItem::initWithTitle_action_keyEquivalent(
                mtm.alloc(),
                &NSString::from_str("Columns"),
                None,
                &NSString::from_str(""),
            )
        };
        let cols_sub = NSMenu::initWithTitle(mtm.alloc(), &NSString::from_str("Columns"));
        cols_sub.setDelegate(Some(del_proto));
        cols_item.setTag(MENU_TAG_COLUMNS);
        cols_item.setSubmenu(Some(&cols_sub));
        view_menu.addItem(&cols_item);
        self.ivars().state.borrow_mut().columns_submenu = Some(cols_sub);

        // Update Frequency submenu
        let freq_item = unsafe {
            NSMenuItem::initWithTitle_action_keyEquivalent(
                mtm.alloc(),
                &NSString::from_str("Update Frequency"),
                None,
                &NSString::from_str(""),
            )
        };
        let freq_sub = NSMenu::initWithTitle(mtm.alloc(), &NSString::from_str("Update Frequency"));
        freq_sub.setDelegate(Some(del_proto));
        freq_item.setTag(MENU_TAG_FREQ);
        for (label, iv) in [
            ("Ultra Fast (0.5 sec)", UpdateInterval::UltraFast),
            ("Very often (1 sec)", UpdateInterval::VeryOften),
            ("Often (2 sec)", UpdateInterval::Often),
            ("Normally (5 sec)", UpdateInterval::Normally),
        ] {
            mk_item(
                &freq_sub,
                label,
                sel!(menuUpdateInterval:),
                "",
                None,
                iv.millis() as isize,
                Some(owner),
            );
        }
        freq_item.setSubmenu(Some(&freq_sub));
        view_menu.addItem(&freq_item);

        mk_item(&view_menu, "Pause Updates", sel!(menuTogglePause:), "p", None, 2001, Some(owner));
        mk_item(&view_menu, "Refresh Now", sel!(menuRefreshNow:), "r", None, 0, Some(owner));
        view_menu.addItem(&NSMenuItem::separatorItem(mtm));

        // Dock Icon submenu
        let dock_item = unsafe {
            NSMenuItem::initWithTitle_action_keyEquivalent(
                mtm.alloc(),
                &NSString::from_str("Dock Icon"),
                None,
                &NSString::from_str(""),
            )
        };
        let dock_sub = NSMenu::initWithTitle(mtm.alloc(), &NSString::from_str("Dock Icon"));
        dock_sub.setDelegate(Some(del_proto));
        dock_item.setTag(MENU_TAG_DOCK);
        for (label, dm) in [
            ("Show Application Icon", DockIconMode::ApplicationIcon),
            ("Show CPU Usage", DockIconMode::CpuUsage),
            ("Show CPU History", DockIconMode::CpuHistory),
            ("Show Network Usage", DockIconMode::NetworkUsage),
            ("Show Disk Activity", DockIconMode::DiskActivity),
        ] {
            mk_item(&dock_sub, label, sel!(menuDockIconMode:), "", None, dm as isize, Some(owner));
        }
        dock_item.setSubmenu(Some(&dock_sub));
        view_menu.addItem(&dock_item);

        view_menu.addItem(&NSMenuItem::separatorItem(mtm));
        mk_item(&view_menu, "Smooth 120Hz Graphs", sel!(menuToggleSmoothGraphs:), "", None, 2003, Some(owner));
        mk_item(&view_menu, "Menu Bar Meter", sel!(menuToggleMenuBarMeter:), "", None, 2004, Some(owner));
        mk_item(&view_menu, "Hold Exited CPU Spikes (5s)", sel!(menuToggleHoldExitedSpikes:), "", None, 2005, Some(owner));
        view_menu.addItem(&NSMenuItem::separatorItem(mtm));
        mk_item(&view_menu, "Show Deltas for Process", sel!(menuToggleDeltas:), "", None, 2002, Some(owner));
        mk_item(&view_menu, "Inspect Process", sel!(toolbarInspect:), "i", None, 0, Some(owner));
        mk_item(
            &view_menu,
            "Quit Process",
            sel!(toolbarStop:),
            "q",
            Some(NSEventModifierFlags::Command | NSEventModifierFlags::Option),
            0,
            Some(owner),
        );
        mk_item(&view_menu, "Send Signal to Process…", sel!(menuSendSignal:), "", None, 0, Some(owner));
        mk_item(&view_menu, "Sample Process (2s)", sel!(menuSampleSelected:), "", None, 0, Some(owner));
        mk_item(&view_menu, "Unified Logs (Live Tail)", sel!(menuRecentLogsSelected:), "", None, 0, Some(owner));
        mk_item(&view_menu, "Code Signature & Entitlements", sel!(menuCodesignSelected:), "", None, 0, Some(owner));
        let view_mem_item = unsafe {
            NSMenuItem::initWithTitle_action_keyEquivalent(
                mtm.alloc(),
                &NSString::from_str("Memory Diagnostics"),
                None,
                &NSString::from_str(""),
            )
        };
        let view_mem_sub = NSMenu::initWithTitle(mtm.alloc(), &NSString::from_str("Memory Diagnostics"));
        mk_item(&view_mem_sub, "Memory Footprint & VM Map", sel!(menuFootprintSelected:), "", None, 0, Some(owner));
        mk_item(&view_mem_sub, "Heap Allocations (Top Classes)", sel!(menuHeapSelected:), "", None, 0, Some(owner));
        mk_item(&view_mem_sub, "Capture Memory Graph (.memgraph)…", sel!(menuCaptureMemgraph:), "", None, 0, Some(owner));
        view_mem_item.setSubmenu(Some(&view_mem_sub));
        view_menu.addItem(&view_mem_item);
        if is_xctrace_available() {
            let view_inst_item = unsafe {
                NSMenuItem::initWithTitle_action_keyEquivalent(
                    mtm.alloc(),
                    &NSString::from_str("Profile in Instruments"),
                    None,
                    &NSString::from_str(""),
                )
            };
            let view_inst_sub =
                NSMenu::initWithTitle(mtm.alloc(), &NSString::from_str("Profile in Instruments"));
            for &tpl in InstrumentsTemplate::ALL {
                mk_item(
                    &view_inst_sub,
                    &tpl.menu_label(),
                    sel!(menuInstrumentsSelected:),
                    "",
                    None,
                    tpl.tag(),
                    Some(owner),
                );
            }
            view_inst_item.setSubmenu(Some(&view_inst_sub));
            view_menu.addItem(&view_inst_item);
        }
        view_menu.addItem(&NSMenuItem::separatorItem(mtm));
        let view_sys_item = unsafe {
            NSMenuItem::initWithTitle_action_keyEquivalent(
                mtm.alloc(),
                &NSString::from_str("System Diagnostics"),
                None,
                &NSString::from_str(""),
            )
        };
        let view_sys_sub = NSMenu::initWithTitle(mtm.alloc(), &NSString::from_str("System Diagnostics"));
        mk_item(&view_sys_sub, "Listening Network Ports", sel!(menuListeningPorts:), "", None, 0, Some(owner));
        mk_item(&view_sys_sub, "Power Assertions & Sleep Blockers", sel!(menuPowerAssertions:), "", None, 0, Some(owner));
        mk_item(&view_sys_sub, "Network Quality (RPM)", sel!(menuNetworkQuality:), "", None, 0, Some(owner));
        mk_item(&view_sys_sub, "LaunchAgents & Services", sel!(menuLaunchctlServices:), "", None, 0, Some(owner));
        view_sys_sub.addItem(&NSMenuItem::separatorItem(mtm));
        mk_item(&view_sys_sub, "Spindump (System-Wide)…", sel!(menuRunSpindump:), "", None, 0, Some(owner));
        mk_item(&view_sys_sub, "Tailspin Flight Recorder…", sel!(menuRunTailspin:), "", None, 0, Some(owner));
        mk_item(&view_sys_sub, "System Diagnostics (sysdiagnose)…", sel!(menuRunSysDiag:), "", None, 0, Some(owner));
        mk_item(&view_sys_sub, "Spotlight Diagnostics (mddiagnose)…", sel!(menuRunSpotlightDiag:), "", None, 0, Some(owner));
        view_sys_item.setSubmenu(Some(&view_sys_sub));
        view_menu.addItem(&view_sys_item);
        mk_item(&view_menu, "Clear CPU History", sel!(menuClearCpuHistory:), "", None, 0, Some(owner));

        // 5. Window Menu
        let win_menu = add_menu("Window", MENU_TAG_WINDOW);
        mk_item(&win_menu, "Minimize", sel!(performMiniaturize:), "m", None, 0, None);
        mk_item(&win_menu, "Zoom", sel!(performZoom:), "", None, 0, None);
        win_menu.addItem(&NSMenuItem::separatorItem(mtm));
        mk_item(&win_menu, "Activity Monitor", sel!(menuShowMainWindow:), "1", None, 0, Some(owner));
        mk_item(&win_menu, "CPU Usage", sel!(menuShowCpuUsage:), "2", None, 0, Some(owner));
        mk_item(&win_menu, "CPU History", sel!(menuShowCpuHistory:), "3", None, 0, Some(owner));
        mk_item(&win_menu, "GPU History", sel!(menuShowGpuHistory:), "4", None, 0, Some(owner));
        mk_item(&win_menu, "Apple Silicon HUD", sel!(menuShowAppleSiliconHud:), "5", None, 0, Some(owner));
        win_menu.addItem(&NSMenuItem::separatorItem(mtm));
        mk_item(
            &win_menu,
            "Keep CPU Windows on Top",
            sel!(menuToggleKeepCpuOnTop:),
            "",
            None,
            3001,
            Some(owner),
        );
        win_menu.addItem(&NSMenuItem::separatorItem(mtm));
        mk_item(
            &win_menu,
            "Next Tab",
            sel!(nextTab:),
            "]",
            Some(NSEventModifierFlags::Command | NSEventModifierFlags::Shift),
            0,
            Some(owner),
        );
        mk_item(
            &win_menu,
            "Previous Tab",
            sel!(prevTab:),
            "[",
            Some(NSEventModifierFlags::Command | NSEventModifierFlags::Shift),
            0,
            Some(owner),
        );
        for tab in TabKind::ALL {
            mk_item(
                &win_menu,
                &format!("{} Tab", tab.title()),
                sel!(selectTabFromMenu:),
                &format!("{}", (tab as usize) + 1),
                Some(NSEventModifierFlags::Control),
                4000 + tab as isize,
                Some(owner),
            );
        }

        // 6. Help Menu
        let help_menu = add_menu("Help", 0);
        mk_item(&help_menu, "About Activity Monitor", sel!(menuAbout:), "", None, 0, Some(owner));

        app.setMainMenu(Some(&menubar));
    }

    fn build_dock_menu(&self, mtm: MainThreadMarker) -> Retained<NSMenu> {
        let owner: &AnyObject = self.as_ref();
        let dock_mode = self.ivars().state.borrow().dock_mode;
        let menu = NSMenu::initWithTitle(mtm.alloc(), &NSString::from_str("Dock"));

        let mk = |m: &NSMenu, title: &str, act: objc2::runtime::Sel, tag: isize, checked: bool| {
            let mi = unsafe {
                NSMenuItem::initWithTitle_action_keyEquivalent(
                    mtm.alloc(),
                    &NSString::from_str(title),
                    Some(act),
                    &NSString::from_str(""),
                )
            };
            mi.setTag(tag);
            mi.setState(if checked { 1 } else { 0 });
            unsafe { mi.setTarget(Some(owner)) };
            m.addItem(&mi);
        };

        mk(&menu, "Show Activity Monitor", sel!(menuShowMainWindow:), 0, false);
        menu.addItem(&NSMenuItem::separatorItem(mtm));

        // Monitors submenu
        let mon_item = unsafe {
            NSMenuItem::initWithTitle_action_keyEquivalent(
                mtm.alloc(),
                &NSString::from_str("Monitors"),
                None,
                &NSString::from_str(""),
            )
        };
        let mon_sub = NSMenu::initWithTitle(mtm.alloc(), &NSString::from_str("Monitors"));
        mk(&mon_sub, "Show CPU Usage", sel!(menuShowCpuUsage:), 0, false);
        mk(&mon_sub, "Show CPU History", sel!(menuShowCpuHistory:), 0, false);
        mk(&mon_sub, "Show GPU History", sel!(menuShowGpuHistory:), 0, false);
        mk(&mon_sub, "Show Apple Silicon HUD", sel!(menuShowAppleSiliconHud:), 0, false);
        mon_item.setSubmenu(Some(&mon_sub));
        menu.addItem(&mon_item);

        // Dock Icon submenu
        let di_item = unsafe {
            NSMenuItem::initWithTitle_action_keyEquivalent(
                mtm.alloc(),
                &NSString::from_str("Dock Icon"),
                None,
                &NSString::from_str(""),
            )
        };
        let di_sub = NSMenu::initWithTitle(mtm.alloc(), &NSString::from_str("Dock Icon"));
        for (label, dm) in [
            ("Show Application Icon", DockIconMode::ApplicationIcon),
            ("Show CPU Usage", DockIconMode::CpuUsage),
            ("Show CPU History", DockIconMode::CpuHistory),
            ("Show Network Usage", DockIconMode::NetworkUsage),
            ("Show Disk Activity", DockIconMode::DiskActivity),
        ] {
            mk(&di_sub, label, sel!(menuDockIconMode:), dm as isize, dm == dock_mode);
        }
        di_item.setSubmenu(Some(&di_sub));
        menu.addItem(&di_item);

        menu
    }

    fn sync_dynamic_menu(&self, mtm: MainThreadMarker, menu: &NSMenu) {
        let title = menu.title().to_string();
        let owner: &AnyObject = self.as_ref();
        let (filter_tag, active_tab, interval_ms, dock_tag, paused, deltas, smooth, mb_on, hold_spikes, keep_top, active_cols) = {
            let st = self.ivars().state.borrow();
            let ft = match st.filter_mode {
                FilterMode::AllProcesses => 0,
                FilterMode::AllProcessesHierarchical => 1,
                FilterMode::MyProcesses => 2,
                FilterMode::SystemProcesses => 3,
                FilterMode::OtherUsersProcesses => 4,
                FilterMode::ActiveProcesses => 5,
                FilterMode::InactiveProcesses => 6,
                FilterMode::WindowedProcesses => 7,
                FilterMode::SelectedProcesses => 8,
                FilterMode::GpuProcesses => 9,
                FilterMode::RecentActiveApps => 10,
            };
            let deltas = st.table.as_ref().map(|t| t.is_showing_deltas()).unwrap_or(false);
            let cols = st.table.as_ref().map(|t| t.active_columns()).unwrap_or_default();
            (
                ft,
                st.active_tab,
                st.interval.millis() as isize,
                st.dock_mode as isize,
                st.paused,
                deltas,
                st.smooth_graphs,
                st.menubar_meter_enabled,
                st.hold_exited_spikes,
                st.keep_cpu_on_top,
                cols,
            )
        };

        match title.as_str() {
            "View" => {
                for i in 0..menu.numberOfItems() {
                    if let Some(mi) = menu.itemAtIndex(i) {
                        let tag = mi.tag();
                        if (0..=10).contains(&tag) && mi.action() == Some(sel!(menuFilterMode:)) {
                            mi.setState(if tag == filter_tag { 1 } else { 0 });
                        } else if tag == 2001 {
                            mi.setState(if paused { 1 } else { 0 });
                        } else if tag == 2002 {
                            mi.setState(if deltas { 1 } else { 0 });
                        } else if tag == 2003 {
                            mi.setState(if smooth { 1 } else { 0 });
                        } else if tag == 2004 {
                            mi.setState(if mb_on { 1 } else { 0 });
                        } else if tag == 2005 {
                            mi.setState(if hold_spikes { 1 } else { 0 });
                        }
                    }
                }
            }
            "Columns" => {
                menu.removeAllItems();
                for &avail in active_tab.available_columns() {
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
                    mi.setState(if active_cols.contains(&avail) { 1 } else { 0 });
                    unsafe { mi.setTarget(Some(owner)) };
                    menu.addItem(&mi);
                }
            }
            "Update Frequency" => {
                for i in 0..menu.numberOfItems() {
                    if let Some(mi) = menu.itemAtIndex(i) {
                        mi.setState(if mi.tag() == interval_ms { 1 } else { 0 });
                    }
                }
            }
            "Dock Icon" => {
                for i in 0..menu.numberOfItems() {
                    if let Some(mi) = menu.itemAtIndex(i) {
                        mi.setState(if mi.tag() == dock_tag { 1 } else { 0 });
                    }
                }
            }
            "Window" => {
                for i in 0..menu.numberOfItems() {
                    if let Some(mi) = menu.itemAtIndex(i) {
                        let tag = mi.tag();
                        if tag == 3001 {
                            mi.setState(if keep_top { 1 } else { 0 });
                        } else if (4000..=4004).contains(&tag) {
                            mi.setState(if tag == 4000 + active_tab as isize { 1 } else { 0 });
                        }
                    }
                }
            }
            _ => {}
        }
    }

    fn with_monitors<R>(&self, f: impl FnOnce(&mut AuxiliaryMonitors) -> R) -> Option<R> {
        let mut mon = self.ivars().monitors.borrow_mut().take()?;
        let res = f(&mut mon);
        *self.ivars().monitors.borrow_mut() = Some(mon);
        Some(res)
    }

    fn sync_idle_and_mask(&self) {
        let insp_panels: Vec<_> = self
            .ivars()
            .inspectors
            .borrow()
            .values()
            .map(|r| r.borrow().panel.clone())
            .collect();
        let has_inspector = insp_panels.iter().any(|p| p.isVisible());

        let (has_monitor, gpu_hist_open, hud_open) = self
            .with_monitors(|mon| {
                (
                    mon.has_visible_monitor(),
                    mon.is_gpu_history_visible(),
                    mon.is_apple_silicon_hud_visible(),
                )
            })
            .unwrap_or((false, false, false));

        let menubar_on = self.ivars().menubar.borrow().is_enabled();
        let (dock_mode, should_sleep, main_visible, app_active, table) = {
            let mut st = self.ivars().state.borrow_mut();
            st.last_monitor_visibility = (has_monitor, gpu_hist_open, hud_open);
            if st.sampler.is_none() {
                return;
            }
            let live_dock = st.dock_mode != DockIconMode::ApplicationIcon;
            let main_vis = st.always_sample || (!st.app_hidden && !st.main_occluded);
            let sleep = !main_vis
                && !live_dock
                && !menubar_on
                && !has_inspector
                && !has_monitor;
            (st.dock_mode, sleep, main_vis, st.app_active, st.table.clone())
        };

        let (mask, hint) = match table {
            Some(ref t) => (
                Some(t.compute_sample_mask(
                    main_visible,
                    has_inspector,
                    gpu_hist_open,
                    hud_open,
                    dock_mode == DockIconMode::DiskActivity,
                    dock_mode == DockIconMode::NetworkUsage,
                    menubar_on,
                )),
                Some(t.current_policy_hint()),
            ),
            None => (None, None),
        };

        {
            let st = self.ivars().state.borrow();
            if let Some(ref sampler) = st.sampler {
                sampler.set_app_active(app_active);
                sampler.set_occluded_sleep(should_sleep);
                sampler.set_hold_exited_spikes(st.hold_exited_spikes);
                if let Some(h) = hint {
                    sampler.set_policy_hint(h);
                }
                if let Some(m) = mask {
                    sampler.set_sample_mask(m);
                }
            }
        }
        self.sync_display_link();
    }

    /// Starts or pauses the ProMotion 120 Hz `CADisplayLink` so smooth graphs run at
    /// adaptive 15–120 Hz ONLY when enabled + focused + visible + unpaused, and sleep at 0 Hz otherwise.
    fn sync_display_link(&self) {
        let (smooth_enabled, want_active, existing_dl, bottom_opt) = {
            let mut st = self.ivars().state.borrow_mut();
            let smooth = st.smooth_graphs && !st.headless_fuzz;
            let active = should_run_display_link(
                st.smooth_graphs,
                st.headless_fuzz,
                st.app_active,
                st.paused,
                st.app_hidden,
                st.main_occluded,
                st.low_power_mode,
            );
            // If user toggled Smooth 120Hz Graphs OFF, immediately detach & invalidate the
            // display link so it releases its strong target reference to AppController.
            let taken_if_off = if !smooth { st.display_link.take() } else { None };
            if let Some(old_link) = taken_if_off {
                drop(st);
                unsafe {
                    let _: () = msg_send![&*old_link, invalidate];
                }
                return;
            }
            (smooth, active, st.display_link.clone(), st.bottom.clone())
        };
        let _ = smooth_enabled;

        if let Some(link) = existing_dl {
            unsafe {
                let _: () = msg_send![&*link, setPaused: !want_active];
            }
            return;
        }
        if !want_active {
            return;
        }
        let Some(bottom) = bottom_opt else { return };
        let view_obj: &AnyObject = bottom.root.as_ref();
        let target_obj: &AnyObject = self.as_ref();
        unsafe {
            let dl_sel = sel!(displayLinkWithTarget:selector:);
            let responds: bool = msg_send![view_obj, respondsToSelector: dl_sel];
            if !responds {
                return;
            }
            let link_opt: Option<Retained<AnyObject>> = msg_send![
                view_obj,
                displayLinkWithTarget: target_obj,
                selector: sel!(displayLinkTick:)
            ];
            if let Some(link) = link_opt {
                let range_sel = sel!(setPreferredFrameRateRange:);
                let has_range: bool = msg_send![&*link, respondsToSelector: range_sel];
                if has_range {
                    let range = CAFrameRateRange {
                        minimum: 15.0,
                        maximum: 120.0,
                        preferred: 60.0,
                    };
                    let _: () = msg_send![&*link, setPreferredFrameRateRange: range];
                }
                let rl = NSRunLoop::mainRunLoop();
                let _: () = msg_send![&*link, addToRunLoop: &*rl, forMode: NSRunLoopCommonModes];
                self.ivars().state.borrow_mut().display_link = Some(link);
            }
        }
    }

    fn switch_tab(&self, mtm: MainThreadMarker, tab: TabKind) {
        Prefs::save_tab(tab);
        let owner: &AnyObject = self.as_ref();
        // Extract handles and DROP state borrow BEFORE mutating AppKit views!
        let (seg, table, bottom) = {
            let mut st = self.ivars().state.borrow_mut();
            st.active_tab = tab;
            if tab == TabKind::Network {
                if let Some(ref s) = st.sampler {
                    s.enable_per_proc_network();
                }
            }
            (st.tab_control.clone(), st.table.clone(), st.bottom.clone())
        };
        // Commit column swap, sort reload, and footer switch in ONE atomic zero-animation frame!
        NSAnimationContext::beginGrouping();
        let ctx = NSAnimationContext::currentContext();
        ctx.setDuration(0.0);
        ctx.setAllowsImplicitAnimation(false);
        if let Some(seg) = seg {
            seg.setSelectedSegment(tab as isize);
        }
        if let Some(t) = table {
            t.set_tab(mtm, tab, owner);
        }
        if let Some(b) = bottom {
            b.set_tab(tab);
        }
        self.sync_idle_and_mask();
        self.reapply_snapshot_now(mtm);
        NSAnimationContext::endGrouping();
    }

    fn update_window_subtitle(&self) {
        let (win, text_opt) = {
            let mut st = self.ivars().state.borrow_mut();
            let mut s = st.filter_mode.label().to_string();
            if st.table.as_ref().is_some_and(|t| t.is_showing_deltas()) {
                s.push_str(" (Deltas)");
            }
            if st.paused {
                s.push_str(" — Paused");
            }
            let pi = NSProcessInfo::processInfo();
            if pi.isLowPowerModeEnabled() {
                s.push_str(" • Low Power");
            }
            match pi.thermalState() {
                NSProcessInfoThermalState::Fair => s.push_str(" • Thermal: Fair"),
                NSProcessInfoThermalState::Serious => s.push_str(" • Thermal: Serious"),
                NSProcessInfoThermalState::Critical => s.push_str(" • Thermal: Critical"),
                _ => {}
            }
            if unsafe { libc::geteuid() == 0 } {
                s.push_str(" • Elevated");
            }
            let changed = if st.last_subtitle != s {
                st.last_subtitle = s.clone();
                Some(s)
            } else {
                None
            };
            (st.window.clone(), changed)
        };
        if let (Some(w), Some(text)) = (win, text_opt) {
            w.setSubtitle(&NSString::from_str(&text));
        }
    }

    fn capture_selected_and_freeze(&self) -> (Vec<ActionTarget>, Option<FreezeToken>) {
        let table = self.ivars().state.borrow().table.clone();
        let Some(t) = table else {
            return (Vec::new(), None);
        };
        let tok = t.freeze();
        let targets = t.capture_selected_targets();
        (targets, Some(tok))
    }

    fn unfreeze_opt(&self, tok: Option<FreezeToken>) {
        if let Some(token) = tok {
            let table = self.ivars().state.borrow().table.clone();
            if let Some(t) = table {
                t.unfreeze(token);
            }
        }
    }

    fn open_inspector_for_row(&self, mtm: MainThreadMarker, row: &crate::model::ProcessRow) {
        let owner: &AnyObject = self.as_ref();
        let headless = self.ivars().state.borrow().headless_fuzz;
        let existing_panel = {
            self.ivars()
                .inspectors
                .borrow()
                .values()
                .find(|insp| insp.borrow().key == row.key)
                .map(|insp| insp.borrow().panel.clone())
        };
        if let Some(panel) = existing_panel {
            if !headless {
                panel.makeKeyAndOrderFront(None);
            }
            return;
        }

        let (table, tag) = {
            let mut st = self.ivars().state.borrow_mut();
            let tag = st.next_inspector_tag;
            st.next_inspector_tag += 1;
            (st.table.clone(), tag)
        };
        let parent_name = table
            .as_ref()
            .and_then(|t| t.row_for_pid(row.ppid))
            .map(|p| p.name.to_string());
        let icon = table.as_ref().and_then(|t| t.icon_for_row(row));

        let insp = InspectorWindow::open(
            mtm,
            row,
            parent_name.as_deref(),
            icon.as_deref(),
            owner,
            tag,
        );
        if headless {
            insp.panel.orderOut(None);
        }
        self.ivars()
            .inspectors
            .borrow_mut()
            .insert(tag, Rc::new(RefCell::new(insp)));
        self.sync_idle_and_mask();
    }

    fn handle_system_power_or_thermal_on_main(&self) {
        autoreleasepool(|_| {
            let lpm = NSProcessInfo::processInfo().isLowPowerModeEnabled();
            {
                let mut st = self.ivars().state.borrow_mut();
                st.low_power_mode = lpm;
                if let Some(ref s) = st.sampler {
                    s.set_low_power_mode(lpm);
                }
            }
            self.sync_display_link();
            self.update_window_subtitle();
        });
    }

    fn handle_workspace_apps_on_main(&self) {
        autoreleasepool(|_| {
            let (wpids, anames) = collect_workspace_apps();
            if let Some(ref s) = self.ivars().state.borrow().sampler {
                s.update_workspace_apps(wpids, anames);
            }
        });
    }

    fn reapply_snapshot_now(&self, mtm: MainThreadMarker) {
        let snap = {
            let st = self.ivars().state.borrow();
            if let (Some(s), Some(t)) = (&st.sampler, &st.table) {
                s.set_policy_hint(t.current_policy_hint());
            }
            st.latest_snap.clone()
        };
        if let Some(s) = snap {
            self.apply_snapshot_to_ui(mtm, &s);
        }
    }

    pub fn on_snapshot_ready(&self) {
        autoreleasepool(|_| {
            self.on_snapshot_ready_inner();
        });
    }

    fn on_snapshot_ready_inner(&self) {
        let mtm = MainThreadMarker::from(self);
        let snap_opt = {
            let st = self.ivars().state.borrow();
            st.sampler.as_ref().and_then(|s| s.take_latest())
        };
        let Some(snap) = snap_opt else { return };
        {
            let mut st = self.ivars().state.borrow_mut();
            st.latest_snap = Some(Arc::clone(&snap));
            st.snap_count = st.snap_count.wrapping_add(1);
            st.last_snap_time = Instant::now();
            // Zero-jank ProMotion 120 Hz scrolling: defer table updates during live momentum scroll!
            if st.in_live_scroll {
                st.deferred_scroll_snap = Some(Arc::clone(&snap));
                return;
            }
        }
        self.apply_snapshot_to_ui(mtm, &snap);
    }

    fn apply_snapshot_to_ui(&self, mtm: MainThreadMarker, snap: &Arc<SystemSnapshot>) {
        // Extract handles and DROP every RefCell borrow BEFORE calling AppKit!
        let (main_visible, dock_mode, table, bottom) = {
            let st = self.ivars().state.borrow();
            (
                st.always_sample || (!st.app_hidden && !st.main_occluded),
                st.dock_mode,
                st.table.clone(),
                st.bottom.clone(),
            )
        };
        if main_visible {
            if let Some(table) = table {
                table.apply_snapshot(mtm, snap);
            }
            if let Some(bottom) = bottom {
                bottom.update(snap);
            }
        }
        let monitor_vis = self
            .with_monitors(|mon| {
                mon.update(mtm, snap, dock_mode);
                (
                    mon.has_visible_monitor(),
                    mon.is_gpu_history_visible(),
                    mon.is_apple_silicon_hud_visible(),
                )
            })
            .unwrap_or((false, false, false));
        let monitor_visibility_changed = {
            let mut st = self.ivars().state.borrow_mut();
            if st.last_monitor_visibility != monitor_vis {
                st.last_monitor_visibility = monitor_vis;
                true
            } else {
                false
            }
        };
        self.ivars().menubar.borrow().update(mtm, snap);

        // Snapshot inspector entries outside borrow before calling panel.isVisible / update.
        let insp_list: Vec<(isize, Rc<RefCell<InspectorWindow>>)> = self
            .ivars()
            .inspectors
            .borrow()
            .iter()
            .map(|(&k, v)| (k, Rc::clone(v)))
            .collect();
        let mut closed_tags = Vec::new();
        for (tag, insp_rc) in insp_list {
            let visible = insp_rc.borrow().panel.isVisible();
            if visible {
                if let Ok(mut insp) = insp_rc.try_borrow_mut() {
                    insp.update_from_snapshot(snap);
                }
            } else {
                closed_tags.push(tag);
            }
        }
        let inspector_count_changed = !closed_tags.is_empty();
        if inspector_count_changed {
            let mut insps = self.ivars().inspectors.borrow_mut();
            for tag in closed_tags {
                insps.remove(&tag);
            }
        }

        // Snapshot sample windows outside borrow before calling panel.isVisible().
        let sw_list: Vec<Rc<SampleViewerWindow>> = self.ivars().sample_windows.borrow().clone();
        let kept: Vec<Rc<SampleViewerWindow>> = sw_list
            .into_iter()
            .filter(|w| w.panel.isVisible())
            .collect();
        *self.ivars().sample_windows.borrow_mut() = kept;

        if inspector_count_changed || monitor_visibility_changed {
            self.sync_idle_and_mask();
        }
    }

    // -----------------------------------------------------------------------
    // Internal Headless AppKit Fuzzer Hooks (compiled ONLY with `ui-fuzzer`)
    // -----------------------------------------------------------------------

    #[cfg(feature = "ui-fuzzer")]
    pub(crate) fn new_for_fuzz(mtm: MainThreadMarker, with_live_sampler: bool) -> Retained<Self> {
        let prewarmed_sampler = if with_live_sampler {
            Some(SamplerHandle::start_prewarm(
                UpdateInterval::UltraFast,
                crate::sys::SampleMask::cpu_minimal(),
            ))
        } else {
            None
        };
        let ctrl = Self::new(
            mtm,
            StartupConfig {
                tab: TabKind::Memory,
                interval: UpdateInterval::UltraFast,
                prewarmed_sampler,
                always_sample: true,
            },
        );
        ctrl.ivars().state.borrow_mut().headless_fuzz = true;
        ctrl.setup_ui(mtm);
        ctrl
    }

    #[cfg(feature = "ui-fuzzer")]
    pub(crate) fn fuzz_active_tab(&self) -> TabKind {
        self.ivars().state.borrow().active_tab
    }

    #[cfg(feature = "ui-fuzzer")]
    pub(crate) fn fuzz_is_paused(&self) -> bool {
        self.ivars().state.borrow().paused
    }

    #[cfg(feature = "ui-fuzzer")]
    pub(crate) fn fuzz_window(&self) -> Option<Retained<NSWindow>> {
        self.ivars().state.borrow().window.clone()
    }

    #[cfg(feature = "ui-fuzzer")]
    pub(crate) fn fuzz_tab_control(&self) -> Option<Retained<NSSegmentedControl>> {
        self.ivars().state.borrow().tab_control.clone()
    }

    #[cfg(feature = "ui-fuzzer")]
    pub(crate) fn fuzz_search_field(&self) -> Option<Retained<NSSearchField>> {
        self.ivars().state.borrow().search_field.clone()
    }

    #[cfg(feature = "ui-fuzzer")]
    pub(crate) fn fuzz_table(&self) -> Option<Rc<ProcessTable>> {
        self.ivars().state.borrow().table.clone()
    }

    #[cfg(feature = "ui-fuzzer")]
    pub(crate) fn fuzz_bottom(&self) -> Option<Rc<BottomPanel>> {
        self.ivars().state.borrow().bottom.clone()
    }

    #[cfg(feature = "ui-fuzzer")]
    pub(crate) fn fuzz_apply_snapshot(&self, mtm: MainThreadMarker, snap: Arc<SystemSnapshot>) {
        self.ivars().state.borrow_mut().latest_snap = Some(Arc::clone(&snap));
        self.apply_snapshot_to_ui(mtm, &snap);
    }

    #[cfg(feature = "ui-fuzzer")]
    pub(crate) fn fuzz_open_inspector_first_row(&self, mtm: MainThreadMarker) {
        let row = self
            .ivars()
            .state
            .borrow()
            .latest_snap
            .as_ref()
            .and_then(|s| s.process_rows().first().cloned());
        if let Some(r) = row {
            self.open_inspector_for_row(mtm, &r);
            let insps: Vec<_> = self.ivars().inspectors.borrow().values().cloned().collect();
            for insp in insps {
                insp.borrow().apply_fd_filter();
            }
        }
    }

    #[cfg(feature = "ui-fuzzer")]
    pub(crate) fn fuzz_close_aux_windows(&self) {
        let insps: Vec<_> = self.ivars().inspectors.borrow().values().cloned().collect();
        for insp in insps {
            insp.borrow().panel.orderOut(None);
        }
        self.ivars().inspectors.borrow_mut().clear();
        self.with_monitors(|mon| {
            mon.set_keep_on_top(false);
            mon.close_all();
        });
        self.sync_idle_and_mask();
    }

    #[cfg(feature = "ui-fuzzer")]
    pub(crate) fn fuzz_verify_invariants(&self, ctx: &str) {
        let (active_tab, seg, table) = {
            let st = self.ivars().state.borrow();
            (st.active_tab, st.tab_control.clone(), st.table.clone())
        };
        if let Some(s) = seg {
            assert_eq!(
                s.selectedSegment(),
                active_tab as isize,
                "[{ctx}] NSSegmentedControl out of sync with active_tab {active_tab:?}"
            );
        }
        if let Some(t) = table {
            let expected_cols = t.active_columns();
            let actual_cols = t.outline.tableColumns();
            assert_eq!(
                actual_cols.count(),
                expected_cols.len(),
                "[{ctx}] outline tableColumns count mismatch: actual={} expected={}",
                actual_cols.count(),
                expected_cols.len()
            );
            let oc = unsafe { t.outline.outlineTableColumn() }
                .expect("outlineTableColumn must always be set");
            assert_eq!(
                oc.identifier().to_string(),
                ColumnId::ProcessName.id(),
                "[{ctx}] outlineTableColumn must always be ProcessName"
            );
            assert_eq!(
                actual_cols.objectAtIndex(0).identifier().to_string(),
                ColumnId::ProcessName.id(),
                "[{ctx}] column 0 must always be ProcessName"
            );
            assert_eq!(
                t.delegate.ivars().in_reload_depth.get(),
                0,
                "[{ctx}] in_reload_depth leaked non-zero!"
            );
            let native_keys = t.outline_visible_keys();
            let uniq: HashSet<_> = native_keys.iter().copied().collect();
            assert_eq!(
                uniq.len(),
                native_keys.len(),
                "[{ctx}] duplicate logical ProcKey in native NSOutlineView!"
            );
            let (is_hier, tree_keys) = {
                let st = t.delegate.ivars().state.borrow();
                (st.tree.committed_hierarchical(), st.tree.visible_keys())
            };
            if !is_hier {
                assert_eq!(
                    native_keys, tree_keys,
                    "[{ctx}] native NSOutlineView itemAtRow: sequence diverged from TreeState!"
                );
            }
        }
    }

    #[cfg(feature = "ui-fuzzer")]
    pub(crate) fn fuzz_has_display_link(&self) -> bool {
        self.ivars().state.borrow().display_link.is_some()
    }

    #[cfg(feature = "ui-fuzzer")]
    pub(crate) fn fuzz_has_deferred_scroll_snap(&self) -> bool {
        self.ivars().state.borrow().deferred_scroll_snap.is_some()
    }

    #[cfg(feature = "ui-fuzzer")]
    pub(crate) fn fuzz_open_inspector_for_row(
        &self,
        mtm: MainThreadMarker,
        row: &crate::model::ProcessRow,
    ) -> Rc<RefCell<InspectorWindow>> {
        let owner: &AnyObject = self.as_ref();
        let tag = {
            let mut st = self.ivars().state.borrow_mut();
            let t = st.next_inspector_tag;
            st.next_inspector_tag += 1;
            t
        };
        let insp = InspectorWindow::open(mtm, row, Some("bash"), None, owner, tag);
        insp.panel.orderOut(None);
        let rc = Rc::new(RefCell::new(insp));
        self.ivars().inspectors.borrow_mut().insert(tag, Rc::clone(&rc));
        rc
    }

    #[cfg(feature = "ui-fuzzer")]
    pub(crate) fn fuzz_show_all_monitors(
        &self,
        mtm: MainThreadMarker,
        topo: &crate::model::CpuTopology,
    ) -> Vec<(&'static str, Retained<objc2_app_kit::NSPanel>)> {
        let mut out = Vec::new();
        self.with_monitors(|mon| {
            let p1 = mon.show_cpu_usage(mtm, topo);
            p1.orderOut(None);
            out.push(("CpuUsage", p1));
            let p2 = mon.show_cpu_history(mtm, topo);
            p2.orderOut(None);
            out.push(("CpuHistory", p2));
            let p3 = mon.show_gpu_history(mtm);
            p3.orderOut(None);
            out.push(("GpuHistory", p3));
            let p4 = mon.show_apple_silicon_hud(mtm);
            p4.orderOut(None);
            out.push(("AppleSiliconHud", p4));
        });
        out
    }

    #[cfg(feature = "ui-fuzzer")]
    pub(crate) fn fuzz_exercise_inspector_buttons(&self, mtm: MainThreadMarker) {
        let tags: Vec<isize> = self.ivars().inspectors.borrow().keys().copied().collect();
        let ctrl_obj: &AnyObject = self.as_ref();
        for tag in tags {
            let btn = NSButton::initWithFrame(
                mtm.alloc(),
                CGRect::new(CGPoint::ZERO, CGSize::new(60.0, 24.0)),
            );
            btn.setTag(tag);
            let sf = NSSearchField::initWithFrame(
                mtm.alloc(),
                CGRect::new(CGPoint::ZERO, CGSize::new(120.0, 22.0)),
            );
            sf.setTag(tag);
            sf.setStringValue(&NSString::from_str("dylib"));
            unsafe {
                let _: () = msg_send![ctrl_obj, inspectorFilterFds: &*sf];
                let _: () = msg_send![ctrl_obj, inspectorRefreshFds: &*btn];
                let _: () = msg_send![ctrl_obj, inspectorCopyFds: &*btn];
                let _: () = msg_send![ctrl_obj, inspectorInspectParent: &*btn];
            }
        }
    }

    #[cfg(feature = "ui-fuzzer")]
    pub(crate) fn fuzz_teardown(&self) {
        let ws_nc = NSWorkspace::sharedWorkspace().notificationCenter();
        let def_nc = NSNotificationCenter::defaultCenter();
        unsafe {
            ws_nc.removeObserver(self);
            def_nc.removeObserver(self);
        }
        self.ivars().menubar.borrow_mut().disable();
        invalidate_notification_gates(
            &self.ivars().thermal_gate,
            &self.ivars().workspace_gate,
        );
        let (win, table, dl) = {
            let mut st = self.ivars().state.borrow_mut();
            if let Some(gate) = st.callback_gate.take() {
                gate.invalidate();
            }
            st.sampler.take();
            st.deferred_scroll_snap = None;
            (st.window.clone(), st.table.clone(), st.display_link.take())
        };
        if let Some(link) = dl {
            unsafe {
                let _: () = msg_send![&*link, invalidate];
            }
        }
        if let Some(t) = table {
            t.detach_delegates();
        }
        if let Some(w) = win {
            w.setDelegate(None);
            w.orderOut(None);
        }
        self.ivars().inspectors.borrow_mut().clear();
        self.ivars().sample_windows.borrow_mut().clear();
    }
}

extern "C" fn on_snapshot_ready_trampoline(ctx: *mut c_void) {
    if ctx.is_null() {
        return;
    }
    let ctrl = unsafe { &*(ctx as *const AppController) };
    ctrl.on_snapshot_ready();
}

extern "C" fn on_thermal_or_power_trampoline(ctx: *mut c_void) {
    if ctx.is_null() {
        return;
    }
    let ctrl = unsafe { &*(ctx as *const AppController) };
    ctrl.handle_system_power_or_thermal_on_main();
}

extern "C" fn on_workspace_apps_trampoline(ctx: *mut c_void) {
    if ctx.is_null() {
        return;
    }
    let ctrl = unsafe { &*(ctx as *const AppController) };
    ctrl.handle_workspace_apps_on_main();
}

fn make_symbol_button(
    mtm: MainThreadMarker,
    symbol: &str,
    fallback_title: &str,
    target: &AnyObject,
    action: objc2::runtime::Sel,
) -> Retained<NSButton> {
    let img = NSImage::imageWithSystemSymbolName_accessibilityDescription(
        &NSString::from_str(symbol),
        Some(&NSString::from_str(fallback_title)),
    );
    let btn = if let Some(icon) = img {
        unsafe { NSButton::buttonWithImage_target_action(&icon, Some(target), Some(action), mtm) }
    } else {
        unsafe {
            NSButton::buttonWithTitle_target_action(
                &NSString::from_str(fallback_title),
                Some(target),
                Some(action),
                mtm,
            )
        }
    };
    btn.setBezelStyle(NSBezelStyle::Toolbar);
    btn
}

fn collect_workspace_apps() -> (HashSet<i32>, HashMap<i32, Arc<str>>) {
    let ws = NSWorkspace::sharedWorkspace();
    let apps = ws.runningApplications();
    let mut windowed = HashSet::new();
    let mut names = HashMap::new();
    for i in 0..apps.count() {
        let app = apps.objectAtIndex(i);
        let pid = app.processIdentifier();
        if pid <= 0 {
            continue;
        }
        if app.activationPolicy() == NSApplicationActivationPolicy::Regular {
            windowed.insert(pid);
        }
        if let Some(loc) = app.localizedName() {
            let s = loc.to_string();
            if !s.is_empty() {
                names.insert(pid, Arc::from(s));
            }
        }
    }
    (windowed, names)
}

pub fn run_app(startup: StartupConfig) {
    let mtm = MainThreadMarker::new().expect("activity-rs must run on the main thread");
    let app = NSApplication::sharedApplication(mtm);
    app.setActivationPolicy(NSApplicationActivationPolicy::Regular);

    let controller = AppController::new(mtm, startup);
    app.setDelegate(Some(ProtocolObject::from_ref(&*controller)));
    app.run();
}

#[cfg(test)]
mod tests {
    use super::{invalidate_notification_gates, should_run_display_link};
    use crate::sampler::MainCallbackGate;
    use std::ffi::c_void;
    use std::sync::{Arc, Mutex};

    extern "C" fn dummy_trampoline(_ctx: *mut c_void) {}

    #[test]
    fn display_link_runs_only_when_smooth_focused_visible_unpaused_and_not_lpm() {
        // Active: smooth=true, headless=false, app_active=true, paused=false, hidden=false, occluded=false, lpm=false
        assert!(should_run_display_link(true, false, true, false, false, false, false));

        // Disabled when smooth_graphs is off
        assert!(!should_run_display_link(false, false, true, false, false, false, false));

        // Disabled in headless fuzz mode
        assert!(!should_run_display_link(true, true, true, false, false, false, false));

        // Disabled when app loses focus (visible behind other windows)
        assert!(!should_run_display_link(true, false, false, false, false, false, false));

        // Disabled when paused
        assert!(!should_run_display_link(true, false, true, true, false, false, false));

        // Disabled when app is hidden
        assert!(!should_run_display_link(true, false, true, false, true, false, false));

        // Disabled when main window is occluded/miniaturized
        assert!(!should_run_display_link(true, false, true, false, false, true, false));

        // Disabled when macOS Low Power Mode is enabled
        assert!(!should_run_display_link(true, false, true, false, false, false, true));
    }

    #[test]
    fn teardown_invalidates_existing_notification_gates_in_place() {
        let mut sentinel = 0u8;
        let ctx = (&mut sentinel as *mut u8).cast::<c_void>();
        let orig_thermal = unsafe { MainCallbackGate::new(dummy_trampoline, ctx) };
        let orig_workspace = unsafe { MainCallbackGate::new(dummy_trampoline, ctx) };

        let thermal_slot = Mutex::new(Some(Arc::clone(&orig_thermal)));
        let workspace_slot = Mutex::new(Some(Arc::clone(&orig_workspace)));

        assert!(orig_thermal.is_valid());
        assert!(orig_workspace.is_valid());

        invalidate_notification_gates(&thermal_slot, &workspace_slot);

        // Original gates (potentially still referenced by queued GCD blocks) MUST be invalidated,
        // never orphaned by replacing the mutex slots before taking.
        assert!(!orig_thermal.is_valid());
        assert!(!orig_workspace.is_valid());
        assert!(thermal_slot.lock().unwrap().is_none());
        assert!(workspace_slot.lock().unwrap().is_none());
    }
}
