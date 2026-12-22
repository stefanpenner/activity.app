//! Persistent preferences backed by macOS `NSUserDefaults`.

use crate::model::{ColumnId, DockIconMode, TabKind, UpdateInterval};
use crate::ui::table_policy::FilterMode;
use objc2_foundation::{NSString, NSUserDefaults};
use std::sync::atomic::{AtomicBool, Ordering};

static PERSIST_ENABLED: AtomicBool = AtomicBool::new(true);

pub struct Prefs;

impl Prefs {
    /// Disable `NSUserDefaults` writes during headless UI fuzzing so user preferences stay untouched.
    pub fn set_persist_enabled(enabled: bool) {
        PERSIST_ENABLED.store(enabled, Ordering::Relaxed);
    }

    fn persist_enabled() -> bool {
        PERSIST_ENABLED.load(Ordering::Relaxed)
    }

    fn defaults() -> objc2::rc::Retained<NSUserDefaults> {
        NSUserDefaults::standardUserDefaults()
    }

    pub fn load_tab() -> TabKind {
        let d = Self::defaults();
        let k = NSString::from_str("ActivityRS.ActiveTab");
        TabKind::from_index(d.integerForKey(&k).max(0) as usize)
    }

    pub fn save_tab(tab: TabKind) {
        if !Self::persist_enabled() {
            return;
        }
        let d = Self::defaults();
        let k = NSString::from_str("ActivityRS.ActiveTab");
        d.setInteger_forKey(tab as isize, &k);
    }

    pub fn load_filter_mode() -> FilterMode {
        let d = Self::defaults();
        let k = NSString::from_str("ActivityRS.FilterMode");
        match d.integerForKey(&k) {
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
        }
    }

    pub fn save_filter_mode(mode: FilterMode) {
        if !Self::persist_enabled() {
            return;
        }
        let d = Self::defaults();
        let k = NSString::from_str("ActivityRS.FilterMode");
        let v = match mode {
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
        d.setInteger_forKey(v, &k);
    }

    pub fn load_interval() -> UpdateInterval {
        let d = Self::defaults();
        let k = NSString::from_str("ActivityRS.UpdateIntervalMs");
        let ms = d.integerForKey(&k);
        if ms <= 0 {
            UpdateInterval::VeryOften
        } else {
            UpdateInterval::from_millis(ms as u64)
        }
    }

    pub fn save_interval(interval: UpdateInterval) {
        if !Self::persist_enabled() {
            return;
        }
        let d = Self::defaults();
        let k = NSString::from_str("ActivityRS.UpdateIntervalMs");
        d.setInteger_forKey(interval.millis() as isize, &k);
    }

    pub fn load_dock_mode() -> DockIconMode {
        let d = Self::defaults();
        let k = NSString::from_str("ActivityRS.DockIconMode");
        DockIconMode::from_i64(d.integerForKey(&k) as i64)
    }

    pub fn save_dock_mode(mode: DockIconMode) {
        if !Self::persist_enabled() {
            return;
        }
        let d = Self::defaults();
        let k = NSString::from_str("ActivityRS.DockIconMode");
        d.setInteger_forKey(mode as isize, &k);
    }

    pub fn load_keep_cpu_on_top() -> bool {
        let d = Self::defaults();
        let k = NSString::from_str("ActivityRS.KeepCpuOnTop");
        d.boolForKey(&k)
    }

    pub fn save_keep_cpu_on_top(val: bool) {
        if !Self::persist_enabled() {
            return;
        }
        let d = Self::defaults();
        let k = NSString::from_str("ActivityRS.KeepCpuOnTop");
        d.setBool_forKey(val, &k);
    }

    pub fn load_smooth_graphs() -> bool {
        let d = Self::defaults();
        let k = NSString::from_str("ActivityRS.SmoothGraphs120Hz");
        d.boolForKey(&k)
    }

    pub fn save_smooth_graphs(val: bool) {
        if !Self::persist_enabled() {
            return;
        }
        let d = Self::defaults();
        let k = NSString::from_str("ActivityRS.SmoothGraphs120Hz");
        d.setBool_forKey(val, &k);
    }

    pub fn load_menubar_meter() -> bool {
        let d = Self::defaults();
        let k = NSString::from_str("ActivityRS.MenuBarMeter");
        d.boolForKey(&k)
    }

    pub fn save_menubar_meter(val: bool) {
        if !Self::persist_enabled() {
            return;
        }
        let d = Self::defaults();
        let k = NSString::from_str("ActivityRS.MenuBarMeter");
        d.setBool_forKey(val, &k);
    }

    pub fn load_hold_exited_spikes() -> bool {
        let d = Self::defaults();
        let k = NSString::from_str("ActivityRS.HoldExitedSpikes");
        d.boolForKey(&k)
    }

    pub fn save_hold_exited_spikes(val: bool) {
        if !Self::persist_enabled() {
            return;
        }
        let d = Self::defaults();
        let k = NSString::from_str("ActivityRS.HoldExitedSpikes");
        d.setBool_forKey(val, &k);
    }

    pub fn load_columns(tab: TabKind) -> Vec<ColumnId> {
        let d = Self::defaults();
        let k = NSString::from_str(&format!("ActivityRS.Columns.{}", tab as usize));
        if let Some(s) = d.stringForKey(&k) {
            let rust = s.to_string();
            let mut cols: Vec<ColumnId> = rust
                .split(',')
                .filter_map(ColumnId::from_id)
                .collect();
            if !cols.is_empty() {
                if !cols.contains(&ColumnId::ProcessName) {
                    cols.insert(0, ColumnId::ProcessName);
                }
                return cols;
            }
        }
        tab.default_columns().to_vec()
    }

    pub fn save_columns(tab: TabKind, cols: &[ColumnId]) {
        if !Self::persist_enabled() {
            return;
        }
        let d = Self::defaults();
        let k = NSString::from_str(&format!("ActivityRS.Columns.{}", tab as usize));
        let joined = cols.iter().map(|c| c.id()).collect::<Vec<_>>().join(",");
        let val = NSString::from_str(&joined);
        unsafe { d.setObject_forKey(Some(&*val), &k) };
    }

    pub fn load_sort(tab: TabKind) -> (ColumnId, bool) {
        let d = Self::defaults();
        let k_col = NSString::from_str(&format!("ActivityRS.SortCol.{}", tab as usize));
        let k_asc = NSString::from_str(&format!("ActivityRS.SortAsc.{}", tab as usize));
        if let Some(s) = d.stringForKey(&k_col) {
            if let Some(col) = ColumnId::from_id(&s.to_string()) {
                return (col, d.boolForKey(&k_asc));
            }
        }
        tab.default_sort()
    }

    pub fn save_sort(tab: TabKind, col: ColumnId, asc: bool) {
        if !Self::persist_enabled() {
            return;
        }
        let d = Self::defaults();
        let k_col = NSString::from_str(&format!("ActivityRS.SortCol.{}", tab as usize));
        let k_asc = NSString::from_str(&format!("ActivityRS.SortAsc.{}", tab as usize));
        let val = NSString::from_str(col.id());
        unsafe { d.setObject_forKey(Some(&*val), &k_col) };
        d.setBool_forKey(asc, &k_asc);
    }

    pub fn reset_all_columns() {
        if !Self::persist_enabled() {
            return;
        }
        let d = Self::defaults();
        for tab in TabKind::ALL {
            let k = NSString::from_str(&format!("ActivityRS.Columns.{}", tab as usize));
            d.removeObjectForKey(&k);
        }
    }
}
