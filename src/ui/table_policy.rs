//! Replaceable table presentation policy (explicitly OUTSIDE `src/tcb/`):
//! - FilterMode predicates
//! - Zero-allocation ASCII case-insensitive search & sorting
//! - Bridges domain `ProcessRow`s into the minimal trusted `TreeState`

use crate::model::{ColumnId, ProcessRow};
use crate::tcb::identity::ProcKey;
use crate::tcb::view_state::{TableDiff, TreeNode, TreeState};
use std::cmp::Ordering;
use std::collections::HashSet;

#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash)]
pub enum FilterMode {
    AllProcesses,
    AllProcessesHierarchical,
    MyProcesses,
    SystemProcesses,
    OtherUsersProcesses,
    ActiveProcesses,
    InactiveProcesses,
    WindowedProcesses,
    SelectedProcesses,
    GpuProcesses,
    RecentActiveApps,
}

impl FilterMode {
    pub fn label(self) -> &'static str {
        match self {
            FilterMode::AllProcesses => "All Processes",
            FilterMode::AllProcessesHierarchical => "All Processes, Hierarchically",
            FilterMode::MyProcesses => "My Processes",
            FilterMode::SystemProcesses => "System Processes",
            FilterMode::OtherUsersProcesses => "Other Users' Processes",
            FilterMode::ActiveProcesses => "Active Processes",
            FilterMode::InactiveProcesses => "Inactive Processes",
            FilterMode::WindowedProcesses => "Windowed Processes",
            FilterMode::SelectedProcesses => "Selected Processes",
            FilterMode::GpuProcesses => "GPU Processes",
            FilterMode::RecentActiveApps => "Recent Active Apps",
        }
    }

    pub fn is_hierarchical(self) -> bool {
        matches!(self, FilterMode::AllProcessesHierarchical)
    }
}

/// Zero-allocation ASCII case-insensitive substring match.
pub fn contains_ascii_icase(haystack: &str, needle: &str) -> bool {
    if needle.is_empty() {
        return true;
    }
    let h = haystack.as_bytes();
    let n = needle.as_bytes();
    if n.len() > h.len() {
        return false;
    }
    h.windows(n.len()).any(|w| {
        w.iter()
            .zip(n.iter())
            .all(|(a, b)| a.to_ascii_lowercase() == b.to_ascii_lowercase())
    })
}

/// Zero-allocation ASCII case-insensitive lexicographical comparison.
pub fn cmp_ascii_icase(a: &str, b: &str) -> Ordering {
    for (ba, bb) in a.bytes().zip(b.bytes()) {
        let ord = ba.to_ascii_lowercase().cmp(&bb.to_ascii_lowercase());
        if ord != Ordering::Equal {
            return ord;
        }
    }
    a.len().cmp(&b.len())
}

fn fmt_i32_stack(v: i32, buf: &mut [u8; 16]) -> &str {
    if v == 0 {
        return "0";
    }
    let neg = v < 0;
    let mut n = v.unsigned_abs();
    let mut pos = buf.len();
    while n > 0 {
        pos -= 1;
        buf[pos] = b'0' + (n % 10) as u8;
        n /= 10;
    }
    if neg {
        pos -= 1;
        buf[pos] = b'-';
    }
    std::str::from_utf8(&buf[pos..]).unwrap_or("")
}

pub fn matches_search(row: &ProcessRow, query: &str) -> bool {
    if query.is_empty() {
        return true;
    }
    if contains_ascii_icase(&row.name, query) || contains_ascii_icase(&row.user, query) {
        return true;
    }
    let mut pid_buf = [0u8; 16];
    let pid_str = fmt_i32_stack(row.pid, &mut pid_buf);
    contains_ascii_icase(pid_str, query)
}

pub fn matches_filter(
    row: &ProcessRow,
    mode: FilterMode,
    my_uid: u32,
    pinned_selected: &HashSet<ProcKey>,
) -> bool {
    match mode {
        FilterMode::AllProcesses | FilterMode::AllProcessesHierarchical => true,
        FilterMode::MyProcesses => row.uid == my_uid,
        FilterMode::SystemProcesses => row.uid == 0,
        FilterMode::OtherUsersProcesses => row.uid != my_uid,
        FilterMode::ActiveProcesses => row.cpu_pct.unwrap_or(0.0) >= 0.05,
        FilterMode::InactiveProcesses => row.cpu_pct.unwrap_or(0.0) < 0.05,
        FilterMode::WindowedProcesses => row.is_windowed,
        FilterMode::SelectedProcesses => pinned_selected.contains(&row.key),
        FilterMode::GpuProcesses => {
            row.gpu_time_ns.unwrap_or(0) > 0 || row.gpu_pct.unwrap_or(0.0) > 0.0
        }
        FilterMode::RecentActiveApps => row.is_windowed || row.energy_score.unwrap_or(0.0) > 0.05,
    }
}

pub fn cmp_rows(a: &ProcessRow, b: &ProcessRow, sort_col: ColumnId, sort_asc: bool) -> Ordering {
    let ord = match sort_col {
        ColumnId::ProcessName => cmp_ascii_icase(&a.name, &b.name),
        ColumnId::User => cmp_ascii_icase(&a.user, &b.user),
        ColumnId::Pid => a.pid.cmp(&b.pid),
        ColumnId::Ppid => a.ppid.cmp(&b.ppid),
        _ => {
            let va = a.sort_value(sort_col);
            let vb = b.sort_value(sort_col);
            let fa = if va.is_finite() { va } else { f64::NEG_INFINITY };
            let fb = if vb.is_finite() { vb } else { f64::NEG_INFINITY };
            fa.total_cmp(&fb)
        }
    };
    let directed = if sort_asc { ord } else { ord.reverse() };
    directed.then_with(|| a.pid.cmp(&b.pid))
}

/// Applies replaceable filtering, search, and sorting policy and commits the result
/// into the minimal trusted `TreeState`.
#[allow(clippy::too_many_arguments)]
pub fn apply_table_policy(
    tree: &mut TreeState,
    rows: &[ProcessRow],
    mode: FilterMode,
    sort_col: ColumnId,
    sort_asc: bool,
    search_query: &str,
    my_uid: u32,
    pinned_selected: &HashSet<ProcKey>,
) -> TableDiff {
    let q = search_query.trim();
    if tree.is_frozen() {
        let nodes: Vec<TreeNode> = rows.iter().map(row_to_tree_node).collect();
        return if tree.committed_hierarchical() {
            tree.apply_hierarchy(&nodes, None, false)
        } else {
            tree.apply_flat(&nodes)
        };
    }

    if mode.is_hierarchical() {
        let mut indices: Vec<usize> = (0..rows.len()).collect();
        indices.sort_by(|&i, &j| cmp_rows(&rows[i], &rows[j], sort_col, sort_asc));
        let nodes: Vec<TreeNode> = indices.iter().map(|&i| row_to_tree_node(&rows[i])).collect();
        if q.is_empty() {
            tree.apply_hierarchy(&nodes, None, false)
        } else {
            let direct: Vec<bool> = indices.iter().map(|&i| matches_search(&rows[i], q)).collect();
            tree.apply_hierarchy(&nodes, Some(&direct), true)
        }
    } else {
        let mut indices: Vec<usize> = rows
            .iter()
            .enumerate()
            .filter(|(_, r)| matches_filter(r, mode, my_uid, pinned_selected) && matches_search(r, q))
            .map(|(i, _)| i)
            .collect();
        indices.sort_by(|&i, &j| cmp_rows(&rows[i], &rows[j], sort_col, sort_asc));
        let nodes: Vec<TreeNode> = indices.iter().map(|&i| row_to_tree_node(&rows[i])).collect();
        tree.apply_flat(&nodes)
    }
}

#[inline]
fn row_to_tree_node(r: &ProcessRow) -> TreeNode {
    TreeNode {
        key: r.key,
        ppid: r.ppid,
        parent_start_hint: r.start_abstime,
        lifecycle: r.lifecycle,
    }
}
