//! Replaceable table presentation policy (explicitly OUTSIDE `src/tcb/`):
//! - FilterMode predicates
//! - Zero-allocation ASCII case-insensitive search & sorting
//! - Bridges domain `ProcessRow`s into the minimal trusted `TreeState`

use crate::model::{ColumnId, PrecomputedFlatOrder, ProcessRow};
use crate::tcb::identity::ProcKey;
use crate::tcb::view_state::{TableDiff, TreeNode, TreeState};
use std::cmp::Ordering;
use std::collections::HashSet;
use std::hash::{DefaultHasher, Hash, Hasher};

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

/// Zero-allocation ASCII case-insensitive substring match with ARM64 NEON 16-byte SIMD
/// fast-path on Apple Silicon for long strings (executable paths & full command lines).
pub fn contains_ascii_icase(haystack: &str, needle: &str) -> bool {
    if needle.is_empty() {
        return true;
    }
    let h = haystack.as_bytes();
    let n = needle.as_bytes();
    if n.len() > h.len() {
        return false;
    }
    let first = n[0].to_ascii_lowercase();
    let limit = h.len() - n.len() + 1;

    #[cfg(target_arch = "aarch64")]
    {
        if limit >= 16 {
            // SAFETY: NEON (`asimd`) is architecturally mandatory on all aarch64/Apple Silicon CPUs.
            return unsafe { contains_ascii_icase_neon(h, n, first, limit) };
        }
    }

    for i in 0..limit {
        if h[i].to_ascii_lowercase() == first
            && h[i + 1..i + n.len()]
                .iter()
                .zip(n[1..].iter())
                .all(|(a, b)| a.to_ascii_lowercase() == b.to_ascii_lowercase())
        {
            return true;
        }
    }
    false
}

#[cfg(target_arch = "aarch64")]
#[target_feature(enable = "neon")]
unsafe fn contains_ascii_icase_neon(h: &[u8], n: &[u8], first: u8, limit: usize) -> bool {
    use std::arch::aarch64::*;
    let v_first = vdupq_n_u8(first);
    let v_upper_a = vdupq_n_u8(b'A');
    let v_upper_z = vdupq_n_u8(b'Z');
    let v_case_bit = vdupq_n_u8(0x20);

    let mut i = 0usize;
    while i + 16 <= limit {
        let chunk = unsafe { vld1q_u8(h.as_ptr().add(i)) };
        let is_upper = vandq_u8(vcgeq_u8(chunk, v_upper_a), vcleq_u8(chunk, v_upper_z));
        let lowered = vorrq_u8(chunk, vandq_u8(is_upper, v_case_bit));
        let cmp = vceqq_u8(lowered, v_first);
        if vmaxvq_u8(cmp) != 0 {
            let mut lanes = [0u8; 16];
            unsafe { vst1q_u8(lanes.as_mut_ptr(), cmp) };
            for (lane, &m) in lanes.iter().enumerate() {
                if m != 0 {
                    let pos = i + lane;
                    if h[pos + 1..pos + n.len()]
                        .iter()
                        .zip(n[1..].iter())
                        .all(|(a, b)| a.to_ascii_lowercase() == b.to_ascii_lowercase())
                    {
                        return true;
                    }
                }
            }
        }
        i += 16;
    }
    while i < limit {
        if h[i].to_ascii_lowercase() == first
            && h[i + 1..i + n.len()]
                .iter()
                .zip(n[1..].iter())
                .all(|(a, b)| a.to_ascii_lowercase() == b.to_ascii_lowercase())
        {
            return true;
        }
        i += 1;
    }
    false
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

fn parse_mem_threshold_bytes(s: &str) -> Option<u64> {
    let t = s.trim();
    if t.is_empty() {
        return None;
    }
    let last = t.as_bytes()[t.len() - 1].to_ascii_lowercase();
    let (num_str, mult) = match last {
        b'g' => (&t[..t.len() - 1], 1024.0 * 1024.0 * 1024.0),
        b'm' => (&t[..t.len() - 1], 1024.0 * 1024.0),
        b'k' => (&t[..t.len() - 1], 1024.0),
        _ => (t, 1024.0 * 1024.0), // default MB
    };
    let v: f64 = num_str.trim().parse().ok()?;
    if v.is_finite() && v >= 0.0 {
        Some((v * mult) as u64)
    } else {
        None
    }
}

fn strip_ascii_prefix_icase<'a>(s: &'a str, prefix: &[u8]) -> Option<&'a str> {
    let b = s.as_bytes();
    if b.len() > prefix.len() && b[..prefix.len()].eq_ignore_ascii_case(prefix) {
        Some(&s[prefix.len()..])
    } else {
        None
    }
}

fn matches_single_token(row: &ProcessRow, tok: &str) -> bool {
    if tok.is_empty() {
        return true;
    }
    // Smart numeric & field filters (UTF-8 safe for arbitrary Unicode/emoji queries):
    //   `>50` / `cpu>50`     -> CPU >= 50%
    //   `mem>500` / `mem>1g` -> Memory >= 500 MB / 1 GB
    //   `user:root`          -> User contains `root`
    //   `pid:123`            -> PID contains `123`
    //   `qos:ui`             -> QoS tier contains `ui`
    //   `gpu`                -> GPU active (or name/path contains "gpu")
    if let Some(rest) = tok.strip_prefix('>') {
        if let Ok(min_cpu) = rest.parse::<f64>() {
            return row.cpu_pct.unwrap_or(0.0) >= min_cpu;
        }
    }
    if let Some(rest) = strip_ascii_prefix_icase(tok, b"cpu>") {
        if let Ok(min_cpu) = rest.parse::<f64>() {
            return row.cpu_pct.unwrap_or(0.0) >= min_cpu;
        }
    }
    if let Some(rest) = strip_ascii_prefix_icase(tok, b"mem>") {
        if let Some(min_bytes) = parse_mem_threshold_bytes(rest) {
            return row.phys_footprint.unwrap_or(0) >= min_bytes;
        }
    }
    if let Some(rest) = strip_ascii_prefix_icase(tok, b"user:") {
        return contains_ascii_icase(&row.user, rest);
    }
    if let Some(rest) = strip_ascii_prefix_icase(tok, b"pid:") {
        let mut pid_buf = [0u8; 16];
        let pid_str = fmt_i32_stack(row.pid, &mut pid_buf);
        return contains_ascii_icase(pid_str, rest);
    }
    if let Some(rest) = strip_ascii_prefix_icase(tok, b"qos:") {
        return row
            .qos_tier
            .is_some_and(|q| contains_ascii_icase(q, rest));
    }
    if tok.eq_ignore_ascii_case("gpu")
        && (row.gpu_pct.unwrap_or(0.0) > 0.0 || row.gpu_time_ns.unwrap_or(0) > 0)
    {
        return true;
    }

    if contains_ascii_icase(&row.name, tok) || contains_ascii_icase(&row.user, tok) {
        return true;
    }
    if let Some(ref path) = row.exe_path {
        if contains_ascii_icase(path, tok) {
            return true;
        }
    }
    let mut pid_buf = [0u8; 16];
    let pid_str = fmt_i32_stack(row.pid, &mut pid_buf);
    contains_ascii_icase(pid_str, tok)
}

/// Zero-allocation smart search supporting multi-token AND queries (`clang >20`,
/// `user:root mem>100m`, `qos:bg`, `gpu`) as well as plain name/user/PID/path substrings.
pub fn matches_search(row: &ProcessRow, query: &str) -> bool {
    let q = query.trim();
    if q.is_empty() {
        return true;
    }
    for tok in q.split_ascii_whitespace() {
        if !matches_single_token(row, tok) {
            return false;
        }
    }
    true
}

/// Snapshot of active flat-table filter/sort state shared with the E-core sampler thread
/// so sorting and filtering run off the P-core main thread.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TablePolicyHint {
    pub mode: FilterMode,
    pub sort_col: ColumnId,
    pub sort_asc: bool,
    pub search_query: String,
}

impl TablePolicyHint {
    pub fn hint_hash(&self) -> u64 {
        let mut h = DefaultHasher::new();
        (self.mode as u8).hash(&mut h);
        self.sort_col.hash(&mut h);
        self.sort_asc.hash(&mut h);
        self.search_query.trim().hash(&mut h);
        h.finish()
    }
}

/// Runs flat filter + sort on the E-core sampler thread so the P-core main thread
/// only performs an O(N) commit + visible-row diff.
pub fn precompute_flat_order(
    rows: &[ProcessRow],
    my_uid: u32,
    hint: &TablePolicyHint,
) -> Option<PrecomputedFlatOrder> {
    if hint.mode.is_hierarchical() || hint.mode == FilterMode::SelectedProcesses {
        return None;
    }
    let empty_pinned = HashSet::new();
    let q = hint.search_query.trim();
    let mut indices: Vec<usize> = rows
        .iter()
        .enumerate()
        .filter(|(_, r)| matches_filter(r, hint.mode, my_uid, &empty_pinned) && matches_search(r, q))
        .map(|(i, _)| i)
        .collect();
    indices.sort_by(|&i, &j| cmp_rows(&rows[i], &rows[j], hint.sort_col, hint.sort_asc));
    let nodes: Vec<TreeNode> = indices.iter().map(|&i| row_to_tree_node(&rows[i])).collect();
    Some(PrecomputedFlatOrder {
        hint_hash: hint.hint_hash(),
        nodes,
    })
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
