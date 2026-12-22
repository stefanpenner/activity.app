//! Minimal trusted presentation state machine:
//! - Idempotent freeze tokens (locks committed membership & order by `ProcKey`)
//! - Strictly iterative, cycle-safe hierarchy builder producing the COMPLETE
//!   filtered `children_map` independently of expansion state
//! - Complete structural equality (`visible` + `children_map` + committed mode)
//!
//! Sorting, filtering, search predicates, and formatting policy live outside `src/tcb/`.

use crate::tcb::identity::ProcKey;
use std::collections::{HashMap, HashSet};

#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash)]
pub enum ProcLifecycle {
    Alive,
    Stopped,
    Zombie,
    Terminated,
}

#[derive(Copy, Clone, Debug)]
pub struct TreeNode {
    pub key: ProcKey,
    pub ppid: i32,
    pub parent_start_hint: Option<u64>,
    pub lifecycle: ProcLifecycle,
}

#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct StructuralRow {
    pub key: ProcKey,
    pub parent: Option<ProcKey>,
    pub depth: u16,
    pub has_children: bool,
    pub is_expanded: bool,
}

#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum TableDiff {
    UpdateVisibleInPlace,
    Reload,
}

#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash)]
pub struct FreezeToken(u64);

/// Owned, idempotent freeze token registry (double-release is a safe no-op).
#[derive(Default, Debug)]
pub struct FreezeRegistry {
    next_id: u64,
    active: HashSet<u64>,
}

impl FreezeRegistry {
    pub fn acquire(&mut self) -> FreezeToken {
        self.next_id = self.next_id.wrapping_add(1);
        let id = self.next_id;
        self.active.insert(id);
        FreezeToken(id)
    }

    pub fn release(&mut self, token: FreezeToken) { self.active.remove(&token.0); }
    pub fn is_frozen(&self) -> bool { !self.active.is_empty() }
}

#[derive(Default)]
pub struct TreeState {
    freeze_reg: FreezeRegistry,
    expanded: HashSet<ProcKey>,
    committed_hierarchical: bool,
    visible: Vec<StructuralRow>,
    lifecycles: HashMap<ProcKey, ProcLifecycle>,
    children_map: HashMap<Option<ProcKey>, Vec<ProcKey>>,
}

impl TreeState {
    pub fn new() -> Self { Self::default() }
    pub fn freeze(&mut self) -> FreezeToken { self.freeze_reg.acquire() }
    pub fn unfreeze(&mut self, token: FreezeToken) { self.freeze_reg.release(token); }
    pub fn is_frozen(&self) -> bool { self.freeze_reg.is_frozen() }
    pub fn committed_hierarchical(&self) -> bool { self.committed_hierarchical }
    pub fn is_expanded(&self, key: ProcKey) -> bool { self.expanded.contains(&key) }
    pub fn visible_rows(&self) -> &[StructuralRow] { &self.visible }
    pub fn visible_keys(&self) -> Vec<ProcKey> { self.visible.iter().map(|r| r.key).collect() }
    pub fn row_lifecycle(&self, key: ProcKey) -> Option<ProcLifecycle> { self.lifecycles.get(&key).copied() }

    pub fn set_expanded(&mut self, key: ProcKey, expanded: bool) {
        if expanded { self.expanded.insert(key); } else { self.expanded.remove(&key); }
    }

    pub fn children_of(&self, parent: Option<ProcKey>) -> &[ProcKey] {
        self.children_map.get(&parent).map(Vec::as_slice).unwrap_or(&[])
    }

    fn update_frozen_lifecycles(&mut self, nodes: &[TreeNode]) -> TableDiff {
        let live: HashMap<ProcKey, ProcLifecycle> = nodes.iter().map(|n| (n.key, n.lifecycle)).collect();
        for row in &self.visible {
            let lc = live.get(&row.key).copied().unwrap_or(ProcLifecycle::Terminated);
            self.lifecycles.insert(row.key, lc);
        }
        TableDiff::UpdateVisibleInPlace
    }

    fn commit(
        &mut self,
        is_hier: bool,
        new_visible: Vec<StructuralRow>,
        new_children: HashMap<Option<ProcKey>, Vec<ProcKey>>,
        new_lifecycles: HashMap<ProcKey, ProcLifecycle>,
    ) -> TableDiff {
        let diff = if self.committed_hierarchical == is_hier
            && new_visible == self.visible
            && new_children == self.children_map
        {
            TableDiff::UpdateVisibleInPlace
        } else {
            TableDiff::Reload
        };
        self.committed_hierarchical = is_hier;
        self.visible = new_visible;
        self.children_map = new_children;
        self.lifecycles = new_lifecycles;
        diff
    }

    /// Commits a pre-filtered, pre-sorted flat sequence of unique process incarnations.
    pub fn apply_flat(&mut self, ordered_nodes: &[TreeNode]) -> TableDiff {
        if self.freeze_reg.is_frozen() {
            return self.update_frozen_lifecycles(ordered_nodes);
        }
        let mut seen = HashSet::with_capacity(ordered_nodes.len());
        let mut new_visible = Vec::with_capacity(ordered_nodes.len());
        let mut roots = Vec::with_capacity(ordered_nodes.len());
        let mut new_lifecycles = HashMap::with_capacity(ordered_nodes.len());

        for n in ordered_nodes {
            if !seen.insert(n.key) { continue; }
            roots.push(n.key);
            new_lifecycles.insert(n.key, n.lifecycle);
            new_visible.push(StructuralRow {
                key: n.key,
                parent: None,
                depth: 0,
                has_children: false,
                is_expanded: false,
            });
        }

        self.expanded.retain(|k| seen.contains(k));
        let mut new_children = HashMap::with_capacity(1);
        new_children.insert(None, roots);
        self.commit(false, new_visible, new_children, new_lifecycles)
    }

    /// Commits a pre-sorted hierarchy, building the COMPLETE filtered `children_map`
    /// independently of expansion state so collapsed descendants know their children
    /// and hidden-child replacements always trigger `TableDiff::Reload`.
    pub fn apply_hierarchy(
        &mut self,
        ordered_nodes: &[TreeNode],
        direct_matches: Option<&[bool]>,
        force_expand: bool,
    ) -> TableDiff {
        if self.freeze_reg.is_frozen() {
            return self.update_frozen_lifecycles(ordered_nodes);
        }

        let mut seen_keys = HashSet::with_capacity(ordered_nodes.len());
        let mut nodes = Vec::with_capacity(ordered_nodes.len());
        let mut direct = Vec::with_capacity(ordered_nodes.len());
        for (i, &n) in ordered_nodes.iter().enumerate() {
            if seen_keys.insert(n.key) {
                nodes.push(n);
                direct.push(direct_matches.and_then(|m| m.get(i).copied()).unwrap_or(true));
            }
        }
        self.expanded.retain(|k| seen_keys.contains(k));
        let new_lifecycles: HashMap<_, _> = nodes.iter().map(|n| (n.key, n.lifecycle)).collect();

        let n_len = nodes.len();
        let mut pid_to_idx = HashMap::with_capacity(n_len);
        for (i, n) in nodes.iter().enumerate() {
            pid_to_idx.entry(n.key.pid()).or_insert(i);
        }

        let mut parent_idx: Vec<Option<usize>> = vec![None; n_len];
        for (i, n) in nodes.iter().enumerate() {
            if n.ppid != n.key.pid() {
                if let Some(&pi) = pid_to_idx.get(&n.ppid) {
                    let valid_time = match (nodes[pi].parent_start_hint, n.parent_start_hint) {
                        (Some(ps), Some(cs)) => ps <= cs,
                        _ => true,
                    };
                    if valid_time { parent_idx[i] = Some(pi); }
                }
            }
        }

        let include: Vec<bool> = if direct_matches.is_none() {
            vec![true; n_len]
        } else {
            let mut inc = vec![false; n_len];
            for i in 0..n_len {
                if direct[i] {
                    let (mut cur, mut steps) = (Some(i), 0usize);
                    while let Some(idx) = cur {
                        if inc[idx] || steps > n_len { break; }
                        inc[idx] = true;
                        cur = parent_idx[idx];
                        steps += 1;
                    }
                }
            }
            inc
        };

        let mut adj: Vec<Vec<usize>> = vec![Vec::new(); n_len];
        let mut roots: Vec<usize> = Vec::new();
        for i in 0..n_len {
            if !include[i] { continue; }
            match parent_idx[i] {
                Some(pi) if include[pi] => adj[pi].push(i),
                _ => roots.push(i),
            }
        }

        let mut visited = vec![false; n_len];
        let mut new_visible = Vec::with_capacity(n_len);
        let mut new_children: HashMap<Option<ProcKey>, Vec<ProcKey>> = HashMap::new();
        let mut effective_roots: Vec<ProcKey> = Vec::new();
        let mut stack: Vec<(usize, Option<ProcKey>, u16, bool)> = Vec::new();

        let mut visit_root = |start: usize| {
            if visited[start] { return; }
            effective_roots.push(nodes[start].key);
            stack.push((start, None, 0, true));
            while let Some((idx, parent_key, depth, is_visible)) = stack.pop() {
                if visited[idx] { continue; }
                visited[idx] = true;
                let key = nodes[idx].key;
                let live_children: Vec<usize> =
                    adj[idx].iter().copied().filter(|&c| !visited[c]).collect();
                let has_children = !live_children.is_empty();
                let is_expanded = has_children && (force_expand || self.expanded.contains(&key));

                if has_children {
                    new_children.insert(Some(key), live_children.iter().map(|&c| nodes[c].key).collect());
                }
                if is_visible {
                    new_visible.push(StructuralRow { key, parent: parent_key, depth, has_children, is_expanded });
                }
                let child_vis = is_visible && is_expanded;
                let next_depth = depth.saturating_add(1);
                for &c in live_children.iter().rev() {
                    stack.push((c, Some(key), next_depth, child_vis));
                }
            }
        };

        for &r in &roots {
            visit_root(r);
        }
        for i in 0..n_len {
            if include[i] { visit_root(i); }
        }

        new_children.insert(None, effective_roots);
        self.commit(true, new_visible, new_children, new_lifecycles)
    }
}
