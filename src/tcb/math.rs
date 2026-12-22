//! Overflow-, wrap-, sleep-, and NaN-safe telemetry arithmetic & bounded history.
//! Heuristic curves (e.g. memory pressure plotting %) live outside `src/tcb/`.

use std::collections::VecDeque;
use std::num::NonZeroUsize;

/// Minimum elapsed sampling interval (50 ms) accepted for instantaneous rate math.
pub const MIN_SAMPLE_DT_NS: u64 = 50_000_000;

/// Maximum elapsed sampling interval (120 s) before treating a jump as discontinuity/sleep.
pub const MAX_SAMPLE_DT_NS: u64 = 120_000_000_000;

#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct CpuTimebase {
    numer: u32,
    denom: u32,
}

impl CpuTimebase {
    pub fn new(numer: u32, denom: u32) -> Option<Self> {
        if denom == 0 || numer == 0 {
            return None;
        }
        Some(Self { numer, denom })
    }

    /// Converts Mach ticks to nanoseconds in `u128` (`u64 * u32` cannot overflow `u128`)
    /// with checked narrowing to `u64`.
    #[inline]
    pub fn ticks_to_ns_checked(self, ticks: u64) -> Option<u64> {
        let ns = ((ticks as u128) * (self.numer as u128)) / (self.denom as u128);
        u64::try_from(ns).ok()
    }

    #[inline]
    pub fn ticks_to_ns_saturating(self, ticks: u64) -> u64 {
        self.ticks_to_ns_checked(ticks).unwrap_or(u64::MAX)
    }
}

/// Computes `(curr - prev) / dt_secs` safely.
/// Returns `None` on counter regression (`curr < prev`) or out-of-range `dt_ns`.
#[inline]
pub fn safe_delta_rate(prev: u64, curr: u64, dt_ns: u64) -> Option<f64> {
    if !(MIN_SAMPLE_DT_NS..=MAX_SAMPLE_DT_NS).contains(&dt_ns) {
        return None;
    }
    let delta = curr.checked_sub(prev)?;
    let dt_secs = (dt_ns as f64) * 1e-9;
    Some((delta as f64) / dt_secs)
}

/// Computes per-process `% CPU` (`100.0` = 1 full core), capped at `max_cores * 100.0`.
#[inline]
pub fn safe_cpu_pct(prev_ns: u64, curr_ns: u64, dt_ns: u64, max_cores: usize) -> Option<f64> {
    if !(MIN_SAMPLE_DT_NS..=MAX_SAMPLE_DT_NS).contains(&dt_ns) {
        return None;
    }
    let delta_ns = curr_ns.checked_sub(prev_ns)?;
    let pct = ((delta_ns as f64) / (dt_ns as f64)) * 100.0;
    Some(pct.min((max_cores.max(1) as f64) * 100.0))
}

/// Wrapping subtraction for documented 32-bit kernel counters (`cpu_ticks: u32`).
#[inline]
pub fn wrapping_u32_delta(prev: u32, curr: u32) -> u32 {
    curr.wrapping_sub(prev)
}

#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum MemoryPressureLevel {
    Normal,
    Warning,
    Critical,
}

#[derive(Copy, Clone, Debug)]
pub struct VmRawCounts {
    pub page_size: u64,
    pub total_bytes: u64,
    pub free_count: u64,
    pub active_count: u64,
    pub inactive_count: u64,
    pub wire_count: u64,
    pub purgeable_count: u64,
    pub speculative_count: u64,
    pub internal_page_count: u64,
    pub external_page_count: u64,
    pub compressor_page_count: u64,
    pub swap_total: u64,
    pub swap_used: u64,
    pub pressure_level: i32,
}

#[derive(Copy, Clone, Debug)]
pub struct ComputedMemoryStats {
    pub total_memory: u64,
    pub app_memory: u64,
    pub wired_memory: u64,
    pub compressed_memory: u64,
    pub memory_used: u64,
    pub cached_files: u64,
    pub swap_total: u64,
    pub swap_used: u64,
    pub pressure_level: MemoryPressureLevel,
    /// True if raw accounting exceeded installed physical memory (flagged, never masked).
    pub accounting_inconsistent: bool,
}

/// Computes macOS VM memory breakdown using validated `host_page_size` (`page_size > 0`).
/// Returns `None` if `page_size == 0` instead of silently fabricating a fallback size.
pub fn compute_memory_stats(raw: &VmRawCounts) -> Option<ComputedMemoryStats> {
    if raw.page_size == 0 {
        return None;
    }
    let ps = raw.page_size;
    let app_memory = raw
        .internal_page_count
        .saturating_sub(raw.purgeable_count)
        .saturating_mul(ps);
    let wired_memory = raw.wire_count.saturating_mul(ps);
    let compressed_memory = raw.compressor_page_count.saturating_mul(ps);
    let memory_used = app_memory
        .saturating_add(wired_memory)
        .saturating_add(compressed_memory);
    let cached_files = raw
        .external_page_count
        .saturating_add(raw.purgeable_count)
        .saturating_mul(ps);
    let accounting_inconsistent = raw.total_bytes > 0 && memory_used > raw.total_bytes;
    let pressure_level = match raw.pressure_level {
        4.. => MemoryPressureLevel::Critical,
        2..=3 => MemoryPressureLevel::Warning,
        _ => MemoryPressureLevel::Normal,
    };

    Some(ComputedMemoryStats {
        total_memory: raw.total_bytes,
        app_memory,
        wired_memory,
        compressed_memory,
        memory_used,
        cached_files,
        swap_total: raw.swap_total,
        swap_used: raw.swap_used,
        pressure_level,
        accounting_inconsistent,
    })
}

/// Strictly bounded history queue storing fixed-size `Copy` numeric samples.
#[derive(Clone, Debug)]
pub struct BoundedHistory<T: Copy> {
    cap: usize,
    buf: VecDeque<T>,
}

impl<T: Copy> BoundedHistory<T> {
    pub fn new(cap: NonZeroUsize) -> Self {
        let cap = cap.get();
        Self { cap, buf: VecDeque::with_capacity(cap) }
    }

    #[inline]
    pub fn push(&mut self, value: T) {
        if self.buf.len() == self.cap {
            self.buf.pop_front();
        }
        self.buf.push_back(value);
    }

    #[inline] pub fn clear(&mut self) { self.buf.clear(); }
    #[inline] pub fn len(&self) -> usize { self.buf.len() }
    #[inline] pub fn is_empty(&self) -> bool { self.buf.is_empty() }
    #[inline] pub fn capacity(&self) -> usize { self.cap }
    #[inline] pub fn iter(&self) -> std::collections::vec_deque::Iter<'_, T> { self.buf.iter() }
    pub fn to_vec(&self) -> Vec<T> { self.buf.iter().copied().collect() }
}
