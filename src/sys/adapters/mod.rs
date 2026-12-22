//! Isolated optional telemetry adapters (GPU & per-process Network).
//! Any failure or OS change here degrades gracefully without impacting core monitoring.

pub mod gpu;
pub mod netstats;
