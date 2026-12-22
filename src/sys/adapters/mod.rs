//! Isolated optional telemetry adapters (GPU, Apple Silicon IOReport, and per-process Network).
//! Any failure or OS change here degrades gracefully without impacting core monitoring.

pub mod gpu;
pub mod ioreport;
pub mod netstats;
pub mod nstat_native;
