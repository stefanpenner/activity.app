# Changelog

All notable changes to **Activity.app** are documented in this file.

## [0.1.0] - 2026-12-21

### Highlights
- **Instant cold startup (~398 ms)** — faster than Apple's empty window, with all ~990 live processes pre-warmed, E-core pre-sorted, and populated with real `% CPU` on Frame 1 via zero-blocking async app icon loading.
- **Pixel-identical native macOS UI & zero-flicker surgical updates** — `NSTableViewStyle::Inset`, Liquid Glass toolbar, single-canvas Retina CoreGraphics summary cards across all 5 tabs (`CPU`, `Memory`, `Energy`, `Disk`, `Network`), LIS-minimal `EffectNone` incremental diffs, and per-cell `(row, col)` invalidation.
- **Apple Silicon & macOS 27 hardware telemetry (zero-root)** — unprivileged `IOReport` SoC Watts (CPU / GPU / ANE / DRAM), live P-Cluster / E-Cluster / GPU MHz DVFS clocks, 4-accelerator Unified Memory Bandwidth (`GB/s` across CPU / GPU / ANE / Media Engine), hardware ProMotion refresh rate (`Hz`) & Display Brightness (`nits`), 52-sensor `IOHIDEventSystemClient` SoC Die (avg/peak) & SSD NAND °C thermals, `AppleSMC` dual-fan RPM & system wall power (`PSTR`), and Metal Unified GPU Working Set ceiling.
- **Floating `Cmd+5` Liquid Glass Apple Silicon Cockpit HUD** — authentic macOS 26/27 `NSGlassEffectView` backdrop with 4-rail power bar, live per-core P+E cluster meter, DVFS frequency bars, Unified Memory Bandwidth & Metal VRAM gauges, thermals/fans, and Top-3 consumers strip.
- **ProMotion 120 Hz & E-core efficiency** — E-core `QOS_CLASS_UTILITY` steady-state sampling + flat sort offload, coalesced GCD timers, live-scroll update deferral, optional dirty-rect-clipped Smooth 120Hz Graphs (`CADisplayLink`), 2× Retina CoreGraphics Menu Bar sparkline, and `0.02% CPU / 0.5 mW` occluded idle sleep.
- **Power-user workflow & hardened ≤ 1,000 LOC TCB** — Smart Search (`>50`, `mem>1g`, `user:root`, `pid:123`, `qos:bg`, `gpu`, ARM64 NEON SIMD), Transient Spike Catcher (`Hold Exited CPU Spikes (5s)`), `Cmd+C` TSV row copy, Live Process Inspector with CPU % sparkline & listening-sockets-first Open Files, zero-subprocess `NetworkStatistics.framework` networking, SDK-verified kernel ABI, and Sparkle 2 auto-updates.
