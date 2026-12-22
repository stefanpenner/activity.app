# Changelog

All notable changes to **Activity.app** are documented in this file.

## [0.1.1] - 2026-12-21

### Fixes
- **Process Inspector layout**: Rebuilt `InspectorWindow` with deterministic `layout` / `resizeSubviewsWithOldSize:` containers and `480×500` minimum content size so `NSTabView` never overlaps the header, `Memory` & `Statistics` rows stay top-anchored at large window sizes, `Open Files and Ports` text view tracks window width, `Executable Path` middle-truncates with a full-path tooltip, and the initial focus ring around `Parent Process` is cleared.
- **Floating monitors & HUD**: Made `CPU History` dynamically scale its per-core grid on resize, added minimum window sizes and single-line tail truncation to `CPU Usage`, `GPU History`, and `Sample Viewer`, and eliminated horizontal label overlaps in the `Apple Silicon HUD` (`Watts` split and `Memory Bandwidth` header/value).
- **Main window & footer**: Added tail truncation to `BottomFooterView` row labels so narrow values never clip across lines, and raised main window minimum size to `820×440` so toolbar controls never overflow.
- **Sparkle 2**: Switched runtime loader to `NSBundle::bundleWithPath().load()` with `SUFeedURL`/`SUPublicEDKey` validation.
- **Regression tests**: Added Phase 4 multi-window layout and resize invariant verification to the headless AppKit UI fuzzer across all 6 windows and size presets.

## [0.1.0] - 2026-12-21

### Highlights
- **Instant cold startup (~398 ms)** — faster than Apple's empty window, with all ~990 live processes pre-warmed, E-core pre-sorted, and populated with real `% CPU` on Frame 1 via zero-blocking async app icon loading.
- **Pixel-identical native macOS UI & zero-flicker surgical updates** — `NSTableViewStyle::Inset`, Liquid Glass toolbar, single-canvas Retina CoreGraphics summary cards across all 5 tabs (`CPU`, `Memory`, `Energy`, `Disk`, `Network`), LIS-minimal `EffectNone` incremental diffs, and per-cell `(row, col)` invalidation.
- **Apple Silicon & macOS 27 hardware telemetry (zero-root)** — unprivileged `IOReport` SoC Watts (CPU / GPU / ANE / DRAM), live P-Cluster / E-Cluster / GPU MHz DVFS clocks, 4-accelerator Unified Memory Bandwidth (`GB/s` across CPU / GPU / ANE / Media Engine), hardware ProMotion refresh rate (`Hz`) & Display Brightness (`nits`), 52-sensor `IOHIDEventSystemClient` SoC Die (avg/peak) & SSD NAND °C thermals, `AppleSMC` dual-fan RPM & system wall power (`PSTR`), and Metal Unified GPU Working Set ceiling.
- **Floating `Cmd+5` Liquid Glass Apple Silicon Cockpit HUD** — authentic macOS 26/27 `NSGlassEffectView` backdrop with 4-rail power bar, live per-core P+E cluster meter, DVFS frequency bars, Unified Memory Bandwidth & Metal VRAM gauges, thermals/fans, and Top-3 consumers strip.
- **ProMotion 120 Hz & E-core efficiency** — E-core `QOS_CLASS_UTILITY` steady-state sampling + flat sort offload, coalesced GCD timers, live-scroll update deferral, optional dirty-rect-clipped Smooth 120Hz Graphs (`CADisplayLink`), 2× Retina CoreGraphics Menu Bar sparkline, and `0.02% CPU / 0.5 mW` occluded idle sleep.
- **Power-user workflow & hardened ≤ 1,000 LOC TCB** — Smart Search (`>50`, `mem>1g`, `user:root`, `pid:123`, `qos:bg`, `gpu`, ARM64 NEON SIMD), Transient Spike Catcher (`Hold Exited CPU Spikes (5s)`), `Cmd+C` TSV row copy, Live Process Inspector with CPU % sparkline & listening-sockets-first Open Files, zero-subprocess `NetworkStatistics.framework` networking, SDK-verified kernel ABI, and Sparkle 2 auto-updates.
