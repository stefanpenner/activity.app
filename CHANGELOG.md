# Changelog

All notable changes to **Activity.app** are documented in this file.

## [0.1.9] - 2026-12-22

### Fixed & Improved
- **Instant Hardened Runtime & SIP Attach Check for Instruments (`Allocations` / `Leaks`)**: Uses a zero-subprocess macOS kernel `csops(CS_OPS_STATUS)` pre-check before launching `xctrace` on templates that require `liboainject` attachment. Instead of waiting for a cryptic repeated `Failed to attach to target process` error on Hardened Runtime binaries (like `java`, Chrome, or signed release apps) or SIP-protected Apple processes, Activity immediately explains why and offers 1-click fallbacks that work without root or restarting (**Capture Memory Graph (.memgraph)**, **View Heap Allocations**, or **Profile with Time Profiler**).
- **`xctrace` Reliability & Cleanup**: Passes `--no-prompt` to `xctrace record`, deletes partial/broken `.trace` bundles if recording fails, and deduplicates noisy repeated `xctrace` attach error lines.

## [0.1.8] - 2026-12-22

### Added
- **Floating Liquid Glass Capture Progress HUD (`CaptureProgressHud`)**: Non-blocking `NSGlassEffectView` floating panel shown during `Profile in Instruments`, `Memory Graph (.memgraph)`, `Spindump`, `Tailspin`, `System Diagnostics`, and `Spotlight Diagnostics` captures — displaying a native spinner, live elapsed/countdown timer, determinate/indeterminate progress bar, and a working `Cancel` button that terminates and reaps the subprocess.
- **Inline Diagnostic Viewer Loading Spinner**: Added a native spinning `NSProgressIndicator` and status badge right inside the footer bar of diagnostic text viewers (`Sample`, `Network Quality`, `Footprint`, `Heap`, `Codesign`, `Listening Ports`, `Power Assertions`, `LaunchAgents`, and `Unified Logs` initial load) that hides cleanly the instant results arrive.
- **Layout Regression Coverage**: Extended Phase 4 of the headless AppKit UI fuzzer to verify zero-overlap bounds inside `CaptureProgressHud` and inline viewer spinners.

## [0.1.7] - 2026-12-22

### Added
- **`Profile in Instruments ▸` submenu**: Upgraded Instruments profiling across Actions (`•••`), View, and row context menus to a 7-template submenu (`Time Profiler`, `Allocations`, `Leaks`, `Metal System Trace`, `System Trace`, `Animation Hitches`, `Swift Concurrency`), all contract-verified against `xctrace list templates`.
- **Syntax-highlighted Process Inspector Open Files & Ports**: Added `HighlightKind::OpenFiles` semantic highlighting (`LISTEN` sockets, TCP/UDP addresses, unix pipes, FD badges, and dimmed-directory/bold-basename paths) inside the Process Inspector's Open Files & Ports tab.

## [0.1.6] - 2026-12-22

### Added
- **Fast Adaptive Syntax Highlighting & Editor Theme**: Added a zero-regex single-pass semantic syntax highlighter (`src/ui/viewer_theme.rs`) with an adaptive dark (`#18191D`) / light (`#FAFAFC`) padded canvas, `SF Mono 11.5pt` with `1.24×` line height, and domain-specific coloring across all diagnostic output windows (Unified Logs Live Tail, Sample, Memory Footprint & VM Map, Heap, Code Signature & Entitlements XML, Listening Ports, Power Assertions, Network Quality, and LaunchAgents) plus themed Open Files & Ports in the Process Inspector.

## [0.1.5] - 2026-12-21

### Added
- **Live Unified Log Tailing**: `Unified Logs (Live Tail)` now backfills the last 5 minutes via `/usr/bin/log show` and immediately attaches `/usr/bin/log stream --process <pid> --style compact --level info` with coalesced streaming updates, smart auto-scroll (tracks tail at bottom, preserves position when scrolled up), rolling 1.5 MB buffer cap, `Pause Tail` / `Resume Tail`, `Clear`, and leak-free child cleanup on window close or drop.
- **Native Find Bar (`Cmd+F`)**: Enabled AppKit's built-in Find Bar (`usesFindBar = true`) across all diagnostic viewer windows (Sample, Footprint, Heap, Live Logs, Codesign, Ports, Power Assertions, LaunchAgents).

## [0.1.4] - 2026-12-21

### Fixes
- **Spotlight Diagnostics (`mddiagnose`)**: Switched from `-f /tmp` (which breaks on macOS 27 APFS firmlinks resolving `/tmp` to `/.resolve/1/tmp/` with exit 255) to `-f /private/var/tmp` (Apple's canonical default).
- **Canonical `/private/tmp` paths**: Updated `Spindump`, `Tailspin`, `.memgraph`, and Instruments `.trace` output paths from `/tmp` symlink to canonical `/private/tmp`.

## [0.1.3] - 2026-12-21

### Added & Fixed
- **Reorganized Actions (`•••`), View, and Row Context Menus**: Introduced native macOS 14+ `Selected Process` / `System` section headers, grouped memory tools under **`Memory ▸`** and privileged Apple capture tools under **`Apple Diagnostics ▸`**, and removed duplicate `Quit Process…` from `•••` (already on the dedicated toolbar button).
- **7 new zero-root macOS 27 diagnostic tools**:
  - **Recent Unified Logs (5m)** (`/usr/bin/log show --last 5m`)
  - **Code Signature & Entitlements** (`/usr/bin/codesign -dvvv --entitlements -`)
  - **Heap Allocations (Top Classes)** (`/usr/bin/heap -s -forkCorpse`)
  - **Record in Instruments (5s)…** (`/usr/bin/xctrace record --template 'Time Profiler'`, shown when Xcode/Instruments is installed)
  - **Listening Network Ports** (`/usr/sbin/lsof -nP -iTCP -sTCP:LISTEN`)
  - **Network Quality (RPM)** (`/usr/bin/networkQuality -v`)
  - **LaunchAgents & Services** (`/bin/launchctl list`, sorted running-first)
- **Tailspin Flight Recorder fix**: Checks `tailspin info` before calling `tailspin enable` so an already-enabled ring buffer is never reset, waits 2 seconds after first-time enablement so `tailspin save` always clears `tailspind`'s 0.5s minimum duration, and strips ANSI color escape sequences from CLI error alerts.

## [0.1.2] - 2026-12-21

### Added & Fixed
- **Fixed macOS System Diagnostics**: Fixed `Spindump` to use `/usr/sbin/spindump -noTarget 5 10 -o <timestamped-file>` (replacing broken PID-as-duration and invalid `-file` flag), switched `System Diagnostics…` and `Spotlight Diagnostics…` to absolute binary paths without redundant `open /tmp`, moved Finder reveal to the logged-in user via `NSWorkspace`, and surfaced real tool errors via `NSAlert` while staying quiet on auth cancel (`-128`).
- **Modern macOS 27 diagnostics in Actions (`•••`) & row context menu**:
  - **Memory Footprint & VM Map** (zero-root kernel corpse `footprint --swapped --wired --forkCorpse` + `vmmap -summary -forkCorpse` in a Refresh/Copy/Save viewer).
  - **Capture Memory Graph (`.memgraph`)…** (zero-root kernel corpse `leaks --forkCorpse --outputGraph`, opens straight in Xcode Memory Graph Debugger).
  - **Tailspin Flight Recorder…** (`/usr/bin/tailspin enable && tailspin save`, dumps the last ~20s kernel ring buffer for Instruments).
  - **Power Assertions & Sleep Blockers** (instant zero-root `pmset -g assertions`, `therm`, and `batt` viewer).
- **Tests**: Added `tests/diagnostics_verifier.rs` verifying all 10 macOS binary paths, CLI flag contracts, structured `osascript` `on run argv` safety, and live zero-root execution of `pmset`, `footprint + vmmap`, `.memgraph` capture, and `sample`.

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
