<p align="center">
  <img src="assets/icon.png" width="128" height="128" alt="Activity.app icon" />
</p>

<h1 align="center">Activity.app</h1>

<p align="center">
  An instant, tiny, pixel-identical native Rust replacement for macOS Activity Monitor.
</p>

<p align="center">
  <img src="assets/screenshot-cpu.png" width="780" alt="Activity.app screenshot" />
</p>

---

## What it does

**Activity.app** is a drop-in native Rust + AppKit replacement for macOS Activity Monitor built directly on Mach / BSD kernel APIs (`sysctl(KERN_PROC_ALL)`, `proc_pid_rusage`, `host_processor_info`, `IOKit`) with zero Electron, zero web views, and zero privileged helper daemons:

- **Instant startup (~14.6× faster real `% CPU`)** — pre-warms Mach/BSD telemetry on line 1 of `main()` at `QOS_CLASS_USER_INTERACTIVE` and flushes CoreAnimation on Frame 1, showing a populated, sorted `% CPU` table in **~0.39 s** while Apple's Activity Monitor leaves `% CPU` blank and unsorted for **5.75 seconds** waiting on `sysmond`.
- **Apple Silicon & modern macOS native** — pins steady-state sampling to **E-cores** (`QOS_CLASS_UTILITY`, dropping to `BACKGROUND` in Low Power Mode) with kernel-coalesced GCD timer wakeups, unprivileged **`IOReport`** SoC power & live **P-Cluster / E-Cluster / GPU MHz** DVFS clock telemetry, **zero-root 52-sensor `IOHIDEventSystemClient`** SoC Die (avg/peak) & SSD NAND °C thermals, **Metal Unified GPU Working Set** tracking, floating **`Cmd+5` Apple Silicon HUD**, zero-extra-syscall `RUSAGE_INFO_V6` columns (`% P-Core`, `% E-Core`, `IPC`, `QoS Tier`, `Sched Wait`, `P-Core (mW)`, `SSD Writes`), `NSProcessInfo` thermal/Low Power state awareness, 8-bit `RGBA8` non-HDR layers, **zero-subprocess** in-process `NetworkStatistics.framework` networking (with controlling-PTY `nettop` fallback hardened against `SIGKILL` orphans), and an optional **Menu Bar Meter** with a live **2× Retina CoreGraphics CPU sparkline** (`View → Menu Bar Meter`).
- **ProMotion 120 Hz smoothness** — defers table updates during live trackpad momentum scrolling so 120 Hz flick-scrolling never drops a frame, plus optional **Smooth 120Hz Graphs** (`View → Smooth 120Hz Graphs`) driven by macOS 14+ `NSView.displayLink` (`CADisplayLink`, 15–120 Hz adaptive, paused at **0 Hz** when occluded).
- **Pixel-identical native UI & zero-flicker updates** — macOS `NSTableViewStyle::Inset` rows, unified seamless titlebar & Liquid Glass toolbar, single-canvas Retina CoreGraphics summary cards across all 5 tabs, and lockstep-synchronized $O(M \log M)$ LIS incremental diffs batched with `EffectNone` + zero-heap-alloc cell hashing.
- **Full Activity Monitor feature set** — hierarchical process view, 11 filter modes, live process search, customizable per-tab columns, Process Inspector (Memory / Statistics / Open Files & Ports), Process Sampling, Spindump / Diagnostics, Quit & Send Signal, floating CPU Usage (P/E cluster color-coded) / CPU History / GPU History / Apple Silicon HUD windows, and live Dock icon meters.
- **Hardened ≤ 1,000 LOC TCB** — isolated `src/tcb/` core (989 LOC) with SDK-verified `#[repr(C)]` kernel ABI tests, Mach incarnation verification (`(pid, start_abstime, exe_uuid)`) before every quit/signal action, and automated headless AppKit interaction fuzzing.

## Performance & Memory

Measured head-to-head on **Apple M4 Pro (macOS 27.3.1, ~960 live processes)** using [`scripts/bench.py --with-oracle`](scripts/bench.py) (median of 3 cold launches; 10-second steady-state windows after warmup):

### Startup Latency (Cold Launch → Populated Table → First Real `% CPU`)

| Phase | **Activity.app** | **Apple Activity Monitor** | Speedup |
|---|---:|---:|---|
| **First on-screen window** | **394.3 ms** | 414.9 ms | **1.05× faster** |
| **Populated process table** | **394.3 ms** | 595.5 ms *(empty `% CPU`)* | **1.51× faster** |
| **First real sorted `% CPU` data** | **394.3 ms** | **5,750.8 ms** *(blank for 5.75s!)* | **14.6× faster** |

> Why Apple Activity Monitor feels slow to open: it opens an empty window (`415 ms`), stalls on a blank table (`596 ms`), and then leaves the **`% CPU` column completely blank and unsorted for 5.75 seconds** while waiting for `sysmond`'s second 5-second sampling interval. **Activity.app** starts its baseline + 60 ms delta burst on line 1 of `main()` while AppKit initializes, so real sorted `% CPU` is already populated on **Frame 1**.

### Steady-State CPU, Power & Memory

| Metric | **Activity.app** | **Apple Activity Monitor** | Comparison |
|---|---:|---:|---|
| **Stripped binary size** | **677 KB** (`arm64`) | 1,350 KB (`universal`) | **2.0× smaller** |
| **`.app` bundle size** | **848 KB** | 1.5 MB | **1.8× smaller** |
| **Steady-state CPU (5s active)** | **1.02–1.36%** | 1.57–1.63%\* | **1.2–1.6× lower CPU** |
| **Steady-state Power (5s active)** | **32.1–46.8 mW** | 26.6–34.1 mW\* | Matched (all in-process) |
| **Physical Footprint (5s active)** | **89.1 MB** (`34 MB` Malloc) | 91.1 MB (`39 MB` Malloc)\* | **−2.0 MB (−13% Malloc)** |
| **CoreAnimation Memory (5s active)** | **1.44 MB** (`40` regions) | 2.45 MB (`64` regions) | **41% lower CA memory** |
| **Hidden / occluded (1s interval)** | **0.02% CPU · 0.5 mW** (`101.1 MB`) | *(polled via `sysmond`)* | **~0% idle sleep** |
| **Wakeups / sec (steady-state)** | **0.0 /s** | 0.0 /s | Matched |
| **Steady-state CPU (1s active)** | **3.60%** (`47` CA reg)\*\* | — *(5s default)* | 1 Hz live table & graphs |

> \* Apple's `Activity Monitor` process metrics exclude its separate privileged background daemon (`sysmond`), which performs process enumeration and `rusage` collection out-of-process. **Activity.app** performs 100% of kernel telemetry collection in-process on Apple Silicon E-cores (`QOS_CLASS_UTILITY`) with zero helper daemons.
>
> \*\* At 1s active refresh, macOS's 1 Hz GPU/Metal backing store stays un-reclaimed between ticks (`Gfx dirty = 118 MB`, `FP = 230.9 MB`); at Apple's default 5s interval or when hidden/occluded, macOS reclaims graphics buffers (`2.16 MB` dirty, `103.2 MB` active / `101.1 MB` hidden).

### In-process Telemetry Breakdown (`--bench-sample`)

| Collector Profile | p50 | p95 | Processes | Breakdown |
|---|---:|---:|---:|---|
| `SampleMask::cpu_minimal()` | **2.58 ms** | 2.97 ms | 961 | `procs=2.54ms`, `cpu=55µs`, `mem=22µs` |
| `SampleMask::all()` | **3.6–4.0 ms** *(+`IOReport` on Energy)* | 8.2 ms | 963 | `procs=2.80ms`, `assert=195µs`, `disk=182µs`, `net=166µs`, `gpu=143µs` |

## Install

Requires macOS 14+ (Apple Silicon recommended) and Rust (`cargo`):

```bash
git clone https://github.com/stefanpenner/activity.app.git
cd activity.app
./scripts/install.sh
```

Or build the `.app` bundle locally into `dist/Activity.app`:

```bash
./scripts/bundle-app.sh
open dist/Activity.app
```

### CLI Options

```bash
activity-rs --tab <cpu|memory|energy|disk|network> --interval <500|1000|2000|5000>
activity-rs --bench-sample    # Print per-collector kernel telemetry latency breakdown
activity-rs --always-sample   # Keep sampling when hidden/occluded (for benchmarking)
```

## Usage

| Shortcut | Action |
|---|---|
| `Ctrl+1` … `Ctrl+5` | Switch tab (`CPU`, `Memory`, `Energy`, `Disk`, `Network`) |
| `Shift+Cmd+[` / `Shift+Cmd+]` | Previous / Next tab |
| `Cmd+F` | Focus process search |
| `Cmd+I` or double-click row | Inspect selected process |
| `Option+Cmd+Q` | Quit / Force Quit selected process |
| `Cmd+P` | Pause / resume updates (freezes row order & snapshot) |
| `Cmd+R` | Refresh now |
| `Cmd+1` | Show main Activity Monitor window |
| `Cmd+2` | Show floating CPU Usage window |
| `Cmd+3` | Show floating CPU History window |
| `Cmd+4` | Show floating GPU History window |
| `Cmd+5` | Show floating Apple Silicon HUD (Watts, P/E/GPU MHz, Die & SSD °C, Metal VRAM) |

## Verification

```bash
cargo test --release                                        # SDK ABI + TCB + live telemetry verifiers
cargo test --release --features ui-fuzzer --test ui_interaction_fuzzer  # Headless AppKit UI fuzzer & zero-flicker tests
python3 scripts/bench.py --with-oracle                      # Side-by-side benchmark vs Apple Activity Monitor
```
