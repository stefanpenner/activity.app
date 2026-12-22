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
- **Apple Silicon & macOS 27 native** — pins steady-state sampling + flat table sort/filter to **E-cores** (`QOS_CLASS_UTILITY`, dropping to `BACKGROUND` in Low Power Mode) with kernel-coalesced GCD timer wakeups, **ARM64 NEON 16-byte SIMD** search, unprivileged **`IOReport`** SoC power & live **P-Cluster / E-Cluster / GPU MHz** DVFS clocks, **4-accelerator Unified Memory Bandwidth (`GB/s` across CPU / GPU / ANE / Media Engine)** via `PMP / DCS BW`, **true hardware ProMotion refresh rate (`Hz`) & Display Brightness (`nits`)** via `DCP` + `backlight report`, **zero-root 52-sensor `IOHIDEventSystemClient`** SoC Die (avg/peak) & SSD NAND °C thermals, **zero-root `AppleSMC`** dual-fan RPM & whole-system wall power (`PSTR`), **Metal Unified GPU Working Set** tracking, floating **`Cmd+5` Liquid Glass (`NSGlassEffectView`) Apple Silicon HUD**, zero-extra-syscall `RUSAGE_INFO_V6` columns (`% P-Core`, `% E-Core`, `IPC`, `QoS Tier`, `Sched Wait`, `P-Core (mW)`, `SSD Writes`), **zero-subprocess** in-process `NetworkStatistics.framework` networking, and an optional **Menu Bar Meter** with a live **2× Retina CoreGraphics CPU sparkline** (`View → Menu Bar Meter`).
- **ProMotion 120 Hz smoothness** — defers table updates during live trackpad momentum scrolling so 120 Hz flick-scrolling never drops a frame, plus optional **Smooth 120Hz Graphs** (`View → Smooth 120Hz Graphs`) driven by macOS 14+ `NSView.displayLink` (`CADisplayLink`, 15–120 Hz adaptive, paused at **0 Hz** when occluded).
- **Pixel-identical native UI & zero-flicker updates** — macOS `NSTableViewStyle::Inset` rows, unified seamless titlebar & Liquid Glass toolbar, single-canvas Retina CoreGraphics summary cards across all 5 tabs, and lockstep-synchronized $O(M \log M)$ LIS incremental diffs batched with `EffectNone` + zero-heap-alloc cell hashing.
- **Full Activity Monitor + power-user feature set** — hierarchical process view, 11 filter modes, **Smart Search** (`>50`, `mem>1g`, `user:root`, `pid:123`, `qos:bg`, `gpu`, path/multi-token AND), **Transient Spike Catcher** (`View → Hold Exited CPU Spikes (5s)`), **`Cmd+C`** TSV row copy, customizable per-tab columns, Process Inspector (Memory / Statistics / Open Files & Ports), Process Sampling, Spindump / Diagnostics, Quit & Send Signal, floating CPU Usage / CPU History / GPU History / Apple Silicon HUD windows, and live Dock icon meters.
- **Hardened ≤ 1,000 LOC TCB** — isolated `src/tcb/` core (989 LOC) with SDK-verified `#[repr(C)]` kernel ABI tests, Mach incarnation verification (`(pid, start_abstime, exe_uuid)`) before every quit/signal action, and automated 1,000-step headless AppKit interaction fuzzing.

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
| **Stripped binary size** | **709 KB** (`arm64`) | 1,350 KB (`universal`) | **1.9× smaller** |
| **`.app` bundle size** | **880 KB** | 1.5 MB | **1.7× smaller** |
| **Steady-state CPU (5s active)** | **1.13%** | 1.56%\* | **1.4× lower CPU** |
| **Steady-state Power (5s active)** | **38.4 mW** | 30.8 mW\* | Matched (all in-process, 0 daemon) |
| **Physical Footprint (5s active)** | **113.7 MB** (`34 MB` Malloc) | 89.7–105.0 MB (`39 MB` Malloc)\* | **−13% Malloc** |
| **CoreAnimation Memory (5s active)** | **1.90 MB** (`46` regions) | 2.26–2.75 MB (`62–64` regions) | **−26% CA regions** |
| **Hidden / occluded (1s interval)** | **0.02% CPU · 0.5 mW** (`110.4 MB`) | *(polled via `sysmond`)* | **~0% idle sleep** |
| **Wakeups / sec (steady-state)** | **0.0 /s** | 0.0 /s | Matched |
| **Steady-state CPU (1s active)** | **3.69%** (`47` CA reg)\*\* | — *(5s default)* | 1 Hz live table & graphs |

> \* Apple's `Activity Monitor` process metrics exclude its separate privileged background daemon (`sysmond`), which performs process enumeration and `rusage` collection out-of-process. **Activity.app** performs 100% of kernel telemetry collection in-process on Apple Silicon E-cores (`QOS_CLASS_UTILITY`) with zero helper daemons.
>
> \*\* At 1s active refresh, macOS's 1 Hz GPU/Metal backing store stays un-reclaimed between ticks (`Gfx dirty = 118 MB`, `FP = 230.9 MB`); at Apple's default 5s interval or when hidden/occluded, macOS reclaims graphics buffers (`2.16 MB` dirty, `103.2 MB` active / `101.1 MB` hidden).

### In-process Telemetry Breakdown (`--bench-sample`)

| Collector Profile | p50 | p95 | Processes | Breakdown |
|---|---:|---:|---:|---|
| `SampleMask::cpu_minimal()` | **2.77 ms** | 3.72 ms | 990 | `procs=2.6ms`, `cpu=31µs`, `mem=14µs` |
| `SampleMask::all()` | **4.18 ms** *(+full Apple Silicon HUD telemetry)* | 8.2 ms | 989 | `procs=2.63ms`, `assert=200µs`, `disk=154µs`, `net=155µs`, `gpu=128µs`, `eng/silicon=101µs` |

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
| `Cmd+F` | Focus Smart Search (`>50`, `mem>1g`, `user:root`, `pid:123`, `qos:bg`, `gpu`) |
| `Cmd+C` | Copy selected process rows (all visible columns as TSV) |
| `Cmd+I` or double-click row | Inspect selected process |
| `Option+Cmd+Q` | Quit / Force Quit selected process |
| `Cmd+P` | Pause / resume updates (freezes row order & snapshot) |
| `Cmd+R` | Refresh now |
| `Cmd+1` | Show main Activity Monitor window |
| `Cmd+2` | Show floating CPU Usage window |
| `Cmd+3` | Show floating CPU History window |
| `Cmd+4` | Show floating GPU History window |
| `Cmd+5` | Show floating Liquid Glass Apple Silicon HUD (Watts, P/E/GPU MHz, 4-accel Mem BW GB/s, ProMotion Hz, Die/SSD/Batt °C, Dual Fans, Metal VRAM) |

## Verification

```bash
cargo test --release                                        # SDK ABI + TCB + live telemetry verifiers
cargo test --release --features ui-fuzzer --test ui_interaction_fuzzer  # Headless AppKit UI fuzzer & zero-flicker tests
python3 scripts/bench.py --with-oracle                      # Side-by-side benchmark vs Apple Activity Monitor
```
