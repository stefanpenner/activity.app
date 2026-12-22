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

- **Instant startup (~12× faster real `% CPU`)** — pre-warms Mach/BSD telemetry on line 1 of `main()` and flushes CoreAnimation on Frame 1, showing a populated, sorted `% CPU` table in **~0.48 s** while Apple's Activity Monitor leaves `% CPU` blank and unsorted for **5.6 seconds** waiting on `sysmond`.
- **Pixel-identical native UI** — macOS `NSTableViewStyle::Inset` rows, unified seamless titlebar & Liquid Glass toolbar (`Stop`, `Inspect`, `Actions`, `CPU / Memory / Energy / Disk / Network`, `Search`), and single-canvas Retina CoreGraphics summary cards across all 5 tabs.
- **Zero-flicker updates** — lockstep-synchronized `NSOutlineView` incremental diffs powered by an $O(M \log M)$ Longest Increasing Subsequence (LIS) planner batched with `EffectNone` (eliminating `NSWrapperCellView` layer churn) and exact per-visible-row presentation hashing so off-screen process churn invalidates zero visible rows.
- **In-process 2.7 ms telemetry** — samples ~1,000 live processes directly in ~2.74 ms p50 with demand-driven `SampleMask` collection and `0.01% CPU` / `0.3 mW` sleep when hidden or occluded.
- **Full Activity Monitor feature set** — hierarchical process view, 11 filter modes, live process search, customizable per-tab columns, Process Inspector (Memory / Statistics / Open Files & Ports), Process Sampling, Spindump / Diagnostics, Quit & Send Signal, floating CPU Usage / CPU History / GPU History windows, and live Dock icon meters.
- **Hardened ≤ 1,000 LOC TCB** — isolated `src/tcb/` core with SDK-verified `#[repr(C)]` kernel ABI tests, Mach incarnation verification (`(pid, start_abstime, exe_uuid)`) before every quit/signal action, kernel-enforced PTY controlling-terminal cleanup on `nettop` (zero orphans even on `SIGKILL`), and automated headless AppKit interaction fuzzing.

## Performance & Memory

Measured head-to-head on **Apple M4 Pro (macOS 27.3.1, ~970 live processes)** using [`scripts/bench.py --with-oracle`](scripts/bench.py) (median of 3 cold launches; 10-second steady-state windows after warmup):

### Startup Latency (Cold Launch → Populated Table → First Real `% CPU`)

| Phase | **Activity.app** | **Apple Activity Monitor** | Speedup |
|---|---:|---:|---|
| **First on-screen window** | **377.7 ms** | 385.9 ms | **1.02× faster** |
| **Populated process table** | **480.9 ms** | 565.0 ms *(empty `% CPU`)* | **1.17× faster** |
| **First real sorted `% CPU` data** | **480.9 ms** | **5,622.8 ms** *(blank for 5.6s!)* | **11.7× faster** |

> Why Apple Activity Monitor feels slow to open: it opens an empty window (`386 ms`), stalls on a blank table (`565 ms`), and then leaves the **`% CPU` column completely blank and unsorted for 5.6 seconds** while waiting for `sysmond`'s second 5-second sampling interval. **Activity.app** starts its baseline + 60 ms delta burst on line 1 of `main()` while AppKit initializes, so real sorted `% CPU` is already populated on launch.

### Steady-State CPU, Power & Memory

| Metric | **Activity.app** | **Apple Activity Monitor** | Comparison |
|---|---:|---:|---|
| **Stripped binary size** | **625 KB** (`arm64`) | 1,350 KB (`universal`) | **2.16× smaller** |
| **`.app` bundle size** | **796 KB** | 1.5 MB | **1.9× smaller** |
| **Steady-state CPU (5s active)** | **0.93%** (`0.71%` P-core) | 1.78% (`0.61%` P-core)\* | **1.91× lower CPU** |
| **Steady-state Power (5s active)** | **36.0 mW** | 28.2 mW\* | Comparable (all in-process) |
| **Physical Footprint (5s active)** | **101.8 MB** (`32 MB` Malloc) | 109.0 MB (`40 MB` Malloc)\* | **−7.2 MB (−20% Malloc)** |
| **CoreAnimation Memory (5s active)** | **1.74 MB** (`45` regions) | 3.09 MB (`67` regions) | **44% lower CA memory** |
| **Graphics Dirty (5s active)** | **2.16 MB** | 3.34 MB | **35% lower Gfx dirty** |
| **Hidden / occluded (1s interval)** | **0.01% CPU · 0.3 mW** (`89.7 MB`) | *(polled via `sysmond`)* | **~0% idle sleep** |
| **Steady-state CPU (1s active)** | **4.03%** (`1.74 MB` CA, `46` reg)\*\* | — *(5s default)* | 1 Hz live table & graphs |

> \* Apple's `Activity Monitor` process metrics exclude its separate privileged background daemon (`sysmond`), which performs process enumeration and `rusage` collection out-of-process. **Activity.app** performs 100% of kernel telemetry collection in-process.
>
> \*\* At 1s active refresh, macOS's 1 Hz GPU/Metal backing store stays un-reclaimed between ticks (`Gfx dirty = 118 MB`, `FP = 227.8 MB`); at Apple's default 5s interval or when hidden/occluded, macOS reclaims graphics buffers (`2.16 MB` dirty, `101.8 MB` active / `89.7 MB` hidden).

### In-process Telemetry Breakdown (`--bench-sample`)

| Collector Profile | p50 | p95 | Processes | Breakdown |
|---|---:|---:|---:|---|
| `SampleMask::cpu_minimal()` | **2.74 ms** | 2.96 ms | 970 | `procs=2.53ms`, `cpu=26µs`, `mem=15µs` |
| `SampleMask::all()` | **3.73 ms** | 8.77 ms | 970 | `procs=3.03ms`, `assert=240µs`, `net=146µs`, `disk=138µs`, `eng=108µs`, `gpu=101µs` |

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

## Verification

```bash
cargo test --release                                        # SDK ABI + TCB + live telemetry verifiers
cargo test --release --features ui-fuzzer --test ui_interaction_fuzzer  # Headless AppKit UI fuzzer & zero-flicker tests
python3 scripts/bench.py --with-oracle                      # Side-by-side benchmark vs Apple Activity Monitor
```
