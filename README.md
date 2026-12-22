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

- **Pixel-identical native UI** — macOS `NSTableViewStyle::Inset` rows, unified seamless titlebar & Liquid Glass toolbar (`Stop`, `Inspect`, `Actions`, `CPU / Memory / Energy / Disk / Network`, `Search`), and single-canvas Retina CoreGraphics summary cards across all 5 tabs.
- **Zero-flicker updates** — lockstep-synchronized `NSOutlineView` incremental diffs powered by an $O(M \log M)$ Longest Increasing Subsequence (LIS) move planner and exact per-visible-row presentation hashing so off-screen process churn invalidates zero visible rows.
- **In-process 3 ms telemetry** — samples 1,000+ live processes directly in ~3.17 ms p50 with demand-driven `SampleMask` collection and `0.02% CPU` / `0.6 mW` sleep when hidden or occluded.
- **Full Activity Monitor feature set** — hierarchical process view, 11 filter modes, live process search, customizable per-tab columns, Process Inspector (Memory / Statistics / Open Files & Ports), Process Sampling, Spindump / Diagnostics, Quit & Send Signal, floating CPU Usage / CPU History / GPU History windows, and live Dock icon meters.
- **Hardened ≤ 1,000 LOC TCB** — isolated `src/tcb/` core with SDK-verified `#[repr(C)]` kernel ABI tests, Mach incarnation verification (`(pid, start_abstime, exe_uuid)`) before every quit/signal action, and automated headless AppKit interaction fuzzing.

## Performance & Memory

Measured head-to-head on **Apple M4 Pro (macOS 27.3.1, ~1,060 live processes)** using [`scripts/bench.py --with-oracle`](scripts/bench.py) (10-second steady-state windows after warmup):

| Metric | **Activity.app** | **Apple Activity Monitor** | Comparison |
|---|---:|---:|---|
| **Stripped binary size** | **625 KB** (`arm64`) | 1,350 KB (`universal`) | **2.16× smaller** |
| **`.app` bundle size** | **796 KB** | 1.5 MB | **1.9× smaller** |
| **Steady-state CPU (5s active)** | **1.49%** (`0.84%` P-core) | 2.93% (`1.33%` P-core)\* | **1.97× lower CPU** |
| **Steady-state Power (5s active)** | **41.6 mW** | 78.6 mW\* | **1.89× lower power** |
| **Physical Footprint (5s active)** | **120.6 MB** (`35 MB` Malloc) | 123.0 MB (`40 MB` Malloc)\* | **−2.4 MB (−12% Malloc)** |
| **CoreAnimation Memory (5s active)** | **2.2 MB** (`75` regions) | 3.2 MB (`94` regions) | **30% lower CA memory** |
| **Hidden / occluded (1s interval)** | **0.02% CPU · 0.6 mW** (`117.3 MB`) | *(polled via `sysmond`)* | **~0% idle sleep** |
| **Wakeups / sec (steady-state)** | **0.0 /s** | 0.0 /s | Matched |
| **Steady-state CPU (1s active)** | 4.34% (`3.66%` P-core, `158.5 mW`)\*\* | 1.83% (`0.84%` P-core, `37.4 mW`)\* | In-process vs `sysmond` |

> \* Apple's `Activity Monitor` process metrics exclude its separate privileged background daemon (`sysmond`), which performs process enumeration and `rusage` collection out-of-process. **Activity.app** performs 100% of kernel telemetry collection in-process.
>
> \*\* At 1s active refresh, AppKit's 1 Hz full-window compositing (`Gfx dirty = 114 MB`) dominates CPU/power; at Apple's default 5s interval or when hidden/occluded, graphics dirty footprint drops to `2.4 MB`.

### In-process Telemetry Breakdown (`--bench-sample`)

| Collector Profile | p50 | p95 | Processes | Breakdown |
|---|---:|---:|---:|---|
| `SampleMask::cpu_minimal()` | **3.17 ms** | 4.04 ms | 1,057 | `procs=3.01ms`, `cpu=28µs`, `mem=14µs` |
| `SampleMask::all()` | **4.08 ms** | 12.72 ms | 1,068 | `procs=3.25ms`, `assert=193µs`, `net=189µs`, `disk=173µs`, `eng=140µs`, `gpu=111µs` |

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
