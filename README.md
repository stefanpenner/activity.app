<p align="center">
  <img src="assets/icon.png" width="128" height="128" alt="Activity.app icon" />
</p>

<h1 align="center">Activity.app</h1>

<p align="center">
  An instant, native Rust replacement for macOS Activity Monitor.
</p>

<p align="center">
  <img src="assets/screenshot-cpu.png" width="780" alt="Activity.app screenshot" />
</p>

---

## What it does

**Activity.app** is a drop-in replacement for macOS Activity Monitor written in native Rust and AppKit. Same familiar layout, without the five-second wait for `% CPU` to appear:

- **Opens with real data** — launches in `~398 ms` with live, sorted `% CPU` already on screen instead of staring at a blank table.
- **Tiny and native** — a `~725 KB` Rust binary using native AppKit tables, 120 Hz ProMotion scrolling, and zero helper daemons.
- **Built for Apple Silicon** — live SoC watts, P/E/GPU clocks, memory bandwidth, die and SSD thermals, fan RPM, and a floating Liquid Glass HUD (`Cmd+5`), all without root.
- **Fast search and inspection** — filter by thresholds or attributes (`>50`, `mem>1g`, `user:root`, `gpu`), hold brief CPU spikes before they vanish, copy rows as TSV, and inspect live sockets and open files.
- **Menu Bar and Dock meters** — optional Retina CPU sparkline in the Menu Bar (`View → Menu Bar Meter`) plus live CPU, Memory, Disk, and Network Dock icons.
- **Automatic updates** — installs as a standard macOS app with built-in [Sparkle](https://sparkle-project.org/) updates.

## Performance

Measured head-to-head on an Apple M4 Pro (macOS 27.3.1, ~960 live processes) using [`scripts/bench.py`](scripts/bench.py):

| Metric | Activity.app | Apple Activity Monitor |
|---|---:|---:|
| **First window** | **398 ms** | 432 ms |
| **First real sorted `% CPU`** | **398 ms** | 5,751 ms *(14.5× slower)* |
| **Steady-state CPU** *(5s refresh)* | **1.2%** | 1.9%\* |
| **CoreAnimation memory** *(5s refresh)* | **1.9 MB** | 3.0 MB |
| **Hidden / occluded** | **0.02% CPU · 0.5 mW** | Polled via `sysmond` |
| **Full sample** *(~990 processes)* | **2.9–3.7 ms** | Out-of-process |
| **Stripped binary size** | **725 KB** (`arm64`) | 1.35 MB (`universal`) |

\* Apple Activity Monitor delegates collection to a separate `sysmond` daemon and leaves `% CPU` blank until its second 5-second tick. Activity.app collects everything in-process on Efficiency cores and finishes its baseline delta while the window opens.

## Install

### Download the app

1. Download the latest `Activity-<version>.dmg` from [GitHub Releases](https://github.com/stefanpenner/activity.app/releases).
2. Drag **Activity.app** to `/Applications` and open it.

### Or build from source

Requires macOS 14+ and Rust (`cargo`):

```bash
git clone https://github.com/stefanpenner/activity.app.git
cd activity.app
./scripts/install.sh
```

## Usage

| Shortcut | Action |
|---|---|
| `Ctrl+1` … `Ctrl+5` | Switch between CPU, Memory, Energy, Disk, and Network |
| `Shift+Cmd+[` / `]` | Previous / Next tab |
| `Cmd+F` | Smart search (`>50`, `mem>1g`, `user:root`, `pid:123`, `qos:bg`, `gpu`) |
| `Cmd+I` or double-click | Inspect selected process |
| `Cmd+C` | Copy selected rows as TSV |
| `Option+Cmd+Q` | Quit or Force Quit selected process |
| `Cmd+P` | Pause / resume updates |
| `Cmd+R` | Refresh now |
| `Cmd+1` … `Cmd+4` | Main window, CPU Usage, CPU History, GPU History |
| `Cmd+5` | Floating Apple Silicon HUD |
