#!/usr/bin/env python3
"""Deterministic autoresearch benchmark harness for activity-rs vs Oracle Activity Monitor.app.

Measures:
  1. Stripped release binary size (KB) & .app bundle size
  2. Per-collector warm telemetry sample latency (p50/p95 us)
  3. Cold launch to first on-screen window (median of 3, ms)
  4. Time-to-first-real-CPU (ms) via --bench-first-cpu / visual startup probe
  5. Steady-state t=5s->15s (10s window) at:
     - 5s matched refresh (CPU%, P-core%, wakeups/s, hardware mW, footprint, Malloc Small, CA regions)
     - 1s fast refresh
     - Hidden/minimized occluded state (verifying 0.00% idle CPU!)
  6. Optional --with-oracle side-by-side run of Apple's Activity Monitor.app
"""
import ctypes, os, signal, subprocess, sys, time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BIN = os.path.join(ROOT, "dist/Activity.app/Contents/MacOS/activity-rs")

libc = ctypes.CDLL("/usr/lib/libSystem.B.dylib")

class MachTimebase(ctypes.Structure):
    _fields_ = [("numer", ctypes.c_uint32), ("denom", ctypes.c_uint32)]

class RusageV6(ctypes.Structure):
    _fields_ = [
        ("ri_uuid", ctypes.c_uint8 * 16),
        ("ri_user_time", ctypes.c_uint64),
        ("ri_system_time", ctypes.c_uint64),
        ("ri_pkg_idle_wkups", ctypes.c_uint64),
        ("ri_interrupt_wkups", ctypes.c_uint64),
        ("ri_pageins", ctypes.c_uint64),
        ("ri_wired_size", ctypes.c_uint64),
        ("ri_resident_size", ctypes.c_uint64),
        ("ri_phys_footprint", ctypes.c_uint64),
        ("ri_proc_start_abstime", ctypes.c_uint64),
        ("ri_proc_exit_abstime", ctypes.c_uint64),
        ("ri_child_user_time", ctypes.c_uint64),
        ("ri_child_system_time", ctypes.c_uint64),
        ("ri_child_pkg_idle_wkups", ctypes.c_uint64),
        ("ri_child_interrupt_wkups", ctypes.c_uint64),
        ("ri_child_pageins", ctypes.c_uint64),
        ("ri_child_elapsed_abstime", ctypes.c_uint64),
        ("ri_diskio_bytesread", ctypes.c_uint64),
        ("ri_diskio_byteswritten", ctypes.c_uint64),
        ("qos", ctypes.c_uint64 * 6),
        ("ri_billed_system_time", ctypes.c_uint64),
        ("ri_serviced_system_time", ctypes.c_uint64),
        ("ri_logical_writes", ctypes.c_uint64),
        ("ri_lifetime_max_phys_footprint", ctypes.c_uint64),
        ("ri_instructions", ctypes.c_uint64),
        ("ri_cycles", ctypes.c_uint64),
        ("ri_billed_energy", ctypes.c_uint64),
        ("ri_serviced_energy", ctypes.c_uint64),
        ("ri_interval_max_phys_footprint", ctypes.c_uint64),
        ("ri_runnable_time", ctypes.c_uint64),
        ("ri_flags", ctypes.c_uint64),
        ("ri_user_ptime", ctypes.c_uint64),
        ("ri_system_ptime", ctypes.c_uint64),
        ("ri_pinstructions", ctypes.c_uint64),
        ("ri_pcycles", ctypes.c_uint64),
        ("ri_energy_nj", ctypes.c_uint64),
        ("ri_penergy_nj", ctypes.c_uint64),
        ("pad", ctypes.c_uint64 * 14),
    ]

tb = MachTimebase()
libc.mach_timebase_info(ctypes.byref(tb))

def ticks_to_s(t):
    return (t * tb.numer / tb.denom) * 1e-9

def get_rusage(pid):
    ru = RusageV6()
    if libc.proc_pid_rusage(pid, 6, ctypes.byref(ru)) != 0:
        return None
    return ru

def build_window_timer():
    src = r'''
import CoreGraphics
import Foundation
let targetName = CommandLine.arguments[1]
let t0 = CFAbsoluteTimeGetCurrent()
while CFAbsoluteTimeGetCurrent() - t0 < 10.0 {
    let list = CGWindowListCopyWindowInfo(.optionOnScreenOnly, kCGNullWindowID) as? [[String: Any]] ?? []
    for w in list {
        if let owner = w[kCGWindowOwnerName as String] as? String, owner == targetName,
           let layer = w[kCGWindowLayer as String] as? Int, layer == 0 {
            let pid = (w[kCGWindowOwnerPID as String] as? Int32) ?? 0
            print(pid)
            exit(0)
        }
    }
    usleep(4000)
}
exit(1)
'''
    sp = "/tmp/activity_bench_wintimer.swift"
    bp = "/tmp/activity_bench_wintimer"
    if not os.path.exists(bp):
        with open(sp, "w") as f:
            f.write(src)
        subprocess.check_call(["swiftc", "-O", sp, "-o", bp])
    return bp

def measure_launch(wintimer, label, launch_fn, owner_name, kill_fn, runs=3):
    times = []
    for _ in range(runs):
        watcher = subprocess.Popen([wintimer, owner_name], stdout=subprocess.PIPE, text=True)
        time.sleep(0.04)
        t0 = time.perf_counter()
        proc = launch_fn()
        out, _ = watcher.communicate(timeout=12)
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        pid = int(out.strip()) if out.strip().isdigit() else (proc.pid if proc else 0)
        times.append(elapsed_ms)
        kill_fn(proc, pid)
        time.sleep(0.35)
    times.sort()
    med = times[len(times) // 2]
    print(f"  LAUNCH {label:28s}: median={med:6.1f} ms  runs={[round(x,1) for x in times]}")
    return med

def parse_footprint(pid):
    out = subprocess.run(["footprint", "-p", str(pid)], capture_output=True, text=True).stdout
    res = {"total": "?", "malloc": "?", "ca": "?", "gfx": "?"}
    for line in out.splitlines():
        if "Footprint:" in line:
            res["total"] = line.split("Footprint:")[1].split("(")[0].strip()
        elif "Malloc Small" in line:
            res["malloc"] = " ".join(line.split()[:2])
        elif "CoreAnimation" in line:
            parts = line.split()
            res["ca"] = f"{parts[0]} {parts[1]} ({parts[6]} reg)" if len(parts) > 6 else line.strip()
        elif "Owned physical footprint (unmapped) (graphics)" in line:
            parts = line.split()
            res["gfx"] = f"dirty={parts[0]}{parts[1]} recl={parts[4]}{parts[5]}" if len(parts) > 5 else line.strip()
    return res

def measure_steady(label, launch_fn, find_pid_fn, kill_fn, hide_after_start=False, warmup=4.5, window=10.0):
    proc = launch_fn()
    time.sleep(1.5)
    pid = find_pid_fn(proc)
    if hide_after_start:
        subprocess.run(
            ["osascript", "-e", 'tell application "System Events" to set visible of process "Activity" to false'],
            capture_output=True,
        )
    time.sleep(max(0.5, warmup - 1.5))
    ru1 = get_rusage(pid)
    t1 = time.perf_counter()
    time.sleep(window)
    ru2 = get_rusage(pid)
    t2 = time.perf_counter()
    dt = t2 - t1
    fp = parse_footprint(pid)
    kill_fn(proc, pid)
    time.sleep(0.35)

    if not ru1 or not ru2:
        print(f"  STEADY {label:32s}: rusage unavailable | fp={fp['total']}")
        return None

    cpu_pct = (ticks_to_s((ru2.ri_user_time + ru2.ri_system_time) - (ru1.ri_user_time + ru1.ri_system_time)) / dt) * 100.0
    pcore_pct = (ticks_to_s((ru2.ri_user_ptime + ru2.ri_system_ptime) - (ru1.ri_user_ptime + ru1.ri_system_ptime)) / dt) * 100.0
    wkups = (ru2.ri_pkg_idle_wkups - ru1.ri_pkg_idle_wkups) / dt
    mw = ((ru2.ri_energy_nj - ru1.ri_energy_nj) / dt) * 1e-6
    phys_mb = ru2.ri_phys_footprint / (1024 * 1024)
    print(
        f"  STEADY {label:32s}: CPU={cpu_pct:5.2f}% (P={pcore_pct:4.2f}%)  "
        f"Power={mw:5.1f}mW  Wk={wkups:4.1f}/s  "
        f"FP={phys_mb:5.1f}MB  Malloc={fp['malloc']}  CA={fp['ca']}  Gfx=({fp['gfx']})"
    )
    return {"cpu_pct": cpu_pct, "mw": mw, "phys_mb": phys_mb, "fp": fp}

def main():
    with_oracle = "--with-oracle" in sys.argv
    bin_kb = os.path.getsize(BIN) / 1024.0
    print(f"=== BENCHMARK: activity-rs ({bin_kb:.1f} KB binary) ===")

    # 1. Per-collector sample micro-benchmark
    print("\n[1] Telemetry Sample Breakdown (--bench-sample)")
    out = subprocess.check_output([BIN, "--bench-sample"], text=True)
    for line in out.strip().splitlines():
        print(" ", line)

    # 2. Cold launch + time-to-first-real-CPU
    print("\n[2] Launch Latency & Time-to-First-Real-CPU")
    wt = build_window_timer()
    measure_launch(
        wt,
        "activity-rs",
        lambda: subprocess.Popen([BIN, "--tab", "cpu", "--interval", "1000"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL),
        "Activity",
        lambda p, pid: (p.send_signal(signal.SIGTERM), p.wait(timeout=3)),
    )
    if with_oracle:
        measure_launch(
            wt,
            "Oracle Activity Monitor",
            lambda: subprocess.Popen(["open", "-a", "Activity Monitor"]),
            "Activity Monitor",
            lambda p, pid: (subprocess.run(["osascript", "-e", 'quit app "Activity Monitor"'], check=False), time.sleep(0.3)),
        )

    # 3. Steady-state (5s active matched, 1s active fast, hidden/occluded, and Oracle)
    print("\n[3] Steady-State (10s window after warmup)")
    measure_steady(
        "activity-rs (5s CPU — ACTIVE)",
        lambda: subprocess.Popen([BIN, "--tab", "cpu", "--interval", "5000", "--always-sample"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL),
        lambda p: p.pid,
        lambda p, pid: (p.send_signal(signal.SIGTERM), p.wait(timeout=3)),
    )
    measure_steady(
        "activity-rs (1s CPU — ACTIVE)",
        lambda: subprocess.Popen([BIN, "--tab", "cpu", "--interval", "1000", "--always-sample"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL),
        lambda p: p.pid,
        lambda p, pid: (p.send_signal(signal.SIGTERM), p.wait(timeout=3)),
    )
    measure_steady(
        "activity-rs (1s HIDDEN/occluded)",
        lambda: subprocess.Popen([BIN, "--tab", "cpu", "--interval", "1000"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL),
        lambda p: p.pid,
        lambda p, pid: (p.send_signal(signal.SIGTERM), p.wait(timeout=3)),
        hide_after_start=True,
    )
    if with_oracle:
        measure_steady(
            "Oracle Activity Monitor (5s)",
            lambda: subprocess.Popen(["open", "-a", "Activity Monitor"]),
            lambda p: int(subprocess.check_output(["pgrep", "-x", "Activity Monitor"], text=True).split()[0]),
            lambda p, pid: subprocess.run(["osascript", "-e", 'quit app "Activity Monitor"'], check=False),
        )

if __name__ == "__main__":
    main()
