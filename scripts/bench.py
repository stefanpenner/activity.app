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

def build_startup_probe():
    """Compiles a pure CoreGraphics Swift probe (zero ML/Vision overhead!) that spawns the
    target directly from t=0 and measures:
      - WIN:   exec -> first on-screen window in WindowServer (ms)
      - TABLE: exec -> first captured frame with populated process table rows (ms)
      - CPU:   exec -> first captured frame with populated digits inside the '% CPU' column (ms)
    """
    src = r'''
import Foundation
import CoreGraphics
import ImageIO

let targetName = CommandLine.arguments[1]
let maxWaitSec = Double(CommandLine.arguments[2]) ?? 8.5
let launchExec = CommandLine.arguments[3]
let launchArgs = Array(CommandLine.arguments.dropFirst(4))

let tmpDir = "/tmp/activity_probe_\(getpid())"
try? FileManager.default.createDirectory(atPath: tmpDir, withIntermediateDirectories: true)
defer { try? FileManager.default.removeItem(atPath: tmpDir) }

func loadPixels(_ path: String) -> (Int, Int, [UInt8])? {
    guard let src = CGImageSourceCreateWithURL(URL(fileURLWithPath: path) as CFURL, nil),
          let cg = CGImageSourceCreateImageAtIndex(src, 0, nil) else { return nil }
    let w = cg.width, h = cg.height
    var data = [UInt8](repeating: 0, count: w * h * 4)
    guard let ctx = CGContext(data: &data, width: w, height: h, bitsPerComponent: 8, bytesPerRow: w * 4,
                              space: CGColorSpaceCreateDeviceRGB(), bitmapInfo: CGImageAlphaInfo.premultipliedLast.rawValue) else { return nil }
    ctx.draw(cg, in: CGRect(x: 0, y: 0, width: w, height: h))
    return (w, h, data)
}

func countBright(_ w: Int, _ h: Int, _ data: [UInt8], x0: Int, x1: Int, y0: Int, y1: Int) -> Int {
    var bright = 0
    for y in stride(from: max(0, y0), to: min(h, y1), by: 2) {
        for x in stride(from: max(0, x0), to: min(w, x1), by: 2) {
            let i = (y * w + x) * 4
            if data[i+3] == 255 && (Int(data[i]) > 140 || Int(data[i+1]) > 140 || Int(data[i+2]) > 140) {
                bright += 1
            }
        }
    }
    return bright
}

/// Finds the exact X positions of the crisp vertical table header dividers
/// (`r in 52..85`, neutral gray, continuous >= 26px across the header bar).
func findColumnDividers(_ w: Int, _ h: Int, _ data: [UInt8]) -> (Int, [Int]) {
    var topY = 0, leftX = 0, rightX = w - 1
    for y in 0..<h { if data[(y*w + w/2)*4 + 3] == 255 { topY = y; break } }
    let midY = h / 2
    for x in 0..<w { if data[(midY*w + x)*4 + 3] == 255 { leftX = x; break } }
    for x in stride(from: w-1, through: 0, by: -1) { if data[(midY*w + x)*4 + 3] == 255 { rightX = x; break } }

    var divs: [Int] = [leftX]
    for x in (leftX + 100)..<(rightX - 20) {
        var hits = 0
        for dy in 108...152 {
            let y = topY + dy
            if y >= h { continue }
            let i = (y * w + x) * 4
            let r = Int(data[i]), g = Int(data[i+1]), b = Int(data[i+2])
            if r >= 52 && r <= 85 && abs(r - g) < 6 && abs(g - b) < 6 {
                hits += 1
            }
        }
        if hits >= 26 {
            if x - divs.last! > 40 {
                divs.append(x)
            }
        }
    }
    divs.append(rightX)
    return (topY, divs)
}

/// Returns true once EVERY primary metric column (columns 1..min(5, count-2), which always
/// includes `% CPU` regardless of user column ordering) contains rendered digits (zero blank columns).
func allPrimaryColumnsPopulated(_ w: Int, _ h: Int, _ data: [UInt8], topY: Int, divs: [Int]) -> Bool {
    guard divs.count >= 4 else { return false }
    let checkEnd = min(6, divs.count - 1)
    let y0 = topY + 170
    let y1 = min(h - 240, topY + 1000)
    for k in 1..<checkEnd {
        let x0 = divs[k] + 6
        let x1 = divs[k + 1] - 6
        if x1 - x0 < 40 { continue }
        let b = countBright(w, h, data, x0: x0, x1: x1, y0: y0, y1: y1)
        if b < 80 {
            return false
        }
    }
    return true
}

// Launch target process at exact t0!
let target = Process()
target.executableURL = URL(fileURLWithPath: launchExec)
target.arguments = launchArgs
target.standardOutput = FileHandle.nullDevice
target.standardError = FileHandle.nullDevice
let t0 = CFAbsoluteTimeGetCurrent()
try? target.run()

var tWin: Double = -1
var tTable: Double = -1
var tCpu: Double = -1
var wid: CGWindowID = 0
var idx = 0
var cachedDivs: (Int, [Int])? = nil

while CFAbsoluteTimeGetCurrent() - t0 < maxWaitSec {
    if wid == 0 {
        let list = CGWindowListCopyWindowInfo(.optionOnScreenOnly, kCGNullWindowID) as? [[String: Any]] ?? []
        for w in list {
            let owner = (w[kCGWindowOwnerName as String] as? String) ?? ""
            let layer = (w[kCGWindowLayer as String] as? Int) ?? -1
            let bounds = (w[kCGWindowBounds as String] as? [String: Any]) ?? [:]
            let width = (bounds["Width"] as? Double) ?? 0
            if owner == targetName && layer == 0 && width > 400 {
                wid = (w[kCGWindowNumber as String] as? CGWindowID) ?? 0
                tWin = (CFAbsoluteTimeGetCurrent() - t0) * 1000.0
                break
            }
        }
        if wid == 0 { usleep(3000); continue }
    }
    // Timestamp right before screencapture so PNG encoding time (~110ms) isn't billed to the app!
    let tCap = (CFAbsoluteTimeGetCurrent() - t0) * 1000.0
    let path = "\(tmpDir)/f_\(idx).png"
    idx += 1
    let p = Process()
    p.executableURL = URL(fileURLWithPath: "/usr/sbin/screencapture")
    p.arguments = ["-l", "\(wid)", "-x", "-o", path]
    try? p.run()
    p.waitUntilExit()
    if FileManager.default.fileExists(atPath: path), let (w, h, data) = loadPixels(path) {
        if tTable < 0 {
            let b = countBright(w, h, data, x0: w/10, x1: (w*9)/10, y0: h/4, y1: (h*65)/100)
            if b >= 800 { tTable = tCap }
        }
        if tTable >= 0 {
            if cachedDivs == nil {
                cachedDivs = findColumnDividers(w, h, data)
            }
            let (topY, divs) = cachedDivs!
            if allPrimaryColumnsPopulated(w, h, data, topY: topY, divs: divs) {
                tCpu = tCap
                break
            }
        }
    }
    if tCap < 1500.0 {
        usleep(20000)
    } else {
        usleep(120000)
    }
}

print(String(format: "WIN=%.1f TABLE=%.1f CPU=%.1f", tWin, tTable, tCpu))
'''
    sp = "/tmp/activity_bench_startup_probe.swift"
    bp = "/tmp/activity_bench_startup_probe"
    with open(sp, "w") as f:
        f.write(src)
    subprocess.check_call(["swiftc", "-O", sp, "-o", bp])
    return bp

def measure_startup_phases(probe_bin, label, launch_cmd, owner_name, kill_fn, runs=3, max_wait=8.5):
    wins, tables, cpus = [], [], []
    for _ in range(runs):
        kill_fn(None, 0)
        time.sleep(0.35)
        out = subprocess.check_output(
            [probe_bin, owner_name, str(max_wait)] + launch_cmd,
            text=True,
            timeout=max_wait + 25,
        )
        kill_fn(None, 0)
        for tok in out.strip().split():
            if tok.startswith("WIN="): wins.append(float(tok[4:]))
            elif tok.startswith("TABLE="): tables.append(float(tok[6:]))
            elif tok.startswith("CPU="): cpus.append(float(tok[4:]))
    wins.sort(); tables.sort(); cpus.sort()
    mw, mt, mc = wins[len(wins)//2], tables[len(tables)//2], cpus[len(cpus)//2]
    print(
        f"  STARTUP {label:26s}: window={mw:6.1f} ms | table={mt:6.1f} ms | "
        f"first_real_CPU={mc:6.1f} ms  (cpu_runs={[round(x,0) for x in cpus]})"
    )
    return {"win": mw, "table": mt, "cpu": mc}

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
            ["osascript", "-e", f'tell application "System Events" to set visible of (first process whose unix id is {pid}) to false'],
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

    # 2. Cold launch + Time-to-First-Populated-Table + Time-to-First-Real-%CPU
    print("\n[2] Startup Latency (Window -> Populated Table -> First Real % CPU)")
    probe = build_startup_probe()
    measure_startup_phases(
        probe,
        "activity-rs",
        [BIN, "--tab", "cpu", "--interval", "1000"],
        "Activity",
        lambda p, pid: subprocess.run(["killall", "activity-rs"], capture_output=True),
        max_wait=2.5,
    )
    if with_oracle:
        subprocess.run(["defaults", "write", "com.apple.ActivityMonitor", "SelectedTab", "-int", "0"], check=False)
        measure_startup_phases(
            probe,
            "Oracle Activity Monitor",
            ["/usr/bin/open", "-a", "Activity Monitor"],
            "Activity Monitor",
            lambda p, pid: (subprocess.run(["killall", "Activity Monitor"], capture_output=True), time.sleep(0.25)),
            max_wait=8.5,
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

    # 4. Sanity check: verify zero orphaned `nettop` helpers (PPID=1) leaked during benchmarking
    ps_out = subprocess.run(["ps", "-Ao", "pid,ppid,command"], capture_output=True, text=True).stdout
    orphans = [
        line.strip()
        for line in ps_out.splitlines()
        if "/usr/bin/nettop" in line and "-J packets_in,bytes_in,packets_out,bytes_out" in line
    ]
    if orphans:
        print("\n[!] WARNING: orphaned nettop helper(s) detected, cleaning up:")
        for line in orphans:
            print("   ", line)
            try:
                os.kill(int(line.split()[0]), signal.SIGKILL)
            except Exception:
                pass
        sys.exit(1)

if __name__ == "__main__":
    main()
