//! Fast, allocation-minimized human-readable formatters matching macOS Activity Monitor.

pub const NO_VALUE: &str = "--";

/// Formats memory byte quantities using binary 1024-base steps labeled
/// `bytes`, `KB`, `MB`, `GB`, `TB` (matching macOS Activity Monitor Memory tab).
pub fn format_bytes_mem(bytes: u64) -> String {
    const KB: f64 = 1024.0;
    const MB: f64 = 1024.0 * 1024.0;
    const GB: f64 = 1024.0 * 1024.0 * 1024.0;
    const TB: f64 = 1024.0 * 1024.0 * 1024.0 * 1024.0;

    let b = bytes as f64;
    if bytes == 0 {
        "0 bytes".to_string()
    } else if b < KB {
        format!("{bytes} bytes")
    } else if b < MB {
        format!("{:.1} KB", b / KB)
    } else if b < GB {
        format!("{:.1} MB", b / MB)
    } else if b < TB {
        format!("{:.2} GB", b / GB)
    } else {
        format!("{:.2} TB", b / TB)
    }
}

/// Formats Disk/Network byte quantities using SI 1000-base steps (matching macOS).
pub fn format_bytes_si(bytes: u64) -> String {
    const KB: f64 = 1_000.0;
    const MB: f64 = 1_000_000.0;
    const GB: f64 = 1_000_000_000.0;
    const TB: f64 = 1_000_000_000_000.0;

    let b = bytes as f64;
    if bytes == 0 {
        "0 bytes".to_string()
    } else if b < KB {
        format!("{bytes} bytes")
    } else if b < MB {
        format!("{:.1} KB", b / KB)
    } else if b < GB {
        format!("{:.1} MB", b / MB)
    } else if b < TB {
        format!("{:.2} GB", b / GB)
    } else {
        format!("{:.2} TB", b / TB)
    }
}

/// Formats transfer rate in SI bytes/sec (`0 bytes/sec`, `14.2 KB/sec`, `3.1 MB/sec`).
pub fn format_rate_si(bytes_per_sec: f64) -> String {
    if !bytes_per_sec.is_finite() || bytes_per_sec <= 0.5 {
        return "0 bytes/sec".to_string();
    }
    const KB: f64 = 1_000.0;
    const MB: f64 = 1_000_000.0;
    const GB: f64 = 1_000_000_000.0;

    if bytes_per_sec < KB {
        format!("{:.0} bytes/sec", bytes_per_sec)
    } else if bytes_per_sec < MB {
        format!("{:.1} KB/sec", bytes_per_sec / KB)
    } else if bytes_per_sec < GB {
        format!("{:.1} MB/sec", bytes_per_sec / MB)
    } else {
        format!("{:.2} GB/sec", bytes_per_sec / GB)
    }
}

/// Formats CPU or GPU percentage (`0.0`, `14.2`, `312.5`).
pub fn format_pct(pct: f64) -> String {
    if !pct.is_finite() || pct < 0.0 {
        return NO_VALUE.to_string();
    }
    format!("{pct:.1}")
}

/// Formats percentage with `%` suffix (`14.2%`).
pub fn format_pct_with_symbol(pct: f64) -> String {
    if !pct.is_finite() || pct < 0.0 {
        return NO_VALUE.to_string();
    }
    format!("{pct:.2}%")
}

/// Formats cumulative CPU/GPU nanoseconds identically to Apple Activity Monitor:
/// - `< 1 min`: `0.00`, `1.58`, `42.45`
/// - `1 min ..< 1 hr`: `5:10.24`
/// - `>= 1 hr`: `67:02:16.63`
pub fn format_cpu_time(ns: u64) -> String {
    let total_cs = ns / 10_000_000; // centiseconds
    let cs = total_cs % 100;
    let total_secs = total_cs / 100;
    let secs = total_secs % 60;
    let total_mins = total_secs / 60;
    let mins = total_mins % 60;
    let hours = total_mins / 60;
    if hours > 0 {
        format!("{hours}:{mins:02}:{secs:02}.{cs:02}")
    } else if mins > 0 {
        format!("{mins}:{secs:02}.{cs:02}")
    } else {
        format!("{secs}.{cs:02}")
    }
}

/// Formats integer counts with thousands commas (`1,248`).
pub fn format_count(n: u64) -> String {
    let s = n.to_string();
    let bytes = s.as_bytes();
    let len = bytes.len();
    if len <= 3 {
        return s;
    }
    let mut out = String::with_capacity(len + (len - 1) / 3);
    for (i, &b) in bytes.iter().enumerate() {
        if i > 0 && (len - i) % 3 == 0 {
            out.push(',');
        }
        out.push(b as char);
    }
    out
}

/// Formats ops/sec rate (`0`, `142`, `12.4K`).
pub fn format_ops_rate(ops: f64) -> String {
    if !ops.is_finite() || ops < 0.05 {
        return "0".to_string();
    }
    if ops < 10.0 {
        format!("{ops:.1}")
    } else if ops < 10_000.0 {
        format_count(ops.round() as u64)
    } else {
        format!("{:.1}K", ops / 1000.0)
    }
}

/// Formats energy score (`0.0`, `14.8`).
pub fn format_energy(val: f64) -> String {
    if !val.is_finite() || val < 0.0 {
        return NO_VALUE.to_string();
    }
    format!("{val:.1}")
}

/// Formats duration in seconds as `H:MM` (e.g., Time on battery / Time remaining).
pub fn format_duration_hm(secs: u64) -> String {
    let total_mins = secs / 60;
    let hours = total_mins / 60;
    let mins = total_mins % 60;
    format!("{hours}:{mins:02}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats_bytes_and_rates() {
        assert_eq!(format_bytes_mem(0), "0 bytes");
        assert_eq!(format_bytes_mem(512), "512 bytes");
        assert_eq!(format_bytes_mem(1024), "1.0 KB");
        assert_eq!(format_bytes_mem(1024 * 1024 * 128), "128.0 MB");
        assert_eq!(format_bytes_mem(1024 * 1024 * 1024 * 2), "2.00 GB");

        assert_eq!(format_bytes_si(0), "0 bytes");
        assert_eq!(format_bytes_si(1_500_000), "1.5 MB");
        assert_eq!(format_rate_si(0.0), "0 bytes/sec");
        assert_eq!(format_rate_si(2_500_000.0), "2.5 MB/sec");
    }

    #[test]
    fn formats_time_and_counts() {
        assert_eq!(format_cpu_time(0), "0.00");
        assert_eq!(format_cpu_time(42_450_000_000), "42.45");
        assert_eq!(format_cpu_time(65_430_000_000), "1:05.43");
        assert_eq!(format_cpu_time(3_661_050_000_000), "1:01:01.05");
        assert_eq!(format_count(0), "0");
        assert_eq!(format_count(999), "999");
        assert_eq!(format_count(1_234_567), "1,234,567");
        assert_eq!(format_duration_hm(3665), "1:01");
    }
}
