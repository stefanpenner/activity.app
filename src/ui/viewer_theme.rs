//! Fast, adaptive-theme semantic syntax highlighter for diagnostic output windows.
//!
//! Architecture:
//! - Pure-Rust single-pass linear tokenizer (`compute_highlight_spans`) with zero regexes
//!   and an ASCII fast path for exact UTF-16 `NSRange` coordinates.
//! - Pre-allocated palette (`NSColor` + `NSFont` + `NSParagraphStyle`) applied once to a
//!   single `NSMutableAttributedString` (zero per-token dictionary allocations).
//! - Incremental chunk styling for live Unified Log tailing (`build_styled_text` on just
//!   the arriving 80 ms batch, appended directly to `NSTextStorage` in O(chunk)).

use objc2::rc::Retained;
use objc2::runtime::AnyObject;
use objc2::AnyThread;
use objc2_app_kit::{
    NSColor, NSColorSpace, NSFont, NSFontAttributeName, NSFontWeightRegular, NSFontWeightSemibold,
    NSForegroundColorAttributeName, NSMutableParagraphStyle, NSParagraphStyleAttributeName,
    NSScrollView, NSTextView,
};
use objc2_core_foundation::CGSize;
use objc2_foundation::{NSDictionary, NSMutableAttributedString, NSRange, NSString};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HighlightKind {
    UnifiedLogs,
    Sample,
    Memory,
    Codesign,
    ListeningPorts,
    PowerAndLaunchd,
    OpenFiles,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TokenStyle {
    Muted,
    Header,
    Accent,
    Purple,
    Green,
    Amber,
    Red,
    BoldBase,
}

impl TokenStyle {
    #[inline]
    fn is_bold(self) -> bool {
        matches!(
            self,
            Self::Header | Self::Red | Self::BoldBase | Self::Green
        )
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HighlightSpan {
    /// UTF-16 offset in the input text (exact `NSRange.location`).
    pub utf16_start: usize,
    /// UTF-16 length in the input text (exact `NSRange.length`).
    pub utf16_len: usize,
    pub style: TokenStyle,
}

const MAX_HIGHLIGHT_SPANS: usize = 24_000;

/// Helper converting a byte range `[b_start..b_end]` within `line` (whose UTF-16 start is
/// `line_u16_start`) into an exact UTF-16 `HighlightSpan`. Uses O(1) math on ASCII lines.
#[inline]
fn push_span(
    out: &mut Vec<HighlightSpan>,
    line: &str,
    line_is_ascii: bool,
    line_u16_start: usize,
    b_start: usize,
    b_end: usize,
    style: TokenStyle,
) {
    if b_end <= b_start || b_end > line.len() || out.len() >= MAX_HIGHLIGHT_SPANS {
        return;
    }
    let (u_start, u_len) = if line_is_ascii {
        (line_u16_start + b_start, b_end - b_start)
    } else {
        let pre = line[..b_start].encode_utf16().count();
        let len = line[b_start..b_end].encode_utf16().count();
        (line_u16_start + pre, len)
    };
    if u_len > 0 {
        out.push(HighlightSpan {
            utf16_start: u_start,
            utf16_len: u_len,
            style,
        });
    }
}

/// Computes non-overlapping, UTF-16-exact semantic highlight spans for `text` in a single pass.
pub fn compute_highlight_spans(kind: HighlightKind, text: &str) -> Vec<HighlightSpan> {
    let mut spans = Vec::with_capacity((text.len() / 24).clamp(32, 4096));
    let mut u16_cursor = 0usize;

    for raw_line in text.split_inclusive('\n') {
        let line = raw_line.strip_suffix('\n').unwrap_or(raw_line);
        let is_ascii = line.is_ascii();

        if !line.is_empty() && spans.len() < MAX_HIGHLIGHT_SPANS {
            match kind {
                HighlightKind::UnifiedLogs => {
                    highlight_log_line(&mut spans, line, is_ascii, u16_cursor);
                }
                HighlightKind::Sample => {
                    highlight_sample_line(&mut spans, line, is_ascii, u16_cursor);
                }
                HighlightKind::Memory => {
                    highlight_memory_line(&mut spans, line, is_ascii, u16_cursor);
                }
                HighlightKind::Codesign => {
                    highlight_codesign_line(&mut spans, line, is_ascii, u16_cursor);
                }
                HighlightKind::ListeningPorts => {
                    highlight_ports_line(&mut spans, line, is_ascii, u16_cursor);
                }
                HighlightKind::PowerAndLaunchd => {
                    highlight_power_launchd_line(&mut spans, line, is_ascii, u16_cursor);
                }
                HighlightKind::OpenFiles => {
                    highlight_open_files_line(&mut spans, line, is_ascii, u16_cursor);
                }
            }
        }

        u16_cursor += if raw_line.is_ascii() {
            raw_line.len()
        } else {
            raw_line.encode_utf16().count()
        };
        if spans.len() >= MAX_HIGHLIGHT_SPANS {
            break;
        }
    }
    spans
}

fn highlight_log_line(
    out: &mut Vec<HighlightSpan>,
    line: &str,
    ascii: bool,
    u0: usize,
) {
    let trimmed = line.trim_start();
    if trimmed.starts_with("--- Live tail") || trimmed.starts_with("--- Resumed live tail") {
        push_span(out, line, ascii, u0, 0, line.len(), TokenStyle::Green);
        return;
    }
    if trimmed.starts_with("Timestamp ")
        || trimmed.starts_with("Filtering the log data")
        || trimmed.starts_with("===")
    {
        push_span(out, line, ascii, u0, 0, line.len(), TokenStyle::Header);
        return;
    }
    if trimmed.starts_with("… (older log lines") || trimmed.starts_with("--- stderr ---") {
        push_span(out, line, ascii, u0, 0, line.len(), TokenStyle::Muted);
        return;
    }

    // Compact format: `2026-12-22 07:13:44.123 Df Process[1234:5678] [subsystem:cat] message`
    let b = line.as_bytes();
    if b.len() >= 23 && b[4] == b'-' && b[7] == b'-' && b[10] == b' ' && b[13] == b':' {
        push_span(out, line, ascii, u0, 0, 23, TokenStyle::Muted);
        let mut i = 23;
        while i < b.len() && b[i] == b' ' {
            i += 1;
        }
        // Log level token (Df, E, F, D, I, A)
        let ty_start = i;
        while i < b.len() && b[i] != b' ' {
            i += 1;
        }
        let ty = &line[ty_start..i];
        let ty_style = match ty {
            "E" | "F" | "Err" | "Fault" => TokenStyle::Red,
            "A" => TokenStyle::Amber,
            "D" | "I" => TokenStyle::Accent,
            _ => TokenStyle::Muted,
        };
        push_span(out, line, ascii, u0, ty_start, i, ty_style);

        while i < b.len() && b[i] == b' ' {
            i += 1;
        }
        // Process[PID:TID]
        let proc_start = i;
        while i < b.len() && b[i] != b' ' {
            i += 1;
        }
        if i > proc_start {
            push_span(out, line, ascii, u0, proc_start, i, TokenStyle::Accent);
        }

        while i < b.len() && b[i] == b' ' {
            i += 1;
        }
        // Optional `[subsystem:category]` or `(library.dylib)`
        if i < b.len() && (b[i] == b'[' || b[i] == b'(') {
            let close = if b[i] == b'[' { b']' } else { b')' };
            let sub_start = i;
            if let Some(rel) = b[i + 1..].iter().position(|&c| c == close) {
                let sub_end = i + 1 + rel + 1;
                push_span(out, line, ascii, u0, sub_start, sub_end, TokenStyle::Purple);
                i = sub_end;
            }
        }
        // Highlight error/fault message body cleanly when level is E/F
        if matches!(ty_style, TokenStyle::Red) && i < b.len() {
            push_span(out, line, ascii, u0, i, b.len(), TokenStyle::Red);
        }
    }
}

fn highlight_sample_line(
    out: &mut Vec<HighlightSpan>,
    line: &str,
    ascii: bool,
    u0: usize,
) {
    let trimmed = line.trim_start();
    if trimmed.starts_with("Call graph:")
        || trimmed.starts_with("Total number in stack")
        || trimmed.starts_with("Sort by top of stack")
        || trimmed.starts_with("Binary Images:")
        || trimmed.starts_with("===")
    {
        push_span(out, line, ascii, u0, 0, line.len(), TokenStyle::Header);
        return;
    }
    if trimmed.starts_with("----") {
        push_span(out, line, ascii, u0, 0, line.len(), TokenStyle::Muted);
        return;
    }

    // Header key-value lines (`Process: ...`, `Path: ...`, `Physical footprint: ...`)
    if !line.starts_with(' ') {
        if let Some(colon) = line.find(':') {
            if colon > 0 && colon < 32 {
                push_span(out, line, ascii, u0, 0, colon + 1, TokenStyle::Muted);
                if colon + 1 < line.len() {
                    push_span(out, line, ascii, u0, colon + 1, line.len(), TokenStyle::Accent);
                }
                return;
            }
        }
    }

    // Call graph tree line: leading spaces + tree glyphs (`+`, `!`, `:`, `|`) + sample count + symbol + `(in Lib)` + `[0x...]`
    let b = line.as_bytes();
    let mut i = 0;
    while i < b.len() && matches!(b[i], b' ' | b'+' | b'!' | b':' | b'|') {
        i += 1;
    }
    if i > 0 {
        push_span(out, line, ascii, u0, 0, i, TokenStyle::Muted);
    }
    // Sample count number
    let num_start = i;
    while i < b.len() && b[i].is_ascii_digit() {
        i += 1;
    }
    if i > num_start && i < b.len() && b[i] == b' ' {
        let count: u64 = line[num_start..i].parse().unwrap_or(0);
        let style = if count >= 500 {
            TokenStyle::Red
        } else if count >= 100 {
            TokenStyle::Amber
        } else {
            TokenStyle::Accent
        };
        push_span(out, line, ascii, u0, num_start, i, style);
    }

    // `(in Framework)` and `[0x...]` suffixes
    if let Some(in_idx) = line[i..].find("(in ") {
        let abs = i + in_idx;
        if let Some(end_rel) = line[abs..].find(')') {
            push_span(out, line, ascii, u0, abs, abs + end_rel + 1, TokenStyle::Purple);
        }
    }
    if let Some(hex_idx) = line[i..].rfind("[0x") {
        let abs = i + hex_idx;
        if let Some(end_rel) = line[abs..].find(']') {
            push_span(out, line, ascii, u0, abs, abs + end_rel + 1, TokenStyle::Muted);
        }
    }
}

fn highlight_memory_line(
    out: &mut Vec<HighlightSpan>,
    line: &str,
    ascii: bool,
    u0: usize,
) {
    let trimmed = line.trim_start();
    if trimmed.starts_with("===") && trimmed.ends_with("===") {
        if trimmed.contains(' ') {
            push_span(out, line, ascii, u0, 0, line.len(), TokenStyle::Header);
        } else {
            push_span(out, line, ascii, u0, 0, line.len(), TokenStyle::Muted);
        }
        return;
    }
    if trimmed.starts_with("---") || trimmed.starts_with("----") {
        push_span(out, line, ascii, u0, 0, line.len(), TokenStyle::Muted);
        return;
    }
    if trimmed.starts_with("Dirty ")
        || trimmed.starts_with("REGION TYPE")
        || trimmed.starts_with("COUNT ")
    {
        push_span(out, line, ascii, u0, 0, line.len(), TokenStyle::Header);
        return;
    }
    if trimmed.starts_with("Physical footprint") || trimmed.starts_with("TOTAL") {
        push_span(out, line, ascii, u0, 0, line.len(), TokenStyle::BoldBase);
        return;
    }

    // Scan size tokens (`12.4 GB`, `512.0 MB`, `176 KB`, `1.2G`, `480M`) and key categories
    let b = line.as_bytes();
    let mut i = 0;
    while i < b.len() {
        if b[i].is_ascii_digit() && (i == 0 || b[i - 1] == b' ' || b[i - 1] == b'\t') {
            let start = i;
            while i < b.len() && (b[i].is_ascii_digit() || b[i] == b'.') {
                i += 1;
            }
            let after_num = i;
            if i < b.len() && b[i] == b' ' {
                i += 1;
            }
            let unit_start = i;
            while i < b.len() && b[i].is_ascii_alphabetic() {
                i += 1;
            }
            let unit = &line[unit_start..i];
            let style = match unit {
                "GB" | "G" => Some(TokenStyle::Red),
                "MB" | "M" => Some(TokenStyle::Amber),
                "KB" | "K" => Some(TokenStyle::Green),
                "B" if unit_start > after_num => Some(TokenStyle::Muted),
                _ => None,
            };
            if let Some(st) = style {
                push_span(out, line, ascii, u0, start, i, st);
            }
        } else {
            i += 1;
        }
    }

    for kw in ["IOAccelerator", "IOSurface", "Metal", "CoreAnimation", "WebKit", "MALLOC_", "Neural"] {
        if let Some(pos) = line.find(kw) {
            push_span(out, line, ascii, u0, pos, line.len(), TokenStyle::Accent);
            break;
        }
    }
}

fn highlight_codesign_line(
    out: &mut Vec<HighlightSpan>,
    line: &str,
    ascii: bool,
    u0: usize,
) {
    let trimmed = line.trim_start();
    if trimmed.starts_with("===") {
        push_span(out, line, ascii, u0, 0, line.len(), TokenStyle::Header);
        return;
    }
    if trimmed.starts_with("<?xml") || trimmed.starts_with("<!DOCTYPE") {
        push_span(out, line, ascii, u0, 0, line.len(), TokenStyle::Muted);
        return;
    }
    // XML plist entitlements highlighting
    if trimmed.starts_with('<') {
        if trimmed == "<true/>" {
            push_span(out, line, ascii, u0, 0, line.len(), TokenStyle::Green);
            return;
        }
        if trimmed == "<false/>" {
            push_span(out, line, ascii, u0, 0, line.len(), TokenStyle::Muted);
            return;
        }
        if let (Some(k0), Some(k1)) = (line.find("<key>"), line.find("</key>")) {
            push_span(out, line, ascii, u0, k0, k0 + 5, TokenStyle::Muted);
            push_span(out, line, ascii, u0, k0 + 5, k1, TokenStyle::Purple);
            push_span(out, line, ascii, u0, k1, k1 + 6, TokenStyle::Muted);
            return;
        }
        if let (Some(s0), Some(s1)) = (line.find("<string>"), line.find("</string>")) {
            push_span(out, line, ascii, u0, s0, s0 + 8, TokenStyle::Muted);
            push_span(out, line, ascii, u0, s0 + 8, s1, TokenStyle::Amber);
            push_span(out, line, ascii, u0, s1, s1 + 9, TokenStyle::Muted);
            return;
        }
        push_span(out, line, ascii, u0, 0, line.len(), TokenStyle::Accent);
        return;
    }

    // `Key=Value` codesign metadata lines
    if let Some(eq) = line.find('=') {
        let key = &line[..eq];
        push_span(out, line, ascii, u0, 0, eq + 1, TokenStyle::Muted);
        let val_style = match key {
            "Authority" | "TeamIdentifier" => TokenStyle::Green,
            "Identifier" | "Executable" => TokenStyle::Accent,
            "CodeDirectory" | "Signature size" => TokenStyle::Amber,
            _ => TokenStyle::BoldBase,
        };
        push_span(out, line, ascii, u0, eq + 1, line.len(), val_style);
    }
}

fn highlight_ports_line(
    out: &mut Vec<HighlightSpan>,
    line: &str,
    ascii: bool,
    u0: usize,
) {
    let trimmed = line.trim_start();
    if trimmed.starts_with("===") || trimmed.starts_with("COMMAND ") {
        push_span(out, line, ascii, u0, 0, line.len(), TokenStyle::Header);
        return;
    }
    // `COMMAND  PID  USER  FD  TYPE  DEVICE  SIZE/OFF  NODE  NAME (LISTEN)`
    let mut tok_idx = 0usize;
    let b = line.as_bytes();
    let mut i = 0;
    while i < b.len() {
        while i < b.len() && b[i] == b' ' {
            i += 1;
        }
        if i >= b.len() {
            break;
        }
        let start = i;
        while i < b.len() && b[i] != b' ' {
            i += 1;
        }
        let tok = &line[start..i];
        match tok_idx {
            0 => push_span(out, line, ascii, u0, start, i, TokenStyle::BoldBase),
            1 => push_span(out, line, ascii, u0, start, i, TokenStyle::Accent),
            4 if tok == "IPv4" || tok == "IPv6" => {
                push_span(out, line, ascii, u0, start, i, TokenStyle::Purple);
            }
            _ => {
                if tok == "(LISTEN)" {
                    push_span(out, line, ascii, u0, start, i, TokenStyle::Green);
                } else if tok.contains(':') && tok != "0t0" {
                    push_span(out, line, ascii, u0, start, i, TokenStyle::Amber);
                }
            }
        }
        tok_idx += 1;
    }
}

fn highlight_power_launchd_line(
    out: &mut Vec<HighlightSpan>,
    line: &str,
    ascii: bool,
    u0: usize,
) {
    let trimmed = line.trim_start();
    if trimmed.starts_with("===") || trimmed.starts_with("PID\tStatus\tLabel") {
        push_span(out, line, ascii, u0, 0, line.len(), TokenStyle::Header);
        return;
    }
    if trimmed == "--- Running ---" {
        push_span(out, line, ascii, u0, 0, line.len(), TokenStyle::Green);
        return;
    }
    if trimmed == "--- Last Exit Non-Zero ---" {
        push_span(out, line, ascii, u0, 0, line.len(), TokenStyle::Red);
        return;
    }
    if trimmed.starts_with("--- ") {
        push_span(out, line, ascii, u0, 0, line.len(), TokenStyle::Muted);
        return;
    }

    // Tab-separated `launchctl list` rows: `PID\tStatus\tLabel`
    if let Some(t1) = line.find('\t') {
        if let Some(t2_rel) = line[t1 + 1..].find('\t') {
            let t2 = t1 + 1 + t2_rel;
            let pid_s = &line[..t1];
            let status_s = &line[t1 + 1..t2];
            if pid_s != "-" {
                push_span(out, line, ascii, u0, 0, t1, TokenStyle::Accent);
            } else {
                push_span(out, line, ascii, u0, 0, t1, TokenStyle::Muted);
            }
            if status_s != "0" {
                push_span(out, line, ascii, u0, t1 + 1, t2, TokenStyle::Red);
            } else {
                push_span(out, line, ascii, u0, t1 + 1, t2, TokenStyle::Muted);
            }
            if pid_s != "-" {
                push_span(out, line, ascii, u0, t2 + 1, line.len(), TokenStyle::BoldBase);
            }
            return;
        }
    }

    // Power assertions & networkQuality highlights
    if trimmed.contains("PreventUserIdleDisplaySleep")
        || trimmed.contains("PreventSystemSleep")
        || trimmed.contains("PreventUserIdleSystemSleep")
    {
        if trimmed.ends_with(" 1") || trimmed.contains("pid ") {
            push_span(out, line, ascii, u0, 0, line.len(), TokenStyle::Amber);
            return;
        }
    }
    if trimmed.contains("Responsiveness: High") || trimmed.contains("charged;") {
        push_span(out, line, ascii, u0, 0, line.len(), TokenStyle::Green);
        return;
    }
    if trimmed.contains("Responsiveness: Low") || trimmed.contains("thermal warning") {
        push_span(out, line, ascii, u0, 0, line.len(), TokenStyle::Red);
        return;
    }
    if let Some(colon) = line.find(':') {
        if colon > 0 && colon < 44 && !trimmed.starts_with("20") {
            push_span(out, line, ascii, u0, 0, colon + 1, TokenStyle::Muted);
            if colon + 1 < line.len() {
                let val = &line[colon + 1..];
                let st = if val.contains("Mbps") || val.contains("RPM") {
                    TokenStyle::Accent
                } else {
                    TokenStyle::BoldBase
                };
                push_span(out, line, ascii, u0, colon + 1, line.len(), st);
            }
        }
    }
}

fn highlight_open_files_line(
    out: &mut Vec<HighlightSpan>,
    line: &str,
    ascii: bool,
    u0: usize,
) {
    // Format: `{:>6}  {detail}` (e.g., `   txt  /usr/bin/foo`, `    12  tcp 127.0.0.1:8080 (LISTEN)`)
    if line.starts_with("Open files and ports unavailable") || line.starts_with("No open files") {
        push_span(out, line, ascii, u0, 0, line.len(), TokenStyle::Muted);
        return;
    }
    if line.len() < 8 {
        return;
    }
    // Left 6-char FD/kind badge
    let badge = line[..6].trim();
    let badge_style = match badge {
        "cwd" | "txt" => TokenStyle::Purple,
        _ => TokenStyle::Accent,
    };
    push_span(out, line, ascii, u0, 0, 6, badge_style);

    let detail = &line[8..];
    if detail.contains("LISTEN") {
        if let Some(pos) = detail.find("LISTEN") {
            let abs = 8 + pos;
            push_span(out, line, ascii, u0, 8, abs, TokenStyle::Amber);
            push_span(out, line, ascii, u0, abs, line.len(), TokenStyle::Green);
        } else {
            push_span(out, line, ascii, u0, 8, line.len(), TokenStyle::Green);
        }
        return;
    }
    if detail.starts_with("tcp") || detail.starts_with("udp") || detail.contains("->") {
        push_span(out, line, ascii, u0, 8, line.len(), TokenStyle::Amber);
        return;
    }
    if detail.starts_with("unix ") || detail.starts_with("pipe") || detail.starts_with("kqueue") {
        push_span(out, line, ascii, u0, 8, line.len(), TokenStyle::Purple);
        return;
    }
    // Filesystem paths: dim directory prefix, crisp basename!
    if detail.starts_with('/') {
        if let Some(slash) = detail.rfind('/') {
            let split = 8 + slash + 1;
            push_span(out, line, ascii, u0, 8, split, TokenStyle::Muted);
            if split < line.len() {
                push_span(out, line, ascii, u0, split, line.len(), TokenStyle::BoldBase);
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Native AppKit Adaptive Palette & Styled NSAttributedString Builder
// ---------------------------------------------------------------------------

fn is_dark_appearance() -> bool {
    let bg = NSColor::windowBackgroundColor();
    if let Some(rgb) = bg.colorUsingColorSpace(&NSColorSpace::sRGBColorSpace()) {
        let (mut r, mut g, mut b, mut a) = (0.0, 0.0, 0.0, 1.0);
        unsafe {
            rgb.getRed_green_blue_alpha(&mut r, &mut g, &mut b, &mut a);
        }
        return (r + g + b) < 1.5;
    }
    true
}

fn srgb(r: u8, g: u8, b: u8) -> Retained<NSColor> {
    NSColor::colorWithSRGBRed_green_blue_alpha(
        f64::from(r) / 255.0,
        f64::from(g) / 255.0,
        f64::from(b) / 255.0,
        1.0,
    )
}

/// Applies the clean adaptive dark/light canvas, padding, and typography to a diagnostic viewer.
pub fn style_viewer_canvas(scroll: &NSScrollView, text_view: &NSTextView) {
    let dark = is_dark_appearance();
    let bg = if dark {
        srgb(24, 25, 29)
    } else {
        srgb(250, 250, 252)
    };
    scroll.setDrawsBackground(true);
    scroll.setBackgroundColor(&bg);
    text_view.setDrawsBackground(true);
    text_view.setBackgroundColor(&bg);
    text_view.setTextContainerInset(CGSize::new(14.0, 12.0));
    text_view.setFont(Some(&NSFont::monospacedSystemFontOfSize_weight(11.5, unsafe {
        NSFontWeightRegular
    })));
}

/// Builds a syntax-highlighted `NSMutableAttributedString` for `text` using a single base
/// attribute pass + sparse token attribute overlays.
pub fn build_styled_text(kind: HighlightKind, text: &str) -> Retained<NSMutableAttributedString> {
    let dark = is_dark_appearance();
    let font_reg = NSFont::monospacedSystemFontOfSize_weight(11.5, unsafe { NSFontWeightRegular });
    let font_bold =
        NSFont::monospacedSystemFontOfSize_weight(11.5, unsafe { NSFontWeightSemibold });

    let base_color = if dark {
        srgb(229, 231, 235)
    } else {
        srgb(31, 35, 40)
    };
    let muted = if dark { srgb(125, 133, 144) } else { srgb(110, 119, 129) };
    let header = if dark { srgb(88, 166, 255) } else { srgb(9, 105, 218) };
    let accent = if dark { srgb(121, 192, 255) } else { srgb(5, 80, 174) };
    let purple = if dark { srgb(210, 168, 255) } else { srgb(130, 80, 223) };
    let green = if dark { srgb(86, 211, 100) } else { srgb(26, 127, 55) };
    let amber = if dark { srgb(227, 179, 65) } else { srgb(154, 103, 0) };
    let red = if dark { srgb(255, 123, 114) } else { srgb(207, 34, 46) };

    let para = NSMutableParagraphStyle::new();
    para.setLineHeightMultiple(1.24);

    let keys: &[&NSString] = unsafe {
        &[
            NSFontAttributeName,
            NSForegroundColorAttributeName,
            NSParagraphStyleAttributeName,
        ]
    };
    let vals: &[&AnyObject] = &[font_reg.as_ref(), base_color.as_ref(), para.as_ref()];
    let base_attrs = NSDictionary::from_slices(keys, vals);

    let ns_text = NSString::from_str(text);
    let attr = unsafe {
        NSMutableAttributedString::initWithString_attributes(
            NSMutableAttributedString::alloc(),
            &ns_text,
            Some(&base_attrs),
        )
    };
    let total_u16 = ns_text.length();

    let spans = compute_highlight_spans(kind, text);
    let color_key = unsafe { NSForegroundColorAttributeName };
    let font_key = unsafe { NSFontAttributeName };
    let bold_obj: &AnyObject = font_bold.as_ref();

    unsafe {
        attr.beginEditing();
        for sp in spans {
            if sp.utf16_start + sp.utf16_len > total_u16 {
                continue;
            }
            let range = NSRange::new(sp.utf16_start, sp.utf16_len);
            let color: &NSColor = match sp.style {
                TokenStyle::Muted => &muted,
                TokenStyle::Header => &header,
                TokenStyle::Accent => &accent,
                TokenStyle::Purple => &purple,
                TokenStyle::Green => &green,
                TokenStyle::Amber => &amber,
                TokenStyle::Red => &red,
                TokenStyle::BoldBase => &base_color,
            };
            attr.addAttribute_value_range(color_key, color.as_ref(), range);
            if sp.style.is_bold() {
                attr.addAttribute_value_range(font_key, bold_obj, range);
            }
        }
        attr.endEditing();
    }
    attr
}

/// Replaces the full document content of `text_view` with syntax-highlighted output.
pub fn set_styled_document(text_view: &NSTextView, kind: HighlightKind, text: &str) {
    let styled = build_styled_text(kind, text);
    if let Some(ts) = unsafe { text_view.textStorage() } {
        ts.setAttributedString(&styled);
    } else {
        text_view.setString(&NSString::from_str(text));
    }
}

/// Appends a syntax-highlighted chunk to `text_view` (O(chunk)) for live streaming logs.
pub fn append_styled_chunk(text_view: &NSTextView, kind: HighlightKind, chunk: &str) {
    if chunk.is_empty() {
        return;
    }
    let styled = build_styled_text(kind, chunk);
    if let Some(ts) = unsafe { text_view.textStorage() } {
        ts.appendAttributedString(&styled);
    } else {
        let end_len = text_view.string().length();
        text_view.replaceCharactersInRange_withString(
            NSRange::new(end_len, 0),
            &NSString::from_str(chunk),
        );
    }
}
