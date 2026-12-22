#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"

echo "Building release binary..."
cargo build --release

BIN="target/release/activity-rs"
if [ ! -f "$BIN" ]; then
    # Respect custom CARGO_TARGET_DIR if set (e.g. ~/.cache/cargo-target)
    TARGET_DIR="$(cargo metadata --format-version 1 --no-deps | python3 -c 'import sys,json; print(json.load(sys.stdin)["target_directory"])')"
    BIN="$TARGET_DIR/release/activity-rs"
fi

APP="$ROOT/dist/Activity.app"
rm -rf "$APP"
mkdir -p "$APP/Contents/MacOS" "$APP/Contents/Resources"

cp "$BIN" "$APP/Contents/MacOS/activity-rs"
chmod +x "$APP/Contents/MacOS/activity-rs"

# Generate a crisp native vector-rendered .icns icon using CoreGraphics via Swift/Python or sips
ICONSET="$(mktemp -d)/AppIcon.iconset"
mkdir -p "$ICONSET"
swift - "$ICONSET" <<'SWIFT'
import AppKit
let outDir = CommandLine.arguments[1]
let sizes: [(Int, String)] = [
    (16, "icon_16x16.png"), (32, "icon_16x16@2x.png"),
    (32, "icon_32x32.png"), (64, "icon_32x32@2x.png"),
    (128, "icon_128x128.png"), (256, "icon_128x128@2x.png"),
    (256, "icon_256x256.png"), (512, "icon_256x256@2x.png"),
    (512, "icon_512x512.png"), (1024, "icon_512x512@2x.png"),
]
for (px, name) in sizes {
    let rep = NSBitmapImageRep(
        bitmapDataPlanes: nil, pixelsWide: px, pixelsHigh: px,
        bitsPerSample: 8, samplesPerPixel: 4, hasAlpha: true, isPlanar: false,
        colorSpaceName: .calibratedRGB, bytesPerRow: 0, bitsPerPixel: 0
    )!
    NSGraphicsContext.saveGraphicsState()
    NSGraphicsContext.current = NSGraphicsContext(bitmapImageRep: rep)
    let s = CGFloat(px)
    let pad = s * 0.08
    let rect = NSRect(x: pad, y: pad, width: s - pad * 2, height: s - pad * 2)
    let bg = NSBezierPath(roundedRect: rect, xRadius: s * 0.20, yRadius: s * 0.20)
    NSColor(calibratedRed: 0.11, green: 0.13, blue: 0.16, alpha: 1.0).setFill()
    bg.fill()
    NSColor(calibratedWhite: 1.0, alpha: 0.16).setStroke()
    bg.lineWidth = max(1.0, s * 0.015)
    bg.stroke()

    // Subtle grid lines
    NSColor(calibratedRed: 0.20, green: 0.82, blue: 0.42, alpha: 0.18).setStroke()
    for f in [0.33, 0.5, 0.67] {
        let p = NSBezierPath()
        p.move(to: NSPoint(x: rect.minX + s * 0.06, y: rect.minY + rect.height * f))
        p.line(to: NSPoint(x: rect.maxX - s * 0.06, y: rect.minY + rect.height * f))
        p.lineWidth = max(0.5, s * 0.008)
        p.stroke()
    }

    // Crisp green activity pulse waveform
    let wave = NSBezierPath()
    let pts: [(CGFloat, CGFloat)] = [
        (0.14, 0.50), (0.30, 0.50), (0.37, 0.36), (0.45, 0.78),
        (0.54, 0.24), (0.62, 0.62), (0.70, 0.50), (0.86, 0.50),
    ]
    for (i, pt) in pts.enumerated() {
        let p = NSPoint(x: s * pt.0, y: s * pt.1)
        if i == 0 { wave.move(to: p) } else { wave.line(to: p) }
    }
    wave.lineCapStyle = .round
    wave.lineJoinStyle = .round
    NSColor(calibratedRed: 0.22, green: 0.88, blue: 0.45, alpha: 1.0).setStroke()
    wave.lineWidth = max(1.5, s * 0.055)
    wave.stroke()
    NSGraphicsContext.restoreGraphicsState()

    if let data = rep.representation(using: .png, properties: [:]) {
        try? data.write(to: URL(fileURLWithPath: "\(outDir)/\(name)"))
    }
}
SWIFT

iconutil -c icns "$ICONSET" -o "$APP/Contents/Resources/AppIcon.icns"
rm -rf "$(dirname "$ICONSET")"

cat > "$APP/Contents/Info.plist" <<'PLIST'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>CFBundleDevelopmentRegion</key>
    <string>en</string>
    <key>CFBundleDisplayName</key>
    <string>Activity</string>
    <key>CFBundleExecutable</key>
    <string>activity-rs</string>
    <key>CFBundleIconFile</key>
    <string>AppIcon</string>
    <key>CFBundleIdentifier</key>
    <string>dev.stefanpenner.activity-rs</string>
    <key>CFBundleInfoDictionaryVersion</key>
    <string>6.0</string>
    <key>CFBundleName</key>
    <string>Activity</string>
    <key>CFBundlePackageType</key>
    <string>APPL</string>
    <key>CFBundleShortVersionString</key>
    <string>0.1.0</string>
    <key>CFBundleVersion</key>
    <string>1</string>
    <key>LSApplicationCategoryType</key>
    <string>public.app-category.utilities</string>
    <key>LSMinimumSystemVersion</key>
    <string>14.0</string>
    <key>NSHighResolutionCapable</key>
    <true/>
    <key>NSSupportsAutomaticGraphicsSwitching</key>
    <true/>
</dict>
</plist>
PLIST

codesign --force --deep --sign - "$APP"
codesign --verify --verbose=2 "$APP"

echo ""
echo "=== Build Summary ==="
ls -lh "$APP/Contents/MacOS/activity-rs"
du -sh "$APP"
