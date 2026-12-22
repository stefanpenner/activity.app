#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"

VERSION="$(python3 -c '
import tomllib
with open("Cargo.toml", "rb") as f:
    print(tomllib.load(f)["package"]["version"])
')"
BUILD_NUM="${BUILD_NUM:-$(git rev-list --count HEAD 2>/dev/null || echo 1)}"
SIGN_IDENTITY="${SIGN_IDENTITY:--}"
FEED_URL="${SPARKLE_FEED_URL:-https://raw.githubusercontent.com/stefanpenner/activity.app/main/appcast.xml}"
PUBLIC_ED_KEY="${SPARKLE_PUBLIC_KEY:-}"
if [[ -z "$PUBLIC_ED_KEY" && -f "$ROOT/sparkle.pub" ]]; then
    PUBLIC_ED_KEY="$(tr -d '[:space:]' < "$ROOT/sparkle.pub")"
fi

echo "Building release binary (v$VERSION, build $BUILD_NUM)..."
cargo build --release

TARGET_DIR="$(cargo metadata --format-version 1 --no-deps | python3 -c 'import sys,json; print(json.load(sys.stdin)["target_directory"])')"
BIN="$TARGET_DIR/release/activity-rs"

APP="$ROOT/dist/Activity.app"
rm -rf "$APP"
mkdir -p "$APP/Contents/MacOS" "$APP/Contents/Resources" "$APP/Contents/Frameworks"

cp "$BIN" "$APP/Contents/MacOS/activity-rs"
chmod +x "$APP/Contents/MacOS/activity-rs"

# Embed Sparkle 2 framework unless NO_SPARKLE=1
SPARKLE_EMBEDDED=0
if [[ "${NO_SPARKLE:-0}" != "1" ]]; then
    SPARKLE_DIR="$("$ROOT/scripts/fetch-sparkle.sh")"
    ditto "$SPARKLE_DIR/Sparkle.framework" "$APP/Contents/Frameworks/Sparkle.framework"
    SPARKLE_EMBEDDED=1
fi

# Generate a crisp native vector-rendered .icns icon using CoreGraphics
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

    NSColor(calibratedRed: 0.20, green: 0.82, blue: 0.42, alpha: 0.18).setStroke()
    for f in [0.33, 0.5, 0.67] {
        let p = NSBezierPath()
        p.move(to: NSPoint(x: rect.minX + s * 0.06, y: rect.minY + rect.height * f))
        p.line(to: NSPoint(x: rect.maxX - s * 0.06, y: rect.minY + rect.height * f))
        p.lineWidth = max(0.5, s * 0.008)
        p.stroke()
    }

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

SPARKLE_PLIST=""
if [[ "$SPARKLE_EMBEDDED" == "1" ]]; then
    SPARKLE_PLIST="    <key>SUFeedURL</key>
    <string>${FEED_URL}</string>
    <key>SUEnableAutomaticChecks</key>
    <true/>
    <key>SUScheduledCheckInterval</key>
    <integer>86400</integer>"
    if [[ -n "$PUBLIC_ED_KEY" ]]; then
        SPARKLE_PLIST="${SPARKLE_PLIST}
    <key>SUPublicEDKey</key>
    <string>${PUBLIC_ED_KEY}</string>"
    fi
fi

cat > "$APP/Contents/Info.plist" <<PLIST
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
    <string>${VERSION}</string>
    <key>CFBundleVersion</key>
    <string>${BUILD_NUM}</string>
    <key>LSApplicationCategoryType</key>
    <string>public.app-category.utilities</string>
    <key>LSMinimumSystemVersion</key>
    <string>14.0</string>
    <key>NSHighResolutionCapable</key>
    <true/>
    <key>NSHumanReadableCopyright</key>
    <string>Copyright © 2026 Stefan Penner. MIT License.</string>
    <key>NSPrincipalClass</key>
    <string>NSApplication</string>
    <key>NSSupportsAutomaticGraphicsSwitching</key>
    <true/>
${SPARKLE_PLIST}
</dict>
</plist>
PLIST

# Inside-out code signing (supports both local Developer ID Application certs and ad-hoc "-")
SIGN_FLAGS=(--force --sign "$SIGN_IDENTITY")
if [[ "$SIGN_IDENTITY" != "-" ]]; then
    SIGN_FLAGS+=(--options runtime --timestamp)
    echo "Signing with local certificate: $SIGN_IDENTITY"
else
    echo "Signing ad-hoc (-)"
fi

if [[ "$SPARKLE_EMBEDDED" == "1" ]]; then
    FW="$APP/Contents/Frameworks/Sparkle.framework"
    for xpc in "$FW/Versions/B/XPCServices/"*.xpc; do
        [[ -d "$xpc" ]] && codesign "${SIGN_FLAGS[@]}" "$xpc"
    done
    [[ -f "$FW/Versions/B/Autoupdate" ]] && codesign "${SIGN_FLAGS[@]}" "$FW/Versions/B/Autoupdate"
    [[ -d "$FW/Versions/B/Updater.app" ]] && codesign "${SIGN_FLAGS[@]}" "$FW/Versions/B/Updater.app"
    codesign "${SIGN_FLAGS[@]}" "$FW"
fi

codesign "${SIGN_FLAGS[@]}" --identifier "dev.stefanpenner.activity-rs" "$APP"
codesign --verify --deep --strict --verbose=2 "$APP"

echo ""
echo "=== Build Summary ==="
ls -lh "$APP/Contents/MacOS/activity-rs"
du -sh "$APP"
