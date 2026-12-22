#!/usr/bin/env bash
set -euo pipefail

# Build and package Activity.app (optionally with embedded Sparkle 2, .zip, and .dmg).
#
# Usage:
#   scripts/bundle.sh [OPTIONS]
#
# Options:
#   --fetch-sparkle             Download & embed Sparkle 2 framework (cached in .cache/sparkle/)
#   --sparkle <path>            Embed an existing local Sparkle.framework
#   --sparkle-version <ver>     Sparkle release version (default: 2.11.0)
#   --version <semver>          CFBundleShortVersionString (default: Cargo.toml version)
#   --build-number <int>        CFBundleVersion (default: git commit count, or 1)
#   --feed-url <https://...>    Sparkle SUFeedURL (default: GitHub latest release appcast.xml)
#   --ed-key <base64>           Sparkle SUPublicEDKey (or env SPARKLE_PUBLIC_ED_KEY)
#   --sign <identity>           codesign identity (default: auto-detected Developer ID, else "-" ad-hoc; or env CODESIGN_IDENTITY)
#   --zip                       Also create dist/Activity-<version>.zip (for Sparkle updates)
#   --dmg                       Also create dist/Activity-<version>.dmg (drag-to-Applications)
#   -h, --help                  Show this help

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
APP_NAME="Activity.app"
DIST_DIR="$ROOT_DIR/dist"
APP_DIR="$DIST_DIR/$APP_NAME"
BIN_PATH="$APP_DIR/Contents/MacOS/activity-rs"

DEFAULT_VERSION="$(sed -n 's/^version = "\([^"]*\)"/\1/p' "$ROOT_DIR/Cargo.toml" | head -n1)"
APP_VERSION="${APP_VERSION:-${DEFAULT_VERSION:-0.1.0}}"
DEFAULT_BUILD_NUMBER="$(git -C "$ROOT_DIR" rev-list --count HEAD 2>/dev/null || echo 1)"
BUILD_NUMBER="${BUILD_NUMBER:-${DEFAULT_BUILD_NUMBER:-1}}"
SPARKLE_VERSION="${SPARKLE_VERSION:-2.11.0}"
FETCH_SPARKLE=0
SPARKLE_FRAMEWORK="${SPARKLE_FRAMEWORK:-}"
FEED_URL="${SPARKLE_FEED_URL:-https://github.com/stefanpenner/activity.app/releases/latest/download/appcast.xml}"
ED_KEY="${SPARKLE_PUBLIC_ED_KEY:-}"
SIGN_IDENTITY="${CODESIGN_IDENTITY:-}"
MAKE_ZIP=0
MAKE_DMG=0

while [[ $# -gt 0 ]]; do
    case "$1" in
        --fetch-sparkle) FETCH_SPARKLE=1; shift ;;
        --sparkle) SPARKLE_FRAMEWORK="$2"; shift 2 ;;
        --sparkle-version) SPARKLE_VERSION="$2"; shift 2 ;;
        --version) APP_VERSION="$2"; shift 2 ;;
        --build-number) BUILD_NUMBER="$2"; shift 2 ;;
        --feed-url) FEED_URL="$2"; shift 2 ;;
        --ed-key) ED_KEY="$2"; shift 2 ;;
        --sign) SIGN_IDENTITY="$2"; shift 2 ;;
        --zip) MAKE_ZIP=1; shift ;;
        --dmg) MAKE_DMG=1; shift ;;
        -h|--help)
            sed -n '4,21p' "$0" | sed 's/^# \{0,1\}//'
            exit 0
            ;;
        *)
            echo "error: unknown option '$1'" >&2
            exit 2
            ;;
    esac
done

if [[ -z "$SIGN_IDENTITY" ]]; then
    SIGN_IDENTITY="$(security find-identity -v -p codesigning 2>/dev/null \
        | sed -n 's/.*"\(Developer ID Application: [^"]*\)".*/\1/p' \
        | head -n1 || true)"
    if [[ -z "$SIGN_IDENTITY" ]]; then
        SIGN_IDENTITY="-"
    fi
fi

if [[ "$FETCH_SPARKLE" -eq 1 && -z "$SPARKLE_FRAMEWORK" ]]; then
    SPARKLE_CACHE="$ROOT_DIR/.cache/sparkle/Sparkle-$SPARKLE_VERSION"
    if [[ ! -d "$SPARKLE_CACHE/Sparkle.framework" ]]; then
        echo "Fetching Sparkle $SPARKLE_VERSION into $SPARKLE_CACHE..."
        mkdir -p "$SPARKLE_CACHE"
        SPARKLE_TAR="$SPARKLE_CACHE/Sparkle-$SPARKLE_VERSION.tar.xz"
        curl -fL "https://github.com/sparkle-project/Sparkle/releases/download/${SPARKLE_VERSION}/Sparkle-${SPARKLE_VERSION}.tar.xz" \
            -o "$SPARKLE_TAR"
        tar -xJf "$SPARKLE_TAR" -C "$SPARKLE_CACHE"
        rm -f "$SPARKLE_TAR"
    fi
    SPARKLE_FRAMEWORK="$SPARKLE_CACHE/Sparkle.framework"
fi

if [[ -n "$SPARKLE_FRAMEWORK" && ! -d "$SPARKLE_FRAMEWORK" ]]; then
    echo "error: Sparkle.framework not found at $SPARKLE_FRAMEWORK" >&2
    exit 1
fi

echo "Building release binary..."
cargo build --release --manifest-path "$ROOT_DIR/Cargo.toml"

TARGET_DIR="$(cargo metadata --manifest-path "$ROOT_DIR/Cargo.toml" --format-version 1 --no-deps | sed -n 's/.*"target_directory":"\([^"]*\)".*/\1/p')"
BUILT_BIN="$TARGET_DIR/release/activity-rs"

rm -rf "$APP_DIR"
mkdir -p "$APP_DIR/Contents/MacOS" "$APP_DIR/Contents/Resources"
cp "$BUILT_BIN" "$BIN_PATH"
chmod +x "$BIN_PATH"

if [[ -n "$SPARKLE_FRAMEWORK" ]]; then
    echo "Embedding Sparkle.framework..."
    mkdir -p "$APP_DIR/Contents/Frameworks"
    ditto "$SPARKLE_FRAMEWORK" "$APP_DIR/Contents/Frameworks/Sparkle.framework"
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
iconutil -c icns "$ICONSET" -o "$APP_DIR/Contents/Resources/AppIcon.icns"
rm -rf "$(dirname "$ICONSET")"

printf 'APPL????' > "$APP_DIR/Contents/PkgInfo"

if [[ -n "$ED_KEY" ]]; then
    SPARKLE_PLIST_BLOCK=$(cat <<PLIST
    <key>SUFeedURL</key>
    <string>${FEED_URL}</string>
    <key>SUPublicEDKey</key>
    <string>${ED_KEY}</string>
    <key>SUEnableAutomaticChecks</key>
    <true/>
    <key>SUScheduledCheckInterval</key>
    <integer>86400</integer>
PLIST
)
else
    SPARKLE_PLIST_BLOCK=$(cat <<PLIST
    <key>SUFeedURL</key>
    <string>${FEED_URL}</string>
    <key>SUPublicEDKey</key>
    <string>ACTIVITY_APP_SPARKLE_PUBLIC_ED_KEY_PLACEHOLDER</string>
    <key>SUEnableAutomaticChecks</key>
    <false/>
    <key>SUScheduledCheckInterval</key>
    <integer>86400</integer>
PLIST
)
fi

cat > "$APP_DIR/Contents/Info.plist" <<EOF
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
    <string>${APP_VERSION}</string>
    <key>CFBundleVersion</key>
    <string>${BUILD_NUMBER}</string>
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
${SPARKLE_PLIST_BLOCK}
</dict>
</plist>
EOF

plutil -lint "$APP_DIR/Contents/Info.plist" >/dev/null

# Inside-out code signing (required by Sparkle 2 XPC services and macOS Gatekeeper).
SIGN_ARGS=(--force --sign "$SIGN_IDENTITY")
if [[ "$SIGN_IDENTITY" != "-" ]]; then
    SIGN_ARGS+=(--options runtime --timestamp)
fi

sign_if_exists() {
    if [[ -e "$1" ]]; then
        codesign "${SIGN_ARGS[@]}" "$1"
    fi
}

if [[ -d "$APP_DIR/Contents/Frameworks/Sparkle.framework" ]]; then
    SP_VER="$APP_DIR/Contents/Frameworks/Sparkle.framework/Versions/B"
    sign_if_exists "$SP_VER/XPCServices/Installer.xpc"
    sign_if_exists "$SP_VER/XPCServices/Downloader.xpc"
    sign_if_exists "$SP_VER/Updater.app"
    sign_if_exists "$SP_VER/Autoupdate"
    sign_if_exists "$APP_DIR/Contents/Frameworks/Sparkle.framework"
fi
sign_if_exists "$BIN_PATH"
codesign "${SIGN_ARGS[@]}" "$APP_DIR"
codesign --verify --strict --deep "$APP_DIR"

echo "Built $APP_DIR (v${APP_VERSION}, build ${BUILD_NUMBER})"
echo "Binary size: $(du -h "$BIN_PATH" | awk '{print $1}')"
if [[ "$SIGN_IDENTITY" == "-" ]]; then
    echo "Code signing: ad-hoc (-)"
else
    echo "Code signing: $SIGN_IDENTITY"
fi
if [[ -n "$SPARKLE_FRAMEWORK" && -n "$ED_KEY" ]]; then
    echo "Sparkle 2: LIVE (feed=$FEED_URL)"
elif [[ -n "$SPARKLE_FRAMEWORK" ]]; then
    echo "Sparkle 2: embedded (pass --ed-key <PUBKEY> to enable live updates)"
else
    echo "Sparkle 2: dormant (pass --fetch-sparkle to embed Sparkle.framework)"
fi

if [[ "$MAKE_ZIP" -eq 1 ]]; then
    ZIP_PATH="$DIST_DIR/Activity-${APP_VERSION}.zip"
    rm -f "$ZIP_PATH"
    ditto -c -k --sequesterRsrc --keepParent "$APP_DIR" "$ZIP_PATH"
    echo "Created $ZIP_PATH"
fi

if [[ "$MAKE_DMG" -eq 1 ]]; then
    DMG_PATH="$DIST_DIR/Activity-${APP_VERSION}.dmg"
    STAGE_DIR="$(mktemp -d "${TMPDIR:-/tmp}/activity-dmg.XXXXXX")"
    trap 'rm -rf "$STAGE_DIR"' EXIT
    ditto "$APP_DIR" "$STAGE_DIR/$APP_NAME"
    ln -s /Applications "$STAGE_DIR/Applications"
    rm -f "$DMG_PATH"
    if ! diskutil image create from --format UDZO --volumeName "Activity" "$STAGE_DIR" "$DMG_PATH" >/dev/null 2>&1; then
        hdiutil create -volname "Activity" -srcfolder "$STAGE_DIR" -ov -format UDZO "$DMG_PATH" >/dev/null
    fi
    if [[ "$SIGN_IDENTITY" != "-" ]]; then
        codesign --force --timestamp --sign "$SIGN_IDENTITY" "$DMG_PATH"
    fi
    echo "Created $DMG_PATH"
fi
