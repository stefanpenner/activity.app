#!/usr/bin/env bash
set -euo pipefail

# Local-only Release + Signing + Sparkle 2 EdDSA + Appcast Pipeline (Zero CI).
#
# Usage:
#   ./scripts/release.sh                # Build, verify, sign, package zip, sign EdDSA, update appcast.xml
#   ./scripts/release.sh --publish      # Same + commit appcast.xml, tag v<ver>, push, and upload GitHub Release via `gh`
#   ./scripts/release.sh --adhoc        # Force ad-hoc (-) signing instead of local Developer ID Application cert
#   ./scripts/release.sh --skip-tests   # Skip cargo test + UI fuzzer (use only if you just ran them)
#
# Optional env vars:
#   SIGN_IDENTITY="Developer ID Application: ..."  # Overrides auto-detected local Developer ID cert
#   NOTARY_PROFILE="my-notarytool-profile"         # Runs `xcrun notarytool submit --wait` + `xcrun stapler staple`
#   SPARKLE_ACCOUNT="dev.stefanpenner.activity-rs" # Keychain account for Sparkle EdDSA signing key

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"

PUBLISH=0
FORCE_ADHOC=0
SKIP_TESTS=0
for arg in "$@"; do
    case "$arg" in
        --publish) PUBLISH=1 ;;
        --adhoc) FORCE_ADHOC=1 ;;
        --skip-tests) SKIP_TESTS=1 ;;
        -h|--help)
            sed -n '3,14p' "$0"
            exit 0
            ;;
        *)
            echo "Unknown option: $arg" >&2
            exit 1
            ;;
    esac
done

VERSION="$(python3 -c '
import tomllib
with open("Cargo.toml", "rb") as f:
    print(tomllib.load(f)["package"]["version"])
')"
BUILD_NUM="${BUILD_NUM:-$(git rev-list --count HEAD 2>/dev/null || echo 1)}"
TAG="v${VERSION}"
REPO_SLUG="stefanpenner/activity.app"
SPARKLE_ACCOUNT="${SPARKLE_ACCOUNT:-dev.stefanpenner.activity-rs}"

echo "=== Activity.app Local Release Pipeline ($TAG, build $BUILD_NUM) ==="

# 1. TCB <= 1,000 LOC Gate
TCB_LOC="$(wc -l src/tcb/*.rs | tail -n 1 | awk '{print $1}')"
echo "[1/7] TCB line count: ${TCB_LOC} / 1000 LOC"
if (( TCB_LOC > 1000 )); then
    echo "ERROR: src/tcb/ exceeds 1000 LOC ($TCB_LOC)!" >&2
    exit 1
fi

# 2. Verification Gates
if [[ "$SKIP_TESTS" == "0" ]]; then
    echo "[2/7] Running release unit/ABI/TCB/telemetry tests + 1,000-step UI fuzzer..."
    cargo test --release
    cargo test --release --features ui-fuzzer --test ui_interaction_fuzzer
else
    echo "[2/7] Skipping tests (--skip-tests)"
fi

# 3. Resolve local signing identity (auto-detect Developer ID Application unless --adhoc)
if [[ "$FORCE_ADHOC" == "1" ]]; then
    SIGN_IDENTITY="-"
elif [[ -z "${SIGN_IDENTITY:-}" ]]; then
    DETECTED="$(security find-identity -v -p codesigning 2>/dev/null \
        | awk -F'"' '/Developer ID Application:/ { print $2; exit }')"
    if [[ -n "$DETECTED" ]]; then
        SIGN_IDENTITY="$DETECTED"
    else
        SIGN_IDENTITY="-"
    fi
fi
echo "[3/7] Signing identity: $SIGN_IDENTITY"

# 4. Ensure Sparkle 2 tools + EdDSA keypair exist in local Keychain
SPARKLE_DIR="$("$ROOT/scripts/fetch-sparkle.sh")"
SIGN_UPDATE="$SPARKLE_DIR/bin/sign_update"
GEN_KEYS="$SPARKLE_DIR/bin/generate_keys"
if ! "$GEN_KEYS" --account "$SPARKLE_ACCOUNT" -p >/dev/null 2>&1; then
    echo "Generating new Sparkle EdDSA signing key in local Keychain ($SPARKLE_ACCOUNT)..."
    "$GEN_KEYS" --account "$SPARKLE_ACCOUNT"
fi
"$GEN_KEYS" --account "$SPARKLE_ACCOUNT" -p > "$ROOT/sparkle.pub"

# 5. Build, embed Sparkle.framework, sign inside-out, and verify release symbol quarantine
echo "[4/7] Building & signing dist/Activity.app..."
SIGN_IDENTITY="$SIGN_IDENTITY" BUILD_NUM="$BUILD_NUM" "$ROOT/scripts/bundle-app.sh"

if nm "$ROOT/dist/Activity.app/Contents/MacOS/activity-rs" 2>/dev/null | grep -Eq "fuzz_ui|demo_screenshot"; then
    echo "ERROR: Release binary contains test/fuzzer symbols!" >&2
    exit 1
fi
echo "Release symbol quarantine: OK"

# 6. Package archive (+ optional local notarization via xcrun notarytool)
ZIP_NAME="Activity-${TAG}-arm64.zip"
ZIP_PATH="$ROOT/dist/${ZIP_NAME}"
rm -f "$ZIP_PATH" "$ROOT/dist/SHA256SUMS.txt"

echo "[5/7] Packaging $ZIP_PATH..."
ditto -c -k --keepParent "$ROOT/dist/Activity.app" "$ZIP_PATH"

if [[ -n "${NOTARY_PROFILE:-}" && "$SIGN_IDENTITY" != "-" ]]; then
    echo "Submitting to Apple Notary Service (profile: $NOTARY_PROFILE)..."
    xcrun notarytool submit "$ZIP_PATH" --keychain-profile "$NOTARY_PROFILE" --wait
    xcrun stapler staple "$ROOT/dist/Activity.app"
    rm -f "$ZIP_PATH"
    ditto -c -k --keepParent "$ROOT/dist/Activity.app" "$ZIP_PATH"
fi

(cd "$ROOT/dist" && shasum -a 256 "$ZIP_NAME" > SHA256SUMS.txt)
cat "$ROOT/dist/SHA256SUMS.txt"

# 7. Sign archive with Sparkle EdDSA private key (Keychain) & update appcast.xml
echo "[6/7] Generating Sparkle EdDSA signature & updating appcast.xml..."
ED_OUT="$("$SIGN_UPDATE" --account "$SPARKLE_ACCOUNT" "$ZIP_PATH")"
ED_SIG="$(echo "$ED_OUT" | sed -n 's/.*sparkle:edSignature="\([^"]*\)".*/\1/p')"
ED_LEN="$(echo "$ED_OUT" | sed -n 's/.*length="\([^"]*\)".*/\1/p')"
if [[ -z "$ED_SIG" || -z "$ED_LEN" ]]; then
    echo "ERROR: Failed to parse sign_update output: $ED_OUT" >&2
    exit 1
fi

DOWNLOAD_URL="https://github.com/${REPO_SLUG}/releases/download/${TAG}/${ZIP_NAME}"
RELEASE_URL="https://github.com/${REPO_SLUG}/releases/tag/${TAG}"
PUB_DATE="$(LC_ALL=C date -u '+%a, %d %b %Y %H:%M:%S +0000')"

python3 - "$ROOT/appcast.xml" "$VERSION" "$BUILD_NUM" "$DOWNLOAD_URL" "$RELEASE_URL" "$PUB_DATE" "$ED_SIG" "$ED_LEN" <<'PY'
import sys, os, xml.etree.ElementTree as ET

appcast_path, version, build_num, dl_url, rel_url, pub_date, ed_sig, ed_len = sys.argv[1:]
SPARKLE_NS = "http://www.andymatuschak.org/xml-namespaces/sparkle"
DC_NS = "http://purl.org/dc/elements/1.1/"
ET.register_namespace("sparkle", SPARKLE_NS)
ET.register_namespace("dc", DC_NS)

if os.path.exists(appcast_path):
    tree = ET.parse(appcast_path)
    rss = tree.getroot()
    channel = rss.find("channel")
else:
    rss = ET.Element("rss", {"version": "2.0"})
    channel = ET.SubElement(rss, "channel")
    ET.SubElement(channel, "title").text = "Activity.app Updates"
    ET.SubElement(channel, "link").text = "https://github.com/stefanpenner/activity.app"
    ET.SubElement(channel, "description").text = "Signed releases for Activity.app"
    ET.SubElement(channel, "language").text = "en"
    tree = ET.ElementTree(rss)

# Replace any existing item with the same shortVersionString so re-runs stay idempotent
for old in list(channel.findall("item")):
    sv = old.find(f"{{{SPARKLE_NS}}}shortVersionString")
    if sv is not None and sv.text == version:
        channel.remove(old)

item = ET.Element("item")
ET.SubElement(item, "title").text = f"Activity.app {version}"
ET.SubElement(item, "link").text = rel_url
ET.SubElement(item, "pubDate").text = pub_date
ET.SubElement(item, f"{{{SPARKLE_NS}}}version").text = build_num
ET.SubElement(item, f"{{{SPARKLE_NS}}}shortVersionString").text = version
ET.SubElement(item, f"{{{SPARKLE_NS}}}minimumSystemVersion").text = "14.0"
ET.SubElement(item, "enclosure", {
    "url": dl_url,
    f"{{{SPARKLE_NS}}}edSignature": ed_sig,
    "length": ed_len,
    "type": "application/octet-stream",
})

# Insert newest release at top of channel (right after channel metadata elements)
insert_at = 0
for idx, child in enumerate(list(channel)):
    if child.tag == "item":
        insert_at = idx
        break
    insert_at = idx + 1
channel.insert(insert_at, item)

ET.indent(tree, space="  ")
tree.write(appcast_path, encoding="utf-8", xml_declaration=True)
PY

cp "$ROOT/appcast.xml" "$ROOT/dist/appcast.xml"
echo "Updated appcast.xml (sparkle:version=$BUILD_NUM, short=$VERSION, len=$ED_LEN)"

# 8. Optional GitHub Release publication via local `gh` CLI
if [[ "$PUBLISH" == "1" ]]; then
    echo "[7/7] Publishing $TAG to GitHub Releases via gh..."
    if ! command -v gh >/dev/null 2>&1; then
        echo "ERROR: gh CLI not found. Install with 'brew install gh'." >&2
        exit 1
    fi
    git add appcast.xml sparkle.pub
    if ! git diff --cached --quiet; then
        git commit -m "Release $TAG (appcast.xml)"
    fi
    git tag -f "$TAG"
    git push origin main
    git push -f origin "$TAG"
    if gh release view "$TAG" >/dev/null 2>&1; then
        gh release upload "$TAG" "$ZIP_PATH" "$ROOT/dist/SHA256SUMS.txt" "$ROOT/dist/appcast.xml" --clobber
    else
        gh release create "$TAG" "$ZIP_PATH" "$ROOT/dist/SHA256SUMS.txt" "$ROOT/dist/appcast.xml" \
            --title "Activity.app $TAG" \
            --notes-file "$ROOT/CHANGELOG.md"
    fi
    echo "Published https://github.com/${REPO_SLUG}/releases/tag/${TAG}"
else
    echo "[7/7] Local release ready (dry-run; pass --publish to tag & upload via gh):"
    echo "  App:      $ROOT/dist/Activity.app"
    echo "  Archive:  $ZIP_PATH"
    echo "  SHA256:   $ROOT/dist/SHA256SUMS.txt"
    echo "  Appcast:  $ROOT/appcast.xml"
fi
