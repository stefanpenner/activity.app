#!/usr/bin/env bash
set -euo pipefail

# Build, Sparkle-sign, tag, and publish a GitHub Release locally from macOS.
#
# Usage:
#   scripts/release.sh <version> [--build-number <n>] [--sign <identity>] [--allow-adhoc] [--dry-run]
#
# Example:
#   scripts/release.sh 0.1.0
#   scripts/release.sh v0.2.0 --build-number 2
#   scripts/release.sh 0.1.0 --dry-run
#
# Prerequisites (one-time):
#   1. Run `./scripts/bundle.sh --fetch-sparkle`
#   2. Generate your Sparkle Ed25519 key in macOS Keychain:
#        ./.cache/sparkle/Sparkle-2.11.0/bin/generate_keys

if [[ $# -lt 1 || "$1" == "-h" || "$1" == "--help" ]]; then
    sed -n '3,17p' "$0" | sed 's/^# \{0,1\}//'
    exit 0
fi

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT_DIR"
RAW_VER="$1"
shift

VERSION="${RAW_VER#v}"
TAG="v${VERSION}"
BUILD_NUMBER=""
SIGN_IDENTITY="${CODESIGN_IDENTITY:-}"
ALLOW_ADHOC=0
DRY_RUN=0
SPARKLE_VERSION="${SPARKLE_VERSION:-2.11.0}"

while [[ $# -gt 0 ]]; do
    case "$1" in
        --build-number) BUILD_NUMBER="$2"; shift 2 ;;
        --sign) SIGN_IDENTITY="$2"; shift 2 ;;
        --allow-adhoc) ALLOW_ADHOC=1; shift ;;
        --dry-run) DRY_RUN=1; shift ;;
        --sparkle-version) SPARKLE_VERSION="$2"; shift 2 ;;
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

if [[ "$SIGN_IDENTITY" == "-" && "$ALLOW_ADHOC" -ne 1 ]]; then
    echo "error: refusing to publish an ad-hoc signed release." >&2
    echo "Sparkle 2 verifies Apple code signatures across updates and rejects ad-hoc builds (cdhash changes every build)." >&2
    echo "Install a 'Developer ID Application' certificate in Keychain, pass --sign <identity>, or pass --allow-adhoc to override." >&2
    exit 1
fi

if [[ -z "$BUILD_NUMBER" ]]; then
    # Default monotonic build number: git commit count
    BUILD_NUMBER="$(git -C "$ROOT_DIR" rev-list --count HEAD)"
fi

if ! command -v gh >/dev/null 2>&1; then
    echo "error: GitHub CLI (gh) is required" >&2
    exit 1
fi

REPO_SLUG="$(gh repo view --json nameWithOwner -q .nameWithOwner)"

# Ensure Sparkle tools are cached
SPARKLE_BIN="$ROOT_DIR/.cache/sparkle/Sparkle-$SPARKLE_VERSION/bin"
if [[ ! -x "$SPARKLE_BIN/generate_keys" ]]; then
    "$ROOT_DIR/scripts/bundle.sh" --fetch-sparkle --sparkle-version "$SPARKLE_VERSION" >/dev/null
fi

# Read public Ed25519 key from macOS Keychain (never leaves your machine)
if ! PUB_KEY_RAW="$("$SPARKLE_BIN/generate_keys" -p 2>/dev/null)"; then
    echo "error: no Sparkle Ed25519 key found in macOS Keychain." >&2
    echo "Run this once to generate one:" >&2
    echo "  $SPARKLE_BIN/generate_keys" >&2
    exit 1
fi
PUB_KEY="$(printf '%s' "$PUB_KEY_RAW" | tr -d '[:space:]')"
if [[ -z "$PUB_KEY" || "$PUB_KEY" == ERROR* ]]; then
    echo "error: invalid Sparkle public key from Keychain: '$PUB_KEY'" >&2
    exit 1
fi

TCB_LOC="$(wc -l "$ROOT_DIR"/src/tcb/*.rs | tail -n 1 | awk '{print $1}')"
if (( TCB_LOC > 1000 )); then
    echo "error: src/tcb/ exceeds 1000 LOC ($TCB_LOC)" >&2
    exit 1
fi

echo "==> Running release tests & 1,000-step UI fuzzer..."
cargo test --release --manifest-path "$ROOT_DIR/Cargo.toml"
cargo test --release --manifest-path "$ROOT_DIR/Cargo.toml" --features ui-fuzzer --test ui_interaction_fuzzer

FEED_URL="https://github.com/${REPO_SLUG}/releases/latest/download/appcast.xml"
DOWNLOAD_PREFIX="https://github.com/${REPO_SLUG}/releases/download/${TAG}/"
RELEASE_LINK="https://github.com/${REPO_SLUG}/releases/tag/${TAG}"

echo "==> Building Activity $TAG (build $BUILD_NUMBER) with Sparkle 2..."
"$ROOT_DIR/scripts/bundle.sh" \
    --fetch-sparkle \
    --sparkle-version "$SPARKLE_VERSION" \
    --version "$VERSION" \
    --build-number "$BUILD_NUMBER" \
    --feed-url "$FEED_URL" \
    --ed-key "$PUB_KEY" \
    --sign "$SIGN_IDENTITY" \
    --zip \
    --dmg

if nm "$ROOT_DIR/dist/Activity.app/Contents/MacOS/activity-rs" 2>/dev/null | grep -Eq "fuzz_ui|demo_screenshot"; then
    echo "error: release binary contains test/fuzzer symbols!" >&2
    exit 1
fi

STAGE="$(mktemp -d "${TMPDIR:-/tmp}/activity-appcast.XXXXXX")"
trap 'rm -rf "$STAGE"' EXIT
cp "$ROOT_DIR/dist/Activity-${VERSION}.zip" "$STAGE/"

echo "==> Signing Sparkle appcast.xml from macOS Keychain..."
"$ROOT_DIR/scripts/generate-appcast.sh" \
    --dir "$STAGE" \
    --download-prefix "$DOWNLOAD_PREFIX" \
    --link "$RELEASE_LINK" \
    --sparkle-version "$SPARKLE_VERSION"

ED_SIG="$(sed -n 's/.*sparkle:edSignature="\([^"]*\)".*/\1/p' "$STAGE/appcast.xml" | head -n1)"
if [[ -z "$ED_SIG" ]]; then
    echo "error: generated appcast.xml is missing sparkle:edSignature! Check Keychain access." >&2
    exit 1
fi
echo "==> Verifying Sparkle EdDSA signature against Activity-${VERSION}.zip..."
"$SPARKLE_BIN/sign_update" --verify "$ROOT_DIR/dist/Activity-${VERSION}.zip" "$ED_SIG"

cp "$STAGE/appcast.xml" "$ROOT_DIR/dist/appcast.xml"

if [[ "$DRY_RUN" -eq 1 ]]; then
    echo "==> Dry-run complete (not tagging or uploading):"
    echo "  dist/Activity.app"
    echo "  dist/Activity-${VERSION}.dmg"
    echo "  dist/Activity-${VERSION}.zip"
    echo "  dist/appcast.xml"
    exit 0
fi

if ! git -C "$ROOT_DIR" rev-parse "$TAG" >/dev/null 2>&1; then
    git -C "$ROOT_DIR" tag "$TAG"
fi
git -C "$ROOT_DIR" push origin HEAD "$TAG"

echo "==> Publishing GitHub Release $TAG..."
if gh release view "$TAG" >/dev/null 2>&1; then
    gh release upload "$TAG" \
        "$ROOT_DIR/dist/Activity-${VERSION}.dmg" \
        "$ROOT_DIR/dist/Activity-${VERSION}.zip" \
        --clobber
    # Upload appcast.xml last so clients never see a feed referencing an in-flight archive
    gh release upload "$TAG" "$ROOT_DIR/dist/appcast.xml" --clobber
else
    gh release create "$TAG" \
        "$ROOT_DIR/dist/Activity-${VERSION}.dmg" \
        "$ROOT_DIR/dist/Activity-${VERSION}.zip" \
        "$ROOT_DIR/dist/appcast.xml" \
        --title "Activity ${TAG}" \
        --generate-notes
fi

if ! gh release view "$TAG" --json assets -q '.assets[].name' | grep -qx 'appcast.xml'; then
    echo "error: appcast.xml missing from GitHub Release $TAG after upload!" >&2
    exit 1
fi

echo "Released ${TAG}: https://github.com/${REPO_SLUG}/releases/tag/${TAG}"
