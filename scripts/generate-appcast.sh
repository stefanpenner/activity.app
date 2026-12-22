#!/usr/bin/env bash
set -euo pipefail

# Generate and EdDSA-sign a Sparkle 2 appcast.xml for Activity.app releases.
#
# Usage:
#   scripts/generate-appcast.sh --dir <artifacts-dir> --download-prefix <https://...>
#
# Uses your macOS Keychain Sparkle key by default, or pass --ed-key-file <path>
# (or SPARKLE_PRIVATE_ED_KEY env var).

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
SPARKLE_VERSION="${SPARKLE_VERSION:-2.11.0}"
ARTIFACTS_DIR=""
DOWNLOAD_PREFIX=""
LINK_URL="https://github.com/stefanpenner/activity.app/releases"
ED_KEY_FILE=""

while [[ $# -gt 0 ]]; do
    case "$1" in
        --dir) ARTIFACTS_DIR="$2"; shift 2 ;;
        --download-prefix) DOWNLOAD_PREFIX="$2"; shift 2 ;;
        --link) LINK_URL="$2"; shift 2 ;;
        --ed-key-file) ED_KEY_FILE="$2"; shift 2 ;;
        --sparkle-version) SPARKLE_VERSION="$2"; shift 2 ;;
        -h|--help)
            sed -n '4,11p' "$0" | sed 's/^# \{0,1\}//'
            exit 0
            ;;
        *)
            echo "error: unknown option '$1'" >&2
            exit 2
            ;;
    esac
done

if [[ -z "$ARTIFACTS_DIR" || ! -d "$ARTIFACTS_DIR" ]]; then
    echo "error: --dir <artifacts-dir> is required and must exist." >&2
    exit 1
fi
if [[ -z "$DOWNLOAD_PREFIX" ]]; then
    echo "error: --download-prefix <url-prefix> is required." >&2
    exit 1
fi

GEN_APPCAST="$ROOT_DIR/.cache/sparkle/Sparkle-$SPARKLE_VERSION/bin/generate_appcast"
if [[ ! -x "$GEN_APPCAST" ]]; then
    echo "error: $GEN_APPCAST not found. Run scripts/bundle.sh --fetch-sparkle first." >&2
    exit 1
fi

CMD=("$GEN_APPCAST" --download-url-prefix "$DOWNLOAD_PREFIX" --link "$LINK_URL")

TMP_KEY=""
cleanup() {
    if [[ -n "$TMP_KEY" ]]; then
        rm -f "$TMP_KEY"
    fi
}
trap cleanup EXIT

if [[ -n "$ED_KEY_FILE" ]]; then
    CMD+=(--ed-key-file "$ED_KEY_FILE")
elif [[ -n "${SPARKLE_PRIVATE_ED_KEY:-}" ]]; then
    TMP_KEY="$(mktemp "${TMPDIR:-/tmp}/sparkle-ed-key.XXXXXX")"
    chmod 600 "$TMP_KEY"
    printf '%s' "$SPARKLE_PRIVATE_ED_KEY" > "$TMP_KEY"
    CMD+=(--ed-key-file "$TMP_KEY")
fi

CMD+=("$ARTIFACTS_DIR")

echo "Generating signed Sparkle appcast.xml in $ARTIFACTS_DIR..."
"${CMD[@]}"
if ! grep -q 'sparkle:edSignature=' "$ARTIFACTS_DIR/appcast.xml"; then
    echo "error: generated $ARTIFACTS_DIR/appcast.xml is missing sparkle:edSignature! Check Keychain access or --ed-key-file." >&2
    exit 1
fi
echo "Ready: $ARTIFACTS_DIR/appcast.xml"
