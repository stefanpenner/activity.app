#!/usr/bin/env bash
set -euo pipefail

# Downloads and caches the official Sparkle 2 binary distribution (Sparkle.framework +
# generate_keys + sign_update) into .cache/sparkle/ (gitignored).
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
SPARKLE_VERSION="${SPARKLE_VERSION:-2.11.0}"
CACHE_DIR="$ROOT/.cache/sparkle/$SPARKLE_VERSION"

if [[ -d "$CACHE_DIR/Sparkle.framework" && -x "$CACHE_DIR/bin/sign_update" ]]; then
    echo "$CACHE_DIR"
    exit 0
fi

mkdir -p "$CACHE_DIR"
ARCHIVE="$CACHE_DIR/Sparkle-$SPARKLE_VERSION.tar.xz"
URL="https://github.com/sparkle-project/Sparkle/releases/download/$SPARKLE_VERSION/Sparkle-$SPARKLE_VERSION.tar.xz"

echo "Fetching Sparkle $SPARKLE_VERSION from $URL..." >&2
curl -fL --retry 3 --progress-bar "$URL" -o "$ARCHIVE"
tar -xJf "$ARCHIVE" -C "$CACHE_DIR"
rm -f "$ARCHIVE"

if [[ ! -d "$CACHE_DIR/Sparkle.framework" || ! -x "$CACHE_DIR/bin/sign_update" ]]; then
    echo "ERROR: Sparkle archive extracted without expected Sparkle.framework / bin/sign_update" >&2
    exit 1
fi

echo "$CACHE_DIR"
