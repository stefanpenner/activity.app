#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
APP_DST="/Applications/Activity.app"
SPARKLE_VERSION="${SPARKLE_VERSION:-2.11.0}"

BUNDLE_ARGS=(--fetch-sparkle --sparkle-version "$SPARKLE_VERSION")
GEN_KEYS="$ROOT_DIR/.cache/sparkle/Sparkle-$SPARKLE_VERSION/bin/generate_keys"
if [[ -z "${SPARKLE_PUBLIC_ED_KEY:-}" && ! -x "$GEN_KEYS" ]]; then
    "$ROOT_DIR/scripts/bundle.sh" --fetch-sparkle --sparkle-version "$SPARKLE_VERSION" >/dev/null
fi
if [[ -z "${SPARKLE_PUBLIC_ED_KEY:-}" && -x "$GEN_KEYS" ]]; then
    if PUB_KEY_RAW="$("$GEN_KEYS" -p 2>/dev/null)"; then
        PUB_KEY="$(printf '%s' "$PUB_KEY_RAW" | tr -d '[:space:]')"
        if [[ -n "$PUB_KEY" && "$PUB_KEY" != ERROR* ]]; then
            BUNDLE_ARGS+=(--ed-key "$PUB_KEY")
        fi
    fi
fi
"$ROOT_DIR/scripts/bundle.sh" "${BUNDLE_ARGS[@]}"

rm -rf "$APP_DST"
ditto "$ROOT_DIR/dist/Activity.app" "$APP_DST"
echo "Installed $APP_DST"
