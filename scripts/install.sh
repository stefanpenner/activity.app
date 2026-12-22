#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"

./scripts/bundle-app.sh

DEST="/Applications/Activity.app"
rm -rf "$DEST"
cp -R "$ROOT/dist/Activity.app" "$DEST"
echo "Installed $DEST"
