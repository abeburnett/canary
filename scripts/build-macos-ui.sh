#!/usr/bin/env bash
# Compile the native macOS SwiftUI progress HUD + verdict sheet (`bin/canary-prompt`).
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
SRC="$ROOT/macos/CanaryPrompt.swift"
OUT="${1:-$ROOT/bin/canary-prompt}"

if [[ "$(uname -s)" != "Darwin" ]]; then
  echo "build-macos-ui: skipping (macOS only)"
  exit 0
fi

if ! command -v swiftc >/dev/null 2>&1; then
  echo "build-macos-ui: swiftc not found (install Xcode Command Line Tools)" >&2
  exit 1
fi

mkdir -p "$(dirname "$OUT")"
swiftc -O -framework SwiftUI -framework AppKit "$SRC" -o "$OUT"
chmod 755 "$OUT"
"$OUT" --self-test
echo "Built native macOS UI helper: $OUT"
