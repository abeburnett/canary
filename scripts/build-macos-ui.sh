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
TMPDIR_BUILD="$(mktemp -d)"
trap 'rm -rf "$TMPDIR_BUILD"' EXIT

# Build a universal macOS binary (arm64 + x86_64) so packaged installers work on both Apple Silicon and Intel Macs.
MIN_MACOS="${CANARY_MIN_MACOS:-13.0}"
swiftc -O -target "arm64-apple-macosx${MIN_MACOS}" -framework SwiftUI -framework AppKit "$SRC" -o "$TMPDIR_BUILD/canary-prompt-arm64"
swiftc -O -target "x86_64-apple-macosx${MIN_MACOS}" -framework SwiftUI -framework AppKit "$SRC" -o "$TMPDIR_BUILD/canary-prompt-x86_64"
lipo -create "$TMPDIR_BUILD/canary-prompt-arm64" "$TMPDIR_BUILD/canary-prompt-x86_64" -output "$OUT"
chmod 755 "$OUT"
ARCHS="$(lipo -archs "$OUT")"
case "$ARCHS" in
  *arm64*x86_64*|*x86_64*arm64*) ;;
  *) echo "build-macos-ui: expected universal binary (arm64 + x86_64), got: $ARCHS" >&2; exit 1 ;;
esac
"$OUT" --self-test
echo "Built universal macOS UI helper ($ARCHS): $OUT"
