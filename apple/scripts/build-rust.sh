#!/bin/bash
# Baut libnrzpass_apple_ffi.a fuer die aktuelle Xcode-Plattform (Geraet oder Simulator) und legt sie
# nach apple/build/rust/<PLATFORM_NAME>/. Wird von Xcode als Build-Phase aufgerufen, geht aber auch
# von Hand:  PLATFORM_NAME=iphoneos ./scripts/build-rust.sh   (oder iphonesimulator)
# Einmalig: rustup target add aarch64-apple-ios aarch64-apple-ios-sim
set -euo pipefail

export PATH="$HOME/.cargo/bin:/opt/homebrew/bin:/usr/local/bin:$PATH"
HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "$HERE/../.." && pwd)"
PLATFORM="${PLATFORM_NAME:-iphoneos}"

case "$PLATFORM" in
  iphonesimulator) TRIPLE="aarch64-apple-ios-sim" ;;
  iphoneos) TRIPLE="aarch64-apple-ios" ;;
  *) echo "Unbekannte Plattform: $PLATFORM" >&2; exit 1 ;;
esac

if ! command -v cargo >/dev/null 2>&1; then
  echo "error: cargo nicht gefunden (Rust installieren: https://rustup.rs)" >&2
  exit 1
fi

# Xcode setzt Variablen, die cargo/cc stoeren koennen
unset LIBRARY_PATH CPATH
export IPHONEOS_DEPLOYMENT_TARGET="${IPHONEOS_DEPLOYMENT_TARGET:-17.0}"

cd "$ROOT"
cargo build -p nrzpass-apple-ffi --release --target "$TRIPLE"

OUT="$HERE/../build/rust/$PLATFORM"
mkdir -p "$OUT"
cp "${CARGO_TARGET_DIR:-$ROOT/target}/$TRIPLE/release/libnrzpass_apple_ffi.a" "$OUT/"
echo "nrzPass: $OUT/libnrzpass_apple_ffi.a ($TRIPLE)"
