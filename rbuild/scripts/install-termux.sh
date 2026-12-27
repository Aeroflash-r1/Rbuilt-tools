#!/usr/bin/env bash
# One-step Termux (ARM64) setup & installer for rbuild
set -euo pipefail

PREFIX="${PREFIX:-/data/data/com.termux/files/usr}"
BIN_DIR="$PREFIX/bin"
DEST="$BIN_DIR/rbuild"

SKIP_PKG=0
SRC_BIN=""

for arg in "$@"; do
  case "$arg" in
    --no-pkg) SKIP_PKG=1 ;;
    -h|--help)
      echo "usage: $0 [--no-pkg] [path-to-prebuilt-rbuild-binary]"
      exit 0
      ;;
    *) SRC_BIN="$arg" ;;
  esac
done

ARCH="$(uname -m)"
if [[ "${RBUILD_ALLOW_ANY_ARCH:-0}" != "1" ]]; then
  case "$ARCH" in
    aarch64|arm64) ;;
    *)
      echo "error: expected Termux aarch64/arm64 (got '$ARCH'). Set RBUILD_ALLOW_ANY_ARCH=1 to override." >&2
      exit 1
      ;;
  esac
fi

if [[ "$SKIP_PKG" -eq 0 ]] && command -v pkg >/dev/null 2>&1; then
  echo "==> Installing Termux dependencies..."
  pkg update -y
  if [[ -z "$SRC_BIN" ]]; then
    pkg install -y rust binutils-is-llvm || pkg install -y rust
  fi
  (pkg install -y openjdk-21 || pkg install -y openjdk-17)
  pkg install -y aapt2 android-tools kotlin unzip curl
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
RBUILD_DIR="$(dirname "$SCRIPT_DIR")"

if [[ -z "$SRC_BIN" ]]; then
  if [[ -f "$RBUILD_DIR/Cargo.toml" ]]; then
    echo "==> Building rbuild (release)..."
    cargo build --release --manifest-path "$RBUILD_DIR/Cargo.toml"
    SRC_BIN="$RBUILD_DIR/target/release/rbuild"
  else
    echo "error: Cargo.toml not found at $RBUILD_DIR; pass binary path as argument" >&2
    exit 1
  fi
fi

if [[ ! -f "$SRC_BIN" ]]; then
  echo "error: binary not found: $SRC_BIN" >&2
  exit 1
fi

mkdir -p "$BIN_DIR"
cp "$SRC_BIN" "$DEST"
chmod 755 "$DEST"
echo "==> Installed rbuild -> $DEST"

# Auto-detect common Android SDK locations if ANDROID_SDK_ROOT is unset
SDK_FOUND="${ANDROID_SDK_ROOT:-${ANDROID_HOME:-}}"
if [[ -z "$SDK_FOUND" ]]; then
  for cand in "$HOME/android-sdk" "$HOME/Android/Sdk" "$PREFIX/opt/android-sdk"; do
    if [[ -d "$cand/platforms" ]]; then
      SDK_FOUND="$cand"
      break
    fi
  done
fi

if [[ -n "$SDK_FOUND" ]]; then
  export ANDROID_SDK_ROOT="$SDK_FOUND"
  echo "==> Using ANDROID_SDK_ROOT=$ANDROID_SDK_ROOT"
  "$DEST" doctor || true
else
  echo ""
  echo "Next: point ANDROID_SDK_ROOT to your Android SDK (platforms/ + build-tools/ with d8.jar & apksigner.jar):"
  echo "  export ANDROID_SDK_ROOT=\$HOME/android-sdk"
  echo "  echo 'export ANDROID_SDK_ROOT=\$HOME/android-sdk' >> ~/.bashrc"
  echo "  rbuild doctor"
fi
