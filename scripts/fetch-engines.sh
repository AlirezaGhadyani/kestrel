#!/usr/bin/env bash
set -euo pipefail

SINGBOX_VERSION="${SINGBOX_VERSION:-1.14.9}"
OS_NAME="${1:-$(uname -s | tr '[:upper:]' '[:lower:]')}"
ARCH_NAME="${2:-$(uname -m)}"

case "$OS_NAME" in
  linux) OS_SLUG="linux" ;;
  darwin|macos) OS_SLUG="darwin" ;;
  *) echo "Unsupported OS: $OS_NAME"; exit 1 ;;
esac

case "$ARCH_NAME" in
  x86_64|amd64) ARCH_SLUG="amd64" ;;
  aarch64|arm64) ARCH_SLUG="arm64" ;;
  universal)
    if [[ "$OS_SLUG" != "darwin" ]]; then
      echo "universal target is macOS-only"; exit 1
    fi
    ARCH_SLUG="universal"
    ;;
  *) echo "Unsupported arch: $ARCH_NAME"; exit 1 ;;
esac

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
SB_DIR="$REPO_ROOT/src-tauri/resources/engines/sing-box"
mkdir -p "$SB_DIR"

download_singbox() {
  local arch="$1"
  local dest="$2"
  local url="https://github.com/SagerNet/sing-box/releases/download/v${SINGBOX_VERSION}/sing-box-${SINGBOX_VERSION}-${OS_SLUG}-${arch}.tar.gz"
  local tmp_dir
  tmp_dir="$(mktemp -d)"
  echo "Downloading $url ..."
  curl -fsSL "$url" -o "$tmp_dir/sb.tar.gz"
  tar -xzf "$tmp_dir/sb.tar.gz" -C "$tmp_dir"
  local bin_path
  bin_path="$(find "$tmp_dir" -type f -name 'sing-box' | head -n 1)"
  cp "$bin_path" "$dest"
  chmod +x "$dest"
  rm -rf "$tmp_dir"
}

if [[ "$ARCH_SLUG" == "universal" ]]; then
  tmp_u="$(mktemp -d)"
  download_singbox "amd64" "$tmp_u/sing-box-amd64"
  download_singbox "arm64" "$tmp_u/sing-box-arm64"
  lipo -create -output "$SB_DIR/sing-box" "$tmp_u/sing-box-amd64" "$tmp_u/sing-box-arm64"
  chmod +x "$SB_DIR/sing-box"
  rm -rf "$tmp_u"
else
  download_singbox "$ARCH_SLUG" "$SB_DIR/sing-box"
fi

echo "Staged sing-box at $SB_DIR/sing-box"
