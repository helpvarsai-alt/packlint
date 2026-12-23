#!/bin/sh
# Install the packlint binary from GitHub releases.
#
#   curl -fsSL https://raw.githubusercontent.com/helpvarsai-alt/packlint/main/install.sh | sh
#
# Environment variables:
#   PACKLINT_VERSION            release tag (default: latest)
#   PACKLINT_INSTALL_DIR        destination folder (default: $HOME/.local/bin)
#   PACKLINT_RELEASE_BASE_URL   override the releases base URL (used by tests)
set -eu

REPO="helpvarsai-alt/packlint"
VERSION="${PACKLINT_VERSION:-latest}"
INSTALL_DIR="${PACKLINT_INSTALL_DIR:-$HOME/.local/bin}"
BASE_URL="${PACKLINT_RELEASE_BASE_URL:-https://github.com/$REPO/releases}"

say() { printf '%s\n' "$*"; }
fail() { printf 'error: %s\n' "$*" >&2; exit 1; }

os="$(uname -s)"
arch="$(uname -m)"
case "$os" in
  Linux) os_part="unknown-linux-gnu" ;;
  Darwin) os_part="apple-darwin" ;;
  *)
    fail "unsupported OS: $os. On Windows, download packlint-x86_64-pc-windows-msvc.zip from https://github.com/$REPO/releases and add packlint.exe to PATH."
    ;;
esac
case "$arch" in
  x86_64|amd64) arch_part="x86_64" ;;
  aarch64|arm64) arch_part="aarch64" ;;
  *) fail "unsupported architecture: $arch" ;;
esac

target="$arch_part-$os_part"
asset="packlint-$target.tar.gz"
if [ "$VERSION" = "latest" ]; then
  url="$BASE_URL/latest/download/$asset"
  sums_url="$BASE_URL/latest/download/SHA256SUMS.txt"
else
  url="$BASE_URL/download/$VERSION/$asset"
  sums_url="$BASE_URL/download/$VERSION/SHA256SUMS.txt"
fi

if command -v curl >/dev/null 2>&1; then
  fetch() { curl -fsSL "$1" -o "$2"; }
elif command -v wget >/dev/null 2>&1; then
  fetch() { wget -q "$1" -O "$2"; }
else
  fail "need curl or wget to download packlint"
fi

tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT INT TERM

say "Downloading $asset ($VERSION)..."
fetch "$url" "$tmp/$asset" || fail "download failed: $url"

# Verify the SHA-256 checksum when the release publishes one.
if fetch "$sums_url" "$tmp/SHA256SUMS.txt" 2>/dev/null; then
  expected="$(awk -v file="$asset" '$2 == file { print $1 }' "$tmp/SHA256SUMS.txt")"
  if [ -n "$expected" ]; then
    if command -v sha256sum >/dev/null 2>&1; then
      actual="$(sha256sum "$tmp/$asset" | awk '{ print $1 }')"
    elif command -v shasum >/dev/null 2>&1; then
      actual="$(shasum -a 256 "$tmp/$asset" | awk '{ print $1 }')"
    else
      actual=""
      say "warning: no sha256sum or shasum found; skipping checksum check"
    fi
    if [ -n "$actual" ] && [ "$actual" != "$expected" ]; then
      fail "checksum mismatch for $asset (expected $expected, got $actual)"
    fi
  fi
else
  say "warning: SHA256SUMS.txt not found; skipping checksum check"
fi

tar -xzf "$tmp/$asset" -C "$tmp"
mkdir -p "$INSTALL_DIR"
if command -v install >/dev/null 2>&1; then
  install -m 755 "$tmp/packlint-$target/packlint" "$INSTALL_DIR/packlint"
else
  cp "$tmp/packlint-$target/packlint" "$INSTALL_DIR/packlint"
  chmod 755 "$INSTALL_DIR/packlint"
fi

say "Installed $INSTALL_DIR/packlint"
"$INSTALL_DIR/packlint" --version
case ":${PATH}:" in
  *":$INSTALL_DIR:"*) ;;
  *) say "Add it to PATH: export PATH=\"$INSTALL_DIR:\$PATH\"" ;;
esac
