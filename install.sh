#!/bin/sh
# Installs the envshare CLI from GitHub releases on macOS and Linux:
#
#   curl -fsSL https://raw.githubusercontent.com/Qharny/envshare/HEAD/install.sh | sh
#
# Verifies the download against the release's SHA256SUMS before installing.
#
# Settings (environment variables):
#   ENVSHARE_VERSION      version to install, e.g. 0.1.0 (default: latest)
#   ENVSHARE_INSTALL_DIR  where to put the binary (default: ~/.local/bin)
#   ENVSHARE_DOWNLOAD_URL base URL of the release files (for mirrors and tests)
set -eu

REPO="Qharny/envshare"
INSTALL_DIR="${ENVSHARE_INSTALL_DIR:-$HOME/.local/bin}"

fail() {
  echo "envshare install: $*" >&2
  exit 1
}

case "$(uname -s)" in
  Linux) os=linux ;;
  Darwin) os=macos ;;
  *) fail "unsupported system $(uname -s). On Windows, use Scoop: scoop bucket add envshare https://github.com/$REPO" ;;
esac
case "$(uname -m)" in
  x86_64 | amd64) arch=x64 ;;
  arm64 | aarch64) arch=arm64 ;;
  *) fail "unsupported CPU $(uname -m)" ;;
esac

fetch() { # url dest
  if command -v curl >/dev/null 2>&1; then
    curl -fsSL "$1" -o "$2"
  elif command -v wget >/dev/null 2>&1; then
    wget -qO "$2" "$1"
  else
    fail "needs curl or wget"
  fi
}

version="${ENVSHARE_VERSION:-latest}"
if [ "$version" = latest ]; then
  tmp_json=$(mktemp)
  fetch "https://api.github.com/repos/$REPO/releases/latest" "$tmp_json" ||
    fail "could not look up the latest release"
  version=$(sed -n 's/.*"tag_name": *"v\{0,1\}\([^"]*\)".*/\1/p' "$tmp_json" | head -n 1)
  rm -f "$tmp_json"
  [ -n "$version" ] || fail "could not find the latest version"
fi
version="${version#v}"

base="${ENVSHARE_DOWNLOAD_URL:-https://github.com/$REPO/releases/download/v$version}"
file="envshare-$version-$os-$arch.tar.gz"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT INT TERM

echo "Downloading envshare ${version} for ${os}-${arch}..."
fetch "$base/$file" "$work/$file" || fail "could not download $base/$file"
fetch "$base/SHA256SUMS" "$work/SHA256SUMS" || fail "could not download SHA256SUMS"

expected=$(awk -v f="$file" '$2 == f || $2 == "*"f { print $1 }' "$work/SHA256SUMS")
[ -n "$expected" ] || fail "SHA256SUMS has no entry for $file"
if command -v sha256sum >/dev/null 2>&1; then
  actual=$(sha256sum "$work/$file" | awk '{ print $1 }')
else
  actual=$(shasum -a 256 "$work/$file" | awk '{ print $1 }')
fi
[ "$expected" = "$actual" ] || fail "checksum mismatch for $file (expected $expected, got $actual)"

tar -xzf "$work/$file" -C "$work"
mkdir -p "$INSTALL_DIR"
install -m 755 "$work/envshare" "$INSTALL_DIR/envshare"
echo "Installed $("$INSTALL_DIR/envshare" --version) to $INSTALL_DIR/envshare"

case ":$PATH:" in
  *":$INSTALL_DIR:"*) ;;
  *) echo "Add $INSTALL_DIR to your PATH to run envshare from anywhere." ;;
esac
echo "Next: envshare doctor"
