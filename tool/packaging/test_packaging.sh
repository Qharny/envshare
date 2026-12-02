#!/bin/sh
# Tests install.sh and the Homebrew/Scoop manifest generator against a fake
# release served over local HTTP. Needs: dart, python3, ruby (optional).
#
#   sh tool/packaging/test_packaging.sh
set -eu
root=$(cd "$(dirname "$0")/../.." && pwd)
work=$(mktemp -d)
server_pid=
cleanup() {
  [ -n "$server_pid" ] && kill "$server_pid" 2>/dev/null || true
  rm -rf "$work"
}
trap cleanup EXIT INT TERM

version=$(sed -n 's/^version: //p' "$root/packages/envshare_cli/pubspec.yaml")
case "$(uname -s)" in Linux) os=linux ;; Darwin) os=macos ;; esac
case "$(uname -m)" in x86_64 | amd64) arch=x64 ;; *) arch=arm64 ;; esac

echo "== building a fake release v$version"
mkdir -p "$work/release" "$work/bin"
(cd "$root" && dart compile exe packages/envshare_cli/bin/envshare.dart -o "$work/bin/envshare" >/dev/null)
tar -C "$work/bin" -czf "$work/release/envshare-$version-$os-$arch.tar.gz" envshare
for t in linux-x64 linux-arm64 macos-x64 macos-arm64; do
  f="$work/release/envshare-$version-$t.tar.gz"
  [ -f "$f" ] || echo "placeholder $t" | gzip > "$f"
done
echo "placeholder windows" > "$work/release/envshare-$version-windows-x64.zip"
(cd "$work/release" && sha256sum envshare-* > SHA256SUMS 2>/dev/null || shasum -a 256 envshare-* > SHA256SUMS)

port=$(python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1])')
python3 -m http.server "$port" --bind 127.0.0.1 --directory "$work/release" >/dev/null 2>&1 &
server_pid=$!
sleep 1

echo "== install.sh installs and verifies"
ENVSHARE_VERSION=$version ENVSHARE_DOWNLOAD_URL="http://127.0.0.1:$port" \
  ENVSHARE_INSTALL_DIR="$work/installed" sh "$root/install.sh"
"$work/installed/envshare" --version | grep -q "envshare $version"

echo "== install.sh refuses a tampered download"
echo tampered >> "$work/release/envshare-$version-$os-$arch.tar.gz"
if ENVSHARE_VERSION=$version ENVSHARE_DOWNLOAD_URL="http://127.0.0.1:$port" \
  ENVSHARE_INSTALL_DIR="$work/installed2" sh "$root/install.sh" 2>"$work/err"; then
  echo "FAIL: tampered download was installed" >&2
  exit 1
fi
grep -q "checksum mismatch" "$work/err"
[ ! -e "$work/installed2/envshare" ]

echo "== manifests"
python3 "$root/tool/packaging/update_manifests.py" "$version" "$work/release/SHA256SUMS" "$work/out"
python3 -c 'import json,sys; m=json.load(open(sys.argv[1])); assert m["version"]==sys.argv[2] and len(m["architecture"]["64bit"]["hash"])==64' \
  "$work/out/bucket/envshare.json" "$version"
grep -q "envshare-$version-macos-arm64.tar.gz" "$work/out/Formula/envshare.rb"
grep -q 'license "MIT"' "$work/out/Formula/envshare.rb"
grep -q '"license": "MIT"' "$work/out/bucket/envshare.json"
if command -v ruby >/dev/null 2>&1; then ruby -c "$work/out/Formula/envshare.rb" >/dev/null; fi
if python3 "$root/tool/packaging/update_manifests.py" "$version" /dev/null "$work/out2" 2>/dev/null; then
  echo "FAIL: manifests written without checksums" >&2
  exit 1
fi

echo "All packaging checks passed."
