#!/bin/sh
# Installs the latest pingocchio release for this machine.
#   curl -fsSL https://raw.githubusercontent.com/ldejager/pingocchio/main/install.sh | sh
# Set PINGOCCHIO_VERSION (for example v0.1.0) to pin a release and
# PINGOCCHIO_BIN to choose the install directory (default ~/.local/bin).
set -eu

repo=ldejager/pingocchio
bindir=${PINGOCCHIO_BIN:-$HOME/.local/bin}

os=$(uname -s | tr '[:upper:]' '[:lower:]')
case $os in
  darwin | linux) ;;
  *) echo "pingocchio supports macOS and Linux; this is $os." >&2; exit 1 ;;
esac
arch=$(uname -m)
case $arch in
  x86_64 | amd64) arch=amd64 ;;
  arm64 | aarch64) arch=arm64 ;;
  armv7l | armv6l) arch=arm ;;
  *) echo "No pingocchio build for $arch." >&2; exit 1 ;;
esac
if [ "$os" = darwin ] && [ "$arch" = arm ]; then
  echo "No pingocchio build for 32-bit ARM on macOS." >&2
  exit 1
fi

tag=${PINGOCCHIO_VERSION:-}
if [ -z "$tag" ]; then
  # The "latest" URL redirects to the newest tag; read the tag off the redirect.
  tag=$(curl -fsSLI -o /dev/null -w '%{url_effective}' "https://github.com/$repo/releases/latest")
  tag=${tag##*/}
fi
case $tag in
  v[0-9]*) ;;
  *) echo "Could not work out the latest release (got '$tag')." >&2; exit 1 ;;
esac

name="pingocchio_${tag#v}_${os}_${arch}"
base="https://github.com/$repo/releases/download/$tag"
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

echo "Downloading pingocchio $tag for $os/$arch"
curl -fsSL -o "$tmp/$name.tar.gz" "$base/$name.tar.gz"
curl -fsSL -o "$tmp/checksums.txt" "$base/checksums.txt"

want=$(awk -v f="$name.tar.gz" '$2 == f { print $1 }' "$tmp/checksums.txt")
if command -v sha256sum >/dev/null 2>&1; then
  got=$(sha256sum "$tmp/$name.tar.gz" | awk '{ print $1 }')
else
  got=$(shasum -a 256 "$tmp/$name.tar.gz" | awk '{ print $1 }')
fi
if [ -z "$want" ] || [ "$want" != "$got" ]; then
  echo "Checksum mismatch for $name.tar.gz; nothing was installed." >&2
  exit 1
fi

tar -xzf "$tmp/$name.tar.gz" -C "$tmp"
mkdir -p "$bindir"
install -m 755 "$tmp/$name/pingocchio" "$bindir/pingocchio"

echo "Installed $bindir/pingocchio"
case ":$PATH:" in
  *":$bindir:"*) ;;
  *) echo "Add $bindir to your PATH to run it as 'pingocchio'." ;;
esac
echo "Next: run 'pingocchio' and open http://127.0.0.1:8377, or try 'pingocchio demo' first."
