#!/bin/sh
# Writes a Homebrew formula for the release archives in dist/.
# Usage: sh packaging/formula.sh v0.1.0   (after `make dist`)
set -eu
version=${1#v}
repo=https://github.com/ldejager/pingocchio
sum() { awk -v f="pingocchio_${version}_$1.tar.gz" '$2 == f { print $1 }' dist/checksums.txt; }
for target in darwin_arm64 darwin_amd64 linux_arm64 linux_amd64; do
  [ -n "$(sum "$target")" ] || { echo "no checksum for $target in dist/checksums.txt; run make dist first" >&2; exit 1; }
done
block() {
  cat <<RUBY
      url "$repo/releases/download/v$version/pingocchio_${version}_$1.tar.gz"
      sha256 "$(sum "$1")"
RUBY
}
cat > dist/pingocchio.rb <<RUBY
class Pingocchio < Formula
  desc "Watches every layer of an internet connection and keeps the evidence"
  homepage "$repo"
  version "$version"
  license "MIT"

  on_macos do
    on_arm do
$(block darwin_arm64)
    end
    on_intel do
$(block darwin_amd64)
    end
  end

  on_linux do
    on_arm do
$(block linux_arm64)
    end
    on_intel do
$(block linux_amd64)
    end
  end

  def install
    bin.install "pingocchio"
    doc.install "README.md", "THIRD_PARTY_NOTICES.md"
  end

  def caveats
    <<~EOS
      Start collecting and open the dashboard:
        pingocchio
      Start at every login:
        pingocchio install
    EOS
  end

  test do
    assert_match version.to_s, shell_output("#{bin}/pingocchio version")
  end
end
RUBY
echo "wrote dist/pingocchio.rb"
