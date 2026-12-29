#!/bin/bash
# Fetch nFPM, which writes the Linux packages (LINUX.md §13.3), checked
# against a pinned SHA-256 digest. build-packages.sh runs it.
#
#   installers/linux/fetch-nfpm.sh OUT_DIR
#
# It puts the program at OUT_DIR/nfpm. A copy that happens to be on PATH is
# never used: another version could write another package.
#
# To move to a new version, change `version` and copy the two digests from
# the release's checksums.txt (nfpm_<v>_Linux_x86_64.tar.gz and
# nfpm_<v>_Linux_arm64.tar.gz). Then build the packages and run
# check-packages.sh, since the modes of directories and the names of the
# files are nFPM's doing.
#
# Downloads are cached by digest in FARO_NFPM_CACHE (default
# ~/.cache/faro-nfpm) and checked again on every use.
set -euo pipefail

out="${1:?usage: fetch-nfpm.sh OUT_DIR}"
fail() { echo "fetch-nfpm.sh: $*" >&2; exit 1; }

version=2.49.2
case "$(uname -m)" in
    x86_64)
        arch=x86_64
        want=494554fc9105c0bcea5c5e8e6cb9b4ac155ff5b22f27501c9e9e8d8803ca1c15
        ;;
    aarch64)
        arch=arm64
        want=c8fbda66464c76d0dff238ac6edbca5d818c14b333a10611f7dd9a492b7cefde
        ;;
    *) fail "no pinned nFPM for $(uname -m)" ;;
esac
url="https://github.com/goreleaser/nfpm/releases/download/v$version/nfpm_${version}_Linux_$arch.tar.gz"

cache="${FARO_NFPM_CACHE:-${XDG_CACHE_HOME:-$HOME/.cache}/faro-nfpm}"
mkdir -p "$out" "$cache"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
sha256() { sha256sum "$1" | awk '{print $1}'; }

tgz="$work/nfpm.tar.gz"
[[ ! -f "$cache/sha256-$want" ]] || cp "$cache/sha256-$want" "$tgz"
if [[ ! -f "$tgz" || "$(sha256 "$tgz")" != "$want" ]]; then
    echo "    downloading $url"
    curl -fsSL --proto '=https' --retry 3 -o "$tgz" "$url"
    got="$(sha256 "$tgz")"
    [[ "$got" == "$want" ]] || fail "$url: sha256 $got, want $want"
    cp "$tgz" "$cache/.sha256-$want.$$"
    mv "$cache/.sha256-$want.$$" "$cache/sha256-$want"
fi
tar -xzf "$tgz" -C "$work" nfpm
install -m 755 "$work/nfpm" "$out/nfpm"
echo "==> nFPM $version"
