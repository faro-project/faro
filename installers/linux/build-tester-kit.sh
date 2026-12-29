#!/bin/bash
# Build the kit for people who try Faro's questions about Linux desktops on
# their own computers (docs/LINUX.md §18): the probes, both copies of the GNOME
# extension, and the script that runs them (tester-kit/faro-kit).
#
#   installers/linux/build-tester-kit.sh                a kit to hand out
#   installers/linux/build-tester-kit.sh --dev          for this computer
#   installers/linux/build-tester-kit.sh --dev --probes target/debug/examples
#
# Output: target/tester-kit/faro-tester-kit-<version>-x86_64.tar.gz
#
# A kit to hand out is built in an `ubuntu:22.04` container, as the packages
# are and with what they need (build-packages.sh says what), so that it runs on
# every supported distribution. --dev only warns when the programs need a newer
# glibc, or when there is no cargo-about for the notices. --probes DIR packs the
# probes that are in DIR instead of building them.
set -euo pipefail

here="$(cd "$(dirname "$0")" && pwd)"
repo="$(cd "$here/../.." && pwd)"
probes=(session x11 gnome kde portal wlroots atspi)
dev=0
bin=""
while (( $# )); do
    case "$1" in
        --dev) dev=1 ;;
        --probes) bin="${2:-}"; shift ;;
        -h|--help) sed -n '2,/^set -euo/p' "$0" | sed '$d; s/^# \{0,1\}//'; exit 0 ;;
        *) echo "unknown argument: $1" >&2; exit 2 ;;
    esac
    shift
done
die() { echo "build-tester-kit.sh: $*" >&2; exit 1; }
(( dev )) || [[ -z "$bin" ]] || die "--probes is for --dev"
umask 022

version="$(sed -n 's/^version = "\(.*\)"/\1/p' "$repo/Cargo.toml" | head -n1)"
[[ -n "$version" ]] || die "cannot read the workspace version"
out="$repo/target/tester-kit"
name="faro-tester-kit-$version-x86_64"
rm -rf "$out"
mkdir -p "$out/$name/bin"

if [[ -z "$bin" ]]; then
    pw="$(pkg-config --modversion libpipewire-0.3)" || die "needs libpipewire-0.3-dev"
    if [[ "$(printf '%s\n' "$pw" 1.0.5 | sort -V | head -n1)" != 1.0.5 ]]; then
        "$here/fetch-pipewire-headers.sh" "$out/pipewire"
        export PKG_CONFIG_PATH="$out/pipewire/pkgconfig${PKG_CONFIG_PATH:+:$PKG_CONFIG_PATH}"
    fi
    examples=()
    for p in "${probes[@]}"; do examples+=(--example "${p}_probe"); done
    cargo build --manifest-path "$repo/Cargo.toml" --release --locked -p faro-platform-linux "${examples[@]}"
    bin="$repo/target/release/examples"
fi
for p in "${probes[@]}"; do
    install -m 755 "$bin/${p}_probe" "$out/$name/bin/"
    newest="$(objdump -T "$bin/${p}_probe" | grep -o 'GLIBC_[0-9.]*' | sort -uV | tail -n1)"
    newest="${newest#GLIBC_}"
    if [[ "$(printf '%s\n' "$newest" 2.35 | sort -V | tail -n1)" != 2.35 ]]; then
        (( dev )) || die "${p}_probe needs glibc $newest, newer than Ubuntu 22.04's 2.35"
        echo "    WARNING: ${p}_probe needs glibc $newest: not for Ubuntu 22.04"
    fi
done
install -m 755 "$here/tester-kit/faro-kit" "$out/$name/"
install -m 644 "$here/tester-kit/README.txt" "$repo/LICENSE" "$out/$name/"
for copy in esm legacy; do
    install -d "$out/$name/extension/$copy"
    install -m 644 "$here/gnome-shell-extension/$copy/extension.js" \
        "$here/gnome-shell-extension/$copy/metadata.json" "$out/$name/extension/$copy/"
done
if (( dev )) && ! cargo about --version >/dev/null 2>&1; then
    echo "    WARNING: no cargo-about, so this kit carries no notices: don't pass it on"
else
    "$repo/release/notices/third-party.sh" linux "$out/$name/third-party.txt"
fi
commit="$(git -C "$repo" rev-parse --short=12 HEAD 2>/dev/null || echo unknown)"
echo "$version ($commit)" > "$out/$name/VERSION"
tar -C "$out" --sort=name --owner=0 --group=0 --numeric-owner -czf "$out/$name.tar.gz" "$name"
echo "==> $out/$name.tar.gz"
