#!/bin/bash
# Fetch PipeWire 1.0.5's header files for building the agent on Ubuntu 22.04
# (LINUX.md §13.3), checked against pinned SHA-256 digests.
# build-packages.sh runs it where the system's PipeWire is older than that.
#
#   installers/linux/fetch-pipewire-headers.sh OUT_DIR
#
# It writes OUT_DIR/include and OUT_DIR/pkgconfig: put the latter first on
# PKG_CONFIG_PATH.
#
# Why: Ubuntu 22.04 has PipeWire 0.3.48, and no version of the `pipewire`
# crate compiles with its headers (0.7.2, 0.8.0, 0.9.2 and 0.10.1 were tried:
# they use fields and functions that came later). Only the headers are taken
# from here. The program is linked with the system's own library, so a
# function that 0.3.48 doesn't have fails the link, and it runs with 0.3.48
# and with newer ones: what crates/faro-platform-linux/tests/
# pipewire_stream.rs, built this way, was run for on 22.04.
#
# The version is the one the agent is developed with (Ubuntu 24.04's), from
# the packages of that release as it came out, which stay in the archive.
# To move on, take new digests from `apt-cache show PACKAGE=VERSION`, build
# in the ubuntu:22.04 container and run that test there.
set -euo pipefail

out="${1:?usage: fetch-pipewire-headers.sh OUT_DIR}"
fail() { echo "fetch-pipewire-headers.sh: $*" >&2; exit 1; }
command -v dpkg-deb >/dev/null || fail "needs dpkg-deb (runs on Debian and Ubuntu)"

pool=http://archive.ubuntu.com/ubuntu/pool/main/p/pipewire
packages=(
    libpipewire-0.3-dev_1.0.5-1_amd64.deb c0b34ed6a34391a94c0711966dbea9b6b5a98758d88813824c05d6662e0b60c9
    libspa-0.2-dev_1.0.5-1_amd64.deb 6c99d162e23e13cacf8bc3edc312c60545281078398e52e34dc5ebb4209649dc
)

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
rm -rf "$out/include" "$out/pkgconfig"
mkdir -p "$out/include" "$out/pkgconfig"
out="$(cd "$out" && pwd)"
for (( i = 0; i < ${#packages[@]}; i += 2 )); do
    name="${packages[i]}"
    curl -fsSL --retry 3 -o "$work/$name" "$pool/$name"
    got="$(sha256sum "$work/$name" | awk '{print $1}')"
    [[ "$got" == "${packages[i + 1]}" ]] || fail "$name: sha256 $got, want ${packages[i + 1]}"
    dpkg-deb -x "$work/$name" "$work/root"
done
cp -R "$work/root/usr/include/." "$out/include/"
# The headers from here, the library from the system.
for pc in "$work"/root/usr/lib/x86_64-linux-gnu/pkgconfig/*.pc; do
    sed "s|^includedir=.*|includedir=$out/include|" "$pc" > "$out/pkgconfig/$(basename "$pc")"
done
grep -q "^includedir=$out/include\$" "$out/pkgconfig/libpipewire-0.3.pc" || fail "could not redirect the headers"
echo "==> PipeWire 1.0.5's headers"
