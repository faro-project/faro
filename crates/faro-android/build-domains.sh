#!/usr/bin/env bash
# Build the domain category list the Android app ships with (docs/ANDROID.md
# §7.2), and its notice, from the pinned sources in
# crates/faro-detect/domains/sources.toml (downloaded unless
# target/domains/sources already has them):
#
#   crates/faro-android/build-domains.sh <out-dir>
#
# writes
#
#   <out-dir>/domains.bin             the list
#   <out-dir>/domains.manifest.json   its manifest, which the core loads it through
#   <out-dir>/NOTICE.txt              its notice, for the About screen
#
# Give the directory to Gradle with -Pfaro.domainsDir=<out-dir> (or
# FARO_DOMAINS_DIR). A release build must have it; without it the core rates
# browser addresses without domain categories. It uses the host's Rust
# toolchain, as apps/ios/build-domains.sh does.
set -euo pipefail

[ $# -eq 1 ] || { echo "usage: $0 <out-dir>" >&2; exit 2; }
out=$1
here="$(cd "$(dirname "$0")" && pwd)"
repo="$(cd "$here/../.." && pwd)"
mkdir -p "$out"

config="$repo/crates/faro-detect/domains/sources.toml"
compile=(cargo run --manifest-path "$repo/Cargo.toml" --locked --quiet
    -p faro-detect --example domains-compile --)
"${compile[@]}" fetch --config "$config" --sources-dir "$repo/target/domains/sources"
"${compile[@]}" build --config "$config" --sources-dir "$repo/target/domains/sources" \
    --out "$out/domains.bin"
"${compile[@]}" notice --manifest "$out/domains.manifest.json" --out "$out/NOTICE.txt"

echo "wrote $out"
