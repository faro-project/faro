#!/bin/bash
# Build faro-release (target/release/examples/faro-release) in a job that
# reads a signing key: `layout` in release.yml, `timestamp` and
# `renew-targets` in update-timestamp.yml.
#
#   release/build-faro-release.sh
#
# - Rust comes from the runner's own rustup, not from an action: no code
#   from outside this repository and the runner image runs in the job
#   before the key is read (docs/DEVELOPMENT.md "CI runners").
# - A fresh CARGO_HOME, so the tool is built from sources downloaded and
#   checked against Cargo.lock now, not from a registry cache that another
#   job on the same runner could have changed. It is deleted afterwards.
set -euo pipefail

repo="$(cd "$(dirname "$0")/.." && pwd)"

command -v rustup > /dev/null || {
    echo "error: no rustup on this runner (GitHub's images have it)" >&2
    exit 1
}
rustup toolchain install stable --profile minimal --no-self-update
export RUSTUP_TOOLCHAIN=stable

CARGO_HOME="$(mktemp -d)"
export CARGO_HOME
trap 'rm -rf "$CARGO_HOME"' EXIT
cd "$repo"
cargo --version
cargo build --release --locked -p faro-update --example faro-release
