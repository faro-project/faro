#!/bin/bash
# Every place that carries Faro's version must carry the workspace version
# (`version` in the root Cargo.toml's [workspace.package]). The
# `release-scripts` job in ci.yml runs it; docs/DEVELOPMENT.md "Dependency
# notes" lists the places.
#
#   release/check-versions.sh
#
# - Every internal dependency (`path = ...` with a `version = ...`) in a
#   workspace Cargo.toml: the root one, and `faro-server` / `faro-service`
#   in crates/faro-service, crates/faro-mobile and crates/faro-android.
# - The Android app's versionName (apps/android/app/build.gradle.kts).
# - The iOS app's MARKETING_VERSION (apps/ios/project.yml): the version
#   without its pre-release part, as bundle versions are plain numbers.
set -euo pipefail

cd "$(dirname "$0")/.."
status=0
bad() {
    echo "error: $*" >&2
    status=1
}

v="$(sed -n '/^\[workspace.package\]/,/^\[/s/^version = "\(.*\)"/\1/p' Cargo.toml)"
[[ -n "$v" ]] || { echo "error: no version in Cargo.toml's [workspace.package]" >&2; exit 1; }

# The fuzz harnesses and the iOS bindgen tool are outside the workspace and
# name no version on their path dependencies.
while IFS= read -r f; do
    while IFS= read -r hit; do
        n="${hit%%:*}"
        got="$(sed -E 's/.*version = "([^"]*)".*/\1/' <<< "${hit#*:}")"
        [[ "$got" == "$v" ]] || bad "$f:$n: version \"$got\" (the workspace is $v)"
    done < <(grep -nE 'path = "[^"]*".*version = "' "$f" || true)
done < <(git ls-files 'Cargo.toml' '*/Cargo.toml' | grep -vE '(^|/)fuzz/|^apps/ios/uniffi-bindgen/')

f=apps/android/app/build.gradle.kts
got="$(sed -n 's/^ *versionName = "\(.*\)"/\1/p' "$f")"
[[ "$got" == "$v" ]] || bad "$f: versionName \"$got\" (the workspace is $v)"

f=apps/ios/project.yml
plain="${v%%[-+]*}"
got="$(sed -n 's/^ *MARKETING_VERSION: "\(.*\)"/\1/p' "$f")"
[[ "$got" == "$plain" ]] || bad "$f: MARKETING_VERSION \"$got\" (want $plain, the workspace's $v without its suffix)"

(( status )) || echo "versions: every place says $v"
exit "$status"
