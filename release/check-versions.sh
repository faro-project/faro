#!/bin/bash
# Every place that carries Faro's version must carry the workspace version
# (`version` in the root Cargo.toml's [workspace.package]). The
# `release-scripts` job in ci.yml runs it, and release/set-version.sh runs it
# when it is done. release/version-lib.sh lists the places.
#
#   release/check-versions.sh
#
# - Every Cargo manifest's own version, and every internal dependency (`path
#   = ...` with a `version = ...`): the root one, the crates, and the ones
#   outside the workspace (Faro Ally's, its push plugin).
# - Faro's own packages in Cargo.lock and apps/ally/src-tauri/Cargo.lock.
# - Faro Ally's package.json, package-lock.json and tauri.conf.json.
# - The Android app's versionName (apps/android/app/build.gradle.kts), the
#   versions in its test, and its versionCode and the iPhone app's
#   CURRENT_PROJECT_VERSION, which must be whole numbers.
# - The Apple platforms' versions without their pre-release part, as bundle
#   versions are plain numbers: the iPhone app's MARKETING_VERSION, and Faro
#   Ally's CFBundleShortVersionString and CFBundleVersion (project.yml and
#   Info.plist).
# - The sentences that state the current version (README.md, docs/BETA.md,
#   docs/DEVELOPMENT.md, docs/SELF-HOSTING.md, release.yml) name it.
#
# It does not check CHANGELOG.md and docs/STATUS.md, which hold history and
# are written by hand (release/set-version.sh reminds the person).
set -euo pipefail

cd "$(dirname "$0")/.."
# shellcheck source=release/version-lib.sh
. release/version-lib.sh

status=0
bad() {
    echo "error: $*" >&2
    status=1
}

v="$(workspace_version)"
[[ -n "$v" ]] || { echo "error: no version in Cargo.toml's [workspace.package]" >&2; exit 1; }
plain="$(plain_version "$v")"

# Each `check_*` below says what it found at the place.
want() { # file, what, got, wanted
    [[ "$3" == "$4" ]] || bad "$1: $2 \"$3\" (want $4)"
}

# --- Cargo manifests ---------------------------------------------------
while IFS= read -r f; do
    # A package's own `version = "..."` (the crates inherit the workspace's).
    got="$(awk '/^\[/ { s = $0 } (s == "[package]" || s == "[workspace.package]") && /^version = "/ { print }' "$f" |
        sed 's/^version = "\(.*\)"/\1/')"
    [[ -z "$got" || "$got" == "$v" ]] || bad "$f: version \"$got\" (the workspace is $v)"
    while IFS= read -r hit; do
        n="${hit%%:*}"
        got="$(sed -E 's/.*[^-]version = "([^"]*)".*/\1/' <<< "${hit#*:}")"
        want "$f:$n" "dependency version" "$got" "$v"
    done < <(grep -nE 'path = "[^"]*".*[^-]version = "' "$f" || true)
done < <(cargo_manifests)

# --- Cargo lock files --------------------------------------------------
# Faro's own packages have no `source`; third-party ones do.
for f in $CARGO_LOCKS; do
    while IFS= read -r line; do
        [[ -z "$line" ]] && continue
        bad "$f: ${line%% *} \"${line#* }\" (the workspace is $v)"
    done < <(awk -v v="$v" '
        function flush() {
            if (name ~ /^faro/ && !has_source && ver != v) print name, ver
            name = ""; ver = ""; has_source = 0
        }
        /^\[\[package\]\]/ { flush() }
        /^name = "/ { name = $0; sub(/^name = "/, "", name); sub(/".*/, "", name) }
        /^version = "/ { ver = $0; sub(/^version = "/, "", ver); sub(/".*/, "", ver) }
        /^source = / { has_source = 1 }
        END { flush() }' "$f")
    grep -q '^name = "faro' "$f" || bad "$f: no Faro package at all (is the check wrong?)"
done

# --- JSON ----------------------------------------------------------------
for spec in $JSON_VERSION_FILES; do
    f="${spec%%:*}"
    count="${spec##*:}"
    i=0
    while IFS= read -r line; do
        i=$((i + 1))
        got="$(sed -E 's/^[[:space:]]*"version": "([^"]*)".*/\1/' <<< "$line")"
        want "$f" "version #$i" "$got" "$v"
    done < <(grep -E '^[[:space:]]*"version": "' "$f" | head -n "$count")
    (( i == count )) || bad "$f: found $i of $count version lines"
done

# --- Android -------------------------------------------------------------
got="$(sed -n 's/^ *versionName = "\(.*\)"/\1/p' "$ANDROID_GRADLE")"
want "$ANDROID_GRADLE" versionName "$got" "$v"
got="$(sed -n 's/^ *versionCode = \(.*\)$/\1/p' "$ANDROID_GRADLE")"
[[ "$got" =~ ^[0-9]+$ ]] || bad "$ANDROID_GRADLE: versionCode \"$got\" is not a whole number"
# A test string that looks like another Faro version is a place the script
# doesn't set.
while IFS= read -r got; do
    want "$ANDROID_TEST" "version in a string" "$got" "$v"
done < <(quoted_prerelease_versions "$ANDROID_TEST")

# --- Apple: plain numbers --------------------------------------------------
got="$(sed -n 's/^ *MARKETING_VERSION: "\(.*\)"/\1/p' "$IOS_PROJECT")"
want "$IOS_PROJECT" MARKETING_VERSION "$got" "$plain"
got="$(sed -n 's/^ *CURRENT_PROJECT_VERSION: "\(.*\)"/\1/p' "$IOS_PROJECT")"
[[ "$got" =~ ^[0-9]+$ ]] || bad "$IOS_PROJECT: CURRENT_PROJECT_VERSION \"$got\" is not a whole number"

got="$(sed -n 's/^ *CFBundleShortVersionString: \(.*\)$/\1/p' "$ALLY_IOS_PROJECT")"
want "$ALLY_IOS_PROJECT" CFBundleShortVersionString "$got" "$plain"
got="$(sed -n 's/^ *CFBundleVersion: "\(.*\)"/\1/p' "$ALLY_IOS_PROJECT")"
[[ "$got" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]] || bad "$ALLY_IOS_PROJECT: CFBundleVersion \"$got\" is not four numbers"
want "$ALLY_IOS_PROJECT" "CFBundleVersion's version" "${got%.*}" "$plain"

plist_value() { # the <string> after <key>$1</key>
    sed -n "/<key>$1<\\/key>/{n;s/^[[:space:]]*<string>\\(.*\\)<\\/string>.*/\\1/p;}" "$ALLY_IOS_PLIST"
}
got="$(plist_value CFBundleShortVersionString)"
want "$ALLY_IOS_PLIST" CFBundleShortVersionString "$got" "$plain"
got="$(plist_value CFBundleVersion)"
want "$ALLY_IOS_PLIST" "CFBundleVersion's version" "${got%.*}" "$plain"
[[ "$(sed -n 's/^ *CFBundleVersion: "\(.*\)"/\1/p' "$ALLY_IOS_PROJECT")" == "$got" ]] ||
    bad "$ALLY_IOS_PLIST and $ALLY_IOS_PROJECT: CFBundleVersion differs"

# --- Sentences ---------------------------------------------------------------
for f in $PROSE_FILES; do
    has_version "$f" "$v" || bad "$f: doesn't name $v (it states the current version)"
done
if [[ "$plain" != "$v" ]]; then
    for f in $PLAIN_PROSE_FILES; do
        has_version "$f" "$plain" || bad "$f: doesn't name $plain (the version without its pre-release part)"
    done
fi

(( status )) || echo "versions: every place says $v"
exit "$status"
