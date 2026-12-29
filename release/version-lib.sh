# Where Faro's version lives. Sourced by release/set-version.sh (which sets
# them), release/check-versions.sh (which checks them) and
# release/test-set-version.sh. Not run.
#
# It must run under macOS's bash 3.2 and BSD tools as well as Linux: no
# `sed -i`, `grep -P`, `readarray`, associative arrays or GNU-only flags.
# Everything that edits a file does it through awk or sed into a temporary
# file.
# shellcheck shell=bash

# The files that carry the version, by how they carry it. A new place goes
# here, in set-version.sh and in check-versions.sh, and the test
# (release/test-set-version.sh) fails until it is in all three.

# Cargo manifests: the package or workspace version, and the `version = ` of
# every `path = ` dependency. The fuzz harnesses and the iOS bindgen tool are
# outside the workspace, at 0.0.0, and name no version on their path
# dependencies.
cargo_manifests() {
    git ls-files 'Cargo.toml' '*/Cargo.toml' | grep -vE '(^|/)fuzz/|^apps/ios/uniffi-bindgen/'
}

# Cargo lock files that list Faro's own crates. `apps/ally/src-tauri` is
# outside the Cargo workspace and has its own lock file. (`apps/ios/uniffi-bindgen`
# has one too, but its crates are at 0.0.0.)
CARGO_LOCKS="Cargo.lock apps/ally/src-tauri/Cargo.lock"

# JSON files: the first N `"version"` lines are Faro's (the top of
# package-lock.json is the package, then the root package ""; what follows
# is third-party).
JSON_VERSION_FILES="apps/ally/package.json:1 apps/ally/package-lock.json:2 apps/ally/src-tauri/tauri.conf.json:1"

ANDROID_GRADLE=apps/android/app/build.gradle.kts
ANDROID_TEST=apps/android/app/src/test/kotlin/org/faro_project/android/ScreensTest.kt
IOS_PROJECT=apps/ios/project.yml
ALLY_IOS_PROJECT=apps/ally/src-tauri/gen/apple/project.yml
ALLY_IOS_PLIST=apps/ally/src-tauri/gen/apple/faro-ally-app_iOS/Info.plist

# Text that states the current version in a sentence, a command, a comment or
# a test's string (the Android test shows the version on the settings screen). The old version is replaced wherever it stands, as a whole version
# (so 1.2.3 does not match 1.2.3-beta.1, nor 11.2.3).
PROSE_FILES="$ANDROID_TEST README.md docs/BETA.md docs/DEVELOPMENT.md docs/SELF-HOSTING.md .github/workflows/release.yml"

# Prose that also names the plain version (no pre-release part), in backticks.
PLAIN_PROSE_FILES="docs/BETA.md"

# Files that name versions as history or as a human-written statement, so
# set-version.sh never edits them and the old version may stay in them:
# CHANGELOG.md (every released or unpublished version has its entry, and
# entries refer to the one before), docs/STATUS.md (what is true now, written
# by hand). set-version.sh reminds the person to write both. The two guides
# say for which version, and on which day, a person last checked their steps
# against the code: a new version doesn't make that check again.
ALLOWED_OLD_VERSION_FILES="CHANGELOG.md docs/STATUS.md docs/ALLY-GUIDE.md docs/MEMBER-GUIDE.md"

# The version, and the same without its pre-release part: bundle versions on
# Apple platforms are plain numbers.
plain_version() {
    echo "${1%%[-+]*}"
}

# The workspace version, the one the others must carry.
workspace_version() {
    sed -n '/^\[workspace.package\]/,/^\[/s/^version = "\(.*\)"/\1/p' Cargo.toml
}

# $1 as an extended regular expression that matches it literally. A
# version holds only digits, letters, `.`, `-` and (checked) no `+`.
re_escape() {
    printf '%s' "$1" | sed 's/[.+]/\\&/g'
}

# Does file $1 name version $2 as a whole version? ("1.2.3" is not in
# "1.2.3-beta.1" or "11.2.3", but is in "until `1.2.3`." and "v1.2.3".)
has_version() {
    local re
    re="$(re_escape "$2")"
    grep -Eq "(^|[^0-9.])${re}(\$|\\.\$|\\.[^0-9]|[^0-9A-Za-z_.-])" "$1"
}

# awk and BSD sed add a newline to a file that ends without one: take it off.
keep_missing_newline() { # original, edited
    if [[ -n "$(tail -c 1 "$1")" ]]; then
        printf '%s' "$(cat "$2")" > "$2.nl"
        cat "$2.nl" > "$2"
        rm -f "$2.nl"
    fi
}

# Run an awk program over $1 with the other arguments as awk's, and replace
# $1 with its output only if it differs, keeping its mode and owner.
edit_file() {
    local f="$1" tmp
    shift
    tmp="$(mktemp "${TMPDIR:-/tmp}/faro-version.XXXXXX")"
    awk "$@" "$f" > "$tmp" || { rm -f "$tmp"; return 1; }
    keep_missing_newline "$f" "$tmp"
    if cmp -s "$tmp" "$f"; then
        rm -f "$tmp"
        return 1
    fi
    cat "$tmp" > "$f"
    rm -f "$tmp"
    return 0
}

# Same, with sed -E (the one flag GNU and BSD sed share for this).
sed_file() {
    local f="$1" tmp
    shift
    tmp="$(mktemp "${TMPDIR:-/tmp}/faro-version.XXXXXX")"
    sed -E "$@" "$f" > "$tmp" || { rm -f "$tmp"; return 1; }
    keep_missing_newline "$f" "$tmp"
    if cmp -s "$tmp" "$f"; then
        rm -f "$tmp"
        return 1
    fi
    cat "$tmp" > "$f"
    rm -f "$tmp"
    return 0
}

# The Faro-looking version strings in a file: a quoted `1.2.3-beta.4`.
quoted_prerelease_versions() {
    grep -oE '"[0-9]+\.[0-9]+\.[0-9]+-[0-9A-Za-z.-]+"' "$1" | tr -d '"' || true
}
