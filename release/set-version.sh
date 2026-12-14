#!/bin/bash
# Set Faro's version in every place that carries it.
#
#   release/set-version.sh 0.8.0-beta.1
#
# Then write the CHANGELOG.md entry and the docs/STATUS.md paragraph (it
# reminds you), look at `git diff`, and commit. docs/DEVELOPMENT.md
# "Cutting a release" has the rest.
#
# What it sets (release/version-lib.sh lists the files; release/check-versions.sh
# checks all of it, and runs at the end):
#
# - The version in the root Cargo.toml and in every manifest that has its
#   own (apps/ally), and the `version = ` of every internal `path`
#   dependency.
# - Faro's own packages in Cargo.lock and apps/ally/src-tauri/Cargo.lock.
# - package.json, package-lock.json and tauri.conf.json of Faro Ally.
# - The Android app's versionName, and the version strings in its test.
# - The Apple platforms' versions, which are plain numbers: the iPhone app's
#   MARKETING_VERSION and Faro Ally's CFBundleShortVersionString (0.8.0), and
#   Faro Ally's CFBundleVersion (0.8.0.1: the plain version and the build
#   number the file already had), in project.yml and Info.plist.
# - The build numbers: the Android app's versionCode and the iPhone app's
#   CURRENT_PROJECT_VERSION go up by one when the version changes (a store
#   refuses a build number that doesn't go up). Running it again with the same
#   version changes nothing.
# - The sentences, commands and comments that state the current version: the
#   README, docs/BETA.md, docs/DEVELOPMENT.md, docs/SELF-HOSTING.md and
#   .github/workflows/release.yml. The old version is replaced wherever it
#   stands there, as a whole version; read `git diff` for a sentence that
#   was history.
#
# What it never edits: CHANGELOG.md and docs/STATUS.md. The first holds one
# entry for every version, the second says in words what is true now. It
# only says if they don't mention the new version yet. (It doesn't add a
# "## X (in preparation)" heading, because an empty one would pass for
# written.) The old version stays in them, and the test
# (release/test-set-version.sh) lets it stay nowhere else.
#
# One limit: from a version without a pre-release part (1.0.0) to one with
# one (1.1.0-beta.1), docs/BETA.md's mentions of the plain version are the same
# text as the full one, so they all become 1.1.0-beta.1. Read that diff.
#
# The script is for macOS's bash 3.2 and BSD sed and awk as well as Linux.
set -euo pipefail

repo="$(cd "$(dirname "$0")/.." && pwd)"
cd "$repo"
# shellcheck source=release/version-lib.sh
. release/version-lib.sh

die() {
    echo "error: $*" >&2
    exit 1
}

usage() { echo "usage: release/set-version.sh <version>   (for example 0.8.0-beta.1)" >&2; }
case "${1:-}" in
-h | --help) usage; exit 0 ;;
esac
[[ $# -eq 1 ]] || { usage; exit 2; }
new="$1"
# Semver with an optional pre-release part. No `v`, no build metadata (`+`):
# the tag, the package file names and the bundle versions don't take it.
printf '%s\n' "$new" | grep -Eq '^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(-[0-9A-Za-z-]+(\.[0-9A-Za-z-]+)*)?$' ||
    die "\"$new\" is not a version: use MAJOR.MINOR.PATCH, with an optional -pre-release part (0.8.0-beta.1)"

old="$(workspace_version)"
[[ -n "$old" ]] || die "no version in Cargo.toml's [workspace.package]"
old_plain="$(plain_version "$old")"
new_plain="$(plain_version "$new")"

changed=0
note() {
    echo "  $*"
    changed=1
}
# $1: what was edited (a file), after an edit_file or sed_file call that
# returned success.
did() { note "$1"; }

if [[ "$old" == "$new" ]]; then
    echo "The version is already $new: making sure every place agrees."
else
    echo "Version $old -> $new"
fi

# A build number for a store goes up with each new version.
bump_build_number() { # file, sed-regex prefix before the number
    local f="$1" key="$2" n
    n="$(sed -n "s/^ *${key}\"\{0,1\}\([0-9][0-9]*\)\"\{0,1\}\$/\1/p" "$f")"
    [[ -n "$n" ]] || die "$f: no $key number"
    [[ "$old" == "$new" ]] && return 0
    sed_file "$f" "s/^( *${key}\"?)[0-9]+(\"?)\$/\1$((n + 1))\2/" && did "$f: $key$n -> $((n + 1))"
    return 0
}

# --- Cargo manifests ---------------------------------------------------
# The package or workspace version, and the version on every path dependency
# (a requirement without a pre-release suffix doesn't match a pre-release crate).
while IFS= read -r f; do
    edit_file "$f" -v v="$new" '
        /^\[/ { sect = $0 }
        (sect == "[package]" || sect == "[workspace.package]") && /^version = "/ {
            $0 = "version = \"" v "\""
        }
        /path = "[^"]*"/ && /version = "[^"]*"/ {
            sub(/version = "[^"]*"/, "version = \"" v "\"")
        }
        { print }' && did "$f"
done < <(cargo_manifests)

# --- Cargo lock files ---------------------------------------------------
# A precise edit of Faro's own entries (the packages with no `source`, whose
# name starts with `faro`), not `cargo update --workspace --offline`: that
# needs the registry index in cargo's cache, which a fresh checkout on a
# laptop may not have, and it works on one lock file at a time with a
# manifest path for the one outside the workspace. The edit changes nothing
# else, and CI's `cargo ... --locked` builds fail if it ever got one wrong.
# (Tried on both lock files: `cargo metadata --locked --offline` accepts them.)
for f in $CARGO_LOCKS; do
    edit_file "$f" -v v="$new" '
        function flush(   i, faro) {
            faro = (name ~ /^faro/ && !has_source)
            for (i = 1; i <= n; i++) {
                if (faro && blk[i] ~ /^version = "/) blk[i] = "version = \"" v "\""
                print blk[i]
            }
            n = 0; name = ""; has_source = 0
        }
        /^\[\[package\]\]/ { flush() }
        {
            blk[++n] = $0
            if ($0 ~ /^name = "/) { name = $0; sub(/^name = "/, "", name); sub(/".*/, "", name) }
            if ($0 ~ /^source = /) has_source = 1
        }
        END { flush() }' && did "$f"
done

# --- JSON ------------------------------------------------------------------
for spec in $JSON_VERSION_FILES; do
    f="${spec%%:*}"
    count="${spec##*:}"
    edit_file "$f" -v v="$new" -v max="$count" '
        done_ < max && /^[ \t]*"version": "[^"]*"/ {
            sub(/"version": "[^"]*"/, "\"version\": \"" v "\"")
            done_++
        }
        { print }' && did "$f"
done

# --- Android ---------------------------------------------------------------
sed_file "$ANDROID_GRADLE" "s/^( *versionName = \")[^\"]*(\")\$/\1$new\2/" && did "$ANDROID_GRADLE: versionName"
bump_build_number "$ANDROID_GRADLE" 'versionCode = '
# --- Apple: plain numbers --------------------------------------------------
sed_file "$IOS_PROJECT" "s/^( *MARKETING_VERSION: \")[^\"]*(\")\$/\1$new_plain\2/" && did "$IOS_PROJECT: MARKETING_VERSION"
bump_build_number "$IOS_PROJECT" 'CURRENT_PROJECT_VERSION: '
# Faro Ally's iPhone project keeps the plain version, then a build number
# after it (0.8.0.1), which this leaves as it is.
sed_file "$ALLY_IOS_PROJECT" "s/^( *CFBundleShortVersionString: )[0-9.]+\$/\1$new_plain/" && did "$ALLY_IOS_PROJECT: CFBundleShortVersionString"
sed_file "$ALLY_IOS_PROJECT" "s/^( *CFBundleVersion: \")[0-9]+\\.[0-9]+\\.[0-9]+(\\.[0-9]+\")\$/\1$new_plain\2/" && did "$ALLY_IOS_PROJECT: CFBundleVersion"
# The generated Info.plist carries both on the line after their keys.
edit_file "$ALLY_IOS_PLIST" -v short="$new_plain" '
    /<key>CFBundleShortVersionString<\/key>/ { key = "short"; print; next }
    /<key>CFBundleVersion<\/key>/ { key = "build"; print; next }
    key == "short" && /<string>/ { $0 = "\t<string>" short "</string>"; key = "" }
    key == "build" && /<string>/ {
        s = $0; sub(/^[ \t]*<string>[0-9]+\.[0-9]+\.[0-9]+/, "", s)
        $0 = "\t<string>" short s; key = ""
    }
    { print }' && did "$ALLY_IOS_PLIST"

# --- Sentences, commands and comments --------------------------------------
# Whole versions only, so 0.8.0 never matches inside 0.8.0-beta.1 or 10.8.0.
replace_whole_version() { # file, old, new
    edit_file "$1" -v old="$2" -v new="$3" '
        # After a version with a pre-release part, a `-` ends it (Faro-0.8.0-beta.1-x64.msi);
        # after one without, a `-` starts one (0.8.0-beta.1 is not 0.8.0).
        function isver(c) { return (c ~ /[0-9A-Za-z_]/) || (c == "-" && index(old, "-") == 0) }
        {
            line = $0; out = ""
            while ((i = index(line, old)) > 0) {
                pre = (i > 1) ? substr(line, i - 1, 1) : substr(out, length(out), 1)
                post = substr(line, i + length(old), 1)
                post2 = substr(line, i + length(old) + 1, 1)
                ok = (pre !~ /[0-9.]/) && !isver(post) && !(post == "." && post2 ~ /[0-9]/)
                out = out substr(line, 1, i - 1) (ok ? new : old)
                line = substr(line, i + length(old))
            }
            print out line
        }'
}
for f in $PROSE_FILES; do
    [[ "$old" == "$new" ]] || { replace_whole_version "$f" "$old" "$new" && did "$f"; }
done
for f in $PLAIN_PROSE_FILES; do
    [[ "$old_plain" == "$new_plain" ]] || { replace_whole_version "$f" "$old_plain" "$new_plain" && did "$f: the plain version"; }
done

(( changed )) || echo "  nothing to change"

echo
release/check-versions.sh

# --- What is left for a person -----------------------------------------------
reminded=0
awk -v h="## $new " 'index($0, h) == 1 { found = 1 } END { exit !found }' CHANGELOG.md || {
    echo "reminder: CHANGELOG.md has no \"## $new\" entry yet. Write it (never rewrite an older one)." >&2
    reminded=1
}
awk -v h="**The version is now \`$new\`" 'index($0, h) == 1 { found = 1 } END { exit !found }' docs/STATUS.md || {
    echo "reminder: docs/STATUS.md doesn't say \"The version is now \`$new\`\" yet. Say what is true now." >&2
    reminded=1
}
(( reminded )) || echo "CHANGELOG.md and docs/STATUS.md already name $new."
echo "Look at \`git diff\` (a sentence that was history is wrong now), then commit."
