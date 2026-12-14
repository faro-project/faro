#!/bin/bash
# Test of release/set-version.sh and release/check-versions.sh. It copies the
# tracked files to a temporary directory and never changes this checkout. CI
# runs it (the `release-scripts` job).
#
#   release/test-set-version.sh
#
# It checks that:
# - a bad version is refused and changes nothing;
# - a made-up version is set in every place, so check-versions.sh passes;
# - the old version is left only where release/version-lib.sh allows it
#   (CHANGELOG.md and docs/STATUS.md: history), so a new place that names the
#   version and that nobody added to the scripts fails here;
# - a second run changes nothing;
# - going back changes nothing but the two build numbers;
# - check-versions.sh fails for each place that is wrong by itself.
set -euo pipefail

repo="$(cd "$(dirname "$0")/.." && pwd)"
cd "$repo"
# shellcheck source=release/version-lib.sh
. release/version-lib.sh

t="$(mktemp -d)"
trap 'rm -rf "$t"' EXIT
fail() {
    echo "FAIL: $*" >&2
    exit 1
}
step() { echo; echo "### $*"; }

old="$(workspace_version)"
new="9.8.7-beta.3"
[[ "$old" != "$new" ]] || fail "the made-up version is the real one"

# A copy of the tracked files (as they are in the working tree), in a git
# repository of its own.
mkdir "$t/copy"
git ls-files -z --cached --others --exclude-standard | tar --null -T - -cf - | (cd "$t/copy" && tar -xf -)
cd "$t/copy"
git init -q
git config user.email test@example.invalid
git config user.name test
git add -A
git commit -q -m original
git tag original

# Cargo can check the lock files, if it can resolve offline here.
cargo_ok=0
if command -v cargo > /dev/null &&
    cargo metadata --locked --offline --format-version 1 > /dev/null 2>&1 &&
    cargo metadata --locked --offline --format-version 1 --manifest-path apps/ally/src-tauri/Cargo.toml > /dev/null 2>&1; then
    cargo_ok=1
fi

step "bad versions are refused"
for bad in "" 1.2 v1.2.3 01.2.3 1.2.3+build 1.2.3-beta..1 "1.2.3 4" -x; do
    if release/set-version.sh "$bad" > "$t/out.txt" 2>&1; then
        cat "$t/out.txt"
        fail "accepted \"$bad\""
    fi
done
git diff --quiet || fail "a refused version changed files"
if release/set-version.sh 1.2.3 4.5.6 > /dev/null 2>&1; then fail "accepted two arguments"; fi

step "set $new"
release/set-version.sh "$new"
[[ "$(workspace_version)" == "$new" ]] || fail "the workspace version isn't $new"
release/check-versions.sh
git diff --stat | tail -n 1

step "the old version stays only in history"
allowed_re="^($(echo "$ALLOWED_OLD_VERSION_FILES" | sed 's/[. ]/\\&/g; s/\\ /|/g'))\$"
left="$(git grep -I -l -F "$old" | grep -vE "$allowed_re" || true)"
if [[ -n "$left" ]]; then
    echo "$left" >&2
    fail "$old is still in the files above: set-version.sh must set them, or version-lib.sh must allow them"
fi
# The plain version in the Apple files.
plain_old="$(plain_version "$old")"
for f in "$IOS_PROJECT" "$ALLY_IOS_PROJECT" "$ALLY_IOS_PLIST"; do
    if has_version "$f" "$plain_old"; then fail "$f still names $plain_old"; fi
done
# CHANGELOG.md and docs/STATUS.md were not touched.
git diff --quiet -- CHANGELOG.md docs/STATUS.md || fail "set-version.sh edited CHANGELOG.md or docs/STATUS.md"
if (( cargo_ok )); then
    cargo metadata --locked --offline --format-version 1 > /dev/null || fail "Cargo.lock needs an update after set-version.sh"
    cargo metadata --locked --offline --format-version 1 --manifest-path apps/ally/src-tauri/Cargo.toml > /dev/null ||
        fail "apps/ally/src-tauri/Cargo.lock needs an update after set-version.sh"
else
    echo "(cargo can't resolve offline here: the lock files are not checked with it)"
fi

step "a second run changes nothing"
git add -A
git commit -q -m new
release/set-version.sh "$new" > /dev/null
git diff --quiet || fail "a second run changed files: $(git diff --stat | tail -n 1)"

step "going back changes only the build numbers"
release/set-version.sh "$old" > /dev/null
changed="$(git diff --name-only original | sort | tr '\n' ' ')"
want_files="$(printf '%s\n' "$ANDROID_GRADLE" "$IOS_PROJECT" | sort | tr '\n' ' ')"
[[ "$changed" == "$want_files" ]] || fail "after going back, these differ from the original: $changed"
[[ "$(git diff original | grep -cE '^[-+] ')" == 4 ]] || fail "after going back, more than the two build numbers differ"

step "a version without a pre-release part"
release/set-version.sh 10.0.0 > /dev/null
release/check-versions.sh
grep -q 'MARKETING_VERSION: "10.0.0"' "$IOS_PROJECT" || fail "MARKETING_VERSION isn't 10.0.0"
release/set-version.sh 10.0.1 > /dev/null
release/check-versions.sh
git reset -q --hard original
release/set-version.sh "$new" > /dev/null

step "check-versions.sh fails for each place that is wrong"
git add -A
git commit -q -m again
mutate() { # file, then a sed expression that breaks it
    local f="$1"
    shift
    sed -E "$@" "$f" > "$t/mutated"
    broke "$f"
}
# Break the first line that names the new version.
mutate_first() {
    local f="$1"
    grep -qF "$new" "$f" || return 0 # a crate that inherits the workspace version
    awk -v v="$new" '!done_ && index($0, v) { i = index($0, v); $0 = substr($0, 1, i - 1) "9.9.9-x.1" substr($0, i + length(v)); done_ = 1 } { print }' "$f" > "$t/mutated"
    broke "$f"
}
broke() {
    local f="$1"
    cmp -s "$t/mutated" "$f" && fail "the mutation of $f changed nothing"
    cat "$t/mutated" > "$f"
    if release/check-versions.sh > "$t/out.txt" 2>&1; then
        cat "$t/out.txt"
        fail "check-versions.sh passed with a wrong version in $f"
    fi
    grep -q "$f" "$t/out.txt" || { cat "$t/out.txt"; fail "check-versions.sh didn't name $f"; }
    git checkout -q -- "$f"
}
for f in $(cargo_manifests) $CARGO_LOCKS apps/ally/package.json apps/ally/package-lock.json \
    apps/ally/src-tauri/tauri.conf.json "$ANDROID_GRADLE"; do
    mutate_first "$f"
done
# A sentence only has to name the version somewhere, so break every mention.
vre="$(re_escape "$new")"
for f in $PROSE_FILES; do
    mutate "$f" "s/$vre/9.9.9-x.1/g"
done
mutate "$IOS_PROJECT" 's/^( *MARKETING_VERSION: ")[^"]*"/\19.9.9"/'
mutate "$ALLY_IOS_PROJECT" 's/^( *CFBundleShortVersionString: ).*/\19.9.9/'
mutate "$ALLY_IOS_PLIST" 's/<string>9\.8\.7<\/string>/<string>9.9.9<\/string>/'
mutate docs/BETA.md 's/`9\.8\.7`/`9.9.9`/g'

echo
echo "release/set-version.sh: ok"
