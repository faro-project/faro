#!/bin/bash
# The record of the last targets.json the project published: its version
# and SHA-256. The signing jobs refuse to build on published metadata older
# than it (check_floor in release/lib.sh), so someone who can write to the
# publishing location only (faro-project/updates, or its deploy key) can't
# roll the listing back to an older, validly signed one, or wipe it so the
# next release starts again from version 1.
#
#   release/floor.sh get FILE        # the record into FILE (empty if none yet)
#   release/floor.sh record TARGETS  # record TARGETS, a targets.json just published
#   release/floor.sh reset           # forget the record (a new root of trust only,
#                                    # docs/KEY-CEREMONY.md §6.6)
#
# The record is floor.json on the branch FARO_FLOOR_BRANCH (release-floor)
# of this repository, which only its writers (and its workflows) can change:
# not the publishing location's. `record` never lowers it: a version below
# the recorded one, or the same version with other bytes, is refused. It
# only adds commits, never forces.
#
# Environment:
#   FARO_FLOOR_BRANCH   default release-floor
#   FARO_FLOOR_GIT_URL  the repository (default https://github.com/$GITHUB_REPOSITORY.git,
#                       GITHUB_REPOSITORY defaulting to faro-project/faro; tests
#                       use a local bare repository)
#   FARO_FLOOR_TOKEN    a GitHub token: read access for `get`, contents: write
#                       for `record` and `reset`
set -euo pipefail

repo="$(cd "$(dirname "$0")/.." && pwd)"
no_faro_release=1
# shellcheck source=release/lib.sh
. "$repo/release/lib.sh"

branch="${FARO_FLOOR_BRANCH:-release-floor}"
url="${FARO_FLOOR_GIT_URL:-https://github.com/${GITHUB_REPOSITORY:-faro-project/faro}.git}"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
export GIT_TERMINAL_PROMPT=0
export GIT_DIR="$work/repo.git"
git init -q --bare "$GIT_DIR"
# The token as an HTTP header for this one URL, set through the
# environment so it is never on a command line.
if [[ -n "${FARO_FLOOR_TOKEN:-}" ]]; then
    export GIT_CONFIG_COUNT=1
    export GIT_CONFIG_KEY_0="http.$url.extraHeader"
    GIT_CONFIG_VALUE_0="Authorization: Basic $(printf 'x-access-token:%s' "$FARO_FLOOR_TOKEN" | base64 | tr -d '\n')"
    export GIT_CONFIG_VALUE_0
fi

# The recorded floor.json into $1 (left empty when there is none). Fails if
# the repository can't be read: "no record" is never assumed.
fetch() {
    local out="$1" heads
    : > "$out"
    heads="$(git ls-remote --heads "$url" "refs/heads/$branch")" ||
        die "cannot read $url"
    [[ -n "$heads" ]] || return 0
    git fetch -q --depth 1 "$url" "+refs/heads/$branch:refs/heads/$branch"
    git cat-file -e "refs/heads/$branch:floor.json" 2> /dev/null ||
        die "$branch in $url has no floor.json"
    git cat-file blob "refs/heads/$branch:floor.json" > "$out"
    jq -e '(.targets_version | type == "number") and (.targets_sha256 | test("^[0-9a-f]{64}$"))' "$out" > /dev/null ||
        die "$branch in $url holds a floor.json this script didn't write"
}

# The version inside a targets envelope. Not verified here: `record` is
# given a targets.json the job has just verified and published.
targets_version() {
    jq -r .payload "$1" | b64url_decode | jq -er .version
}

record() {
    local targets="$1" v h old_v old_h tree parent=() commit
    [[ -f "$targets" ]] || die "no such file: $targets"
    v="$(targets_version "$targets")" || die "$targets is not a targets envelope"
    [[ "$v" =~ ^[0-9]+$ ]] || die "$targets: version $v"
    h="$(sha256_of "$targets")"
    fetch "$work/old.json"
    if [[ -s "$work/old.json" ]]; then
        old_v="$(jq -r .targets_version "$work/old.json")"
        old_h="$(jq -r .targets_sha256 "$work/old.json")"
        if (( v < old_v )); then
            die "targets.json v$v is older than the recorded v$old_v: refusing to lower the record"
        elif (( v == old_v )); then
            [[ "$h" == "$old_h" ]] ||
                die "targets.json v$v is not the v$old_v recorded (sha256 $h, recorded $old_h)"
            echo "targets.json v$v is already recorded"
            return 0
        fi
        parent=(-p "refs/heads/$branch")
    fi
    jq -n --argjson v "$v" --arg h "$h" '{targets_version: $v, targets_sha256: $h}' > "$work/floor.json"
    tree="$(printf '100644 blob %s\tfloor.json\n' "$(git hash-object -w "$work/floor.json")" | git mktree)"
    commit="$(GIT_AUTHOR_NAME="Faro release" GIT_AUTHOR_EMAIL="release@faro-project.org" \
        GIT_COMMITTER_NAME="Faro release" GIT_COMMITTER_EMAIL="release@faro-project.org" \
        git commit-tree "$tree" "${parent[@]+"${parent[@]}"}" -m "Published targets.json v$v")"
    # No force: if the record moved in between, this fails and the run can
    # be retried on top of it.
    git push -q "$url" "$commit:refs/heads/$branch"
    echo "recorded targets.json v$v (sha256 $h) on $branch"
}

reset() {
    if [[ -z "$(git ls-remote --heads "$url" "refs/heads/$branch")" ]]; then
        echo "nothing recorded on $branch"
        return 0
    fi
    git push -q "$url" ":refs/heads/$branch"
    echo "deleted $branch: the next release starts a new record"
}

case "${1:-}" in
    get) [[ $# -eq 2 ]] || die "usage: $0 get FILE"; fetch "$2" ;;
    record) [[ $# -eq 2 ]] || die "usage: $0 record TARGETS"; record "$2" ;;
    reset) [[ $# -eq 1 ]] || die "usage: $0 reset"; reset ;;
    *) sed -n '2,/^set -euo/p' "$0" | sed '$d; s/^# \{0,1\}//'; exit 2 ;;
esac
