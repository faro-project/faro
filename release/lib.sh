# Shared helpers for the release scripts. Sourced, not run.
# shellcheck shell=bash
# ROOT_ARGS and PUBLISHED_ARGS are read by the scripts that source this.
# shellcheck disable=SC2034

# A script that never runs faro-release (release/floor.sh) sets
# no_faro_release=1 before sourcing this.
: "${FARO_RELEASE:=$repo/target/release/examples/faro-release}"
[[ -n "${no_faro_release:-}" || -x "$FARO_RELEASE" ]] || {
    echo "no faro-release at $FARO_RELEASE: run" >&2
    echo "  cargo build --release --locked -p faro-update --example faro-release" >&2
    exit 1
}

die() {
    echo "error: $*" >&2
    exit 1
}

is_semver() {
    [[ "$1" =~ ^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(-[0-9A-Za-z.-]+)?(\+[0-9A-Za-z.-]+)?$ ]]
}

# A pre-release has a `-` part before any `+` build part: 0.1.0-beta.1.
is_prerelease() {
    [[ "${1%%+*}" == *-* ]]
}

now_s() {
    date -u +%s
}

# Unix milliseconds, $1 hours from now.
expires_ms() {
    echo $(( ($(now_s) + $1 * 3600) * 1000 ))
}

# Decode base64url without padding (as envelopes carry their payload).
b64url_decode() {
    local s
    s="$(tr '_-' '/+')"
    while (( ${#s} % 4 )); do s="$s="; done
    printf '%s' "$s" | base64 -d 2>/dev/null || printf '%s' "$s" | base64 -D
}

# The version inside a root envelope, read without verifying it: it only
# picks which later roots to apply, and faro-release verifies them all.
root_version() {
    jq -r .payload "$1" | b64url_decode | jq -er .version
}

# The root of trust lives in a directory DIR laid out like release/
# (docs/KEY-CEREMONY.md, "Shipping root 1"):
#   DIR/update-root.json   the newest root: new packages and images ship it
#   DIR/roots/<n>.json     root n, for every root from the first one that
#                          packages shipped (root 1, or the first root of a
#                          new root of trust, KEY-CEREMONY.md §6.6) to the
#                          newest. Those after root 1 are published as
#                          roots/<n>.json.
#
# root_args DIR sets ROOT_ARGS to --root and a --root-update for each later
# root, in order and without gaps. The chain starts at the lowest-numbered
# root in DIR/roots, as on a client that shipped with it; that is what lets
# a release carry the published entries forward after the targets or
# timestamp key was replaced. With no DIR/roots, it starts at
# update-root.json.
root_args() {
    local dir="$1" v n f m start="" first
    [[ -f "$dir/update-root.json" ]] ||
        die "no root of trust at $dir/update-root.json (docs/KEY-CEREMONY.md, \"Shipping root 1\")"
    v="$(root_version "$dir/update-root.json")" || die "cannot read the version of $dir/update-root.json"
    for f in "$dir"/roots/*.json; do
        [[ -e "$f" ]] || continue
        m="$(basename "$f" .json)"
        [[ "$m" =~ ^[1-9][0-9]*$ ]] || die "$f: a root is named after its version: roots/<n>.json"
        [[ "$(root_version "$f")" == "$m" ]] || die "$f is not root $m"
        if [[ -z "$start" ]] || (( m < start )); then start="$m"; fi
    done
    if [[ -n "$start" ]]; then
        first="$dir/roots/$start.json"
        n=$((start + 1))
    else
        first="$dir/update-root.json"
        n=$((v + 1))
    fi
    ROOT_ARGS=(--root "$first")
    local newest="$first"
    while [[ -f "$dir/roots/$n.json" ]]; do
        ROOT_ARGS+=(--root-update "$dir/roots/$n.json")
        newest="$dir/roots/$n.json"
        n=$((n + 1))
    done
    for f in "$dir"/roots/*.json; do
        [[ -e "$f" ]] || continue
        m="$(basename "$f" .json)"
        (( m < n )) || die "$f: the roots in $dir/roots must follow each other without gaps, up to the newest"
    done
    (( n - 1 >= v )) ||
        die "$dir/update-root.json is root $v, but $dir/roots stops at $((n - 1)). After a new root of trust, $dir/roots holds the new root alone (docs/KEY-CEREMONY.md §6.6)."
    cmp -s "$newest" "$dir/update-root.json" ||
        die "$dir/update-root.json is not the newest root ($newest is)"
}

# Every root from 2 on into DIR/roots (root 1 ships with every client and
# is never published).
copy_roots() {
    local from="$1" to="$2" f
    for f in "$from"/roots/*.json; do
        [[ -e "$f" && "$(basename "$f")" != 1.json ]] || continue
        mkdir -p "$to/roots"
        cp "$f" "$to/roots/"
    done
}

# PUBLISHED_ARGS: --published-timestamp/--published-targets for the
# documents in DIR, or nothing for the first release.
published_args() {
    local dir="$1"
    PUBLISHED_ARGS=()
    if [[ -f "$dir/timestamp.json" && -f "$dir/targets.json" ]]; then
        PUBLISHED_ARGS=(--published-timestamp "$dir/timestamp.json"
            --published-targets "$dir/targets.json")
    elif [[ -f "$dir/timestamp.json" || -f "$dir/targets.json" ]]; then
        die "$dir has only one of timestamp.json and targets.json"
    else
        echo "(nothing published yet: this is the first release)"
    fi
}

sha256_of() {
    if command -v sha256sum > /dev/null; then
        sha256sum "$1" | awk '{print $1}'
    else
        shasum -a 256 "$1" | awk '{print $1}'
    fi
}

# check_floor FLOOR DIR: refuse to build on the metadata published in DIR
# if it is older than the last targets.json the project published, as
# recorded in FLOOR (release/floor.sh get; empty when nothing is recorded
# yet). The record lives in this repository, not at the publishing
# location, so someone who can write only there can neither roll the
# listing back to an older, validly signed one nor wipe it and have the
# next release start again from version 1. Call it after root_args and
# published_args.
check_floor() {
    local floor="$1" dir="$2" want_v want_h got_v got_h
    if [[ ! -s "$floor" ]]; then
        echo "(no published targets.json recorded yet: nothing to check against)"
        return 0
    fi
    want_v="$(jq -r .targets_version "$floor")"
    want_h="$(jq -r .targets_sha256 "$floor")"
    [[ "$want_v" =~ ^[0-9]+$ && "$want_h" =~ ^[0-9a-f]{64}$ ]] || die "$floor is not a record written by release/floor.sh"
    [[ -f "$dir/timestamp.json" && -f "$dir/targets.json" ]] ||
        die "nothing is published, but targets.json v$want_v was (release/floor.sh): the publishing location was wiped or replaced. Restore it from its history (docs/DEVELOPMENT.md, \"If the timestamp job fails\")."
    got_v="$("$FARO_RELEASE" inspect "${ROOT_ARGS[@]}" "${PUBLISHED_ARGS[@]}" | jq -er .targets.version)" ||
        die "cannot verify the published metadata in $dir"
    got_h="$(sha256_of "$dir/targets.json")"
    if (( got_v < want_v )); then
        die "the published targets.json is v$got_v, but v$want_v was published (release/floor.sh): the publishing location was rolled back. Restore it from its history (docs/DEVELOPMENT.md, \"If the timestamp job fails\")."
    elif (( got_v == want_v )) && [[ "$got_h" != "$want_h" ]]; then
        die "the published targets.json v$got_v is not the v$want_v that was published (sha256 $got_h, recorded $want_h): the publishing location was changed"
    fi
    echo "published targets.json v$got_v, at or above the recorded v$want_v"
}

# Sign a timestamp for the targets envelope $1 with key $2 into $3. The
# version is the Unix time in seconds, so it goes up with every signing
# without needing the previous one; `verify` with the published documents
# catches a clock that went backwards.
sign_timestamp() {
    "$FARO_RELEASE" sign-timestamp --targets "$1" --version "$(now_s)" \
        --expires-ms "$(expires_ms "${FARO_TIMESTAMP_EXPIRY_HOURS:-24}")" \
        --key "$2" --out "$3"
}
