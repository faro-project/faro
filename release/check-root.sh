#!/bin/bash
# Check the root a release ships (release/update-root.json) for what a
# signature check doesn't catch: the shape the key ceremony gives it
# (docs/KEY-CEREMONY.md §3.5). The release workflow's `prepare` job runs it
# before anything is built; `layout` verifies its signatures with the rest
# of the chain.
#
#   release/check-root.sh release/update-root.json
#
# It refuses a root
# - whose root role needs fewer than 2 signatures, or lists fewer keys than
#   it needs, so one lost or leaked root key would be fatal;
# - whose targets or timestamp role has no key, or lists a root key (an
#   online key must never be a root key);
# - that names a key it doesn't list;
# - that expires within FARO_ROOT_MIN_DAYS days (default 60: renew it two
#   months ahead, docs/KEY-CEREMONY.md §6.2), so a package never ships a
#   root about to lapse.
set -euo pipefail

repo="$(cd "$(dirname "$0")/.." && pwd)"
no_faro_release=1
# shellcheck source=release/lib.sh
. "$repo/release/lib.sh"

file="${1:?usage: $0 ROOT}"
[[ -f "$file" ]] || die "no such file: $file"
[[ "$(jq -r .payload_type "$file")" == application/vnd.faro.root+json ]] || die "$file is not a root envelope"
root="$(jq -r .payload "$file" | b64url_decode)" || die "$file: cannot read its payload"
min_days="${FARO_ROOT_MIN_DAYS:-60}"

problems="$(jq -r --argjson now "$(( $(now_s) * 1000 ))" --argjson min_days "$min_days" '
    def role($r): .roles[$r] // {keyids: [], threshold: 0};
    [ (.version | if type == "number" and . >= 1 then empty else "the version is not a positive number" end),
      (role("root") | if .threshold < 2 then "the root role needs \(.threshold) signature(s): it must need at least 2" else empty end),
      (["root", "targets", "timestamp"][] as $r | role($r) |
        if .threshold < 1 then "the \($r) role needs no signature"
        elif (.keyids | unique | length) < .threshold then "the \($r) role lists \(.keyids | unique | length) key(s) but needs \(.threshold)"
        else empty end),
      (. as $root | ["root", "targets", "timestamp"][] as $r | role($r).keyids[] |
        select($root.keys[.] == null) | "the \($r) role names key \(.), which the root does not list"),
      (role("root").keyids as $rk | ["targets", "timestamp"][] as $r | role($r).keyids[] |
        select(. as $k | $rk | index($k)) | "the \($r) role uses root key \(.)"),
      (((.expires_ms - $now) / 86400000 | floor) as $d |
        if $d < $min_days then "it expires in \($d) days, less than \($min_days) (renew it first, docs/KEY-CEREMONY.md §6.2)" else empty end)
    ] | .[]' <<< "$root")"

v="$(jq -r .version <<< "$root")"
if [[ -n "$problems" ]]; then
    echo "error: $file (root $v) can't ship:" >&2
    while IFS= read -r p; do echo "  - $p" >&2; done <<< "$problems"
    exit 1
fi
echo "OK: $file is root $v, $(jq -r '"\(.roles.root.threshold) of \(.roles.root.keyids | length) root keys"' <<< "$root"), expiring in $(( ($(jq -r .expires_ms <<< "$root") / 1000 - $(now_s)) / 86400 )) days"
