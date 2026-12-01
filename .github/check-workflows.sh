#!/bin/bash
# Checks the GitHub Actions workflows (the `workflows` job in ci.yml):
#
# - actionlint: every workflow parses and its expressions and embedded
#   shell scripts are sound. A workflow GitHub can't parse runs nothing at
#   all, and nothing reports it on the pull request.
# - Every action is pinned to a full commit SHA, with the release it is in
#   as a comment (`uses: owner/repo@<40 hex> # v1.2.3`), so a moved tag or
#   branch upstream can't change what runs here (docs/DEVELOPMENT.md "CI
#   runners"). Local actions (`./…`) are exempt.
#
#   .github/check-workflows.sh
set -euo pipefail

cd "$(dirname "$0")/.."
status=0

if command -v actionlint > /dev/null; then
    # `xcode-27` is GitHub's label for its Xcode 27 image, which this
    # actionlint doesn't know yet.
    actionlint -ignore 'label "xcode-27" is unknown' || status=1
else
    echo "actionlint is not installed: skipping it" >&2
    [[ -z "${CI:-}" ]] || status=1
fi

while IFS= read -r hit; do
    file="${hit%%:*}"
    rest="${hit#*:}"
    line="${rest%%:*}"
    text="${rest#*:}"
    ref="$(sed -E 's/^[[:space:]]*(- )?uses:[[:space:]]*//; s/[[:space:]]+#.*$//; s/^["'\'']//; s/["'\'']$//' <<< "$text")"
    case "$ref" in
        ./*) continue ;;
    esac
    if ! [[ "$ref" =~ ^[A-Za-z0-9_.-]+/[A-Za-z0-9_./-]+@[0-9a-f]{40}$ ]]; then
        echo "$file:$line: $ref is not pinned to a commit SHA" >&2
        status=1
    elif ! [[ "$text" =~ \#[[:space:]]*[^[:space:]] ]]; then
        echo "$file:$line: $ref has no comment naming the release it is" >&2
        status=1
    fi
done < <(grep -nE '^[[:space:]]*(- )?uses:' .github/workflows/*.yml .github/workflows/*.yaml 2> /dev/null || true)

if (( status == 0 )); then
    echo "workflows: OK"
fi
exit "$status"
