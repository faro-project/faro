#!/bin/bash
# End-to-end test of the release scripts with throwaway keys, fake
# artifacts and a local git repository standing in for the publishing
# location. Needs no secret and touches nothing outside a temporary
# directory. CI runs it (the `release-scripts` job).
#
#   cargo build --release --locked -p faro-update --example faro-release
#   release/test-release.sh
set -euo pipefail

repo="$(cd "$(dirname "$0")/.." && pwd)"
here="$repo/release"
# shellcheck source=release/lib.sh
. "$here/lib.sh"

t="$(mktemp -d)"
trap 'rm -rf "$t"' EXIT
export FARO_UPDATES_GIT_URL="$t/updates.git"
git init -q --bare "$FARO_UPDATES_GIT_URL"
# Stands in for this repository, which holds the record of what was
# published (release/floor.sh).
export FARO_FLOOR_GIT_URL="$t/faro.git"
git init -q --bare "$FARO_FLOOR_GIT_URL"
unset GITHUB_OUTPUT

step() { echo; echo "### $*"; }
fails() { # the command must fail
    if "$@" > "$t/out.txt" 2>&1; then
        cat "$t/out.txt"
        die "expected this to fail: $*"
    fi
}
published() { # a file at the publishing location
    git --git-dir="$FARO_UPDATES_GIT_URL" cat-file blob "main:$1"
}
targets_payload() {
    published targets.json | jq -r .payload | b64url_decode
}
listed() { # a target name, in the published targets.json
    targets_payload | jq -e --arg n "$1" '.targets[$n]' > /dev/null || die "$1 is not listed"
}
# The timestamp version is the time in seconds; sign at most once a second.
tick() { sleep 1; }

"$here/throwaway-keys.sh" "$t/keys"
keys=(--targets-key "$t/keys/targets.key.json" --timestamp-key "$t/keys/timestamp.key.json")
mkdir -p "$t/dist"
printf 'pkg one' > "$t/dist/Faro-0.1.0-beta.1.pkg"
printf 'msi one' > "$t/dist/Faro-0.1.0-beta.1-x64.msi"
# A Linux package in its signed envelope, as installers/linux/
# build-packages.sh makes it: the mark, the format's letter, 64 bytes of
# signature (which the service checks, not these scripts), the package.
envelope() { printf 'FAROPKG1%s' "$1"; head -c 64 /dev/zero | tr '\0' s; printf '%s' "$2"; }
envelope d 'deb one' > "$t/dist/Faro-0.1.0-beta.1-x86_64.deb.signed"
envelope r 'rpm one' > "$t/dist/Faro-0.1.0-beta.1-x86_64.rpm.signed"
envelope p 'pacman one' > "$t/dist/Faro-0.1.0-beta.1-x86_64.pkg.tar.zst.signed"
printf 'server one' > "$t/dist/faro-server-0.1.0-beta.1-linux-aarch64"
b3hex() { "$FARO_RELEASE" describe-target --file "$1" | jq -r .blake3 | sed 's/^b3://'; }
# A model and a domain list: only the fields the scripts read.
mkdir -p "$t/dist/model" "$t/dist/blocklist"
printf 'weights one' > "$t/dist/model/test.onnx"
jq -n --arg b "$(b3hex "$t/dist/model/test.onnx")" \
    '{name: "test", version: "1.0.0+int8", file: "test.onnx", blake3: $b}' > "$t/dist/model/manifest.json"
printf 'list one' > "$t/dist/blocklist/domains.bin"
jq -n --arg b "$(b3hex "$t/dist/blocklist/domains.bin")" \
    '{version: "1.0.0", bundle: {file: "domains.bin", blake3: $b}, unapproved_included: false}' \
    > "$t/dist/blocklist/domains.manifest.json"
data=(--data "model=$t/dist/model/manifest.json"
      --data "blocklist:0.1.0=$t/dist/blocklist/domains.manifest.json")

step "first release: nothing published yet"
"$here/publish-layout.sh" pull "$t/pub1"
[[ -z "$(ls -A "$t/pub1")" ]] || die "pull of an empty repository wrote files"
"$here/build-layout.sh" --version 0.1.0-beta.1 \
    --artifact "client:macos:any:13=$t/dist/Faro-0.1.0-beta.1.pkg" \
    --artifact "client:windows:x86_64:10.0.19045=$t/dist/Faro-0.1.0-beta.1-x64.msi" \
    --artifact "client:linux-deb:x86_64=$t/dist/Faro-0.1.0-beta.1-x86_64.deb.signed" \
    --artifact "client:linux-rpm:x86_64=$t/dist/Faro-0.1.0-beta.1-x86_64.rpm.signed" \
    --artifact "client:linux-pacman:x86_64=$t/dist/Faro-0.1.0-beta.1-x86_64.pkg.tar.zst.signed" \
    --artifact "server:linux:aarch64=$t/dist/faro-server-0.1.0-beta.1-linux-aarch64" \
    "${data[@]}" \
    --roots "$t/keys" --published "$t/pub1" "${keys[@]}" --out "$t/layout1"
[[ ! -e "$t/layout1/roots" ]] || die "root 1 must not be published"
"$here/publish-layout.sh" push "$t/layout1" "Faro 0.1.0-beta.1"
first_release="$(git --git-dir="$FARO_UPDATES_GIT_URL" rev-parse main)"
listed client/macos/Faro-0.1.0-beta.1.pkg
listed client/windows/Faro-0.1.0-beta.1-x64.msi
listed server/linux/faro-server-0.1.0-beta.1-linux-aarch64
targets_payload |
    jq -e '.targets["client/windows/Faro-0.1.0-beta.1-x64.msi"].custom
            | .kind == "client" and .platform == "windows" and .arch == "x86_64"
              and .version == "0.1.0-beta.1" and .min_os == "10.0.19045"' \
        > /dev/null || die "wrong Windows client entry"
[[ "$(published targets/client/windows/Faro-0.1.0-beta.1-x64.msi)" == "msi one" ]] || die "the MSI is not published"
for format in linux-deb:deb linux-rpm:rpm linux-pacman:pkg.tar.zst; do
    platform="${format%%:*}"
    name="client/$platform/Faro-0.1.0-beta.1-x86_64.${format#*:}.signed"
    listed "$name"
    targets_payload |
        jq -e --arg n "$name" --arg p "$platform" '.targets[$n].custom
                | .kind == "client" and .platform == $p and .arch == "x86_64"
                  and .version == "0.1.0-beta.1" and .channels == ["beta"] and (has("min_os") | not)' \
            > /dev/null || die "wrong $platform client entry"
    cmp -s <(published "targets/$name") "$t/dist/${name##*/}" || die "the $platform package is not published as it is"
done
listed model/any/test-1.0.0_int8-beta.data
listed blocklist/any/domains-1.0.0-beta.data
targets_payload |
    jq -e '.targets["model/any/test-1.0.0_int8-beta.data"].custom
            | .kind == "model" and .platform == "any" and .arch == "any"
              and .version == "1.0.0+int8" and .channels == ["beta"] and (has("min_client") | not)' \
        > /dev/null || die "wrong model entry"
targets_payload |
    jq -e '.targets["blocklist/any/domains-1.0.0-beta.data"].custom
            | .kind == "blocklist" and .version == "1.0.0" and .min_client == "0.1.0"' \
        > /dev/null || die "wrong blocklist entry"
[[ "$(published targets/model/any/test-1.0.0_int8-beta.data | head -c 8)" == FARODATA ]] ||
    die "the model is not a data bundle"
[[ "$(published targets/client/macos/Faro-0.1.0-beta.1.pkg)" == "pkg one" ]] || die "artifact not published"
[[ "$(published CNAME)" == updates.faro-project.org ]] || die "no CNAME"

step "a client package of the wrong kind, arch or version is refused"
printf 'msi' > "$t/dist/Faro-0.0.9-x64.msi"
printf '!<arch>\n' > "$t/dist/faro_0.1.0~beta.1-1_amd64.deb"
envelope x 'what' > "$t/dist/Faro-0.1.0-beta.1-x86_64.what.signed"
for bad in "client:windows:x86_64:10.0.19045=$t/dist/Faro-0.0.9-x64.msi" \
           "client:windows:aarch64=$t/dist/Faro-0.1.0-beta.1-x64.msi" \
           "client:windows:x86_64=$t/dist/Faro-0.1.0-beta.1.pkg" \
           "client:macos:any:13=$t/dist/Faro-0.1.0-beta.1-x64.msi" \
           "client:linux-deb:x86_64=$t/dist/faro_0.1.0~beta.1-1_amd64.deb" \
           "client:linux-deb:x86_64=$t/dist/Faro-0.1.0-beta.1-x86_64.rpm.signed" \
           "client:linux-rpm:x86_64=$t/dist/Faro-0.1.0-beta.1-x86_64.pkg.tar.zst.signed" \
           "client:linux-pacman:x86_64=$t/dist/Faro-0.1.0-beta.1-x86_64.deb.signed" \
           "client:linux-pacman:x86_64=$t/dist/Faro-0.1.0-beta.1-x86_64.what.signed"; do
    fails "$here/build-layout.sh" --version 0.1.0-beta.1 --artifact "$bad" \
        --roots "$t/keys" --published "$t/pub1" "${keys[@]}" --out "$t/bad-layout"
    rm -rf "$t/bad-layout"
done

step "publishing the same layout again changes nothing"
"$here/publish-layout.sh" push "$t/layout1" "again" > "$t/out.txt"
grep -q "nothing to publish" "$t/out.txt" || die "a second push changed something"

step "re-signing the timestamp (no targets key)"
tick
"$here/publish-layout.sh" pull "$t/pub2"
"$here/resign-timestamp.sh" --roots "$t/keys" --published "$t/pub2" \
    --timestamp-key "$t/keys/timestamp.key.json" --out "$t/ts2"
[[ -f "$t/ts2/timestamp.json" && ! -e "$t/ts2/targets.json" ]] || die "expected a timestamp only"
"$here/publish-layout.sh" push "$t/ts2" "Re-sign the timestamp"
cmp -s <(published timestamp.json) "$t/ts2/timestamp.json" || die "timestamp not published"

step "renewing targets.json only when it is about to expire"
tick
"$here/publish-layout.sh" pull "$t/pub3"
"$here/resign-timestamp.sh" --roots "$t/keys" --published "$t/pub3" \
    --renew-targets "$t/keys/targets.key.json" --timestamp-key "$t/keys/timestamp.key.json" \
    --out "$t/ts3-early"
[[ -z "$(ls -A "$t/ts3-early")" ]] || die "renewed targets.json with 41 days left"
FARO_TARGETS_RENEW_DAYS=60 "$here/resign-timestamp.sh" --roots "$t/keys" --published "$t/pub3" \
    --renew-targets "$t/keys/targets.key.json" --timestamp-key "$t/keys/timestamp.key.json" \
    --out "$t/ts3"
[[ -f "$t/ts3/targets.json" && -f "$t/ts3/timestamp.json" ]] || die "targets.json was not renewed"
"$here/publish-layout.sh" push "$t/ts3" "Renew targets.json"
[[ "$(targets_payload | jq .version)" == 2 ]] || die "renewed targets.json is not version 2"
listed client/macos/Faro-0.1.0-beta.1.pkg

step "a renewed root: kept as roots/1.json and roots/2.json, update-root.json is root 2"
mkdir -p "$t/keys/roots"
cp "$t/keys/update-root.json" "$t/keys/roots/1.json"
jq -r .payload "$t/keys/update-root.json" | b64url_decode |
    jq --argjson e "$(expires_ms $((60 * 24)))" '.version = 2 | .expires_ms = $e' > "$t/root2.json"
"$FARO_RELEASE" sign-root --metadata "$t/root2.json" --key "$t/keys/root.key.json" \
    --out "$t/keys/roots/2.json" > /dev/null
# Not yet copied to update-root.json: refused.
if (root_args "$t/keys") > /dev/null 2>&1; then die "a stale update-root.json was accepted"; fi
cp "$t/keys/roots/2.json" "$t/keys/update-root.json"

step "second release: the first stays listed"
tick
printf 'pkg two' > "$t/dist/Faro-0.1.0.pkg"
"$here/publish-layout.sh" pull "$t/pub4"
"$here/build-layout.sh" --version 0.1.0 \
    --artifact "client:macos:any:13=$t/dist/Faro-0.1.0.pkg" "${data[@]}" \
    --roots "$t/keys" --published "$t/pub4" "${keys[@]}" --out "$t/layout4"
"$here/publish-layout.sh" push "$t/layout4" "Faro 0.1.0"
listed client/macos/Faro-0.1.0-beta.1.pkg
listed client/macos/Faro-0.1.0.pkg
# The same model, now for stable too: a second entry, the same bytes.
listed model/any/test-1.0.0_int8-beta.data
listed model/any/test-1.0.0_int8-stable.data
cmp -s <(published targets/model/any/test-1.0.0_int8-beta.data) \
    <(published targets/model/any/test-1.0.0_int8-stable.data) || die "the bundle is not reproducible"
cmp -s <(published roots/2.json) "$t/keys/roots/2.json" || die "root 2 not published"
targets_payload |
    jq -e '.targets["client/macos/Faro-0.1.0.pkg"].custom.channels == ["stable", "beta"]
        and .targets["client/macos/Faro-0.1.0-beta.1.pkg"].custom.channels == ["beta"]
        and .targets["client/macos/Faro-0.1.0.pkg"].custom.min_os == "13"
        and .version == 3' > /dev/null ||
    die "wrong channels, min_os or version"

step "the chain starts at the lowest root in roots/, or at update-root.json without one"
mkdir -p "$t/ship2/roots"
cp "$t/keys/roots/2.json" "$t/ship2/update-root.json"
root_args "$t/ship2"
[[ "${ROOT_ARGS[*]}" == "--root $t/ship2/update-root.json" ]] || die "root 2 applied on top of itself"
cp "$t/keys/roots/2.json" "$t/ship2/roots/2.json"
root_args "$t/ship2"
[[ "${ROOT_ARGS[*]}" == "--root $t/ship2/roots/2.json" ]] || die "the chain doesn't start at roots/2.json"
"$FARO_RELEASE" verify "${ROOT_ARGS[@]}" --timestamp "$t/layout4/timestamp.json" \
    --targets "$t/layout4/targets.json" > /dev/null
mv "$t/ship2/roots/2.json" "$t/ship2/roots/4.json"
if (root_args "$t/ship2") > /dev/null 2>&1; then die "roots/4.json holding root 2 was accepted"; fi
rm "$t/ship2/roots/4.json"
cp "$t/keys/roots/1.json" "$t/ship2/roots/1.json"
if (root_args "$t/ship2") > /dev/null 2>&1; then die "roots/ stopping below update-root.json was accepted"; fi

step "replacing the targets and timestamp keys carries the entries forward"
tick
for role in targets timestamp; do
    "$FARO_RELEASE" keygen --out "$t/keys/$role-2.key.json" > "$t/$role-2.pub"
done
jq -r .payload "$t/keys/update-root.json" | b64url_decode |
    jq --arg ti "$(cut -d' ' -f1 "$t/targets-2.pub")" --arg tp "$(cut -d' ' -f2 "$t/targets-2.pub")" \
       --arg si "$(cut -d' ' -f1 "$t/timestamp-2.pub")" --arg sp "$(cut -d' ' -f2 "$t/timestamp-2.pub")" \
       '(.roles.targets.keyids[0]) as $ot | (.roles.timestamp.keyids[0]) as $os
        | .version = 3 | del(.keys[$ot], .keys[$os]) | .keys[$ti] = $tp | .keys[$si] = $sp
        | .roles.targets.keyids = [$ti] | .roles.timestamp.keyids = [$si]' > "$t/root3.json"
"$FARO_RELEASE" sign-root --metadata "$t/root3.json" --key "$t/keys/root.key.json" \
    --out "$t/keys/roots/3.json" > /dev/null
cp "$t/keys/roots/3.json" "$t/keys/update-root.json"
"$here/publish-layout.sh" pull "$t/pub-rot"
# The timestamp alone can't be re-signed: targets.json carries the old key.
fails "$here/resign-timestamp.sh" --roots "$t/keys" --published "$t/pub-rot" \
    --timestamp-key "$t/keys/timestamp-2.key.json" --out "$t/rot-ts"
grep -q -- "--renew-targets" "$t/out.txt" || { cat "$t/out.txt"; die "no hint"; }
# Renewing works even with plenty of days left (forced here; the workflow
# forces it when the targets key changed).
FARO_TARGETS_RENEW_DAYS=1000 "$here/resign-timestamp.sh" --roots "$t/keys" --published "$t/pub-rot" \
    --renew-targets "$t/keys/targets-2.key.json" --timestamp-key "$t/keys/timestamp-2.key.json" \
    --out "$t/rot" > /dev/null
[[ -f "$t/rot/targets.json" ]] || die "targets.json not renewed with the new key"
printf 'pkg three' > "$t/dist/Faro-0.1.1.pkg"
"$here/build-layout.sh" --version 0.1.1 \
    --artifact "client:macos:any:13=$t/dist/Faro-0.1.1.pkg" \
    --roots "$t/keys" --published "$t/pub-rot" \
    --targets-key "$t/keys/targets-2.key.json" --timestamp-key "$t/keys/timestamp-2.key.json" \
    --out "$t/layout-rot"
"$here/publish-layout.sh" push "$t/layout-rot" "Faro 0.1.1, new online keys"
listed client/macos/Faro-0.1.0-beta.1.pkg
listed client/macos/Faro-0.1.1.pkg
cmp -s <(published roots/3.json) "$t/keys/roots/3.json" || die "root 3 not published"
if git --git-dir="$FARO_UPDATES_GIT_URL" cat-file -e main:roots/1.json 2>/dev/null; then
    die "root 1 was published"
fi
keys=(--targets-key "$t/keys/targets-2.key.json" --timestamp-key "$t/keys/timestamp-2.key.json")

step "a published artifact name never gets new bytes"
tick
printf 'pkg two, changed' > "$t/dist/Faro-0.1.0.pkg"
"$here/publish-layout.sh" pull "$t/pub5"
fails "$here/build-layout.sh" --version 0.1.0 \
    --artifact "client:macos:any:13=$t/dist/Faro-0.1.0.pkg" \
    --roots "$t/keys" --published "$t/pub5" "${keys[@]}" --out "$t/layout5"
grep -q "never reused" "$t/out.txt" || { cat "$t/out.txt"; die "wrong error"; }
mkdir -p "$t/evil/targets/client/macos"
cp "$t/layout4/timestamp.json" "$t/evil/"
printf 'other bytes' > "$t/evil/targets/client/macos/Faro-0.1.0.pkg"
fails "$here/publish-layout.sh" push "$t/evil" "replace an artifact"
grep -q "never replaced" "$t/out.txt" || { cat "$t/out.txt"; die "wrong error"; }

step "models and blocklists are checked before anything is signed"
printf 'weights changed' > "$t/dist/model/test.onnx"
fails "$here/build-layout.sh" --version 0.1.2 --data "model=$t/dist/model/manifest.json" \
    --roots "$t/keys" --published "$t/pub5" "${keys[@]}" --out "$t/layout-m1"
grep -q "pins" "$t/out.txt" || { cat "$t/out.txt"; die "wrong error"; }
# The manifest updated, but the version kept: refused, the name is taken.
jq --arg b "$(b3hex "$t/dist/model/test.onnx")" '.blake3 = $b' "$t/dist/model/manifest.json" \
    > "$t/m.json" && mv "$t/m.json" "$t/dist/model/manifest.json"
fails "$here/build-layout.sh" --version 0.1.0 --data "model=$t/dist/model/manifest.json" \
    --roots "$t/keys" --published "$t/pub5" "${keys[@]}" --out "$t/layout-m2"
grep -q "never reused" "$t/out.txt" || { cat "$t/out.txt"; die "wrong error"; }
jq '.unapproved_included = true' "$t/dist/blocklist/domains.manifest.json" > "$t/unapproved.json"
cp "$t/dist/blocklist/domains.bin" "$t/domains.bin"
fails "$here/build-layout.sh" --version 0.1.2 --data "blocklist=$t/unapproved.json" \
    --roots "$t/keys" --published "$t/pub5" "${keys[@]}" --out "$t/layout-m3"
grep -q "unapproved" "$t/out.txt" || { cat "$t/out.txt"; die "wrong error"; }
fails "$here/build-layout.sh" --version 0.1.2 --data "font=$t/dist/model/manifest.json" \
    --roots "$t/keys" --published "$t/pub5" "${keys[@]}" --out "$t/layout-m4"

step "metadata from other keys is refused"
"$here/throwaway-keys.sh" "$t/other"
fails "$here/build-layout.sh" --version 0.2.0 \
    --artifact "client:macos:any:13=$t/dist/Faro-0.1.0-beta.1.pkg" \
    --roots "$t/other" --published "$t/pub5" \
    --targets-key "$t/other/targets.key.json" --timestamp-key "$t/other/timestamp.key.json" \
    --out "$t/layout6"

step "a timestamp version that goes backwards is refused"
mkdir -p "$t/ts7"
"$FARO_RELEASE" sign-timestamp --targets "$t/pub5/targets.json" --version 1 \
    --expires-ms "$(expires_ms 24)" --key "$t/keys/timestamp-2.key.json" \
    --out "$t/ts7/timestamp.json" > /dev/null
root_args "$t/keys"
published_args "$t/pub5"
fails "$FARO_RELEASE" verify "${ROOT_ARGS[@]}" "${PUBLISHED_ARGS[@]}" \
    --timestamp "$t/ts7/timestamp.json" --targets "$t/pub5/targets.json"

step "the record of what was published (release/floor.sh)"
"$here/floor.sh" get "$t/floor0.json"
[[ ! -s "$t/floor0.json" ]] || die "a record before anything was recorded"
"$here/publish-layout.sh" pull "$t/pub-f"
"$here/floor.sh" record "$t/pub-f/targets.json"
"$here/floor.sh" get "$t/floor.json"
[[ "$(jq .targets_version "$t/floor.json")" == "$(targets_payload | jq .version)" ]] ||
    die "the record has the wrong version"
"$here/floor.sh" record "$t/pub-f/targets.json" | grep -q "already recorded" || die "recording the same again"
fails "$here/floor.sh" record "$t/layout1/targets.json"
grep -q "refusing to lower" "$t/out.txt" || { cat "$t/out.txt"; die "wrong error"; }

step "a rolled-back publishing location is refused (all its signatures valid)"
latest="$(git --git-dir="$FARO_UPDATES_GIT_URL" rev-parse main)"
git --git-dir="$FARO_UPDATES_GIT_URL" update-ref refs/heads/main "$first_release"
"$here/publish-layout.sh" pull "$t/pub-rb"
tick
renew=(--renew-targets "$t/keys/targets-2.key.json" --timestamp-key "$t/keys/timestamp-2.key.json")
# Without the record, the old listing would be signed again as new.
FARO_TARGETS_RENEW_DAYS=1000 "$here/resign-timestamp.sh" --roots "$t/keys" --published "$t/pub-rb" \
    "${renew[@]}" --out "$t/rb-unchecked" > /dev/null
[[ -f "$t/rb-unchecked/targets.json" ]] || die "expected the unchecked renewal to sign"
FARO_TARGETS_RENEW_DAYS=1000 fails "$here/resign-timestamp.sh" --roots "$t/keys" --published "$t/pub-rb" \
    --floor "$t/floor.json" "${renew[@]}" --out "$t/rb-renew"
grep -q "rolled back" "$t/out.txt" || { cat "$t/out.txt"; die "wrong error"; }
[[ -z "$(ls -A "$t/rb-renew" 2> /dev/null)" ]] || die "something was signed"
fails "$here/resign-timestamp.sh" --roots "$t/keys" --published "$t/pub-rb" \
    --floor "$t/floor.json" --timestamp-key "$t/keys/timestamp-2.key.json" --out "$t/rb-ts"
grep -q "rolled back" "$t/out.txt" || { cat "$t/out.txt"; die "wrong error"; }
fails "$here/build-layout.sh" --version 0.2.0 \
    --artifact "client:macos:any:13=$t/dist/Faro-0.1.1.pkg" \
    --roots "$t/keys" --published "$t/pub-rb" --floor "$t/floor.json" "${keys[@]}" --out "$t/rb-layout"
grep -q "rolled back" "$t/out.txt" || { cat "$t/out.txt"; die "wrong error"; }
git --git-dir="$FARO_UPDATES_GIT_URL" update-ref refs/heads/main "$latest"

step "the recorded version with other bytes is refused"
mkdir -p "$t/pub-eq"
targets_payload | jq '.expires_ms += 1000' > "$t/eq.unsigned.json"
"$FARO_RELEASE" sign-targets --metadata "$t/eq.unsigned.json" --key "$t/keys/targets-2.key.json" \
    --out "$t/pub-eq/targets.json" > /dev/null
sign_timestamp "$t/pub-eq/targets.json" "$t/keys/timestamp-2.key.json" "$t/pub-eq/timestamp.json" > /dev/null
fails "$here/resign-timestamp.sh" --roots "$t/keys" --published "$t/pub-eq" \
    --floor "$t/floor.json" --timestamp-key "$t/keys/timestamp-2.key.json" --out "$t/eq-ts"
grep -q "is not the" "$t/out.txt" || { cat "$t/out.txt"; die "wrong error"; }

step "a wiped publishing location is refused once a release was recorded"
mkdir -p "$t/pub-empty"
fails "$here/resign-timestamp.sh" --roots "$t/keys" --published "$t/pub-empty" \
    --floor "$t/floor.json" --timestamp-key "$t/keys/timestamp-2.key.json" --out "$t/wipe-ts"
grep -q "wiped" "$t/out.txt" || { cat "$t/out.txt"; die "wrong error"; }
fails "$here/build-layout.sh" --version 0.2.0 \
    --artifact "client:macos:any:13=$t/dist/Faro-0.1.1.pkg" \
    --roots "$t/keys" --published "$t/pub-empty" --floor "$t/floor.json" "${keys[@]}" --out "$t/wipe-layout"
grep -q "wiped" "$t/out.txt" || { cat "$t/out.txt"; die "wrong error"; }

step "a new root of trust (docs/KEY-CEREMONY.md §6.6)"
# All new keys, and a root version above any the old keys could have signed.
"$here/throwaway-keys.sh" "$t/new" > /dev/null
jq -r .payload "$t/new/update-root.json" | b64url_decode | jq '.version = 1000' > "$t/root1000.json"
mkdir -p "$t/trust/roots"
"$FARO_RELEASE" sign-root --metadata "$t/root1000.json" --key "$t/new/root.key.json" \
    --out "$t/trust/roots/1000.json" > /dev/null
cp "$t/trust/roots/1000.json" "$t/trust/update-root.json"
new_keys=(--targets-key "$t/new/targets.key.json" --timestamp-key "$t/new/timestamp.key.json")
# The old roots left in roots/: refused, pointing at the runbook.
mkdir -p "$t/stale/roots"
cp "$t/keys/roots/"*.json "$t/stale/roots/"
cp "$t/trust/update-root.json" "$t/stale/"
if (root_args "$t/stale") > "$t/out.txt" 2>&1; then die "old roots under a new root were accepted"; fi
grep -q "§6.6" "$t/out.txt" || { cat "$t/out.txt"; die "wrong error"; }
root_args "$t/trust"
[[ "${ROOT_ARGS[*]}" == "--root $t/trust/roots/1000.json" ]] || die "the new chain doesn't start at root 1000"
# The metadata still published was signed under the old root.
printf 'pkg new root' > "$t/dist/Faro-0.2.0.pkg"
new_release=(--version 0.2.0 --artifact "client:macos:any:13=$t/dist/Faro-0.2.0.pkg" --roots "$t/trust")
"$here/publish-layout.sh" pull "$t/pub-old"
fails "$here/build-layout.sh" "${new_release[@]}" --published "$t/pub-old" --floor "$t/floor.json" \
    "${new_keys[@]}" --out "$t/layout-old"
"$here/publish-layout.sh" clear "Start a new root of trust"
for f in timestamp.json targets.json roots/2.json roots/3.json; do
    if git --git-dir="$FARO_UPDATES_GIT_URL" cat-file -e "main:$f" 2> /dev/null; then die "$f is still published"; fi
done
[[ "$(published targets/client/macos/Faro-0.1.0.pkg)" == "pkg two" ]] || die "clear removed an artifact"
"$here/publish-layout.sh" pull "$t/pub-cleared"
[[ -z "$(ls -A "$t/pub-cleared")" ]] || die "metadata left after clear"
# The record of the old listing still stands until it is reset.
fails "$here/build-layout.sh" "${new_release[@]}" --published "$t/pub-cleared" --floor "$t/floor.json" \
    "${new_keys[@]}" --out "$t/layout-kept"
grep -q "wiped" "$t/out.txt" || { cat "$t/out.txt"; die "wrong error"; }
"$here/floor.sh" reset
"$here/floor.sh" get "$t/floor-new.json"
[[ ! -s "$t/floor-new.json" ]] || die "the record was not reset"
"$here/build-layout.sh" "${new_release[@]}" --published "$t/pub-cleared" --floor "$t/floor-new.json" \
    "${new_keys[@]}" --out "$t/layout-new"
"$here/publish-layout.sh" push "$t/layout-new" "Faro 0.2.0, new root of trust"
[[ "$(targets_payload | jq .version)" == 1 ]] || die "not the first listing under the new root"
listed client/macos/Faro-0.2.0.pkg
"$here/floor.sh" record "$t/layout-new/targets.json"
tick
"$here/publish-layout.sh" pull "$t/pub-new"
"$here/floor.sh" get "$t/floor-new.json"
"$here/resign-timestamp.sh" --roots "$t/trust" --published "$t/pub-new" --floor "$t/floor-new.json" \
    --timestamp-key "$t/new/timestamp.key.json" --out "$t/ts-new" > /dev/null
"$here/publish-layout.sh" push "$t/ts-new" "Re-sign the timestamp"

step "the root a release ships is checked (release/check-root.sh)"
# The throwaway root needs one root signature: refused.
fails "$here/check-root.sh" "$t/keys/update-root.json"
grep -q "at least 2" "$t/out.txt" || { cat "$t/out.txt"; die "wrong error"; }
# Shaped like the ceremony's root (KEY-CEREMONY.md §3.5): accepted.
mkdir -p "$t/shape"
for k in a b c t s; do "$FARO_RELEASE" keygen --out "$t/shape/$k.key.json" > "$t/shape/$k.pub"; done
shape() { # expiry in days, then the targets key's name
    jq -n --argjson e "$(expires_ms $(($1 * 24)))" \
        --arg a "$(cut -d' ' -f1 "$t/shape/a.pub")" --arg ap "$(cut -d' ' -f2 "$t/shape/a.pub")" \
        --arg b "$(cut -d' ' -f1 "$t/shape/b.pub")" --arg bp "$(cut -d' ' -f2 "$t/shape/b.pub")" \
        --arg c "$(cut -d' ' -f1 "$t/shape/c.pub")" --arg cp "$(cut -d' ' -f2 "$t/shape/c.pub")" \
        --arg t "$(cut -d' ' -f1 "$t/shape/$2.pub")" --arg tp "$(cut -d' ' -f2 "$t/shape/$2.pub")" \
        --arg s "$(cut -d' ' -f1 "$t/shape/s.pub")" --arg sp "$(cut -d' ' -f2 "$t/shape/s.pub")" \
        '{version: 1, expires_ms: $e,
          keys: {($a): $ap, ($b): $bp, ($c): $cp, ($t): $tp, ($s): $sp},
          roles: {root: {keyids: [$a, $b, $c], threshold: 2},
                  targets: {keyids: [$t], threshold: 1},
                  timestamp: {keyids: [$s], threshold: 1}}}' > "$t/shape/root.json"
    rm -f "$t/shape/root.signed.json"
    "$FARO_RELEASE" sign-root --metadata "$t/shape/root.json" --key "$t/shape/a.key.json" \
        --key "$t/shape/b.key.json" --key "$t/shape/c.key.json" --out "$t/shape/root.signed.json" > /dev/null
}
shape 365 t
"$here/check-root.sh" "$t/shape/root.signed.json" > /dev/null
# About to expire: refused.
shape 30 t
fails "$here/check-root.sh" "$t/shape/root.signed.json"
grep -q "expires in" "$t/out.txt" || { cat "$t/out.txt"; die "wrong error"; }
# A root key as the targets key: refused.
shape 365 a
fails "$here/check-root.sh" "$t/shape/root.signed.json"
grep -q "uses root key" "$t/out.txt" || { cat "$t/out.txt"; die "wrong error"; }

echo
echo "release scripts: all checks passed"
