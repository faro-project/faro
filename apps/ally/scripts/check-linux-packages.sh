#!/bin/bash
# Checks the .deb and .rpm Tauri's bundler made (docs/ALLY-APP.md §6.4.2):
# what they depend on, the `.desktop` file that makes `faro-ally://` links
# open the app, and that the two agree. Needs dpkg-deb, rpm and rpm2cpio.
#
#   apps/ally/scripts/check-linux-packages.sh DIR
#
# DIR holds one .deb and one .rpm (`target/release/bundle/{deb,rpm}`).
set -euo pipefail

dir="${1:?usage: check-linux-packages.sh DIR}"
shopt -s nullglob globstar
debs=("$dir"/**/*.deb)
rpms=("$dir"/**/*.rpm)
(( ${#debs[@]} == 1 )) || { echo "expected one .deb under $dir, found ${#debs[@]}" >&2; exit 1; }
(( ${#rpms[@]} == 1 )) || { echo "expected one .rpm under $dir, found ${#rpms[@]}" >&2; exit 1; }
deb="${debs[0]}"
rpm="${rpms[0]}"
status=0

fail() {
    echo "check-linux-packages: $*" >&2
    status=1
}

echo "== $deb"
dpkg-deb --info "$deb"
control="$(dpkg-deb --field "$deb")"
grep -Eq '^Package: ' <<< "$control" || fail "the .deb has no package name"
# The web view and the toolkit come from the distribution, so its security
# updates reach the app (ALLY-APP.md §6.4.2).
depends="$(dpkg-deb --field "$deb" Depends)"
grep -Fq 'libwebkit2gtk-4.1-0' <<< "$depends" || fail "the .deb must depend on libwebkit2gtk-4.1-0 (Depends: $depends)"
grep -Fq 'libgtk-3-0' <<< "$depends" || fail "the .deb must depend on libgtk-3-0 (Depends: $depends)"
dpkg-deb --field "$deb" Recommends | grep -Fq 'gnome-keyring' \
    || fail "the .deb should recommend a keyring (gnome-keyring or KDE's)"

echo "== $rpm"
rpm -qpR "$rpm"
rpm -qpR "$rpm" | grep -Fq 'webkit2gtk4.1' || fail "the .rpm must require webkit2gtk4.1"
rpm -qpR "$rpm" | grep -Fq 'gtk3' || fail "the .rpm must require gtk3"

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
mkdir "$work/deb" "$work/rpm"
dpkg-deb -x "$deb" "$work/deb"
(cd "$work/rpm" && rpm2cpio "$rpm" | cpio -idm --quiet)

for root in "$work/deb" "$work/rpm"; do
    label="${root##*/}"
    desktop=("$root"/usr/share/applications/*.desktop)
    (( ${#desktop[@]} == 1 )) || { fail "$label: expected one .desktop file, found ${#desktop[@]}"; continue; }
    grep -Eq '^MimeType=.*x-scheme-handler/faro-ally;' "${desktop[0]}" \
        || fail "$label: ${desktop[0]##*/} doesn't declare x-scheme-handler/faro-ally"
    grep -Eq '^Exec=.* %u$' "${desktop[0]}" \
        || fail "$label: ${desktop[0]##*/}'s Exec must end in %u so the link is passed"
    bins=("$root"/usr/bin/*)
    (( ${#bins[@]} == 1 )) || fail "$label: expected one program in /usr/bin, found ${#bins[@]}"
done

exit "$status"
