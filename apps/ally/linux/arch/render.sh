#!/bin/bash
# Writes PKGBUILD from PKGBUILD.in.
#
#   ./render.sh --deb FILE.deb
#       For a .deb on disk: the version is read from it, the .deb is the
#       source (makepkg takes it from this folder) and its SHA-256 is pinned.
#   ./render.sh --release VERSION SHA256
#       For the release's .deb on GitHub: the address and the checksum from
#       the release's SHA256SUMS.
#
# Arch versions can't contain a hyphen, so 0.6.1-beta.1 is 0.6.1_beta.1.
set -euo pipefail

cd "$(dirname "$0")"
repo=https://github.com/faro-project/faro

case "${1:-}" in
    --deb)
        deb="${2:?usage: render.sh --deb FILE.deb}"
        version="$(dpkg-deb --field "$deb" Version 2> /dev/null || bsdtar -xOf "$deb" control.tar.* | bsdtar -xOf - ./control | sed -n 's/^Version: //p')"
        sha="$(sha256sum "$deb" | cut -d' ' -f1)"
        pkgver="${version//-/_}"
        local="faro-ally_${pkgver}_amd64.deb"
        if [[ "$(basename "$deb")" != "$local" ]]; then
            cp "$deb" "$local"
        fi
        source_="$local"
        ;;
    --release)
        version="${2:?usage: render.sh --release VERSION SHA256}"
        sha="${3:?usage: render.sh --release VERSION SHA256}"
        pkgver="${version//-/_}"
        source_="$repo/releases/download/v$version/Faro-Ally-$version-amd64.deb"
        ;;
    *)
        echo "usage: render.sh --deb FILE.deb | --release VERSION SHA256" >&2
        exit 2
        ;;
esac

[[ "$sha" =~ ^[0-9a-f]{64}$ ]] || { echo "render.sh: not a SHA-256: $sha" >&2; exit 1; }
[[ "$pkgver" =~ ^[0-9A-Za-z._+]+$ ]] || { echo "render.sh: bad version: $pkgver" >&2; exit 1; }

sed -e "s|@PKGVER@|$pkgver|" -e "s|@SOURCE@|$source_|" -e "s|@SHA256@|$sha|" PKGBUILD.in > PKGBUILD
echo "wrote PKGBUILD for $pkgver"
