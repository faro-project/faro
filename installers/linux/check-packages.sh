#!/bin/bash
# Check the Linux packages build-packages.sh made (LINUX.md §13.3, §17): in a
# clean container of each distribution, with that distribution's own package
# manager, install them, look at every file, let the service put the GNOME
# extension in place, install them again, have a removal refused, remove them
# and purge them.
#
#   installers/linux/check-packages.sh [--no-onnx] [--no-deps] [DIR] [IMAGE...]
#
#   DIR        where the packages are (default target/linux-packages)
#   IMAGE...   only these distributions, e.g. ubuntu:22.04
#   --no-onnx  the packages were built without the image model
#   --no-deps  don't fetch the packages Faro depends on, for a computer that
#              can't reach the distribution's servers: the agent then can't
#              run, and what it links and PipeWire's modules aren't checked
#
# Needs docker (or podman as `docker`). FARO_CHECK_DOCKER_ARGS holds more
# arguments for `docker run`, such as a proxy's.
#
# The containers run no systemd. First the package scripts see none, and
# start nothing; then a stand-in for systemctl writes down what they ask of
# it, and a stand-in for faro-service what is asked of the service. What needs
# a running systemd and a desktop (the unit starting agents, polkit, the
# update install through systemd-run) is checked by hand on real desktops
# (LINUX.md §18), and by crates/faro-service/tests/linux_session.sh. The
# scripts' decisions one by one: test-uninstall.sh.
#
# At the end lintian, rpmlint and namcap look at the packages. What they say
# is printed and fails nothing.
set -euo pipefail

here="$(cd "$(dirname "$0")" && pwd)"
repo="$(cd "$here/../.." && pwd)"
die() { echo "check-packages.sh: $*" >&2; exit 1; }
onnx=1
deps=1
dir=""
only=()
for arg in "$@"; do
    case "$arg" in
        --no-onnx) onnx=0 ;;
        --no-deps) deps=0 ;;
        -h|--help) sed -n '2,/^set -euo/p' "$0" | sed '$d; s/^# \{0,1\}//'; exit 0 ;;
        -*) die "unknown argument: $arg" ;;
        *:*) only+=("$arg") ;;
        *) dir="$arg" ;;
    esac
done
dir="$(cd "${dir:-$repo/target/linux-packages}" && pwd)"
command -v docker >/dev/null || die "needs docker"
read -r -a docker_args <<< "${FARO_CHECK_DOCKER_ARGS:-}"

version="$(sed -n 's/^version = "\(.*\)"/\1/p' "$repo/Cargo.toml" | head -n1)"
(cd "$dir" && sha256sum -c --quiet SHA256SUMS) || die "SHA256SUMS doesn't match"

# By their format: the release workflow gives them other names than
# build-packages.sh.
one() { # EXTENSION
    local files=("$dir"/[Ff]aro*."$1")
    [[ ${#files[@]} == 1 && -f "${files[0]}" ]] || die "$dir must hold one .$1"
    basename "${files[0]}"
}
deb="$(one deb)"
rpm="$(one rpm)"
pac="$(one pkg.tar.zst)"
ran=0
wanted() { (( ! ${#only[@]} )) || [[ " ${only[*]} " == *" $1 "* ]]; }
in_container() { # IMAGE COMMAND...
    docker run --rm -v "$dir:/pkgs:ro" -v "$here/check-inside.sh:/check-inside.sh:ro" \
        ${docker_args[@]+"${docker_args[@]}"} "$@"
}
run() { # IMAGE FORMAT PACKAGE
    wanted "$1" || return 0
    echo "==> $1"
    in_container "$1" bash /check-inside.sh "$2" "/pkgs/$3" "$version" "$onnx" "$deps"
    ran=$((ran + 1))
}

for image in ubuntu:22.04 ubuntu:24.04 ubuntu:26.04 debian:12; do
    run "$image" deb "$deb"
done
# The Fedora releases the Fedora project supports (as of December 2026;
# move these on when a release reaches its end of life).
for image in fedora:44 fedora:45; do
    run "$image" rpm "$rpm"
done
run archlinux:latest pacman "$pac"
(( ran )) || die "none of these images is in the list: ${only[*]}"

look() { # TOOL IMAGE COMMAND
    wanted "$2" || return 0
    echo "==> $1, for information"
    in_container "$2" bash -c "$3" 2>&1 | sed 's/^/    /' || echo "    ($1 found something, or couldn't be run)"
}
if (( deps )); then
    look lintian ubuntu:26.04 "apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends lintian > /dev/null 2>&1 && lintian /pkgs/$deb"
    look rpmlint fedora:45 "dnf install -y -q rpmlint > /dev/null 2>&1 && rpmlint /pkgs/$rpm"
    look namcap archlinux:latest "pacman -Syu --noconfirm namcap > /dev/null 2>&1 && namcap /pkgs/$pac"
fi

echo "==> $ran distributions: the packages install, install again and are removed cleanly"
