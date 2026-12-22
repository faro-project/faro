#!/bin/bash
# Check the Linux packages build-packages.sh made (LINUX.md §13.3, §17):
# install each in a clean container of its distribution, check the layout,
# the modes and the programs, then remove it and check what is left.
#
#   installers/linux/check-packages.sh [DIR]     (default target/linux-packages)
#
# Needs docker (or podman as `docker`). The containers run no systemd, so
# the package scripts skip starting the service; the removal runs with
# FARO_UNINSTALL_FORCE=1, since a container has no enrolled instance to
# say goodbye to. What needs a running systemd and a desktop (the unit
# starting agents, polkit, the update install through systemd-run) is
# checked by hand on real desktops (LINUX.md §18).
set -euo pipefail

here="$(cd "$(dirname "$0")" && pwd)"
repo="$(cd "$here/../.." && pwd)"
dir="$(cd "${1:-$repo/target/linux-packages}" && pwd)"
die() { echo "check-packages.sh: $*" >&2; exit 1; }
command -v docker >/dev/null || die "needs docker"

version="$(sed -n 's/^version = "\(.*\)"/\1/p' "$repo/Cargo.toml" | head -n1)"
(cd "$dir" && sha256sum -c --quiet SHA256SUMS) || die "SHA256SUMS doesn't match"

checks="$(mktemp -d)"
trap 'rm -rf "$checks"' EXIT
# The checks run inside each container after the install. $1 is the
# version faro-service must report.
cat > "$checks/installed.sh" <<'EOF'
set -eu
want="$1"
fail() { echo "FAIL: $*" >&2; exit 1; }
for p in /usr/lib/faro/faro-service /usr/lib/faro/faro-agent /usr/lib/faro/faro-uninstall; do
    [ -f "$p" ] || fail "$p missing"
    [ "$(stat -c '%U %a' "$p")" = "root 755" ] || fail "$p is $(stat -c '%U %a' "$p")"
done
[ "$(readlink /usr/bin/faro-service)" = /usr/lib/faro/faro-service ] || fail "/usr/bin/faro-service is not the link"
for f in /usr/lib/systemd/system/faro-service.service \
         /usr/share/polkit-1/actions/org.faro-project.policy \
         /usr/share/applications/org.faro-project.Faro.desktop \
         /usr/share/faro/models/opennsfw/manifest.json \
         /usr/share/faro/domains/domains.manifest.json \
         /usr/share/faro/pipewire/client.conf \
         /usr/share/faro/notices/third-party.txt \
         /etc/faro/service.toml; do
    [ -f "$f" ] || fail "$f missing"
    [ "$(stat -c '%U' "$f")" = root ] || fail "$f is not root's"
done
if find /usr/lib/faro /usr/share/faro -perm /022 | grep -q .; then
    fail "files others can write: $(find /usr/lib/faro /usr/share/faro -perm /022)"
fi
got="$(/usr/lib/faro/faro-service --version | awk '{print $2}')"
[ "$got" = "$want" ] || fail "faro-service reports $got, want $want"
/usr/lib/faro/faro-agent --version >/dev/null || fail "faro-agent doesn't run"
/usr/lib/faro/faro-service model-check --runs 1 >/dev/null || fail "the packaged model doesn't load"
/usr/lib/faro/faro-service domains-check >/dev/null || fail "the packaged domain list doesn't load"
echo "installed: ok"
EOF
cat > "$checks/removed.sh" <<'EOF'
set -eu
fail() { echo "FAIL: $*" >&2; exit 1; }
for p in /usr/lib/faro /usr/bin/faro-service /usr/lib/systemd/system/faro-service.service \
         /usr/share/polkit-1/actions/org.faro-project.policy \
         /usr/share/applications/org.faro-project.Faro.desktop; do
    [ ! -e "$p" ] || fail "$p is still there after the removal"
done
echo "removed: ok"
EOF

run() {
    local image="$1" install="$2" remove="$3"
    echo "==> $image"
    docker run --rm -v "$dir:/pkgs:ro" -v "$checks:/checks:ro" -e FARO_UNINSTALL_FORCE=1 \
        "$image" bash -c "set -eu; $install; sh /checks/installed.sh '$version'; $remove; sh /checks/removed.sh"
}

deb="$(cd "$dir" && ls faro_*_amd64.deb)"
rpm="$(cd "$dir" && ls faro-*.x86_64.rpm)"
pac="$(cd "$dir" && ls faro-*-x86_64.pkg.tar.zst)"

for image in ubuntu:22.04 ubuntu:24.04 debian:12; do
    run "$image" \
        "apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq /pkgs/$deb >/dev/null" \
        "apt-get purge -y -qq faro >/dev/null && [ ! -e /var/lib/faro ] && [ ! -e /etc/faro ]"
done
# The Fedora releases the Fedora project supports (as of December 2026;
# move these on when a release reaches its end of life).
for image in fedora:44 fedora:45; do
    run "$image" \
        "dnf install -y -q /pkgs/$rpm >/dev/null" \
        "dnf remove -y -q faro >/dev/null && [ ! -e /etc/faro ]"
done
run archlinux:latest \
    "pacman -Sy --noconfirm --needed >/dev/null && pacman -U --noconfirm /pkgs/$pac >/dev/null" \
    "pacman -R --noconfirm faro >/dev/null && [ ! -e /etc/faro ]"

echo "==> all packages install and remove cleanly"
