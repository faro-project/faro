#!/bin/bash
# The half of check-packages.sh that runs as root in a container of one
# distribution. It installs and removes Faro and replaces systemctl: never
# run it on a computer you use.
#
#   check-inside.sh deb|rpm|pacman PACKAGE VERSION ONNX DEPS
#
# ONNX and DEPS are 1 or 0: with the image model, and with the packages Faro
# depends on.
# shellcheck disable=SC2015,SC2016
set -eu
format="$1" package="$2" want="$3" onnx="$4" deps="$5"
fail() { echo "FAIL: $*" >&2; exit 1; }
quiet() { "$@" > /tmp/out 2>&1 || { cat /tmp/out >&2; fail "$*"; }; }
export DEBIAN_FRONTEND=noninteractive

prepare() {
    [ "$deps" = 1 ] || return 0
    case "$format" in
        deb) quiet apt-get update -qq ;;
        # Removing Faro here would take what only Faro needed with it, up to
        # systemd and the stand-in for systemctl below, and that even when
        # the removal is refused. On a desktop other packages need all of it.
        rpm) echo "clean_requirements_on_remove=False" >> /etc/dnf/dnf.conf ;;
        # Arch has no old packages: everything is brought up to date with it.
        pacman) quiet pacman -Syu --noconfirm ;;
    esac
}
install() {
    case "$format$deps" in
        deb1) quiet apt-get install -y -qq --reinstall --no-install-recommends "$package" ;;
        deb0) quiet dpkg -i --force-depends "$package" ;;
        rpm1) if rpm -q faro > /dev/null; then quiet dnf reinstall -y -q "$package"; else quiet dnf install -y -q "$package"; fi ;;
        # rpm alone refuses an unsigned package since Fedora 45. dnf, which
        # members and the updater use, takes one given by its path.
        rpm0) quiet rpm -U --nosignature --nodeps --replacepkgs "$package" ;;
        pacman1) quiet pacman -U --noconfirm "$package" ;;
        pacman0) quiet pacman -Udd --noconfirm "$package" ;;
    esac
}
# As a person does it; its output is in /tmp/out.
remove() {
    case "$format" in
        deb) apt-get remove -y -qq faro ;;
        rpm) if [ "$deps" = 1 ]; then dnf remove -y -q faro; else rpm -e faro; fi ;;
        pacman) pacman -R --noconfirm faro ;;
    esac > /tmp/out 2>&1
}
is_installed() {
    case "$format" in
        deb) [ "$(dpkg-query -W -f '${db:Status-Status}' faro 2> /dev/null)" = installed ] ;;
        rpm) rpm -q faro > /dev/null ;;
        pacman) pacman -Q faro > /dev/null 2>&1 ;;
    esac
}
# An ordinary user. Not runuser, which Fedora's image doesn't have.
member() { chroot --userspec="nobody:$(id -g nobody)" --groups= / "$@"; }
# Whether an ordinary user reads the same in both. (Not every image has cmp.)
same() { [ "$(member sha256sum "$1" 2> /dev/null | cut -d' ' -f1)" = "$(sha256sum "$2" | cut -d' ' -f1)" ]; }

GNOME=/usr/share/gnome-shell/extensions/faro@faro-project.org
SOURCE=/usr/share/faro/gnome-shell-extension
files() {
    for p in /usr/lib/faro/faro-service /usr/lib/faro/faro-agent /usr/lib/faro/faro-uninstall; do
        [ "$(stat -c '%F %U:%G %a' "$p")" = "regular file root:root 755" ] || fail "$p: $(stat -c '%F %U:%G %a' "$p")"
    done
    [ "$(readlink /usr/bin/faro-service)" = /usr/lib/faro/faro-service ] || fail "/usr/bin/faro-service is not the link"
    for f in /usr/lib/systemd/system/faro-service.service \
             /usr/share/polkit-1/actions/org.faro-project.policy \
             /usr/share/applications/org.faro-project.Faro.desktop \
             /usr/share/faro/domains/domains.manifest.json \
             /usr/share/faro/pipewire/client.conf \
             "$SOURCE/esm/extension.js" "$SOURCE/esm/metadata.json" \
             "$SOURCE/legacy/extension.js" "$SOURCE/legacy/metadata.json" \
             /usr/share/faro/notices/third-party.txt \
             /etc/faro/service.toml; do
        [ "$(stat -c '%F %U:%G %a' "$f")" = "regular file root:root 644" ] || fail "$f: $(stat -c '%F %U:%G %a' "$f")"
        # The agent runs as the member, and a directory can be in the way.
        member cat "$f" > /dev/null || fail "$f can't be read by an ordinary user"
    done
    odd="$(find /usr/lib/faro /usr/share/faro \( -type d ! -perm 755 \) -o \( -path '/usr/share/faro/*' -type f ! -perm 644 \) \
        -o ! -user root -o ! -group root)"
    [ -z "$odd" ] || fail "wrong modes or owners: $(echo "$odd" | tr "\n" " ")"
}
programs() {
    got="$(member /usr/lib/faro/faro-service --version | awk '{print $2}')"
    [ "$got" = "$want" ] || fail "faro-service reports $got, want $want"
    ! ldd /usr/lib/faro/faro-service | grep "not found" || fail "faro-service lacks libraries"
    if [ "$onnx" = 1 ]; then
        /usr/lib/faro/faro-service model-check --runs 1 > /dev/null || fail "the packaged model doesn't load"
    fi
    /usr/lib/faro/faro-service domains-check > /dev/null || fail "the packaged domain list doesn't load"
    # What the scripts tell the member to type.
    /usr/lib/faro/faro-service enroll --help | grep -q -- "--link" || fail "enroll has no --link"
    [ "$deps" = 1 ] || return 0
    ! ldd /usr/lib/faro/faro-agent | grep "not found" || fail "faro-agent lacks libraries"
    member /usr/lib/faro/faro-agent --version > /dev/null || fail "faro-agent doesn't run"
    # What the agent's PipeWire configuration loads is installed.
    conf=/usr/share/faro/pipewire/client.conf
    modules="$(sed -n 's/.*name *= *\(libpipewire-module-[a-z-]*\).*/\1/p' "$conf")"
    plugins="$(sed -n '/^context.spa-libs/,/^}/s/.*= *\([a-z]*\/libspa-[a-z]*\).*/\1/p' "$conf")"
    [ "$(echo "$modules" | wc -w)" -ge 4 ] && [ "$(echo "$plugins" | wc -w)" -ge 2 ] || fail "can't read $conf"
    for m in $modules; do
        find /usr/lib /usr/lib64 -path "*/pipewire-0.3/$m.so" | grep -q . || fail "no package brings PipeWire's $m"
    done
    for p in $plugins; do
        find /usr/lib /usr/lib64 -path "*/spa-0.2/$p.so" | grep -q . || fail "no package brings PipeWire's $p"
    done
    [ -e /usr/libexec/at-spi-bus-launcher ] || [ -e /usr/lib/at-spi-bus-launcher ] || fail "no accessibility bus"
}
# The installed service with stand-ins for GNOME Shell. A version of GNOME,
# and the copy it should get.
extension() {
    printf '#!/bin/sh\necho "GNOME Shell %s"\n' "$1" > /usr/bin/gnome-shell
    chmod 755 /usr/bin/gnome-shell
    mkdir -p /usr/share/gnome-shell /run/faro
    /usr/lib/faro/faro-service run > /tmp/service.log 2>&1 &
    service=$!
    for _ in $(seq 100); do
        ! same "$GNOME/extension.js" "$SOURCE/$2/extension.js" || break
        sleep 0.1
    done
    kill "$service"
    wait "$service" || true
    for f in extension.js metadata.json; do
        same "$GNOME/$f" "$SOURCE/$2/$f" || { cat /tmp/service.log; fail "GNOME $1: not the $2 copy"; }
        [ "$(stat -c '%U:%G %a' "$GNOME/$f")" = "root:root 644" ] || fail "$GNOME/$f: $(stat -c '%U:%G %a' "$GNOME/$f")"
    done
    [ "$(stat -c '%U:%G %a' "$GNOME")" = "root:root 755" ] || fail "$GNOME: $(stat -c '%U:%G %a' "$GNOME")"
    /usr/lib/faro/faro-service status | grep -q "installed, for GNOME ${1%%.*}" || fail "status: $(/usr/lib/faro/faro-service status)"
}

# A systemd that runs, and what is asked of it and of the service.
CALLS=/tmp/calls
stand_ins() {
    mkdir -p /run/systemd/system
    rm -f /usr/bin/systemctl
    # Not what systemd's own package asks for whenever a unit file comes or
    # goes: its triggers on Fedora (systemd-update-helper), its hooks on Arch
    # (systemd-hook). Some of it reads the same as what Faro's scripts ask,
    # so it is told by who calls.
    cat > /usr/bin/systemctl <<EOF
#!/bin/sh
case "\$(tr '\\0' ' ' < /proc/\$PPID/cmdline)" in
    *"/systemd-update-helper "*|*"/systemd-hook "*) exit 0 ;;
esac
echo "systemctl \$*" >> $CALLS
EOF
    chmod 755 /usr/bin/systemctl
}
service_that_exits() {
    printf '#!/bin/sh\necho "faro-service $*" >> %s\n[ "$1" != goodbye ] || exit %s\n' "$CALLS" "$1" > /usr/lib/faro/faro-service
}
asked() { # exactly these, in this order
    [ "$(cat "$CALLS")" = "$2" ] || fail "$1: asked for
$(cat "$CALLS")
and not for
$2"
}
gone() {
    for p in /usr/lib/faro /usr/bin/faro-service /usr/lib/systemd/system/faro-service.service \
             /usr/share/polkit-1/actions/org.faro-project.policy \
             /usr/share/applications/org.faro-project.Faro.desktop /usr/share/faro "$GNOME"; do
        [ ! -e "$p" ] || fail "$p is still there after the removal: $(ls -la "$p")"
    done
}
purged() {
    for p in /var/lib/faro /etc/faro /run/faro; do
        [ ! -e "$p" ] || fail "$p is still there: $(ls -la "$p")"
    done
}
FIRST="systemctl daemon-reload
systemctl enable --now faro-service.service"
AGAIN="systemctl daemon-reload
systemctl try-restart faro-service.service"
GOODBYE="systemctl is-active --quiet faro-service.service
systemctl stop faro-service.service
faro-service goodbye --reason uninstalled"
REMOVED="faro-service restore-dns
systemctl stop faro-agent-*.scope
systemctl disable faro-service.service
systemctl daemon-reload"

prepare
install
files
programs
extension 42.9 legacy
extension 46.0 esm
echo "  installed: ok"

stand_ins
echo "# the administrator's line" >> /etc/faro/service.toml
: > "$CALLS"
install
files
asked "an install over an install" "$AGAIN"
grep -q "administrator's line" /etc/faro/service.toml || fail "the changed configuration was replaced"
echo "  installed again: ok"

service_that_exits 1
: > "$CALLS"
if [ "$format" = pacman ]; then
    # No script can stop it (LINUX.md §13.4), so this is a forced removal:
    # nothing may run on from the deleted files.
    remove || { cat /tmp/out; fail "pacman stopped for the failed goodbye"; }
    grep -q "missed check-in" /tmp/out || { cat /tmp/out; fail "pacman's user isn't told that allies weren't"; }
    asked "a removal that can't be refused" "$GOODBYE
$REMOVED"
    ! is_installed || fail "pacman kept the package"
    gone
    purged
    echo "  allies can't be told: pacman removes it all the same"
else
    ! remove || { cat /tmp/out; fail "removed although allies could not be told"; }
    is_installed || fail "the package is gone although the removal was refused"
    [ -e /usr/lib/faro/faro-agent ] && [ -e "$GNOME" ] || fail "files are gone although the removal was refused"
    asked "a refused removal" "$GOODBYE
systemctl start faro-service.service"
    echo "  allies can't be told: refused"
    # On purpose.
    : > "$CALLS"
    export FARO_UNINSTALL_FORCE=1
    remove || { cat /tmp/out; fail "a forced removal"; }
    unset FARO_UNINSTALL_FORCE
    asked "a forced removal" "$GOODBYE
$REMOVED"
    gone
    echo "  forced: ok"
fi

# From nothing, or for dpkg from a package that was removed and not purged.
: > "$CALLS"
install
asked "an install after a removal" "$FIRST"
if [ "$format" = deb ]; then
    grep -q "administrator's line" /etc/faro/service.toml || fail "the configuration went without a purge"
    [ -e /var/lib/faro ] || fail "the state went without a purge"
fi
mkdir -p "$GNOME" /var/lib/faro /run/faro
echo key > /var/lib/faro/device.key
service_that_exits 0
: > "$CALLS"
/usr/lib/faro/faro-uninstall --yes > /tmp/out 2>&1 || { cat /tmp/out; fail "faro-uninstall"; }
asked "faro-uninstall by hand" "faro-service status
$GOODBYE
$REMOVED"
gone
if [ "$format" = deb ]; then
    [ -e /var/lib/faro/device.key ] || fail "the state went without a purge"
    quiet apt-get purge -y -qq faro
fi
purged
echo "  removed: ok"
