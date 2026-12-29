#!/bin/bash
# Faro's package under a real systemd: installed by dpkg, its unit as it is,
# sessions that the real logind opens, and removed again. The checks are
# tests/linux_session/systemd.rs, which says what they are.
#
#   sudo FARO_DEB=target/linux-packages/faro_….deb \
#       crates/faro-service/tests/systemd_session.sh [--here] [x11|gnome|kwin...]
#
# (default: all three; about ten minutes each.) Without --here, this
# computer's own systemd is booted in a sandbox (rigs/systemd.sh), and nothing
# on the computer changes. It needs what rigs/rig.sh needs, and systemd with
# libpam-systemd, dbus-user-session and at-spi2-core.
#
# --here uses the systemd that runs this computer. That INSTALLS Faro on it,
# makes accounts, opens sessions on its screen and purges Faro again, and
# leaves repaired what make_sound (rigs/install.sh) repairs, so it is for a
# computer that is thrown away, such as a CI runner: it wants
# FARO_THROWAWAY_COMPUTER=1 and no Faro there before.
#
# FARO_DEB: a package with the programs members get, for this distribution. A
# --dev build's service takes any program of the account's for the agent, and
# fails here. For example:
#   cargo build -p faro-service -p faro-agent --bins
#   installers/linux/build-packages.sh --dev --no-onnx --programs target/debug
#
# CARGO and what `sudo` does to target/: see linux_session.sh. What everything
# printed is kept in target/systemd-session/<desktop>/.
set -u
HERE=$(cd "$(dirname "$0")" && pwd)
RIGS=$HERE/../../faro-platform-linux/rigs
fail() { echo "systemd_session.sh: $*" >&2; exit 1; }
# As both `timeout` and systemd read it.
LIMIT=1800s

if [ "${1:-}" != --inside ]; then
    [ "$(id -u)" = 0 ] || fail "needs root"
    here=0
    [ "${1:-}" = --here ] && { here=1; shift; }
    desktops=("$@")
    [ $# -gt 0 ] || desktops=(x11 gnome kwin)
    for d in "${desktops[@]}"; do
        case $d in x11 | gnome | kwin) ;; *) fail "no desktop called $d" ;; esac
    done
    if [ $here = 1 ]; then
        [ "${FARO_THROWAWAY_COMPUTER:-}" = 1 ] || fail "--here installs and purges Faro on this computer: see its head"
        [ -d /run/systemd/system ] || fail "no systemd runs this computer"
        [ ! -e /usr/lib/faro ] && [ ! -e /var/lib/faro ] || fail "Faro is on this computer already"
        # They are removed at the end, with their homes.
        for u in faro-rig-one faro-rig-two; do
            ! getent passwd $u > /dev/null || fail "there is an account $u on this computer already"
        done
    fi
    FARO_DEB=$(realpath -e "${FARO_DEB:?names the package: see the head of this script}") || exit 1
    cd "$HERE/../../.." || exit 1
    build=$(mktemp) || exit 1
    trap 'rm -f "$build"' EXIT
    ${CARGO:-cargo} test -p faro-service --test linux_session --no-run 2>&1 | tee "$build"
    test=$(sed -n 's/.*Executable.*linux_session.rs (\(.*\)).*/\1/p' "$build")
    [ -n "$test" ] || exit 1
    test=$(realpath "$test")
    logs=${test%/debug/*}/systemd-session
    failed=()
    for d in "${desktops[@]}"; do
        echo "== $d"
        mkdir -p "$logs/$d"
        if [ $here = 1 ]; then
            FARO_DEB=$FARO_DEB timeout --kill-after=10 "$LIMIT" bash "$0" --inside "$d" "$test" --here
        else
            # Inside, /tmp is another one.
            case $FARO_DEB in /tmp/*) deb=/run/host$FARO_DEB ;; *) deb=$FARO_DEB ;; esac
            FARO_DEB=$deb RIG_PASS="FARO_DEB" RIG_LIMIT=$LIMIT RIG_LOG=$logs/$d \
                "$RIGS/sandbox.sh" bash "$RIGS/systemd.sh" bash "$HERE/systemd_session.sh" --inside "$d" "$test"
        fi || failed+=("$d")
        chown -R --reference="$HERE" "$logs"
    done
    [ ${#failed[@]} = 0 ] || { echo "FAILED: ${failed[*]}"; exit 1; }
    exit 0
fi

desktop=$2 test=$3
if [ "${4:-}" = --here ]; then
    # What sandbox.sh and systemd.sh do elsewhere.
    export RIGS R=/tmp/faro-rig RIG_USER=faro-rig-one FARO_RIG_SANDBOX=1
    undo() {
        trap - EXIT
        cp -r "$R/log/." "${test%/debug/*}/systemd-session/$desktop/" 2> /dev/null
        journalctl --no-pager --since "$began" > "${test%/debug/*}/systemd-session/$desktop/journal.log"
        systemctl stop 'faro-rig-login-*' 2> /dev/null
        FARO_UNINSTALL_FORCE=1 dpkg --purge faro > /dev/null 2>&1
        for u in faro-rig-one faro-rig-two; do
            loginctl terminate-user $u 2> /dev/null
            systemctl stop "user@$(id -u $u 2> /dev/null).service" 2> /dev/null
            userdel --remove $u 2> /dev/null
        done
        rm -rf /tmp/faro-rig /tmp/faro-rig-two /usr/lib/faro-rig
    }
    began=$(date '+%Y-%m-%d %H:%M:%S')
    trap undo EXIT
    useradd --create-home --shell /bin/bash "$RIG_USER" || exit 1
    RIG_UID=$(id -u "$RIG_USER")
    export RIG_UID
    mkdir -p "$R/log"
    . "$RIGS/python.sh"
fi
. "$RIGS/install.sh"
make_sound || exit 1
[ "$desktop" != x11 ] || install_x_server
install_deb "$FARO_DEB" || exit 1
cd "$HERE/.." || exit 1
"$test" --ignored --exact --nocapture --test-threads 1 "systemd::$desktop"
