#!/bin/bash
# Runs the service for real in a desktop session on this computer, without
# touching it: tests/linux_session.rs, which says what is checked.
#
#   sudo crates/faro-service/tests/linux_session.sh [x11|kwin|gnome|sway|sway_console|hyprland|false_lock...]
#
# (default: all but false_lock). Three to fifteen minutes each, one after the
# other. sway_console is sway started from a text console. hyprland is a
# desktop Faro can't capture (Weston, under another name) and then an X11 one.
# false_lock is an X11 session whose member says that it is locked while they
# work, and takes a quarter of an hour, or a little more. It
# builds as whoever runs it, installs the programs in the throwaway copy of
# the computer that crates/faro-platform-linux/rigs/sandbox.sh makes, and
# needs what rigs/rig.sh needs. What everything printed is kept in
# target/linux-session/<desktop>/. CARGO names another cargo, or how to run
# it: `sudo` runs cargo as root, which may have none on its PATH, and leaves
# files of root's in target/. To build as yourself instead:
#   sudo CARGO="sudo -H -u $USER $(command -v cargo)" .../linux_session.sh
# FARO_DEB names a .deb that is installed instead of the programs just built:
# one of `installers/linux/build-packages.sh --dry-run`, of the same version.
set -u
# For each desktop. A wait in the test has a limit of its own; this is for a
# program that never answers it.
LIMIT=30m
HERE=$(cd "$(dirname "$0")" && pwd)
RIGS=$HERE/../../faro-platform-linux/rigs
if [ "${1:-}" != --inside ]; then
    [ "$(id -u)" = 0 ] || { echo "linux_session.sh: needs root" >&2; exit 1; }
    cd "$HERE/../../.." || exit 1
    desktops=("$@")
    [ $# -gt 0 ] || desktops=(x11 kwin gnome sway sway_console hyprland)
    for d in "${desktops[@]}"; do
        case $d in x11 | kwin | gnome | sway | sway_console | hyprland | false_lock) ;; *) echo "no desktop called $d" >&2; exit 2 ;; esac
    done
    # The test first: it builds faro-service again, among crates that have
    # their `dev` features on. The programs must not have them (an agent
    # built so is not the one a member gets).
    build=$(mktemp) || exit 1
    trap 'rm -f "$build"' EXIT
    ${CARGO:-cargo} test -p faro-service --test linux_session --no-run 2>&1 | tee "$build"
    test=$(sed -n 's/.*Executable.*linux_session.rs (\(.*\)).*/\1/p' "$build")
    [ -n "$test" ] && ${CARGO:-cargo} build -p faro-service -p faro-agent --bins || exit 1
    # Where cargo put it below target/debug depends on the cargo.
    test=$(realpath "$test")
    target=${test%/debug/*}/debug
    if [ -n "${FARO_DEB:-}" ]; then
        FARO_DEB=$(realpath -e "$FARO_DEB") || exit 1
        # Inside, /tmp is another one.
        case $FARO_DEB in /tmp/*) FARO_DEB=/run/host$FARO_DEB ;; esac
        export FARO_DEB
    fi
    failed=()
    for d in "${desktops[@]}"; do
        echo "== $d"
        RIG_LOG=$target/../linux-session/$d "$RIGS/sandbox.sh" \
            bash "$HERE/linux_session.sh" --inside "$d" "$target" "$test" ||
            failed+=("$d")
        # The logs are root's, in a folder that is whoever's built.
        chown -R --reference="$target" "$target/../linux-session"
    done
    [ ${#failed[@]} = 0 ] || { echo "FAILED: ${failed[*]}"; exit 1; }
    exit 0
fi

. "$RIGS/install.sh"
. "$RIGS/python.sh"
cp "$RIGS"/*.py "$R/"
make_sound || exit 1
if [ -n "${FARO_DEB:-}" ]; then
    install_deb "$FARO_DEB" || exit 1
else
    install_programs "$3"
fi
case $2 in
x11 | hyprland | false_lock) install_x_server ;;
kwin) allow_capture ;;
gnome) ;; # The service puts the extension in place.
esac
cd "$HERE/.." || exit 1
timeout --kill-after=10 "$LIMIT" "$4" --ignored --exact --nocapture --test-threads 1 "$2"
code=$?
# The agent's own log, which the account keeps.
cp "$(getent passwd 1000 | cut -d: -f6)"/.local/state/faro/faro-agent.log "$R/log/" 2> /dev/null
case $code in 124 | 137) echo "linux_session.sh: $2 was not done in $LIMIT, and was stopped" >&2 ;; esac
exit $code
