#!/bin/bash
# Faro's KDE backend on a real KWin, as an ordinary user: what must be
# captured, what must not bring up a dialog, and what a member can take away
# (docs/LINUX.md §6.3, §7.1, §8.1). kde_probe stands in for the agent, which
# has the same code.
#
#   cargo build -p faro-platform-linux --examples
#   sudo rigs/kde-capture.sh [PART...]       (default: every part)
#
# Needs, besides rig.sh's: libkf5service-bin (kbuildsycoca5) and libcap2-bin.
set -u
RIGS=$(cd "$(dirname "$0")" && pwd)
PARTS=(screens replaced shadowed impostor)
if [ "${1:-}" != --inside ]; then
    [ "$(id -u)" = 0 ] || { echo "kde-capture.sh: needs root" >&2; exit 1; }
    probe=$(realpath -e "${BUILT:-$RIGS/../../../target/debug}/examples/kde_probe") || exit 1
    failed=()
    [ $# -gt 0 ] || set -- "${PARTS[@]}"
    before=${RIG_SETUP:-}
    for part in "$@"; do
        echo "== $part"
        # The probe where the user may replace it, and programs that hold a
        # capability as KWin does.
        RIG_SETUP="$before"'
allow_capture /tmp/faro-rig/own/kde_probe
install -d /usr/lib/faro-rig
for c in net_raw sys_nice; do
    cp "$(realpath /usr/bin/python3.12)" /usr/lib/faro-rig/python-$c
    setcap cap_$c=ep /usr/lib/faro-rig/python-$c
done' \
        RIG_FILES="$RIGS/kde-capture.sh $probe ${RIG_FILES:-}" \
        KWIN_ARGS="--width 1280 --height 720 --output-count $([ "$part" = screens ] && echo 4 || echo 2)" \
        RIG_LOG=$RIGS/../../../target/kde-capture/$part \
            "$RIGS/rig.sh" kwin bash /tmp/faro-rig/kde-capture.sh --inside "$part" || failed+=("$part")
    done
    [ ${#failed[@]} = 0 ] || { echo "FAILED: ${failed[*]}"; exit 1; }
    exit 0
fi

bad=0
ok() { echo "ok: $1"; }
no() { echo "NOT OK: $1"; bad=1; }
# has WHAT PATTERN: the probe's last output has it; hasnt: it doesn't.
has() { if grep -q -e "$2" "$R/out"; then ok "$1"; else no "$1"; cat "$R/out"; fi; }
hasnt() { if grep -q -e "$2" "$R/out"; then no "$1"; cat "$R/out"; else ok "$1"; fi; }
mkdir -p "$R/own" && cp "$R/kde_probe" "$R/own/" || exit 1
probe=$R/own/kde_probe
# wait_for PATTERN [SECONDS]: until a probe that runs has said it.
wait_for() { for _ in $(seq "$((${2:-20} * 10))"); do grep -q -e "$1" "$R/out" && return; sleep 0.1; done; return 1; }

case $2 in
screens)
    "$probe" --repeat 4 --interval 0 > "$R/out" 2>&1
    has "four screens, asked for at once" "4 frame(s) from KWin"
    hasnt "none fails" FAILED
    grep "frame(s)" "$R/out"
    ;;
replaced)
    # An update puts another file in the place of the one that runs.
    "$probe" --repeat 4 --interval 2 > "$R/out" 2>&1 & pid=$!
    wait_for "2 frame(s) from KWin"
    cp "$R/kde_probe" "$R/own/new" && mv "$R/own/new" "$probe"
    readlink "/proc/$pid/exe" > /dev/null 2>&1 && ls -l "/proc/$pid/exe"
    wait $pid
    hasnt "no capture fails after the program's file was replaced" FAILED
    [ "$(grep -c "2 frame(s) from KWin" "$R/out")" = 4 ] && ok "all four from KWin" || no "all four from KWin"
    # Removed: a failed capture, and no dialog.
    "$probe" --repeat 4 --interval 1 > "$R/out" 2>&1 & pid=$!
    wait_for "2 frame(s) from KWin"
    rm "$probe"
    wait $pid
    has "a removed program fails to capture" "FAILED.*(asking KWin).*helper"
    hasnt "and never asks the portal" "asking the portal"
    ;;
shadowed)
    own=$HOME/.local/share/applications
    mkdir -p "$own"
    "$probe" --repeat 24 --interval 1 --kwin-again 3 > "$R/out" 2>&1 & pid=$!
    wait_for "2 frame(s) from KWin"
    printf '[Desktop Entry]\nType=Application\nName=Mine\nExec=/bin/true\n' > "$own/org.faro-project.Faro.desktop"
    kbuildsycoca5 > /dev/null 2>&1
    wait_for "tamper.*kwin_screenshot" && ok "the permission the member took away is reported" ||
        { no "the permission the member took away is reported"; cat "$R/out"; }
    rm "$own/org.faro-project.Faro.desktop"
    kbuildsycoca5 > /dev/null 2>&1
    before=$(grep -c "restored.*kwin_screenshot" "$R/out")
    for _ in $(seq 150); do [ "$(grep -c "restored.*kwin_screenshot" "$R/out")" -gt "$before" ] && break; sleep 0.1; done
    [ "$(grep -c "restored.*kwin_screenshot" "$R/out")" -gt "$before" ] && ok "and that it is back" ||
        { no "and that it is back"; cat "$R/out"; }
    wait $pid
    [ "$(grep -c "tamper.*kwin_screenshot" "$R/out")" = 1 ] && ok "once" || no "once"
    ;;
impostor)
    # KWin goes, and a program takes its name on the bus: one of the system's
    # that holds a capability, and is called kwin_wayland by its link.
    kill "$SHELL_PID"
    for c in net_raw sys_nice; do
        mkdir -p "$R/$c" && ln -sf "/usr/lib/faro-rig/python-$c" "$R/$c/kwin_wayland"
        for _ in $(seq 50); do gdbus call --session -d org.freedesktop.DBus -o /org/freedesktop/DBus \
            -m org.freedesktop.DBus.NameHasOwner org.kde.KWin | grep -q false && break; sleep 0.1; done
        "$R/$c/kwin_wayland" -c '
import dbus, dbus.service, time
from dbus.mainloop.glib import DBusGMainLoop
DBusGMainLoop(set_as_default=True)
name = dbus.service.BusName("org.kde.KWin", dbus.SessionBus(), do_not_queue=True)
from gi.repository import GLib
GLib.timeout_add_seconds(12, lambda: exit(0))
GLib.MainLoop().run()' > "$R/log/impostor.log" 2>&1 & pid=$!
        for _ in $(seq 50); do gdbus call --session -d org.freedesktop.DBus -o /org/freedesktop/DBus \
            -m org.freedesktop.DBus.NameHasOwner org.kde.KWin | grep -q true && break; sleep 0.1; done
        echo "$c: $(cat /proc/$pid/comm), $(grep CapPrm /proc/$pid/status), $(readlink /proc/$pid/exe || echo exe hidden)"
        "$probe" --repeat 1 > "$R/out" 2>&1
        case $c in
        net_raw) has "a program with another capability is not taken for KWin" "not KWin" ;;
        # The limit of what an ordinary user can tell (kde/rules.rs).
        sys_nice) hasnt "one with KWin's own passes, as documented" "not KWin" ;;
        esac
        kill $pid; wait $pid 2> /dev/null
    done
    ;;
*) no "no such part: $2" ;;
esac
exit $bad
