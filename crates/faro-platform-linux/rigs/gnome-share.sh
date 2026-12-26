#!/bin/bash
# The real agent's screen share on the real GNOME Shell and its portal, as an
# ordinary user (docs/LINUX.md §6.5): what a lock does to it, a portal that
# isn't running, a token the desktop doesn't know, a laptop docked with its lid
# closed (another monitor in the place of the first), a monitor that is left
# out, and what the member is told.
#
#   cargo build -p faro-agent --features dev
#   cargo build -p faro-platform-linux --example standin_service
#   sudo rigs/gnome-share.sh [CASE...]         about three minutes for all
#
# The cases are the functions below. What the programs printed is kept in
# target/gnome-share/<case>/. BUILT names another folder than target/debug.
#
# A GNOME Shell without a screen has a lock screen (GNOME_LOCK) and leaves out
# one thing that a real one does as it locks: telling Mutter to end every
# screen share and allow none (`inhibit_remote_access`). `lock` tells it.
set -u
RIGS=$(cd "$(dirname "$0")" && pwd)
CASES="lock not_running unknown_token docked left_out"

if [ "${1:-}" != --inside ]; then
    [ "$(id -u)" = 0 ] || { echo "gnome-share.sh: needs root" >&2; exit 1; }
    BUILT=$(realpath -e "${BUILT:-$RIGS/../../../target/debug}") || exit 1
    export BUILT RIG_PASS="BUILT ${RIG_PASS:-}"
    export RIG_FILES="$RIGS/gnome-share.sh ${RIG_FILES:-}"
    failed=()
    for c in ${@:-$CASES}; do
        lock=0 monitors=1280x720
        case $c in
        lock) lock=1 ;;
        not_running | unknown_token) ;;
        docked | left_out) monitors="1280x720 1024x768" ;;
        *) echo "no case called $c" >&2; exit 2 ;;
        esac
        echo "== $c"
        GNOME_LOCK=$lock GNOME_MONITORS=$monitors RIG_LOG=$RIGS/../../../target/gnome-share/$c \
            "$RIGS/rig.sh" gnome bash /tmp/faro-rig/gnome-share.sh --inside "$c" || failed+=("$c")
    done
    [ ${#failed[@]} = 0 ] || { echo "FAILED: ${failed[*]}"; exit 1; }
    exit 0
fi

. "$R/lib-agent.sh"
RUN=share
standin=$R/log/$RUN.standin.log
agent=$R/log/$RUN.agent.log
bad() {
    echo "FAILED: $1" >&2
    grep '^standin:' "$standin" | uniq -c | tail -25 >&2
    sed 's/\x1b\[[0-9;]*m//g' "$agent" | tail -25 >&2
    exit 1
}
ok() { echo "ok: $1"; }
shell() {
    gdbus call --session --dest org.gnome.Shell --object-path "/org/gnome/$1" --method "org.gnome.$2" "${@:3}"
}
js() { shell Shell Shell.Eval "$1"; }
# The headings of the notifications GNOME shows.
notices() { js 'Main.messageTray.getSources().flatMap(s => s.notifications.map(n => n.title)).join("|")'; }
told() {
    for _ in $(seq 20); do notices | grep -q "$1" && { ok "the member is told: $1"; return; }; sleep 0.2; done
    notices >&2; bad "the member is told: $1"
}
answer() { act "$1" 20 | grep -q "press Share" || bad "the dialog is answered"; }
no_dialog() { act none 1 | grep -q "no dialog" || bad "$1"; ok "$1"; }
# says FILE TEXT SECONDS WHAT: since the last `mark`.
mark() { S0=$(($(wc -l < "$standin") + 1)); A0=$(($(wc -l < "$agent") + 1)); }
since() { if [ "$1" = "$standin" ]; then tail -n "+$S0" "$1"; else tail -n "+$A0" "$1"; fi; }
says() {
    for _ in $(seq $(($3 * 5))); do since "$1" | grep -qF -- "$2" && { ok "$4"; return; }; sleep 0.2; done
    bad "$4"
}
never() { since "$1" | grep -qF -- "$2" && bad "$3"; ok "$3"; }
begin() {
    mkdir -p "$STANDIN_DIR"; touch "$standin" "$agent"; mark
    start $RUN 500
}
frames() { says "$standin" "frame " "$1" "$2"; }

mutter='global.backend.get_remote_access_controller()'

case $2 in
lock)
    begin
    told "Share your screen with Faro"
    answer share
    frames 10 "approved: the screen is captured"
    notices | grep -q "Share your screen" && bad "the notification is gone once the dialog is answered"
    ok "the notification is gone once the dialog is answered"
    for way in locked blank; do
        # Without "Automatic Screen Lock" the lock screen comes up over a blank
        # screen too, and ends the share as a lock does. logind hears nothing.
        [ $way = blank ] && js 'Main.screenShield._settings.set_boolean("lock-enabled", false)' > /dev/null
        mark
        js "$mutter.inhibit_remote_access()" > /dev/null
        if [ $way = locked ]; then shell ScreenSaver ScreenSaver.Lock; else shell ScreenSaver ScreenSaver.SetActive true; fi > /dev/null
        says "$agent" "the screen share ended" 5 "$way: GNOME ends the share"
        says "$agent" "isn't in use" 10 "$way: the agent waits"
        # On this word the service asks for no captures, so none fails. (The
        # stand-in service here goes on asking.)
        says "$standin" "session locked=true" 10 "$way: the service is told that the session is locked"
        sleep 15
        no_dialog "$way for fifteen seconds: no dialog"
        never "$standin" "tamper" "$way: the agent reports nothing"
        grep -q "creation inhibited" "$R/log/portal-gnome.log" && bad "$way: nothing was asked of the portal"
        ok "$way: nothing was asked of the portal"
        mark
        js "$mutter.uninhibit_remote_access()" > /dev/null
        shell ScreenSaver ScreenSaver.SetActive false > /dev/null
        says "$agent" "the screen is shared" 6 "back: the share is restored"
        frames 6 "back: the screen is captured"
        no_dialog "back: no dialog"
        never "$standin" "tamper" "back: nothing is reported"
    done
    ;;
not_running)
    # As systemd's user manager does at a login.
    dbus-update-activation-environment WAYLAND_DISPLAY XDG_CURRENT_DESKTOP XDG_SESSION_TYPE XDG_RUNTIME_DIR
    kill "$PORTAL_PID" "$PORTAL_GNOME_PID"
    sleep 1
    portal() {
        gdbus call --session --dest org.freedesktop.DBus --object-path /org/freedesktop/DBus \
            --method org.freedesktop.DBus.NameHasOwner org.freedesktop.portal.Desktop | grep -q "$1"
    }
    portal false || bad "the portal isn't running"
    begin
    answer share
    portal true || bad "the portal was started"
    ok "the portal was started"
    frames 10 "the screen is captured"
    mark
    pid=$(gdbus call --session --dest org.freedesktop.DBus --object-path /org/freedesktop/DBus \
        --method org.freedesktop.DBus.GetConnectionUnixProcessID org.freedesktop.portal.Desktop | grep -o ' [0-9]*')
    kill $pid
    says "$agent" "the screen is shared" 15 "stopped again while the screen is shared: started, and restored"
    frames 6 "the screen is captured"
    no_dialog "no dialog"
    never "$standin" "tamper" "nothing is reported"
    ;;
unknown_token)
    mkdir -p -m 700 "$STANDIN_DIR"
    echo -n 00000000-0000-4000-8000-000000000000 > "$STANDIN_DIR/token"
    begin
    says "$standin" "tamper WaylandTokenLost" 25 "a token the desktop doesn't know: reported as lost"
    told "Faro can no longer see your screen"
    answer share
    frames 10 "approved again: the screen is captured"
    [ "$(grep -c 'tamper WaylandTokenLost' "$standin")" = 1 ] || bad "reported once"
    ok "reported once"
    ;;
docked)
    # One monitor in use, always at (0, 0); GNOME knows them apart by serial.
    only() { "$RIG_PYTHON" - "$1" << 'EOP' || bad "monitor $1 alone is in use"
import sys
from gi.repository import Gio, GLib
at = ("org.gnome.Mutter.DisplayConfig", "/org/gnome/Mutter/DisplayConfig", "org.gnome.Mutter.DisplayConfig")
bus = Gio.bus_get_sync(Gio.BusType.SESSION)
call = lambda method, args: bus.call_sync(*at, method, args, None, 0, 5000, None)
serial, monitors, _, _ = call("GetCurrentState", None).unpack()
(connector, *who), modes, _ = sorted(monitors)[int(sys.argv[1])]
print("in use:", connector, *who)
one = [(0, 0, 1.0, 0, True, [(connector, modes[0][0], {})])]
call("ApplyMonitorsConfig", GLib.Variant("(uua(iiduba(ssa{sv}))a{sv})", (serial, 1, one, {})))
EOP
    }
    only 0
    begin
    answer share
    frames 10 "the first monitor is shared"
    mark
    only 1
    # GNOME leaves the share of a monitor that is gone open, without a picture.
    # End it, as the next lock does.
    js "$mutter.inhibit_remote_access(); $mutter.uninhibit_remote_access()" > /dev/null
    says "$agent" "asking to share the screen again" 40 "another monitor in its place: GNOME refuses the token"
    told "Faro can no longer see your screen"
    says "$standin" "the desktop changed and is asking again" 10 "the agent knows why, and captures that fail say so"
    sleep 15
    never "$standin" "tamper" "twenty-five seconds after the dialog: nothing is reported"
    answer share
    frames 10 "approved: the screen is captured"
    never "$standin" "tamper" "nothing is reported"
    ;;
left_out)
    begin
    answer one
    frames 10 "one monitor of two is shared"
    told "see all of your screens"
    ;;
esac
kill -TERM "$AGENT"; wait "$AGENT"
echo "agent exit $?; helpers left: $(helpers | wc -l)"
exit 0
