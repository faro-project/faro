#!/bin/bash
# The real agent's screen share on the real GNOME Shell and its portal, as an
# ordinary user (docs/LINUX.md §6.5): what a lock does to it, a portal that
# isn't running, a token the desktop doesn't know, a laptop docked with its lid
# closed (another monitor in the place of the first), a monitor that is left
# out, a screen on which nothing moves, and what the member is told.
#
#   cargo build -p faro-agent --features dev
#   cargo build -p faro-platform-linux --example standin_service
#   sudo rigs/gnome-share.sh [CASE...]         about twelve minutes for all
#
# The cases are the functions below. What the programs printed is kept in
# target/gnome-share/<case>/. BUILT names another folder than target/debug.
#
# A GNOME Shell without a screen has a lock screen (GNOME_LOCK) and leaves out
# one thing that a real one does as it locks: telling Mutter to end every
# screen share and allow none (`inhibit_remote_access`). `lock` tells it.
set -u
RIGS=$(cd "$(dirname "$0")" && pwd)
CASES="lock not_running unknown_token docked left_out plugged streams still"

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
        docked | left_out | plugged | streams | still) monitors="1280x720 1024x768" ;;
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

cancel_dialog() { act cancel 20 | grep -q "press Cancel" || bad "the dialog is cancelled"; }
both() {
    says "$standin" "frame 768x432" "$1" "$2: the first"
    says "$standin" "frame 768x576" "$1" "$2: the second"
}
# use NUMBER...: only these monitors are in use, from left to right, as when
# others are unplugged. GNOME knows them apart by serial number.
use() { "$RIG_PYTHON" - "$@" << 'EOP' || bad "monitors $* are in use"
import sys
from gi.repository import Gio, GLib
at = ("org.gnome.Mutter.DisplayConfig", "/org/gnome/Mutter/DisplayConfig", "org.gnome.Mutter.DisplayConfig")
bus = Gio.bus_get_sync(Gio.BusType.SESSION)
call = lambda method, args: bus.call_sync(*at, method, args, None, 0, 5000, None)
serial, monitors, _, _ = call("GetCurrentState", None).unpack()
monitors.sort()
x, layout = 0, []
for n in sys.argv[1:]:
    (connector, *_), modes, _ = monitors[int(n)]
    layout.append((x, 0, 1.0, 0, x == 0, [(connector, modes[0][0], {})]))
    x += modes[0][1]
call("ApplyMonitorsConfig", GLib.Variant("(uua(iiduba(ssa{sv}))a{sv})", (serial, 1, layout, {})))
EOP
    echo "in use: monitors $*"
}
# Each monitor in one colour, another one every half second.
paint() {
    js "const {St, GLib} = imports.gi; let n = 0;
        const all = Main.layoutManager.monitors.map(m => {
            const w = new St.Widget({x: m.x, y: m.y, width: m.width, height: m.height});
            Main.uiGroup.add_child(w); return w; });
        const step = () => { n = (n + 1) % 50; all.forEach(w => w.style = 'background-color: rgb(' + (100 + 3 * n) + ', 0, 0)'); return true; };
        step(); GLib.timeout_add(0, 500, step); 'painted'" | grep -q painted || bad "the monitors are painted"
}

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
    says "$standin" "over WaylandTokenLost" 5 "and said to be over"
    ;;
docked)
    use 0
    begin
    answer share
    frames 10 "the first monitor is shared"
    mark
    use 1
    # GNOME leaves the share of a monitor that is gone open, with its last
    # picture. The agent sees it at its next look, thirty seconds apart, and
    # waits thirty more for the monitor to come back.
    says "$agent" "asking to share the screen again" 80 "another monitor in its place: GNOME refuses the token"
    told "Faro can no longer see your screen"
    says "$standin" "the desktop changed and is asking again" 10 "the agent knows why, and captures that fail say so"
    sleep 15
    never "$standin" "tamper" "twenty-five seconds after the dialog: nothing is reported"
    answer share
    says "$standin" "frame 768x576" 10 "approved: the other monitor is captured"
    never "$standin" "tamper" "nothing is reported"
    ;;
left_out)
    begin
    answer one
    frames 10 "one monitor of two is shared"
    says "$standin" "tamper CaptureFailing" 20 "the other one is reported"
    says "$agent" "share the screens left out, too" 50 "GNOME is asked for it"
    told "see all of your screens"
    mark
    frames 5 "the first share goes on"
    never "$agent" "the screen share ended" "it was not ended"
    # A lock while the dialog waits ends the first share, not the question.
    js "$mutter.inhibit_remote_access()" > /dev/null
    says "$agent" "the screen share ended" 5 "a lock ends it"
    js "$mutter.uninhibit_remote_access()" > /dev/null
    says "$agent" "the screen is shared" 20 "back: the first share is restored, by its own token"
    never "$agent" "asking to share the screen again" "nobody was asked for it"
    answer all
    says "$agent" "the screen is shared anew" 10 "chosen as well: the second share takes over"
    mark
    frames 5 "a monitor is captured"
    both 10 "both monitors are captured"
    says "$standin" "over CaptureFailing" 10 "none is missing any more, and that is said"
    ;;
plugged)
    use 0
    begin
    answer share
    frames 10 "the one monitor is shared"
    mark
    use 0 1
    says "$agent" "share the screens left out, too" 80 "one is plugged in: GNOME is asked for it"
    cancel_dialog
    says "$agent" "still not shared" 10 "declined"
    mark
    frames 5 "the first share goes on"
    never "$standin" "permission Denied" "the permission stays"
    says "$agent" "share the screens left out, too" 100 "a minute later it is asked again"
    answer all
    both 10 "both monitors are captured"
    grep -q token "$standin" || bad "the new token is kept"
    use 0
    sleep 35
    mark
    sleep 10
    never "$standin" "frame 768x576" "unplugged: its last picture is not handed out"
    frames 5 "the other one is captured"
    never "$standin" "tamper" "nothing is reported"
    no_dialog "no dialog"
    use 0 1
    says "$standin" "frame 768x576" 40 "plugged in again: captured, in the same share"
    no_dialog "no dialog"
    # The monitors change places. GNOME ends the share.
    mark
    use 1 0
    says "$agent" "the screen is shared" 20 "they change places: the share is made again"
    both 10 "both monitors are captured"
    no_dialog "no dialog"
    mark
    use 0
    sleep 35
    js "$mutter.inhibit_remote_access(); $mutter.uninhibit_remote_access()" > /dev/null
    says "$agent" "asking to share the screen again" 40 "unplugged, and then a lock: GNOME refuses the token"
    answer share
    frames 10 "approved: the monitor that is left is captured"
    ;;
streams)
    begin
    paint
    answer all
    both 10 "both monitors are shared"
    changes() { # changes SECONDS WHAT: both pictures are others than now
        mark; sleep "$1"
        for size in 768x432 768x576; do
            [ "$(since "$standin" | grep "frame $size" | sort -u | wc -l)" -gt 2 ] || bad "$2: $size"
        done
        ok "$2"
    }
    changes 10 "both pictures change"
    # What a program of the member's may do, as `pw-metadata` and others do it.
    links() { pw-link -l -I | awk '$2 == "|->" { print $1, from, $3; next } { from = $1 }'; }
    read -r link from into <<< "$(links | head -1)"
    read -r _ other _ <<< "$(links | tail -1)"
    stream() { pw-cli info "$1" | sed -n 's/.*node.id = "\(.*\)"/\1/p'; }
    pw-metadata "$(stream "$into")" target.node "$(stream "$other")" > /dev/null
    sleep 2
    [ "$(links | grep -c "$other")" = 1 ] || bad "asked to move a stream to the other monitor: it stays"
    ok "asked to move a stream to the other monitor: it stays"
    changes 10 "both pictures change"
    mark
    pw-link "$other" "$into"
    says "$agent" "linked to something that isn't its monitor" 5 "linked to the other monitor by hand: the stream is ended"
    says "$agent" "the screen is shared" 40 "the share is made again"
    both 10 "both monitors are captured"
    paused() { read -r _ from _ <<< "$(links | head -1)"; pw-cli c "$(stream "$from")" Pause '{}' > /dev/null; }
    paused
    sleep 14
    changes 10 "one monitor's node was paused: its picture still changes"
    for p in pipewire wireplumber xdg-desktop-portal; do
        pid=$(pgrep -u "$USER" -f "^([^ ]*/)?$p\$" | head -1)
        kill -STOP "$pid" || bad "$p is there to stop"
        case $p in
        pipewire) mark; says "$standin" "PipeWire does not answer" 10 "$p stopped: captures fail" ;;
        *) changes 10 "$p stopped: the pictures go on" ;;
        esac
        kill -CONT "$pid"
    done
    sleep 5
    changes 10 "all go on: the pictures too"
    ;;
still)
    # Nothing moves: each picture is asked for again when it is ten seconds
    # old, and no capture fails.
    begin
    answer all
    both 10 "both monitors are shared"
    says "$agent" "sends the picture of a still screen when asked" 60 "GNOME is found to send them again"
    mark
    sleep 60
    [ "$(since "$standin" | grep -c "frame 768x432")" -ge 20 ] || bad "a minute of captures"
    [ "$(since "$standin" | grep -c "frame 768x576")" -ge 20 ] || bad "a minute of captures"
    ok "a minute of captures"
    never "$standin" "fail" "none of them failed"
    never "$agent" "screen stream" "no stream ended"
    ;;
esac
kill -TERM "$AGENT"; wait "$AGENT"
echo "agent exit $?; helpers left: $(helpers | wc -l)"
exit 0
