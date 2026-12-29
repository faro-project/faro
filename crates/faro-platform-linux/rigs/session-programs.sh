#!/bin/bash
# The service's look at the programs a session is seen through (docs/LINUX.md
# §5.4), as root, on real desktops of an ordinary user: that it finds nothing
# on them as they are, and each of the ways a member can put something of
# their own there. And the agent's own check of who makes the picture.
#
#   cargo build -p faro-platform-linux --example session_look --example portal_probe
#   cargo test -p faro-platform-linux --test pipewire_stream --no-run
#   sudo rigs/session-programs.sh [CASE...]       about four minutes for all
#
# The cases are the functions below. What the programs printed is kept in
# target/session-programs/<case>/. BUILT names another folder than
# target/debug.
set -u
RIGS=$(cd "$(dirname "$0")" && pwd)
CASES="gnome kde kwin_started_with sway sway_started_with names started_with own_programs own_extension producer"

if [ "${1:-}" != --inside ]; then
    [ "$(id -u)" = 0 ] || { echo "session-programs.sh: needs root" >&2; exit 1; }
    BUILT=$(realpath -e "${BUILT:-$RIGS/../../../target/debug}") || exit 1
    # The newest: cargo leaves the older ones. Where they are depends on the
    # cargo: deps/, or a folder of each below build/.
    MONITOR=$(find "$BUILT/deps" "$BUILT/build" -name 'pipewire_stream-*' -type f -perm -u+x \
        -printf '%T@ %p\n' 2> /dev/null | sort -rn | head -1 | cut -d' ' -f2-)
    export BUILT MONITOR RIG_PASS="BUILT MONITOR ${RIG_PASS:-}"
    export RIG_FILES="$RIGS/session-programs.sh ${RIG_FILES:-}"
    failed=()
    for c in ${@:-$CASES}; do
        desktop=gnome kind=gnome more= kwin= sway=
        case $c in
        gnome | started_with | own_programs | producer) more=install_extension ;;
        kde) desktop=kwin kind=kde ;;
        kwin_started_with) desktop=kwin kind=kde kwin="LD_LIBRARY_PATH=/var/tmp" ;;
        sway) desktop=sway kind=sway ;;
        sway_started_with) desktop=sway kind=sway sway="LD_LIBRARY_PATH=/var/tmp" ;;
        # A desktop of neither kind has the names free.
        names) desktop=xvfb ;;
        own_extension) more='install_extension; own=$(getent passwd $RIG_USER | cut -d: -f6)/.local/share/gnome-shell/extensions
            install -d $own; cp -r /usr/share/gnome-shell/extensions/faro@faro-project.org $own/
            chown -R $RIG_USER $(dirname $(dirname $(dirname $own)))' ;;
        *) echo "no case called $c" >&2; exit 2 ;;
        esac
        echo "== $c"
        look='for k in '$kind$([ "$c" = names ] && echo " kde")'; do "$BUILT/examples/session_look" "$RIG_UID" $k > "$R/log/look.$k.log" 2>&1 & done'
        KWIN_ENV=$kwin SWAY_ENV=$sway KDE_PORTAL=1 RIG_SETUP="$more
$look" RIG_LOG=$RIGS/../../../target/session-programs/$c \
            "$RIGS/rig.sh" "$desktop" bash /tmp/faro-rig/session-programs.sh --inside "$c" || failed+=("$c")
    done
    [ ${#failed[@]} = 0 ] || { echo "FAILED: ${failed[*]}"; exit 1; }
    exit 0
fi

LOOK=$R/log/look.gnome.log
case $2 in k*) LOOK=$R/log/look.kde.log ;; sway*) LOOK=$R/log/look.sway.log ;; esac
bad() { echo "FAILED: $1" >&2; tail -n 20 "$R"/log/look.*.log >&2; exit 1; }
ok() { echo "ok: $1"; }
# finds TEXT WHAT: the last look says exactly this.
finds() {
    for _ in $(seq 100); do
        tail -1 "$LOOK" | grep -qF -- "ms): $1" && [ "$(tail -1 "$LOOK" | sed 's/^.*ms): //')" = "$1" ] &&
            { ok "$2"; return; }
        sleep 0.2
    done
    bad "$2"
}
# logs FROM TEXT WHAT: a look after line FROM has this for the log.
logs() {
    for _ in $(seq 50); do
        tail -n +$(($1 + 1)) "$LOOK" | grep -qF -- "for the log: $2" && { ok "$3"; return; }
        sleep 0.2
    done
    bad "$3"
}
in_order() { finds "in order" "$1"; }
# in the background, until `ready`
hold() {
    : > "$R/log/hold.log"
    "$RIG_PYTHON" "$R/hold.py" "$@" >> "$R/log/hold.log" 2>&1 & HOLD=$!
    for _ in $(seq 50); do grep -q ready "$R/log/hold.log" && return; sleep 0.1; done
    cat "$R/log/hold.log" >&2; bad "hold.py $1"
}
let_go() { kill "$HOLD"; wait "$HOLD" 2> /dev/null; }
pid_of() { pgrep -u "$(id -u)" -x -- "$1" | head -1; }
gone() { for _ in $(seq 50); do kill -0 "$1" 2> /dev/null || return; sleep 0.1; done; }
stop() { local p; p=$(pid_of "$1"); kill "$p"; gone "$p"; }
WRONG="screen sharing service (not the system's):"

# From here on every look has to say so.
as_it_is() {
    in_order "$1 as it is: nothing is found"
    local from; from=$(wc -l < "$LOOK")
    sleep 30
    [ "$(wc -l < "$LOOK")" = "$from" ] || bad "$1: nothing in thirty seconds more"
    ok "$1: nothing in thirty seconds more"
    cat "$LOOK"
}

case $2 in
gnome)
    as_it_is "GNOME"
    # The bus answers and the shell doesn't: the log names the right one.
    from=$(wc -l < "$LOOK")
    kill -STOP "$SHELL_PID"
    finds "not known" "a GNOME Shell that doesn't answer"
    kill -CONT "$SHELL_PID"
    logs "$from" "Faro's extension in GNOME Shell couldn't be looked at" "the log says that it was the shell"
    tail -n +$((from + 1)) "$LOOK" | grep -q "for the log: D-Bus" && bad "and not the bus"
    in_order "GNOME Shell as it was"
    ;;
kde)
    as_it_is "KDE"
    # That its portal was looked at.
    portal=$(echo /usr/lib/*/libexec/xdg-desktop-portal-kde)
    pkill -u "$(id -u)" -f -- "^$portal"; sleep 1
    LD_LIBRARY_PATH=$HOME/lib "$portal" > "$R/log/portal-kde2.log" 2>&1 & sleep 2
    finds "screen sharing service (started with LD_LIBRARY_PATH): KDE's desktop portal" "KDE's portal with a library folder of the member's"
    ;;
kwin_started_with)
    # It has a file capability, so no debugger of the member's gets to it,
    # and the loader ignores this; the member set it all the same.
    finds "screen sharing service (started with LD_LIBRARY_PATH): KWin" "KWin with a library folder that others can write to"
    ;;
sway)
    as_it_is "sway"
    # One in its window, of the member's own making: theirs to run.
    mkdir "$R/own" && cp /usr/bin/sway "$R/own/sway"
    printf 'xwayland disable\n' > "$R/own/conf"
    env -u SWAYSOCK "$R/own/sway" --config "$R/own/conf" > "$R/log/own.log" 2>&1 & own=$!
    sleep 5
    in_order "a sway of the member's in another place"
    kill $own
    ;;
sway_started_with)
    finds "screen sharing service (started with LD_LIBRARY_PATH): sway" "sway with a library folder that others can write to"
    ;;
names)
    # Without it the look isn't complete, and this desktop has none.
    pipewire > "$R/log/pipewire.log" 2>&1 &
    in_order "no name is held"
    while read -r name what; do
        LOOK=$R/log/look.gnome.log
        case $name in *kde* | *KWin) LOOK=$R/log/look.kde.log ;; esac
        in_order "$name is free"
        hold name "$name"
        finds "$WRONG $what" "$name held by a Python program"
        let_go
        in_order "$name let go"
    done << 'NAMES'
org.freedesktop.portal.Desktop desktop portal
org.freedesktop.impl.portal.desktop.gnome GNOME's desktop portal
org.freedesktop.impl.portal.desktop.kde KDE's desktop portal
org.gnome.Shell GNOME Shell
org.faro-project.Shell GNOME Shell
org.kde.KWin KWin
NAMES
    ;;
started_with)
    in_order "GNOME as it is"
    lib=$HOME/mine.so
    cp "$(ls /usr/lib/*/libz.so.1 | head -1)" "$lib"
    with="screen sharing service (started with"
    stop xdg-desktop-por  # comm holds 15 characters
    stop xdg-desktop-por 2> /dev/null
    bash "$R/portal-gnome.sh" & sleep 1
    LD_PRELOAD=$lib bash "$R/portal.sh" & sleep 1
    finds "$with LD_PRELOAD): desktop portal" "the portal with a library of the member's"
    kill "$(pgrep -f -- '^/usr/libexec/xdg-desktop-portal$')"; sleep 1
    LD_PRELOAD=$(ls /usr/lib/*/libz.so.1 | head -1) bash "$R/portal.sh" & sleep 1
    in_order "the portal with a library of root's"
    logs 0 "desktop portal was started with LD_PRELOAD" "the log says so"
    stop wireplumber
    SPA_PLUGIN_DIR=$HOME/spa:$(ls -d /usr/lib/*/spa-0.2) wireplumber > "$R/log/wireplumber2.log" 2>&1 & sleep 2
    finds "$with SPA_PLUGIN_DIR): PipeWire's session manager" "WirePlumber with plugins of the member's"
    stop wireplumber; wireplumber > "$R/log/wireplumber3.log" 2>&1 & sleep 1
    in_order "WirePlumber as it was"
    stop pipewire
    mkdir -p "$HOME/pw"; cp /usr/share/pipewire/pipewire.conf "$HOME/pw/"
    PIPEWIRE_CONFIG_DIR=$HOME/pw pipewire > "$R/log/pipewire2.log" 2>&1 & sleep 2
    pgrep -x wireplumber > /dev/null || { wireplumber > "$R/log/wireplumber4.log" 2>&1 & }
    finds "$with PIPEWIRE_CONFIG_DIR): PipeWire" "PipeWire with settings of the member's"
    stop pipewire; pipewire > "$R/log/pipewire3.log" 2>&1 & sleep 1
    in_order "PipeWire as it was"
    hold trace "$SHELL_PID"
    finds "screen sharing service (being debugged): GNOME Shell" "GNOME Shell with a debugger"
    let_go
    in_order "the debugger gone"
    ;;
own_programs)
    in_order "GNOME as it is"
    stop pipewire
    cp /usr/bin/pipewire "$HOME/pipewire"
    "$HOME/pipewire" > "$R/log/pipewire2.log" 2>&1 & sleep 1
    finds "$WRONG PipeWire" "a copy of PipeWire in the member's home"
    stop pipewire
    hold socket "$XDG_RUNTIME_DIR/pipewire-0"
    finds "$WRONG PipeWire" "a Python program at PipeWire's socket"
    let_go
    rm -f "$XDG_RUNTIME_DIR"/pipewire-0*
    pipewire > "$R/log/pipewire3.log" 2>&1 & sleep 1
    in_order "PipeWire as it was"
    # The bus: this program takes the place, and the old one goes on unseen.
    mv "$XDG_RUNTIME_DIR/bus" "$XDG_RUNTIME_DIR/old"
    hold socket "$XDG_RUNTIME_DIR/bus"
    finds "$WRONG D-Bus | not all known" "a Python program at the bus's socket"
    let_go
    mv "$XDG_RUNTIME_DIR/old" "$XDG_RUNTIME_DIR/bus"
    in_order "the bus as it was"
    ;;
own_extension)
    finds "GNOME Shell extension (not Faro's copy)" "a copy of the extension in the member's home"
    ;;
producer)
    in_order "GNOME as it is"
    # The desktop's own picture first.
    probe="$BUILT/examples/portal_probe --repeat 3 --interval 1 --wait 40"
    $probe > "$R/log/real.log" 2>&1 & PROBE=$!
    "$RIG_PYTHON" "$R/act.py" share 20 > "$R/log/act.log" 2>&1
    wait $PROBE
    grep -q "1280x720\|frame\|Granted" "$R/log/real.log" && ! grep -q "not the system" "$R/log/real.log" ||
        { cat "$R/log/real.log" >&2; bad "GNOME's own picture is taken"; }
    grep -q "quarters" "$R/log/real.log" || { cat "$R/log/real.log" >&2; bad "GNOME's own picture is taken"; }
    ok "GNOME's own picture is taken"
    "$MONITOR" --ignored --exact a_monitor_of_the_member_s_own --nocapture > "$R/log/monitor.log" 2>&1 & sleep 2
    node=$(sed -n 's/.*node \([0-9]*\)$/\1/p' "$R/log/monitor.log")
    [ -n "$node" ] || { cat "$R/log/monitor.log" >&2; bad "the member's monitor"; }
    pkill -f -- '^/usr/libexec/xdg-desktop-portal'; sleep 1
    hold backend "$node" 640 480
    bash "$R/portal.sh" & sleep 2
    finds "$WRONG GNOME's desktop portal" "a Python program as GNOME's part of the portal"
    $probe > "$R/log/false.log" 2>&1
    grep -q "not the system's desktop" "$R/log/false.log" && ! grep -q "quarters" "$R/log/false.log" ||
        { cat "$R/log/false.log" >&2; bad "the picture it offers is not taken"; }
    ok "the picture it offers is not taken"
    ;;
esac
