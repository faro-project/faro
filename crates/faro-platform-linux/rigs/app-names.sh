#!/bin/bash
# What Faro calls the app in front (docs/LINUX.md §7.1), on each desktop with
# real programs, as an ordinary user: the same program must have the same id
# and name on each, and none behind a lock. The probes stand in for the
# agent, which has the same code.
#
#   cargo build -p faro-platform-linux --examples
#   sudo rigs/app-names.sh [xvfb|kwin|gnome...]     about a minute each
#
# Needs, besides rig.sh's: gir1.2-gtk-3.0 gir1.2-gtk-4.0 weston; and for
# KWin's lock screen the package layer-shell-qt, without which that part is
# left out. BUILT names another folder than target/debug for the probes.
set -u
RIGS=$(cd "$(dirname "$0")" && pwd)
if [ "${1:-}" != --inside ]; then
    [ "$(id -u)" = 0 ] || { echo "app-names.sh: needs root" >&2; exit 1; }
    BUILT=$(realpath -e "${BUILT:-$RIGS/../../../target/debug}") || exit 1
    export BUILT RIG_PASS="BUILT ${RIG_PASS:-}" RIG_FILES="$RIGS/app-names.sh ${RIG_FILES:-}"
    before=${RIG_SETUP:-}
    failed=()
    [ $# -gt 0 ] || set -- xvfb kwin gnome
    for d in "$@"; do
        setup='printf "[Desktop Entry]\nType=Application\nName=My Diary\nName[de]=Tagebuch\nExec=x\n" \
            > /usr/share/applications/org.example.Diary.desktop'
        [ "$d" = gnome ] && setup+='; install_extension'
        echo "== $d"
        GNOME_LOCK=1 KDE_LOCK=1 RIG_SETUP="$before
$setup" RIG_LOG=$RIGS/../../../target/app-names/$d \
            "$RIGS/rig.sh" "$d" bash /tmp/faro-rig/app-names.sh --inside "$d" || failed+=("$d")
    done
    [ ${#failed[@]} = 0 ] || { echo "FAILED: ${failed[*]}"; exit 1; }
    exit 0
fi

desktop=$2
bad=0
# probe [ROUNDS SECONDS] says "id (name)" or "no app", by the last thing the
# probe says of the front. A probe that fails, or says neither, is neither.
probe() {
    local all last
    all=$(case $desktop in
        xvfb) "$BUILT/examples/x11_probe" --repeat "${1:-2}" --interval "${2:-1}" ;;
        kwin) "$BUILT/examples/kde_probe" --front 3 ;;
        gnome) "$R/in-group" scope "$BUILT/examples/gnome_probe" --repeat 3 --interval 1 ;;
        esac 2>> "$R/log/probe.log") || { echo "the probe failed ($?)"; return; }
    echo "$all" >> "$R/log/probe.log"
    # Each probe's two sentences.
    last=$(grep -E ': app |in front' <<< "$all" | tail -1)
    case $last in
    *"in front: nothing reported" | *": no app in front, or "*) echo "no app" ;;
    *) grep -o '[^ ]* ([^)]*)' <<< "$last" | head -1 | grep . || echo "the probe said nothing of the front" ;;
    esac
}
# is EXPECTED WHAT [ROUNDS SECONDS]
is() {
    local said
    said=$(probe "${@:3}")
    if [ "$said" = "$1" ]; then echo "ok: $2: $1"
    else echo "NOT OK: $2: $said, not $1"; bad=1; fi
}
# opens EXPECTED WHAT COMMAND...
opens() {
    local expected=$1 what=$2
    shift 2
    "$@" > /dev/null 2>> "$R/log/windows.log" &
    sleep 3
    is "$expected" "$what"
    kill $!
    wait $! 2> /dev/null
    sleep 1
}

window=$R/window.py
opens "zenity (zenity)" "zenity" zenity --info --text x
opens "window.py (window.py)" "a script" "$RIG_PYTHON" "$window" 3
opens "org.example.Diary (My Diary)" "a script with a desktop file" "$RIG_PYTHON" "$window" 4 org.example.Diary
if [ "$desktop" = xvfb ]; then
    opens "weston (Weston Compositor)" "weston in a window" weston --backend=x11-backend.so --idle-time=0
else
    opens "weston-simple-shm (org.freedesktop.weston.simple-shm)" "a weston client" weston-simple-shm
fi

# A Firefox as far as the agent can see: a program of that name, in the
# places Tor Browser's lies in and elsewhere.
firefox() {
    mkdir -p "$HOME/$1"
    cp "$(realpath "$(command -v "$RIG_PYTHON")")" "$HOME/$1/firefox.real"
    cp "$window" "$HOME/$1/$2"
    program=$HOME/$1/firefox.real script=$HOME/$1/$2
}
firefox tor-browser/Browser "Something else"
opens "org.torproject.torbrowser (Tor Browser)" "Tor Browser's folder" env PYTHONHOME=/usr "$program" "$script" 3
firefox moved "Tor Browser"
opens "org.torproject.torbrowser (Tor Browser)" "a Firefox that says it is Tor Browser" env PYTHONHOME=/usr "$program" "$script" 3
firefox other firefox
opens "firefox.real (firefox)" "another Firefox" env PYTHONHOME=/usr "$program" "$script" 3

# Behind a lock, with the window still open.
zenity --info --text x > /dev/null 2>&1 &
sleep 3
is "zenity (zenity)" "before the lock"
case $desktop in
xvfb)
    hint() {
        gdbus call --system --dest org.freedesktop.login1 --object-path /org/freedesktop/login1/session/c1 \
            --method org.freedesktop.DBus.Mock.UpdateProperties org.freedesktop.login1.Session \
            "{'LockedHint': <$1>}" > /dev/null
    }
    hint true ;;
kwin)
    if ls /usr/lib/*/qt5/plugins/wayland-shell-integration/liblayer-shell.so > /dev/null 2>&1; then
        gdbus call --session --dest org.kde.KWin --object-path /ScreenSaver \
            --method org.freedesktop.ScreenSaver.Lock > /dev/null
    else
        echo "left out: KWin's lock screen (layer-shell-qt is not installed)"
        exit $bad
    fi ;;
gnome)
    shield() {
        gdbus call --session --dest org.gnome.Shell --object-path /org/gnome/ScreenSaver \
            --method org.gnome.ScreenSaver.SetActive "$1" > /dev/null
    }
    shield true ;;
esac
sleep 4
is "no app" "behind the lock"
case $desktop in
xvfb)
    # A service that doesn't believe the lock goes on asking for pictures.
    is "zenity (zenity)" "behind a lock with captures going on" 4 5
    hint false ;;
kwin)
    # loginctl unlock-session
    gdbus call --system --dest org.freedesktop.login1 --object-path /org/freedesktop/login1/session/c1 \
        --method org.freedesktop.DBus.Mock.EmitSignal org.freedesktop.login1.Session Unlock "" "[]" > /dev/null ;;
gnome) shield false ;;
esac
sleep 4
is "zenity (zenity)" "after it"
exit $bad
