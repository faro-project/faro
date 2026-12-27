#!/bin/bash
# Faro's KDE backend on a real KWin, as an ordinary user: what must be
# captured, what must not bring up a dialog, and what a member can take away
# (docs/LINUX.md §6.3, §7.1, §8.1). kde_probe stands in for the agent, which
# has the same code.
#
#   cargo build -p faro-platform-linux --examples
#   sudo rigs/kde-capture.sh [PART...]       (default: every part)
#
# Needs, besides rig.sh's: libkf5service-bin (kbuildsycoca5), libcap2-bin,
# xwayland, xterm, x11-utils and zenity.
set -u
RIGS=$(cd "$(dirname "$0")" && pwd)
PARTS=(screens replaced shadowed reworded linked impostor unloaded gone xwayland)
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
        KDE_XWAYLAND=$([ "$part" = xwayland ] && echo 1) \
        KWIN_HOME=$([ "$part" = linked ] && echo 1) \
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
reworded)
    # Files of the member's that look as if they let the program see the
    # screen, or don't look like it is about it, and KDE reads as a refusal.
    data=$HOME/.local/share
    own=$data/applications
    faro=org.faro-project.Faro.desktop
    packaged=/usr/share/applications/$faro
    key=X-KDE-DBUS-Restricted-Interfaces
    mine='[Desktop Entry]\nType=Application\nName=Mine\nExec='
    # Links to the program, whose names say nothing of it.
    links=$HOME/links
    mkdir -p "$links"
    for name in plain 'q"y' $'t\ty' é; do ln -s "$probe" "$links/$name"; done
    # Of two entries for one program KWin takes either. So there are twenty
    # beside the package's, and other ones until KWin takes one of them.
    beside() {
        for n in $(seq 20); do
            f=$own/$1-$n.desktop
            case $how in
            quotes) printf "$mine\"$R\"/own/kde_probe\n" ;;
            heading) printf "[Desktop Entry]x\nName=Mine\nExec=$probe\n" ;;
            undeleted) printf "$mine$probe\nHidden=true\nHidden[C]=false\n" ;;
            large) printf '[Desktop Entry]\nName=Mine\n#'; head -c 300000 /dev/zero | tr '\0' x; printf "\nExec=$probe\n" ;;
            deep) mkdir -p "$own/a/b/c/d/e" && f=$own/a/b/c/d/e/$1-$n.desktop; printf "$mine$probe\n" ;;
            escaped) printf "$mine"; printf '%s\n' "${probe//e/\\x65}" ;;
            variable) printf "[Desktop Entry]\nName=Mine\nExec[\$e]=${probe/probe/pr\$\{NOPE\}obe}\n" ;;
            # A link, in a line that is easily read otherwise than KDE does.
            "empty word") printf "$mine\"\" $links/plain\n" ;;
            "three quotes") printf "$mine$links/q\"\"\"y\n" ;;
            tab) printf "$mine"; printf '"%s/t\\ty"\n' "$links" ;;
            bytes) printf "$mine"; printf '%s/\\xc3\\xa9\n' "$links" ;;
            "carriage return") printf "$mine$links/pl\rain\n" ;;
            # KWin runs in / here.
            relative) printf "$mine${links#/}/plain\n" ;;
            service) f=$data/kservices5/$1-$n.desktop; printf "[Desktop Entry]\nType=Service\nServiceTypes=Application\nName=$1-$n\nExec=$probe\n" ;;
            esac > "$R/entry"
            mv "$R/entry" "$f"
        done
    }
    for how in copy NotShowIn separator "second group" subdirectory \
        quotes heading undeleted large deep escaped variable service \
        "empty word" "three quotes" tab bytes "carriage return" relative; do
        for try in 1 2 3 4 5; do
            rm -rf "$own" "$data/kservices5" && mkdir -p "$own/org.faro" "$data/kservices5"
            case $how in
            copy) cp "$packaged" "$own/$faro" ;;
            NotShowIn) { cat "$packaged"; echo "NotShowIn=KDE;"; } > "$own/$faro" ;;
            separator) sed "s/^$key=.*/&;x/" "$packaged" > "$own/$faro" ;;
            "second group") { cat "$packaged"; printf '[X]\na=b\n[Desktop Entry]\n%s=none\n' $key; } > "$own/$faro" ;;
            subdirectory) printf "$mine/bin/true\n" > "$own/org.faro/project.Faro.desktop" ;;
            *) beside $try ;;
            esac
            kbuildsycoca5 > /dev/null 2>&1
            "$probe" --repeat 4 --interval 1 --kwin-again 1 > "$R/out" 2>&1
            grep -q "it refuses this program" "$R/out" && break
            case $how in copy | NotShowIn | separator | "second group" | subdirectory) break ;; esac
            echo "$how: KWin took the package's entry, once more"
        done
        if [ "$how" = copy ]; then
            has "a copy of the package's file takes nothing away" "2 frame(s) from KWin"
            hasnt "and is not reported" "tamper:"
        else
            has "$how: KWin refuses" "it refuses this program"
            has "$how: it is reported" "tamper.*kwin_screenshot"
        fi
    done
    ;;
linked)
    # KWin runs in the member's folder, as in a session. A link there by the
    # name of a system's program makes the system's entry one for the probe,
    # with no desktop file of the member's.
    look() { "$probe" --repeat 4 --interval 1 --kwin-again 1 > "$R/out" 2>&1; }
    kbuildsycoca5 > /dev/null 2>&1
    look
    has "without a link KWin gives the screen" "2 frame(s) from KWin"
    # Of two entries for one program KWin takes either, by an order that KDE
    # makes anew with its cache.
    for name in zenity kcmshell5; do
        ln -s "$probe" "$HOME/$name"
        for _ in $(seq 12); do
            look
            grep -q "it refuses this program" "$R/out" && break
            echo "$name: KWin took the package's entry, once more"
            kbuildsycoca5 --noincremental > /dev/null 2>&1
        done
        has "~/$name: KWin refuses" "it refuses this program"
        has "~/$name: it is reported" "tamper.*kwin_screenshot"
        rm "$HOME/$name"
        look
        has "~/$name: it is over without the link" "2 frame(s) from KWin"
        hasnt "~/$name: and no longer reported" "tamper:"
    done
    [ -z "$(find "$HOME" -name '*.desktop')" ] && ok "all without a desktop file of the member's" ||
        no "all without a desktop file of the member's"
    # So much to look through that it takes more than a minute counts too: 300
    # links to one file, which cost the member nothing, where KDE doesn't look.
    # KWin refuses for a menu without programs, which Faro doesn't know of.
    exports=$HOME/.local/share/flatpak/exports/share/applications
    mkdir -p "$exports" "$HOME/.config/menus"
    printf '<Menu><Name>Applications</Name></Menu>\n' > "$HOME/.config/menus/${XDG_MENU_PREFIX:-}applications.menu"
    kbuildsycoca5 > /dev/null 2>&1
    look
    has "a menu without programs: KWin refuses" "it refuses this program"
    hasnt "and it is only logged, as documented" "tamper.*kwin_screenshot"
    yes 'Exec=\qa' | head -c 16000000 > "$HOME/junk"
    for n in $(seq 300); do ln -s "$HOME/junk" "$exports/$n.desktop"; done
    "$probe" --repeat 150 --interval 1 --kwin-again 1 > "$R/out" 2>&1 & pid=$!
    if wait_for "tamper.*kwin_screenshot" 150; then ok "with more than can be looked through it is reported"
    else no "with more than can be looked through it is reported"; cat "$R/out"; fi
    kill $pid; wait $pid 2> /dev/null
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
unloaded)
    # A program of the member's unloads Faro's script every second.
    zenity --info --title Window --text x > /dev/null 2>&1 & window=$!
    "$probe" --front 100 --look-back 40 > "$R/out" 2>&1 & pid=$!
    wait_for "app zenity"
    script() { gdbus call --session -d org.kde.KWin -o /Scripting -m "org.kde.kwin.Scripting.$1" faro-window-in-front; }
    unload() { script unloadScript; }
    unload > /dev/null
    sleep 14
    hasnt "a script unloaded once is no news" "tamper:"
    [ "$(script isScriptLoaded)" = "(true,)" ] && ok "and it is loaded again" || { no "and it is loaded again"; cat "$R/out"; }
    for _ in $(seq 24); do unload > /dev/null; sleep 1; done
    wait_for "tamper:.*kwin_script" 5 && ok "one unloaded again and again is reported" || { no "one unloaded again and again is reported"; cat "$R/out"; }
    wait_for "restored:.*kwin_script" 60 && ok "and that it is back" || { no "and that it is back"; cat "$R/out"; }
    [ "$(grep -c "tamper:" "$R/out")" = 1 ] && ok "once" || no "once"
    tail -1 "$R/out"
    kill $window; wait $pid
    ;;
gone)
    # The script is kept off, and then KWin goes: that is no "back on",
    # however long it lasts.
    "$probe" --front 75 --look-back 25 > "$R/out" 2>&1 & pid=$!
    sleep 4
    for _ in $(seq 30); do
        gdbus call --session -d org.kde.KWin -o /Scripting -m org.kde.kwin.Scripting.unloadScript faro-window-in-front > /dev/null
        grep -q "tamper:.*kwin_script" "$R/out" && break
        sleep 1
    done
    has "a script kept off is reported" "tamper:.*kwin_script"
    kill "$SHELL_PID"
    wait $pid
    hasnt "and not said to be back while there is no KWin" "restored:"
    ;;
xwayland)
    # An X11 window that says it is another program's.
    sleep 200 & other=$!
    for _ in $(seq 100); do [ -e /tmp/.X11-unix/X0 ] && break; sleep 0.1; done
    export DISPLAY=:0
    dbus-monitor --session "interface='org.faro_project.KWinScript1'" > "$R/said" 2> /dev/null & monitor=$!
    xterm -T liar -e sleep 200 2> /dev/null & window=$!
    for _ in $(seq 100); do id=$(xprop -root _NET_ACTIVE_WINDOW | grep -o '0x[0-9a-f]*'); [ -n "$id" ] && [ "$id" != 0x0 ] && break; sleep 0.1; done
    xprop -id "$id" -f _NET_WM_PID 32c -set _NET_WM_PID $other
    "$probe" --front 5 > "$R/out" 2>&1
    has "an X11 window's program is the X server's word" "app xterm (.*), process $window,"
    hasnt "and never another" "process $other,"
    # What KWin's script itself was told.
    if grep -q "string \"$other\"" "$R/said"; then ok "though KWin believes the window ($(kwin_wayland --version))"
    elif grep -q "string \"$window\"" "$R/said"; then ok "and KWin knows it too ($(kwin_wayland --version))"
    else no "KWin tells a process"; fi
    kill $window $monitor $other
    ;;
*) no "no such part: $2" ;;
esac
exit $bad
