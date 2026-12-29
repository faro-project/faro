#!/bin/bash
# Runs the kit for testers (installers/linux/tester-kit/faro-kit) on the
# desktops without a screen, with a script in the place of the person: that it
# gets through, finds what is so on each, and writes down no name, title,
# address or token.
#
#   cargo build -p faro-platform-linux --examples
#   sudo rigs/tester-kit.sh [xvfb|kwin|gnome|sway...]    one to two minutes each
#
# What a desktop without a screen can't do is skipped, as a person may:
# suspending, unplugging, a browser, and on KWin its lock and the share (its
# dialog can't be answered in rig.sh). systemd isn't there either, so the
# command that puts a probe in an agent's group is not the kit's own.
# The results are kept in target/tester-kit-runs/<desktop>.txt.
set -u
RIGS=$(cd "$(dirname "$0")" && pwd)
if [ "${1:-}" != --inside ]; then
    [ "$(id -u)" = 0 ] || { echo "tester-kit.sh: needs root" >&2; exit 1; }
    REPO=$(realpath -e "$RIGS/../../..") || exit 1
    BUILT=$(realpath -e "${BUILT:-$REPO/target/debug}") || exit 1
    "$REPO/installers/linux/build-tester-kit.sh" --dev --probes "$BUILT/examples" || exit 1
    mkdir -p "$REPO/target/tester-kit-runs" || exit 1
    failed=()
    [ $# -gt 0 ] || set -- xvfb kwin gnome sway
    for d in "$@"; do
        case $d in
        xvfb | sway) setup=: lock=0 ;;
        kwin) setup='allow_capture /tmp/faro-rig/kit/bin/kde_probe' lock=0 ;;
        gnome) setup=install_extension lock=1 ;;
        *) echo "tester-kit.sh: no desktop called $d" >&2; exit 2 ;;
        esac
        echo "== $d"
        log=$REPO/target/tester-kit-runs/log-$d
        kit=$(echo "$REPO"/target/tester-kit/faro-tester-kit-*.tar.gz)
        RIG_SETUP=$setup GNOME_LOCK=$lock RIG_FILES="$RIGS/tester-kit.sh $kit" RIG_LOG=$log \
            "$RIGS/rig.sh" "$d" bash /tmp/faro-rig/tester-kit.sh --inside "$d" || failed+=("$d")
        cp "$log/results.txt" "$REPO/target/tester-kit-runs/$d.txt"
    done
    [ ${#failed[@]} = 0 ] || { echo "FAILED: ${failed[*]}"; exit 1; }
    exit 0
fi

desktop=$2
shell() { gdbus call --session --dest "org.gnome.$1" --object-path "/org/gnome/$1" --method "org.gnome.$1.$2" "${@:3}" > /dev/null; }
window() { zenity --info --title "Secret title $1" --text x > /dev/null 2>&1 & }
hint() { busctl call org.freedesktop.login1 /org/freedesktop/login1/session/c1 \
    org.freedesktop.login1.Session SetLockedHint b "$1" > /dev/null; }

# In the place of the person: `do STEP`, `answer QUESTION`.
if [ "${3:-}" = "do" ]; then
    case $4,$desktop in
    share_first,gnome) "$RIG_PYTHON" "$R/act.py" share 60 > "$R/log/share.log" 2>&1 ;;
    share_silent,gnome) "$RIG_PYTHON" "$R/act.py" none 3 > "$R/log/silent.tmp" 2>&1; mv "$R/log/silent.tmp" "$R/log/silent.log" ;;
    share_*,*) ;;
    hands_off,*) ;;
    lock,gnome | lock_between,gnome)
        shell ScreenSaver Lock; sleep 6; shell ScreenSaver SetActive false; hint false; sleep 2 ;;
    lock,xvfb | lock,sway) hint true; sleep 6; hint false; sleep 2 ;;
    switch,*) window one; sleep 3
        kill $!; sleep 1
        weston-terminal > /dev/null 2>&1 &
        [ "$desktop" != xvfb ] || xterm -T "Secret title two" &
        sleep 3; kill $! ;;
    extension_off,gnome) shell Shell Extensions.DisableExtension faro@faro-project.org; sleep 15 ;;
    extension_on,gnome) shell Shell Extensions.EnableExtension faro@faro-project.org; sleep 1 ;;
    *) exit 1 ;;
    esac
    exit 0
elif [ "${3:-}" = answer ]; then
    case $4 in
    dialog_every_screen) echo y ;;
    dialog_names_faro | capture_seen) echo n ;;
    dialog_*) # what the look that began with the share found
        for _ in $(seq 40); do [ ! -e "$R/log/silent.log" ] || break; sleep 0.25; done
        if grep -q "no dialog" "$R/log/silent.log"; then echo n; else echo y; fi
        rm -f "$R/log/silent.log" ;;
    esac
    exit 0
fi

mkdir "$R/kit" && tar -C "$R/kit" --strip-components=1 -xf "$R"/faro-tester-kit-*.tar.gz || exit 1
export FARO_KIT_RESULT=$R/log/results.txt FARO_KIT_HOOK="bash $R/tester-kit.sh --inside $desktop"
[ "$desktop" != gnome ] || export FARO_KIT_SCOPE="$R/in-group scope"
parts=
[ "$desktop" != kwin ] || parts="computer session kwin browser"
window zero
sleep 1
# shellcheck disable=SC2086 # words
"$R/kit/faro-kit" $parts
code=$?

bad=0
no() { echo "NOT OK: $1"; bad=1; }
[ $code = 0 ] || no "the kit ended with $code"
grep '^NOT AS EXPECTED' "$FARO_KIT_RESULT" && no "all as expected"
[ "$(grep -c '^OK: ' "$FARO_KIT_RESULT")" -ge 4 ] || no "something was found"
token=$(cat "$HOME/.local/state/faro-kit/token" 2> /dev/null)
for secret in "Secret title" quarters :// "$USER" "$(uname -n)" "$HOME" ${token:+"$token"}; do
    ! grep -nwF -e "$secret" "$FARO_KIT_RESULT" || no "a name, title, colour, address or token is in the results"
done
if [ "$desktop" = gnome ]; then [ -n "$token" ] || no "the token was kept until now"; fi
"$R/kit/faro-kit" clean > /dev/null || no "clean"
[ ! -e "$HOME/.local/state/faro-kit" ] || no "nothing of the kit is left in the home"
[ $bad = 1 ] || echo "ok: $desktop"
jobs -p | xargs -r kill 2> /dev/null
exit $bad
