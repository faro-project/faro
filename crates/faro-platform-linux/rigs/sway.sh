#!/bin/bash
# Faro's backend for sway and other Wayland desktops, as an ordinary user, on
# a real sway and a real labwc that draw to memory (docs/LINUX.md §6.4).
# wlroots_probe stands in for the agent and is put together by the same code.
#
#   cargo build -p faro-platform-linux --examples
#   sudo rigs/sway.sh [PART...]       (default: every part)
#
# BROWSER: a shell command that takes an address, for the part `browser`,
# which is left out without it.
#
# Needs, besides rig.sh's: sway, labwc, swaybg, swaylock, foot, wlr-randr,
# xwayland, xterm, x11-utils; for
# `portal`, xdg-desktop-portal-wlr, cc and what the GNOME rig has.
set -u
RIGS=$(cd "$(dirname "$0")" && pwd)
PARTS=(screens turned dark woken unplugged front trusted locked browser labwc portal)
if [ "${1:-}" != --inside ]; then
    [ "$(id -u)" = 0 ] || { echo "sway.sh: needs root" >&2; exit 1; }
    probe=$(realpath -e "${BUILT:-$RIGS/../../../target/debug}/examples/wlroots_probe") || exit 1
    failed=()
    [ $# -gt 0 ] || set -- "${PARTS[@]}"
    for part in "$@"; do
        [ "$part" != browser ] || [ -n "${BROWSER:-}" ] || { echo "== browser: left out, no BROWSER"; continue; }
        echo "== $part"
        extra=
        if [ "$part" = portal ]; then
            extra=$(mktemp -d)/xdpw-shm.so
            cc -shared -fPIC -o "$extra" "$RIGS/xdpw-shm.c" -ldl || exit 1
        fi
        RIG_FILES="$RIGS/sway.sh $RIGS/browser_act.py $probe ${probe%/*}/portal_probe $extra ${RIG_FILES:-}" \
        RIG_PASS="${BROWSER:+BROWSER} ${RIG_PASS:-}" \
        SWAY_PORTAL=$([ "$part" = portal ] && echo 1) \
        SWAY_XWAYLAND=$([ "$part" = front ] && echo enable || echo disable) \
        RIG_LOG=$RIGS/../../../target/sway/$part \
            "$RIGS/rig.sh" "$([ "$part" = labwc ] && echo labwc || echo sway)" \
            bash /tmp/faro-rig/sway.sh --inside "$part" || failed+=("$part")
        [ -z "$extra" ] || rm -r "${extra%/*}"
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
# wait_for PATTERN [SECONDS]: until a probe that runs has said it.
wait_for() { for _ in $(seq "$((${2:-20} * 10))"); do grep -q -e "$1" "$R/out" && return; sleep 0.1; done; return 1; }
waits() { if wait_for "$2" "${3:-20}"; then ok "$1"; else no "$1"; cat "$R/out"; fi; }
probe() { "$R/wlroots_probe" "$@" > "$R/out" 2> "$R/log/$part.log"; }
output() { swaymsg -q output "$@" || no "swaymsg output $*"; }
# Red, green, blue, white: top left, top right, bottom left, bottom right. The
# edges between them are drawn a little blurred.
F='25[0-5]' N='[0-3]'
QUARTERS="quarters \\[\\[$F, $N, $N\\], \\[$N, $F, $N\\], \\[$N, $N, $F\\], \\[$F, $F, $F\\]\\]"
background() {
    "$RIG_PYTHON" - "$R/quarters.png" << 'END'
import struct, sys, zlib
W, H = 1280, 1280
top = b"\0" + b"\xff\0\0" * (W // 2) + b"\0\xff\0" * (W // 2)
low = b"\0" + b"\0\0\xff" * (W // 2) + b"\xff\xff\xff" * (W // 2)
def chunk(kind, data):
    return struct.pack(">I", len(data)) + kind + data + struct.pack(">I", zlib.crc32(kind + data))
open(sys.argv[1], "wb").write(
    b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", W, H, 8, 2, 0, 0, 0))
    + chunk(b"IDAT", zlib.compress(top * (H // 2) + low * (H // 2))) + chunk(b"IEND", b""))
END
    swaybg -i "$R/quarters.png" -m stretch > "$R/log/swaybg.log" 2>&1 &
    sleep 1.5
}
part=$2
size() { case $1 in *90 | *270) echo 432x768 ;; *) echo 768x432 ;; esac; }

case $part in
screens)
    output HEADLESS-1 mode 1920x1080
    output HEADLESS-2 mode 2560x1440 scale 2
    background
    probe --repeat 3 --interval 0
    has "two screens, asked for at once" "2 frame(s)"
    hasnt "none fails" FAILED
    has "one at its size, in its colours" "768x432, 100% not black, $QUARTERS"
    [ "$(grep -c "$QUARTERS" "$R/out")" = 6 ] && ok "six pictures, all the same colours" || { no "colours"; cat "$R/out"; }
    [ "$(grep -o 'display 0x[0-9a-f]*' "$R/out" | sort | uniq -c | awk '{print $1}' | tr '\n' ' ')" = "3 3 " ] &&
        ok "each screen keeps its id" || no "each screen keeps its id"
    grep "frame(s)" "$R/out"
    grep "what the compositor offers" "$R/log/$part.log"
    ;;
turned)
    output HEADLESS-2 disable
    output HEADLESS-1 mode 1280x720
    background
    for t in normal 90 180 270; do
        output HEADLESS-1 transform $t
        sleep 1
        probe --repeat 1
        has "transform $t: upright, $(size $t)" "$(size $t), 100% not black, $QUARTERS"
    done
    # This sway draws no window or picture on a mirrored screen without a
    # graphics card, but the titles of windows: a green one on the left, a
    # red one on the right.
    swaymsg -q "font monospace 90; client.unfocused #00ff00 #00ff00 #00ff00; client.focused_inactive #00ff00 #00ff00 #00ff00; client.focused #ff0000 #ff0000 #ff0000"
    for w in 1 2; do foot -T $w sleep 100 > /dev/null 2>&1 & sleep 1; done
    for t in normal flipped flipped-90 flipped-180 flipped-270; do
        output HEADLESS-1 transform $t
        sleep 1
        probe --repeat 1
        "$RIG_PYTHON" -c '
import re, sys
q = eval(re.search(r"quarters (.*)", sys.stdin.read()).group(1))
top_left, top_right, *low = q
sys.exit(not (top_left[1] > top_left[0] + 20 and top_right[0] > top_right[1] + 20
              and all(max(c) - min(c) < 20 for c in low)))' < "$R/out" &&
            grep -q " $(size $t)," "$R/out" && ok "transform $t: upright, $(size $t)" ||
            { no "transform $t"; cat "$R/out"; }
    done
    ;;
dark)
    background
    "$R/wlroots_probe" --repeat 14 --interval 1 > "$R/out" 2> "$R/log/$part.log" & pid=$!
    waits "both to begin with" "2 frame(s)"
    output HEADLESS-2 power off
    waits "a screen that is off is left out" "1 frame(s)"
    hasnt "and the display is not off" "display off: true"
    output HEADLESS-1 power off
    waits "with both off the display is off" "display off: true"
    waits "and there is nothing to capture" "FAILED.*every screen is off"
    before=$(grep -c "2 frame(s)" "$R/out")
    output "*" power on
    # Without this a screen in memory gives no picture: see `woken`.
    output HEADLESS-1 mode 1600x900
    output HEADLESS-2 mode 1600x900
    wait $pid
    [ "$(grep -c "2 frame(s)" "$R/out")" -gt "$before" ] && ok "both again when they are on" || { no "both again"; cat "$R/out"; }
    hasnt "and nothing was reported" "tamper:"
    ;;
woken)
    # What waking a screen does by itself, which `dark` helps along with
    # another mode. sway 1.9 gives no more pictures of a screen in memory
    # that was off: the first thing it draws there also resets the colour
    # table, wlroots' headless backend refuses that ("Unsupported output state
    # fields: 0x80"), and every picture asked for afterwards waits for that
    # drawing. grim waits as well. The agent can't tell this from a monitor
    # that fails, and says so. A real screen has another backend, and was
    # never tried (docs/LINUX.md §19).
    background
    "$R/wlroots_probe" --repeat 9 --interval 1 > "$R/out" 2> "$R/log/$part.log" & pid=$!
    waits "both to begin with" "2 frame(s)"
    output HEADLESS-2 power off
    waits "one is off" "1 frame(s)"
    before=$(grep -c "2 frame(s)" "$R/out")
    output HEADLESS-2 power on
    waits "a screen in memory that wakes counts as failing" "tamper:.*CaptureFailing.*one_display: true" 40
    [ "$(grep -c "2 frame(s)" "$R/out")" = "$before" ] && ok "it has given nothing since" || no "it has given nothing since"
    output HEADLESS-2 mode 1600x900
    wait $pid
    tail -4 "$R/out" | grep "2 frame(s)" > /dev/null && ok "until something is drawn on it" || no "until something is drawn on it"
    grep -e "frame(s)" -e tamper "$R/out"
    ;;
unplugged)
    background
    "$R/wlroots_probe" --repeat 90 --interval 0 > "$R/out" 2> "$R/log/$part.log" & pid=$!
    waits "both to begin with" "2 frame(s)"
    # In and out while pictures are asked for.
    for n in $(seq 3 9); do
        swaymsg -q create_output
        sleep 0.4
        swaymsg -q output "HEADLESS-$n" unplug
    done
    swaymsg -q output HEADLESS-2 unplug
    waits "one left" "1 frame(s)"
    wait $pid
    tail -4 "$R/out" | grep "1 frame(s)" > /dev/null && ok "and only that to the end" || no "and only that to the end"
    hasnt "none failed" FAILED
    hasnt "and nothing was reported" "tamper:"
    grep -c "3 frame(s)" "$R/out" | sed 's/$/ rounds had a third screen/'
    ;;
front)
    "$R/wlroots_probe" --front 26 --titles > "$R/out" 2> "$R/log/$part.log" & pid=$!
    waits "nothing in front" "no app in front"
    foot -T 'a private title' sleep 60 > /dev/null 2>&1 & window=$!
    waits "a Wayland window" "app foot (Foot), title of 15 characters"
    export DISPLAY=:0
    # A window of X that says from its first moment that it is another's.
    xterm -name liar -class Firefox -T liar -e sleep 60 2> "$R/log/xterm.log" & x=$!
    waits "an X11 window, by its program" "app xterm "
    foot --app-id firefox -T other sleep 60 > /dev/null 2>&1 & other=$!
    waits "one that takes another app's id, by its program" "title: other"
    kill $other; sleep 1; kill $x
    sleep 1
    foot sh -c 'for i in $(seq 100); do printf "\033]0;title %s\007" $i; sleep 0.02; done; sleep 60' > /dev/null 2>&1 & busy=$!
    waits "one whose title changes all the time" "title: title 100"
    hasnt "never by the id it gives itself" "app firefox"
    kill $busy $window
    wait $pid
    tail -2 "$R/out" | grep -q "no app in front" && ok "and none again" || no "and none again"
    grep -q "private title" "$R/log/$part.log" && no "no title in the log" || ok "no title in the log"
    # Each app once, as it came; the time apart.
    grep "s: " "$R/out" | sed 's/^ *[0-9.]* s: //' | uniq
    ;;
trusted)
    # A program of the member's own at the compositor's socket.
    cp /usr/bin/sway "$R/mine" && kill "$SHELL_PID"
    for _ in $(seq 50); do [ -S "$XDG_RUNTIME_DIR/$WAYLAND_DISPLAY" ] || break; sleep 0.1; done
    printf 'xwayland disable\n' > "$R/mine.conf"
    "$R/mine" --config "$R/mine.conf" > "$R/log/mine.log" 2>&1 & own=$!
    for _ in $(seq 50); do [ -S "$XDG_RUNTIME_DIR/$WAYLAND_DISPLAY" ] && break; sleep 0.1; done
    probe --repeat 2
    has "a copy of sway in the member's folder is not believed" "FAILED.*not one of the system's"
    hasnt "and gives no picture" "frame(s)"
    kill $own
    ;;
locked)
    background
    swaylock -c 336699 > "$R/log/swaylock.log" 2>&1 & lock=$!
    sleep 2
    probe --repeat 2
    # What the agent can't know (docs/LINUX.md §7.3): it sees the lock's
    # picture, and nobody tells it that this is one.
    has "a locked screen is captured as what it shows" "\[51, 102, 153\]"
    has "and isn't known to be locked" "locked: false"
    kill -USR1 $lock
    ;;
browser)
    cd "$R" || exit 1
    "$RIG_PYTHON" "$R/browser_act.py" serve 8080 > /dev/null 2>&1 & server=$!
    "$R/wlroots_probe" --front 25 --sites > "$R/out" 2> "$R/log/$part.log" & pid=$!
    sleep 2
    bash -c "exec $BROWSER http://one.localhost:8080/private?q=1" > "$R/log/browser.log" 2>&1 & browser=$!
    waits "the site of a browser" "site: http://one.localhost" 22
    hasnt "and no more than the site" "private"
    wait $pid
    grep -v "^session" "$R/out"
    kill $browser $server
    ;;
labwc)
    # No sway: no process of a window's, and other names for the same things.
    wlr-randr --output HEADLESS-1 --custom-mode 1280x720 --transform 90
    background
    probe --repeat 2 --interval 0
    has "one upright on its side" "432x768, 100% not black, $QUARTERS"
    has "and the other" "2 frame(s)"
    "$R/wlroots_probe" --front 6 > "$R/out" 2> "$R/log/front.log" & pid=$!
    foot -T 'a title' sleep 60 > /dev/null 2>&1 & window=$!
    # Its app id stands in for the program: foot's desktop file.
    waits "the app in front" "app org.codeberg.dnkl.foot (Foot), title of 7 characters"
    wait $pid
    kill $window
    grep "what the compositor offers" "$R/log/$part.log"
    ;;
portal)
    # The portal of the wlroots desktops, which Faro asks where a compositor
    # has neither protocol. The picture comes as the screen stands.
    background
    for t in normal 90 180 270; do
        output HEADLESS-1 mode 1280x720 transform $t
        sleep 1
        "$R/portal_probe" --repeat 2 --interval 0 --wait 20 > "$R/out" 2> "$R/log/$part.$t.log"
        has "transform $t: shared" "^shared after"
        has "transform $t: upright, $(size $t)" "$(size $t), 100% not black, $QUARTERS"
        hasnt "transform $t: no signal" "tamper:"
        cp "$R/out" "$R/log/$part.$t.out"
    done
    ;;
*) no "no such part: $part" ;;
esac
exit $bad
