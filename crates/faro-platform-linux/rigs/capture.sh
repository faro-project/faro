#!/bin/bash
# Pictures from the two compositors that hand them out by their own rules,
# KWin and GNOME Shell with its portal, as an ordinary user: that each screen
# comes at its size and in its colours, and that who may not have it gets
# nothing. The short version of kde-capture.sh, gnome-share.sh and
# gnome-extension.sh, for CI; sway.sh does the same for sway. No picture is
# written anywhere: the probes print averages.
#
#   cargo build -p faro-platform-linux --examples
#   sudo rigs/capture.sh [kwin|gnome...]       about a minute each
#
#   kwin    with the packaged desktop file, and a copy of the program that no
#           desktop file names; the app in front, from Faro's KWin script
#   gnome   the "Share Screen" dialog is answered; the next share needs none,
#           by its token; the app in front, from Faro's extension, which
#           answers a program in the agent's control group and no other
#
# Needs, besides rig.sh's: swaybg (kwin). What the programs printed is kept
# in target/capture/<desktop>/.
set -u
RIGS=$(cd "$(dirname "$0")" && pwd)
if [ "${1:-}" != --inside ]; then
    [ "$(id -u)" = 0 ] || { echo "capture.sh: needs root" >&2; exit 1; }
    BUILT=$(realpath -e "${BUILT:-$RIGS/../../../target/debug}") || exit 1
    export BUILT
    failed=()
    [ $# -gt 0 ] || set -- kwin gnome
    for d in "$@"; do
        case $d in
        kwin) setup='allow_capture /tmp/faro-rig/listed/kde_probe' ;;
        gnome) setup=install_extension ;;
        *) echo "capture.sh: no desktop called $d" >&2; exit 2 ;;
        esac
        echo "== $d"
        RIG_SETUP=$setup RIG_PASS="BUILT ${RIG_PASS:-}" RIG_FILES="$RIGS/capture.sh ${RIG_FILES:-}" \
        GNOME_MONITORS="1280x720 1024x768" RIG_LOG=$RIGS/../../../target/capture/$d \
            "$RIGS/rig.sh" "$d" bash /tmp/faro-rig/capture.sh --inside "$d" || failed+=("$d")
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
# Red, green, blue, white: top left, top right, bottom left, bottom right. The
# edges between them are drawn a little blurred.
F='2[45][0-9]' N='1\?[0-9]'
QUARTERS="100% not black, quarters \\[\\[$F, $N, $N\\], \\[$N, $F, $N\\], \\[$N, $N, $F\\], \\[$F, $F, $F\\]\\]"
window() { zenity --info --title "A window" --text x > /dev/null 2>&1 & window=$!; sleep 2; }

case $2 in
kwin)
    for d in listed unlisted; do mkdir -p "$R/$d" && cp "$BUILT/examples/kde_probe" "$R/$d/" || exit 1; done
    "$RIG_PYTHON" - "$R/quarters.png" << 'END'
import struct, sys, zlib
W = 1280
top = b"\0" + b"\xff\0\0" * (W // 2) + b"\0\xff\0" * (W // 2)
low = b"\0" + b"\0\0\xff" * (W // 2) + b"\xff\xff\xff" * (W // 2)
def chunk(kind, data):
    return struct.pack(">I", len(data)) + kind + data + struct.pack(">I", zlib.crc32(kind + data))
open(sys.argv[1], "wb").write(
    b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", W, W, 8, 2, 0, 0, 0))
    + chunk(b"IDAT", zlib.compress(top * (W // 2) + low * (W // 2))) + chunk(b"IEND", b""))
END
    swaybg -i "$R/quarters.png" -m stretch > "$R/log/swaybg.log" 2>&1 &
    sleep 2
    "$R/listed/kde_probe" --repeat 2 --interval 1 > "$R/out" 2>&1
    has "two screens from KWin" "2 frame(s) from KWin"
    hasnt "none fails" FAILED
    [ "$(grep -c "768x432, $QUARTERS" "$R/out")" = 4 ] && ok "four pictures at their size, in their colours" ||
        { no "four pictures at their size, in their colours"; cat "$R/out"; }
    "$R/unlisted/kde_probe" --repeat 1 > "$R/out" 2>&1
    has "a program that no desktop file names is refused" "FAILED.*asking KWin"
    hasnt "and gets no picture" quarters
    window
    "$R/unlisted/kde_probe" --front 5 > "$R/out" 2>&1
    has "KWin's script names the app in front" "app zenity"
    ;;
gnome)
    gdbus call --session --dest org.gnome.Shell --object-path /org/gnome/Shell --method org.gnome.Shell.Eval "
        const {St} = imports.gi;
        for (const m of Main.layoutManager.monitors)
            ['ff0000', '00ff00', '0000ff', 'ffffff'].forEach((c, i) => {
                const w = new St.Widget({x: m.x + (i % 2) * m.width / 2, y: m.y + (i >> 1) * m.height / 2,
                    width: m.width / 2, height: m.height / 2});
                w.style = 'background-color: #' + c; Main.uiGroup.add_child(w); });
        'painted'" | grep -q painted || no "the monitors are painted"
    share() { # share ANSWER SECONDS
        "$BUILT/examples/portal_probe" --token-file "$R/token" --repeat 2 --interval 1 --wait 40 > "$R/out" 2>&1 & probe=$!
        "$RIG_PYTHON" "$R/act.py" "$1" "$2" > "$R/log/act-$1.log" 2>&1 || no "act.py $1"
        wait $probe
        hasnt "none fails" FAILED
        for size in 768x432 768x576; do
            [ "$(grep -c "$size, $QUARTERS" "$R/out")" = 2 ] && ok "two pictures of $size, in their colours" ||
                { no "two pictures of $size, in their colours"; cat "$R/out"; }
        done
    }
    share all 20
    has "a token came with the approval" "a new restore token"
    share none 3
    grep -q "no dialog" "$R/log/act-none.log" && ok "the second share: no dialog" || no "the second share: no dialog"
    hasnt "and nothing to report" "tamper:"
    window
    front() { "$R/in-group" "$1" "$BUILT/examples/gnome_probe" --log --repeat 6 --interval 1 > "$R/out" 2>&1; }
    front scope
    has "the extension answers a program in the agent's control group" "app zenity"
    front outside
    hasnt "and one outside it isn't told the app" "app zenity"
    has "but refused" "doesn't answer this agent"
    ;;
esac
[ -z "${window:-}" ] || kill "$window" 2> /dev/null
exit $bad
