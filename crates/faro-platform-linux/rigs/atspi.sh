#!/bin/bash
# Run by rig.sh, on any of its desktops: a real browser, and what
# examples/atspi_probe.rs reads of it through the accessibility bus (spike
# L9), hidden as the agent is and as an ordinary user. It opens a page,
# another in a new tab, goes back to the first, types in the address field
# of an empty tab, leaves it, does the same in a new tab with a keyboard and
# a mouse and over a page (a text typed and left must never be taken for a
# page), goes round the tabs with the keyboard, and then switches the
# session's accessibility off.
#
#   cargo build -p faro-platform-linux --example atspi_probe
#   sudo RIG_FILES="$PWD/crates/faro-platform-linux/rigs/atspi.sh $PWD/crates/faro-platform-linux/rigs/browser_act.py" \
#     RIG_PASS="PROBE BROWSER" PROBE=$PWD/target/debug/examples/atspi_probe \
#     BROWSER="/opt/google/chrome/chrome --no-first-run --no-proxy-server --user-data-dir=/tmp/faro-rig/p" \
#     crates/faro-platform-linux/rigs/rig.sh xvfb bash /tmp/faro-rig/atspi.sh
#
# (gnome: also RIG_SETUP=install_extension. kwin: KDE_XWAYLAND=1 for a
# browser on X.) BROWSER is a shell command that takes an address, and that
# opens another tab when run again. NEW_TAB: that command, where it is
# another. SKIP: words of the steps to leave out (tab type keys round off);
# the keys, and the way round the tabs, need an X display, so xvfb, and are
# left out without one. START: how many seconds the browser needs to start;
# LENGTH: how long to look; INTERVAL: how long between looks. Firefox shows
# no page for some milliseconds when another tab is chosen: to look into
# that gap, INTERVAL=0.02 ROUND=80 (times another tab is chosen) LENGTH=120.
# It shows none either in a new tab whose page hasn't begun to arrive; here
# the server answers at once, so that is short: tests/atspi_fake.rs has it.
cd "$R" || exit 1
act() { echo "== $*"; "$RIG_PYTHON" "$R/browser_act.py" "$@" 2>&1 | grep -v 'dbind\|^$'; }
skips() { case " ${SKIP:-} " in *" $1 "*) return 0 ;; esac; return 1; }
"$RIG_PYTHON" "$R/browser_act.py" serve 8080 &
SERVER=$!
"$R/in-group" scope "$PROBE" --for "${LENGTH:-70}" --interval "${INTERVAL:-0.5}" --sites &
LOOKS=$!
sleep 2
echo "== the first page"
bash -c "exec $BROWSER http://one.localhost:8080/private?q=1" > "$R/log/browser.log" 2>&1 &
FIRST=$!
sleep "${START:-10}"
echo "== another in a new tab"
bash -c "exec ${NEW_TAB:-$BROWSER} http://two.localhost:8080/" > "$R/log/tab.log" 2>&1 &
sleep 5
skips tab || { act tab one.localhost; sleep 4; }
skips type || {
    echo "== an empty tab"
    bash -c "exec ${NEW_TAB:-$BROWSER} about:blank" >> "$R/log/tab.log" 2>&1 &
    sleep 4
    act type typed.example; sleep 3
    act leave; sleep 3
}
[ -z "${DISPLAY:-}" ] || skips keys || {
    act keys new-tab left.example; sleep 2
    # Low on the left, in the page: a new tab has fields of its own above.
    act click 60 640; sleep 1
    act field; sleep 3
}
[ -z "${DISPLAY:-}" ] || skips round || {
    act tab two.localhost; sleep 1
    act keys address over.example; act click 60 640; sleep 1
    act field
    act keys $(yes next-tab | head -n "${ROUND:-8}")
}
if ! skips off; then
    echo "== accessibility off"
    gdbus call --session --dest org.a11y.Bus --object-path /org/a11y/bus \
        --method org.freedesktop.DBus.Properties.Set org.a11y.Status IsEnabled '<false>'
fi
wait "$LOOKS"
echo "the browser used $(ps -o cputimes= --ppid "$FIRST" -p "$FIRST" | awk '{s+=$1} END {print s}') s of CPU time"
kill "$FIRST" "$SERVER"
wait 2> /dev/null
