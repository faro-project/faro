#!/bin/bash
# Checks sandbox.sh and rig.sh themselves, on a computer in use: with an X
# server on :0 already, beside another rig, and after one that was killed;
# and that what a rig writes stays inside, with no network but the loopback.
#
#   sudo rigs/test.sh        a few seconds
set -u
RIGS=$(cd "$(dirname "$0")" && pwd)
[ "$(id -u)" = 0 ] || { echo "test.sh: needs root" >&2; exit 1; }
work=$(mktemp -d) copy= x= first=
down() {
    [ -z "$first" ] || kill "$first" 2> /dev/null
    [ -z "$x" ] || kill "$x" 2> /dev/null
    wait
    rm -rf "$work" ${copy:+"$copy"}
}
trap down EXIT
trap 'exit 130' INT TERM HUP
bad() { echo "FAILED: $1" >&2; tail -20 "$work/log" >&2; exit 1; }
ok() { echo "ok: $1"; }
groups() { find "$(awk '$3 == "cgroup2" { print $2; exit }' /proc/self/mounts)" -maxdepth 1 -name 'faro-rig-*'; }
in_use() { grep -q '@/tmp/.X11-unix/X0$' /proc/net/unix; }
wait_for() { for _ in $(seq 200); do "$@" && return; sleep 0.1; done; return 1; }

# X servers also listen at a name outside /tmp: yours, if you have one.
in_use || { Xvfb :0 -nolisten tcp > "$work/log" 2>&1 & x=$!; }
wait_for in_use || bad "no X server on :0 to begin with"
"$RIGS/rig.sh" xvfb gdbus wait --session --timeout 5 org.freedesktop.DBus > "$work/log" 2>&1 ||
    bad "an X11 rig while :0 is in use"
ok "an X11 rig while :0 is in use"

# What it writes, in every place a rig writes to, is not here afterwards.
name=faro-rig-test-$$
places="/usr/lib /etc /var/lib /run /tmp"
"$RIGS/sandbox.sh" sh -c '
    name=$1; shift
    for d in "$@" "$(getent passwd "$RIG_USER" | cut -d: -f6)"; do
        echo x > "$d/$name" || exit 1
    done
    echo "# $name" >> /etc/passwd
    tail -n +3 /proc/net/dev' sh "$name" $places > "$work/log" 2>&1 || bad "a rig that writes"
for d in $places /home/*; do [ ! -e "$d/$name" ] || bad "a rig wrote $d/$name"; done
grep -q "$name" /etc/passwd && bad "a rig changed /etc/passwd"
ok "what a rig writes to /usr, /etc, /var/lib, /run, /tmp and the home stays inside"
[ "$(sed 's/:.*//; s/ //g' "$work/log")" = lo ] || bad "a rig has another network than 127.0.0.1"
ok "a rig has no network but the loopback"

# Not in /tmp, which sandbox.sh refuses.
mkdir -p "$RIGS/../../../target"
copy=$(mktemp -d "$RIGS/../../../target/rigs.XXXXXX") || bad "no copy"
mkdir -p "$copy/crates/faro-platform-linux" "$copy/installers"
cp -r "$RIGS" "$copy/crates/faro-platform-linux/"
cp -r "$RIGS/../../../installers/linux" "$copy/installers/"
"$RIGS/sandbox.sh" sh -c 'echo up; exec sleep 60.007' > "$work/first" 2>&1 & first=$!
wait_for grep -q up "$work/first" || bad "the first rig"
for r in "$RIGS" "$copy/crates/faro-platform-linux/rigs"; do
    "$r/sandbox.sh" true > "$work/log" 2>&1 && bad "a second rig ran, from $r"
    grep -q "another rig is running" "$work/log" || bad "the second rig's reason"
done
ok "a second rig is refused, from this checkout and from another"

inside() { pgrep -f '^sleep 60[.]007$' > /dev/null; }
wait_for inside || bad "the first rig's command"
kill -KILL "$first"; wait "$first" 2> /dev/null; first=
gone() { ! inside; }
wait_for gone || bad "a killed rig left a process"
"$copy/crates/faro-platform-linux/rigs/sandbox.sh" true > "$work/log" 2>&1 || bad "a rig after a killed one"
[ -z "$(groups)" ] || bad "control groups are left: $(groups)"
ok "a killed rig leaves no process, and the next one removes its control group"
