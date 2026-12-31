#!/bin/bash
# Checks sandbox.sh and rig.sh themselves, on a computer in use: with an X
# server on :0 already, beside another rig, and after one that was killed;
# and that what a rig writes stays inside, with no network but the loopback;
# and that guard.sh and tests/common/guard.rs know the sandbox from every
# place that only looks like it.
#
#   sudo rigs/test.sh        a few seconds, and what cargo takes for one test
#
# CARGO is the command to build with (default: cargo), as in
# crates/faro-service/tests/linux_session.sh.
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

# The oddities of GitHub's images, made in a rig, are gone there; and the real
# /usr/share is as it was.
was=$(stat -c %a /usr/share)
"$RIGS/sandbox.sh" bash -c '
    odd=/usr/share/$1
    mkdir "$odd" && chmod 777 /usr/share "$odd" || exit 1
    python3 -I -c "import os, struct, sys
acl = struct.pack(\"<I\", 2) + b\"\".join(struct.pack(\"<HHI\", t, 7, 2**32 - 1) for t in (1, 4, 32))
os.setxattr(sys.argv[1], \"system.posix_acl_default\", acl)" "$odd" || exit 1
    printf "%s\n" A=XDG_RUNTIME_DIR XDG_RUNTIME_DIR=/run/user/1 XDG_CONFIG_HOME=/run/1 \
        "export XDG_DATA_HOME=\"/run/1\"" "#XDG_CACHE_HOME=" >> /etc/environment
    export XDG_RUNTIME_DIR=/run/user/1 XDG_CONFIG_HOME=/run/1
    . "$RIGS/install.sh"
    make_sound || exit 1
    (umask 022; mkdir "$odd/masked")
    stat -c "%a %n" /usr/share "$odd" "$odd/masked"
    grep XDG_ /etc/environment
    echo "${XDG_RUNTIME_DIR-none} ${XDG_CONFIG_HOME-none}"
    make_sound' sh "$name" > "$work/log" 2>&1 || bad "a rig on an odd computer"
[ "$(tail -n 6 "$work/log")" = "755 /usr/share
755 /usr/share/$name
755 /usr/share/$name/masked
A=XDG_RUNTIME_DIR
#XDG_CACHE_HOME=
none none" ] || bad "a rig puts an odd computer right, and says nothing of one that is"
[ "$(stat -c %a /usr/share)" = "$was" ] || bad "a rig changed the mode of /usr/share"
ok "a rig puts right what GitHub's images have wrong, in its own copy"

# The guards of what may only run inside. Each place says whether it lets a
# script and a test go on, and why not.
(cd "$RIGS/../../.." && ${CARGO:-cargo} test -p faro-platform-linux --test rig_guard --no-run) > "$work/log" 2>&1
guard=$(sed -n 's/.*Executable.*rig_guard.rs (\(.*\)).*/\1/p' "$work/log")
guard=$(realpath -e "$RIGS/../../../$guard" 2> /dev/null || realpath -e "$guard" 2> /dev/null) || bad "the guard's test isn't built"
cat > "$work/both" <<'BOTH'
. "$1/guard.sh" && echo "script: accepted"
BOTH
cat > "$work/ask" <<'ASK'
#!/bin/bash
# What the two guards say here: `accepted` or the reason, one line each.
bash "$1/both" "$2" 2>&1 | sed 's/^guard.sh:.*nothing was done: //; s/^script: //'
said=$("$3" --exact is_this_the_sandbox --ignored --nocapture 2>&1) && echo accepted ||
    sed -n 's/^refused: //p' <<< "$said"
ASK
# The reason in both, or `accepted` twice.
says() { # what this place is, the answer, the command that starts it
    local place=$1 answer=$2; shift 2
    "$@" > "$work/log" 2>&1
    [ "$(cat "$work/log")" = "$answer
$answer" ] || bad "the guards in $place: '$answer' expected twice"
}
known=(FARO_RIG_SANDBOX=1 FARO_RIG_OUTER_NET="$(readlink /proc/self/ns/net)"
    FARO_RIG_OUTER_MNT="$(readlink /proc/self/ns/mnt)" FARO_RIG_OUTER_RESOLV="$(stat -c %d:%i /etc/resolv.conf)")
ask=(bash "$work/ask" "$work" "$RIGS" "$guard")
in_rig=(bash "/run/host$work/ask" "/run/host$work" "$RIGS" "$guard")
case $work in /tmp/*) ;; *) in_rig=("${ask[@]}") ;; esac
says "this computer" "FARO_RIG_SANDBOX isn't set" "${ask[@]}"
says "this computer, with FARO_RIG_SANDBOX=1 alone" "nothing says what the network is outside" \
    env FARO_RIG_SANDBOX=1 "${ask[@]}"
says "this computer, with every variable" "the network is the computer's own" env "${known[@]}" "${ask[@]}"
says "a new network" "the set of mounts is the computer's own" env "${known[@]}" unshare --net "${ask[@]}"
says "a new network with its own mounts" "/etc isn't a copy" \
    env "${known[@]}" unshare --net --mount "${ask[@]}"
# /etc a copy, and the one file that matters still the computer's. (Where it is
# a link, that is on every GitHub runner, there is no way to have it twice.)
[ -L /etc/resolv.conf ] || says "a copy of /etc with the real resolv.conf in it" "/etc/resolv.conf is the computer's own" \
    env "${known[@]}" unshare --net --mount sh -c 'mkdir "$1/etc" && mount --bind /etc "$1/etc" &&
        mount -t tmpfs tmpfs /etc && touch /etc/resolv.conf &&
        mount --bind "$1/etc/resolv.conf" /etc/resolv.conf && shift && exec "$@"' sh "$work" "${ask[@]}"
says "a chroot" "the network is the computer's own" \
    env "${known[@]}" unshare --mount sh -c 'mkdir "$1/root" && mount --rbind / "$1/root" && root=$1/root && shift &&
        exec chroot "$root" "$@"' sh "$work" "${ask[@]}"
says "the sandbox" accepted "$RIGS/sandbox.sh" "${in_rig[@]}"
for v in NET MNT RESOLV; do
    case $v in NET) what="the network" ;; MNT) what="the set of mounts" ;; *) what=/etc/resolv.conf ;; esac
    says "the sandbox without FARO_RIG_OUTER_$v" "nothing says what $what is outside" \
        "$RIGS/sandbox.sh" env FARO_RIG_OUTER_$v= "${in_rig[@]}"
done
says "systemd in the sandbox" accepted "$RIGS/sandbox.sh" bash "$RIGS/systemd.sh" "${in_rig[@]}"
ok "the guards let a script and a test go on in the sandbox, with systemd or without, and nowhere else"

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
