#!/bin/bash
# Runs a command as root in a copy of this computer that is thrown away
# afterwards, so a rig can install Faro, be the system bus and be systemd
# without touching the real ones.
#
#   sudo sandbox.sh COMMAND [ARGS...]
#
# Inside, all of these are its own, and gone at the end:
#   /usr /etc /var/lib   the real files, but changes go to memory
#   /run /tmp            empty. The real /tmp is at /run/host/tmp, for root
#   the rig user's home  empty
#   control groups       a tree of its own, version 2 alone, at
#                        /sys/fs/cgroup, whatever this computer has
#   processes            a pid namespace: when the command ends, or this
#                        script is killed, everything it started ends too
#   the network          127.0.0.1 alone; no other computer can be reached.
#                        X servers and D-Bus also listen at names that belong
#                        to the network and not to /tmp. With this computer's
#                        own, a rig's `:0` would clash with your desktop's, or
#                        a program under test would connect to yours
# The rest is the real thing: other homes, /dev, /var/log.
#
# Settings (environment):
#   RIG_USER   the account the desktop runs as. It must be an ordinary one,
#              with a uid of 1000 or more for the service to start an agent
#              for it (default: ubuntu). One that doesn't exist is made,
#              inside only.
#   RIG_LOG    a folder for the logs, made if needed: what is in $R/log at
#              the end is copied to it (default: not kept)
#
# For the command: R=/tmp/faro-rig (its place for scripts and logs, the
# user's own), RIG_USER, RIG_UID, RIGS (this folder), FARO_RIG_SANDBOX=1. And
# what this computer has outside, for guard.sh, which tells a script that would
# harm it whether it is really inside: FARO_RIG_OUTER_NET, FARO_RIG_OUTER_MNT
# and FARO_RIG_OUTER_RESOLV.
#
# Only one at a time on a computer, whichever checkout it is from: two
# desktops drawn in software slow each other until waits run out. A second
# one is refused, by a lock on /run/faro-rig.lock, an empty file that stays.
# Killed outright (SIGKILL), this script also leaves an empty control group,
# faro-rig-<pid>, which the next run removes.
set -u
RIGS=$(cd "$(dirname "$0")" && pwd)
fail() { echo "sandbox.sh: $*" >&2; exit 1; }

if [ "${1:-}" != --inside ]; then
    [ $# -gt 0 ] || { sed -n '2,/^set -u/p' "$0" | grep '^#'; exit 2; }
    [ "$(id -u)" = 0 ] || fail "needs root"
    [ -z "${FARO_RIG_SANDBOX:-}" ] || fail "already in a sandbox"
    case $RIGS/ in /tmp/* | /run/*) fail "the checkout can't be under /tmp or /run" ;; esac
    export RIG_USER=${RIG_USER:-ubuntu}
    [ "$RIG_USER" != root ] && [ "$(id -u "$RIG_USER" 2>/dev/null)" != 0 ] ||
        fail "the desktop must not run as root: root may read what a member can't"
    if [ -n "${RIG_LOG:-}" ]; then
        mkdir -p "$RIG_LOG" && RIG_LOG=$(cd "$RIG_LOG" && pwd) || fail "cannot make $RIG_LOG"
        export RIG_LOG
    fi
    exec 9> /run/faro-rig.lock || fail "cannot open the lock"
    flock -n 9 || fail "another rig is running"
    unified=$(awk '$3 == "cgroup2" { print $2; exit }' /proc/self/mounts)
    [ -n "$unified" ] || fail "no control groups version 2 here"
    # The empty groups of one that was killed outright.
    find "$unified" -mindepth 1 -depth -type d -path "$unified/faro-rig-*" -exec rmdir {} + 2> /dev/null
    group=$unified/faro-rig-$$
    mkdir "$group" || fail "cannot make a control group"
    # (Of /etc/resolv.conf where it is a link: the link's own number.)
    export FARO_RIG_OUTER_NET=$(readlink /proc/self/ns/net) \
        FARO_RIG_OUTER_MNT=$(readlink /proc/self/ns/mnt) \
        FARO_RIG_OUTER_RESOLV=$(stat -c %d:%i /etc/resolv.conf 2> /dev/null)
    child=
    down() {
        trap - EXIT
        # The first process of the pid namespace takes the others with it.
        [ -z "$child" ] || { kill -KILL "$child" 2> /dev/null; wait "$child" 2> /dev/null; }
        for _ in $(seq 50); do
            find "$group" -depth -type d -exec rmdir {} + 2> /dev/null
            [ -e "$group" ] || return
            sleep 0.1
        done
        echo "sandbox.sh: $group is still in use" >&2
    }
    trap down EXIT
    trap 'exit 130' INT TERM HUP
    # Standard input by name: a background job would get /dev/null.
    ( echo "$BASHPID" > "$group/cgroup.procs" &&
        exec setpriv --pdeathsig KILL unshare --mount --cgroup --net --pid --fork \
            --kill-child --mount-proc bash "$RIGS/sandbox.sh" --inside "$@" ) 0<&0 9<&- &
    child=$!
    wait "$child"
    code=$?
    child=
    exit $code
fi

shift
set -e
mount --make-rprivate /
# A new network's loopback is down. (`ip link set lo up`, where there may be
# no `ip`: SIOCSIFFLAGS with IFF_UP.)
python3 -I -c 'import fcntl, socket, struct
fcntl.ioctl(socket.socket(), 0x8914, struct.pack("16sH22x", b"lo", 1))'
umount -l /sys/fs/cgroup
mount -t cgroup2 cgroup2 /sys/fs/cgroup
mount -t tmpfs -o mode=755 tmpfs /run
mkdir -p -m 700 /run/host/tmp /run/changes
mount --bind /tmp /run/host/tmp
mount -t tmpfs -o mode=1777 tmpfs /tmp
mkdir -m 1777 /tmp/.X11-unix /tmp/.ICE-unix
for d in /usr /etc /var/lib; do
    mkdir -p "/run/changes$d/new" "/run/changes$d/work"
    chmod 755 "/run/changes$d/new"
    mount -t overlay overlay \
        -o "lowerdir=$d,upperdir=/run/changes$d/new,workdir=/run/changes$d/work" "$d"
done
mkdir -p /run/dbus /run/user /run/lock
# logind's. WirePlumber watches these folders, and stops without them. No
# /run/systemd/system: that says systemd runs the computer.
mkdir -p /run/systemd/{seats,sessions,users,machines}
if ! id "$RIG_USER" > /dev/null 2>&1; then
    useradd --home-dir /run/home --no-create-home --shell /bin/bash "$RIG_USER"
fi
RIG_UID=$(id -u "$RIG_USER")
home=$(getent passwd "$RIG_USER" | cut -d: -f6)
# `nobody` has no home; it is the rig's to give (session.sh).
if [ -d "$home" ] || [ "$home" = /run/home ]; then
    case $RIGS/ in "$home"/*)
        fail "$RIG_USER's home holds the checkout, and the rig would hide it: set RIG_USER" ;;
    esac
    mkdir -p "$home"
    mount -t tmpfs -o "mode=700,uid=$RIG_UID,gid=$(id -g "$RIG_USER")" tmpfs "$home"
fi
export R=/tmp/faro-rig RIGS RIG_UID FARO_RIG_SANDBOX=1
mkdir -p "$R/log"
chown -R "$RIG_USER" "$R"
set +e
"$@"
code=$?
if [ -n "${RIG_LOG:-}" ]; then
    case $RIG_LOG/ in /tmp/*) RIG_LOG=/run/host$RIG_LOG ;; esac
    cp -r "$R/log/." "$RIG_LOG/"
fi
exit $code
