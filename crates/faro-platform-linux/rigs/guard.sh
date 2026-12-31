# To be sourced FIRST by every rig script that writes DNS settings, binds port
# 53, starts a network program or talks to the system bus:
#
#   . "$RIGS/guard.sh" || exit 1
#
# It ends the script, before anything is done, unless this is the throwaway
# copy of the computer that sandbox.sh makes. The computer's own DNS is one
# file and one service away from here, and a script that is started by hand, in
# a bare `unshare` or in a chroot looks just like one that is inside.
# tests/common/guard.rs is the same for tests; keep the two alike.
#
# All of these must hold:
#   FARO_RIG_SANDBOX=1. Not enough alone: `systemd_session.sh --here` sets it
#     with no sandbox.
#   The network and the mounts are others than the ones sandbox.sh was started
#     with. (Comparing with process 1's doesn't do: where /proc/1/ns can't be
#     read, as in a container, every place looks like another one.)
#   /etc is a mount of its own that keeps changes in memory.
#   /etc/resolv.conf is another file than the computer's.

faro_rig_guard() {
    local why= now= line
    _faro_differs() { # what, the value outside, the value here
        if [ -z "$2" ]; then why="nothing says what $1 is outside"
        elif [ -z "$3" ]; then why="$1 can't be read here"
        elif [ "$2" = "$3" ]; then why="$1 is the computer's own"
        else return 0; fi
        return 1
    }
    if [ "${FARO_RIG_SANDBOX:-}" != 1 ]; then
        why="FARO_RIG_SANDBOX isn't set"
    elif _faro_differs "the network" "${FARO_RIG_OUTER_NET:-}" "$(readlink /proc/self/ns/net 2> /dev/null)" &&
        _faro_differs "the set of mounts" "${FARO_RIG_OUTER_MNT:-}" "$(readlink /proc/self/ns/mnt 2> /dev/null)"; then
        # The last mount at /etc is the one that is seen. (Not with awk, which
        # is found through /etc on Debian and Ubuntu.)
        while read -r -a line; do
            [ "${line[4]:-}" = /etc ] || continue
            now=${line[*]:5}
            now=${now#* - }
        done < /proc/self/mountinfo 2> /dev/null
        now=${now%% *}
        case $now in
            overlay | tmpfs)
                _faro_differs "/etc/resolv.conf" "${FARO_RIG_OUTER_RESOLV:-}" \
                    "$(stat -c %d:%i /etc/resolv.conf 2> /dev/null)" || :
                ;;
            *) why="/etc isn't a copy" ;;
        esac
    fi
    unset -f _faro_differs
    [ -z "$why" ] && return 0
    echo "guard.sh: not inside rigs/sandbox.sh, nothing was done: $why" >&2
    return 1
}
faro_rig_guard || exit 1
