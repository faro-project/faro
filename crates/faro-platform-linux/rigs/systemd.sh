#!/bin/bash
# Boots this computer's own systemd inside sandbox.sh and runs a command in
# it, as root: with the real logind, user managers, control groups, journal
# and units, and nothing of it on the computer itself.
#
#   sudo sandbox.sh bash systemd.sh COMMAND [ARGS...]
#   e.g.  sudo rigs/sandbox.sh bash rigs/systemd.sh bash -c 'systemctl status; journalctl -b'
#
# (Tried with systemd 255, Ubuntu 24.04. The kernel here also had the control
# groups' version 1 mounted elsewhere, which doesn't matter: inside there is
# version 2 alone, as on a member's computer.)
#
# systemd is the first process of a pid namespace of its own, below the
# sandbox's. What it could do to the kernel is kept from it:
#   /sys, /proc/sys   read-only, but for the control groups
#   /dev              a new one, with the harmless devices alone. There is no
#                     /dev/tty0, so `seat0` has no virtual terminals, and
#                     logind makes the last session that opens the active one
#   privileges        none to load modules, set the clock, restart or read
#                     the kernel's log
#   units             only the bus, logind and the journal are started. What
#                     the distribution starts at boot (mounts, udev, sysctl,
#                     the network, cleaning /tmp) isn't: every `.wants` folder
#                     and every generator is taken out of the sandbox's /usr
#   the journal       in memory; /var/log is the sandbox's own
#
# The command runs as the unit faro-rig-command.service, with the variables
# of sandbox.sh, those of install.sh and python.sh, and those that
# RIG_PASS names. When it ends, systemd stops everything and this script ends
# with the command's status. What it prints goes to $R/log/command.log, and is
# shown at the end; the whole journal to $R/log/journal.log. RIG_LIMIT is the
# longest it may take (default 30min).
set -eu
RIGS=$(cd "$(dirname "$0")" && pwd)
[ "${FARO_RIG_SANDBOX:-}" = 1 ] || { echo "systemd.sh: only inside sandbox.sh" >&2; exit 1; }

if [ "${1:-}" != --boot ]; then
    [ $# -gt 0 ] || { sed -n '2,/^set -eu/p' "$0" | grep '^#'; exit 2; }
    . "$RIGS/python.sh"
    for etc in /usr/lib/systemd /etc/systemd; do
        find "$etc/system" -mindepth 1 -maxdepth 1 \( -name '*.wants' -o -name '*.requires' \) -exec rm -rf {} +
        rm -rf "$etc/system-generators" "$etc/system-environment-generators"
    done
    mount -t tmpfs -o mode=755 tmpfs /var/log
    mkdir -p /etc/systemd/journald.conf.d
    # The journal's usual limit would drop what a chatty desktop says.
    printf '[Journal]\nStorage=volatile\nRateLimitBurst=0\nForwardToConsole=no\n' > /etc/systemd/journald.conf.d/faro-rig.conf
    {
        echo '#!/bin/bash'
        for v in RIGS R RIG_USER RIG_UID RIG_PYTHON FARO_RIG_SANDBOX \
            FARO_RIG_OUTER_NET FARO_RIG_OUTER_MNT FARO_RIG_OUTER_RESOLV ${RIG_PASS:-}; do
            printf 'export %s=%q\n' "$v" "${!v-}"
        done
        echo "$(printf '%q ' "$@")"
        echo 'code=$?'
        echo 'journalctl --no-pager --output=short-precise > "$R/log/journal.log"'
        echo 'echo $code > /run/faro-rig-code'
    } > /run/faro-rig-command
    chmod 755 /run/faro-rig-command
    cat > /etc/systemd/system/faro-rig.target <<UNIT
[Unit]
Requires=basic.target
Wants=systemd-journald.service systemd-logind.service dbus.socket systemd-user-sessions.service faro-rig-command.service
After=basic.target
UNIT
    cat > /etc/systemd/system/faro-rig-command.service <<UNIT
[Unit]
After=systemd-logind.service systemd-user-sessions.service dbus.socket
# However it ends, and also when it has removed \$R, where its output goes.
SuccessAction=exit
FailureAction=exit
[Service]
Type=oneshot
ExecStart=/run/faro-rig-command
TimeoutStartSec=${RIG_LIMIT:-30min}
StandardOutput=append:$R/log/command.log
StandardError=inherit
UNIT
    drop=-sys_module,-sys_time,-sys_rawio,-sys_boot,-syslog
    setpriv --bounding-set "$drop" --inh-caps "$drop" \
        unshare --mount --cgroup --pid --fork --kill-child bash "$RIGS/systemd.sh" --boot > "$R/log/systemd.log" 2>&1 || true
    cat "$R/log/command.log" || true
    code=$(cat /run/faro-rig-code 2> /dev/null) || {
        echo "systemd.sh: the command was not done:" >&2
        tail -20 "$R/log/systemd.log" >&2
        exit 1
    }
    exit "$code"
fi

mount --make-rprivate /
umount -l /sys/fs/cgroup
mount -t proc proc /proc
mount -t sysfs -o ro sysfs /sys
mount -t cgroup2 cgroup2 /sys/fs/cgroup
# logind asks here whether there are virtual terminals.
[ ! -e /sys/class/tty/tty0 ] || mount -t tmpfs -o ro tmpfs /sys/class/tty
mount --bind /proc/sys /proc/sys
mount -o remount,bind,ro /proc/sys
dev=/run/faro-rig-dev
mkdir $dev
mount -t tmpfs -o mode=755 tmpfs $dev
for n in null zero full random urandom tty; do cp -a /dev/$n $dev/; done
mkdir $dev/pts $dev/shm
mount -t devpts -o newinstance,ptmxmode=0666,mode=620,gid=5 devpts $dev/pts
mount -t tmpfs -o mode=1777 tmpfs $dev/shm
ln -s pts/ptmx $dev/ptmx
ln -s /proc/self/fd $dev/fd
for n in 0:stdin 1:stdout 2:stderr; do ln -s "fd/${n%:*}" "$dev/${n#*:}"; done
mount --move $dev /dev
# As systemd makes it on a computer, but not in what it takes for a container.
# A unit with mounts of its own, as Faro's, would else not see what is mounted
# after it started: /run/user/<uid>, at each login.
mount --make-rshared /
exec env -i container=faro-rig PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin \
    /lib/systemd/systemd --system --unit=faro-rig.target --log-target=console --show-status=yes
