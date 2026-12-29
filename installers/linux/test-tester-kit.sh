#!/bin/bash
# Checks what the tester's kit (tester-kit/faro-kit) makes of a computer on
# which Faro is installed, which no rig has: what its part `installed` says of
# SELinux, and that the parts Faro would be in the way of don't start.
#
#   installers/linux/test-tester-kit.sh
#
# The script is run as it is, as an ordinary user with a terminal, in a file
# system of its own (bubblewrap: `apt install bubblewrap`) that has this
# computer's programs, but stand-ins for Faro, sudo, systemctl, ps and
# SELinux's tools. What the stand-ins for ausearch and journalctl print, and
# how they fail or complain, was taken from ausearch 3.1.2 and systemd 255. The
# refusals decided outside the kernel are worded as in the sources of systemd
# 255, dbus-daemon 1.14 and dbus-broker 35 to 37 (37 puts "selinux/avc: " in
# front where it can't write to the audit log), and the hex and the classes of the
# network in the kernel's as in that of Linux 6.8: no computer here has SELinux to make a real one.
#
# Works as an ordinary user where such a user may make namespaces. Ubuntu
# 24.04 forbids it, so there it needs root.
set -euo pipefail

here="$(cd "$(dirname "$0")" && pwd)"
KIT="${KIT:-$here/tester-kit/faro-kit}"
fail() { echo "test-tester-kit: FAIL: $*" >&2; exit 1; }
command -v bwrap > /dev/null || fail "needs bubblewrap"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
chmod 755 "$work"
mkdir "$work"/{stubs,faro,home}
# The sandbox's user is nobody to the owner of the checkout, even when root runs
# this, and may not reach into a home of mode 750. So it gets a copy.
install -m 755 "$KIT" "$work/faro-kit"

stub() { # NAME: standard input is its script
    { echo '#!/bin/bash'; cat; } > "$work/stubs/$1"
    chmod 755 "$work/stubs/$1"
}
stub sudo <<'EOS'
[ "$SUDO" = yes ] || { echo "sudo: 3 incorrect password attempts" >&2; exit 1; }
command -v "$1" > /dev/null || { echo "sudo: $1: command not found" >&2; exit 1; }
exec "$@"
EOS
stub getenforce <<< 'echo Enforcing'
# What runs. The refusals below are of a time when all but the last ran.
SERVICE_TYPE=system_u:system_r:unconfined_service_t:s0
AGENT_TYPE=system_u:system_r:made_up_agent_t:s0
running() { # PID SECONDS LABEL CONTROL-GROUP COMM, in lines
    { cat; echo "88 0 $SERVICE_TYPE 0::/system.slice/new.service newcomer"; } > "$work/running"
}
service_runs() { echo "4242 9000 $SERVICE_TYPE 0::/system.slice/faro-service.service faro-service"; }
agent_runs() { echo "4300 9000 $AGENT_TYPE 0::/user.slice/user-1000.slice/faro-agent-1.scope faro-agent"
    echo "4301 9000 $AGENT_TYPE 0::/user.slice/user-1000.slice/faro-agent-1.scope exe"; }
others_run() { echo "77 9000 $SERVICE_TYPE 0::/system.slice/httpd.service httpd"
    echo "78 9000 system_u:system_r:systemd_logind_t:s0 0::/system.slice/systemd-logind.service systemd-logind"; }
{ service_runs; agent_runs; others_run; } | running
stub ps <<< "cat '$work/running'"
stub faro-service <<< 'echo "Service:      running"; echo "GNOME part:   installed, for GNOME 46"'
stub systemctl <<'EOS'
case "$*" in
    "is-active faro-service.service") echo active ;;
    "is-active --quiet faro-service.service") ;;
    "is-active --quiet auditd.service") [ "$AUDITD" = yes ] ;;
    *) exit 1 ;;
esac
EOS
WHEN=$(($(date +%s) - 60)) # after the start of what runs
refusal() { # PID COMM PERMISSION [CONTEXT [WHAT WAS REFUSED, with its context and class]]
    local what=" ${5:-name=\"secret-name\" dev=\"tmpfs\" ino=12 to user_u:object_r:user_tmp_t:s0 tclass=sock_file}"
    echo "----"
    echo "time->Tue Dec 29 17:15:51 2026"
    echo "type=AVC msg=audit($WHEN.100:11): avc:  denied  { $3 } for  pid=$1 comm=\"$2\"${what% to *} scontext=${4:-$SERVICE_TYPE} tcontext=${what##* to } permissive=0"
}
# What systemd (as the first process) and the system's bus have written down.
user_refusal() { # MESSAGE
    echo "----"
    echo "time->Tue Dec 29 17:15:51 2026"
    echo "type=USER_AVC msg=audit($WHEN.100:12): pid=1 uid=0 auid=4294967295 ses=4294967295 subj=system_u:system_r:init_t:s0 msg='$1 permissive=0 exe=\"/usr/lib/systemd/systemd\" sauid=0 hostname=? addr=? terminal=?'"
}
SYSTEM="scontext=system_u:system_r:unconfined_service_t:s0 tcontext=system_u:system_r:init_t:s0 tclass=system"
BUS="scontext=system_u:system_r:unconfined_service_t:s0 tcontext=system_u:system_r:systemd_logind_t:s0 tclass=dbus"
by_systemd() { # PERMISSION COMMAND
    echo "avc:  denied  { $1 } for auid=n/a uid=0 gid=0 path=\"/secret-unit\" cmdline=\"$2\" function=\"method_secret\" $SYSTEM"
}
by_daemon() { echo "avc:  denied  { send_msg } for msgtype=method_call interface=secret.Name member=Secret dest=secret.Name spid=$1 tpid=$2 $BUS"; }
by_broker_37() { echo "selinux/avc: $(by_broker)"; }
by_broker() { echo "avc:  denied  { send_msg } for  $BUS"; } # it doesn't say whose
ausearch() { # STATUS, standard input is what the log has, $ERR what it complains of
    cat > "$work/found"
    printf '%s' "$ERR" > "$work/complaint"
    # Like the real one, it finds only the types it is asked for.
    stub ausearch <<EOS
[ "\$1 \$3 \$4" = "-m -ts boot" ] || { echo "stand-in: \$*" >&2; exit 2; }
case "\$*" in *--debug*) cat ;; *) grep -v '^Malformed' ;; esac < '$work/complaint' >&2
if [ $1 = 0 ]; then
    grep -iE "^(node=[^ ]+ )?type=(\${2//,/|}) " '$work/found' | sed 's/^/----\n/' | grep . && exit 0
    echo '<no matches>' >&2; exit 1
fi
exit $1
EOS
}
journal() { # the same; it says nothing when there is nothing
    cat > "$work/journal"
    printf '%s' "$ERR" > "$work/journal-complaint"
    stub journalctl <<EOS
[ "\$1 \$2" = "-b -q" ] || { echo "stand-in: \$*" >&2; exit 2; }
case "\$*" in *-o\ verbose*) cat '$work/history'; echo '${HISTORY_ERR:-}' >&2; exit ${HISTORY_CODE:-0} ;; esac
cat '$work/journal-complaint' >&2
[ -z "${KILLED:-}" ] || exit 137
grep -iE 'avc: +denied' '$work/journal'
EOS
}
history() { # what Faro's service has written: PID... of it; agents' in $AGENTS
    local pid
    for pid in "$@"; do
        echo "Tue 2026-12-29 17:00:00.000000 UTC [s=1;i=1;b=2;m=3;t=4;x=5]"
        echo "    _PID=$pid"
        echo "    _SELINUX_CONTEXT=$SERVICE_TYPE"
        echo "    MESSAGE= INFO faro_service: listening pid=6666"
    done > "$work/history"
    for pid in ${AGENTS:-}; do
        echo "    MESSAGE= INFO faro_service::source::linux_agents: agent running in a session session=1 pid=$pid"
    done >> "$work/history"
}
AGENTS=4300 history 4242
cp "$work/stubs/faro-service" "$work/faro/faro-service"

# This computer's /usr, but /usr/lib/faro, which it may not have.
binds=(--tmpfs / --proc /proc --dev /dev --ro-bind /etc /etc)
for f in /usr/*; do [[ "$f" == /usr/lib ]] || binds+=(--ro-bind "$f" "$f"); done
for f in /usr/lib/*; do [[ "$f" == /usr/lib/faro ]] || binds+=(--ro-bind "$f" "$f"); done
for f in bin sbin lib lib64; do [[ ! -e "/$f" ]] || binds+=(--symlink "usr/$f" "/$f"); done
binds+=(--ro-bind "$work/faro" /usr/lib/faro --bind "$work" "$work" --ro-bind "$work/faro-kit" /kit/faro-kit)

ran=0
SUDO=yes AUDITD=yes ERR="" CODE=0
# kit WHAT ARGS...: what it wrote is in $said, how it ended in $CODE.
kit() {
    what=$1; shift
    rm -rf "${work:?}/home"; mkdir "$work/home"
    CODE=0
    # `script` gives it the terminal it wants.
    bwrap --unshare-user --uid 1000 --gid 1000 --unshare-pid --unshare-net --die-with-parent \
        "${binds[@]}" --clearenv --setenv PATH "$work/stubs:/usr/bin:/bin" --setenv HOME "$work/home" \
        --setenv SHELL /bin/bash --setenv SUDO "$SUDO" --setenv AUDITD "$AUDITD" \
        --setenv XDG_SESSION_TYPE wayland --setenv XDG_SESSION_ID 1 --setenv XDG_CURRENT_DESKTOP GNOME \
        script -qec "/kit/faro-kit $*" /dev/null < /dev/null > "$work/screen" 2>&1 || CODE=$?
    said="$(cat "$work/home/faro-results.txt" 2> /dev/null || true)"
    ran=$((ran + 1))
}
wrong() { cat "$work/screen" >&2; echo "$said" >&2; fail "$what: $*"; }
says() { grep -qxF -- "$1" <<< "$said" || wrong "should say: $1"; }
silent() { ! grep -qE -- "$1" <<< "$said" || wrong "should not say: $1"; }
CLEAN="OK: SELinux refused nothing of Faro's since the start of the computer"
FORM="scontext=system_u:system_r:unconfined_service_t:s0 tcontext=user_u:object_r:user_tmp_t:s0 tclass=sock_file"

# ---- nothing refused --------------------------------------------------------
ERR="" journal < /dev/null
ERR=$'<no matches>\n' ausearch 1 < /dev/null
kit "nothing refused" installed
[ $CODE = 0 ] || wrong "ended with $CODE"
says "$CLEAN"
says "runs as: system_u:system_r:unconfined_service_t:s0 faro-service"
says "status: GNOME part:   installed, for GNOME 46"
silent '^NOT AS EXPECTED|^COULD NOT LOOK|bash'
refusal 77 httpd getattr | ERR="" ausearch 0
kit "somebody else's refusal" installed
says "$CLEAN"
silent '^NOT AS EXPECTED|^COULD NOT LOOK|httpd'
{ user_refusal "$(by_systemd start "/usr/bin/httpd -k")"; user_refusal "$(by_daemon 77 78)"; } | ERR="" ausearch 0
echo "selinux: $(by_systemd status /usr/bin/httpd)" | ERR="" journal
kit "somebody else's, refused by systemd and the bus" installed
says "$CLEAN"
silent '^NOT AS EXPECTED|^COULD NOT LOOK|httpd'
ERR="" journal < /dev/null
# Its process is gone, but its type is none of Faro's.
HTTPD=system_u:system_r:httpd_t:s0
refusal 999999 httpd getattr $HTTPD | ERR="" ausearch 0
kit "somebody else's, whose process is gone" installed
says "$CLEAN"
silent '^NOT AS EXPECTED|^COULD NOT LOOK|httpd'
grep -q '^that is as far as .*SELINUX_ERR' <<< "$said" || wrong "should say what OK leaves out"

# ---- something refused ------------------------------------------------------
{ refusal 4242 faro-service "read write"; refusal 77 httpd getattr
  refusal 4242 faro-service "read write"; refusal 4242 tokio-rt-worker ptrace; } | ERR="" ausearch 0
for AUDITD in yes no; do
    kit "refused, auditd: $AUDITD" installed
    says "NOT AS EXPECTED: refused, how often and what: 2 { read write } comm=\"faro-service\" $FORM"
    says "NOT AS EXPECTED: refused, how often and what: 1 { ptrace } comm=\"tokio-rt-worker\" $FORM"
    silent '^OK|^COULD NOT LOOK|httpd|secret'
    [ "$(grep -c '^NOT AS' <<< "$said")" = 2 ] || wrong "two lines"
done
AUDITD=yes
grep -q '^Not as expected in this run: 2' "$work/screen" || wrong "counts them"
# Not by the kernel, but by systemd and by the bus, which name Faro's program or
# the processes at both ends.
{ user_refusal "$(by_systemd start "/usr/lib/faro/faro-service run")"; user_refusal "$(by_daemon 4242 78)"
  user_refusal "$(by_daemon 78 4242)"; } | ERR="" ausearch 0
kit "refused by systemd and the bus" installed
says "NOT AS EXPECTED: refused, how often and what: 1 { start } $SYSTEM"
says "NOT AS EXPECTED: refused, how often and what: 2 { send_msg } $BUS"
silent '^OK|^COULD NOT LOOK|[Ss]ecret'
# A person's own systemd and bus may not write to the audit log.
ERR=$'<no matches>\n' ausearch 1 < /dev/null
{ echo "selinux: $(by_systemd status "/usr/lib/faro/faro-service run")"; by_daemon 4242 78; } | ERR="" journal
kit "refused by a person's systemd and bus" installed
says "NOT AS EXPECTED: refused, how often and what: 1 { status } $SYSTEM"
says "NOT AS EXPECTED: refused, how often and what: 1 { send_msg } $BUS"
silent '^OK|^COULD NOT LOOK|[Ss]ecret'
ERR="" journal < /dev/null

# The service was restarted, or an agent ended: the journal knows their numbers.
{ refusal 5555 tokio-rt-worker write; refusal 5600 pw-data-loop read $AGENT_TYPE; refusal 4301 exe map $AGENT_TYPE; } | ERR="" ausearch 0
AGENTS="5600 4300" history 5555 4242
kit "refused before a restart" installed
says "NOT AS EXPECTED: refused, how often and what: 1 { write } comm=\"tokio-rt-worker\" $FORM"
says "NOT AS EXPECTED: refused, how often and what: 1 { read } comm=\"pw-data-loop\" ${FORM/$SERVICE_TYPE/$AGENT_TYPE}"
says "NOT AS EXPECTED: refused, how often and what: 1 { map } comm=\"exe\" ${FORM/$SERVICE_TYPE/$AGENT_TYPE}"
silent '^OK|^COULD NOT LOOK'
AGENTS=4300 history 4242
# auditd can put the computer's name in front (name_format).
refusal 4242 faro-service read | sed 's/^type/node=here type/' | ERR="" ausearch 0
kit "a log with the computer's name" installed
says "NOT AS EXPECTED: refused, how often and what: 1 { read } comm=\"faro-service\" $FORM"
silent '^OK'
ERR=$'<no matches>\n' ausearch 1 < /dev/null

# The kernel names Faro's process as what was refused.
LOGIND=system_u:system_r:systemd_logind_t:s0
refusal 78 systemd-logind signal $LOGIND "opid=4242 ocomm=\"tokio-rt-worker\" to $SERVICE_TYPE tclass=process" | ERR="" ausearch 0
kit "somebody else's, of the service's process" installed
says "NOT AS EXPECTED: refused, how often and what: 1 { signal } comm=\"systemd-logind\" ocomm=\"tokio-rt-worker\" scontext=$LOGIND tcontext=$SERVICE_TYPE tclass=process"
silent '^OK|^COULD NOT LOOK'
{ refusal 78 systemd-logind signal $LOGIND "to $SERVICE_TYPE tclass=process"
  echo "type=OBJ_PID msg=audit($WHEN.100:11): opid=4242 oauid=-1 ouid=0 oses=-1 obj=$SERVICE_TYPE ocomm=\"tokio-rt-worker\""; } > "$work/event"
stub ausearch <<< "cat '$work/event'"
kit "the process is in a record beside the refusal" installed
says "NOT AS EXPECTED: refused, how often and what: 1 { signal } comm=\"systemd-logind\" scontext=$LOGIND tcontext=$SERVICE_TYPE tclass=process"
silent '^OK|^COULD NOT LOOK'
# The kernel writes a name with a space in hex, and a command line too.
hex() { od -An -v -tx1 | tr -d ' \n' | tr a-f A-F; }
XORG=system_u:system_r:xserver_t:s0
{ service_runs; agent_runs; others_run; echo "79 9000 $XORG 0::/user.slice/user-1000.slice/session-1.scope Xorg"; } | running
MEMORY="to user_u:object_r:user_tmpfs_t:s0 tclass=file"
for name in "/memfd:faro-capture (deleted)" "/memfd:faro-picture (deleted)" "/opt/FARO files/x"; do
    refusal 79 Xorg "read write" $XORG "path=$(printf %s "$name" | hex) dev=\"tmpfs\" ino=9 $MEMORY" | ERR="" ausearch 0
    kit "in hex: $name" installed
    says "NOT AS EXPECTED: refused, how often and what: 1 { read write } comm=\"Xorg\" scontext=$XORG tcontext=${MEMORY#to }"
    silent '^OK|^COULD NOT LOOK|memfd|2F6D'
done
refusal 79 Xorg read $XORG "path=$(printf '/opt/Faro files/x' | hex | tr A-F a-f) dev=\"tmpfs\" ino=9 $MEMORY" | ERR="" ausearch 0
kit "in hex, in small letters" installed
says "NOT AS EXPECTED: refused, how often and what: 1 { read } comm=\"Xorg\" scontext=$XORG tcontext=${MEMORY#to }"
stub ausearch <<< "cat '$work/event'"
for record in "PROCTITLE msg=audit($WHEN.100:11): proctitle=$(printf '/usr/lib/faro/faro-agent\0run' | hex)" \
    "EXECVE msg=audit($WHEN.100:11): argc=2 a0=\"exe\" a1=$(printf '/etc/faro/a b' | hex)"; do
    { refusal 999999 exe read $HTTPD; echo "type=$record"; } > "$work/event"
    kit "a command line in hex: ${record%% *}" installed
    says "NOT AS EXPECTED: refused, how often and what: 1 { read } comm=\"exe\" ${FORM/$SERVICE_TYPE/$HTTPD}"
    silent '^OK|^COULD NOT LOOK'
done
# Other names in hex, the same digits half a letter off, and a system call's
# numbers don't name it.
{ refusal 79 Xorg read $XORG "path=$(printf '/memfd:far o (deleted)' | hex) dev=\"tmpfs\" ino=9 $MEMORY"
  refusal 79 Xorg read $XORG "path=2F06661726F020 dev=\"tmpfs\" ino=9 $MEMORY"
  echo "type=SYSCALL msg=audit($WHEN.100:11): arch=c000003e syscall=0 a0=6661726f a1=7f6661726f00 a2=0 a3=0 items=0 pid=79"; } > "$work/event"
kit "in hex, but not Faro" installed
says "$CLEAN"
silent '^NOT AS EXPECTED|^COULD NOT LOOK|Xorg'
{ service_runs; agent_runs; others_run; } | running

# ---- could not look ---------------------------------------------------------
# The process is gone, and nothing else says whose it was.
unsure() { # WHAT IT SHOWS, but for the words in front
    says "COULD NOT LOOK: whose refusal this is, how often and what: $1"
    silent '^OK|^NOT AS EXPECTED'
}
refusal 999999 tokio-rt-worker write | ERR="" ausearch 0
kit "a thread of a process that is gone" installed
unsure "1 { write } comm=\"tokio-rt-worker\" $FORM"
refusal 999999 tokio-rt-worker write $HTTPD | ERR="" ausearch 0
kit "a runtime's thread, of another type" installed
unsure "1 { write } comm=\"tokio-rt-worker\" ${FORM/$SERVICE_TYPE/$HTTPD}"
refusal 999999 sh execute | ERR="" ausearch 0
kit "of Faro's type, gone" installed
unsure "1 { execute } comm=\"sh\" $FORM"
refusal 999999 sh execute $AGENT_TYPE | ERR="" ausearch 0
kit "of the agent's type, gone" installed
unsure "1 { execute } comm=\"sh\" ${FORM/$SERVICE_TYPE/$AGENT_TYPE}"
refusal 88 worker write | ERR="" ausearch 0
kit "the number belongs to a newer process" installed
unsure "1 { write } comm=\"worker\" $FORM"
refusal 77 httpd getattr $HTTPD | ERR="" ausearch 0
AGENTS=4300 history 77 4242
kit "the number was the service's, and is another's now" installed
unsure "1 { getattr } comm=\"httpd\" ${FORM/$SERVICE_TYPE/$HTTPD}"
AGENTS=4300 history 4242
user_refusal "$(by_daemon 999999 78)" | ERR="" ausearch 0
kit "the bus names a process that is gone" installed
unsure "1 { send_msg } $BUS"
ERR=$'<no matches>\n' ausearch 1 < /dev/null
by_daemon 78 999999 | ERR="" journal
kit "a person's bus names one that is gone" installed
unsure "1 { send_msg } $BUS"
ERR="" journal < /dev/null
# The other end may be Faro: its entry in /proc, its open file, its socket.
to_faro() { # WHAT SHOWN ARGS-OF-refusal...
    local what=$1 shown=$2; shift 2
    refusal "$@" | ERR="" ausearch 0
    kit "$what" installed
    unsure "1 { $3 } comm=\"$2\" ${shown}scontext=$4 tcontext=${5##*to }"
}
POLKIT=system_u:system_r:policykit_t:s0
{ service_runs; agent_runs; others_run; echo "79 9000 $POLKIT 0::/system.slice/polkit.service polkitd"; } | running
to_faro "polkit may not look at the service" "" 79 polkitd search $POLKIT "name=\"4242\" dev=\"proc\" ino=9 to $SERVICE_TYPE tclass=dir"
to_faro "an entry of /proc without its process" "" 79 polkitd read $POLKIT "name=\"stat\" dev=\"proc\" ino=9 to $SERVICE_TYPE tclass=file"
to_faro "a number in /proc that is no process" "" 79 polkitd read $POLKIT "name=\"77\" dev=\"proc\" ino=9 to $SERVICE_TYPE tclass=lnk_file"
to_faro "an open file of an agent" "" 78 systemd-logind use $LOGIND "path=\"anon_inode:x\" dev=\"anon_inodefs\" ino=9 to $AGENT_TYPE tclass=fd"
to_faro "Faro's type at both ends" "" 77 httpd connectto $SERVICE_TYPE "path=002F746D70 to $SERVICE_TYPE tclass=unix_stream_socket"
to_faro "a process that is gone, of Faro's type" 'ocomm="sh" ' 78 systemd-logind signal $LOGIND "opid=999999 ocomm=\"sh\" to $SERVICE_TYPE tclass=process"
to_faro "a runtime's thread that is gone" 'ocomm="tokio-rt-worker" ' 78 systemd-logind signal $LOGIND "opid=999999 ocomm=\"tokio-rt-worker\" to $HTTPD tclass=process"
user_refusal "$(by_daemon 78 "" | sed "s/ tpid=//; s/tcontext=[^ ]*/tcontext=$SERVICE_TYPE/")" | ERR="" ausearch 0
kit "the bus names one end, and the other is of Faro's type" installed
unsure "1 { send_msg } scontext=$SERVICE_TYPE tcontext=$SERVICE_TYPE tclass=dbus"
# The process still runs and isn't Faro's, but the type isn't its own: the kernel
# weighs a packet by the type of its socket, in whatever process was running.
PACKET="saddr=192.0.2.1 src=443 netif=eth0 to system_u:object_r:made_up_packet_t:s0 tclass=packet"
to_faro "a socket of Faro's type, in another program" "" 78 systemd-logind recv $SERVICE_TYPE "$PACKET"
to_faro "a socket of the agent's type, in another program" "" 78 systemd-logind recv $AGENT_TYPE "$PACKET"
# Each class of the network, with the permission and the type that go with it.
NETWORK=("packet recv made_up_packet_t" "peer recv netlabel_peer_t" "netif ingress netif_t"
    "node recvfrom node_t" "association recvfrom ipsec_spd_t")
on_network() { # PID COMM CONTEXT "CLASS PERMISSION TYPE"
    local class permission type
    read -r class permission type <<< "$4"
    refusal "$1" "$2" "$permission" "$3" "saddr=192.0.2.1 src=443 netif=eth0 to system_u:object_r:$type:s0 tclass=$class"
}
for item in "${NETWORK[@]}"; do
    read -r class permission type <<< "$item"
    on_network 77 httpd $SERVICE_TYPE "$item" | ERR="" ausearch 0
    kit "class $class: a socket of Faro's type, in a program of the same type" installed
    unsure "1 { $permission } comm=\"httpd\" scontext=$SERVICE_TYPE tcontext=system_u:object_r:$type:s0 tclass=$class"
    on_network 4242 tokio-rt-worker $HTTPD "$item" | ERR="" ausearch 0
    kit "class $class: another program's socket, while Faro ran" installed
    says "$CLEAN"
    silent '^NOT AS EXPECTED|^COULD NOT LOOK|tokio'
done
to_faro "a port, by the type of the socket" "" 78 systemd-logind name_bind $SERVICE_TYPE "src=80 to system_u:object_r:http_port_t:s0 tclass=tcp_socket"
to_faro "a number in /proc with another type than its process" "" 78 systemd-logind search $LOGIND "name=\"77\" dev=\"proc\" ino=9 to $AGENT_TYPE tclass=dir"
user_refusal "$(by_daemon 78 78)" | ERR="" ausearch 0
kit "the bus gives a process another type than it has" installed
unsure "1 { send_msg } $BUS"
refusal 4242 tokio-rt-worker recv $SERVICE_TYPE "$PACKET" | ERR="" ausearch 0
kit "a socket of Faro's type, in Faro" installed
says "NOT AS EXPECTED: refused, how often and what: 1 { recv } comm=\"tokio-rt-worker\" scontext=$SERVICE_TYPE tcontext=${PACKET##*to }"
silent '^OK|^COULD NOT LOOK'
{ refusal 78 systemd-logind recv $HTTPD "$PACKET"
  refusal 78 systemd-logind read $HTTPD; } | ERR="" ausearch 0
kit "a type that is neither the process's nor Faro's" installed
says "$CLEAN"
silent '^NOT AS EXPECTED|^COULD NOT LOOK|logind'
# But not when the record shows that it is another program's.
{ refusal 79 polkitd search $POLKIT "name=\"77\" dev=\"proc\" ino=9 to $SERVICE_TYPE tclass=dir"
  refusal 78 systemd-logind signal $LOGIND "opid=77 ocomm=\"httpd\" to $SERVICE_TYPE tclass=process"
  refusal 77 httpd execmem $SERVICE_TYPE "to $SERVICE_TYPE tclass=process"
  refusal 77 httpd "execmem execstack" $SERVICE_TYPE "to $SERVICE_TYPE tclass=process"
  refusal 77 httpd sys_admin $SERVICE_TYPE "capability=21 to $SERVICE_TYPE tclass=capability"
  refusal 77 httpd connectto $SERVICE_TYPE "path=002F746D70 to $LOGIND tclass=unix_stream_socket"; } | ERR="" ausearch 0
kit "between other programs" installed
says "$CLEAN"
silent '^NOT AS EXPECTED|^COULD NOT LOOK|httpd|polkitd'
to_faro "a file of Faro's type" "" 78 systemd-logind read $LOGIND "name=\"x\" to ${SERVICE_TYPE/system_r/object_r} tclass=file"
to_faro "a signal beside execmem" "" 77 httpd "execmem signal" $SERVICE_TYPE "to $SERVICE_TYPE tclass=process"
{ service_runs; others_run; } | running
to_faro "no agent runs, and its type isn't known" "" 78 systemd-logind use $LOGIND "path=\"x\" to $AGENT_TYPE tclass=fd"
refusal 77 httpd getattr | ERR="" ausearch 0
kit "no agent runs, and a file was refused" installed
says "$CLEAN"
{ service_runs; agent_runs; others_run; } | running
# A type clears nobody while Faro's own aren't all known.
refusal 999999 httpd getattr $HTTPD | ERR="" ausearch 0
{ service_runs; others_run; } | running
kit "no agent runs" installed
unsure "1 { getattr } comm=\"httpd\" ${FORM/$SERVICE_TYPE/$HTTPD}"
{ service_runs; agent_runs; others_run; } | running
: > "$work/history"
kit "nothing of the service in the journal" installed
unsure "1 { getattr } comm=\"httpd\" ${FORM/$SERVICE_TYPE/$HTTPD}"
AGENTS=4300 history 4242
HISTORY_ERR="Journal file /var/log/journal/0123456789abcdef0123456789abcdef/system.journal corrupted, ignoring file." ERR="" journal < /dev/null
kit "not all of the service's journal was read" installed
unsure "1 { getattr } comm=\"httpd\" ${FORM/$SERVICE_TYPE/$HTTPD}"
ERR="" journal < /dev/null
ERR=$'<no matches>\n' ausearch 1 < /dev/null
by_broker_37 | ERR="" journal
kit "dbus-broker 37" installed
unsure "1 { send_msg } $BUS"
# A line in a form the kit doesn't know may be a refusal in the words of a newer
# program, or anything a program wrote. It is not blamed on Faro, though it says
# faro, and nothing is cleared over it either.
UNREAD="COULD NOT LOOK: what the journal means by 'avc: denied' in a line of another form, how often and what:"
{ echo "somebody wrote avc:  denied  { faro }"; echo "bus: $(by_broker)"; echo "AVC: denied, secret-name"; } | ERR="" journal
kit "lines of another form" installed
says "$UNREAD 1 { faro }"
says "$UNREAD 1 { send_msg }"
says "$UNREAD 1 "
silent '^OK|^NOT AS EXPECTED|secret'
KILLED=yes ERR="" journal < /dev/null
kit "journalctl was ended" installed
says "COULD NOT LOOK: what a person's own systemd and bus refused"
silent '^OK|^NOT AS EXPECTED'
ERR="" journal < /dev/null
stub getenforce <<< 'echo Disabled'
kit "SELinux is off" installed
says "COULD NOT LOOK: what SELinux refuses (it is switched off)"
silent '^OK|^NOT AS EXPECTED'
stub getenforce <<< 'echo Enforcing'
user_refusal "$(by_broker)" | ERR="" ausearch 0
by_broker | ERR="" journal
kit "the bus doesn't say whose" installed
says "COULD NOT LOOK: whose refusal this is, how often and what: 2 { send_msg } $BUS"
silent '^OK|^NOT AS EXPECTED'
ERR=$'<no matches>\n' ausearch 1 < /dev/null
ERR=$'No journal files were opened due to insufficient permissions.\n' journal < /dev/null
kit "no journal" installed
says "COULD NOT LOOK: what a person's own systemd and bus refused (No journal files were opened due to insufficient permissions.)"
silent '^OK|^NOT AS EXPECTED'
# Without any journal, journalctl says nothing at all, as when it finds nothing.
# Only what the service wrote shows that there is one.
NO_JOURNAL="COULD NOT LOOK: what a person's own systemd and bus refused"
NOTHING_THERE="$NO_JOURNAL (the journal has nothing of Faro's service since the start of the computer)"
history
for HISTORY_CODE in 1 0; do
    ERR="" journal < /dev/null
    kit "nothing in the journal, and journalctl ends with $HISTORY_CODE" installed
    says "$NOTHING_THERE"
    silent '^OK|^NOT AS EXPECTED'
done
refusal 4242 faro-service read | ERR="" ausearch 0
kit "nothing in the journal, beside a refusal of Faro's" installed
says "$NOTHING_THERE"
says "NOT AS EXPECTED: refused, how often and what: 1 { read } comm=\"faro-service\" $FORM"
silent '^OK'
ERR=$'<no matches>\n' ausearch 1 < /dev/null
AGENTS=4300 history 4242
HISTORY_CODE=1 ERR="" journal < /dev/null
kit "the service's journal was not read to the end" installed
says "$NO_JOURNAL (journalctl ended with 1)"
silent '^OK|^NOT AS EXPECTED'
HISTORY_ERR="Journal file x corrupted, ignoring file." ERR="" journal < /dev/null
kit "the service's journal is damaged, and nothing was refused" installed
says "$NO_JOURNAL (Journal file x corrupted, ignoring file.)"
silent '^OK|^NOT AS EXPECTED'
ERR="" journal < /dev/null
# What was found is only part of it, though the program ended well.
CUT="Journal file /var/log/journal/0123456789abcdef0123456789abcdef/user-1000.journal corrupted, ignoring file."
CUT_SAID="COULD NOT LOOK: what a person's own systemd and bus refused (${CUT/0123456789abcdef0123456789abcdef/...})"
echo "selinux: $(by_systemd status /usr/bin/httpd)" | ERR="$CUT"$'\n' journal
kit "a journal that is damaged, beside somebody else's refusal" installed
says "$CUT_SAID"
silent '^OK|^NOT AS EXPECTED'
by_daemon 4242 78 | ERR="$CUT"$'\n' journal
kit "a journal that is damaged, beside a refusal of Faro's" installed
says "$CUT_SAID"
says "NOT AS EXPECTED: refused, how often and what: 1 { send_msg } $BUS"
silent '^OK'
ERR="" journal < /dev/null
MALFORMED='Malformed event skipped, rc=11. type=SYSCALL msg=audit(1.1:1): secret'
SKIPPED="COULD NOT LOOK: what SELinux refused (Malformed event skipped, rc=11 type=SYSCALL)"
ERR="$MALFORMED"$'\n' ausearch 0 < /dev/null
kit "a record left out, and no other" installed
says "$SKIPPED"
silent '^OK|^NOT AS EXPECTED|secret'
{ refusal 77 httpd getattr; refusal 4242 faro-service read; } | ERR="$MALFORMED"$'\n' ausearch 0
kit "a record left out beside others" installed
says "$SKIPPED"
says "NOT AS EXPECTED: refused, how often and what: 1 { read } comm=\"faro-service\" $FORM"
silent '^OK|secret|httpd'
refusal 77 httpd getattr | ERR=$'Config file /etc/audit/auditd.conf doesn\'t exist, skipping\n' ausearch 0
kit "where the log is isn't known" installed
says "COULD NOT LOOK: what SELinux refused (Config file /etc/audit/auditd.conf doesn't exist, skipping)"
silent '^OK|^NOT AS EXPECTED'
# These leave nothing out. The second has no end of line of its own.
ERR=$'sudo: unable to resolve host here: Name or service not known\nUnparsed type:-1\n - skippedUnparsed type:1999\n - skipped' ausearch 0 < /dev/null
kit "harmless words" installed
says "$CLEAN"
silent '^NOT AS EXPECTED|^COULD NOT LOOK'
ERR=$'<no matches>\n' ausearch 1 < /dev/null
AUDITD=no kit "auditd is stopped" installed
says "COULD NOT LOOK: what SELinux refused (auditd, which writes it down, is not running)"
silent '^OK|^NOT AS EXPECTED'
SUDO=no kit "no password" installed
says "COULD NOT LOOK: what SELinux refused (sudo: 3 incorrect password attempts)"
says "COULD NOT LOOK: what Faro's programs run as (sudo: 3 incorrect password attempts)"
says "COULD NOT LOOK: the service's status"
silent '^OK|^NOT AS EXPECTED'
grep -q '^Could not be looked at: 3' "$work/screen" || wrong "counts them"
ERR=$'Error opening /var/log/audit/audit.log (Permission denied)\n' ausearch 1 < /dev/null
kit "no log" installed
says "COULD NOT LOOK: what SELinux refused (Error opening /var/log/audit/audit.log (Permission denied))"
silent '^OK|^NOT AS EXPECTED'
refusal 4242 faro-service read | ERR="" ausearch 0
stub awk <<< 'echo "awk: broken" >&2; exit 127'
kit "the log can't be read through" installed
says "COULD NOT LOOK: what SELinux refused (awk: broken)"
silent '^OK|^NOT AS EXPECTED'
rm "$work/stubs/awk"
rm "$work/stubs/ausearch"
if [[ ! -e /usr/bin/ausearch ]]; then
    kit "no ausearch" installed
    says "COULD NOT LOOK: what SELinux refused (sudo: ausearch: command not found)"
    silent '^OK|^NOT AS EXPECTED'
fi

# ---- beside a running Faro --------------------------------------------------
for part in gnome kwin share browser "again update" ""; do
    kit "beside Faro: faro-kit $part" "$part"
    [ $CODE = 1 ] || wrong "ended with $CODE"
    grep -q "Faro runs on this computer" "$work/screen" || wrong "should say why"
    [ -z "$said" ] || wrong "should not have begun"
done

echo "test-tester-kit: ok, $ran runs"
