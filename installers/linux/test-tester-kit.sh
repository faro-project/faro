#!/bin/bash
# Checks what the tester's kit (tester-kit/faro-kit) makes of a computer on
# which Faro is installed, which no rig has: what its part `installed` says of
# SELinux, and that the parts Faro would be in the way of don't start.
#
#   installers/linux/test-tester-kit.sh
#
# The script is run as it is, as an ordinary user with a terminal, in a file
# system of its own (bubblewrap: `apt install bubblewrap`) that has this
# computer's programs, but stand-ins for Faro, sudo, systemctl, ps, pgrep and
# SELinux's tools. What the stand-in for ausearch prints, and how it fails, was
# taken from ausearch 3.1.2.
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
stub ps <<< 'echo "LABEL COMMAND"; echo "system_u:system_r:unconfined_service_t:s0 faro-service"; echo "a:b:c:s0 bash"'
stub pgrep <<< 'echo 4242'
stub faro-service <<< 'echo "Service:      running"; echo "GNOME part:   installed, for GNOME 46"'
stub systemctl <<'EOS'
case "$*" in
    "is-active faro-service.service") echo active ;;
    "is-active --quiet faro-service.service") ;;
    "is-active --quiet auditd.service") [ "$AUDITD" = yes ] ;;
    *) exit 1 ;;
esac
EOS
refusal() { # PID COMM PERMISSION
    echo "----"
    echo "time->Tue Dec 29 17:15:51 2026"
    echo "type=AVC msg=audit(1798564551.100:11): avc:  denied  { $3 } for  pid=$1 comm=\"$2\" name=\"secret-name\" dev=\"tmpfs\" ino=12 scontext=system_u:system_r:unconfined_service_t:s0 tcontext=user_u:object_r:user_tmp_t:s0 tclass=sock_file permissive=0"
}
ausearch() { # STATUS, standard input is what it finds, $ERR what it complains of
    cat > "$work/found"
    printf '%s' "$ERR" > "$work/complaint"
    { echo "cat '$work/found'; cat '$work/complaint' >&2; exit $1"; } | stub ausearch
}
cp "$work/stubs/faro-service" "$work/faro/faro-service"

# This computer's /usr, but /usr/lib/faro, which it may not have.
binds=(--tmpfs / --proc /proc --dev /dev --ro-bind /etc /etc)
for f in /usr/*; do [[ "$f" == /usr/lib ]] || binds+=(--ro-bind "$f" "$f"); done
for f in /usr/lib/*; do [[ "$f" == /usr/lib/faro ]] || binds+=(--ro-bind "$f" "$f"); done
for f in bin sbin lib lib64; do [[ ! -e "/$f" ]] || binds+=(--symlink "usr/$f" "/$f"); done
binds+=(--ro-bind "$work/faro" /usr/lib/faro --bind "$work" "$work" --ro-bind "$KIT" /kit/faro-kit)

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

# ---- could not look ---------------------------------------------------------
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
