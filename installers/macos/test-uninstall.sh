#!/bin/bash
# Check faro-uninstall's decisions without touching the system: a copy runs
# against a fake /Library in a temporary directory, with launchctl, pkgutil,
# ps and id replaced by stubs that log their arguments (networksetup, pfctl,
# dscacheutil, killall, security and tccutil too, so no real DNS, firewall,
# authorization or privacy setting is ever touched), and a fake
# faro-service whose `goodbye` and `restore-dns` exit with a chosen status.
# `launchctl print` answers from $LOADED when it is set (else everything
# is loaded), and `id -u` prints $FAKE_UID (default 0).
#
# Then the package scripts' start of the service (scripts/lib.sh's
# start_daemon), against the same launchctl stub.
#
#   installers/macos/test-uninstall.sh
set -euo pipefail

here="$(cd "$(dirname "$0")" && pwd)"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
fail() { echo "test-uninstall: FAIL: $*" >&2; exit 1; }

stubs="$work/stubs"
mkdir -p "$stubs"
for cmd in pkgutil pfctl dscacheutil killall security tccutil; do
    printf '#!/bin/bash\necho "%s $*" >> "$CALLS"\n' "$cmd" > "$stubs/$cmd"
done
# `print` answers from $LOADED (space-separated targets) when it is set;
# `bootstrap` fails the first $BOOTSTRAP_FAILS times (counted in
# $CALLS.bootstraps).
cat > "$stubs/launchctl" <<'EOF'
#!/bin/bash
echo "launchctl $*" >> "$CALLS"
case "$1" in
    print)
        [[ -z "${LOADED+set}" || " $LOADED " == *" $2 "* ]] || exit 113 ;;
    bootstrap)
        n="$(cat "$CALLS.bootstraps" 2>/dev/null || echo 0)"
        echo $((n + 1)) > "$CALLS.bootstraps"
        (( n >= ${BOOTSTRAP_FAILS:-0} )) || exit 37 ;;
esac
exit 0
EOF
# Wi-Fi and the Thunderbolt Bridge still point at Faro's resolver (in either
# order); Ethernet has the member's own; USB mixes a loopback with a real
# server, and Bluetooth has none set.
cat > "$stubs/networksetup" <<'EOF'
#!/bin/bash
echo "networksetup $*" >> "$CALLS"
case "$1" in
    -listallnetworkservices) printf 'An asterisk (*) denotes that a network service is disabled.\nWi-Fi\n*Ethernet\nThunderbolt Bridge\nUSB\nBluetooth PAN\n' ;;
    -getdnsservers)
        case "$2" in
            Wi-Fi) printf '127.0.0.1\n::1\n' ;;
            "Thunderbolt Bridge") printf '::1\n127.0.0.1\n' ;;
            USB) printf '127.0.0.1\n192.0.2.1\n' ;;
            "Bluetooth PAN") echo "There aren't any DNS Servers set on Bluetooth PAN." ;;
            *) echo 192.0.2.53 ;;
        esac ;;
esac
EOF
printf '#!/bin/bash\necho "${FAKE_UID:-0}"\n' > "$stubs/id"
printf '#!/bin/bash\necho "  501 /System/Library/CoreServices/loginwindow.app/Contents/MacOS/loginwindow"\necho "    0 /System/Library/CoreServices/loginwindow.app/Contents/MacOS/loginwindow"\necho "  201 /System/Library/CoreServices/loginwindow.app/Contents/MacOS/loginwindow"\n' > "$stubs/ps"
chmod 755 "$stubs"/*

# Lay out a fake installation under $1 and print the path of the copied
# uninstaller, its constants pointing there.
install_fake() {
    local root="$1"
    mkdir -p "$root/Library/LaunchDaemons" "$root/Library/LaunchAgents" \
        "$root/Library/Faro/bin" "$root/Library/Application Support/Faro" \
        "$root/Library/Logs/Faro" "$root/Users/ana/Library/Logs/Faro" \
        "$root/var/run/faro"
    touch "$root/var/run/faro/agent.501.sock"
    touch "$root/Library/LaunchDaemons/org.faro-project.service.plist" \
        "$root/Library/LaunchAgents/org.faro-project.agent.plist" \
        "$root/Library/Application Support/Faro/device.key" \
        "$root/Library/Logs/Faro/faro-service.log" \
        "$root/Users/ana/Library/Logs/Faro/faro-agent.log"
    # An account whose ~/Library/Logs points elsewhere: never followed.
    mkdir -p "$root/elsewhere/Faro" "$root/Users/eve/Library"
    touch "$root/elsewhere/Faro/keep"
    ln -s "$root/elsewhere" "$root/Users/eve/Library/Logs"
    cat > "$root/Library/Faro/bin/faro-service" <<'EOF'
#!/bin/bash
echo "faro-service $*" >> "$CALLS"
# Interrupt the uninstaller while the goodbye runs, as Ctrl-C or a closed
# terminal would: the signal reaches both (the terminal's foreground
# process group), and the goodbye dies of it unless it is ignored.
if [[ "$1" == goodbye && -n "${INTERRUPT:-}" ]]; then
    kill -"$INTERRUPT" "$PPID" $$
    sleep 0.2
fi
[[ "$1" == goodbye ]] && exit "$GOODBYE_RC"
[[ "$1" == restore-dns ]] && exit "${RESTORE_RC:-0}"
exit 0
EOF
    chmod 755 "$root/Library/Faro/bin/faro-service"
    sed -e "s|^DAEMON_PLIST=/|DAEMON_PLIST=$root/|" \
        -e "s|^AGENT_PLIST=/|AGENT_PLIST=$root/|" \
        -e "s|^FARO_DIR=/|FARO_DIR=$root/|" \
        -e "s|^STATE_DIR=\"/|STATE_DIR=\"$root/|" \
        -e "s|^RUN_DIR=/|RUN_DIR=$root/|" \
        -e "s|^LOG_DIR=/|LOG_DIR=$root/|" \
        -e "s|^USERS_DIR=/|USERS_DIR=$root/|" \
        "$here/faro-uninstall" > "$root/Library/Faro/bin/faro-uninstall"
    chmod 755 "$root/Library/Faro/bin/faro-uninstall"
    grep -q "^FARO_DIR=$root/" "$root/Library/Faro/bin/faro-uninstall" || fail "could not redirect the paths"
    echo "$root/Library/Faro/bin/faro-uninstall"
}

# run NAME GOODBYE_RC STDIN ARGS...: sets $root, $status, $calls.
run() {
    local name="$1" rc="$2" input="$3"
    shift 3
    root="$work/$name"
    local script
    script="$(install_fake "$root")"
    export CALLS="$work/$name.calls" GOODBYE_RC="$rc"
    : > "$CALLS"
    set +e
    PATH="$stubs:$PATH" "$script" "$@" <<< "$input" > "$work/$name.out" 2>&1
    status=$?
    set -e
    calls="$(cat "$CALLS")"
}

removed() {
    [[ ! -e "$root/Library/Faro" ]] || fail "$1: /Library/Faro is still there"
    [[ ! -e "$root/Library/Application Support/Faro" ]] || fail "$1: the state directory is still there"
    [[ ! -e "$root/Library/LaunchDaemons/org.faro-project.service.plist" ]] || fail "$1: the daemon plist is still there"
    [[ ! -e "$root/Library/LaunchAgents/org.faro-project.agent.plist" ]] || fail "$1: the agent plist is still there"
    [[ ! -e "$root/Library/Logs/Faro" ]] || fail "$1: the service's log is still there"
    [[ ! -e "$root/var/run/faro" ]] || fail "$1: the sockets are still there"
    grep -q "^security authorizationdb remove org.faro-project.enroll" <<< "$calls" || fail "$1: the enrollment right was not removed"
    grep -q "^tccutil reset ScreenCapture org.faro-project.agent" <<< "$calls" || fail "$1: the Screen Recording grant was not reset"
    grep -q "^tccutil reset Accessibility org.faro-project.agent" <<< "$calls" || fail "$1: the Accessibility grant was not reset"
    [[ ! -e "$root/Users/ana/Library/Logs/Faro" ]] || fail "$1: an account's agent log is still there"
    [[ -e "$root/elsewhere/Faro/keep" ]] || fail "$1: followed a symbolic link in an account's home"
    grep -q "^launchctl bootout gui/501/org.faro-project.agent" <<< "$calls" || fail "$1: the agent was not stopped"
    grep -q "^launchctl bootout gui/201/org.faro-project.agent" <<< "$calls" || fail "$1: the Guest agent was not stopped"
    if grep -q "gui/0/" <<< "$calls"; then fail "$1: touched the login window's session"; fi
    grep -q "^pkgutil --forget org.faro-project.pkg" <<< "$calls" || fail "$1: the receipt was not forgotten"
}
kept() {
    [[ -e "$root/Library/Faro/bin/faro-service" ]] || fail "$1: the programs were removed"
    [[ -e "$root/Library/Application Support/Faro/device.key" ]] || fail "$1: the state was removed"
    [[ -e "$root/Library/LaunchDaemons/org.faro-project.service.plist" ]] || fail "$1: the daemon plist was removed"
    [[ -e "$root/Library/Logs/Faro/faro-service.log" ]] || fail "$1: the service's log was removed"
    if grep -q "^security\|^tccutil" <<< "$calls"; then fail "$1: removed the right or the grants: $calls"; fi
}
not_restarted() {
    if grep -q "^launchctl bootstrap" <<< "$calls"; then fail "$1: the service was started again"; fi
}
# The DNS is restored after the goodbye and before anything is removed.
dns_restored() {
    local goodbye restore
    goodbye="$(grep -n "^faro-service goodbye" <<< "$calls" | cut -d: -f1)"
    restore="$(grep -n "^faro-service restore-dns" <<< "$calls" | cut -d: -f1)"
    [[ -n "$restore" && "$goodbye" -lt "$restore" ]] || fail "$1: restore-dns not run after the goodbye: $calls"
    if grep -q "^networksetup -setdnsservers" <<< "$calls"; then fail "$1: fell back although restore-dns worked"; fi
}
# The service stops before the goodbye, which comes before any removal.
ordered() {
    local stop goodbye
    stop="$(grep -n "^launchctl bootout system/org.faro-project.service" <<< "$calls" | cut -d: -f1)"
    goodbye="$(grep -n "^faro-service goodbye --reason uninstalled" <<< "$calls" | cut -d: -f1)"
    [[ -n "$stop" && -n "$goodbye" && "$stop" -lt "$goodbye" ]] || fail "$1: stop then goodbye, got: $calls"
}

run delivered 0 "" --yes
(( status == 0 )) || fail "delivered: exit $status: $(cat "$work/delivered.out")"
ordered delivered; removed delivered; not_restarted delivered; dns_restored delivered

run queued 3 "" --yes
(( status == 0 )) || fail "queued: exit $status"
ordered queued; removed queued; not_restarted queued
grep -q "missed check-in" "$work/queued.out" || fail "queued: does not say what allies will see"

run unreachable 1 "" --yes
(( status != 0 )) || fail "unreachable: exited 0"
ordered unreachable; kept unreachable
if grep -q "restore-dns\|networksetup\|pfctl" <<< "$calls"; then fail "unreachable: touched the DNS of a computer Faro stays on"; fi
grep -q "^launchctl bootstrap system $root/Library/LaunchDaemons/org.faro-project.service.plist" <<< "$calls" \
    || fail "unreachable: the service was not started again: $calls"
if grep -q "bootout gui/" <<< "$calls"; then fail "unreachable: agents were stopped"; fi

run forced 1 "" --yes --force
(( status == 0 )) || fail "forced: exit $status"
ordered forced; removed forced; not_restarted forced

# restore-dns fails: only the services still pointing at Faro go back to
# automatic DNS, and the firewall anchor is flushed.
export RESTORE_RC=1
run restore_failed 0 "" --yes
unset RESTORE_RC
(( status == 0 )) || fail "restore_failed: exit $status"
removed restore_failed
grep -q "^networksetup -setdnsservers Wi-Fi Empty" <<< "$calls" || fail "restore_failed: Wi-Fi not restored: $calls"
grep -q "^networksetup -setdnsservers Thunderbolt Bridge Empty" <<< "$calls" || fail "restore_failed: ::1-first service not restored: $calls"
for svc in Ethernet USB "Bluetooth PAN"; do
    if grep -q "^networksetup -setdnsservers $svc" <<< "$calls"; then fail "restore_failed: changed $svc's own DNS"; fi
done
grep -q "^pfctl -a com.apple/faro -F all" <<< "$calls" || fail "restore_failed: the anchor was not flushed"

run declined 0 "n"
(( status != 0 )) || fail "declined: exited 0"
kept declined
if grep -q "bootout\|goodbye" <<< "$calls"; then fail "declined: acted anyway: $calls"; fi

run confirmed 0 "yes"
(( status == 0 )) || fail "confirmed: exit $status"
removed confirmed

# Not root: refused before anything is done.
export FAKE_UID=501
run not_root 0 "" --yes
unset FAKE_UID
(( status != 0 )) || fail "not_root: exited 0"
kept not_root
grep -q "run it as root" "$work/not_root.out" || fail "not_root: does not say why"
[[ -z "$calls" ]] || fail "not_root: acted anyway: $calls"

# The service isn't loaded (it crashed, or someone booted it out): nothing
# to stop, but allies are still told before anything is removed.
export LOADED="gui/501/org.faro-project.agent gui/201/org.faro-project.agent"
run not_loaded 0 "" --yes
unset LOADED
(( status == 0 )) || fail "not_loaded: exit $status"
if grep -q "bootout system/" <<< "$calls"; then fail "not_loaded: stopped a service that wasn't loaded: $calls"; fi
grep -q "^faro-service goodbye --reason uninstalled" <<< "$calls" || fail "not_loaded: no goodbye"
removed not_loaded; not_restarted not_loaded
# And no agent running either: nothing to stop in the sessions.
export LOADED=""
run nothing_loaded 0 "" --yes
unset LOADED
(( status == 0 )) || fail "nothing_loaded: exit $status"
if grep -q "bootout" <<< "$calls"; then fail "nothing_loaded: booted out what wasn't loaded: $calls"; fi
[[ ! -e "$root/Library/Faro" ]] || fail "nothing_loaded: not removed"

# Interrupted while the goodbye runs: it finishes anyway, so the service is
# never left stopped without a goodbye, nor Faro left installed after one.
for sig in INT TERM HUP; do
    export INTERRUPT="$sig"
    run "interrupted_$sig" 0 "" --yes
    (( status == 0 )) || fail "interrupted_$sig: exit $status: $(cat "$work/interrupted_$sig.out")"
    ordered "interrupted_$sig"; removed "interrupted_$sig"; not_restarted "interrupted_$sig"
    run "interrupted_unreachable_$sig" 1 "" --yes
    (( status != 0 )) || fail "interrupted_unreachable_$sig: exited 0"
    kept "interrupted_unreachable_$sig"
    grep -q "^launchctl bootstrap system" <<< "$calls" \
        || fail "interrupted_unreachable_$sig: the service was not started again: $calls"
done
unset INTERRUPT

# ---- scripts/lib.sh: start_daemon ------------------------------------------
# start NAME FAILS [LOADED]: run start_daemon with bootstrap failing FAILS
# times; sets $status and $calls.
start() {
    local name="$1"
    export CALLS="$work/start-$name.calls" BOOTSTRAP_FAILS="$2"
    : > "$CALLS"
    rm -f "$CALLS.bootstraps"
    if (( $# > 2 )); then export LOADED="$3"; else unset LOADED; fi
    set +e
    PATH="$stubs:$PATH" BOOTSTRAP_WAIT=0 BOOTSTRAP_TRIES=5 bash -c \
        '. "$1" && start_daemon' _ "$here/scripts/lib.sh" > "$work/start-$name.out" 2>&1
    status=$?
    set -e
    unset LOADED BOOTSTRAP_FAILS
    calls="$(cat "$CALLS")"
}
enabled_first() {
    local enable bootstrap
    enable="$(grep -n "^launchctl enable system/org.faro-project.service" <<< "$calls" | head -n1 | cut -d: -f1)"
    bootstrap="$(grep -n "^launchctl bootstrap system" <<< "$calls" | head -n1 | cut -d: -f1)"
    [[ -n "$enable" && -n "$bootstrap" && "$enable" -lt "$bootstrap" ]] || fail "$1: not enabled before the bootstrap: $calls"
}

start first_try 0
(( status == 0 )) || fail "start first_try: exit $status"
enabled_first "start first_try"
[[ "$(grep -c "^launchctl bootstrap" <<< "$calls")" == 1 ]] || fail "start first_try: $calls"

# The old service is still shutting down: retried until it is gone.
start retried 3
(( status == 0 )) || fail "start retried: exit $status"
enabled_first "start retried"
[[ "$(grep -c "^launchctl bootstrap" <<< "$calls")" == 4 ]] || fail "start retried: $calls"
if grep -q "kickstart" <<< "$calls"; then fail "start retried: restarted needlessly"; fi

# It never goes away: restarted, so the new program runs.
start still_loaded 99 "system/org.faro-project.service"
(( status == 0 )) || fail "start still_loaded: exit $status"
grep -q "^launchctl kickstart -k system/org.faro-project.service" <<< "$calls" || fail "start still_loaded: not restarted: $calls"

# Can't be started at all: postinstall fails, so the installer says so.
start impossible 99 ""
(( status != 0 )) || fail "start impossible: exited 0"
grep -q "could not start the service" "$work/start-impossible.out" || fail "start impossible: does not say so"

echo "test-uninstall: all cases pass"
