# Shared by preinstall and postinstall (sourced; runs as root).

DAEMON_LABEL=org.faro-project.service
AGENT_LABEL=org.faro-project.agent
DAEMON_PLIST=/Library/LaunchDaemons/org.faro-project.service.plist
AGENT_PLIST=/Library/LaunchAgents/org.faro-project.agent.plist

log() { echo "faro: $*"; }

# The uids of every account with a GUI login session, including accounts
# switched away from with fast user switching: each such session runs its
# own loginwindow as that user, whatever its uid (Guest is 201). Skipped: uid
# 0, the login window itself, and Setup Assistant's _mbsetupuser. Not a
# `uid >= 501` test, which dropped Guest and low-uid admin accounts.
gui_uids() {
    ps -axo uid=,comm= | awk -v skip="$(id -u _mbsetupuser 2>/dev/null || echo 0)" '$2 ~ /\/loginwindow$/ && $1 != 0 && $1 != skip { print $1 }' | sort -un
}

# Start the daemon. Enable it first: a job someone disabled can't be
# bootstrapped, and under `set -e` a failed bootstrap used to end
# postinstall before the enable ran. Then bootstrap, retrying while the
# service from before an upgrade is still shutting down (preinstall booted
# it out). If it is still loaded after that, restart it, so the new
# program runs. Fails only if the service could not be started at all.
BOOTSTRAP_TRIES="${BOOTSTRAP_TRIES:-10}"
BOOTSTRAP_WAIT="${BOOTSTRAP_WAIT:-1}"
start_daemon() {
    local try
    launchctl enable "system/$DAEMON_LABEL" || log "could not enable $DAEMON_LABEL"
    for ((try = 1; try <= BOOTSTRAP_TRIES; try++)); do
        if launchctl bootstrap system "$DAEMON_PLIST"; then
            return 0
        fi
        (( try < BOOTSTRAP_TRIES )) && sleep "$BOOTSTRAP_WAIT"
    done
    if launchctl print "system/$DAEMON_LABEL" >/dev/null 2>&1; then
        log "the service is already loaded; restarting it"
        launchctl kickstart -k "system/$DAEMON_LABEL" && return 0
    fi
    log "could not start the service"
    return 1
}
