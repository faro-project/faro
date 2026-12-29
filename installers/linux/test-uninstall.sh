#!/bin/bash
# Check what faro-uninstall and the four package scripts decide, without
# touching this computer (LINUX.md §13.4): whether the allies are told,
# whether a removal is stopped, what is deleted, and what is asked of systemd.
#
#   installers/linux/test-uninstall.sh
#
# The scripts are run as they are, by their own paths, as root of a small
# file system in a temporary directory (bubblewrap: `apt install bubblewrap`),
# in which the programs are this computer's and everything else is made up.
# faro-service, systemctl and the package managers are stand-ins that write
# down how they were called; the package managers also call the packages'
# scripts the way each real one does. check-packages.sh does the same with
# the real ones, for fewer cases.
#
# Works as an ordinary user where such a user may make namespaces. Ubuntu
# 24.04 forbids it, so there it needs root.
# shellcheck disable=SC2016
set -euo pipefail

here="$(cd "$(dirname "$0")" && pwd)"
fail() { echo "test-uninstall: FAIL: $*" >&2; exit 1; }
command -v bwrap >/dev/null || fail "needs bubblewrap"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
root="$work/root"

# ---- the made-up computer --------------------------------------------------
as_root=()
[[ "$(id -u)" == 0 ]] || as_root=(--unshare-user --uid 0 --gid 0)
# inside COMMAND...: root of $root.
inside() {
    bwrap "${as_root[@]+"${as_root[@]}"}" --unshare-pid --unshare-net --die-with-parent \
        --bind "$root" / --ro-bind /usr /host/usr --proc /proc --dev /dev --chdir / \
        --clearenv --setenv PATH /stubs:/host/usr/bin:/host/usr/sbin --setenv LC_ALL C \
        --setenv GOODBYE "$GOODBYE" --setenv RESTORE "$RESTORE" --setenv SIGNAL "$SIGNAL" \
        --setenv FAKE_UID "$FAKE_UID" ${FORCE:+--setenv FARO_UNINSTALL_FORCE "$FORCE"} \
        "$@"
}
stub() { # NAME: standard input is its script
    { echo '#!/bin/bash'; echo 'echo "${0##*/} $*" >> /calls'; cat; } > "$root/stubs/$1"
    chmod 755 "$root/stubs/$1"
}
# computer dpkg|rpm|pacman|none: an installed, running Faro.
computer() {
    rm -rf "$root"
    mkdir -p "$root"/{stubs,scripts,host,proc,dev,tmp,etc/faro,run/faro,run/systemd/system,var/lib/dpkg/info} \
        "$root"/{usr/lib/faro,usr/share/faro/models,var/lib/faro/accounts,home,elsewhere} \
        "$root/usr/share/gnome-shell/extensions/faro@faro-project.org" \
        "$root/usr/share/gnome-shell/extensions/another@example.org"
    local f
    for f in bin sbin; do ln -s /host/usr/bin "$root/$f"; done
    for f in /lib /lib64; do ln -s "/host/usr$f" "$root$f"; done
    for f in /usr/lib/*; do ln -s "/host$f" "$root$f"; done
    for f in /usr/lib64 /usr/bin; do [[ ! -e "$f" ]] || ln -s "/host$f" "$root$f"; done
    cp "$here/scripts/"* "$root/scripts/"
    cp "$here/faro-uninstall" "$root/usr/lib/faro/"
    touch "$root/etc/faro/service.toml" "$root/var/lib/faro/device.key" "$root/calls" \
        "$root/usr/share/gnome-shell/extensions/faro@faro-project.org/extension.js"
    # Accounts. `daemon` is below 1000. The others keep Faro's log in a plain
    # folder, or have a link to somebody else's at each step on the way.
    echo "root:x:0:" > "$root/etc/group"
    echo "root:x:0:0::/root:/bin/sh" > "$root/etc/passwd"
    local uid=1000 home
    mkdir -p "$root/elsewhere/faro" "$root/elsewhere/state/faro" "$root/elsewhere/local/state/faro"
    for f in daemon plain link_faro link_state link_local; do
        home="$root/home/$f"
        mkdir -p "$home"
        case "$f" in
            daemon) echo "$f:x:999:999::/home/$f:/bin/sh" >> "$root/etc/passwd" ;;
            *) echo "$f:x:$uid:$uid::/home/$f:/bin/sh" >> "$root/etc/passwd"; uid=$((uid + 1)) ;;
        esac
        case "$f" in
            link_faro) mkdir -p "$home/.local/state"; ln -s /elsewhere/faro "$home/.local/state/faro" ;;
            link_state) mkdir -p "$home/.local"; ln -s /elsewhere/state "$home/.local/state" ;;
            link_local) ln -s /elsewhere/local "$home/.local" ;;
            *) mkdir -p "$home/.local/state/faro" ;;
        esac
    done
    find "$root/elsewhere" "$root/home/daemon" "$root/home/plain" -type d -name faro \
        -exec touch {}/faro-agent.log {}/faro-agent.log.1 \;

    stub systemctl <<< 'exit 0'
    stub pkill <<< 'exit 1'
    printf '#!/bin/bash\necho "$FAKE_UID"\n' > "$root/stubs/id"
    chmod 755 "$root/stubs/id"
    stub faro-service <<'EOF'
# As Ctrl-C or a closed terminal: the signal reaches the uninstaller too.
if [[ "$1" == goodbye && -n "$SIGNAL" ]]; then
    kill -"$SIGNAL" "$PPID" $$
    sleep 0.2
fi
[[ "$1" != goodbye ]] || exit "$GOODBYE"
[[ "$1" != restore-dns ]] || exit "$RESTORE"
EOF
    mv "$root/stubs/faro-service" "$root/usr/lib/faro/"
    # What each package manager does with the package's files and scripts.
    local take='rm -rf /usr/lib/faro /usr/share/faro'
    stub apt-get <<EOF
[[ "\$*" == "remove -y faro" ]] || exit 99
/scripts/preremove remove || exit 100
$take
/scripts/postremove remove
rm -f /var/lib/dpkg/info/faro.list
EOF
    stub dnf <<EOF
[[ "\$*" == "remove -y faro" ]] || exit 99
/scripts/preremove 0 || exit 1
$take
/scripts/postremove 0
EOF
    stub pacman <<EOF
[[ "\$*" != "-Q faro" ]] || exit $([[ "$1" == pacman ]] && echo 0 || echo 1)
[[ "\$*" == "-R --noconfirm faro" ]] || exit 99
/scripts/preremove 0.9.0_beta.1-1 || echo "error: command failed to execute correctly"
$take
/scripts/postremove 0.9.0_beta.1-1
EOF
    stub rpm <<< "[[ \"\$*\" == '-q faro' && $1 == rpm ]]"
    [[ "$1" != dpkg ]] || echo /usr/lib/faro/faro-service > "$root/var/lib/dpkg/info/faro.list"
}
# run NAME COMMAND...: sets $status, $out and $calls.
run() {
    name="$1"
    shift
    : > "$root/calls"
    set +e
    out="$(inside "$@" 2>&1 <<< "$INPUT")"
    status=$?
    set -e
    calls="$(grep -v "^pkill\|^pacman -Q\|^rpm -q" "$root/calls" || true)"
    ran=$((ran + 1))
}
GOODBYE=0 RESTORE=0 SIGNAL="" FAKE_UID=0 FORCE="" INPUT="" ran=0
# shellcheck disable=SC2034  # by name, in the table below
NOTHING=""

# ---- what is expected ------------------------------------------------------
succeeded() { (( status == 0 )) || fail "$name: exit $status: $out"; }
failed() { (( status != 0 )) || fail "$name: exited 0: $out"; }
says() { [[ "$out" == *"$1"* ]] || fail "$name: doesn't say \"$1\": $out"; }
asked() { [[ "$calls" == "$1" ]] || fail "$name: called
$calls
and not
$1"; }
kept() {
    local p
    for p in /usr/lib/faro/faro-service /var/lib/faro/device.key /etc/faro/service.toml \
             /usr/share/gnome-shell/extensions/faro@faro-project.org/extension.js \
             /home/plain/.local/state/faro/faro-agent.log; do
        [[ -e "$root$p" ]] || fail "$name: $p was removed"
    done
}
extension_gone() {
    [[ ! -e "$root/usr/share/gnome-shell/extensions/faro@faro-project.org" ]] || fail "$name: the GNOME extension is still there"
    [[ -d "$root/usr/share/gnome-shell/extensions/another@example.org" ]] || fail "$name: another extension went too"
}
state_kept() {
    [[ -e "$root/var/lib/faro/device.key" && -e "$root/etc/faro/service.toml" ]] || fail "$name: the state was removed"
    [[ -e "$root/home/plain/.local/state/faro/faro-agent.log" ]] || fail "$name: an account's log was removed"
}
purged() {
    local p
    for p in /var/lib/faro /etc/faro /run/faro /home/plain/.local/state/faro; do
        [[ ! -e "$root$p" ]] || fail "$name: $p is still there"
    done
    [[ -e "$root/home/plain/.local/state" ]] || fail "$name: more than Faro's folder went from a home"
    for p in /elsewhere/faro /elsewhere/state/faro /elsewhere/local/state/faro /home/daemon/.local/state/faro; do
        [[ -e "$root$p/faro-agent.log" && -e "$root$p/faro-agent.log.1" ]] || fail "$name: $p was emptied through a link"
    done
}
STOP="systemctl is-active --quiet faro-service.service
systemctl stop faro-service.service
faro-service goodbye --reason uninstalled"
REFUSED="$STOP
systemctl start faro-service.service"
AFTER="faro-service restore-dns
systemctl stop faro-agent-*.scope
systemctl disable faro-service.service"
RELOAD="systemctl daemon-reload"
FIRST="$RELOAD
systemctl enable --now faro-service.service"
AGAIN="$RELOAD
systemctl try-restart faro-service.service"

# ---- after an install --------------------------------------------------------
# Each line: what it is, the arguments, and what is asked for.
while IFS='|' read -r what args want; do
    computer dpkg
    rm "$root/var/lib/faro/device.key"
    chmod 775 "$root/usr/share/faro/models"
    # shellcheck disable=SC2086
    run "postinstall: $what" /scripts/postinstall $args
    succeeded
    asked "${!want}"
    [[ "$want" == NOTHING || "$(stat -c %a "$root/usr/share/faro/models")" == 755 ]] || fail "$name: a folder others can write"
    if [[ "$want" == FIRST ]]; then says "sudo faro-service enroll --link"; fi
done <<'EOF'
dpkg, for the first time|configure|FIRST
dpkg, an upgrade|configure 0.8.1-1|AGAIN
dpkg, a failed upgrade|abort-upgrade 0.9.0-1|NOTHING
dpkg, a failed removal|abort-remove|NOTHING
rpm, for the first time|1|FIRST
rpm, an upgrade|2|AGAIN
pacman, for the first time|0.9.0_beta.1-1|FIRST
EOF
computer dpkg
run "postinstall: dpkg, after a removal" /scripts/postremove remove
run "postinstall: dpkg, after a removal" /scripts/postinstall configure 0.9.0-1
asked "$FIRST"
run "postinstall: dpkg, an upgrade after that" /scripts/postinstall configure 0.9.0-1
asked "$AGAIN"
run "postupgrade: pacman" /scripts/postupgrade 0.9.1-1 0.9.0-1
succeeded; asked "$AGAIN"
rm -r "$root/run/systemd/system"
for script in "postinstall configure" "postinstall 2" "postupgrade 0.9.1-1 0.9.0-1" "postremove remove"; do
    # shellcheck disable=SC2086
    run "no systemd: $script" /scripts/$script
    succeeded; asked ""
done

# ---- before a removal --------------------------------------------------------
# `faro-service goodbye`: 0 delivered (or nobody to tell), 3 written and not
# delivered, 1 the instance can't be reached, 2 an argument it doesn't know,
# 137 killed.
for args in remove 0 0.9.0_beta.1-1; do
    for GOODBYE in 0 1 2 3 137; do
        for FORCE in "" 0 1; do
            computer dpkg
            run "preremove $args, goodbye $GOODBYE, force '$FORCE'" /scripts/preremove "$args"
            kept
            # pacman removes Faro whatever this says, so nothing may be started.
            case "$GOODBYE$args" in
                0*) succeeded; asked "$STOP
$AFTER" ;;
                3*|*-1) succeeded; asked "$STOP
$AFTER"; says "missed check-in" ;;
                *)
                    if [[ "$FORCE" == 1 ]]; then
                        succeeded; asked "$STOP
$AFTER"; says "missed check-in"
                    else
                        failed; asked "$REFUSED"; says "FARO_UNINSTALL_FORCE=1"
                    fi ;;
            esac
        done
    done
done
GOODBYE=1 FORCE=""
for args in "upgrade 0.9.1-1" "failed-upgrade 0.8.1-1" "deconfigure in-favour other 1.0" 1 2; do
    computer dpkg
    # shellcheck disable=SC2086
    run "preremove $args: no removal" /scripts/preremove $args
    succeeded; asked ""; kept
done
computer dpkg
touch "$root/run/faro-uninstall.done"
run "preremove, after faro-uninstall by hand" /scripts/preremove remove
succeeded; asked ""
computer dpkg
rm "$root/usr/lib/faro/faro-uninstall"
run "preremove without an uninstaller" /scripts/preremove remove
succeeded; asked ""
GOODBYE=0 RESTORE=1
computer dpkg
run "preremove, the DNS can't be put back" /scripts/preremove remove
succeeded; says "could not restore the DNS"
RESTORE=0

# ---- after a removal -----------------------------------------------------------
for args in remove "disappear other 1.0"; do
    computer dpkg
    # shellcheck disable=SC2086
    run "postremove $args" /scripts/postremove $args
    succeeded; asked "$RELOAD"; extension_gone; state_kept
done
for args in purge 0 0.9.0_beta.1-1; do
    computer dpkg
    run "postremove $args" /scripts/postremove "$args"
    succeeded; asked "$RELOAD"; extension_gone; purged
done
for args in "upgrade 0.9.1-1" "failed-upgrade 0.8.1-1" "abort-install" "abort-upgrade 0.9.0-1" 1 2; do
    computer dpkg
    # shellcheck disable=SC2086
    run "postremove $args: no removal" /scripts/postremove $args
    succeeded; asked ""; kept
done

# ---- a package manager by itself, and the allies can't be told -------------------
GOODBYE=1
for FORCE in "" 1; do
    for how in "dpkg apt-get remove -y faro" "rpm dnf remove -y faro" "pacman pacman -R --noconfirm faro"; do
        computer "${how%% *}"
        # shellcheck disable=SC2086
        run "${how#* }, force '$FORCE'" ${how#* }
        if [[ "$FORCE$how" == [dr]* ]]; then
            failed; kept; asked "${how#* }
$REFUSED"
            continue
        fi
        # Gone with its files: the service and the agents are stopped, and
        # nothing is started again.
        succeeded; says "missed check-in"; extension_gone
        asked "${how#* }
$STOP
$AFTER
$RELOAD"
        if [[ "$how" == dpkg* ]]; then state_kept; else purged; fi
    done
done
GOODBYE=0 FORCE=""

# ---- faro-uninstall by hand ----------------------------------------------------
UNINSTALL=/usr/lib/faro/faro-uninstall
by_hand() { # MANAGER GOODBYE ARGS...
    computer "$1"
    GOODBYE="$2"
    run "faro-uninstall ${*:3}, $1, goodbye $2" "$UNINSTALL" "${@:3}"
    GOODBYE=0
}
declare -A tool=([dpkg]="apt-get remove -y faro" [rpm]="dnf remove -y faro" [pacman]="pacman -R --noconfirm faro")
for db in dpkg rpm pacman; do
    for rc in 0 3; do
        by_hand "$db" "$rc" --yes
        # The goodbye is said once: the package's script finds the mark.
        succeeded; says "Faro was removed"
        asked "faro-service status
$STOP
$AFTER
${tool[$db]}
$RELOAD"
        [[ ! -e "$root/usr/lib/faro" && ! -e "$root/run/faro-uninstall.done" ]] || fail "$name: something is left"
        extension_gone
        if [[ "$db" == dpkg ]]; then state_kept; else purged; fi
    done
    by_hand "$db" 1 --yes
    failed; kept; asked "faro-service status
$REFUSED"
    says "use --force"
    by_hand "$db" 1 --yes --force
    succeeded; extension_gone
done
by_hand none 0 --yes
failed; says "no package database has Faro"
[[ ! -e "$root/run/faro-uninstall.done" ]] || fail "$name: the mark is left"
computer dpkg
stub apt-get <<< 'exit 100'
run "faro-uninstall, apt-get fails" "$UNINSTALL" --yes
failed; says "the package manager failed (status 100)"
[[ ! -e "$root/run/faro-uninstall.done" ]] || fail "$name: the mark is left"
for INPUT in "" n nothing; do
    by_hand dpkg 0
    failed; kept; asked "faro-service status"
done
for INPUT in y Yes; do
    by_hand dpkg 0
    succeeded; extension_gone
done
INPUT=""
FAKE_UID=1000
by_hand dpkg 0 --yes
failed; kept; asked ""; says "run it as root"
FAKE_UID=0
by_hand dpkg 0 --what
failed; kept; asked ""
# Interrupted while the goodbye runs, it goes on: the service is never left
# stopped without a goodbye, nor Faro installed after one.
for SIGNAL in INT TERM HUP; do
    by_hand dpkg 0 --yes
    succeeded; extension_gone
    by_hand dpkg 1 --yes
    failed; kept; asked "faro-service status
$REFUSED"
done

echo "test-uninstall: $ran runs, all as they should be"
