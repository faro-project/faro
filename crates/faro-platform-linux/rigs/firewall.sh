#!/bin/bash
# The encrypted-DNS firewall (src/nft.rs) where it will live: under the
# hardening of the service's unit, and beside the firewalls people have. Real
# connections are dropped and counted before and after everything they do.
#
#   sudo rigs/firewall.sh fetch                          once: the packages
#   sudo rigs/firewall.sh [unit|nftables|ufw|firewalld...]    all: a minute
#
#   unit       tests/nft_netns.rs as a systemd service with the hardening of
#              installers/linux/faro-service.service
#   nftables   /etc/nftables.conf loaded again, which begins with
#              `flush ruleset`
#   ufw        switched on, given rules, reloaded, reset, switched off
#   firewalld  started, given rules, reloaded in both ways, restarted, stopped
#
# All of it runs in sandbox.sh with a systemd of its own (systemd.sh), whose
# network has the loopback alone. ufw and firewalld are NOT installed on this
# computer, where they would change its firewall: `fetch` downloads their
# packages to RIG_DEBS (default: target/rig-debs/firewall), and they are
# installed inside.
#
# CARGO: the command to build the test with (default: cargo), as in
# crates/faro-service/tests/linux_session.sh. Packages: nftables, iptables.
set -u
RIGS=$(cd "$(dirname "$0")" && pwd)
PACKAGES=(ufw firewalld python3-firewall python3-nftables python3-cap-ng gir1.2-nm-1.0 libnm0 ipset libipset13)
fail() { echo "firewall.sh: $*" >&2; exit 1; }

if [ "${1:-}" != --inside ]; then
    [ "$(id -u)" = 0 ] || fail "needs root"
    REPO=$(realpath -e "$RIGS/../../..") || exit 1
    debs=${RIG_DEBS:-$REPO/target/rig-debs/firewall}
    mkdir -p "$debs" && debs=$(cd "$debs" && pwd) || exit 1
    if [ "${1:-}" = fetch ]; then
        cd "$debs" && rm -f ./*.deb && apt-get -o APT::Sandbox::User=root download "${PACKAGES[@]}"
        exit
    fi
    [ $# -gt 0 ] || set -- unit nftables ufw firewalld
    for part; do
        case $part in
            unit | nftables) ;;
            ufw | firewalld) ls "$debs/${part}"_*.deb > /dev/null 2>&1 || fail "no package of $part's: $0 fetch" ;;
            *) fail "no part called $part" ;;
        esac
    done
    built=$(cd "$REPO" && ${CARGO:-cargo} test -p faro-platform-linux --test nft_netns --no-run 2>&1)
    test=$(sed -n 's/.*Executable.*nft_netns.rs (\(.*\)).*/\1/p' <<< "$built")
    [ -n "$test" ] || { echo "$built" >&2; exit 1; }
    test=$(cd "$REPO" && realpath -e "$test") || exit 1
    # Inside, /tmp is another one.
    case $debs/ in /tmp/*) debs=/run/host$debs ;; esac
    RIG_LIMIT=${RIG_LIMIT:-10min} exec "$RIGS/sandbox.sh" bash "$RIGS/systemd.sh" \
        bash "$RIGS/firewall.sh" --inside "$test" "$debs" "$@"
fi

. "$RIGS/guard.sh" || exit 1
test=$2 debs=$3
shift 3
# What the test asks for before it opens a socket: the network that must not
# be this one. It needn't make another.
export FARO_NFT_INSIDE=1 FARO_TEST_OUTER_NET=$FARO_RIG_OUTER_NET FARO_TEST_ROOT=1
failed=()
installed=
packages() {
    [ -z "$installed" ] || return 0
    installed=yes
    # firewalld is for the distribution's own python.
    ln -sf "$RIG_PYTHON" /usr/bin/python3
    # (Its own packages may want others that make no difference here.)
    dpkg -i --force-depends "$debs"/*.deb > "$R/log/dpkg.log" 2>&1 || { tail "$R/log/dpkg.log"; return 1; }
    # If installing it started it, this begins again without it.
    systemctl stop ufw firewalld
    # The bus has rules of firewalld's now.
    systemctl reload dbus
    iptables -V
}
beside() { # commands, one on a line
    nft flush ruleset
    FARO_NFT_COMMANDS=$1 "$test" --exact beside_another_firewall --ignored --nocapture &&
        ! nft list tables | grep -q 'inet faro'
}

unit() {
    local name
    for name in "$@"; do
        # They share one network here, and some look for nothing else in it.
        nft flush ruleset
        cat > /run/systemd/system/faro-nft-test.service <<UNIT
[Service]
Type=oneshot
Environment=FARO_NFT_INSIDE=1 FARO_TEST_ROOT=1 "FARO_TEST_OUTER_NET=$FARO_TEST_OUTER_NET"
$(grep -E '^(Protect|Restrict[A-Z]|LockP|Private|NoNew|Capab|System[CP]|MemoryDeny|Ambient)' \
    "$RIGS/../../../installers/linux/faro-service.service")
# That the hardening is in force: it can't make namespaces.
ExecStartPre=/bin/sh -c '! unshare --net true'
ExecStart=$test --exact $name --nocapture
StandardOutput=append:$R/log/unit.log
StandardError=inherit
UNIT
        systemctl daemon-reload
        : > "$R/log/unit.log"
        systemctl start faro-nft-test.service && grep -q "^done: $name" "$R/log/unit.log" ||
            { cat "$R/log/unit.log"; return 1; }
        echo "as a service with the unit's hardening: $name"
    done
    grep -E '^(Protect|Restrict|LockP)' /run/systemd/system/faro-nft-test.service | tr '\n' ' '
    echo
}

for part; do
    echo "== $part"
    case $part in
        unit)
            unit encrypted_dns_is_dropped_and_counted nft_lists_the_table_as_it_is_meant \
                nobody_else_can_take_an_owned_table_away the_table_goes_when_its_process_is_killed \
                a_kernel_without_the_owner_flag a_busy_firewall_is_read_all_the_same
            ;;
        nftables)
            grep -q '^flush ruleset' /etc/nftables.conf && beside '
                nft -f /etc/nftables.conf
                systemctl restart nftables.service
                systemctl stop nftables.service'
            ;;
        ufw)
            packages && beside '
                ufw --force enable
                ufw allow 22/tcp
                ufw allow out 443
                ufw allow out to 9.9.9.9
                ufw status | grep -q "9.9.9.9.*ALLOW OUT"
                ufw reload
                systemctl restart ufw
                ufw status | grep -q "^Status: active"
                ufw --force reset
                ufw --force enable
                ufw --force disable'
            ;;
        firewalld)
            packages && beside '
                systemctl start firewalld
                firewall-cmd --state
                nft list tables | grep -q "table inet firewalld"
                firewall-cmd --permanent --add-port=80/tcp
                firewall-cmd --add-rich-rule="rule family=ipv4 destination address=9.9.9.9 accept"
                firewall-cmd --reload
                firewall-cmd --list-ports | grep -q 80/tcp
                firewall-cmd --complete-reload
                systemctl restart firewalld
                firewall-cmd --state
                systemctl stop firewalld'
            ;;
    esac && echo "ok: $part" || { echo "FAILED: $part"; failed+=("$part"); }
done
[ ${#failed[@]} = 0 ] || { echo "FAILED: ${failed[*]}"; exit 1; }
