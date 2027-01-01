#!/bin/bash
# Website blocking as a whole on this computer's name lookups: the real
# resolver on 127.0.0.1:53, the real rules, and /etc/resolv.conf pointed at it
# and put back, on a network with DNS servers that answer every name. The
# tests are faro-service's src/runtime/dns/linux_rig.rs, which says what counts
# as blocked and what is a stand-in.
#
#   sudo rigs/dns.sh fetch               once: the packages (dns-packages.sh)
#   sudo rigs/dns.sh [plain [NAME...]]   where nothing but a file says whom to
#                                        ask: about seventeen minutes
#   sudo rigs/dns.sh resolved [NAME...]  the real systemd-resolved, with
#                                        systemd-networkd, and Chrome
#   sudo rigs/dns.sh nm-resolved [NAME...]   the same with NetworkManager
#   sudo rigs/dns.sh nm [NAME...]        NetworkManager without
#                                        systemd-resolved, and Chrome
#   sudo rigs/dns.sh all                 these four, one after another
#   sudo rigs/dns.sh vm [noble]          [::1]:53, in the virtual machine of
#                                        vm.sh (`vm.sh fetch noble` first)
#
# (With NAMEs only the tests with one of them in their name.)
#
# Each test has a sandbox.sh of its own, so each begins with a computer that
# nothing has touched; all but the plain ones have a systemd in it
# (systemd.sh). Before that they are all started outside it, as
# `nobody`, where every one must refuse. The packages are NOT installed on this
# computer, where they would change its DNS: `fetch` downloads them to RIG_DEBS
# (default: target/rig-debs/dns), and they are installed inside.
#
# RIG_RESOLVED: a folder with another systemd-resolved, from another release's
# packages, to try that one: it is put at /usr/lib/faro-rig-resolved, and
# `unit.conf` in it is the drop-in for the unit that starts it from there. Its
# socket units (`*.socket`, systemd 258 and later), if they are there too, are
# started: whoever connects to one of those starts systemd-resolved.
#
# RIG_NM: the same for NetworkManager: `NetworkManager`, its `lib` and its
# `plugins`, put at /usr/lib/faro-rig-nm, and `unit.conf`.
#
# CARGO: the command to build the tests with (default: cargo). RIG_LOG: a
# folder for what each test says (default: shown if it fails).
set -u
RIGS=$(cd "$(dirname "$0")" && pwd)
# What the test called $1 wants of them, in the order to install it.
packages_for() {
    local resolved="libbpf1 iproute2 libmaxminddb0 liblmdb0 bind9-libs bind9-host bind9-dnsutils systemd-resolved libnss-resolve"
    local nm="libnm0 libndp0 libteamdctl0 libnewt0.52 network-manager"
    # Ubuntu's alone wants this.
    ! ls "$debs"/libnetplan1_*.deb > /dev/null 2>&1 || nm="libnetplan1 $nm"
    case $1 in
        *nm::resolved_*) echo "$resolved" "$nm" ;;
        *nm::*) echo libbpf1 iproute2 "$nm" ;;
        *resolved::nm_*)
            echo "$resolved" "$nm"
            ;;
        *resolved::*) echo "$resolved" ;;
        *nscd*) echo nscd ;;
        *dhcpcd*) echo dhcpcd-base ;;
        *dhclient*) echo libbpf1 iproute2 isc-dhcp-client ;;
    esac
}
MODULE=runtime::dns::linux_rig::
fail() { echo "dns.sh: $*" >&2; exit 1; }

if [ "${1:-}" = --inside ]; then
    . "$RIGS/guard.sh" || exit 1
    test=$2 debs=$3 name=$4
    mkdir -p "$R/log"
    # Ubuntu's NetworkManager leaves cables alone, unless this is here.
    case $name in *::nm_* | *::nm::*)
        mkdir -p /etc/NetworkManager/conf.d
        : > /etc/NetworkManager/conf.d/10-globally-managed-devices.conf
        # (Of the package netplan.io. Its unit names it.)
        mkdir -p /usr/lib/netplan
        # Ubuntu's alone is told to leave DNS to systemd-resolved, wherever that
        # is.
        case $name in *::nm::*) : > /etc/NetworkManager/conf.d/10-dns-resolved.conf ;; esac
        ;;
    esac
    for p in $(packages_for "$name"); do
        # (Their own packages may want others that make no difference.)
        dpkg -i --force-depends "$debs/$p"_*.deb > "$R/log/dpkg.log" 2>&1 || { cat "$R/log/dpkg.log"; exit 1; }
    done
    if [ -n "${RIG_RESOLVED:-}" ]; then
        cp -r "$RIG_RESOLVED" /usr/lib/faro-rig-resolved || exit 1
        mkdir -p /etc/systemd/system/systemd-resolved.service.d
        cp "$RIG_RESOLVED/unit.conf" /etc/systemd/system/systemd-resolved.service.d/
        systemctl daemon-reload
        sockets=("$RIG_RESOLVED"/*.socket)
        if [ -e "${sockets[0]}" ]; then
            cp "${sockets[@]}" /etc/systemd/system/
            systemctl daemon-reload
            systemctl stop systemd-resolved
            systemctl start "${sockets[@]##*/}" || exit 1
        fi
        echo "systemd-resolved is another: $(cat "$RIG_RESOLVED/unit.conf")"
    fi
    if [ -n "${RIG_NM:-}" ]; then
        cp -r "$RIG_NM" /usr/lib/faro-rig-nm || exit 1
        its=$(dirname "$(dirname "$(ls /usr/lib/*/NetworkManager/*/libnm-wwan.so /usr/lib/*/NetworkManager/*/libnm-device-plugin-wifi.so 2> /dev/null | head -1)")")
        rm -rf "$its" && cp -r /usr/lib/faro-rig-nm/plugins "$its" || exit 1
        mkdir -p /etc/systemd/system/NetworkManager.service.d
        cp "$RIG_NM/unit.conf" /etc/systemd/system/NetworkManager.service.d/
        systemctl daemon-reload
        echo "NetworkManager is another: $(cat "$RIG_NM/unit.conf")"
    fi
    exec "$test" --exact "$name" --ignored --nocapture
fi

[ "$(id -u)" = 0 ] || fail "needs root"
REPO=$(realpath -e "$RIGS/../../..") || exit 1
debs=${RIG_DEBS:-$REPO/target/rig-debs/dns}
mkdir -p "$debs" && debs=$(cd "$debs" && pwd) || exit 1
part=${1:-plain}
[ $# = 0 ] || shift
if [ "$part" = fetch ]; then
    exec "$RIGS/dns-packages.sh" "$debs"
fi
if [ "$part" = all ]; then
    bad=()
    for p in plain resolved nm-resolved nm; do
        start=$SECONDS
        "$0" "$p" || bad+=("$p")
        echo "$p: $(((SECONDS - start + 30) / 60)) minutes"
    done
    [ ${#bad[@]} = 0 ] || fail "failed: ${bad[*]}"
    exit
fi
built=$(cd "$REPO" && ${CARGO:-cargo} test -p faro-service --lib --no-run 2>&1)
test=$(sed -n 's/.*Executable.*src\/lib.rs (\(.*\)).*/\1/p' <<< "$built")
[ -n "$test" ] || { echo "$built" >&2; exit 1; }
test=$(cd "$REPO" && realpath -e "$test") || exit 1
all=$("$test" --list --ignored "$MODULE" | sed -n 's/: test$//p')
[ -n "$all" ] || fail "no test called $MODULE"

case $part in
    plain | resolved | nm-resolved | nm) ;;
    vm)
        VM_PROGRAMS=getent "$RIGS/vm.sh" "${1:-noble}" "$test" --exact "${MODULE}both_addresses_answer" --ignored --nocapture
        exit
        ;;
    *) fail "no part called $part" ;;
esac

out=$(mktemp -d) || exit 1
trap 'rm -rf "$out"' EXIT
trap 'exit 130' INT TERM HUP
# Outside: none does anything, and none passes.
runuser -u nobody -- env HOME=/tmp TMPDIR=/tmp "$test" --ignored "$MODULE" > "$out/outside" 2>&1
[ "$(grep -c 'nothing was done; run rigs/dns.sh' "$out/outside")" = "$(wc -l <<< "$all")" ] &&
    grep -q '^test result: FAILED. 0 passed' "$out/outside" || { cat "$out/outside"; fail "a test began outside the sandbox"; }
echo "ok: outside the sandbox all $(wc -l <<< "$all") refuse"
case $debs/ in /tmp/*) inside=/run/host$debs ;; *) inside=$debs ;; esac
RIG_RESOLVED=${RIG_RESOLVED:+$(realpath -e "$RIG_RESOLVED")} || exit 1
case $RIG_RESOLVED/ in /tmp/*) RIG_RESOLVED=/run/host$RIG_RESOLVED ;; esac
RIG_NM=${RIG_NM:+$(realpath -e "$RIG_NM")} || exit 1
case $RIG_NM/ in /tmp/*) RIG_NM=/run/host$RIG_NM ;; esac
export RIG_RESOLVED RIG_NM RIG_PASS="RIG_RESOLVED RIG_NM"
failed=() ran=0
for name in $all; do
    short=${name#"$MODULE"}
    case $short in
        # The vm's; and one that another starts, to kill it.
        both_addresses_answer | resolved::to_be_killed) continue ;;
        nm::*) its=nm boot="bash $RIGS/systemd.sh" ;;
        resolved::nm_*) its=nm-resolved boot="bash $RIGS/systemd.sh" ;;
        resolved::*) its=resolved boot="bash $RIGS/systemd.sh" ;;
        *) its=plain boot= ;;
    esac
    [ "$its" = "$part" ] || continue
    wanted=$#
    for w; do case $short in *"$w"*) wanted=0 ;; esac; done
    [ "$wanted" = 0 ] || continue
    for p in $(packages_for "$short"); do
        ls "$debs/$p"_*.deb > /dev/null 2>&1 || fail "no package $p: $0 fetch"
    done
    ran=$((ran + 1))
    if env -u RIG_LOG RIG_LIMIT=5min timeout --kill-after=10 330 "$RIGS/sandbox.sh" $boot \
        bash "$RIGS/dns.sh" --inside "$test" "$inside" "$name" > "$out/$short" 2>&1 &&
        grep -q '^test result: ok. 1 passed' "$out/$short"; then
        echo "ok: $short ($(grep -c '^filtered: ' "$out/$short") times by the rule)"
    else
        cat "$out/$short"
        echo "FAILED: $short"
        failed+=("$short")
    fi
    [ -z "${RIG_LOG:-}" ] || { mkdir -p "$RIG_LOG" && cp "$out/$short" "$RIG_LOG/${short//::/-}.log"; }
done
[ "$ran" -gt 0 ] || fail "no test called $*"
[ ${#failed[@]} = 0 ] || { echo "FAILED: ${failed[*]}"; exit 1; }
echo "ok: $ran"
