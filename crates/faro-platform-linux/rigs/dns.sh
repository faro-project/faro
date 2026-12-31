#!/bin/bash
# Website blocking as a whole on this computer's name lookups: the real
# resolver on 127.0.0.1:53, the real rules, and /etc/resolv.conf pointed at it
# and put back, on a network with DNS servers that answer every name. The
# tests are faro-service's src/runtime/dns/linux_rig.rs, which says what counts
# as blocked and what is a stand-in.
#
#   sudo rigs/dns.sh fetch               once: the packages of nscd, dhcpcd and dhclient
#   sudo rigs/dns.sh [plain [NAME...]]   all, or those with NAME in their name:
#                                        about two minutes
#   sudo rigs/dns.sh vm [noble]          [::1]:53, in the virtual machine of
#                                        vm.sh (`vm.sh fetch noble` first)
#
# Each test has a sandbox.sh of its own, so each begins with a computer that
# nothing has touched. Before that they are all started outside it, as
# `nobody`, where every one must refuse. The packages are NOT installed on this
# computer, where they would change its DNS: `fetch` downloads them to RIG_DEBS
# (default: target/rig-debs/dns), and they are installed inside.
#
# CARGO: the command to build the tests with (default: cargo). RIG_LOG: a
# folder for what each test says (default: shown if it fails).
set -u
RIGS=$(cd "$(dirname "$0")" && pwd)
PACKAGES=(nscd dhcpcd-base isc-dhcp-client iproute2 libbpf1)
# What the test called $1 wants of them, in the order to install it.
packages_for() {
    case $1 in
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
    for p in $(packages_for "$name"); do
        # (Nothing is started: there is no systemd here. Their own packages may
        # want others that make no difference.)
        dpkg -i --force-depends "$debs/$p"_*.deb > "$R/dpkg.log" 2>&1 || { cat "$R/dpkg.log"; exit 1; }
    done
    exec "$test" --exact "$name" --ignored --nocapture
fi

[ "$(id -u)" = 0 ] || fail "needs root"
REPO=$(realpath -e "$RIGS/../../..") || exit 1
debs=${RIG_DEBS:-$REPO/target/rig-debs/dns}
mkdir -p "$debs" && debs=$(cd "$debs" && pwd) || exit 1
part=${1:-plain}
[ $# = 0 ] || shift
if [ "$part" = fetch ]; then
    cd "$debs" && rm -f ./*.deb && apt-get -o APT::Sandbox::User=root download "${PACKAGES[@]}"
    exit
fi
built=$(cd "$REPO" && ${CARGO:-cargo} test -p faro-service --lib --no-run 2>&1)
test=$(sed -n 's/.*Executable.*src\/lib.rs (\(.*\)).*/\1/p' <<< "$built")
[ -n "$test" ] || { echo "$built" >&2; exit 1; }
test=$(cd "$REPO" && realpath -e "$test") || exit 1
all=$("$test" --list --ignored "$MODULE" | sed -n 's/: test$//p')
[ -n "$all" ] || fail "no test called $MODULE"

case $part in
    plain) ;;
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
failed=() ran=0
for name in $all; do
    short=${name#"$MODULE"}
    [ "$short" != both_addresses_answer ] || continue
    wanted=$#
    for w; do case $short in *"$w"*) wanted=0 ;; esac; done
    [ "$wanted" = 0 ] || continue
    for p in $(packages_for "$short"); do
        ls "$debs/${p}"_*.deb > /dev/null 2>&1 || fail "no package $p: $0 fetch"
    done
    ran=$((ran + 1))
    if env -u RIG_LOG timeout --kill-after=10 300 "$RIGS/sandbox.sh" \
        bash "$RIGS/dns.sh" --inside "$test" "$inside" "$name" > "$out/$short" 2>&1 &&
        grep -q '^test result: ok. 1 passed' "$out/$short"; then
        echo "ok: $short ($(grep -c '^filtered: ' "$out/$short") times by the rule)"
    else
        cat "$out/$short"
        echo "FAILED: $short"
        failed+=("$short")
    fi
    [ -z "${RIG_LOG:-}" ] || { mkdir -p "$RIG_LOG" && cp "$out/$short" "$RIG_LOG/$short.log"; }
done
[ "$ran" -gt 0 ] || fail "no test called $*"
[ ${#failed[@]} = 0 ] || { echo "FAILED: ${failed[*]}"; exit 1; }
echo "ok: $ran"
