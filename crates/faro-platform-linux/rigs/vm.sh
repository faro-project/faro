#!/bin/bash
# Runs a program as root in a small virtual machine with a kernel of Ubuntu's,
# for what this computer's own kernel can't show: another version, IPv6 where
# it is switched off here, modules that load by themselves. The machine has a
# network of its own with nothing on it but the loopback, a kernel and a
# firewall of its own, and no disk: whatever the program does to them, this
# computer is not touched. Needs no root, and no KVM (it is used if it's there;
# without it a machine is up in about ten seconds, and slow).
#
#   rigs/vm.sh fetch jammy noble          once: about 250 MB into $VM_FILES
#   rigs/vm.sh jammy PROGRAM [ARGS...]    e.g. a test, built with --no-run
#
# A release stands for its first kernel (jammy 5.15, noble 6.8), as `apt` has
# it on the day of `fetch`. The program is copied in with the libraries it is
# linked to; beside it there are busybox, nft, unshare, modprobe and what
# VM_PROGRAMS names (with spaces between). They are this computer's own. What
# it prints is shown, and its status is this script's.
#
# Settings (environment):
#   VM_FILES     the folder for the packages (default: target/vm). They are
#                unpacked there and never installed. qemu, kmod and busybox are
#                among them where this computer hasn't got them.
#   VM_ENV       variables for the program, as `A=1 B=2`
#   VM_PROGRAMS  more programs to put in
#   VM_WITHOUT   modules to leave out, as `nf_tables nfnetlink`: a kernel that
#                hasn't got them, as on Arch between an update and a restart
#   VM_LIMIT     how long it may take, in seconds (default 600)
#
# Packages: nftables; Ubuntu 22.04 or later for `fetch`.
set -u
RIGS=$(cd "$(dirname "$0")" && pwd)
fail() { echo "vm.sh: $*" >&2; exit 1; }
[ $# -ge 2 ] || { sed -n '2,/^set -u/p' "$0" | grep '^#'; exit 2; }
if [ -z "${VM_FILES:-}" ]; then VM_FILES=$RIGS/../../../target/vm; fi
mkdir -p "$VM_FILES" && VM_FILES=$(cd "$VM_FILES" && pwd) || fail "cannot make $VM_FILES"
tools=$VM_FILES/tools

if [ "$1" = fetch ]; then
    shift
    # For one release: apt with lists of its own, checked as always, and
    # nothing written outside $VM_FILES.
    apt_for() {
        local own=$VM_FILES/$1/apt; shift
        "$1" -qq -o Dir::State="$own/state" -o Dir::Cache="$own/cache" -o Dir::State::status="$own/status" \
            -o Dir::Etc::SourceList="$own/sources.list" -o Dir::Etc::SourceParts=/dev/null \
            -o APT::Sandbox::User=root "${@:2}"
    }
    unpack() { # from, to
        mkdir -p "$2"
        for p in "$1"/*.deb; do dpkg -x "$p" "$2" || return 1; rm "$p"; done
    }
    need=()
    command -v qemu-system-x86_64 > /dev/null || need+=(qemu-system-x86)
    command -v kmod > /dev/null || need+=(kmod)
    command -v busybox > /dev/null || need+=(busybox-static)
    if [ ${#need[@]} -gt 0 ] && [ ! -d "$tools" ]; then
        # They and what they need that isn't here: apt's own list, not done.
        names=$(apt-get -s --no-install-recommends install "${need[@]}" | awk '/^Inst / { print $2 }')
        [ -n "$names" ] || fail "apt doesn't know ${need[*]}: apt-get update?"
        mkdir -p "$VM_FILES/debs"
        (cd "$VM_FILES/debs" && apt-get -qq -o APT::Sandbox::User=root download $names) &&
            unpack "$VM_FILES/debs" "$tools" || fail "cannot fetch ${need[*]}"
    fi
    for release; do
        [ ! -d "$VM_FILES/$release/root" ] || continue
        own=$VM_FILES/$release/apt
        mkdir -p "$own"/state/lists/partial "$own"/cache/archives/partial "$own/debs"
        : > "$own/status"
        for suite in "$release" "$release-updates" "$release-security"; do
            echo "deb [arch=amd64 signed-by=/usr/share/keyrings/ubuntu-archive-keyring.gpg]" \
                "${VM_MIRROR:-http://archive.ubuntu.com/ubuntu} $suite main"
        done > "$own/sources.list"
        apt_for "$release" apt-get update || fail "cannot read $release's packages"
        image=$(apt_for "$release" apt-cache depends linux-image-generic |
            sed -n 's/.*Depends: \(linux-image-[0-9].*\)/\1/p' | head -1)
        [ -n "$image" ] || fail "$release has no kernel"
        (cd "$own/debs" && apt_for "$release" apt-get download "$image" "linux-modules-${image#linux-image-}") &&
            unpack "$own/debs" "$VM_FILES/$release/root" || fail "cannot fetch $image"
        rm -r "$own"
        echo "$release: ${image#linux-image-}"
    done
    exit 0
fi

release=$1 program=$2
shift 2
from=$VM_FILES/$release/root
[ -d "$from" ] || fail "no kernel of $release's here: vm.sh fetch $release"
program=$(realpath -e "$program") || exit 1
version=$(ls "$from/lib/modules") || exit 1
# Programs that came by `fetch` find their libraries beside them.
libs=$tools/usr/lib/x86_64-linux-gnu:$tools/lib/x86_64-linux-gnu
find_tool() { PATH=$PATH:/usr/sbin:/sbin:$tools/usr/bin:$tools/bin:$tools/usr/sbin:$tools/sbin command -v "$1" || fail "no $1"; }
tool() { local t; t=$(find_tool "$1") || return 1; shift; LD_LIBRARY_PATH=$libs "$t" "$@"; }

work=$(mktemp -d) qemu=
down() { [ -z "$qemu" ] || kill "$qemu" 2> /dev/null; rm -rf "$work"; }
trap down EXIT
trap 'exit 130' INT TERM HUP
root=$work/root
mkdir -p "$root"/{usr/{bin,sbin,lib,lib64},proc,sys,dev,run,tmp,etc,program}
for d in bin sbin lib lib64; do ln -s "usr/$d" "$root/$d"; done
put() { # a program, and where to
    local lib
    mkdir -p "$(dirname "$root$2")" && cp -L "$1" "$root$2" || return 1
    # Its libraries, where it looks for them. (A static one has none.)
    LD_LIBRARY_PATH=$libs ldd "$1" 2> /dev/null | grep -o '/[^ ]*' | while read -r lib; do
        # Those of `fetch` go to where the machine looks for all.
        case $lib in "$tools"/*) set -- "$lib" "/usr/lib/$(basename "$lib")" ;; *) set -- "$lib" "$lib" ;; esac
        [ -e "$root$2" ] || { mkdir -p "$(dirname "$root$2")" && cp -L "$1" "$root$2"; }
    done
}
for p in busybox kmod nft unshare ${VM_PROGRAMS:-}; do
    t=$(find_tool "$p") && put "$t" "/usr/bin/$(basename "$p")" || exit 1
done
put "$program" "/program/$(basename "$program")" || exit 1
# The kernel starts this one when it wants a module.
ln -s ../bin/kmod "$root/usr/sbin/modprobe"
cp /etc/protocols "$root/etc/" 2> /dev/null
echo 'protocols: files' > "$root/etc/nsswitch.conf"
# The modules for a network and its firewall. None is loaded to begin with.
modules=lib/modules/$version
for d in kernel/net kernel/lib kernel/drivers/net/veth.ko kernel/drivers/net/veth.ko.zst; do
    [ ! -e "$from/$modules/$d" ] || (cd "$from" && cp -r --parents "$modules/$d" "$root/usr/")
done
rm -rf "$root/usr/$modules"/kernel/net/{mac80211,wireless,bluetooth,sunrpc,ceph,sctp,tipc}
for m in ${VM_WITHOUT:-}; do
    find "$root/usr/$modules" -name "$m.ko*" -delete -print | grep -q . || fail "there is no module $m to leave out"
done
cp "$from/$modules"/modules.{order,builtin,builtin.modinfo} "$root/usr/$modules/" || exit 1
ln -sf "$(find_tool kmod)" "$work/depmod"
LD_LIBRARY_PATH=$libs "$work/depmod" -b "$root/usr" "$version" || fail "depmod"

cat > "$root/init" <<INIT
#!/usr/bin/busybox sh
/usr/bin/busybox --install -s /usr/bin 2> /dev/null
export PATH=/usr/sbin:/usr/bin HOME=/tmp
mount -t proc proc /proc; mount -t sysfs sysfs /sys; mount -t devtmpfs dev /dev
mount -t tmpfs tmpfs /tmp; mount -t tmpfs tmpfs /run
echo "vm: Linux \$(uname -r), \$(wc -l < /proc/modules) modules loaded"
cd /program
$(printf '%q ' env ${VM_ENV:-} "/program/$(basename "$program")" "$@")
code=\$?
echo "vm: \$(wc -l < /proc/modules) modules loaded at the end"
echo "vm: status \$code"
poweroff -f
INIT
chmod 755 "$root/init"
(cd "$root" && find . | tool busybox cpio -o -H newc 2> /dev/null | gzip -1) > "$work/initrd" || fail "cannot pack the machine"

qemu_bin=$(find_tool qemu-system-x86_64) || exit 1
own=()
case $qemu_bin in "$tools"/*)
    own=(-L "$tools/usr/share/qemu" -L "$tools/usr/share/seabios" -L "$tools/usr/lib/ipxe/qemu")
    export QEMU_MODULE_DIR=$tools/usr/lib/x86_64-linux-gnu/qemu ;;
esac
accel=(-accel tcg)
[ ! -w /dev/kvm ] || accel=(-accel kvm -accel tcg)
LD_LIBRARY_PATH=$libs timeout --kill-after=5 "${VM_LIMIT:-600}" "$qemu_bin" "${own[@]}" "${accel[@]}" \
    -m 1024 -nic none -display none -monitor none -serial stdio -no-reboot \
    -kernel "$from"/boot/vmlinuz-* -initrd "$work/initrd" \
    -append "console=ttyS0 quiet loglevel=3 panic=-1 faro_rig_vm" < /dev/null > "$work/said" 2>&1 &
qemu=$!
# As it comes.
tail --pid=$qemu -n +1 -f "$work/said" | tr -d '\r'
wait $qemu
qemu=
code=$(tr -d '\r' < "$work/said" | sed -n 's/^vm: status \([0-9]*\)$/\1/p' | tail -1)
[ -n "$code" ] || fail "the machine ended without a word from the program"
exit "$code"
