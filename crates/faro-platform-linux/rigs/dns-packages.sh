#!/bin/bash
# Downloads the packages that rigs/dns.sh installs in its sandbox, into a
# folder, and installs nothing: on this computer they would change its DNS.
#
#   rigs/dns-packages.sh DIR
#
# From the computer's own package sources (Debian, Ubuntu). Other versions of
# the same packages in DIR are removed, and nothing else.
set -eu
[ $# = 1 ] || { sed -n '2,/^set -eu/p' "$0" | grep '^#'; exit 2; }
PACKAGES=(
    # Programs that write resolv.conf, and a cache of names.
    nscd dhcpcd-base isc-dhcp-client iproute2 libbpf1
    # systemd-resolved, glibc's module for it, and dig.
    systemd-resolved libnss-resolve bind9-dnsutils bind9-host bind9-libs libmaxminddb0 liblmdb0
    # NetworkManager and what it can't start without.
    network-manager libnm0 libndp0 libteamdctl0 libnewt0.52
)
# Ubuntu's NetworkManager wants its netplan's library.
! apt-cache show libnetplan1 > /dev/null 2>&1 || PACKAGES+=(libnetplan1)
mkdir -p "$1"
cd "$1"
for p in "${PACKAGES[@]}"; do rm -f "./${p}"_*.deb; done
apt-get -o APT::Sandbox::User=root download "${PACKAGES[@]}"
