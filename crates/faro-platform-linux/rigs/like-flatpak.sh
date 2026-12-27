#!/bin/bash
# Starts a program as Flatpak would, for what matters to the accessibility
# bus (src/atspi/sandbox.rs), where there is no Flatpak: with bubblewrap, in
# a process namespace of its own, reaching both buses only through
# xdg-dbus-proxy, with the rules that Flatpak gives it for the accessibility
# bus, all in the control group that systemd would make for it.
#
#   like-flatpak.sh ID NUMBER COMMAND [ARGS...]      in rig.sh's session
#
# PROXY_GROUP: another control group for the proxies (outside: none), which
# must then not be believed. A11Y_ON_SESSION=0: the program can't ask the
# session bus whether accessibility is on.
#
# Not Flatpak: its runtime, its seccomp rules and the browsers' own sandbox
# inside it (zypak) are missing.
id=$1 number=$2; shift 2
scope=app-flatpak-$id-$number.scope
dir=$XDG_RUNTIME_DIR/like-flatpak-$id-$number
mkdir -p "$dir"
a11y=$(gdbus call --session --dest org.a11y.Bus --object-path /org/a11y/bus \
    --method org.a11y.Bus.GetAddress | cut -d"'" -f2)
registry=org.a11y.atspi.Registry
root=/org/a11y/atspi/accessible/root
keys=/org/a11y/atspi/registry/deviceeventcontroller
controller=org.a11y.atspi.DeviceEventController
talk=(--talk=org.a11y.Bus)
[ "${A11Y_ON_SESSION:-1}" = 1 ] || talk=()
"$R/in-group" "${PROXY_GROUP:-$scope}" xdg-dbus-proxy \
    "$DBUS_SESSION_BUS_ADDRESS" "$dir/bus" --filter "${talk[@]}" \
    "$a11y" "$dir/at-spi-bus" --sloppy-names --filter \
    "--call=$registry=org.a11y.atspi.Socket.Embed@$root" \
    "--call=$registry=org.a11y.atspi.Socket.Unembed@$root" \
    "--call=$registry=org.a11y.atspi.Registry.GetRegisteredEvents@/org/a11y/atspi/registry" \
    "--call=$registry=$controller.GetKeystrokeListeners@$keys" \
    "--call=$registry=$controller.GetDeviceEventListeners@$keys" \
    "--call=$registry=$controller.NotifyListenersSync@$keys" \
    "--call=$registry=$controller.NotifyListenersAsync@$keys" &
proxy=$!
trap 'kill $proxy' EXIT
for _ in $(seq 50); do [ -S "$dir/at-spi-bus" ] && break; sleep 0.1; done
"$R/in-group" "$scope" bwrap --unshare-pid --die-with-parent \
    --bind / / --dev-bind /dev /dev --proc /proc \
    --setenv DBUS_SESSION_BUS_ADDRESS "unix:path=$dir/bus" \
    --setenv AT_SPI_BUS_ADDRESS "unix:path=$dir/at-spi-bus" \
    "$@"
