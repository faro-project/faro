# Sourced as root inside sandbox.sh: puts Faro's files where the packages
# put them (installers/linux/nfpm.yaml.in).
[ "${FARO_RIG_SANDBOX:-}" = 1 ] || { echo "install.sh: only inside sandbox.sh" >&2; exit 1; }
LINUX=$(cd "$RIGS/../../../installers/linux" && pwd)

# install_programs DIR: the service and the agent built in DIR. Not a `dev`
# build: that one takes any program of the user's for the agent.
install_programs() {
    install -d -m 755 /usr/lib/faro
    install -m 755 "$1/faro-service" "$1/faro-agent" /usr/lib/faro/
    ln -sf /usr/lib/faro/faro-service /usr/bin/faro-service
    install -D -m 644 "$LINUX/pipewire-client.conf" /usr/share/faro/pipewire/client.conf
    local copy
    for copy in esm legacy; do
        install -d -m 755 "/usr/share/faro/gnome-shell-extension/$copy"
        install -m 644 "$LINUX/gnome-shell-extension/$copy"/* "/usr/share/faro/gnome-shell-extension/$copy/"
    done
}

# install_deb PACKAGE: the package itself, as a member installs it. dpkg says
# which dependencies aren't there. Not a --dev one, for the same reason.
install_deb() { dpkg --install "$1"; }

# allow_capture [PROGRAM]: the packaged desktop file, with which KWin gives
# the program its Exec names (default: the installed agent) the screen.
allow_capture() {
    local to=/usr/share/applications/org.faro-project.Faro.desktop
    install -D -m 644 "$LINUX/org.faro-project.Faro.desktop" "$to"
    [ $# = 0 ] || sed -i "s|^Exec=.*|Exec=$1|" "$to"
}

# install_extension: Faro's GNOME Shell extension, the copy for this GNOME,
# for a rig without the service, which does this on a member's computer
# (gnome_install.rs). GNOME Shell finds it only at its start.
install_extension() {
    local major copy=esm
    major=$(gnome-shell --version | sed 's/[^0-9]*\([0-9]*\).*/\1/')
    [ "$major" -ge 45 ] || copy=legacy
    install -d -m 755 /usr/share/gnome-shell/extensions/faro@faro-project.org
    install -m 644 "$LINUX/gnome-shell-extension/$copy"/* \
        /usr/share/gnome-shell/extensions/faro@faro-project.org/
}

# install_x_server: an X server for a session with no graphics card. The
# service takes only the system's own `Xorg` for the X server of a session
# at a seat (session_display.rs), and Xvfb must not pass, since a member
# could point the agent at an empty one. So root installs a copy of Xvfb
# under that name, which is the one thing that passes and that a member
# can't do. Nothing in Faro is switched off for the rig.
install_x_server() {
    install -D -m 755 /usr/bin/Xvfb /usr/lib/faro-rig/Xorg
}
