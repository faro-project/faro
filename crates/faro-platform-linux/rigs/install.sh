# Sourced as root inside sandbox.sh: puts Faro's files where the packages
# put them (installers/linux/nfpm.yaml.in).
[ "${FARO_RIG_SANDBOX:-}" = 1 ] || { echo "install.sh: only inside sandbox.sh" >&2; exit 1; }
LINUX=$(cd "$RIGS/../../../installers/linux" && pwd)

# make_sound: takes from this copy of the computer what Faro would rightly tell
# allies of, for the tests that begin with nothing to report. GitHub's Ubuntu
# images have all three (seen 2026-12-29 and 30):
#   /usr/share        open to every account (mode 777), and a new folder in it
#                     too, whatever the umask: a default ACL
#   XDG_RUNTIME_DIR   set for every account, to one account's folder. The user
#                     manager reads /etc/environment and hands it to all it
#                     starts: PipeWire and the portal then end at once, GNOME Shell
#                     doesn't come up, and GTK's programs wait for the portal
#   XDG_CONFIG_HOME   set the same way, to a folder that another account can't
#                     write to: the accessibility bus can't keep its setting,
#                     and Faro says that accessibility is gone. Every other
#                     XDG_*_HOME goes too, though none was seen there
# `sudo` reads the same files, so they go from this script's variables too. It
# says what it changed, and nothing on a computer that is as it should be.
make_sound() {
    python3 -I - << 'PYTHON'
import glob, os, re, stat
opened = 0
for folder, _, _ in os.walk("/usr/share"):
    mode = stat.S_IMODE(os.lstat(folder).st_mode)
    acl = "system.posix_acl_default" in os.listxattr(folder)
    if acl:
        os.removexattr(folder, "system.posix_acl_default")
    if mode & 0o022:
        os.chmod(folder, mode & ~0o022)
    opened += bool(acl or mode & 0o022)
if opened:
    print(f"make_sound: closed {opened} folders of /usr/share that others than root could write to")
for_all = re.compile(r"\s*(export\s+)?XDG_(RUNTIME_DIR|\w+_HOME)\s*=")
for path in ["/etc/environment", *glob.glob("/etc/environment.d/*.conf")]:
    if not os.path.exists(path):
        continue
    with open(path, encoding="utf-8", errors="surrogateescape") as f:
        lines = f.readlines()
    kept = [l for l in lines if not for_all.match(l)]
    if kept != lines:
        with open(path, "w", encoding="utf-8", errors="surrogateescape") as f:
            f.writelines(kept)
        for line in filter(for_all.match, lines):
            print(f"make_sound: took out of {path}: {line.strip()}")
PYTHON
    local code=$?
    unset XDG_RUNTIME_DIR $(compgen -e | grep '^XDG_.*_HOME$')
    return $code
}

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
