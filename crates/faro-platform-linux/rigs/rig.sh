#!/bin/bash
# Brings up a desktop with no screen as an ORDINARY USER, runs a command in
# it, and stops everything again.
#
#   sudo rig.sh xvfb|kwin|gnome|sway|labwc COMMAND [ARGS...]
#   e.g.  sudo RIG_FILES=/path/try.sh rig.sh gnome bash /tmp/faro-rig/try.sh
#
# An ordinary user matters: root may read every /proc/PID/exe, a member may
# not read a hidden process's, and the portal, GNOME Shell and KWin look
# there. A run as root passes where a member's fails.
#
#   xvfb    an X server with openbox as the window manager
#   kwin    KDE's compositor (Wayland), without the rest of Plasma
#   gnome   GNOME Shell (Wayland) with its portal, PipeWire and WirePlumber
#   sway    sway (Wayland, wlroots)
#   labwc   labwc: another wlroots compositor, which has no way to say which
#           process a window belongs to
#
# Needs (Ubuntu 24.04): util-linux dbus-daemon python3-gi python3-dbusmock
# libglib2.0-bin; xvfb xauth openbox; kwin-wayland; gnome-shell
# xdg-desktop-portal-gnome pipewire wireplumber at-spi2-core python3-pyatspi;
# gjs, for GNOME's notifications (gnome-share.sh);
# and zenity, for a window to look at (faro-service's tests/linux_session.rs
# and the example in docs/DEVELOPMENT.md open one); weston and
# x11-xserver-utils, for that test alone.
#
# It all happens in sandbox.sh: read that first. Settings besides its own:
#   RIG_FILES       more files to copy into $R (the user can't read root's)
#   RIG_PASS        names of variables to hand to the command
#   RIG_SETUP       bash run as root before the desktop starts, with
#                   install.sh's functions: RIG_SETUP=install_extension,
#                   RIG_SETUP='allow_capture /path/of/kde_probe'
#   RIG_PYTHON      a Python with gi, dbusmock and pyatspi (default: the
#                   first of python3 and python3.12 to 3.14 that has them)
#   RIG_SCREEN      xvfb: its size (default 1280x720)
#   GNOME_MONITORS  gnome: its monitors (default 1280x720), separated by
#                   spaces, e.g. "1280x720 1024x768"
#   GNOME_LOCK      gnome, 1: a lock screen. GNOME Shell has one only where
#                   GDM runs, which is asked for its version alone; a
#                   stand-in on the system bus gives one. No password can be
#                   checked: SetActive(false) at the shell unlocks
#   KWIN_ARGS       kwin: its screens (default --width 1280 --height 720
#                   --output-count 2)
#   KDE_LOCK        kwin, 1: with KWin's lock screen, which counts as up only
#                   when its greeter shows: that needs the Debian package
#                   layer-shell-qt (extract it in RIG_SETUP if need be)
#   KDE_WRAPPER     kwin, 1: started by kwin_wayland_wrapper, which makes the
#                   Wayland socket, as on a whole Plasma
#   KDE_NESTED      kwin, 1: each screen is a window in another KWin, not one of
#                   KWin's virtual screens: these can be switched off
#                   (kwin_act.py off). Without a graphics card it also needs
#                   KWIN_ENV=KWIN_COMPOSE=Q, and KWin then gives no pictures
#   KWIN_ENV        kwin: VAR=VALUE words for it alone, e.g.
#                   KWIN_SCREENSHOT_NO_PERMISSION_CHECKS=1
#   KWIN_HOME       kwin, 1: started in the user's folder, as a session does
#                   it, and not in /
#   KDE_PORTAL      1: PipeWire and KDE's portal too. Its dialog needs a QML
#                   module of plasma-workspace: KDE_QML names a folder with it.
#                   With that alone (Ubuntu's 5.27, without the rest of
#                   Plasma) the dialog opens and can't be answered
#   KDE_XWAYLAND    1: Xwayland too (without a graphics card, as here, with -shm: it crashes else)
#
#   SWAY_OUTPUTS    sway and labwc: how many screens (default 2)
#   SWAY_CONFIG     sway: lines for its configuration, e.g.
#                   'output HEADLESS-1 mode 1280x720 transform 90'
#   SWAY_XWAYLAND   sway: enable (default disable)
#   SWAY_ENV        sway and labwc: VAR=VALUE words for it alone
#   SWAY_PORTAL     sway, 1: PipeWire and the portal with wlroots' backend too,
#                   which shares the first screen without a question
#   SWAY_QUIET      sway and labwc, 1: the user's manager and the session bus
#                   aren't told of the display, as sway by itself doesn't
#
# In the session, besides what session.sh says, in $R:
#   act.py share|cancel|none|one|all [SECONDS]   answers GNOME's Share
#                 Screen dialog; dump.py prints it; watch.py asks the
#                 extension. Run them with "$RIG_PYTHON"
#   kwin_act.py key|off|on|screens|video   what a person or a program does
#                 to KWin (see its head)
#   in-group scope|service|outside COMMAND...   runs it in the control group
#                 of the session's agent, of the service, or in none; and in
#                 an app's of that name: in-group app-flatpak-ID-NUMBER.scope
#   lib-agent.sh  to source: start, act, finish: the real agent (a `dev`
#                 build) against a stand-in service
#
# Pitfalls:
#  * xdg-desktop-portal-gnome 46.2 crashes when a program goes away while
#    its dialog shows: start $R/portal-gnome.sh again before the next try.
#  * GNOME Shell finds an extension only at its start: RIG_SETUP.
#  * A program under test must be started by the session, not from outside.
#  * System programs come from /usr of the sandbox; a program you built is
#    read from the checkout, which the user must be able to read.
set -u
RIGS=$(cd "$(dirname "$0")" && pwd)
if [ "${1:-}" != --inside ]; then
    case ${1:-} in
    xvfb | kwin | gnome | sway | labwc) [ $# -gt 1 ] ;;
    *) false ;;
    esac || { sed -n '2,/^set -u/p' "$0" | grep '^#'; exit 2; }
    for v in ${RIG_PASS:-}; do
        [ -n "${!v+set}" ] || { echo "rig.sh: $v (in RIG_PASS) is not set" >&2; exit 1; }
    done
    # By their real paths: inside, /tmp is another one.
    files=()
    for f in ${RIG_FILES:-}; do files+=("$(realpath -e "$f")") || exit 1; done
    export RIG_FILES="${files[*]:-}"
    [ -z "${KDE_QML:-}" ] || export KDE_QML=$(realpath -e "$KDE_QML")
    exec bash "$RIGS/sandbox.sh" bash "$RIGS/rig.sh" --inside "$@"
fi

shift
desktop=$1; shift
. "$RIGS/install.sh"
. "$RIGS/python.sh"
outside() { case $1 in /tmp/*) echo "/run/host$1" ;; *) echo "$1" ;; esac; }
cp "$RIGS"/*.py "$RIGS"/lib-agent.sh "$R/"
for f in ${RIG_FILES:-}; do cp "$(outside "$f")" "$R/"; done
[ -z "${KDE_QML:-}" ] || cp -r "$(outside "$KDE_QML")" "$R/qml"
[ "$desktop" = xvfb ] && install_x_server
eval "${RIG_SETUP:-}"

# The control groups systemd would make, and who puts a process in them.
CG=/sys/fs/cgroup
slice=$CG/user.slice/user-$RIG_UID.slice
scope=$slice/faro-agent-c1.scope
service=$CG/system.slice/faro-service.service
manager=$slice/user@$RIG_UID.service/session.slice/desktop.service
session=$slice/session-c1.scope
mkdir -p "$scope" "$service" "$manager" "$session"
cat > "$R/in-group" <<'IN'
#!/bin/bash
group=$1; shift
exec 8> "$R/groups.lock"; flock 8
echo "$$ $group" > "$R/groups"
read -r _ < "$R/groups.done"
flock -u 8; exec 8>&-
exec "$@"
IN
chmod 755 "$R/in-group"
mkfifo "$R/groups" "$R/groups.done"
while :; do
    while read -r pid name; do
        case $name in scope) to=$scope ;; service) to=$service ;;
            app-*) to=$slice/user@$RIG_UID.service/app.slice/$name; mkdir -p "$to" ;;
            *) to=$CG ;; esac
        echo "$pid" > "$to/cgroup.procs"
        echo done > "$R/groups.done"
    done < "$R/groups"
done &

dbus-daemon --config-file="$RIGS/system-bus.conf" --nofork --nopidfile > "$R/log/system-bus.log" 2>&1 &
for _ in $(seq 50); do [ -S /run/dbus/system_bus_socket ] && break; sleep 0.1; done
"$RIG_PYTHON" -m dbusmock --system --template logind > "$R/log/logind.log" 2>&1 &
gdbus wait --system --timeout 20 org.freedesktop.login1 || exit 1
gdbus call --system --dest org.freedesktop.login1 --object-path /org/freedesktop/login1 \
    --method org.freedesktop.DBus.Mock.AddSession c1 seat0 "$RIG_UID" "$RIG_USER" true > /dev/null || exit 1

# logind's `auto` is the caller's session. KWin asks for that one, to say
# there that it is locked, and python-dbusmock doesn't know it.
if [ "$desktop" = kwin ] && [ "${KDE_LOCK:-0}" = 1 ]; then
    gdbus call --system --dest org.freedesktop.login1 --object-path /org/freedesktop/login1 \
        --method org.freedesktop.DBus.Mock.AddMethod org.freedesktop.login1.Manager GetSession s o \
        "ret = '/org/freedesktop/login1/session/' + ('c1' if args[0] == 'auto' else args[0])" > /dev/null || exit 1
fi

if [ "$desktop" = gnome ] && [ "${GNOME_LOCK:-0}" = 1 ]; then
    gdm=org.gnome.DisplayManager
    "$RIG_PYTHON" -m dbusmock --system $gdm /org/gnome/DisplayManager/Manager $gdm.Manager > "$R/log/gdm.log" 2>&1 &
    gdbus wait --system --timeout 20 $gdm || exit 1
    gdbus call --system --dest $gdm --object-path /org/gnome/DisplayManager/Manager \
        --method org.freedesktop.DBus.Mock.AddProperty $gdm.Manager Version '<"46.0">' > /dev/null || exit 1
fi

install -d -m 700 -o "$RIG_USER" "/run/user/$RIG_UID"
chown -R "$RIG_USER" "$R"
keep=()
for v in ${RIG_PASS:-}; do keep+=("$v=${!v}"); done
home=$(getent passwd "$RIG_USER" | cut -d: -f6)
# X11 sessions are the display manager's; GNOME and Plasma run theirs in
# the user manager.
[ "$desktop" = xvfb ] && manager=$session
( echo "$BASHPID" > "$manager/cgroup.procs"
  cd /
  exec setpriv --reuid "$RIG_USER" --regid "$(id -g "$RIG_USER")" --init-groups \
    env -i PATH=/usr/local/bin:/usr/bin:/bin LANG=C.UTF-8 HOME="$home" USER="$RIG_USER" \
    LOGNAME="$RIG_USER" SHELL=/bin/bash R="$R" RIG_PYTHON="$RIG_PYTHON" \
    RIG_SCREEN="${RIG_SCREEN:-}" GNOME_MONITORS="${GNOME_MONITORS:-1280x720}" \
    KWIN_ARGS="${KWIN_ARGS:---width 1280 --height 720 --output-count 2}" \
    SWAY_OUTPUTS="${SWAY_OUTPUTS:-2}" SWAY_CONFIG="${SWAY_CONFIG:-}" SWAY_ENV="${SWAY_ENV:-}" \
    SWAY_XWAYLAND="${SWAY_XWAYLAND:-disable}" SWAY_PORTAL="${SWAY_PORTAL:-}" SWAY_QUIET="${SWAY_QUIET:-}" \
    KWIN_ENV="${KWIN_ENV:-}" KWIN_HOME="${KWIN_HOME:-}" KDE_PORTAL="${KDE_PORTAL:-}" KDE_LOCK="${KDE_LOCK:-}" \
    KDE_XWAYLAND="${KDE_XWAYLAND:-}" KDE_NESTED="${KDE_NESTED:-}" KDE_WRAPPER="${KDE_WRAPPER:-}" \
    "${keep[@]}" bash "$RIGS/session.sh" "$desktop" "$@" )
