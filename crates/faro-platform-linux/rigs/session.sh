#!/bin/bash
# The desktop itself, started as the session's user inside sandbox.sh by
# rig.sh and by faro-service's tests/linux_session.rs. It starts the
# session's programs, runs a command among them, and ends, taking the
# desktop with it: when the command is done, or when it is told to
# (SIGTERM), which is a logout.
#
#   session.sh xvfb|kwin|gnome|sway|labwc|weston COMMAND [ARGS...]
#
# Like a real login it has its runtime directory at /run/user/<uid>, the
# session bus at `bus` in it, and a user manager to ask for the display
# (user-manager.py): the places the service looks. Settings: see rig.sh.
#
# RIG_SYSTEMD=1: in a session that the real logind opened (systemd.sh). The bus
# and the user manager are then the real ones, and are told of the display as
# a desktop does it. GNOME Shell and KWin run in the user manager, as on a
# whole desktop; PipeWire and the portal are started by it when somebody asks.
#
# It leaves in $R:
#   session.env   the session's variables: `. $R/session.env` to join it
#   log/          what each program printed
#   portal.sh, portal-gnome.sh   start that daemon again, after killing it
#                 (run them with "&")
# and exports SHELL_PID (the compositor's), PORTAL_PID, PORTAL_GNOME_PID.
set -u
desktop=$1; shift
cd /
umask 022
L=$R/log
[ -d "$HOME" ] && [ -w "$HOME" ] || { export HOME=$R/home; mkdir -p "$HOME"; }
export XDG_RUNTIME_DIR=/run/user/$(id -u)
export DBUS_SESSION_BUS_ADDRESS=unix:path=$XDG_RUNTIME_DIR/bus
export GSETTINGS_BACKEND=memory
real() { [ "${RIG_SYSTEMD:-0}" = 1 ]; }
# A real login has these from logind.
real || export XDG_SESSION_CLASS=user XDG_SEAT=seat0 XDG_SESSION_ID=${RIG_SESSION:-c1}
die() { echo "session.sh: $1" >&2; tail -20 "$L/$2.log" >&2; exit 1; }
# Nothing of the desktop outlives this script. Five seconds, then by force.
down() {
    trap - EXIT
    trap '' TERM
    real && systemctl --user stop $SHELL_UNIT $TARGET_UNIT 2> /dev/null
    kill $(jobs -p) 2> /dev/null
    for _ in $(seq 50); do [ -n "$(jobs -pr)" ] || break; sleep 0.1; done
    kill -KILL $(jobs -pr) 2> /dev/null
    wait
}
trap down EXIT
trap 'exit 143' TERM
until_there() { for _ in $(seq 150); do [ -S "$1" ] && return; sleep 0.1; done; return 1; }
# What the desktop tells the user manager at login, and others the test
# may start later.
publish() {
    if real; then
        export "$@"
        dbus-update-activation-environment --systemd GSETTINGS_BACKEND XDG_SESSION_TYPE "${@%%=*}"
        return
    fi
    printf '%s\n' "$@" > "$R/manager.env.new" && mv "$R/manager.env.new" "$R/manager.env"
}
# compositor COMMAND...: starts it and sets SHELL_PID.
SHELL_UNIT=faro-rig-shell.service TARGET_UNIT=faro-rig-session.service
compositor() {
    if ! real; then
        "$@" > "$L/shell.log" 2>&1 &
        export SHELL_PID=$!
        return
    fi
    # The variables a login has given the session's programs, too.
    local v vars=()
    for v in $(compgen -e); do vars+=("--setenv=$v"); done
    systemd-run --user --quiet --collect --unit=$SHELL_UNIT --slice=session.slice "${vars[@]}" \
        --property="StandardOutput=append:$L/shell.log" --property="StandardError=append:$L/shell.log" "$@" ||
        die "$1 can't be started" shell
    export SHELL_PID=$(systemctl --user show --property=MainPID --value $SHELL_UNIT)
}

if real; then
    until_there "$XDG_RUNTIME_DIR/bus" && until_there "$XDG_RUNTIME_DIR/systemd/private" || die "no user manager" session
    # Everything it starts looks for the bus, PipeWire and the display there.
    its=$(systemctl --user show-environment | sed -n 's/^XDG_RUNTIME_DIR=//p')
    [ "$its" = "$XDG_RUNTIME_DIR" ] ||
        die "the user manager's programs get XDG_RUNTIME_DIR=$its: see make_sound in install.sh" session
    # What they can't write there is lost, the accessibility bus's setting too.
    its=$(systemctl --user show-environment | grep '^XDG_.*_HOME=' | grep -vF "_HOME=$HOME/")
    [ -z "$its" ] || die "the user manager's programs get $its: see make_sound in install.sh" session
else
    dbus-daemon --session --address="$DBUS_SESSION_BUS_ADDRESS" --nofork --nopidfile > "$L/bus.log" 2>&1 &
    until_there "$XDG_RUNTIME_DIR/bus" || die "no session bus" bus
    publish LANG=C.UTF-8
    mkdir -p "$XDG_RUNTIME_DIR/systemd"
    "$RIG_PYTHON" "$R/user-manager.py" "$XDG_RUNTIME_DIR/systemd/private" "$R/manager.env" > "$L/user-manager.log" 2>&1 &
    until_there "$XDG_RUNTIME_DIR/systemd/private" || die "no user manager" user-manager
fi

screen_share() {
    if real; then
        systemctl --user start pipewire.service wireplumber.service || die "no pipewire" session
        return
    fi
    /usr/libexec/at-spi-bus-launcher --launch-immediately > "$L/a11y.log" 2>&1 &
    pipewire > "$L/pipewire.log" 2>&1 &
    until_there "$XDG_RUNTIME_DIR/pipewire-0" || die "no pipewire" pipewire
    wireplumber > "$L/wireplumber.log" 2>&1 &
    sleep 1
}

echo 'exec /usr/libexec/xdg-desktop-portal >> "$R/log/portal.log" 2>&1' > "$R/portal.sh"
echo 'exec /usr/libexec/xdg-desktop-portal-gnome >> "$R/log/portal-gnome.log" 2>&1' > "$R/portal-gnome.sh"

case $desktop in
xvfb)
    export XDG_SESSION_TYPE=x11 XDG_CURRENT_DESKTOP=XFCE XDG_SESSION_DESKTOP=xfce
    # Free whatever this computer runs: sandbox.sh has its own /tmp and network.
    export DISPLAY=${RIG_DISPLAY:-:0} XAUTHORITY=$XDG_RUNTIME_DIR/Xauthority
    xauth -q -f "$XAUTHORITY" add "$DISPLAY" . "$(od -An -N16 -tx1 /dev/urandom | tr -d ' \n')" 2> /dev/null
    /usr/lib/faro-rig/Xorg "$DISPLAY" -screen 0 "${RIG_SCREEN:-1280x720}x24" -nolisten tcp \
        -auth "$XAUTHORITY" > "$L/shell.log" 2>&1 &
    export SHELL_PID=$!
    until_there "/tmp/.X11-unix/X${DISPLAY#:}" || die "no X server" shell
    # A window manager: it is what says which window is in front.
    openbox --sm-disable > "$L/openbox.log" 2>&1 &
    sleep 1
    publish LANG=C.UTF-8 "DISPLAY=$DISPLAY" "XAUTHORITY=$XAUTHORITY" XDG_CURRENT_DESKTOP=XFCE
    ;;
kwin)
    export XDG_SESSION_TYPE=wayland XDG_CURRENT_DESKTOP=KDE XDG_SESSION_DESKTOP=KDE
    export KDE_FULL_SESSION=true KDE_SESSION_VERSION=5 XDG_MENU_PREFIX=kf5-
    if [ "${KDE_XWAYLAND:-0}" = 1 ]; then
        KWIN_ARGS="$KWIN_ARGS --xwayland"
        # KWin starts what it finds under this name. Xwayland 23.2 asks KWin
        # for its graphics card and crashes when there is none.
        if [ ! -e /dev/dri ]; then
            mkdir -p "$R/xwayland"
            printf '#!/bin/sh\nexec /usr/bin/Xwayland "$@" -shm\n' > "$R/xwayland/Xwayland"
            chmod 755 "$R/xwayland/Xwayland"
            KWIN_ENV="${KWIN_ENV:-} PATH=$R/xwayland:$PATH"
        fi
    fi
    [ "${KDE_LOCK:-0}" = 1 ] || KWIN_ARGS="$KWIN_ARGS --no-lockscreen"
    backend=--virtual
    if [ "${KDE_NESTED:-0}" = 1 ]; then
        # A KWin with virtual screens, on a bus of its own.
        dbus-run-session -- kwin_wayland --virtual --width 1600 --height 1200 --no-lockscreen \
            --no-global-shortcuts --socket outer > "$L/outer.log" 2>&1 &
        until_there "$XDG_RUNTIME_DIR/outer" || die "no outer KWin" outer
        sleep 2
        backend="--wayland-display outer"
    fi
    # KWin makes wayland-0 itself, but its wrapper does where that starts it.
    program=kwin_wayland
    [ "${KDE_WRAPPER:-0}" = 1 ] && program=kwin_wayland_wrapper
    compositor env ${KWIN_HOME:+"--chdir=$HOME"} ${KWIN_ENV:-} $program $backend $KWIN_ARGS \
        --no-global-shortcuts --socket wayland-0
    until_there "$XDG_RUNTIME_DIR/wayland-0" || die "no KWin" shell
    for _ in $(seq 100); do
        gdbus introspect --session --dest org.kde.KWin --object-path /KWin > /dev/null 2>&1 && break
        kill -0 $SHELL_PID 2> /dev/null || die "KWin stopped" shell
        sleep 0.1
    done
    export WAYLAND_DISPLAY=wayland-0
    publish LANG=C.UTF-8 WAYLAND_DISPLAY=wayland-0 XDG_CURRENT_DESKTOP=KDE
    if [ "${KDE_PORTAL:-0}" = 1 ]; then
        export QT_LINUX_ACCESSIBILITY_ALWAYS_ON=1 QT_QPA_PLATFORM=wayland
        # The one Plasma QML module the dialog needs, where Plasma isn't.
        [ -d "$R/qml" ] && export QML2_IMPORT_PATH=$R/qml
        screen_share
        /usr/lib/"$(uname -m)"-linux-gnu/libexec/xdg-desktop-portal-kde > "$L/portal-kde.log" 2>&1 &
        sleep 2
        bash "$R/portal.sh" & export PORTAL_PID=$!
        sleep 2
    fi
    ;;
gnome)
    export XDG_SESSION_TYPE=wayland XDG_CURRENT_DESKTOP=GNOME XDG_SESSION_DESKTOP=gnome
    screen_share
    monitors=()
    for m in $GNOME_MONITORS; do monitors+=(--virtual-monitor "$m"); done
    # --unsafe-mode: so that org.gnome.Shell.Eval can leave the overview.
    compositor gnome-shell --headless --wayland --unsafe-mode "${monitors[@]}"
    until_there "$XDG_RUNTIME_DIR/wayland-0" || die "no GNOME Shell" shell
    export WAYLAND_DISPLAY=wayland-0
    for _ in $(seq 150); do
        gdbus call --session --dest org.gnome.Shell --object-path /org/gnome/Shell \
            --method org.gnome.Shell.Eval 'Main.overview.hide(); Main.layoutManager._startingUp' 2>&1 |
            grep -q "true, 'false'" && break
        kill -0 $SHELL_PID 2> /dev/null || die "GNOME Shell stopped" shell
        sleep 0.2
    done
    # The bus starts the real session's portal, which has to know the display.
    real || { bash "$R/portal-gnome.sh" & export PORTAL_GNOME_PID=$!
        sleep 1
        bash "$R/portal.sh" & export PORTAL_PID=$!
        sleep 2; }
    publish LANG=C.UTF-8 WAYLAND_DISPLAY=wayland-0 XDG_CURRENT_DESKTOP=GNOME
    # GNOME's part of the portal starts only while this target is up, which
    # gnome-session raises and which can't be started by its own name.
    ! real || systemd-run --user --quiet --collect --unit=$TARGET_UNIT \
        --property=BindsTo=graphical-session.target sleep infinity || die "no graphical session" session
    ;;
sway | labwc)
    # wlroots compositors: their screens are pictures in memory, drawn without
    # a graphics card. The compositor chooses the socket's name.
    export XDG_SESSION_TYPE=wayland XDG_CURRENT_DESKTOP=$desktop XDG_SESSION_DESKTOP=$desktop
    export WLR_BACKENDS=headless WLR_LIBINPUT_NO_DEVICES=1 WLR_RENDERER=pixman
    export WLR_HEADLESS_OUTPUTS=${SWAY_OUTPUTS:-2}
    if [ "$desktop" = sway ]; then
        printf '%s\n' "xwayland ${SWAY_XWAYLAND:-disable}" "${SWAY_CONFIG:-}" > "$R/sway.conf"
        env ${SWAY_ENV:-} sway --config "$R/sway.conf" > "$L/shell.log" 2>&1 &
    else
        mkdir -p "$R/labwc"
        env ${SWAY_ENV:-} labwc --config-dir "$R/labwc" > "$L/shell.log" 2>&1 &
    fi
    export SHELL_PID=$!
    for _ in $(seq 150); do
        for s in "$XDG_RUNTIME_DIR"/wayland-[0-9]; do [ -S "$s" ] && break 2; done
        kill -0 $SHELL_PID 2> /dev/null || die "$desktop stopped" shell
        sleep 0.1
    done
    [ -S "$s" ] || die "no $desktop" shell
    export WAYLAND_DISPLAY=${s##*/}
    # Where swaymsg finds it.
    export SWAYSOCK=$XDG_RUNTIME_DIR/sway-ipc.$(id -u).$SHELL_PID.sock
    [ "${SWAY_QUIET:-0}" = 1 ] ||
        publish LANG=C.UTF-8 "WAYLAND_DISPLAY=$WAYLAND_DISPLAY" "XDG_CURRENT_DESKTOP=$desktop"
    if [ "${SWAY_PORTAL:-0}" = 1 ]; then
        screen_share
        # Which screen, without a question: the member's own setting.
        printf '%s\n' '[screencast]' chooser_type=none output_name=HEADLESS-1 > "$R/xdpw.conf"
        LD_PRELOAD=$R/xdpw-shm.so /usr/libexec/xdg-desktop-portal-wlr -l DEBUG -c "$R/xdpw.conf" > "$L/portal-wlr.log" 2>&1 &
        sleep 1
        bash "$R/portal.sh" & export PORTAL_PID=$!
        sleep 2
    fi
    ;;
weston)
    # A Wayland desktop Faro has no way to capture. The one at logind gives it
    # its name.
    export XDG_SESSION_TYPE=wayland XDG_CURRENT_DESKTOP=weston XDG_SESSION_DESKTOP=weston
    weston --backend=headless --no-config --idle-time=0 --socket=wayland-0 > "$L/shell.log" 2>&1 &
    export SHELL_PID=$!
    until_there "$XDG_RUNTIME_DIR/wayland-0" || die "no Weston" shell
    export WAYLAND_DISPLAY=wayland-0
    publish LANG=C.UTF-8 WAYLAND_DISPLAY=wayland-0
    ;;
*) echo "session.sh: no desktop called $desktop" >&2; exit 2 ;;
esac
export -p > "$R/session.env.new" && mv "$R/session.env.new" "$R/session.env"
# In the background and waited for: bash answers a signal only then, not
# while a command runs in front. (By itself that would take its input away.)
"$@" <&0 &
wait $!
