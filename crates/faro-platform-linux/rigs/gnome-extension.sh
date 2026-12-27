#!/bin/bash
# What Faro's agent makes of its GNOME Shell extension (docs/LINUX.md §7.1),
# with the real shell and the real extension, as an ordinary user: switched
# off and on, behind a lock, behind a screen that is blank and not locked, slow
# to load, unable to run, not Faro's copy, refusing, and after a package update
# under a shell that goes on running. `gnome_probe` stands in for the agent,
# which has the same code.
#
#   cargo build -p faro-platform-linux --example gnome_probe
#   sudo rigs/gnome-extension.sh [CASE...]     about twelve minutes for all
#
# The cases are the functions below. What the probe and the shell printed is
# kept in target/gnome-extension/<case>/. BUILT names another folder than
# target/debug for the probe.
set -u
RIGS=$(cd "$(dirname "$0")" && pwd)
CASES="switched lock blank stalled slow out_of_date broken own_copy hidepid updated not_installed starting"
E=/usr/share/gnome-shell/extensions/faro@faro-project.org

if [ "${1:-}" != --inside ]; then
    [ "$(id -u)" = 0 ] || { echo "gnome-extension.sh: needs root" >&2; exit 1; }
    BUILT=$(realpath -e "${BUILT:-$RIGS/../../../target/debug}") || exit 1
    export BUILT E RIG_PASS="BUILT E ${RIG_PASS:-}"
    export RIG_FILES="$RIGS/gnome-extension.sh ${RIG_FILES:-}"
    before=${RIG_SETUP:-}
    failed=()
    for c in ${@:-$CASES}; do
        setup=install_extension
        lock=0
        case $c in
        switched) ;;
        lock | blank) lock=1 ;;
        # At the first login on a new GNOME, a shell with an extension of the
        # member's own asks extensions.gnome.org for updates before it loads
        # any. Here nobody answers, and it gives up after a minute.
        stalled) setup+='; mine=$(getent passwd $RIG_USER | cut -d: -f6)/.local/share/gnome-shell/extensions/mine@example.org
            install -d $mine; echo "export default class { enable() {} disable() {} }" > $mine/extension.js
            echo "{\"uuid\": \"mine@example.org\", \"name\": \"Mine\", \"description\": \"Mine\", \"shell-version\": [\"46\"]}" > $mine/metadata.json
            chown -R $RIG_USER $(getent passwd $RIG_USER | cut -d: -f6)/.local
            printf "[Desktop Entry]\nType=Application\nName=Extensions\nExec=true\n" > /usr/share/applications/org.gnome.Extensions.desktop
            # Not 127.0.0.1: a computer with that alone has names looked up nowhere.
            echo "192.0.2.1 extensions.gnome.org" >> /etc/hosts
            "$RIG_PYTHON" -c "import fcntl, signal, socket, struct
lo = struct.pack(\"16sHH4s8x\", b\"lo:1\", socket.AF_INET, 0, socket.inet_aton(\"192.0.2.1\"))
fcntl.ioctl(socket.socket(socket.AF_INET, socket.SOCK_DGRAM), 0x8916, lo)  # SIOCSIFADDR
s = socket.create_server((\"192.0.2.1\", 443)); c = s.accept(); print(\"asked\", flush=True)
signal.pause()" > $R/log/website.log & ' ;;
        slow) setup+='; sed -i "1i await new Promise(r => setTimeout(r, 25000));" $E/extension.js' ;;
        out_of_date) setup+='; sed -i "s/\"shell-version\": .*/\"shell-version\": [\"40\"],/" $E/metadata.json' ;;
        broken) setup+='; echo "}" >> $E/extension.js' ;;
        # GNOME Shell looks there first.
        own_copy) setup+='; own=$(getent passwd $RIG_USER | cut -d: -f6)/.local/share/gnome-shell/extensions
            install -d $own; cp -r $E $own/; chown -R $RIG_USER $(dirname $(dirname $(dirname $own)))' ;;
        hidepid) setup+='; mount -o remount,hidepid=2 /proc' ;;
        # Root, for a package update: `echo x > $R/update` has it done.
        updated) setup+='; mkfifo $R/update $R/updated; while read -r _ < $R/update; do
                sed -i "s/\"version\": .*/\"version\": 900,/" $E/metadata.json
                cp /usr/bin/gnome-shell /usr/bin/gnome-shell.new
                mv /usr/bin/gnome-shell.new /usr/bin/gnome-shell
                echo x > $R/updated; done & ' ;;
        not_installed) setup= ;;
        # As the service starts an agent: at once, and not by the session.
        starting) setup+='; bash $R/gnome-extension.sh --inside early &' ;;
        *) echo "no case called $c" >&2; exit 2 ;;
        esac
        echo "== $c"
        GNOME_LOCK=$lock RIG_SETUP="$before
$setup" RIG_LOG=$RIGS/../../../target/gnome-extension/$c \
            "$RIGS/rig.sh" gnome bash /tmp/faro-rig/gnome-extension.sh --inside "$c" || failed+=("$c")
    done
    [ ${#failed[@]} = 0 ] || { echo "FAILED: ${failed[*]}"; exit 1; }
    exit 0
fi

OFF='permission: "gnome_shell_extension",'
UNAVAILABLE='permission: "gnome_shell_extension_unavailable",'
log=$R/log/probe.log
bad() {
    echo "FAILED: $1" >&2
    sed 's/\x1b\[[0-9;]*m//g' "$log" | uniq | tail -25 >&2
    exit 1
}
ok() { echo "ok: $1"; }
# The probe, in the agent's control group; more arguments for it.
probe() {
    [ -z "${PROBE:-}" ] || { kill "$PROBE"; wait "$PROBE" 2> /dev/null; }
    : > "$log"
    "$R/in-group" scope "$BUILT/examples/gnome_probe" --log --interval 0.5 --repeat 9999 "$@" >> "$log" 2>&1 &
    PROBE=$!
}
# says TEXT SECONDS WHAT: since the last `mark`.
mark() { FROM=$(($(wc -l < "$log") + 1)); }
said() { tail -n "+${FROM:-1}" "$log" | grep -qF -- "$1"; }
says() {
    for _ in $(seq $(($2 * 5))); do said "$1" && { ok "$3"; return; }; sleep 0.2; done
    bad "$3"
}
never() { said "$1" && bad "$2"; ok "$2"; }
shell() {
    gdbus call --session --dest org.gnome.Shell --object-path "/org/gnome/$1" \
        --method "org.gnome.$2" "${@:3}" > /dev/null || bad "$2"
}
extension() { shell Shell "Shell.Extensions.$1" faro@faro-project.org; }
window() { zenity --info --title "A window" --text x & sleep 2; }

case $2 in
switched)
    window
    probe
    says "app zenity" 20 "the app in front is known"
    mark; extension DisableExtension
    says "$OFF" 15 "switched off: reported"
    mark; extension EnableExtension
    says "app zenity" 5 "switched on by the member: known again"
    says "back on: gnome_shell_extension" 5 "and said to be back on"
    mark; extension DisableExtension
    sleep 5; extension EnableExtension; sleep 12
    never "$OFF" "off for five seconds: not reported"
    never "back on" "nor said to be back on"
    ;;
lock)
    window
    probe
    says "app zenity" 20 "the app in front is known"
    for round in 1 2; do
        mark; shell ScreenSaver ScreenSaver.Lock
        says "no app in front" 15 "locked: GNOME switched the extension off"
        sleep 20
        never "tamper signal" "locked for twenty seconds: nothing is reported"
        mark; shell ScreenSaver ScreenSaver.SetActive false
        says "app zenity" 10 "unlocked: known again"
        sleep 12
        never "tamper signal" "nor after the unlock"
    done
    mark; shell ScreenSaver ScreenSaver.Lock
    sleep 5; extension DisableExtension; sleep 12
    never "tamper signal" "switched off behind the lock: not yet"
    shell ScreenSaver ScreenSaver.SetActive false
    says "$OFF" 15 "unlocked: reported"
    ;;
blank)
    # Without "Automatic Screen Lock" GNOME raises the lock screen all the
    # same when it blanks the screen, and tells logind nothing.
    # (The rig's settings are in the shell's own memory.)
    shell Shell Shell.Eval 'Main.screenShield._settings.set_boolean("lock-enabled", false)'
    # The rig has no gnome-session to say that the session is idle.
    presence=org.gnome.SessionManager.Presence
    "$RIG_PYTHON" -m dbusmock --session org.gnome.SessionManager /org/gnome/SessionManager/Presence $presence > /dev/null 2>&1 &
    gdbus wait --session --timeout 20 org.gnome.SessionManager || bad "a session manager"
    window
    probe
    says "app zenity" 20 "the app in front is known"
    for way in idle asked; do
        mark
        if [ $way = idle ]; then
            gdbus call --session --dest org.gnome.SessionManager --object-path /org/gnome/SessionManager/Presence \
                --method org.freedesktop.DBus.Mock.EmitSignal $presence StatusChanged u '[<uint32 3>]' > /dev/null
        else
            shell ScreenSaver ScreenSaver.SetActive true
        fi
        says "no app in front" 40 "blank ($way): GNOME switched the extension off"
        sleep 20
        gdbus call --session --dest org.gnome.Shell --object-path /org/gnome/ScreenSaver \
            --method org.gnome.ScreenSaver.GetActive | grep -q true || bad "the shell says it is blank"
        gdbus call --system --dest org.freedesktop.login1 --object-path /org/freedesktop/login1/session/c1 \
            --method org.freedesktop.DBus.Properties.Get org.freedesktop.login1.Session LockedHint | grep -q false ||
            bad "logind has heard of no lock"
        never "tamper signal" "blank and not locked for twenty seconds: nothing is reported"
        mark; shell ScreenSaver ScreenSaver.SetActive false
        says "app zenity" 10 "back: known again"
        sleep 12
        never "tamper signal" "nor after that"
    done
    mark; extension DisableExtension
    says "$OFF" 15 "then switched off: reported"
    ;;
stalled)
    window
    probe
    sleep 14
    grep -q asked "$R/log/website.log" || bad "the shell asked for updates"
    gdbus call --session --dest org.gnome.Shell --object-path /org/gnome/Shell \
        --method org.gnome.Shell.Extensions.GetExtensionInfo faro@faro-project.org | grep -q "'state'" &&
        bad "the extension isn't loaded yet"
    never "tamper signal" "known to the shell and not loaded for 14 seconds: nothing is reported"
    says "app zenity" 70 "loaded: the app in front is known"
    never "tamper signal" "and nothing is reported"
    ;;
slow)
    window
    probe
    sleep 20
    never "app zenity" "still loading after twenty seconds"
    never "tamper signal" "and nothing is reported"
    says "app zenity" 20 "loaded: the app in front is known"
    never "tamper signal" "and nothing is reported"
    ;;
out_of_date | broken)
    probe
    says "$UNAVAILABLE" 25 "it can't run: reported as that"
    never "$OFF" "and not as turned off"
    ;;
own_copy)
    window
    probe
    says "$OFF" 25 "a copy in the home directory: reported as off"
    never "app zenity" "and nothing it says is believed"
    probe --extension "$HOME/.local/share/gnome-shell/extensions/faro@faro-project.org"
    says "app zenity" 20 "unless a developer asks for it"
    ;;
hidepid)
    window
    probe --silent-after 30
    says "doesn't answer this agent" 20 "/proc hides the agent: refused"
    sleep 20
    never "tamper signal" "not reported at once"
    says "$UNAVAILABLE" 25 "reported when it lasts"
    never "$OFF" "and not as turned off"
    ;;
updated)
    window
    probe
    says "app zenity" 20 "the app in front is known"
    never "older version" "the extension is the installed one"
    echo x > "$R/update"; read -r _ < "$R/updated"
    readlink "/proc/$SHELL_PID/exe" | grep -q '(deleted)$' || bad "the shell's file was not replaced"
    probe
    says "app zenity" 20 "an agent started after the update believes the shell that went on running"
    says "older version" 5 "and logs that the shell runs the old extension"
    sleep 12
    never "tamper signal" "nothing is reported"
    ;;
not_installed)
    probe
    says "doesn't know Faro's extension" 75 "never installed: the log says so"
    sleep 12
    never "tamper signal" "and nothing is reported"
    ;;
early)
    # Before the session: as root, waiting for its bus.
    until [ -S "/run/user/$RIG_UID/bus" ] && [ -p "$R/groups" ]; do sleep 0.05; done
    exec setpriv --reuid "$RIG_USER" --regid "$(id -g "$RIG_USER")" --init-groups \
        env -i PATH=/usr/bin:/bin R="$R" HOME="$R" XDG_SESSION_ID=c1 \
        XDG_RUNTIME_DIR="/run/user/$RIG_UID" \
        DBUS_SESSION_BUS_ADDRESS="unix:path=/run/user/$RIG_UID/bus" \
        "$R/in-group" scope "$BUILT/examples/gnome_probe" --log --interval 0.5 --repeat 9999 >> "$log" 2>&1
    ;;
starting)
    window
    says "app zenity" 40 "an agent started before the shell: the app in front is known"
    never "tamper signal" "nothing is reported"
    grep -q "nothing owns\|doesn't say" "$log" && ok "it met the shell before that could answer"
    ;;
esac
exit 0
