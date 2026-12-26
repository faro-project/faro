// Faro's GNOME Shell extension, for GNOME 45 and later (docs/LINUX.md
// §7.1). `../legacy/extension.js` is the same for GNOME 42 to 44; keep the
// two in step.
//
// What it does: it tells Faro's agent which window is in front (the app,
// the window's title, the process), because on Wayland GNOME tells no
// ordinary program. Nothing else is built yet: the top-bar menu and the
// block screen of the design are not here.
//
// What it never does: read the screen, read a window's contents, or keep
// anything. A title is sent to the agent and forgotten.
//
// Who it answers: only Faro's agent. Window titles are private (a title
// can hold the page or document someone has open), and GNOME keeps them
// from other programs on purpose, so this extension doesn't hand them to
// whoever asks on the session bus. Changes go to the one caller that was
// answered, never broadcast.
//
// How it knows the agent: by the control group the caller is in, together
// with the caller hiding itself. The agent hides which file it runs from
// the member's other programs, this shell included, so that no debugger
// can be attached to it (docs/LINUX.md §5.3): its /proc/PID/exe can't be
// read here. Its /proc/PID/cgroup can, and only root puts a process where
// Faro's service puts the agent (isAgentGroup, below). A program the
// member starts is somewhere else, whatever file it runs. The programs
// the agent itself starts are in its group too, but they don't hide.
//
// What it doesn't stop: a program that attaches a debugger to one of
// those helpers, where the computer lets it, can act from inside the
// group. It isn't answered while the agent is, but it is if it asks when
// no agent is being told. It could as well attach to this shell or to the
// browser.

import Gio from 'gi://Gio';
import GLib from 'gi://GLib';
import Shell from 'gi://Shell';

import {Extension} from 'resource:///org/gnome/shell/extensions/extension.js';

// The control groups a caller must be in to be answered, as the kernel
// writes them: the scope the service has systemd put each agent in, and
// the service's own, where an agent is before that and stays if systemd
// can't make the scope. The first belongs to root and is outside
// user@UID.service, the only part of the tree the member's own programs
// may move processes in. `crates/faro-platform-linux/src/procfs.rs` has the
// same two, and a test holds them together.
const AGENT_SCOPE = '/user.slice/user-{uid}.slice/faro-agent-{session}.scope';
const SERVICE_GROUP = '/system.slice/faro-service.service';

const BUS_NAME = 'org.faro-project.Shell';
const OBJECT_PATH = '/org/faro_project/Shell';
const INTERFACE = 'org.faro_project.Shell1';
// The same as in metadata.json. One more with every change to the extension:
// a running shell keeps the version it loaded at login, and the agent looks
// at this. What is here for agents to use is only added to, never changed
// (docs/LINUX.md §7.1).
const VERSION = 1;

// Longer texts are cut here; the agent cuts and cleans them again.
const MAX_TEXT = 4096;

const INTERFACE_XML = `<node>
  <interface name="${INTERFACE}">
    <method name="Watch">
      <arg type="u" direction="out" name="version"/>
      <arg type="s" direction="out" name="app_id"/>
      <arg type="s" direction="out" name="app_name"/>
      <arg type="s" direction="out" name="title"/>
      <arg type="u" direction="out" name="pid"/>
    </method>
    <signal name="FocusChanged">
      <arg type="s" name="app_id"/>
      <arg type="s" name="app_name"/>
      <arg type="s" name="title"/>
      <arg type="u" name="pid"/>
    </signal>
  </interface>
</node>`;

function cut(text) {
    return typeof text === 'string' ? text.slice(0, MAX_TEXT) : '';
}

// Whether /proc/PID/cgroup says `text` for an agent the service started for
// user `uid`. The whole path must match: the member can make groups of any
// name inside their own part of the tree. Only the unified (cgroup v2) line
// counts, which every supported system has.
function isAgentGroup(text, uid) {
    const line = text.split('\n').find(l => l.startsWith('0::'));
    if (line === undefined)
        return false;
    const path = line.slice(3);
    if (path === SERVICE_GROUP)
        return true;
    const [before, after] = AGENT_SCOPE.replace('{uid}', `${uid}`).split('{session}');
    return path.startsWith(before) && path.endsWith(after) &&
        /^[0-9A-Za-z]+$/.test(path.slice(before.length, -after.length));
}

// Whether process `pid` hides which file it runs. One that has gone, or
// that can be read, doesn't.
function hidesItself(pid) {
    try {
        GLib.file_read_link(`/proc/${pid}/exe`);
        return false;
    } catch (e) {
        return e.matches(GLib.FileError, GLib.FileError.ACCES);
    }
}

class Focus {
    constructor() {
        this._bus = Gio.DBus.session;
        // The agent's connection, once it has asked (one agent a session).
        this._watcher = null;
        this._watcherGone = 0;
        this._window = null;
        this._titleId = 0;
        this._last = null;

        this._object = Gio.DBusExportedObject.wrapJSObject(INTERFACE_XML, this);
        this._object.export(this._bus, OBJECT_PATH);
        this._nameId = this._bus.own_name(BUS_NAME, Gio.BusNameOwnerFlags.NONE, null, null);
        this._focusId = global.display.connect('notify::focus-window', () => this._focusMoved());
        this._focusMoved();
    }

    destroy() {
        global.display.disconnect(this._focusId);
        this._follow(null);
        this._forgetWatcher();
        this._bus.unown_name(this._nameId);
        this._object.unexport();
    }

    // [app_id, app_name, title, pid] of the window in front; empty and 0
    // when no window has the focus.
    _state() {
        const window = global.display.focus_window;
        if (!window)
            return ['', '', '', 0];
        const app = Shell.WindowTracker.get_default().get_window_app(window);
        // On Wayland this is the app id the window gave the compositor.
        const id = window.get_sandboxed_app_id() || window.get_wm_class() || '';
        // A window no desktop file claims gets an app made up for it,
        // named after its title: that is no app name.
        const name = app && !app.is_window_backed() ? app.get_name() : '';
        const pid = window.get_pid();
        return [cut(id), cut(name), cut(window.get_title()), pid > 0 ? pid : 0];
    }

    _follow(window) {
        if (this._window && this._titleId)
            this._window.disconnect(this._titleId);
        this._window = window;
        this._titleId = window ? window.connect('notify::title', () => this._tell()) : 0;
    }

    _focusMoved() {
        this._follow(global.display.focus_window);
        this._tell();
    }

    _tell() {
        if (!this._watcher)
            return;
        const state = this._state();
        const key = JSON.stringify(state);
        if (key === this._last)
            return;
        this._last = key;
        try {
            this._bus.emit_signal(this._watcher, OBJECT_PATH, INTERFACE, 'FocusChanged',
                new GLib.Variant('(sssu)', state));
        } catch (e) {
            // The agent has gone; its name's disappearance cleans up.
        }
    }

    _forgetWatcher() {
        if (this._watcherGone)
            this._bus.signal_unsubscribe(this._watcherGone);
        this._watcherGone = 0;
        this._watcher = null;
        this._last = null;
    }

    // Whether the caller is an agent Faro's service started. The bus knows
    // the process that opened the connection; if that has gone, passed its
    // connection on, and the agent was then given its number, the wrong
    // caller is answered. Nothing here can tell (docs/LINUX.md §7.1).
    _isAgent(sender) {
        try {
            const [pid] = this._bus.call_sync('org.freedesktop.DBus', '/org/freedesktop/DBus',
                'org.freedesktop.DBus', 'GetConnectionUnixProcessID',
                new GLib.Variant('(s)', [sender]), new GLib.VariantType('(u)'),
                Gio.DBusCallFlags.NONE, 1000, null).deepUnpack();
            const [, group] = GLib.file_get_contents(`/proc/${pid}/cgroup`);
            return isAgentGroup(new TextDecoder().decode(group), new Gio.Credentials().get_unix_user()) &&
                hidesItself(pid);
        } catch (e) {
            return false;
        }
    }

    // Watch(): the window in front now, and FocusChanged to the caller
    // from here on, until it leaves the bus.
    WatchAsync(_params, invocation) {
        const sender = invocation.get_sender();
        if (!this._isAgent(sender)) {
            invocation.return_dbus_error('org.freedesktop.DBus.Error.AccessDenied',
                'only the agent Faro\'s service started is answered');
            return;
        }
        // One at a time: nobody takes the agent's place while it is there.
        if (this._watcher && this._watcher !== sender) {
            invocation.return_dbus_error('org.freedesktop.DBus.Error.LimitsExceeded',
                'another program is being told already');
            return;
        }
        this._forgetWatcher();
        this._watcher = sender;
        this._watcherGone = this._bus.signal_subscribe('org.freedesktop.DBus',
            'org.freedesktop.DBus', 'NameOwnerChanged', '/org/freedesktop/DBus', sender,
            Gio.DBusSignalFlags.NONE, (_c, _s, _p, _i, _n, params) => {
                const [name, , newOwner] = params.deepUnpack();
                if (name === this._watcher && newOwner === '')
                    this._forgetWatcher();
            });
        const state = this._state();
        this._last = JSON.stringify(state);
        invocation.return_value(new GLib.Variant('(usssu)', [VERSION, ...state]));
    }
}

export default class FaroExtension extends Extension {
    enable() {
        this._focus = new Focus();
    }

    disable() {
        this._focus?.destroy();
        this._focus = null;
    }
}
