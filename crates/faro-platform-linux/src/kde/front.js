// Faro's KWin script: tells the member's own Faro agent which window is in
// front (docs/LINUX.md §7.1), and which windows KWin keeps out of screen
// captures (§8.1). Of the active window it reads the class, desktop file
// name, title and process; of a hidden one the same without the title, and
// its size. It reads nothing else, and changes nothing.
//
// The agent fills in the two names below, has KWin load this, and removes
// it when the agent stops (kde/front.rs). It runs inside KWin.
(function () {
    var AGENT = "@AGENT@";
    var LOAD = "@LOAD@";

    // How often the agent is told although nothing changed: how it knows
    // this script still runs.
    var BEAT_MS = 3000;
    // This many beats without an answer and the agent is gone.
    var GIVE_UP_AFTER = 3;
    // The agent keeps 1024 characters.
    var MAX_TEXT = 2048;

    // Windows told as hidden at one time.
    var MAX_HIDDEN = 64;

    // Plasma 6 renamed "client" to "window".
    var plasma6 = workspace.windowActivated !== undefined;
    var activated = plasma6 ? workspace.windowActivated : workspace.clientActivated;

    var watched = null;
    var told = 0;
    var unanswered = 0;
    var beat = new QTimer();
    // This KWin can keep a window out of captures (Plasma 6.6 and later).
    var canHide = false;

    function active() {
        return (plasma6 ? workspace.activeWindow : workspace.activeClient) || null;
    }

    function text(value) {
        return value === undefined || value === null ? "" : String(value).slice(0, MAX_TEXT);
    }

    // Whether the window is an X11 client's, whose process KWin before 6.4
    // knows only by the client's own word: its number where KWin tells it
    // (Plasma 5), else "x11". Empty for a Wayland client's.
    function x11(w) {
        if (w.windowId) {
            return String(w.windowId);
        }
        return /^KWin::X11/.test(String(w)) ? "x11" : "";
    }

    // Every value goes as text: a number's D-Bus type would depend on how
    // the script engine happens to hold it.
    function tell(answered) {
        var w = active();
        told += 1;
        callDBus(AGENT, "@PATH@", "@INTERFACE@", "WindowInFront",
            LOAD, String(told),
            w ? text(w.resourceClass) : "",
            w ? text(w.desktopFileName) : "",
            w ? text(w.caption) : "",
            w ? text(w.pid) : "",
            w ? x11(w) : "",
            answered);
    }

    function has(list, one) {
        for (var i = 0; i < list.length; i++) {
            if (list[i] === one) {
                return true;
            }
        }
        return false;
    }

    // Whether the window could be seen now, were nothing in front of it.
    // Panels, notifications and the desktop's own parts don't count. An
    // X11 or layer-shell window calls itself one, so one that does is missed
    // (docs/LINUX.md 8.1).
    function shows(w) {
        if (w.specialWindow || w.minimized || w.hidden || w.deleted) {
            return false;
        }
        // Plasma 6.7 has a current desktop for each screen.
        var desktop = workspace.currentDesktopForScreen && w.output
            ? workspace.currentDesktopForScreen(w.output) : workspace.currentDesktop;
        var activities = w.activities || [];
        return (w.onAllDesktops || has(w.desktops || [], desktop)) &&
            (activities.length === 0 || has(activities, workspace.currentActivity));
    }

    // The windows KWin keeps out of captures, one to a line; told with every
    // beat, also when there are none, by a KWin that can.
    function tellHidden() {
        if (!plasma6) {
            return;
        }
        var all = workspace.windowList();
        var lines = [];
        for (var i = 0; i < all.length; i++) {
            var w = all[i];
            if (w.excludeFromCapture === undefined) {
                continue;
            }
            canHide = true;
            if (w.excludeFromCapture && lines.length < MAX_HIDDEN && shows(w)) {
                lines.push([w.resourceClass, w.desktopFileName, w.pid, x11(w),
                    Math.round(w.frameGeometry.width), Math.round(w.frameGeometry.height)
                ].map(function (v) { return text(v).replace(/[\t\n\r]/g, " "); }).join("\t"));
            }
        }
        if (canHide) {
            told += 1;
            callDBus(AGENT, "@PATH@", "@INTERFACE@", "WindowsHidden",
                LOAD, String(told), lines.join("\n"));
        }
    }

    function changed() {
        tell(undefined);
    }

    function signals(w) {
        return [w.captionChanged, w.desktopFileNameChanged, w.windowClassChanged];
    }

    function watch() {
        var w = active();
        if (w !== watched) {
            if (watched) {
                try {
                    signals(watched).forEach(function (s) { s.disconnect(changed); });
                } catch (e) {
                    // The window is gone, and its signals with it.
                }
            }
            watched = w;
            if (w) {
                signals(w).forEach(function (s) { s.connect(changed); });
            }
        }
        tell(undefined);
    }

    // The agent was killed: go quiet. It can't be seen from here whether
    // one runs again; that one loads its own.
    function stop() {
        beat.stop();
        activated.disconnect(watch);
        if (watched) {
            try {
                signals(watched).forEach(function (s) { s.disconnect(changed); });
            } catch (e) {
                // As above.
            }
            watched = null;
        }
    }

    beat.interval = BEAT_MS;
    beat.timeout.connect(function () {
        if (unanswered >= GIVE_UP_AFTER) {
            stop();
            return;
        }
        unanswered += 1;
        tell(function () { unanswered = 0; });
        tellHidden();
    });

    activated.connect(watch);
    watch();
    tellHidden();
    beat.start();
})();
