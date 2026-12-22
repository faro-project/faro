// Faro's KWin script: tells the member's own Faro agent which window is in
// front (docs/LINUX.md §7.1). It reads the active window's class, desktop
// file name, title and process, and nothing else, and changes nothing.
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

    // Plasma 6 renamed "client" to "window". Written from its
    // documentation and never run there.
    var plasma6 = workspace.windowActivated !== undefined;
    var activated = plasma6 ? workspace.windowActivated : workspace.clientActivated;

    var watched = null;
    var told = 0;
    var unanswered = 0;
    var beat = new QTimer();

    function active() {
        return (plasma6 ? workspace.activeWindow : workspace.activeClient) || null;
    }

    function text(value) {
        return value === undefined || value === null ? "" : String(value).slice(0, MAX_TEXT);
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
            answered);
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
    });

    activated.connect(watch);
    watch();
    beat.start();
})();
