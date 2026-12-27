// The cases for Faro's KWin script, with stand-ins for KWin's objects. Run by
// kwin_script.rs: node THIS SCRIPT PATH INTERFACE
const assert = require("node:assert/strict");
const vm = require("node:vm");
const [file, path, iface] = process.argv.slice(2);
const code = require("node:fs").readFileSync(file, "utf8");

class Signal {
    constructor() { this.slots = []; }
    connect(f) { this.slots.push(f); }
    disconnect(f) {
        const at = this.slots.indexOf(f);
        assert.ok(at >= 0, "disconnected what was connected");
        this.slots.splice(at, 1);
    }
    emit() { [...this.slots].forEach((f) => f()); }
}

function win(over) {
    const w = {
        resourceClass: "kate", desktopFileName: "org.kde.kate", caption: "Diary", pid: 812,
        captionChanged: new Signal(), desktopFileNameChanged: new Signal(), windowClassChanged: new Signal(),
        specialWindow: false, minimized: false, hidden: false, deleted: false,
        onAllDesktops: false, desktops: [], activities: [], output: null,
        frameGeometry: { x: 0, y: 0, width: 800.4, height: 600 },
        toString() { return "KWin::XdgToplevelWindow(0x5581)"; },
        ...over
    };
    w.connected = () => w.captionChanged.slots.length + w.desktopFileNameChanged.slots.length +
        w.windowClassChanged.slots.length;
    return w;
}

// Runs the script in a KWin with `workspace`.
function kwin(workspace) {
    const k = { calls: [], answers: true, timer: null, workspace };
    vm.runInNewContext(code, {
        workspace,
        QTimer: function () {
            k.timer = this;
            this.timeout = new Signal();
            this.start = () => { this.running = true; };
            this.stop = () => { this.running = false; };
        },
        callDBus(service, p, i, method, ...args) {
            assert.deepEqual([service, p, i], [":1.42", path, iface]);
            // KWin leaves out what is undefined, and calls back what is a function.
            const answered = args.filter((a) => typeof a === "function");
            const words = args.filter((a) => a !== undefined && typeof a !== "function");
            assert.ok(words.every((a) => typeof a === "string"), "all is text");
            assert.equal(words[0], "7");
            k.calls.push([method, ...words.slice(1)]);
            if (k.answers) answered.forEach((f) => f());
        }
    });
    k.take = () => k.calls.splice(0);
    // What was told of kind `method`, without the number.
    k.told = (method) => k.take().filter((c) => c[0] === method).map((c) => c.slice(2));
    k.beat = () => k.timer.timeout.emit();
    return k;
}

const FRONT = "WindowInFront";
const HIDDEN = "WindowsHidden";
const here = { name: "here" };
const there = { name: "there" };
const plasma6 = (over) => ({
    windowActivated: new Signal(), activeWindow: null, currentDesktop: here, currentActivity: "a",
    windowList() { return [this.activeWindow].filter(Boolean); },
    ...over
});
const plasma5 = (over) => ({ clientActivated: new Signal(), activeClient: null, ...over });

const cases = {
    "Plasma 6 has windows"() {
        const w = win();
        const k = kwin(plasma6({ activeWindow: w }));
        assert.deepEqual(k.take(), [[FRONT, "1", "kate", "org.kde.kate", "Diary", "812", ""]]);
        assert.equal(k.timer.interval, 3000);
        w.caption = "Letter";
        w.captionChanged.emit();
        assert.deepEqual(k.take(), [[FRONT, "2", "kate", "org.kde.kate", "Letter", "812", ""]]);
        // Another window: the first is let go.
        k.workspace.activeWindow = win({ resourceClass: "xterm", desktopFileName: undefined, pid: 0, caption: "x".repeat(5000),
            toString() { return "KWin::X11Window(0x5581)"; } });
        k.workspace.windowActivated.emit();
        assert.deepEqual(k.told(FRONT), [["xterm", "", "x".repeat(2048), "0", "x11"]]);
        assert.equal(w.connected(), 0);
        assert.equal(k.workspace.activeWindow.connected(), 3);
        k.workspace.activeWindow = null;
        k.workspace.windowActivated.emit();
        assert.deepEqual(k.told(FRONT), [["", "", "", "", ""]]);
    },

    "Plasma 5 has clients, and an X11 window's number"() {
        const w = win({ windowId: 4194311 });
        const k = kwin(plasma5({ activeClient: w }));
        assert.deepEqual(k.told(FRONT), [["kate", "org.kde.kate", "Diary", "812", "4194311"]]);
        // Plasma 5.24 has a number for every window: 0 for a Wayland one.
        k.workspace.activeClient = win({ windowId: 0 });
        k.workspace.clientActivated.emit();
        k.beat();
        assert.deepEqual(k.take().map((c) => [c[0], c[6]]), [[FRONT, ""], [FRONT, ""]]);
    },

    "a title cannot pass for an X11 window"() {
        const w = win({ toString() { return 'KWin::XdgToplevelWindow(0x5581, "KWin::X11Window")'; } });
        assert.equal(kwin(plasma6({ activeWindow: w })).told(FRONT)[0][4], "");
    },

    "it goes quiet when nobody answers"() {
        const w = win();
        const k = kwin(plasma6({ activeWindow: w }));
        for (let i = 0; i < 10; i++) k.beat();
        assert.equal(k.told(FRONT).length, 11);
        assert.ok(k.timer.running);
        k.answers = false;
        for (let i = 0; i < 4; i++) k.beat();
        assert.equal(k.take().length, 3);
        assert.ok(!k.timer.running);
        assert.equal(w.connected() + k.workspace.windowActivated.slots.length, 0);
    },

    "a KWin that can't hide windows is asked for none"() {
        for (const w of [plasma6({ activeWindow: win() }), plasma5({ activeClient: win() })]) {
            const k = kwin(w);
            k.beat();
            assert.deepEqual(k.told(HIDDEN), []);
        }
    },

    "the windows kept out of captures"() {
        const open = win({ excludeFromCapture: false, desktops: [here] });
        const player = (over) => win({ excludeFromCapture: true, resourceClass: "pl\tay\ner", desktopFileName: "", pid: 9, desktops: [here], ...over });
        let all = [open];
        const k = kwin(plasma6({ activeWindow: open, windowList: () => all }));
        assert.deepEqual(k.told(HIDDEN), [[""]], "there are none, and it says so");
        all = [open, player(), player({ onAllDesktops: true, desktops: [], activities: ["a", "b"], pid: 10 })];
        // Only with the next beat, however much the title changes.
        open.captionChanged.emit();
        assert.deepEqual(k.told(HIDDEN), []);
        k.beat();
        const calls = k.take();
        assert.deepEqual(calls.map((c) => c[0]), [FRONT, HIDDEN]);
        assert.ok(Number(calls[0][1]) < Number(calls[1][1]), "numbered on");
        assert.equal(calls[1][2], "pl ay er\t\t9\t\t800\t600\npl ay er\t\t10\t\t800\t600");
        // What can't be seen now, and the desktop's own parts.
        all = [{ minimized: true }, { hidden: true }, { specialWindow: true }, { deleted: true },
            { desktops: [there] }, { activities: ["b"] }].map(player);
        k.beat();
        assert.deepEqual(k.told(HIDDEN), [[""]]);
        all = Array.from({ length: 100 }, () => player());
        k.beat();
        assert.equal(k.told(HIDDEN)[0][0].split("\n").length, 64);
    },

    "each screen may have a desktop of its own"() {
        const left = {}, right = {};
        const hidden = (output) => win({ excludeFromCapture: true, desktops: [there], output });
        const k = kwin(plasma6({
            currentDesktopForScreen: (s) => (s === right ? there : here),
            windowList: () => [hidden(left), hidden(right)]
        }));
        assert.equal(k.told(HIDDEN)[0][0].split("\n").length, 1);
    }
};

for (const [name, run] of Object.entries(cases)) {
    try {
        run();
    } catch (e) {
        console.error(name);
        throw e;
    }
}
console.log(`${Object.keys(cases).length} cases`);
