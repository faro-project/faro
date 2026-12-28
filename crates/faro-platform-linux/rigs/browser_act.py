"""What a member does to a browser, over the accessibility bus, for atspi.sh.

usage: browser_act.py serve PORT           web pages: each one's title is its host
       browser_act.py tab HOST             choose the tab whose page is HOST's
       browser_act.py type TEXT            click in the address field and write there,
                                           if it takes that
       browser_act.py leave                put the focus in the page
       browser_act.py field                print what the address field holds, and
                                           whether it has the focus
       browser_act.py keys NAME|TEXT...    press keys on the X display: new-tab,
                                           next-tab, address (into its field), or
                                           the letters of a text
       browser_act.py click X Y            click there on the X display
The field is that of the browser's active window, where one says it is.
Exits 3 if there is no such tab or field."""
import ctypes
import http.server
import sys
import time

PAGE_TAB, PAGE, ENTRY = 37, 95, 79
ACTIVE, FOCUSED, SHOWING = 1, 12, 25


class Page(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        host = self.headers.get("Host", "").split(":")[0]
        # A field in the page that says it is the address field.
        body = (
            f"<!DOCTYPE html><title>{host}</title><h1>{host}</h1>"
            "<input id='urlbar-input' class='OmniboxViewViews' value='trap.example'>"
        ).encode()
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


def nodes(node, depth=0):
    """The browser's own nodes, and its pages without what is in them."""
    if node is None or depth > 30:
        return
    yield node
    if node.getRole() == PAGE:
        return
    for i in range(min(node.childCount, 200)):
        try:
            yield from nodes(node.getChildAtIndex(i), depth + 1)
        except Exception:  # it went away
            pass


def has(node, state):
    try:
        return state in node.getState().getStates()
    except Exception:  # it went away
        return False


def find(wanted):
    """The first that is wanted, in the window in front if there is one."""
    import pyatspi

    windows = []
    for app in pyatspi.Registry.getDesktop(0):
        name = (app.name or "").lower() if app else ""
        if any(n in name for n in ("chrom", "firefox", "epiphany", "web")):
            windows += [app.getChildAtIndex(i) for i in range(app.childCount)]
    windows = [w for w in windows if w]
    for window in [w for w in windows if has(w, ACTIVE)] or windows:
        for node in nodes(window):
            try:
                if wanted(node):
                    return node
            except Exception:
                pass
    return None


def is_address_field(node):
    if node.getRole() != ENTRY or not has(node, SHOWING):
        return False
    said = dict(a.split(":", 1) for a in node.getAttributes())
    return said.get("id") == "urlbar-input" or said.get("class") == "OmniboxViewViews"


def wait_for(wanted):
    until = time.time() + 5
    while time.time() < until:
        node = find(wanted)
        if node:
            return node
        time.sleep(0.2)
    print("browser_act: there is no such thing")
    sys.exit(3)


class Input:
    """A person's keyboard and mouse, by X's test extension. Only programs on
    X get what it does (on Wayland: those on Xwayland)."""

    def __init__(self):
        self.x = ctypes.CDLL("libX11.so.6")
        self.test = ctypes.CDLL("libXtst.so.6")
        self.x.XOpenDisplay.restype = ctypes.c_void_p
        display = self.x.XOpenDisplay(None)
        if not display:
            print("browser_act: there is no X display")
            sys.exit(3)
        self.display = ctypes.c_void_p(display)

    def send(self, event, *args):
        event(self.display, *args, ctypes.c_ulong(0))
        self.x.XSync(self.display, 0)
        time.sleep(0.02)

    def press(self, *symbols):
        code = lambda s: self.x.XKeysymToKeycode(self.display, ctypes.c_ulong(s)) & 0xFF
        codes = [code(s) for s in symbols]
        for c in codes:
            self.send(self.test.XTestFakeKeyEvent, c, 1)
        for c in reversed(codes):
            self.send(self.test.XTestFakeKeyEvent, c, 0)

    def click(self, x, y):
        self.send(self.test.XTestFakeMotionEvent, -1, x, y)
        for down in (1, 0):
            self.send(self.test.XTestFakeButtonEvent, 1, down)


def main():
    what, *rest = sys.argv[1:]
    if what == "serve":
        http.server.ThreadingHTTPServer(("127.0.0.1", int(rest[0])), Page).serve_forever()
    elif what == "tab":
        tab = wait_for(lambda n: n.getRole() == PAGE_TAB and rest[0] in (n.name or ""))
        action = tab.queryAction()
        names = [action.getName(i).lower() for i in range(action.nActions)]
        usual = [i for i, n in enumerate(names) if n in ("click", "switch", "press", "select")]
        print("browser_act: tab", action.doAction(usual[0] if usual else 0))
    elif what == "type":
        field = wait_for(is_address_field)
        took = field.queryComponent().grabFocus()
        time.sleep(0.3)
        try:
            how = "written", field.queryEditableText().setTextContents(rest[0])
        except NotImplementedError:
            # Chromium's takes keys alone: tests/atspi_chromium.rs types.
            how = "nothing written",
        print("browser_act: focus", took, *how)
    elif what == "leave":
        page = wait_for(lambda n: n.getRole() == PAGE)
        print("browser_act: focus", page.queryComponent().grabFocus())
    elif what == "field":
        field = wait_for(is_address_field)
        text = field.queryText().getText(0, -1)
        focus = has(field, FOCUSED)
        print("browser_act: the field holds", repr(text), "with" if focus else "without", "the focus")
    elif what == "keys":
        control = 0xFFE3
        keys = Input()
        for word in rest:
            if word == "new-tab":
                keys.press(control, ord("t"))
                time.sleep(2)
            elif word == "next-tab":
                keys.press(control, 0xFF09)
                time.sleep(0.8)
            elif word == "address":
                keys.press(control, ord("l"))
                time.sleep(0.3)
            else:
                for letter in word:
                    keys.press(ord(letter))
    elif what == "click":
        Input().click(int(rest[0]), int(rest[1]))


main()
