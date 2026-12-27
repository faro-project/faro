"""What a member does to a browser, over the accessibility bus, for atspi.sh.

usage: browser_act.py serve PORT           web pages: each one's title is its host
       browser_act.py tab HOST             choose the tab whose page is HOST's
       browser_act.py type TEXT            click in the address field and write there,
                                           if it takes that
       browser_act.py leave                put the focus in the page
Exits 3 if there is no such tab or field."""
import http.server
import sys
import time

PAGE_TAB, PAGE, ENTRY = 37, 95, 79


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


def find(wanted):
    import pyatspi

    for app in pyatspi.Registry.getDesktop(0):
        name = (app.name or "").lower() if app else ""
        if any(n in name for n in ("chrom", "firefox", "epiphany", "web")):
            for node in nodes(app):
                try:
                    if wanted(node):
                        return node
                except Exception:
                    pass
    return None


def is_address_field(node):
    if node.getRole() != ENTRY:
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


main()
