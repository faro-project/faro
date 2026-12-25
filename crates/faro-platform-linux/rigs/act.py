"""Answers GNOME's Share Screen dialog over the accessibility bus.

usage: act.py share|cancel|none|one|all [SECONDS to wait for it, 15]
  share   what is chosen already, or else every monitor
  one     the first monitor alone;  all   every monitor
  none    press nothing: say whether a dialog shows (exit 4) or not (0)
Exits 3 if no dialog came, 5 if it has no such button."""
import sys
import time

from dump import apps, walk


def dialog():
    for a in apps():
        if a.name != "xdg-desktop-portal-gnome":
            continue
        for i in range(a.childCount):
            window = a.getChildAtIndex(i)
            if window and window.name == "Share Screen":
                return window
    return None


def click(node):
    action = node.queryAction()
    names = [action.getName(i) for i in range(action.nActions)]
    usual = [i for i, n in enumerate(names) if n in ("click", "activate", "press", "toggle")]
    action.doAction(usual[0] if usual else 0)


def main():
    what = sys.argv[1]
    until = time.time() + (float(sys.argv[2]) if len(sys.argv) > 2 else 15)
    window = dialog()
    while window is None and time.time() < until:
        time.sleep(0.3)
        window = dialog()
    if window is None:
        print("no dialog")
        return 0 if what == "none" else 3
    print("dialog showing")
    if what == "none":
        return 4
    nodes = walk(window)
    monitors = [(n, "checked" in states) for _, role, _, states, n in nodes if role == "toggle button"]
    ready = any(role == "push button" and name == "Share" and "sensitive" in states
                for _, role, name, states, _ in nodes)
    if what in ("one", "all") or (what == "share" and not ready):
        for i, (node, chosen) in enumerate(monitors):
            if chosen != (what != "one" or i == 0):
                click(node)
        print("monitors offered:", len(monitors))
        time.sleep(0.5)
        nodes = walk(window)
    button = "Cancel" if what == "cancel" else "Share"
    for _, role, name, _, node in nodes:
        if role == "push button" and name == button:
            print("press", button)
            click(node)
            return 0
    print("no button", button)
    return 5


if __name__ == "__main__":
    sys.exit(main())
