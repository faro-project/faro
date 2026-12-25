"""Prints what is in the portal's windows, over the accessibility bus, and
the names of the other programs on it. usage: dump.py [SECONDS to wait]"""
import sys
import time

import pyatspi

STATES = ((pyatspi.STATE_SHOWING, "showing"), (pyatspi.STATE_SENSITIVE, "sensitive"),
          (pyatspi.STATE_CHECKED, "checked"), (pyatspi.STATE_FOCUSED, "focused"))


def walk(node, depth=0, out=None):
    """Everything below `node`: (depth, role, name, states, the node)."""
    out = [] if out is None else out
    if len(out) > 400:
        return out
    try:
        states = node.getState().getStates()
        out.append((depth, node.getRoleName(), node.name,
                    [name for state, name in STATES if state in states], node))
        for i in range(node.childCount):
            walk(node.getChildAtIndex(i), depth + 1, out)
    except Exception as e:  # the program closed the window meanwhile
        out.append((depth, "error", str(e), [], None))
    return out


def apps():
    desktop = pyatspi.Registry.getDesktop(0)
    found = [desktop.getChildAtIndex(i) for i in range(desktop.childCount)]
    return [a for a in found if a is not None]


if __name__ == "__main__":
    until = time.time() + (float(sys.argv[1]) if len(sys.argv) > 1 else 10)
    while time.time() < until and not any("portal" in a.name and a.childCount for a in apps()):
        time.sleep(0.5)
    for a in apps():
        print("APP", repr(a.name), a.childCount)
        if "portal" in a.name:
            for depth, role, name, states, _ in walk(a):
                print("  " * depth + f"{role} {name!r} {states}")
