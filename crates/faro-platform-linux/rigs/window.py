#!/usr/bin/env python3
"""An app's window, for app-names.sh: an ordinary GTK program that a Python
runs, as many are.

  window.py GTK [APP_ID]     GTK is 3 or 4
"""
import sys

import gi

gi.require_version("Gtk", sys.argv[1] + ".0")
from gi.repository import Gtk  # noqa: E402


def show(window):
    window.set_default_size(400, 300)
    window.show_all() if sys.argv[1] == "3" else window.present()


if len(sys.argv) > 2:
    app = Gtk.Application(application_id=sys.argv[2])
    app.connect("activate", lambda a: show(Gtk.ApplicationWindow(application=a, title="A page")))
    app.run([])
else:
    show(Gtk.Window(title="A page"))
    Gtk.main()
