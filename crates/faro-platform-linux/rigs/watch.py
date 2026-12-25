"""Asks Faro's GNOME Shell extension for the app in front, as any program
of the user's could: it must be refused. usage: watch.py SECONDS"""
import sys

from gi.repository import Gio, GLib

NAME, PATH, INTERFACE = "org.faro-project.Shell", "/org/faro_project/Shell", "org.faro_project.Shell1"
bus = Gio.bus_get_sync(Gio.BusType.SESSION, None)
bus.signal_subscribe(None, INTERFACE, "FocusChanged", PATH, None, Gio.DBusSignalFlags.NONE,
                     lambda _c, _sender, _p, _i, _n, args: print("told:", args.unpack(), flush=True))
try:
    answer = bus.call_sync(NAME, PATH, INTERFACE, "Watch", None, None, Gio.DBusCallFlags.NONE, 2000, None)
    print("Watch:", answer.unpack(), flush=True)
except GLib.Error as e:
    print("Watch failed:", e.message, flush=True)
loop = GLib.MainLoop()
GLib.timeout_add_seconds(int(sys.argv[1]), loop.quit)
loop.run()
