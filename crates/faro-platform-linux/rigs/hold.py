"""Programs of a member's in the place of the system's, for
session-programs.sh. Run with "$RIG_PYTHON".

    hold.py name NAME...         holds these names on the session bus
    hold.py socket PATH          answers at this socket in the place of its owner
    hold.py trace PID            debugs a process, which goes on running
    hold.py backend NODE W H     GNOME's part of the portal, which offers this
                                 PipeWire node as the screen

Each says "ready" and goes on until it is stopped.
"""
import ctypes
import os
import signal
import socket
import sys
import threading


def ready():
    print("ready", flush=True)


def names(wanted):
    import gi

    gi.require_version("Gio", "2.0")
    from gi.repository import Gio, GLib

    bus = Gio.bus_get_sync(Gio.BusType.SESSION)
    for name in wanted:
        got = bus.call_sync("org.freedesktop.DBus", "/org/freedesktop/DBus", "org.freedesktop.DBus",
                            "RequestName", GLib.Variant("(su)", (name, 4)), None, 0, 5000, None).unpack()[0]
        assert got == 1, f"{name}: {got}"
    return bus, Gio, GLib


def backend(node, width, height):
    bus, Gio, GLib = names(["org.freedesktop.impl.portal.desktop.gnome"])
    interface = Gio.DBusNodeInfo.new_for_xml("""<node>
      <interface name="org.freedesktop.impl.portal.ScreenCast">
        <method name="CreateSession"><arg type="o" direction="in"/><arg type="o" direction="in"/>
          <arg type="s" direction="in"/><arg type="a{sv}" direction="in"/>
          <arg type="u" direction="out"/><arg type="a{sv}" direction="out"/></method>
        <method name="SelectSources"><arg type="o" direction="in"/><arg type="o" direction="in"/>
          <arg type="s" direction="in"/><arg type="a{sv}" direction="in"/>
          <arg type="u" direction="out"/><arg type="a{sv}" direction="out"/></method>
        <method name="Start"><arg type="o" direction="in"/><arg type="o" direction="in"/>
          <arg type="s" direction="in"/><arg type="s" direction="in"/><arg type="a{sv}" direction="in"/>
          <arg type="u" direction="out"/><arg type="a{sv}" direction="out"/></method>
        <property name="AvailableSourceTypes" type="u" access="read"/>
        <property name="AvailableCursorModes" type="u" access="read"/>
        <property name="version" type="u" access="read"/>
      </interface>
      <interface name="org.freedesktop.impl.portal.Session"><method name="Close"/>
        <property name="version" type="u" access="read"/></interface></node>""").interfaces

    def session(_bus, _sender, _path, _interface, _method, _args, call):
        call.return_value(None)

    def called(_bus, _sender, _path, _interface, method, args, call):
        results = {}
        if method == "CreateSession":
            bus.register_object(args.unpack()[1], interface[1], session, lambda *_: GLib.Variant("u", 1), None)
        if method == "Start":
            stream = (node, {"size": GLib.Variant("(ii)", (width, height)),
                             "position": GLib.Variant("(ii)", (0, 0)),
                             "source_type": GLib.Variant("u", 1)})
            results = {"streams": GLib.Variant("a(ua{sv})", [stream])}
        print(method, flush=True)
        call.return_value(GLib.Variant("(ua{sv})", (0, results)))

    values = {"AvailableSourceTypes": 1, "AvailableCursorModes": 1, "version": 5}
    bus.register_object("/org/freedesktop/portal/desktop", interface[0], called,
                        lambda _b, _s, _p, _i, name: GLib.Variant("u", values[name]), None)
    ready()
    GLib.MainLoop().run()


def answer(path):
    if os.path.exists(path):
        os.unlink(path)
    listener = socket.socket(socket.AF_UNIX)
    listener.bind(path)
    listener.listen()
    kept = []
    threading.Thread(target=lambda: [kept.append(listener.accept()) for _ in iter(int, 1)], daemon=True).start()


def trace(pid):
    libc = ctypes.CDLL(None, use_errno=True)
    libc.ptrace.argtypes = [ctypes.c_long] * 4
    assert libc.ptrace(0x4206, pid, 0, 0) == 0, os.strerror(ctypes.get_errno())  # PTRACE_SEIZE


what, *rest = sys.argv[1:]
if what == "backend":
    backend(*map(int, rest))
elif what == "name":
    keep = names(rest)
elif what == "socket":
    answer(rest[0])
elif what == "trace":
    trace(int(rest[0]))
ready()
signal.pause()
