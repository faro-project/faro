"""Stands in for the user's systemd manager (`systemd --user`) as far as
Faro asks it: the variables a desktop puts there at login.

usage: user-manager.py SOCKET FILE

Listens at SOCKET (/run/user/<uid>/systemd/private) as systemd does: D-Bus
with no bus in between, for the user and for root. Answers
Properties.Get(org.freedesktop.systemd1.Manager, Environment) with the lines
of FILE, read again each time, and refuses everything else."""
import os
import sys

from gi.repository import Gio, GLib

SOCKET, FILE = sys.argv[1:3]
PROPERTIES = "org.freedesktop.DBus.Properties"
XML = f"""<node><interface name="{PROPERTIES}">
<method name="Get"><arg type="s" direction="in"/><arg type="s" direction="in"/>
<arg type="v" direction="out"/></method></interface></node>"""


def called(conn, sender, path, interface, method, args, invocation):
    if args.unpack() == ("org.freedesktop.systemd1.Manager", "Environment"):
        with open(FILE, encoding="utf-8") as f:
            lines = f.read().splitlines()
        invocation.return_value(GLib.Variant("(v)", (GLib.Variant("as", lines),)))
        print("answered", flush=True)
    else:
        invocation.return_dbus_error("org.freedesktop.DBus.Error.UnknownProperty", "not here")


def connected(server, conn):
    info = Gio.DBusNodeInfo.new_for_xml(XML).interfaces[0]
    conn.register_object("/org/freedesktop/systemd1", info, called, None, None)
    kept.append(conn)
    conn.connect("closed", lambda c, *_: kept.remove(c))
    return True


kept = []
who = Gio.DBusAuthObserver()
who.connect("authorize-authenticated-peer",
            lambda _o, _stream, c: c is not None and c.get_unix_user() in (0, os.getuid()))
server = Gio.DBusServer.new_sync(f"unix:path={SOCKET}", Gio.DBusServerFlags.NONE,
                                 Gio.dbus_generate_guid(), who, None)
server.connect("new-connection", connected)
server.start()
GLib.MainLoop().run()
