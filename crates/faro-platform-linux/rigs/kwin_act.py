"""Does to KWin what a person or another program would, over Wayland:

    kwin_act.py key                 presses and lets go of a Shift key
    kwin_act.py off|on [NAME...]    switches screens off or on (all, or by
                                    their names, such as WL-1)
    kwin_act.py screens             prints each screen: its name, whether it
                                    can be switched off, and its mode
    kwin_act.py video SECONDS       shows a window that keeps the screen on,
                                    as a video player's does

`key` needs a KWin that takes input from programs:
KWIN_ENV=KWIN_WAYLAND_NO_PERMISSION_CHECKS=1 for rig.sh.

It speaks the protocol by hand: numbers are the requests' and events' places
in their interface's list.
"""
import os
import socket
import struct
import sys
import time


class Wayland:
    def __init__(self):
        path = os.path.join(os.environ["XDG_RUNTIME_DIR"], os.environ["WAYLAND_DISPLAY"])
        self.s = socket.socket(socket.AF_UNIX)
        self.s.connect(path)
        self.last, self.data, self.heard = 1, b"", {}
        self.registry = self.new()
        self.offers = []
        self.on(self.registry, 0, self.offered)
        self.send(1, 1, self.registry)
        self.sync()

    def new(self):
        self.last += 1
        return self.last

    def on(self, thing, event, f):
        self.heard[thing, event] = f

    def offered(self, body):
        name, n = struct.unpack_from("=II", body)
        text = body[8:8 + n - 1].decode()
        self.offers.append((name, text, struct.unpack_from("=I", body, 8 + (n + 3) // 4 * 4)[0]))

    def send(self, thing, request, *args, fd=None):
        body = b""
        for a in args:
            if isinstance(a, str):
                raw = a.encode() + b"\0"
                body += struct.pack("=I", len(raw)) + raw + b"\0" * (-len(raw) % 4)
            else:
                body += struct.pack("=I", a & 0xFFFFFFFF)
        message = struct.pack("=II", thing, (8 + len(body)) << 16 | request) + body
        if fd is None:
            self.s.sendall(message)
        else:
            socket.send_fds(self.s, [message], [fd])

    def bind(self, interface, version):
        """One object for each time `interface` is offered."""
        made = []
        for name, text, has in self.offers:
            if text == interface:
                made.append(self.new())
                self.send(self.registry, 0, name, text, min(version, has), made[-1])
        return made or sys.exit(f"KWin offers no {interface}")

    def read(self, limit=None):
        self.s.settimeout(limit)
        try:
            more = self.s.recv(65536)
        except TimeoutError:
            return
        if not more:
            sys.exit("KWin closed the connection")
        self.data += more
        while len(self.data) >= 8:
            thing, size = struct.unpack_from("=II", self.data)
            if len(self.data) < size >> 16:
                break
            body, self.data = self.data[8:size >> 16], self.data[size >> 16:]
            if (thing, size & 0xFFFF) == (1, 0):
                sys.exit(f"KWin objects: {body!r}")
            self.heard.get((thing, size & 0xFFFF), lambda _: None)(body)

    def sync(self):
        done, callback = [], self.new()
        self.on(callback, 0, done.append)
        self.send(1, 0, callback)
        while not done:
            self.read()


def number(body):
    return struct.unpack_from("=I", body)[0]


def screens(w):
    manager, = w.bind("org_kde_kwin_dpms_manager", 1)
    all = []
    for output in w.bind("wl_output", 4):
        s = {"dpms": w.new()}
        w.on(output, 4, lambda b, s=s: s.update(name=b[4:4 + number(b) - 1].decode()))
        w.on(s["dpms"], 0, lambda b, s=s: s.update(supported=number(b)))
        w.on(s["dpms"], 1, lambda b, s=s: s.update(mode=number(b)))
        w.send(manager, 0, s["dpms"], output)
        all.append(s)
    w.sync()
    return all


def video(w, seconds):
    compositor, = w.bind("wl_compositor", 1)
    shm, = w.bind("wl_shm", 1)
    shell, = w.bind("xdg_wm_base", 1)
    inhibit, = w.bind("zwp_idle_inhibit_manager_v1", 1)
    surface, xdg, toplevel, pool, buffer = (w.new() for _ in range(5))
    w.on(shell, 0, lambda b: w.send(shell, 3, number(b)))
    w.send(compositor, 0, surface)
    w.send(shell, 2, xdg, surface)
    w.send(xdg, 1, toplevel)
    width, height = 320, 200
    fd = os.memfd_create("picture")
    os.truncate(fd, width * height * 4)
    w.send(shm, 0, pool, width * height * 4, fd=fd)
    w.send(pool, 0, buffer, 0, width, height, width * 4, 1)

    def draw(body):
        w.send(xdg, 4, number(body))
        w.send(surface, 1, buffer, 0, 0)
        w.send(surface, 6)

    w.on(xdg, 0, draw)
    w.send(inhibit, 1, w.new(), surface)
    w.send(surface, 6)
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        w.read(0.2)


def main(what="", *args):
    w = Wayland()
    if what == "key":
        keys, = w.bind("org_kde_kwin_fake_input", 4)
        w.send(keys, 0, "faro", "test")
        for down in 1, 0:
            w.send(keys, 10, 42, down)
        w.sync()
    elif what in ("on", "off"):
        for s in screens(w):
            if not args or s.get("name") in args:
                w.send(s["dpms"], 0, 3 if what == "off" else 0)
        w.sync()
    elif what == "screens":
        for s in screens(w):
            print(s.get("name"), f"supported={s.get('supported')}", f"mode={s.get('mode')}")
    elif what == "video":
        video(w, float(args[0]))
    else:
        sys.exit(__doc__)


main(*sys.argv[1:])
