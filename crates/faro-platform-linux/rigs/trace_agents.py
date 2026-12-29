"""Traces every agent from its first moment on, as root, until it is stopped.

usage: trace_agents.py PROGRAM

Seizes each process that runs PROGRAM with `run` as its first argument: it
goes on, but the kernel names this one as its tracer (`TracerPid`)."""
import ctypes
import os
import signal
import sys
import time

SEIZE, CONT, WALL = 0x4206, 7, 0x40000000
libc = ctypes.CDLL(None, use_errno=True)
libc.ptrace.argtypes = [ctypes.c_long, ctypes.c_long, ctypes.c_void_p, ctypes.c_void_p]
program, held = sys.argv[1], set()
signal.signal(signal.SIGTERM, lambda *_: os._exit(0))
while True:
    for name in filter(str.isdigit, os.listdir("/proc")):
        try:
            if int(name) in held or os.readlink(f"/proc/{name}/exe") != program:
                continue
            with open(f"/proc/{name}/cmdline", "rb") as f:
                if f.read().split(b"\0")[1:2] != [b"run"]:
                    continue
        except OSError:
            continue
        if libc.ptrace(SEIZE, int(name), None, None) == 0:
            held.add(int(name))
            print("tracing", name, flush=True)
    # A signal for a traced process stops it until its tracer passes it on.
    try:
        while (found := os.waitpid(-1, os.WNOHANG | WALL))[0]:
            pid, status = found
            if os.WIFSTOPPED(status):
                event = status >> 16
                libc.ptrace(CONT, pid, None, 0 if event else os.WSTOPSIG(status))
            else:
                held.discard(pid)
    except ChildProcessError:
        pass
    time.sleep(0.0005)
