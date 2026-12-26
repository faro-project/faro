# Faro: Linux client

**Status:** Design, v0.2 (2026-12-12). Parts of it are built (§19 "Status"): since 2026-12-22 an X11 session is captured, tested against Xvfb, and KDE's Wayland session through KWin, run on a headless KWin 5.27. Nothing in it has run on a Linux desktop (epic #383). The maintainer set the targets on 2026-12-09 and signed off this document's proposals, P1 to P14, on 2026-12-12 (§21). Each statement below is **decided** or **to be confirmed** (a spike on a real desktop, §18); the questions in §21 "Open" are still open. Facts about GNOME, KDE, wlroots and the portals that could not be checked against their own documentation are spikes, not statements.
**Replaces:** the Linux rows of [ARCHITECTURE.md §3.3](ARCHITECTURE.md#33-per-platform-details), and its "Linux doesn't self-update" (§3.8), now that the proposals in §21 are signed off (those pages are changed when the code lands).
**Depends on:** the desktop service and agent (ARCHITECTURE.md §3.1 to §3.7), enrollment and member approval (§3.8, §7), the hash chain and heartbeats ([PROTOCOL.md](PROTOCOL.md)), urgency flags and tamper-class alerts (§5.4), the signed update channel ([KEY-CEREMONY.md](KEY-CEREMONY.md)), and website blocking ([BLOCKING.md §10a](BLOCKING.md#10a-on-linux)).
**What existed when this was written:** logind session parsing in the service (`crates/faro-service/src/source/sessions.rs`), `SO_PEERCRED` in `faro-ipc`, the `WaylandTokenLost` tamper signal with no producer, `Platform::Linux` in `faro-proto` and the web app, and an agent that refused to run on Linux. §19 "Status" says what has been built since, in `crates/faro-platform-linux` and `installers/linux`.

---

## 1. Summary

Faro on Linux does what it does on a Mac or a Windows PC: a privileged service and a per-session agent capture the screen at random times, classify frames on the computer, keep only blurred thumbnails of flagged frames, send reports and tamper signals to the member's instance, filter DNS for website blocking, and update themselves from the instance's mirror.

Linux is harder than the other two in one way that shapes everything: **there is no single Linux desktop**. Capture, the window in front, idle and lock state, and drawing over another window each work differently on X11, on GNOME's Wayland session, on KDE's Wayland session and on wlroots compositors such as sway. So the agent has one backend per desktop behind the existing `faro-platform` traits, and the service and its packages are shared.

Three choices carry most of the design (all **decided**, §21):

1. **The service starts every agent itself** and accepts a connection only from a process it started (§5). Linux has no code signing like Developer ID or Authenticode, so "the connecting program is ours" becomes "the connecting process is the one the service started, from its own root-owned file, with an environment the service chose, and nobody is debugging it".
2. **Capture uses what each desktop offers to an ordinary program, with consent where the desktop asks for it** (§6): X11 directly, GNOME through the screen-cast portal with a restore token so the member consents once, KDE through KWin's screenshot interface for programs its desktop file names, wlroots through its capture protocol.
3. **Updates come through Faro's own signed path** (`faro-update`, the instance's mirror), not through an apt, dnf or pacman repository (§12), so the instance's channel, the version floor and the "held back" check work as on the other computers.

The honest limit, stated again in §16: on Linux the user's own session runs the programs Faro's agent depends on (the session bus, PipeWire, the portal, and on X11 the whole display). A technical member can interfere with them without root. Faro checks what it can and says what it can't.

---

## 2. What the client can and cannot do on each desktop

The targets are **decided**: Ubuntu 22.04 and later, the Fedora releases the Fedora project still supports (2026-12-12; it was "Fedora 39 and later"), and Arch Linux; GNOME and KDE on Wayland first, plus X11; wlroots compositors later (designed for here, scheduled last, §19). Every row below that isn't plain X11 depends on a spike.

| | X11 (any desktop) | GNOME, Wayland | KDE Plasma, Wayland | wlroots (sway first), later |
|---|---|---|---|---|
| **Capture** | Yes, no consent: `xcb` `GetImage` with MIT-SHM | Yes, after the member consents once in the portal dialog; restore token after that (L1, L4) | Yes, no dialog, through KWin's `ScreenShot2` for programs named in an installed desktop file (L3); the portal as the fallback (L2) | Yes, no consent: `ext-image-copy-capture-v1` or `wlr-screencopy` (L17) |
| **A "screen is shared" indicator while Faro runs** | No | Yes, while the stream is open (L1) | No with `ScreenShot2`; yes with the portal | No |
| **App in front and its window title** | Yes: `_NET_ACTIVE_WINDOW`, `WM_CLASS`, `_NET_WM_NAME` | Only through Faro's GNOME Shell extension (§7.1, L6) | Yes, through a KWin script loaded over D-Bus (L7) | Yes: `wlr-foreign-toplevel-management` |
| **Browser address** | Through AT-SPI, where the browser exposes it (L9) | The same | The same | The same |
| **Idle time** | XScreenSaver extension | Mutter's `IdleMonitor` (L8) | KWin's `ext-idle-notify-v1`, else its own `org_kde_kwin_idle` (§7.3, L8) | `ext-idle-notify-v1` |
| **Locked** | The desktop's screen saver, or logind's `LockedHint` that no screen saver contradicts (§7.3) | GNOME Shell's lock screen is up, whatever logind says | logind `LockedHint`, when KWin confirms it | Not reliably: swaylock doesn't set it (L17) |
| **Display off** | DPMS extension | Mutter's `PowerSaveMode` | KWin's `org_kde_kwin_dpms`, for each screen (§7.3, L8) | `wlr-output-power-management` |
| **Block screen over the browser** | Yes: an override-redirect window | Only through the GNOME Shell extension (L6) | Yes: a layer-shell surface (L7) | Yes: a layer-shell surface, whole screen at first |
| **Go back** | XTest sends Alt+Left | AT-SPI presses the browser's Back button (L9) | The same | The same |
| **Tray or status icon** | StatusNotifierItem, where the panel shows one | The extension's top-bar indicator (§10.2) | StatusNotifierItem | StatusNotifierItem, where the bar shows one (waybar does) |
| **Enrollment approval** | polkit | polkit (GNOME Shell is the agent) | polkit (KDE's polkit agent) | polkit, only if a polkit agent runs (L10) |
| **A window kept out of captures** | No such mechanism | None known | To be confirmed (L18) | None known |
| **What the user can fake without root** | Everything the agent reads: any X client can read, draw over and set properties on any window | The portal and PipeWire run as the user (§5.4) | KWin is trusted; the session bus and PipeWire run as the user | The compositor runs as the user |

**X11 is shrinking.** KDE has said Plasma 6.8 removes the Plasma X11 session, and GNOME is removing its X11 session too (the exact GNOME release is to be confirmed). X11 still matters for Ubuntu 22.04 and 24.04, machines with drivers that fall back to Xorg, and other desktops (Xfce, Cinnamon, MATE), which the X11 backend covers without anything desktop-specific.

**An unknown desktop** (another Wayland compositor, a portal without screen cast) gets an agent that can't capture. That is reported (§8.3), never silent.

---

## 3. Goals and non-goals

### Goals

1. **The same monitoring as on a Mac or a Windows PC,** on the decided distributions and desktops: the same schedule, classifier, thumbnails, reports, tamper signals and website blocking.
2. **Tamper-evident, not tamper-proof, as everywhere.** The member who has root can remove Faro. Allies find out. A member without root can't stop it quietly.
3. **Every graphical session of every account is monitored** (ARCHITECTURE.md §3.1).
4. **One build for every instance,** installed from the project's packages and updated from the instance's mirror with the project's signatures.
5. **Nothing that can't be tested is claimed.** The phases (§19) put everything that needs a real desktop behind a spike.

### Non-goals (decided)

- Features no platform has yet: a pause control, member settings screens, false-positive marking, a browser extension, hardware-held device keys (TPM2).
- Windows on ARM (not a Linux question, listed in the decision).
- Distributions other than Ubuntu, Fedora and Arch. Debian, Linux Mint, openSUSE and others may work with the same packages; nothing promises it.
- Flatpak or Snap packaging of Faro itself. A sandboxed package can't run a root service (§20).
- ChromeOS's Linux container.

---

## 4. Principles (invariants)

The invariants in [DEVELOPMENT.md](DEVELOPMENT.md#invariants-every-change-must-keep) hold unchanged. Linux adds these (**decided**, they would join that list when the first Linux phase ships):

1. **The service starts the agents.** No agent started by anything else (a systemd user unit, autostart, the user) is accepted (§5.2).
2. **The agent's environment is the service's choice.** The service passes a short list of variables it has checked, never the user's whole environment, so `LD_PRELOAD`, `LD_LIBRARY_PATH`, `GTK_MODULES` and the like never reach the agent (§5.3).
3. **Use the desktop's own consent, never around it.** Faro uses what GNOME, KDE and wlroots offer to an ordinary program, or a mechanism the desktop documents for privileged programs. It doesn't use private compositor interfaces (Mutter's own screen-cast API), doesn't run with GNOME Shell in "unsafe mode", and doesn't read the GPU's framebuffer as its capture path (§20).
4. **What runs as the user is checked, not trusted.** Where the agent talks to a session service it can verify (the D-Bus owner of a name, the peer of a socket), it checks that the other side is the system's own program, run from a root-owned file (§5.4).

---

## 5. Processes and privileges

### 5.1 The service

A systemd **system** unit, `faro-service.service` (**decided** contents):

```
[Unit]
Description=Faro
After=network-online.target systemd-logind.service dbus.service
Wants=network-online.target

[Service]
Type=exec
ExecStart=/usr/lib/faro/faro-service run
Restart=always
RestartSec=10s
StateDirectory=faro
StateDirectoryMode=0700
RuntimeDirectory=faro
RuntimeDirectoryMode=0755
RuntimeDirectoryPreserve=yes

[Install]
WantedBy=multi-user.target
```

- **It runs as root.** It binds port 53 for the DNS filter, writes the nftables rules and the system's DNS settings, starts processes as other users, reads `/proc` of other users' processes, and installs packages. Each of these needs root or a capability that amounts to it, so a narrower user buys little. The hardening it can still take (`ProtectKernelModules`, `ProtectKernelTunables`, `ProtectClock`, `RestrictNamespaces`, `LockPersonality`, `MemoryDenyWriteExecute`) is task T5's to check one by one, since the agents it starts inherit some of them. `ProtectHome` can't be used: the agents it starts need the users' homes.
- **Restarts after 10 s,** like the Windows service. A standard user can't stop, disable or mask a system unit: `systemctl` asks polkit, whose default for `org.freedesktop.systemd1.manage-units` is an administrator's password.
- **The recommendation stands** (ARCHITECTURE.md §3.1): the member uses an account that isn't in `sudo` (Ubuntu) or `wheel` (Fedora, Arch), and an ally keeps the administrator's password. Setup says so.

### 5.2 Starting an agent in each graphical session

**Chosen (decided): the service starts the agents itself,** as the Windows service does (`crates/faro-service/src/source/win_agents.rs`). A new `source/linux_agents.rs` does the same on Linux:

1. It lists sessions from logind over D-Bus (`org.freedesktop.login1`), not from `/run/systemd/sessions/`, whose files say "This is private data. Do not parse." The code that exists parses them and groups them by uid; it moves to D-Bus and keeps its rules (graphical, class `user`, not closing). It follows `SessionNew`, `SessionRemoved` and each session's `PropertiesChanged`, and takes those signals off the connection at once: a member can cause any number of them. A read that fails makes the list "not known", never shorter, because a session missing from it has its agent stopped. A list that stays unknown for five minutes, so that a new login would go unseen, is reported (§8.1).
2. For each graphical session (type `x11` or `wayland`, class `user`, or one in which a display server is found: §9), it reads the session's `Type`, `Desktop`, `Display`, `Remote` and `User` again at every start, and the environment of the user's systemd manager (`WAYLAND_DISPLAY`, `DISPLAY`, `XAUTHORITY`, `XDG_CURRENT_DESKTOP`, `LANG`), where GNOME and KDE put these at login (L5). The member controls that manager and can write anything there, or put a socket in its place that never answers. So the service gives it five seconds and four megabytes, and believes it last (see "The session's own display" below).
3. It forks, drops to the user (`setgroups`, `setresgid`, `setresuid`), sets the environment it made and nothing else (§5.3), and runs `/usr/lib/faro/faro-agent run --session logind:<id>` in `/`, so a missing home stops nothing. It records the agent's pid before it waits for anything, since the agent connects at once. It asks systemd to put the process in its own scope in the user's slice (`StartTransientUnit`, `faro-agent-<session>.scope` in `user-<uid>.slice`), so it outlives a service restart and is counted against the user, and asks again until the kernel says it is there. Whether the portal accepts calls from a process placed like this, and which application it names, is spike L4.
4. It keeps a **pidfd** for each agent, so it sees an exit at once and a pid can't be recycled under it. A killed agent is started again after a short, growing delay, and its absence is what the IPC source reports (§8), as on Windows. When the session's type, desktop or display changes, the agent is replaced (logind's `Display` counts only in an X11 session). The service did that itself, so it isn't reported as a killed agent: up to three times an hour in one session, because a member's program that controls the session could change its display over and over, and each change leaves it without an agent for a moment.
5. When a session ends, it stops that session's agent. An agent the service doesn't hold (it restarted, or was updated) is not adopted: like Windows, it is stopped and replaced, because the service has no pidfd it can trust for it. The service looks before every start for processes of the user in that session's agent scope, whatever they run, and for ones that run the installed file, or the one an update replaced, and name the session.
6. When the service stops, whether it was told to or because its capture side ended, it first stops starting agents, and then tells the ones it has to go.

**The session's own display** (`session_display.rs`). A member who starts an empty `Xvfb` and writes its name into their systemd manager's environment must not have that one monitored in place of the screen. So the service connects to the display's socket, asks the kernel which process listens there (`SO_PEERCRED`), and starts the agent only if:

- it runs a system program: a file that root owns and only root can change. An X server must be `Xorg`; in a remote session also `Xvnc`, `Xtigervnc`, `Xvfb` or `Xephyr`. A compositor may be any system program, since there are many. A member can give a program any name in a mount namespace of their own, and can start it from there or from outside. So the name is believed only if root alone could arrange the mounts: the process's mount namespace belongs to the system's own user namespace, and the mount its file is on is in that namespace. The service must also see the same file under that name, unless an update has replaced the file;
- it belongs to the session: it is in the session's scope or descends from its leader. A Wayland compositor may also be in the user's systemd manager, where GNOME and Plasma put theirs. An X server may also run as root, outside every user's slice, if its parent is an ancestor of the session's leader: SDDM and LightDM are understood to start it that way, beside the session and not in it. That is to be confirmed on a real one.

The name comes from a display server found in the session (§9), else logind's `Display` (X11), else what runs in the session, else the manager's environment; a manager that names another display is logged. The desktop is logind's `Desktop`, else what the program on the Wayland socket is, else the manager's word; where they don't agree, that is logged. `XAUTHORITY` must be a regular file the user owns: the one the manager names for this display, or the one the X server was started with. If there is neither, the start is put off four times, ten seconds or so in all, since a desktop may publish it late; after that the agent goes by `~/.Xauthority`.

A session whose display isn't its own, or has none, gets no agent, and allies get `unmonitored_user_session`. The service's log says why.

**Known limits:** the check is made when an agent starts. A member can run a real `Xorg` with its dummy driver inside their session, where logind names no display for it. logind lets a program that has taken control of the session set its `Display`. A Wayland compositor that is a system program and runs in the user's manager is taken for the desktop if the manager names it: a headless `kwin_wayland` could be put there, or the system's `python3` running a script that listens at such a socket. Whether a member can get a disk of their own mounted by the system that holds a file of root's called `Xorg` was not looked into. Where `fs.protected_hardlinks` is 0 (distributions set 1), a member could make a hard link to `Xvfb` called `Xorg`, and it would pass (from reading, not tried).

**Rejected:**

| Option | Why not |
|---|---|
| **A global systemd user unit** (`systemctl --global enable`, bound to `graphical-session.target`), the intent in ARCHITECTURE.md §3.3 | The user's own systemd manager starts it, and the user controls that manager. A drop-in in `~/.config/systemd/user/faro-agent.service.d/` can replace `ExecStart` or add `Environment=LD_PRELOAD=…`, and `systemctl --user mask` stops it. The service would then have to accept an agent it didn't start, from an environment it can't see. It also gives one agent per uid, not per session. |
| **XDG autostart** (`/etc/xdg/autostart/`) | The same problem: the session starts it, a user's `~/.config/autostart/` entry with `Hidden=true` turns it off, and the environment is the user's. |
| **`systemd-run --user --machine=<user>@`** from the service | Starts a transient unit in the user's manager, which the user controls; prefix drop-ins may still apply. No gain over doing it directly. |
| **One agent per uid** (what `group_logind_sessions` does now) | A user with two graphical sessions (at the screen and over GNOME Remote Login, or on two seats) would have one of them uncaptured. Per session matches Windows and the "capture every session in use" design (#210). |

The session id an agent sends in `Hello` becomes `logind:<session id>` (logind ids are digits or `c` and digits, inside the allowed `[A-Za-z0-9:_-]`). Each account still has one socket, `agent.<uid>.sock`, which several agents of one account may use.

### 5.3 The socket and the peer check: what replaces code signing

The sockets stay as they are on a Mac: `/run/faro/agent.<uid>.sock` and `/run/faro/enroll.<uid>.sock`, in a root-owned directory, each owned by its account, mode 0600 (`faro_ipc::session_socket_path`). The kernel gives the peer's uid (`SO_PEERCRED`), which must be the socket's account, as today.

Linux has no equivalent of Developer ID or Authenticode for a running process. IMA and EVM could sign files, but no target distribution turns them on by default and setting them up is far beyond an installer. So the code-signature hook (`source/codesign.rs`, which today rejects every peer on Linux when a requirement is set) gets a Linux policy instead, **`PeerPolicy::Spawned`** (decided):

1. **It is a process the service started.** The peer's pid (from `SO_PEERCRED`, and from `SO_PEERPIDFD` where the kernel has it, Linux 6.5 and later; Ubuntu 22.04's first kernel has none) must be the pid the launcher recorded for that account's session. The launcher holds a pidfd for it, so the pid can't have been recycled while the agent lived. With `SO_PEERPIDFD` the service also knows that the process that connected still runs and is that pid; without it, the pid alone must do. This is the rule Windows already has on top of Authenticode ("the IPC source admits only the pid the launcher recorded for the session").
2. **It runs the file the service chose.** `/proc/<pid>/exe` is `/usr/lib/faro/faro-agent`, the same device and inode as the installed file, which, and every directory above it, is owned by root and writable by nobody else. The service's integrity loop checks those modes (§8.1).
3. **Nobody is in it.** The agent's first act is `prctl(PR_SET_DUMPABLE, 0)`, so the user can't attach a debugger to it or read or write `/proc/<pid>/mem` (those files then belong to root). The service checks `TracerPid: 0` in `/proc/<pid>/status` of every thread when the agent connects, and every minute after for the agent and its helpers (§6.3, §6.5), which don't hide themselves. A traced one is an `integrity_failure` (`agent (being debugged)` or `agent helper (being debugged)`) that names the account, from the service.
4. **Its environment is the service's.** The service passed it a list of variables it checked (§5.2), so the dynamic loader's variables, `GTK_MODULES`, `GIO_EXTRA_MODULES`, `QT_PLUGIN_PATH`, `PIPEWIRE_*` and `SPA_PLUGIN_DIR` never reach it. It also sets `GSK_RENDERER=cairo` (the agent's windows draw in software, so the Vulkan loader, which reads implicit layers from the user's own `~/.local/share/vulkan`, is never loaded) and points PipeWire at a client configuration the package owns (L5).

**What this does not protect against**, stated plainly:

- **Root.** Anyone with root can replace the files, stop the service, start the agent under a debugger or change the service's own environment. That is the same on every OS (ARCHITECTURE.md §3.1, recommendation).
- **The window between `exec` and `prctl`.** A user process can't attach in that window under Yama's default `ptrace_scope=1` (Ubuntu, Arch), because the agent isn't its child. Fedora's default is to be confirmed (L5). The minute-by-minute `TracerPid` check catches a debugger that stays.
- **Code the agent loads from the user's own files.** GTK, fontconfig, input methods and the accessibility bridge read the user's configuration. The design keeps the list of such loaders short and the agent's windows simple, but it can't prove that no setting in a home directory loads code. A spike (L5) lists what each target distribution's GTK 4 loads.
- **The session services around the agent** (§5.4).
- **A connection handed to another process.** As on macOS (`source/codesign.rs`), the check is made once, at accept. The agent has no reason to pass its socket on, and anything it says stays "its word" (ARCHITECTURE.md §3.1).

### 5.4 The user's own session services

On a Mac the capture API belongs to the operating system. On Linux, part of the capture path runs **as the member**: the session D-Bus daemon, the portal (`xdg-desktop-portal` and its GNOME or KDE backend), PipeWire, and on X11 the X server's other clients. A member without root can kill and replace any of them with a program of their own, or start the real program with a changed environment from their own systemd manager.

What the agent does (decided):

- **Checks who it talks to.** Before using the portal, the GNOME Shell extension's name or KWin's interface, it asks the bus daemon for the name owner's pid (`GetConnectionUnixProcessID`) and checks that its `/proc/<pid>/exe` is the system's program (`/usr/libexec/xdg-desktop-portal`, `/usr/bin/gnome-shell`, `/usr/bin/kwin_wayland`; the paths differ per distribution and come from a table the package carries). For PipeWire it reads the peer of its own socket (not built, T18). A mismatch is a tamper signal (§8.3). A program that goes on running after an update replaced its file is named `… (deleted)` there: GNOME Shell and KWin (`procfs::installed_program`) are still recognised when the old file and the new one at that path are root's and the process sees root's mounts, not some the member made.
- **Doesn't take a stream's picture on trust** (built, `pipewire.rs`). Any program of the member's may give orders to PipeWire's session manager and to the nodes in it. Seen on GNOME 46 with PipeWire 1.0.5, and what is done about each:
  - **A stream moved to another monitor** (`pw-metadata <stream> target.object <other>`): WirePlumber linked it to the other monitor. Each stream now asks for its own node or none (`node.dont-reconnect`, `node.dont-move`), and WirePlumber leaves it where it is.
  - **A stream linked to another node by hand** (`pw-link`): the agent watches the links of its streams and ends one that is linked to anything but its monitor. The connection the portal hands over lists no links, so the agent opens a second one, to the socket in the session's runtime directory, and believes it only when the same process answers on both. Without it, the agent says so in its log and goes on.
  - **A monitor's node paused** (`pw-cli c <node> Pause '{}'`): the picture stood still while the stream looked healthy. A picture older than ten seconds is now sent again before it is handed out: the agent pauses and starts its stream, and GNOME answers with a new one, also of a still screen. One that no longer answers fails, but only once this desktop is known to answer: a stream has to have sent its picture within a quarter of a second of being started, three times in a row, each time after ten seconds without a change. One new picture is not enough, because the screen may have changed just then. So a compositor that never answers is not blamed for a still screen, and there a paused node goes unnoticed, as it does on any desktop in the first few captures of a still screen after the agent has started. KWin 5.27 (the portal fallback of §6.3) should answer too, by its source; it was not run. There each time also leaves a small handler behind in KWin until the share is closed, which the agent does every few hours.
  - **PipeWire stopped** (`SIGSTOP`): it must answer before each capture, within two seconds, or the capture fails. WirePlumber and the portal can be stopped without harm to an open share.
- **KWin's file can't be read by an ordinary user** (found in T13). `kwin_wayland` carries a file capability on Ubuntu 24.04 (`cap_sys_resource`), so the kernel hides its `/proc/<pid>/exe` from the member's other programs, the agent included. For KWin, a hidden file is accepted when the process's name is `kwin_wayland`, it holds a capability, and it is in the first user namespace: only root can give a program that, so a member's own program can't show all three (`kde/rules.rs`). A file that can be read must be the system's, as above.
- **Can't check their environment or configuration.** The user's systemd manager starts PipeWire and the portal; the user can give them `LD_PRELOAD` through a drop-in, and the agent (an ordinary user process) can't see that. The service, as root, can read `/proc/<pid>/environ` of those processes and look for the loader's variables (decided, task T18). It is a check, not a guarantee.
- **On X11, nothing can be checked.** Any X client can read every window, draw over every window, set `_NET_ACTIVE_WINDOW` on the root window and send synthetic input. A false lock (§7.3), by contrast, hides the picture, the app and the title only for as long as the service believes it. Faro on X11 is as trustworthy as the person at the keyboard lets it be. The report says which kind of session a capture came from (§8.4), so allies know.

A **later** check, not part of the first phases, would close this gap for capture: the service reads the GPU's scan-out buffer through the kernel's DRM interface now and then and compares a hash of it with the agent's frame at the same moment (§20, spike L22). It is a tamper check, never the capture path (§4 principle 3).

---

## 6. Capture

All backends return `Vec<Frame>`, one per display, downscaled to a longest side of 768 px as early as possible, zeroized on drop (`faro_platform::Frame`). Frames never touch the disk.

### 6.1 X11

- **How:** MIT-SHM (`ShmGetImage`) of the root window, cut into one frame per monitor, so one display failing is told apart from the others as on a Mac. Without MIT-SHM (a remote X display), plain `GetImage`.
- **What the screens show, not what the monitor list says** (`x11/monitors.rs`). Any program can redefine RandR's monitor list (`RRGetMonitors`): after `xrandr --setmonitor x 10/10x10/10+0+0 <output>` the server lists one monitor of ten by ten pixels, and until 2026-12-26 that was all Faro captured, and called healthy. The rectangles now come from the active CRTCs (`RRGetCrtcInfo`), which are what the graphics card sends to each monitor: each is one whole frame, whatever is listed. The list only gives a frame its id, and adds a frame for a listed area that no CRTC shows (one that is used through VNC, say). When the list has no monitor with a CRTC's rectangle, the agent's log says so once; it doesn't say that a program did it, because a monitor driven as two (some 5K and 8K ones) looks the same. Allies are not told, because nothing was hidden (decided). When the CRTCs can't be read, the whole root window is one frame. Above 16 frames, the rest count as displays that fail.
  - A screen someone split in two is one frame, and a monitor that needs two CRTCs (some 5K and 8K ones) is two: a program could define either, to have its owner's screen captured in slivers or with less detail.
  - **Not solved:** a member can make the picture itself large. With `xrandr --panning 16384x16384` the monitor shows a moving part of a big area, all of which is captured, and scaled down to one frame of 768 pixels.
- **As built** (`crates/faro-platform-linux/src/x11/`): the X protocol is spoken in Rust (the `x11rb` crate), so the agent links no `libxcb`. The shared segment is anonymous memory handed to the server as a file descriptor (MIT-SHM 1.2, which the Xvfb and Xorg of Ubuntu 24.04 have; a server without it gets `GetImage`), wiped after each read. The image is downscaled as it is read. A frame's display id is the monitor's name atom, which the server keeps while it runs. Mirrored monitors are captured once. A server that says it is Xwayland is refused, as a second check behind the session's type: by its `XWAYLAND` extension, or, in versions before 23.1 (Ubuntu 22.04 has 22.1), by its outputs' names (`XWAYLAND0`).
- **Consent:** none. `PermissionState::NotRequired`.
- **Must not run on a Wayland session.** An X11 client on a Wayland session talks to Xwayland and sees only X11 windows. The service passes the session's type (§5.2), and the agent picks its backend from it, never from whether `DISPLAY` is set.
- **Composited desktops:** the root window gives what the window manager draws, a full-screen window included. Seen with Xfce's, KDE's and GNOME's on X servers without a graphics card (§19).
- **NVIDIA's own driver:** to be confirmed (L14).

### 6.2 GNOME on Wayland: the screen-cast portal

- **How:** `org.freedesktop.portal.ScreenCast` (version 4 or later): `CreateSession`, `SelectSources` with `types = MONITOR`, `multiple = true`, `cursor_mode = Hidden` and **`persist_mode = 2`** ("until explicitly revoked"), `Start`, then `OpenPipeWireRemote`. The portal's documentation says a restore token is returned by `Start` when persistence is granted, that it is **single use**, and that the next restore must use the new token `Start` returns. A token that can't be restored ("the monitor or window is gone, or permissions were withdrawn") is ignored and the member is asked again.
- **GNOME versions:** restore tokens are reported to work from xdg-desktop-portal-gnome 42, which is what Ubuntu 22.04 ships (to be confirmed, L1).
- **The stream stays open** (decided). The agent keeps one PipeWire stream per monitor open, asking for a low frame rate (one frame a second or less) and memory buffers it can map, and reads the newest buffer when a capture is due. Opening a session for each capture would make GNOME's "screen is being shared" indicator appear at each capture, which tells the person at the screen the moment a capture happens and defeats the random schedule. With the stream open, the indicator is always on, which is also "never invisible" (ARCHITECTURE.md §12). The cost of an open stream is spike L20.
- **The member can stop it** from GNOME's indicator. The agent then restores at once with the latest token; with persistence granted that should need no dialog (L1). The frames missed count as failed captures, so stopping it again and again ends in `capture_failing`.
- **As built,** a helper process makes the calls, because the portal refuses the agent itself: see the end of §6.5.
- **Not used:** Mutter's own `org.gnome.Mutter.ScreenCast` D-Bus interface, which needs no consent. Its own description calls it private, for GNOME's own components, with no compatibility promise between versions, and using it would go around the desktop's consent (§4 principle 3).

### 6.3 KDE Plasma on Wayland

- **Chosen (decided): KWin's `org.kde.KWin.ScreenShot2`,** whose full-screen captures KWin allows without a prompt for programs named in an installed desktop file with `X-KDE-DBUS-Restricted-Interfaces` (Spectacle uses it). Faro's desktop file (§13) names `/usr/lib/faro/faro-agent` with an absolute path. It returns one image per call with no open stream and no restore token. Which methods exist in Plasma 5.24 (Kubuntu 22.04), 5.27 and 6, and whether KWin accepts the agent started by the service, are spike L3. This is KDE's documented allowance for privileged programs, not a way around its consent.
- **As built** (`crates/faro-platform-linux/src/kde/`, task T13; on KWin 5.27.11):
  - **One `CaptureScreen` for each screen,** not one `CaptureWorkspace`: each screen keeps its own 768 px, and one failing is told from the others. The screens' names and places come from KWin's `supportInformation`, which any program may ask for. Display ids come from the place, as with the portal.
  - **KWin refuses the agent itself.** It finds its caller by `/proc/<pid>/exe`, which rule 3 of §5.3 (`PR_SET_DUMPABLE`) hides from KWin, a program of the member's. So the agent starts its own program again for each picture (`faro-agent kwin-capture`), which doesn't hide itself, makes the one call and ends. The pixels go from KWin to the agent through a pipe; the helper holds no socket to the service and no token. What it costs: the member can attach a debugger to the helper and pass on another picture, which they can do to KWin's answers anyway (§5.4), and any program in the session can start it to get a picture of the screen, as it can with Spectacle. **This is a choice made while building, for the maintainer to confirm.**
  - **A member can take the permission away without root:** a desktop file of the same name in `~/.local/share/applications` replaces the package's, and with a second desktop file naming the same program KWin takes one of the two, not always the same. KWin then refuses, and the portal takes over.
  - **KWin sees a new desktop file only when KDE's service cache is renewed,** so the first captures after an install may be refused.
  - **The portal takes over** when KWin can't be asked (it refuses, is missing, isn't the system's, lacks the interface, or lists its screens in a way that can't be read) in two captures in a row, each asked twice, two seconds apart. KWin is tried again every ten minutes; once it gives a picture the share is closed. No answer in time, or a picture that isn't what KWin said, is only a failed capture and never brings up the dialog.
  - **KWin is made to draw a screen whose picture is late.** It takes a picture when it next draws the screen. A new request makes it draw, but one like a request that still waits only joins it (`ScreenShotEffect::scheduleScreenShot`). One made while the screen is locked waits past the unlock, so a second monitor on which nothing moves then gave no picture, for any agent, until something changed on it. After a second without an answer the helper therefore asks for 8 by 8 pixels at a place on that screen not asked for before (`CaptureArea`) and throws them away. KWin draws, and answers all that wait. A picture that comes as usual costs nothing more.
  - **A screen that is off is left out** while another is on. KWin draws nothing on it and gives no picture, so asking for one would fail every round and be reported as a display that can't be captured. KWin says which screens are off (§7.3). It counts neither as captured nor as failed. The portal's captures don't do this: while KDE falls back to them, a screen that is off may fail, because KWin may not send its picture again when asked (§5.4), and be reported as one that can't be captured. Not tried.
- **Fallback:** the portal, as on GNOME, through `xdg-desktop-portal-kde`, which is reported to support restore since about Plasma 5.25 (L2). Plasma 5.24 may not keep the grant. Its portal takes the agent's request since the helper of §6.5 makes it; no share has been completed through it yet (§19).

### 6.4 wlroots (later)

- `ext-image-copy-capture-v1` (merged into wayland-protocols' staging in 2024), else the older `wlr-screencopy-unstable-v1`, which its own documentation now points away from. Which sway release offers which is spike L17. No consent: any client of the compositor may capture, which is the compositor's choice.
- Other compositors (Hyprland, niri, COSMIC) are not targets. Where they offer one of these protocols, the same backend may work; nothing promises it.

### 6.5 Consent, the restore token, and losing it

- **First run on GNOME (or KDE's fallback):** the agent shows Faro's own window first ("Faro needs to see the screen. Your desktop will ask you to share it: choose every screen and allow it to remember."), then opens the portal dialog. Until there is such a window (T16a), a desktop notification stands in for it (`portal/notice.rs`): with the first dialog, when the dialog comes back, and when the share leaves a monitor out, each at most once an hour. It shows once the portal is being asked, so not where there is no portal, and is taken away when the dialog is answered or the try fails. A desktop that shows none is asked all the same.
- **The dialog names no app:** the program that asks is one the portal has no name for. The portal's host registry, with which a program can say which app it is, is not in 1.18.4 (Ubuntu 24.04), and isn't used.
- **Where the token lives:** in the **service's** state directory, per account and desktop (`/var/lib/faro/accounts/<uid>/screencast.json`, with a token each for `gnome` and `kde`), never in the user's home, where the member could read or delete it. The agent gets it over the IPC connection at start and gives the new one back after each `Start` (two new IPC messages, §15). Each restore makes a new token, so the stored one is always the latest. A desktop can't restore another's, so an account that logs in to KDE after GNOME is asked there, and that is no lost token. Which desktop a session is, the service knows from what it started the agent with. A file from before that has one token, which goes to the desktop that first asks for it.
- **Losing it** (decided rules, §8.2):
  - The token is refused and the dialog shows again after a grant: **`wayland_token_lost`** (urgent; it exists, with the words "Screen access was lost and needs approving again").
  - The member declines or closes the dialog, or it stays unanswered: captures fail, so `capture_failing` follows at the usual threshold (except in the ten minutes below). Declining is `permission_revoked` with `permission: "screen_cast"`, as Screen Recording is on a Mac (one cause, one signal).
  - **Only a refusal is a revocation** (`is_revocation` in `faro-service/src/runtime/core.rs`). A new agent doesn't know its share yet until the token has restored it, and an X11 or KWin session has nothing to grant: neither is reported, whatever the account granted before. A share that was reported off is reported back on (`restored`) when it is granted, or when a capture works in a session that needs no permission; such a session starting is not enough, because KDE's says "nothing to grant" before KWin has given a picture.
  - **When it is reported.** Ten seconds after the dialog came back and wasn't answered, if nothing about the desktop changed. If the monitors in use, the portal's version or the shell's version differ from those of the last good share, only after ten minutes, and not at all if the share was approved by then: docking or a GNOME update may make the desktop refuse a token that nobody took back. GNOME 46 does refuse one when a monitor it shared is no longer in use, also when another stands in its place (seen with virtual monitors, §19); whether an update does is spike L1. So monitors are told apart as GNOME's portal does it, by maker, model and serial number, not by where they stand: moving one in the settings changes nothing. Only time in which the session is in use counts (§6.7). What the desktop was is kept in `~/.local/state/faro/screen-share.json` (a number computed from each monitor, not its name), because an update takes effect at the next login. What can't be told at one share stays as it was. The member can change that file, which gives them the ten minutes and no more: the agent counts them from its own start, but the service counts them over all the account's logins (next point). On KDE only the portal's version is known.
  - **The captures that fail in those ten minutes** don't raise `capture_failing`, which would otherwise come after about five of them, and so before the ten minutes are over. They fail with words of their own (`ASKING_AFTER_CHANGE` in `faro-platform`), and the service counts them on the report and in the status alone. It keeps its own ten minutes of awake, unlocked time for that (`ASKING_MAX_MS` in `core.rs`), which only ten captures in a row that worked give back. They are the account's: a new login or a new agent goes on where the last one was, and so does the service after a restart (they are in its `permissions.json`, at most fifteen seconds behind). So a member who never stays logged in for ten minutes is reported too, once the usual number of captures has failed in one login, as `capture_failing` and not as `wayland_token_lost`. After them, and in every other case (a first dialog that nobody answers, a token lost with nothing changed), captures that fail count as always. The ten seconds in which a restore may only be slow are not told apart either: a capture that falls in them counts.
- **Where the member revokes it:** the portal's permission store. Whether GNOME Settings or KDE's System Settings show it is part of L1 and L2. Revoking takes effect at the next restore, so the agent restores now and then on purpose (every few hours, between captures) to find out (decided). A share without a token is left open: closing it would bring the dialog back every time.
- **Kept as soon as the member has answered.** The new token goes to the service when `Start` succeeds, before the PipeWire connection is asked for. A failure after that leaves the approval good for the next try. An agent that is told to stop while a restore is under way waits for the answer, for at most a second from then, because the portal forgets an approval while it is asked and writes it down again with its answer. That is enough because the portal writes it down under the same token (1.18.4): by then the agent has said goodbye to the service, and one that came back with a new token could not hand it over.
- **Nobody is asked before the service has said which token it holds.** An agent without a service, or on a computer that isn't enrolled, shows no dialog, however long that lasts.
- **The portal is started if it isn't running:** it is a service of the user's that runs from the first call to it on.
- **After a failure** the agent tries again after 5 seconds, then 10, up to 5 minutes. A capture that is due, an unlock or a wake brings the next try forward and starts the count over. A decline is asked about again after a minute, then 5, 15 and 30, and nothing brings that forward.
- **The portal refuses a process that hides itself** (found in T13, solved the same day, 2026-12-22). `xdg-desktop-portal` 1.18.4 (Ubuntu 24.04) opens `/proc/<pid>/root` of its caller to see whether it is sandboxed, and runs as the member. The agent's `PR_SET_DUMPABLE` (§5.3 rule 3) makes that impossible, and `CreateSession` fails with "Portal operation not allowed: Unable to open /proc/<pid>/root". The first runs for T11a did not show it because everything ran as root, who may open it. **As built, a helper process holds the conversation with the portal** (`portal/helper.rs`, `faro-agent portal-share`), as §6.3 has one for KWin; the maintainer approved it.
  - **The helper** is the agent's own program started again, without hiding itself. It makes the calls and hands the agent the list of streams, the new token and the PipeWire connection over a socket pair, then stays while the share is open, because the portal closes a share when its caller leaves the bus. One helper is one share.
  - **The agent**, still hidden, keeps the rules of this section, the token's way to and from the service, PipeWire, and the look at which monitors there are (on a bus connection of its own). PipeWire has no quarrel with it: to the daemon the connection is the portal's, whoever reads from it. GNOME's `DisplayConfig` answers it.
  - **It ends with the agent,** also with one that is killed: the kernel kills it when the agent's thread is gone, and it ends when the socket pair does. A helper that can't be started, says nonsense or says nothing within 75 seconds is a share that failed; one that dies is a share that ended, and is restored by the token.
  - **What it costs.** The member can attach a debugger to the helper and give the agent another PipeWire connection, and so another picture. They can do that already without it, to the bus, the portal or PipeWire (§5.4). The helper has no socket to the service. Another program that starts it gets nothing it couldn't ask the portal for itself.
  - **The token is no secret from the member.** The portal keeps it in its permission store in the member's home (`~/.local/share/flatpak/db/screencast`), and any program of theirs that gives it to the portal is shown the screen with no dialog (tried on GNOME 46 with a few lines of Python). That comes with asking for persistence from a program the portal knows by no name, with or without the helper.
  - Portal versions other than 1.18.4 were not tried.

### 6.6 Several monitors and HiDPI

- **Portal:** `multiple = true` lets the member pick several monitors; nothing stops them picking one. The agent compares the streams it got with the outputs it sees itself (its own Wayland connection lists `wl_output`s) and treats a monitor without a stream as a display that fails, which the per-display check already reports as `capture_failing` (ARCHITECTURE.md §3.7). Whether GNOME's or KDE's dialog offers "the whole desktop" in one choice is spike L15.
- **A monitor added later, or left out** (built for GNOME) isn't in the share, and a restore with the token never adds it (§19). It counts as failing at once. When it has been missing for thirty seconds the agent asks for a **second** share, without the token, while the first stays open, and a notification says why the dialog is there. If the second one shows more and loses nothing, it takes the first one's place, with its token. If the member declines, or chooses the same monitors again, the first share and its token stay, and the agent asks again after one, five, fifteen and then every thirty minutes in which the session was in use: time behind a lock or asleep doesn't count. A yes counts also when the first share ends while the second is being opened.
- **A monitor unplugged** (built for GNOME). GNOME leaves its stream open with the last picture. The agent looks every thirty seconds which monitors are in use, by maker, model and serial number as GNOME's portal does. It forgets one that is gone, reports nothing, and goes on with the others; one that comes back is captured again in the same share. While one is away GNOME would refuse the token, so the share isn't restored on purpose. If none of the shared monitors is in use any more and another one is, the share is made again: GNOME then asks, and the ten minutes after a change apply (§6.5).
- **One stream that stops** while others work fails for its own monitor alone. The share is made again at once, which brings back a monitor whose stream GNOME closed, and if that doesn't help after 5, 15, 30 and then every 60 minutes, so that one broken monitor doesn't cost the others their captures.
- **HiDPI and fractional scaling** don't matter after the downscale to 768 px, beyond getting each monitor's size right. On X11, RandR's monitor geometry is in pixels.

### 6.7 The login screen, a locked session, sleep, a session switched away

- **The login screen** (GDM's or SDDM's greeter) is a logind session of class `greeter`, which is never monitored and has nothing of the member's on it.
- **Locked:** capture pauses while the session is locked (§7.3), with the bounds the core already puts on a lock claim (ARCHITECTURE.md §3.7). **GNOME ends the share when its lock screen comes up,** also over a screen that is only blank, and allows none until it is gone (seen on 46, §19). Asked for one meanwhile, even with a good token, the portal forgets the approval and shows its dialog behind the lock. So the agent counts GNOME's lock screen as a lock also when it is up without one (§7.3), and asks for nothing unless it has just seen that the session is in use: not locked, no lock screen up, not asleep (`SessionFacts`). After a share ends it looks two seconds later, because GNOME says that its lock screen is up a moment after it has ended the share. The share is restored when the lock screen goes, and the first capture waits for it. The service asks for no captures meanwhile, so none fails, except one that falls in the two seconds or so before the agent has seen the lock screen, which counts as one failure. When the service stops believing the lock (someone uses the computer behind it), it asks again, and those captures fail and are counted.
- **Sleep:** found from the boot clock (§8.5) and logind's `PrepareForSleep`. After a wake the stream may need restoring; the agent tries at once.
- **Switched away** (GDM's "switch user"): the old session is no longer active and its compositor stops drawing. Captures go to the session at the screen, as on a Mac (§9).

---

## 7. Context

### 7.1 The app in front and its window title

| Session | How | Notes |
|---|---|---|
| X11 | `_NET_ACTIVE_WINDOW` on the root window, then the window's `WM_CLASS` and `_NET_WM_NAME`; the app is the program from `/proc/<pid>/exe` (below). As built, the pid is the X server's own record of the window's process (the X-Resource extension), not `_NET_WM_PID`, which the app sets itself and which, from an app in a pid namespace of its own (a sandbox), names some other process outside it | Any client can set these (§5.4) |
| GNOME, Wayland | **Faro's GNOME Shell extension** (decided) exports the focused window's app id, title and pid on the session bus | GNOME's own `org.gnome.Shell.Introspect` is refused to ordinary callers since GNOME 41, and `Eval` needs unsafe mode. An extension is the only supported way (L6) |
| KDE, Wayland | A KWin script the agent loads over D-Bus (`org.kde.kwin.Scripting`) that calls the agent back when the active window or its title changes (`resourceClass`, `desktopFileName`, `caption`, `pid`). The process gives the app, as below | The script API differs between Plasma 5 and 6 (L7). See below |
| wlroots | `zwlr_foreign_toplevel_handle_v1`: `app_id`, `title` and the `activated` state | No pid; the app is the `app_id` |

Titles are cut as on the other agents (1024 characters) and never logged at `info`.

**The same app has the same id and name on each desktop** (`front.rs`, one step for all three):

- **The id** is the file name of the program that owns the window, which the window can't choose. When that program only runs others (Python, Java, Electron, Node, Wine, a shell), or can't be read, the id is the name of the app's desktop file, or else, in small letters, the word the window goes by: its app id on Wayland; on X11 the app id that GTK and Qt set (`_GTK_APPLICATION_ID`, `_KDE_NET_WM_DESKTOP_FILE`), or its `WM_CLASS`. A script chooses that word itself, and so can pass for another app.
- **The name** is what allies read. It is the desktop file's `Name`, untranslated, found by that word as the file's name or its `StartupWMClass`, in `/usr/local/share`, `/usr/share` and the export directories of Flatpak and Snap (`xdg/apps.rs`). The member's own data directory is not read, so that they can't rename an app there; an app installed for them alone goes by what GNOME calls it, or by the window's word.
- **Not the same everywhere:** a Wayland window doesn't tell KWin or Faro's GNOME extension the application id of a GTK 3 program, only the program's name. A Python program on GTK 3 whose name isn't its desktop file's can so have one id on X11 and another on Wayland. A window under Xwayland gives its class alone, often with a capital.
- **Tor Browser** is a Firefox, and on Linux was reported as one. It now has the id the default rule for it asks for, a Mac's (`org.torproject.torbrowser`). It is known by where its program lies (`tor-browser…/Browser/`, as the archive, torbrowser-launcher and the Flatpak unpack it, or a `TorBrowser/Tor` folder beside it), or, for a Firefox anywhere, by the window's word. The word can only add the finding. On Windows the id is probably `firefox.exe`, which the rule misses; not checked, and left as it is.
- **App and title are of one window.** The agent asks for the app and then the title, and gets both from one reading. On X11, when another window came to the front meanwhile, it is read once more.
- **Behind a lock there is neither** (§7.3): not while the session is locked, nor while the desktop's lock screen or screen saver is up, although on X11 the window behind it can stay the active one, and KWin names its lock screen (`kwin_wayland`). **Except when the service doesn't believe the lock** (§7.3): a picture is rated by the app and title that come with it, so they come back with the captures. The agent needs no message for that: the service asks for no pictures behind a lock it believes, so requests that go on for ten seconds or more behind one tell the agent that it doesn't (`SessionFacts::hides_windows`). The first picture or two after captures resume still come without app and title. A request in the first ten seconds of a lock may only have crossed its news on the way, so ordinary locks with one such request each don't add up. For a script that lets go of the lock and takes it again before a later request can come, three locks in a row with a request each count too, if each was let go, or taken again, within ten seconds; they tell the app only in the first ten seconds of a lock. A script that keeps to just over ten seconds each way escapes that rule and is found out more slowly, by the requests that happen to come late in a lock; the app is told in between, while it is unlocked. **What it costs:** the app is told until 16 minutes after the last such request (the service may leave 15 between two), so a real lock that soon after a disbelieved one hides nothing (§21).

**The GNOME Shell extension** (decided, `faro@faro-project.org`) is installed system-wide by the package (`/usr/share/gnome-shell/extensions/`). It does three things and nothing else: it tells the agent which window is in front, it shows Faro's status indicator in the top bar (§10.2), and it draws the block screen over a browser window (BLOCKING.md §10a). It never captures the screen. It is written twice, for GNOME 42 to 44 and for 45 and later (GNOME 45 moved extensions to ES modules), and each GNOME release needs a check, because GNOME turns off an extension that doesn't list its version.

- **Turned on by the agent,** as the user (`org.gnome.Shell.Extensions.EnableExtension`), once in each run of the agent, when the shell first says that it knows the extension. A shell that is still starting is asked again: every five seconds for a minute, then once a minute. A newly installed system extension is only seen after the next login (seen on GNOME 46), so the first install asks the member to log out and in; until then the agent's log says so, and allies are told nothing.
- **Not locked on** (decided). A dconf lock on `enabled-extensions` would also stop the member enabling any other extension. Turning Faro's off is reported instead: `permission_revoked` with `permission: "gnome_shell_extension"` (§8.2), after ten seconds. Whether a lock is wanted anyway is open (§21).
- **The lock screen isn't "off".** GNOME Shell switches the extension off while its lock screen is up and on again after. It is up when the session is locked, and also, without a lock, when GNOME blanks an idle screen and automatic locking is off or waits a while; logind hears nothing of that. The ten seconds count only while the session is awake, not locked and without the lock screen up (§7.3), and start again after. The extension is not made to run there (`unlock-dialog`): it has nothing to do.
- **Slow to load isn't "off" either.** The shell knows its extensions before it loads them. At the first login on a new GNOME release, when the member has an extension of their own and the Extensions app, it asks extensions.gnome.org for updates in between; with no answer that takes a minute (seen on GNOME 46). `GetExtensionInfo` then gives no `state`; while the extension loads it gives "failed" with no error, or "never on" of one that is switched on. The agent waits, for five minutes of use at most.
- **Off, or unable to run.** The agent asks the shell (`GetExtensionInfo`) each time the extension is absent or found. When it doesn't list this GNOME, failed to load, or is too old for the agent, for ten seconds, or for five minutes refuses the agent, isn't loaded or can't be switched on, nobody turned it off: that is `gnome_shell_extension_unavailable` (§8.2).
- **Checked:** the agent accepts the extension's D-Bus name only from the `gnome-shell` process (§5.4), which it finds once and then asks at its own address on the bus, and only when the shell loaded the extension from the package's directory. GNOME Shell looks in `~/.local/share/gnome-shell/extensions` first, so a member's folder of the same name runs in place of Faro's. It is not believed, and is reported as off.
- **Versions.** A running shell keeps the extension it loaded at login, so after an update an old extension meets a new agent; after a downgrade, or a second user's older agent, the other way round. The rule: `version` in both `metadata.json` files, `VERSION` in both `extension.js` and `gnome::VERSION` are one number, and go up with every change; a change only adds methods and signals, and never alters what is there. An agent works with any version from its `MIN_VERSION` up, newer than itself too. Below that the extension can't run, as above. When the one that runs is older than the one installed, the agent's log says to log out and in; there is no status window on Linux to say it in yet (§10).
- **A GNOME release is added to the list only once the extension was run on it,** as 46, 50 and 51 were (§19). 42 to 45 and 47 to 49 were listed before that rule, and have not been run. A test compares the list with the distributions the packages are tried on (`check-packages.sh`).
- **It answers only an agent the service started,** so that window titles don't become readable by every program in the session. It can't look at which file the agent runs: the agent hides that (§5.3 rule 3), and GNOME Shell runs as the member. It asks for two things instead:
  - **The caller's control group,** which stays readable: `/user.slice/user-<uid>.slice/faro-agent-<session>.scope`, where the service has systemd put each agent (§5.2), or `/system.slice/faro-service.service`, where an agent is until then and stays if systemd can't make the scope. Both belong to root. The member's own systemd manager, and `systemd-run --user`, arrange only what is below `user@<uid>.service`, so the whole path is compared, not its end. Asking the system's systemd for a scope there needs an administrator's password (`org.freedesktop.systemd1.manage-units` is `auth_admin`, or `auth_admin_keep` at the screen, in Ubuntu 24.04's policy). The scope must stay without `Delegate=`, which would give it away. Only the unified (cgroup v2) line counts: every target distribution has it.
  - **That the caller hides itself.** The agent's helpers (`portal-share`, `kwin-capture`) are in its scope and don't, so neither they nor an ordinary program started from there is answered. Nothing the agent ever starts for the member (a browser, for a link) should be left in its scope all the same.
  - **One caller at a time:** while the agent is on the bus and being told, no other caller is answered.
- **What that doesn't stop,** stated plainly:
  - **A debugger.** Where the computer lets a program attach to others of the same user (no Yama, or `ptrace_scope=0`), it can attach to a helper and start a program from inside the scope, which hides itself and asks. It is refused while the agent is being told, and answered in a moment when no agent is (if the agent is killed, say); the next agent is then refused for as long as it stays. The same debugger can attach to GNOME Shell or to the browser, and take titles from there or change what the agent hears.
  - **A recycled pid.** The bus gives the pid of the process that opened the connection. If that process handed the connection on and ended, and an agent was then given the same number, the holder of the connection would be answered, if it asked before that agent did. Newer buses can hand out a pidfd, but not those of every target distribution, and a script in GNOME Shell couldn't use it.
  - **`/proc` mounted with `hidepid`** hides the agent's group from the shell too: the agent is refused, and after five minutes that is reported as the extension being unable to run. Allies aren't told why; the agent's log says that it is refused.

**The KWin script** (as built in T13, `kde/front.rs` and `kde/front.js`) only reads the active window and tells the agent.

- **The script calls the agent,** at the agent's own address on the session bus (`:1.42`), which the agent writes into the script when it has KWin load it. The agent takes no well-known name for this: another program could take one first and be told in its place. A call is accepted only from the bus connection the agent has checked to be the system's KWin (§5.4).
- **The script is part of the agent's program,** not a file of the package as first planned: a file that is the same for everyone can't hold the agent's address. KWin loads scripts from files only, so the agent writes it to `$XDG_RUNTIME_DIR` (in memory, the member's alone) and removes it once the script has spoken, normally within a tenth of a second. The member could change the file in that moment. That gives them nothing new: KWin runs any script any of their programs hands it, on the same connection.
- **No helper is needed.** KWin 5.27 doesn't look at who loads a script, so the agent can stay hidden (§5.3, rule 3), unlike for a picture (§6.3).
- **A script that stops is loaded again, and not reported.** It repeats itself every three seconds. After eight seconds without a word, or as soon as KWin leaves the bus, the agent forgets the window and loads the script anew. So for up to eight seconds after someone unloads it, the last window is still named. Not covered: a program that unloads it again and again keeps the app unknown most of the time, and only the agent's log says so. Whether that needs a signal, as for GNOME's extension, is open.
- **It goes with the agent.** An agent that stops unloads it. After one that was killed it goes quiet by itself within about twelve seconds, and the next agent replaces it.

### 7.2 The browser's address

There is no browser extension (decided, out of scope). Without one, the only general route on Linux is **AT-SPI**, the accessibility bus (decided):

- The agent turns the session's accessibility on (`org.a11y.Status` `IsEnabled`; on GNOME that is the `toolkit-accessibility` setting), because Chromium and Firefox only build their accessibility trees when it is on. Chromium's own code reads that property, and falls back to GNOME's setting (to be confirmed per version, L9).
- For a known browser in front, it reads the address field, or the document's `DocURL` attribute, and reduces it to `scheme://host/` (`faro_platform::browser_url::reduce_url`) before anything else sees it. Never logged.
- **What is honest to expect:** Firefox and Chromium-based browsers may expose the address; how fast, at what cost, and whether the Snap builds Ubuntu ships (Firefox and Chromium are Snaps there) and Flatpak builds reach the accessibility bus are all spike L9. A user can turn accessibility off again. That is reported as `permission_revoked` with `permission: "accessibility"` (the word already used on a Mac for the window-title permission).
- **Private windows** can't be told apart this way, as on a Mac: `incognito` is false.
- **Without an address,** detection still has the frame and the window title. Domain categories and website blocking's layer 2 need the address, so a browser Faro can't read weakens blocking to layer 1 only (BLOCKING.md §10a), and the report says "browser without extension" as on the other computers.
- **Rejected:** reading the browsers' session files (Firefox's `recovery.jsonlz4`, Chromium's `Current Session`). They lag by seconds to minutes, don't say which window is in front, change format without notice, and would have Faro reading the member's browsing history from disk.

### 7.3 Idle, lock, display and sleep

- **A hint is a claim.** logind lets the owner of a session set its `LockedHint` and `IdleHint`. One command of the member's, with no password, would otherwise stop the captures while they work. So the desktop is asked as well, and the hints count only as below. What is left is bounded by the service, which stops believing a lock that someone works behind (ARCHITECTURE.md §3.7); the captures come back then, and the app and title soon after (§7.1).
- **Whom the agent asks.** Not a well-known name: Mutter lets any program take `org.gnome.Mutter.IdleMonitor` and `org.gnome.Mutter.DisplayConfig` from it, and GNOME Shell gives up `org.gnome.Shell` the same way (all seen on GNOME 46). The agent finds the bus connection of the system's own GNOME Shell or KWin (§5.4) and calls that connection for as long as it lasts, also when the desktop hangs for a while: whoever has the name by then is not asked. The question which monitors a share leaves out (§6.6) goes to GNOME Shell the same way, and the shell is found when the agent starts, before the share's dialog is answered; when the question can't be asked, the last list of monitors stands. The name itself is trusted once, at the agent's start: see §16.
- **Idle:** X11's XScreenSaver extension; Mutter's `IdleMonitor` on GNOME, and nothing else there; on KDE, KWin over Wayland (below), and nothing else there; `ext-idle-notify-v1` on wlroots. On other desktops, logind's `IdleSinceHintMonotonic` is the fallback where the desktop sets it, and never while the session is locked: the core believes a lock for as long as the session is idle, so the two hints would vouch for each other. The agent knows which source an idle time is from.
- **KWin's idle time** (`wayland/`). KWin's `org.freedesktop.ScreenSaver.GetSessionIdleTime` always answers 0 (5.27's source), so the agent is a Wayland client of KWin and asks to be told when nobody has touched anything for ten seconds: idle is those ten seconds and the time since, and 0 at the first input.
  - **The interface** is `ext_idle_notifier_v1`; its question about input alone where the compositor has version 2; `org_kde_kwin_idle` where it has neither. With none of them idle is 0. The log says once which it is.
  - **It asks again after each answer.** KWin 5.27 has a fault: when a window that keeps the screen on (a video) appears after the ten seconds, KWin never says that the member is back, and idle would grow for as long as they watch. So an idle time counts only while the next question is answered in time, within 15 seconds. That bounds the fault and doesn't close it: KWin counts anew when such a window goes, so one that shows for less than five seconds right after an answer hides the input made meanwhile, if ten seconds without any follow (seen, §19). Unlocked, too long an idle time only makes captures rarer; for a lock KWin's own word is needed as well.
  - **A window that keeps the screen on stops the count,** in version 1. While a film plays idle is 0, which only keeps captures going. KWin counts such a window also behind its lock screen: see §16.
  - **Whom it believes:** the process at the other end of the socket must be the KWin that holds `org.kde.KWin` on the session bus (§5.4), or the system's `kwin_wayland_wrapper` that started that KWin, since on a whole Plasma the wrapper makes the socket. `WAYLAND_DISPLAY` is the member's to set, and a second KWin with nobody at its keyboard would look idle. When the connection ends, or nothing comes over it for 30 seconds, what it said is forgotten, and it is looked for again.
- **Locked:**
  - **GNOME on Wayland:** the shell's `org.gnome.ScreenSaver.GetActive` says its lock screen is up, whatever `LockedHint` says. It also comes up without a lock, when GNOME blanks the screen and automatic locking is off or waits a while; logind hears nothing of that. Until 2026-12-26 that was no lock and capture went on, but GNOME ends the screen share under it (§6.7), so every capture failed and, on a display that can't save power, the service would have told allies so. The lock screen covers everything until the first key press, and the core's bound on a lock that is never idle holds here too. A shell with no lock screen (it has none without GDM) is not locked.
  - **KDE on Wayland:** `LockedHint`, when KWin's `org.freedesktop.ScreenSaver.GetActive` says the same.
  - **X11:** GNOME Shell where it runs; elsewhere whoever holds `org.freedesktop.ScreenSaver`, `org.xfce.ScreenSaver`, `org.cinnamon.ScreenSaver` or `org.mate.ScreenSaver`, if it runs a file of root's under `/usr`. None is started by asking. One that is up counts as a lock whatever the hint says, because Xfce's and MATE's don't set it.
  - **A hint the desktop contradicts** is no lock: capture goes on, and the agent's log says so once. Allies aren't told (decided 2026-12-25).
  - **Nobody to ask** (sway, i3, a compositor that isn't the system's): the hint is kept, within the core's bound. swaylock doesn't set it, so on sway the agent watches for the lock surface (L17).
- **Display off:** X11 DPMS; Mutter's `PowerSaveMode` on GNOME (0 is on, -1 is a display that can't save power, anything else is off); on KDE, KWin's `org_kde_kwin_dpms`, on the same connection as the idle time: off when every screen is, and a screen that can't be switched off counts as on; `wlr-output-power-management` on wlroots.
- **Sleep:** logind's `PrepareForSleep` signal, taken only from logind's own connection: about to sleep, and awake again, each reported at once. The difference between `CLOCK_BOOTTIME` (counts suspend) and `CLOCK_MONOTONIC` (doesn't) shows the same sleep afterwards and adds nothing; alone, it reports a sleep the signal missed. Faro doesn't delay the sleep.
- **How often, and what a failure means.** logind and the desktop are read every two seconds, each on its own, on connections that are kept. A read that fails or takes longer than two seconds changes nothing. After 30 seconds without a good read, what that side said is forgotten: not locked, idle 0, display on, so capture goes on.

---

## 8. Tamper and context signals

### 8.1 Which existing signals apply, and how each is produced

| Signal | On Linux, produced by | How |
|---|---|---|
| Missed check-in | Instance | Unchanged |
| `unmonitored_user_session` | Service | A graphical logind session (§9: by logind's word, or because a display server runs in it) with no connected agent for 90 s, counted as today. Root's desktop always is one: it gets no agent. So is a session with too much open to be searched, whether or not an agent is connected (§9). Also sent once, for the user `unknown`, when logind's list could not be read for five minutes: nobody can then say whether someone logged in |
| `agent_killed_repeatedly` | Service | The launcher's pidfds (§5.2) |
| `capture_failing` | Service, and the agent's per-display check | As today. Also a monitor the portal stream doesn't cover (§6.6) |
| `permission_revoked` | Agent | `screen_cast` (portal declined), `gnome_shell_extension` (turned off), `gnome_shell_extension_unavailable` (can't run, §7.1), `accessibility` (§7.2). New permission strings, not new variants: no wire change, new words in the web app |
| `wayland_token_lost` | Agent | The portal refused the restore token after a grant (§6.5). Its first producer |
| `window_hidden_from_capture` | Not produced | No Linux desktop is known to let an app keep a window out of a screen capture (L18). If KDE has one, it joins |
| `integrity_failure` | Service | Program files writable by others (as on Windows: `/usr/lib/faro`, `/usr/share/faro`, the unit file, the polkit policy, the extension, the desktop file, and every directory above them); a unit drop-in that changes `faro-service.service` (`/etc/systemd/system/faro-service.service.d/`); the agent or a helper of it being debugged (§5.3), with the account; the client version going down (§12.3); the model, the domain list and the update root, as today |
| `clock_manipulation` | Service | A `timerfd` with `TFD_TIMER_CANCEL_ON_SET` tells the service the moment the wall clock is set, and `CLOCK_BOOTTIME` gives the true elapsed time |
| `filter_off`, `filter_bypassed`, `hosts_override`, `doh_dropped` | Service | BLOCKING.md §10a |
| `browser_without_extension` (context) | Agent | Every browser, since no extension exists |
| `vpn_active` (context) | Service | NetworkManager's active VPN connections, and WireGuard or `tun` interfaces carrying a default route |
| `virtual_machine` (context) | Service | systemd's virtualization detection (`ConditionVirtualization`'s logic, or `systemd-detect-virt`) |
| `remote_desktop` (context) | Service | A logind session with `Remote=yes` (GNOME Remote Login, xrdp), or a VNC or RDP server the user runs (`Xvnc`, `x11vnc`, `wayvnc`, `gnome-remote-desktop` sharing) |

The agent may send only the signals an agent observes; `integrity_failure` and the rest stay the service's (`source/agent_tamper.rs`), unchanged.

### 8.2 What allies see, for the new uses

| What happened | Reported as | Ally sees (web app wording, after decryption) |
|---|---|---|
| The member declined to share the screen | `permission_revoked`, `screen_cast` | "Screen sharing for Faro was declined on Laptop-X, so it can't see the screen" |
| The restore was refused and the dialog came back, and wasn't answered in time (§6.5) | `wayland_token_lost` | As today: "Screen access was lost and needs approving again" |
| Faro's GNOME Shell extension was turned off | `permission_revoked`, `gnome_shell_extension` | "Faro's GNOME Shell extension was turned off on Laptop-X, so Faro can't see which app is in front or block websites there" |
| The extension is there and can't run: it doesn't list this GNOME, failed, is too old, or for five minutes refuses the agent or isn't loaded (§7.1) | `permission_revoked`, `gnome_shell_extension_unavailable` | "Faro's GNOME Shell extension can't run on Laptop-X", and that Faro can't see which app is in front. Nobody is said to have turned it off |
| Accessibility turned off | `permission_revoked`, `accessibility` | "Faro can no longer read the browser's address on Laptop-X" |
| The agent, or a helper process of it, was being debugged | `integrity_failure`, `agent (being debugged)` or `agent helper (being debugged)` | As today: "A part of Faro was changed or damaged" |
| A session service isn't the system's program (§5.4) | `integrity_failure`, `screen sharing service (not the system's)` | The same |

### 8.3 New signals Linux needs: wire changes (need sign-off)

Only one, and it is optional:

- **W1. `TamperSignal::UnsupportedDesktop { desktop: String }`** (urgent, tamper-class, agent-observable). A graphical session in which the agent can't capture at all: an unknown compositor, a portal without `ScreenCast`, wlroots before its phase. `desktop` is logind's `Desktop` value, cut to 64 bytes. Allies would see "Faro can't see the screen in this kind of desktop session (*Hyprland*) on Laptop-X". It appends to `faro-proto`'s enum and to the IPC's positional mirror, and the web app gains its words. **Without it,** the same session ends in `capture_failing` after the usual failures, which is just as urgent and says less. That is the fallback if W1 isn't signed off.

No other variant is added: the rest reuse `permission_revoked`'s free `permission` string and `integrity_failure`'s `component`, which the web app words.

### 8.4 Which kind of session

The `boot` event body already carries `os`. Decided: the agent's `Hello` gains the session's type and desktop (`wayland`/`gnome`), the service puts them in the report's per-account timeline label, and the web app shows "GNOME on Wayland" or "X11" next to the account. That is an IPC change and a report body field (additive, read only by the web app); listed in §15.

### 8.5 `BootClock`

**Decided:** `LinuxBootClock` reads `/proc/sys/kernel/random/boot_id` (a random id the kernel makes at each boot) and then `CLOCK_BOOTTIME`, which counts suspend and can't be set. This is the clock the unblock delay runs on (BLOCKING.md §7) and the one `faro_core::clock::SystemClock` and the agent already read on Linux (`faro-agent/src/identity.rs`). It replaces `UnreadableBootClock` in `runtime/blocking.rs`. Whether `CLOCK_BOOTTIME` counts both s2idle and deep suspend on real laptops, and what hibernation does to it, is spike L13.

---

## 9. Sessions and several accounts

Built on the logind code that exists, moved to D-Bus (§5.2):

| Situation | What Faro does |
|---|---|
| One account at the screen | One agent, captured |
| Several accounts logged in, one at the screen (GDM or SDDM user switching) | One agent per graphical session. Captures go to the active session on `seat0`, as the console on a Mac. A session switched away from is never taken for one in use, whatever its agent says: its desktop has stopped drawing. |
| One account with two graphical sessions (at the screen and over GNOME Remote Login) | Two agents, one per session (§5.2), each on its session's own display. Both sessions share one systemd manager, whose environment names the display of the last login. A display that has an agent isn't given another, and one that runs in the manager goes to the later session: the other is reported as unmonitored if no display of its own is found |
| A remote session (xrdp, GNOME Remote Login) | An agent, `remote_desktop` as context. logind calls a session without a seat active for as long as it lives; Faro counts it as "not at the screen, perhaps in use". While someone uses it, it is captured along with the session at the screen (#210), and it leads while that one pauses or the login screen is at the computer (`Place` in `source/sessions.rs`), as one over Screen Sharing on a Mac. **A gap, as on a Mac:** a missing agent there is reported, but not an agent that is connected and never says that the session is in use: nothing is captured from it, and `capture_failing` watches only the session at the screen. Whether the portal dialog can be answered in a headless GNOME session is spike L16 |
| Two seats, each with a screen and someone at it | An agent for each. `seat0`'s active session leads; the other seat's is captured along while it is in use |
| A text console (Ctrl+Alt+F3) or SSH | Not graphical: no agent and no capture. A known gap, as on a Mac (Terminal over SSH) |
| A desktop started from a text console (`startx`, `sway`, `startplasma-wayland`), or a session the login program gave another type or class | logind calls it `tty` (or whatever it was told). The service looks for a display server in it, and treats it as a graphical session of the kind it finds: see below |
| A graphical session as root | No agent: `unmonitored_user_session` for `root` after 90 s. GDM and SDDM refuse root logins by default, so in practice this is `startx` as root |
| An X server or nested compositor the user starts (`Xephyr`, `Xvfb`, a VNC server) | Shown on screen inside a session: captured like any window. Viewed from another device: not a logind session, so not captured; a VNC server the user runs is `remote_desktop` context |

**Finding a display server** (`display_server.rs`, `logind.rs`). logind repeats the type and class the login program gave it, and a member can influence both (`~/.pam_environment`, where the login program reads it). So a session on a seat that isn't plainly an ordinary user's graphical one is looked into after each reading of the list (every five seconds, since starting a desktop makes no signal). The list doesn't wait for it: how long it takes is up to the member, by the files they have open, so it runs on a thread of its own.

- **What:** a process that listens on a Wayland socket (`wayland-…`) or an X socket (`/tmp/.X11-unix/X…`), from `/proc/<pid>/net/unix` and `/proc/<pid>/fd`.
- **Where:** in the session's own control group (`session-<id>.scope`), whoever owns the process (`sudo startx`), or in the user's systemd manager (`user@<uid>.service`), where GNOME and Plasma may put their compositor. The manager serves all of a user's sessions: what runs there is put down to a session only when no ordinary graphical session of that user explains it.
- **Which,** where there are several: the one with the graphics card open, then the oldest.
- **How much** (`Limits`): up to 500,000 open files, processes and sockets, or five seconds, for each account in one search, and then a pause of four times as long as it took, at most ten seconds. A member with more open than that counts as **not monitored**: the session is reported, with or without an agent in it, since the desktop in use may be one the search didn't get to. A desktop that was found before keeps its agent. The same goes for a search that hasn't come back after a minute. One member's files don't use up the search of another's session, with one exception: the kernel's list of sockets is shared, so half a million sockets of one member's would have every session that needs a search reported.
- **Not looked into:** a login screen (class `greeter` or `lock-screen`), unless it belongs to a person's account; a session without a seat, which goes by logind's word.
- **Known limits:** a compositor told to name its socket otherwise; a program that draws on the console with no display server; one that moves to another network namespace after it began to listen, which no display server does by itself (the kernel then lists its socket nowhere the search reads); a second desktop started in the user's manager while an ordinary one of the same user is logged in. An `Xvfb` that someone runs on a text console (a developer's tests) counts as a display server. The agent takes the display's address from the server that was found, but isn't started on an `Xvfb` (§5.2), so allies get `unmonitored_user_session` once it has run for 90 seconds in one go, or for three minutes within an hour. The same goes for an X server started with `sudo`.

Events carry the account's short name as today (ARCHITECTURE.md §3.6).

---

## 10. What the member sees

### 10.1 Toolkit: GTK 4

**Decided: GTK 4 through `gtk4-rs`,** for the status window, the enrollment window, the sign-in notice, reach out and the settings notices.

- It is in the default repositories of every target (GTK 4.6 on Ubuntu 22.04, newer elsewhere), it is GNOME's own toolkit, and Plasma's Breeze theme styles it.
- Its accessibility (AT-SPI) is built in, which the enrollment and notice windows need for screen readers.
- `gtk4-rs` is mature and MIT-licensed. The windows are few and simple, written against GTK 4.6's API so one build runs everywhere (§13.3). libadwaita isn't used, since Ubuntu 22.04's is old.

**Rejected:** Qt 6 (the Rust bindings, `cxx-qt`, are young, and Qt would be a second toolkit for GNOME users); a web view through Tauri or WebKitGTK (large, and the agent should load as little as possible, §5.3); `iced`, `egui` and Slint (accessibility is incomplete or the licence needs checking against the AGPL, and none looks native); `zenity` or `kdialog` run as helpers (not installed everywhere, and the windows need more than they offer).

### 10.2 Tray or status menu

GNOME shows no tray by default. Ubuntu enables its AppIndicator extension, Fedora and Arch don't. So (decided):

- **On GNOME:** Faro's GNOME Shell extension (§7.1) shows a top-bar indicator with the same lines and items as the Mac and Windows menus (`faro_platform::ui::StatusMenu`): the status line and what to do, the website blocking lines, "Open Faro", "Reach out to my allies…", "Show the monitoring notice…", "Report a problem…", "About Faro…". The agent publishes the menu on the session bus; the extension only draws it and sends back which item was chosen. On Ubuntu, the agent doesn't also publish a StatusNotifierItem, so there is one icon.
- **Elsewhere** (KDE, Xfce, Cinnamon, sway with waybar): a **StatusNotifierItem** with a D-Bus menu, from the agent, through a small pure-Rust implementation (the `ksni` crate, to be confirmed in task T16b). GTK 4 has no tray API, which is why the tray isn't GTK.
- **Everywhere, including when neither shows:** an app-grid entry, **Faro** (`org.faro-project.Faro.desktop`), opens a status window with the same lines and actions. On GNOME with the extension off, or on a bar with no tray, that is the way in, and the sign-in notice says so.
- As on the other computers, nothing in it stops, pauses or hides monitoring.

### 10.3 Enrollment and its approval: polkit

- **The link:** `faro://enroll?…` is registered as `x-scheme-handler/faro` by Faro's desktop file, whose `Exec` is `/usr/lib/faro/faro-agent open-url %u`. That short-lived process hands the link to the agent already running in the session through the agent's session-bus name (`org.faro-project.Agent`), as `open-url` does on Windows. "Enroll this computer…" in the menu does the same without a link.
- **The window:** the same steps as on a Mac (`faro_agent::enroll::run_flow`): instance and code, the instance name for the member to confirm, then approval.
- **Approval (decided):** a polkit action, **`org.faro-project.enroll`**, shipped in `/usr/share/polkit-1/actions/org.faro-project.policy` with `allow_active` set to `auth_admin` (an administrator's password, every time, never kept) and `allow_any` and `allow_inactive` set to `no`. The service implements `SystemApprover` on Linux by calling polkit's `CheckAuthorization` with the agent's process as the subject (its pidfd where the system's polkit takes one, else pid, start time and uid) and `AllowUserInteraction`. The session's polkit agent shows the password dialog: GNOME Shell itself, KDE's polkit agent, or on sway a polkit agent the member must have running (L10). The dialog's message names the instance's host on its own line, as on a Mac (`enroll_server::approval_prompt`), if polkit's message substitution from the call's details works on every target (L10). Ubuntu 22.04's polkit is older (0.105) than Fedora's and Arch's; the `.policy` format is the same, its rules for who counts as an administrator differ (to be confirmed, L10).
- **Without a polkit agent:** the window says so and gives the command (`sudo faro-service enroll '<link>'`), which exists.
- The `authorization` bytes in the IPC's `Enroll` request are unused on Linux (zeros): the approval is bound to the connection the service is answering.

### 10.4 Sign-in notice, reach out, settings notices

- **Sign-in notice:** a GTK window at each session start with the service's text (`faro_agent::notice`), as on the other computers.
- **Reach out:** the confirmation and its answer, as on a Mac and Windows (GROUPS.md §8.3).
- **Settings notices:** where a Mac opens a System Settings pane, Linux has no common settings page for screen sharing. "Faro can't see the screen" gets a **Share the screen again** button that opens the portal dialog (§6.5), and the extension's notice a **Turn it back on** button that calls `EnableExtension`.

---

## 11. State, keys, logs and the problem report

| What | Where (decided) | Notes |
|---|---|---|
| State directory | `/var/lib/faro`, 0700 root | systemd's `StateDirectory`. The existing `StateDir` checks (owner, mode, no symbolic links) apply as on a Mac |
| Device key | `/var/lib/faro/device.key`, 0600 root | A file, as on macOS and Windows today. TPM2 is out of scope (decided) |
| Per-account state | `/var/lib/faro/accounts/<uid>/` | The restore tokens, one per desktop (§6.5), the first block-list notice marker |
| Configuration | `/etc/faro/service.toml` | A configuration file of the package, kept on upgrade (`config.rs` already defaults to it) |
| Sockets | `/run/faro/`, 0755 root | `RuntimeDirectory`. `config.rs` defaults to `/run/faro/agent.sock` |
| Service log | The systemd journal | `journalctl -u faro-service`. The service writes to stderr when `JOURNAL_STREAM` says it runs under systemd; journald rotates. At `info`, no titles or addresses are logged, as today. On Ubuntu the first account is in the `adm` group and can read the system journal; nothing in it at `info` is private |
| Agent log | `~/.local/state/faro/faro-agent.log`, 0600, rotated at 5 MiB, three kept | As on a Mac (`~/Library/Logs/Faro`). The installed agent writes it itself (the folder is 0700), panics and what a failed helper process printed included; if it can't, it runs on without. Titles and addresses are never logged at `info` |
| Problem report | `sudo faro-service diagnose` | Adds on Linux: `systemctl status`, the unit's last journal lines, the package's name and version (`dpkg-query`, `rpm -q`, `pacman -Q`), the kernel and distribution (`/etc/os-release`), the sessions with their type and desktop, the portal and PipeWire versions, and the invoking account's agent log. It goes to that account's Desktop (from `SUDO_UID` and its `xdg-user-dirs`), else its home, written and read with the existing no-symbolic-link rules. Never the key, the outbox or frames, as today |

---

## 12. Updates

### 12.1 The choice

| | A project repository (apt, dnf, pacman) | **Faro's own signed path (`faro-update`), decided** |
|---|---|---|
| Who chooses the version | The project's repository, at the member's next `apt upgrade` | The instance's channel (`stable`, `stable-1`, a pin) |
| Through the instance | No: the computer talks to the project's server | Yes: the instance mirrors and serves it; air-gapped instances work |
| Version floor | Root can install any older version from the repository | The updater never goes below the running version, and the package's own version is checked (§12.3) |
| "Held back" check | None: the repository serves or doesn't | Unchanged: a client offered nothing for 7 days past its metadata's expiry reports its update check failing |
| Second layer if update keys leak | The repository's OpenPGP key | A project package key (§12.2) |
| When it installs | When the member runs updates, or `unattended-upgrades` (Ubuntu), `dnf-automatic` (Fedora, off by default), never on its own (Arch) | Every few hours, like the Mac and Windows services |
| Work | Three repositories to host and sign | One more `Installer` and three package formats |

**Decided: Faro's own path,** with no repository for now. The rest of Faro already relies on it, the instance chooses the channel, it works for air-gapped instances, and it keeps Linux in step with the other computers. A repository would be a second channel that disagrees with the instance's pin, which ANDROID.md §11 already warns about for F-Droid.

**How it installs** (`LinuxInstaller`, decided):

1. The release lists three client targets per architecture, with the platforms `linux-deb`, `linux-rpm` and `linux-pacman` (the `platform` field is a free string matched exactly, so this needs no change to the signed format; `os_version()` returns `None`, so `min_os` isn't checked). The service picks its format from how it was installed (the package database that owns `/usr/lib/faro/faro-service`).
2. Steps 1 to 4 of PROTOCOL.md §8.2 unchanged: root rotations, timestamp, targets, length and BLAKE3.
3. `check_package` (§12.2): the project's package signature and the version inside the package.
4. `install` starts a one-shot transient unit, `faro-update.service`, with `systemd-run`, so the package's own scripts can stop and restart `faro-service` without killing the install (the macOS update job, `org.faro-project.update`, for the same reason). It runs the distribution's own tool on the verified file, so dependencies resolve from the distribution: `apt-get install ./faro_<v>_amd64.deb`, `dnf install ./faro-<v>.x86_64.rpm`, `pacman -U --noconfirm faro-<v>-x86_64.pkg.tar.zst`. If the package database is locked (an `apt` run in progress), it waits and tries at the next check, which doesn't count as a failure.
5. Failed installs count as today (`update-attempts.json`): three failures and that version is left until the next.

### 12.2 The second layer: a project package key

On a Mac the second layer is Apple's Developer ID; on Windows, Authenticode. Linux packages have their own signatures (rpm's header signature, pacman's detached `.sig`, and nothing widely checked for a single `.deb`), each verified by a different tool against a keyring root controls. **Decided:** a **Linux package key**, an Ed25519 key of the project's, separate from the update roles and made in the key ceremony with its own entry and loss plan, signs a detached signature over each package file. Its public key is compiled into the client (like `FARO_TEAM_ID` on a Mac), never read from an update or the mirror. `check_package` verifies it, then reads the version from inside the package itself, without running anything from it: the `control` file of a `.deb` (an `ar` archive with a compressed tar), the header of an `.rpm`, the `.PKGINFO` of a pacman package. The version must equal the target's and be above the installed one; otherwise the package is rejected and reported as `integrity_failure`, as on a Mac (PROTOCOL.md §8.2 step 6). **Settled in T19:** the signature travels inside the target. The update target is the package in a small envelope (`FAROPKG1`, a format byte, the 64-byte signature, then the package file; `faro_platform_linux::pkgfile`), so the updater fetches one file as on the other computers. The signature is over a context string, the format and the package's BLAKE3, so it can't be replayed for another format. The plain packages are published beside the envelopes for the first install (§13.1). The versions are written per format: a pre-release joins with `~` for dpkg and rpm and with `_` for pacman (`0.7.0~beta.1`, `0.7.0_beta.1`), with release `1`. Faro Ally's Linux packages have no second layer in their own design ([ALLY-APP.md §13.2](ALLY-APP.md#132-updates)); if this key is signed off, they are signed with it too and the same check serves both.

### 12.3 The version floor, and when updates stop

- **The updater** never selects a version at or below the running one, and checks the version inside the package (§12.2). Unchanged.
- **A root user can install an older package by hand** (`apt install ./old.deb`, `dnf downgrade`, `pacman -U`). Root can do the same on a Mac. **Decided:** the service records the highest client version that has run in its state directory and, at start, reports a lower one as `integrity_failure` (`client version went down: 0.6.0 → 0.5.0`). Nothing else changes, and nothing in the protocol: a component string. This could serve the Mac and Windows too; it is decided for Linux first.
- **Updates that stop:** the "held back" rule is unchanged (an instance that offers nothing for 7 days past the metadata's expiry makes the check fail in the member's status). Linux adds its own ways for an install to fail: a package hold (`apt-mark hold`, dnf's `versionlock`, pacman's `IgnorePkg`; the tools refuse or skip), a dependency the distribution can't satisfy, a broken package database. Each counts as a failed install, and after three the status says the update is failing. **Telling allies** that a computer's update check is failing is not built on any platform yet and needs a protocol change ([STATUS.md](STATUS.md), "Planned"). When it is built, Linux needs nothing extra. Meanwhile allies see the client version in each `boot` event in the feed.

---

## 13. Packages, the layout on disk, and uninstalling

### 13.1 Formats and where members get them

- **Formats:** `.deb` (Ubuntu), `.rpm` (Fedora), `.pkg.tar.zst` (Arch), for `x86_64` first; `aarch64` later (§21).
- **First install:** downloaded from the instance's own page (the update layout is public, PROTOCOL.md §8.1) or from the project's GitHub Release, with `SHA256SUMS`, then installed with the distribution's tool (`sudo apt install ./faro_….deb`, `sudo dnf install ./faro-….rpm`, `sudo pacman -U faro-….pkg.tar.zst`). The member guide gives the three commands. After that, the service updates itself (§12).
- **Not now:** an apt, dnf or pacman repository (§12.1), and an AUR package. An AUR `faro-bin` that fetches the project's own package could come later as a convenience; it would only ever install, never update.

### 13.2 Layout

| Path | What |
|---|---|
| `/usr/lib/faro/faro-service`, `/usr/lib/faro/faro-agent`, `/usr/lib/faro/faro-uninstall` | The programs, 0755 root |
| `/usr/bin/faro-service` | A link to the service, for `status`, `enroll` and `diagnose` |
| `/usr/share/faro/update-root.json` | The update root of trust |
| `/usr/share/faro/models/opennsfw/`, `/usr/share/faro/domains/`, `/usr/share/faro/notices/` | The model, the domain list and the third-party notices, as on a Mac |
| `/usr/share/faro/sessions.toml` | The table of system programs the agent checks (§5.4) |
| `/usr/share/faro/pipewire/client.conf` | The agent's PipeWire client configuration (§5.3) |
| `/usr/share/gnome-shell/extensions/faro@faro-project.org/` | The GNOME Shell extension |
| `/usr/share/applications/org.faro-project.Faro.desktop` | The app-grid entry, the `faro:` handler and KWin's restricted-interface line |
| `/usr/share/polkit-1/actions/org.faro-project.policy` | The `org.faro-project.enroll` action |
| `/usr/lib/systemd/system/faro-service.service` | The unit |
| `/etc/faro/service.toml` | The configuration |
| `/var/lib/faro/`, `/run/faro/` | State and sockets (§11) |

Identifiers follow the project's reverse-DNS rule: `org.faro-project.*` for the desktop file, the polkit action and D-Bus bus names. D-Bus **interface** names can't contain a hyphen, so the agent's and the extension's interfaces are `org.faro_project.Agent1` and `org.faro_project.Shell1`.

### 13.3 One build, three packages

- **Built once** (decided), in an `ubuntu:22.04` container on GitHub's `ubuntu-24.04` runner, so the binaries need only Ubuntu 22.04's glibc (2.35) and GTK 4.6 and run on newer Fedora and Arch. Built on the runner itself, they would need the runner's newer glibc and fail on 22.04.
- **Packaged three times** from the same files with **nFPM**, which writes `.deb`, `.rpm` and Arch packages from one description (its Arch support is to be confirmed in task T20), with each distribution's dependency names: systemd, polkit, GTK 4, PipeWire's client library, and the kernel's nf_tables (BLOCKING.md §10a). No X library: the X11 backend speaks the protocol itself (§6.1).
- **Checked** by a `check-packages.sh` in CI (§17).

### 13.4 Package scripts

- **After install or upgrade:** `systemctl daemon-reload`, then `enable --now faro-service` on first install, `try-restart` on upgrade. The service starts the agents itself (§5.2), so nothing runs as the user. The member is told to log out and in once on GNOME (§7.1).
- **Before removal** (not before an upgrade: dpkg's `prerm` with `remove`, rpm's `%preun` with `$1 = 0`, pacman's `pre_remove`): `faro-uninstall --from-package`, which does what the Mac's `faro-uninstall` does: stop the service, `faro-service goodbye`, `faro-service restore-dns` (DNS settings back, the nftables table gone), stop every agent.
- **If the goodbye can't be delivered** (decided): with dpkg and rpm, the script fails, so the removal stops and nothing is removed. The message says to try again online, or to set `FARO_UNINSTALL_FORCE=1` to remove Faro anyway, which leaves allies with a missed check-in, like `faro-uninstall --force` on a Mac. pacman carries on after a failed `pre_remove` (to be confirmed, L19), so on Arch the result is the forced one.
- **Purge** (`apt purge`, and on rpm and pacman whatever the removal leaves): the state directory, the configuration and each account's agent log.

### 13.5 What allies see when someone uninstalls with root

- Through the package manager or `faro-uninstall`, online: **"Faro was uninstalled from Laptop-X"** (urgent `goodbye`), before anything is removed.
- Forced, offline, or by hand (`systemctl disable --now`, deleting files, a reinstall of the operating system): a **missed check-in** after the grace period, with the last known state. The same as on a Mac or Windows PC.
- Stopping the service and starting it again later: the gap shows as unmonitored time, and the agents' absence as tamper if sessions were open.

---

## 14. Detection and ONNX Runtime

- **The same model and policy** as on a Mac and Windows: OpenNSFW int8, CPU only. The release job takes the model from the macOS job's build, as the Windows job does, since the int8 bytes are pinned to GitHub's `macos-15` runner ([DEVELOPMENT.md](DEVELOPMENT.md#the-image-model)).
- **ONNX Runtime linked statically** into `faro-service`, as on a Mac: the static Linux build the `ort` crate's build script names (ONNX Runtime 1.22.0 for `ort` 2.0.0-rc.10), fetched and checked by digest by an `installers/linux/fetch-onnxruntime.sh`, with its licence and notices. Never a system copy found by pkg-config, never downloaded by the build script. Which glibc that build needs, and that it links in the `ubuntu:22.04` container, are to be confirmed in task T20. If it doesn't, the fallback is building ONNX Runtime from source in that container.
- **Missing, altered or unloadable model:** an urgent `integrity_failure`, as today.
- **Speed:** the target is the same (under 80 ms per frame on CPU); measured on real laptops in L20.

---

## 15. Server, protocol, IPC and web app changes

**Wire changes (need sign-off), listed on their own:**

- **W1.** `TamperSignal::UnsupportedDesktop { desktop }` (§8.3). Optional.

**Not wire changes, but conventions others rely on:**

- Update targets with the platforms `linux-deb`, `linux-rpm` and `linux-pacman` (§12.1). The mirror prefetches by platform already; nothing changes there.
- New `permission` strings (`screen_cast`, `gnome_shell_extension`, `gnome_shell_extension_unavailable`) and `integrity_failure` components (§8.2), which the web app words.
- A session type and desktop in the report's account label (§8.4): an additive field in the report body, read only by the web app.

**IPC (agent and service ship together, append-only variants):**

- `AgentMsg::ScreenCastToken` and `ServiceMsg::ScreenCastToken` (the restore token, §6.5).
- The session's type and desktop in `Hello` (§8.4).

**Web app:** the Linux device card ("Laptop-X, Linux"), the words in §8.2, and W1's words if it is signed off. The computers page links the three packages (STATUS.md lists "Installer link in the web app" as planned for every platform).

**Server:** nothing. `Platform::Linux` is accepted already.

---

## 16. Threat model differences

Stated plainly, and the same in the ally guide:

- **Root can do anything,** as on every computer. Allies learn about an uninstall by `goodbye` or by a missed check-in.
- **Without root, a technical member has more room than on a Mac.** The capture path depends on programs that run as the member (§5.4). Faro checks that they are the system's programs and reports what it finds, but a member who replaces PipeWire or the portal with a program that feeds Faro other pictures may not be caught. On X11, any program the member runs can read and change what Faro sees. Redefining the monitors no longer takes anything out of the picture, but a very large panned screen still loses detail (§6.1).
- **The service runs agents on the session's own display only** (§5.2). What a member can still do about that is listed there.
- **GNOME depends on Faro's extension** for the app in front, the status icon and the block screen. Turning it off is reported, and so is a copy of the member's own in its place. A GNOME release it doesn't list yet, or that breaks it, is reported as the extension being unable to run, until Faro catches up.
- **What runs inside GNOME Shell can deceive the agent.** Extensions share one JavaScript program, and members may install any. Another one can change what Faro's says, or answer in its place, on the connection the agent believes. Faro can't tell. Nor does the agent report a program that held `org.gnome.Shell` before it started: no app and no title are known then, and only the log says so.
- **Wayland asks the member to consent** on GNOME (and on KDE's fallback). Declining, or not answering, is reported. A desktop change that drops the grant asks them again, and is reported when they haven't approved within ten minutes (§6.5). Until then neither the agent nor the service says anything, so a member who swaps monitors to lose the grant gains those ten minutes, and no second ten before captures have worked again ten times in a row, also not by logging in again or restarting the computer. After them the usual threshold applies, five failed captures in one login. L1 shows how often that happens.
- **A monitor swapped for another is noticed within half a minute** on GNOME, not at once: until the next look, the last picture of the one that is gone can still be sent as a good capture (§6.6). On KDE's portal it isn't noticed.
- **A stream's picture can still be a lie.** The agent makes sure that a stream is linked to its monitor's node and that the node still answers (§5.4). It doesn't check who made that node, or that the PipeWire it talks to is the system's (T18).
- **A lock can still be claimed falsely, within bounds** (§7.3). On X11 a script that the system's own Python runs passes for a screen saver, because its program is a file of root's. Where nobody can be asked (sway, i3, or a member who took `org.gnome.Shell` before the agent started, which the log records) the hint alone counts. In each case what bounds it is the core: a lock is believed without limit only while the session is idle, which the hint can't show then, and letting go of it now and then doesn't renew it. In the long run a false one hides at most a fifth of the time the computer is used without a real pause; each pause of five minutes without input allows it about seventeen minutes more, and watching without touching anything is not bounded (ARCHITECTURE.md §3.7). A member can also switch the display off in software (`PowerSaveMode` is theirs to set) while they look at it some other way, such as remote desktop; the agent then reports the display as off.
- **On KDE a real lock over a playing video is not believed for ever** (§7.3). KWin 5.27 says nothing of idleness while a window that keeps the screen on is open, also behind the lock screen. After about eleven minutes the core takes the lock for a false one, asks for captures again, and KWin gives none while it is locked, so after five that failed the service tells allies that capture fails (`capture_failing`). It is the service that counts these: the agent's own signal is about one screen that fails while another is captured. The parts were seen apart: a core test for the disbelief and the alert (`capture_stall.rs`), and on KWin an agent whose captures behind the lock all failed (§19). A service that believes the lock doesn't ask. The same goes for a KWin that offers no idle interface. An ordinary lock stays believed. The agent knows of it only some two seconds after it began, so a capture can still be asked for in that time; it fails, and what it leaves waiting in KWin is cleared at the next capture (§6.3).
- **On KDE, too, a member can switch a screen off in software** (`org_kde_kwin_dpms` answers any program). KWin then draws nothing on it, and turns every screen on at the first input on real hardware (its source; not seen). Something that shows the desktop elsewhere, such as remote desktop, might still be used; that was not tried.
- **A program that holds `org.gnome.Shell` when the agent starts hides a monitor left out of the share** (§7.3). The agent then finds no GNOME Shell to ask which monitors there are, and guesses none; its log records that the name is held by another program. Taking the name later changes nothing for the agent that is running, but one that is started again (the member can end it, which is reported) looks for the shell afresh.
- **Browser addresses are best effort** (§7.2). Detection on the frame and the title doesn't depend on them.
- **The instance still sees only ciphertext and headers.**

---

## 17. Testing

### What CI can cover

On GitHub's `ubuntu-24.04` runners, which have `sudo`:

- **Everything above the OS,** with `faro_platform::synthetic` and the fakes, as today.
- **logind, polkit, the portal and the GNOME and KWin interfaces as protocols:** tests start a private `dbus-daemon` and serve fake `org.freedesktop.login1`, `org.freedesktop.portal.ScreenCast`, `org.gnome.Mutter.IdleMonitor`, `org.faro_project.Shell1` and `org.kde.KWin.ScreenShot2` objects (with `zbus`), to drive the agent's state machines: a token restored, refused, declined; a stream stopped; a monitor missing; the extension's name owned by the wrong process.
- **X11 for real, on Xvfb:** capture with and without MIT-SHM, per-monitor cutting (Xvfb with several screens or RandR monitors), `_NET_ACTIVE_WINDOW` set by the test, XScreenSaver idle where Xvfb has it, the X11 block screen window's placement, and the GTK windows opening.
- **Wayland clients, headless:** Weston's headless backend for the GTK windows and the agent's `wl_output` listing. Headless sway (wlroots' headless backend) for the wlroots backend, layer-shell, foreign-toplevel and capture, and KWin's virtual backend for the KWin script and `ScreenShot2`, if they run on the runner (to be confirmed in task T24; neither is promised).
- **The launcher and the peer check for real:** the test creates a user, the service (under `sudo`) starts an agent as that user, and a second program of that user tries to connect and is refused; `TracerPid` and `PR_SET_DUMPABLE` checked.
- **nftables for real,** inside a new network namespace (`sudo unshare -n`): the table, the counters, removal when the owning socket closes.
- **systemd-resolved, carefully:** a dummy link (`ip link add … type dummy`) whose DNS the test sets and restores, never the runner's own links. NetworkManager isn't on the runner: its backend is tested against a fake over D-Bus.
- **The boot clock:** reads, and the boot id's format. Not suspend.
- **Packages:** built, linted (`lintian`, `rpmlint`, `namcap`), and installed, upgraded and removed in `ubuntu:22.04`, `ubuntu:24.04`, `fedora` and `archlinux` containers (no systemd running there, so the scripts' `systemctl` calls are checked as calls), and file modes and owners checked.
- **The updater's Linux installer:** `check_package` against real packages built in the job, signed with a throwaway package key; `install` against a fake `systemd-run`.

### What CI cannot cover

Real GNOME and KDE sessions: the portal dialog, restore tokens across restarts, reboots, docking and updates, the screen-sharing indicator, the GNOME Shell extension in a real shell, KWin's restricted-interface check, AT-SPI with real browsers (and their Snap and Flatpak builds), the tray in each panel, the block screen following a moving window, polkit's dialog and its agents, lock, idle and display state from real desktops, suspend and hibernate, several sessions and user switching, remote sessions, NVIDIA's driver, the cost of an open stream, the self-updater against real package databases with `unattended-upgrades` running, and DNS under real NetworkManager with VPNs. Each is a spike (§18) and is listed again, when the code exists, in the release's "not yet tested on real computers" list, as BETA.md §4 does for Macs.

---

## 18. Spikes: what to confirm on real desktops

The people writing the code can't run a Linux desktop. Each spike is written for a person who can. The machines: Ubuntu 22.04 (GNOME 42, Wayland and Xorg), Ubuntu 24.04 (GNOME 46), a current Fedora Workstation (GNOME) and Fedora KDE, Kubuntu 22.04 (Plasma 5.24), Arch with GNOME and with Plasma 6, Arch with sway. A laptop with an external monitor helps L1, L13 and L15. Spike programs (small `examples/` in `faro-platform-linux`, like the macOS probes in DEVELOPMENT.md "Testing without real hardware") are written in phase A so that each spike is "run this, do that, write down what it prints".

| # | Question, and what to do | If the answer is bad |
|---|---|---|
| L1 | **GNOME portal persistence.** On each GNOME machine run the portal probe: approve once with "remember". Then restart the probe; log out and in; reboot; unplug and plug a monitor; lock and unlock; suspend and wake; press Stop in GNOME's indicator. Each time, note whether a dialog came back, whether frames kept coming, and whether the indicator stays on while the stream is open. Where can the grant be revoked in Settings? | Seen on a headless GNOME 46 (§19): a lock ends the share, and it is restored after the unlock with no dialog; the token is refused only while a monitor it shared is unplugged, and never adds one that was plugged in. If docking or an update drops the grant, `wayland_token_lost` waits 10 minutes for a new approval (built, §6.5); if a reboot does, it has to do so there too. If restore doesn't work on GNOME 42, Ubuntu 22.04's GNOME session asks at every login and the member guide says so |
| L2 | **KDE portal persistence:** the same as L1 with `xdg-desktop-portal-kde` on Plasma 5.24, 5.27 and 6 | KDE relies on `ScreenShot2` (L3) alone, or Plasma 5.24 is listed as asking at every login |
| L3 | **KWin `ScreenShot2`:** with the package's desktop file installed, does the probe, started by root into the session as §5.2 does, capture each screen and the whole workspace with no prompt on Plasma 5.24, 5.27 and 6? Which methods exist on each? Is anything shown to the member? | Use the portal on KDE too (L2) |
| L4 | **The portal and a program started by root:** does `xdg-desktop-portal` accept a `ScreenCast` session from a process the service started in its own scope in the user's slice? Which application name does the dialog show? Does the restore token work for it? Compare with the same probe started from a terminal. (Started by hand as an ordinary user, on GNOME 46: accepted through the helper of §6.5, the dialog names no app, the token works) | Start the agent through the user's systemd manager as a transient unit the service watches, and accept the weaker trust in §5.2's rejected options, or register the app id with the portal's host registry where it exists |
| L5 | **Starting the agent from root:** which variables each desktop puts in the user's systemd manager environment (`systemctl --user show-environment`), whether the GTK window, the session bus, AT-SPI and PipeWire work with only those, and with `GSK_RENDERER=cairo`. Check that a second terminal of the same user can't attach `gdb -p` to the agent on Ubuntu, Fedora and Arch (and note `kernel.yama.ptrace_scope`). List what GTK 4 loads from the home directory (`strace -f -e openat`) | Add the missing variables to the allowed list, with checks; if GTK loads code from home, move the windows into a separate, untrusted helper process (§20) |
| L6 | **The GNOME Shell extension:** installed system-wide, is it seen without logging out? Does `EnableExtension` from the agent turn it on, on GNOME 42 (old format) and 45 or later (new format)? Does the Extensions app's master switch turn it off, and is that visible? Can it report the focused window and draw a panel over a browser window that follows it when moved, resized, maximised and made full screen? Does the top-bar menu work on Ubuntu next to its AppIndicator extension? | If the master switch can't be watched, poll its setting. If drawing over a window is unreliable, cover the whole monitor (`Placement::WholeScreen`) |
| L7 | **KDE active window and block screen:** load the KWin script over D-Bus on Plasma 5.24, 5.27 and 6; does it report each focus change with class, caption and pid? Does a layer-shell surface placed with margins over the browser window stay over it when the window moves? | Cover the monitor with layer-shell instead of following the window |
| L8 | **Idle, lock, display off,** on GNOME and KDE: does logind's `LockedHint` follow locking, and does `PowerSaveMode` follow the display, on a real desktop (both seen on headless ones, §19)? Do KWin's idle time and its screens' state (§7.3) hold on Plasma 5.24 and 6 and with real monitors? | Treat KDE as never idle and its display as on, with the bounds the core already applies |
| L9 | **Browser addresses through AT-SPI,** on GNOME and KDE, Wayland and X11: Firefox (Ubuntu's Snap, Fedora's rpm, Flathub), Chrome, Chromium (Ubuntu's Snap), Brave, Edge. With accessibility switched on by the probe, is the address or `DocURL` readable, how fast after a tab change, at what CPU cost? Does pressing the Back button through AT-SPI work? | Browsers that don't expose it are "browser without extension" with no address; blocking there is layer 1 only (BLOCKING.md §10a). Go back becomes a hint |
| L10 | **polkit approval:** does `CheckAuthorization` for `org.faro-project.enroll`, with the probe's process as subject, show the password dialog on GNOME, KDE and sway (with `polkit-gnome` running)? Does the message show the instance's host from the details? Which accounts count as administrators on Ubuntu 22.04's polkit 0.105 versus newer? Does a standard account need an administrator's name and password? | Fixed message text naming no host, and the host shown in Faro's own window just before |
| L11 | **DNS:** BLOCKING.md §10a's spike K9 (NetworkManager's global DNS, systemd-resolved, `resolv.conf`, VPNs, browsers' own resolvers) | As in BLOCKING.md |
| L12 | **nftables:** BLOCKING.md §10a's spike K10 (coexisting with firewalld, ufw and Docker; the owner flag) | As in BLOCKING.md |
| L13 | **Clocks:** on two laptops, record `boot_id`, `CLOCK_BOOTTIME` and `CLOCK_MONOTONIC` before and after a suspend of 10 minutes (s2idle and deep where the firmware offers both) and after a hibernation | If `CLOCK_BOOTTIME` misses a kind of sleep, count it as a restart for the unblock delay (BLOCKING.md §7) |
| L14 | **X11:** capture on Ubuntu 22.04 and 24.04 Xorg sessions and Xfce, with two monitors at different scales, with NVIDIA's own driver; `_NET_ACTIVE_WINDOW` on GNOME Xorg, KDE X11 and Xfce; XScreenSaver idle | Note per driver in the member guide |
| L15 | **Several monitors under the portal:** does GNOME's or KDE's dialog let the member choose every monitor, or the whole desktop? What happens to the session when a monitor is added? | The notice explains how to choose every screen; a missing monitor stays `capture_failing` |
| L16 | **Sessions:** user switching on GDM and SDDM (two accounts, one at the screen); GNOME Remote Login (headless) and xrdp. Are the sessions listed with the right `Active`, `Remote` and `Type`? Can the portal dialog be answered in a remote GNOME session? | Remote GNOME sessions use whatever capture works there; if none, `capture_failing` or W1 |
| L17 | **sway:** which of `ext-image-copy-capture-v1` and `wlr-screencopy` it offers, foreign-toplevel, layer-shell, `ext-idle-notify-v1`, and how to tell that swaylock is up | wlroots stays later, or covers sway only |
| L18 | **Hidden windows:** does any KDE or GNOME feature keep an app's window out of a screen capture? Does DRM video in Firefox or Chrome come out black? | If one exists, a `window_hidden_from_capture` producer for it |
| L19 | **Packages and the self-updater:** install, upgrade, remove and purge on each distribution; an update installed by the probe's `systemd-run` path while `unattended-upgrades` holds the lock; a package hold; pacman's behaviour when `pre_remove` fails | Adjust §12.1 and §13.4 |
| L20 | **Cost:** CPU, memory and battery for an hour with the portal stream open at one frame a second, `ScreenShot2` per capture, ONNX per frame, on a mid-range laptop | Lower the stream's rate further, or open it per capture and accept the indicator's timing leak (§6.2) |
| L21 | **Tray:** the StatusNotifierItem on Ubuntu GNOME, Fedora GNOME (expect nothing), KDE, Xfce and sway with waybar | Rely on the app-grid entry and the sign-in notice |
| L22 | **Later, not before phase A:** can the service read the scan-out buffer through DRM (`drmModeGetFB2`) on Intel, AMD and NVIDIA, with tiled formats and overlay planes, cheaply enough to hash it now and then? | The cross-check (§5.4) stays out |

---

## 19. Phases and tasks

### Phases

| Phase | Contents | Needs a real desktop? | Exit |
|---|---|---|---|
| **0: Spikes** | L1 to L21 (§18), with the probes from wave 1 | Yes | Spikes answered, this doc at v0.2 |
| **A, wave 1** | Everything that can be built and tested in CI: the platform crate's skeleton, the boot clock, logind over D-Bus, the launcher and peer check, the service's Linux paths and journal logging, the unit and polkit files, DNS and nftables, X11 capture and context on Xvfb, the portal client against a fake, the IPC token messages, the GTK windows, the tray, the updater's Linux installer, the build and the packages, the probes | No | CI green; packages install in containers |
| **A, wave 2** | GNOME (the extension, the portal backend tuned by L1 and L4), KDE (`ScreenShot2`, the KWin script, layer-shell), AT-SPI, the block screen, the Linux tamper producers, the web wording | Spikes first; then hand testing | A pilot member on Ubuntu or Fedora GNOME |
| **B: Hardening** | Fixes from the pilots; remote sessions; the version floor; docs | Yes | Linux in the beta list (BETA.md) |
| **C: Later** | `aarch64`; the DRM cross-check (L22) if signed off | Some | |
| **D: wlroots** | sway first (L17) | Yes | |

### Tasks

Each is sized for one agent in one session. Task numbers are names, not an order: the waves and the "Depends on" column give the order. "Files" names where the work goes. Models follow the rule: Opus for the service, privileges, blocking and anything security-sensitive; Sonnet for UI, CI and packaging; Haiku for guides.

**Wave 1 (no real desktop needed):**

| # | Task | Depends on | Files | Model |
|---|---|---|---|---|
| T1 | `faro-platform-linux` crate skeleton: the agent-platform constructor (returning "unavailable" backends), layout constants (§13.2), `LinuxBootClock` (§8.5) wired into `runtime/blocking.rs` | Sign-off of §21 | new `crates/faro-platform-linux`, `crates/faro-service/src/runtime/blocking.rs`, `Cargo.toml` | Opus |
| T2 | logind over D-Bus: list and watch graphical sessions per session (`logind:<id>`), replacing the file parsing; keep its grouping tests | T1 | `crates/faro-service/src/source/sessions.rs`, `crates/faro-platform-linux/src/logind.rs` | Opus |
| T3 | The agent launcher: start, restart and stop one agent per session as the user, checked environment, transient scope, pidfds; replace a found agent | T2 | new `crates/faro-service/src/source/linux_agents.rs`, `runtime/mod.rs` | Opus |
| T4 | `PeerPolicy::Spawned`: the recorded pid, `SO_PEERPIDFD` where available, the executable and its modes, `TracerPid`; the agent's `PR_SET_DUMPABLE`; tests with a created user under `sudo` | T3 | `crates/faro-ipc/src/peer.rs`, `crates/faro-service/src/source/ipc.rs`, `source/codesign.rs`, `crates/faro-agent/src/main.rs` | Opus |
| T5 | The service's Linux integration: config defaults, journal logging, `is_installed`, the integrity loop (file modes, unit drop-ins, the agent's tracer), `timerfd` clock-change detection, the unit file and its hardening, tmpfiles | T1 | `config.rs`, `logging.rs`, `cli.rs`, `runtime/`, new `installers/linux/faro-service.service` | Opus |
| T6 | polkit: the `org.faro-project.enroll` policy file and `SystemApprover` on Linux, with a fake polkit authority in tests | T4 | `crates/faro-service/src/enroll_server.rs`, `crates/faro-platform-linux/src/polkit.rs`, `installers/linux/org.faro-project.policy` | Opus |
| T7a | DNS: the backend detection, `resolv.conf` and systemd-resolved backends of `SystemDns`, the watchers (inotify, D-Bus), cache flush (BLOCKING.md §10a) | T1 | `crates/faro-platform-linux/src/dns/`, `crates/faro-service/src/runtime/dns/mod.rs` | Opus |
| T7b | DNS: the NetworkManager backend (global DNS drop-in, reload, upstreams from its D-Bus) | T7a | `crates/faro-platform-linux/src/dns/nm.rs` | Opus |
| T8 | `DohFirewall` on nftables over netlink, an owned table with counters; tests in a network namespace | T1 | `crates/faro-platform-linux/src/nft.rs` | Opus |
| T9 | X11 backend: capture (MIT-SHM, per RandR monitor), foreground, idle, DPMS; Xvfb tests; the X11 probe | T1 | `crates/faro-platform-linux/src/x11/` | Opus |
| T10 | Session state: `LockedHint`, `IdleSinceHint`, `PrepareForSleep`, the sleep clock difference, Mutter's `IdleMonitor`; fakes on a private bus | T1 | `crates/faro-platform-linux/src/session.rs` | Sonnet |
| T11a | Portal client: `CreateSession`, `SelectSources` (persist mode 2), `Start`, restore, the token round trip through the agent, the rules of §6.5 and §6.6, against a fake portal; the portal probe | T1, T12 | `crates/faro-platform-linux/src/portal.rs` | Opus |
| T11b | PipeWire frame reader: one low-rate stream per monitor, memory buffers only, newest buffer on demand, frames zeroized; a test with PipeWire's test source if it runs on the runner | T11a | `crates/faro-platform-linux/src/pipewire.rs` | Opus |
| T12 | IPC: `ScreenCastToken` both ways, stored per account in the state directory; the session type and desktop in `Hello` and the report label | T1 | `crates/faro-ipc/src/messages.rs`, `crates/faro-service/src/source/ipc.rs`, `crates/faro-core/src/report.rs` | Opus |
| T16a | GTK 4 windows: status window, enrollment, sign-in notice, reach out, settings notices; `run_with_ui` for Linux; opens on Xvfb and headless Weston in CI | T1 | `crates/faro-platform-linux/src/ui/`, `crates/faro-agent/src/main.rs` | Sonnet |
| T16b | Tray: StatusNotifierItem with a D-Bus menu; the agent's session-bus name and `open-url`; the desktop file | T16a | `crates/faro-platform-linux/src/ui/tray.rs`, `installers/linux/org.faro-project.Faro.desktop` | Sonnet |
| T19 | Updates: `LinuxInstaller` (`check_package` with the package key and the version inside each format; install through `systemd-run`), the format choice, the version floor record | Sign-off of P3 to P5 | `crates/faro-service/src/update/`, new `update/linux_pkg.rs` | Opus |
| T20 | Build and release: the `ubuntu:22.04` container build, `fetch-onnxruntime.sh` for Linux, nFPM packages for the three formats, the package key's signature (throwaway in dry runs), targets in the layout | T5 | `installers/linux/`, `.github/workflows/release.yml`, `release/` | Sonnet |
| T21 | Package scripts and `faro-uninstall` for Linux: install, upgrade, remove, purge, the goodbye rule (§13.4); `check-packages.sh` with container installs | T20 | `installers/linux/scripts/`, `installers/linux/faro-uninstall` | Sonnet |
| T22 | `diagnose` on Linux (§11), with the existing safe reading and writing in a user's home | T5 | `crates/faro-service/src/diagnose/linux.rs` | Opus |
| T23 | The probes for the spikes, one `examples/` program per spike that can have one | T9, T10, T11a | `crates/faro-platform-linux/examples/` | Sonnet |
| T24 | CI: a `test (linux)` extension with Xvfb, a private bus, network-namespace tests under `sudo`, headless Weston, and sway and KWin headless if they run; the package job | T9, T20 | `.github/workflows/ci.yml` | Sonnet |

**Wave 2 (after the spikes it names):**

| # | Task | Depends on | Files | Model |
|---|---|---|---|---|
| T13 | KDE: `ScreenShot2` capture and the KWin focus script; portal fallback | L2, L3, L7, T11b | `crates/faro-platform-linux/src/kde/` (as built, the script is compiled into the agent, `kde/front.js`, and not a packaged file under `installers/linux/kwin/`: §7.1) | Opus |
| T14a | The GNOME Shell extension, both formats: focus, the top-bar menu, the block screen surface, on the session bus | L6 | new `installers/linux/gnome-shell-extension/` | Sonnet |
| T14b | The agent's side: enable the extension, check its name owner, the menu and focus clients, `permission_revoked` when it is off | T14a | `crates/faro-platform-linux/src/gnome.rs` | Opus |
| T15 | AT-SPI: switch accessibility on, read the address per browser, reduce it, press Back; `permission_revoked` when it is switched off | L9 | `crates/faro-platform-linux/src/atspi.rs` | Sonnet |
| T17 | The block screen: X11 window, layer-shell surface (KDE, wlroots), the GNOME extension's surface; in Faro's look, with Go back and **Reach out to my allies…**, as on a Mac and Windows | T14b, T15, L6, L7 | `crates/faro-platform-linux/src/block_screen.rs` | Opus |
| T18 | Linux tamper and context producers: §8.1's context signals, the session-service checks of §5.4 (name owners, the service reading their environment) | T4, T14b | `crates/faro-platform-linux/src/tamper.rs`, `crates/faro-service/src/source/` | Opus |
| T25 | Web app: the Linux device card, the words of §8.2, W1's if signed off, the package links | T18 | `web/src/lib/feed/describe.ts`, `web/src/routes/computers/` | Sonnet |
| T26 | W1 `UnsupportedDesktop`, if signed off: proto, IPC mirror, `agent_tamper` | Sign-off of W1 | `crates/faro-proto/src/body.rs`, `crates/faro-ipc/src/messages.rs`, `crates/faro-service/src/source/agent_tamper.rs` | Opus |
| T27 | Guides: a Linux section in MEMBER-GUIDE.md (install, the portal dialog, logging out once on GNOME, the standard account), ALLY-GUIDE.md's Linux wording, DEVELOPMENT.md's Linux sections, STATUS.md and BETA.md updates by their owners | T21, T25 | `docs/` | Haiku |

**Phase D:** T28, the wlroots backend (capture, foreground, idle, layer-shell), after L17: `crates/faro-platform-linux/src/wlroots/`, Opus.

### Status (2026-12-12)

Built ahead of the spikes, on the owner's word, on a Windows computer: the Linux code was **type-checked** for `x86_64-unknown-linux-gnu` (`cargo check` and `cargo clippy` with a stand-in C compiler, so nothing was linked) and the platform-independent half of each module was **tested** (parsing, checks, decisions). None of it has been linked into a Linux program or run on a Linux computer. The `test (linux)` CI job builds and tests it for real once Actions runs again. Where a spike's answer matters, the code takes this design's expectation and says so in a comment.

| Task | Status | Where |
|---|---|---|
| T1 | Done | `faro-platform-linux` (`layout`, `boot_clock`, `desktop`, `unavailable`), `runtime/blocking.rs`, the agent's `native_platform` |
| T2 | Done; run against a stand-in logind since 2026-12-25, never against a real one | `logind.rs` (D-Bus list and watcher, per-session rules and tests), `display_server.rs` (a desktop in a session logind doesn't call graphical); `source/sessions.rs` reads it instead of `/run/systemd/sessions` |
| T3 | Done; run with the real agent and the service's IPC source since 2026-12-25, with a stand-in logind and no systemd | `source/linux_agents.rs` (one agent per session, back-off, what is left of old agents stopped, nothing started while stopping), `launch.rs` (as the user, `setsid`, a transient scope, pidfds, limits on what systemd may take), `session_display.rs` (the session's own display), `agent_env.rs` (the environment); started from `cli.rs`'s Linux `run` |
| T4 | Done | `PeerPolicy::Spawned` in `source/ipc.rs` and `linux.rs` (recorded pid, `SO_PEERPIDFD`, the running file, its modes, `TracerPid`); `PR_SET_DUMPABLE` in the agent; the check for debuggers each minute in `source/linux_agents.rs`. The tests with a created user (`tests/linux_launcher.rs`) need root and are skipped in CI |
| T5 | Done, except tmpfiles | `logging.rs` (journal), `cli.rs`'s Linux `run` (integrity loop: file modes, unit drop-ins, the agent's tracer; `timerfd` clock changes; the version floor), `installers/linux/faro-service.service` with its hardening weighed in comments. The unit's `StateDirectory` and `RuntimeDirectory` make tmpfiles unnecessary |
| T6 | Done, except the fake authority in tests | `polkit.rs` (subject, `CheckAuthorization`, cancel on timeout), `enroll_server.rs` (the subject bound from the socket's peer), `installers/linux/org.faro-project.policy` |
| T7a, T7b, T8 | Not done | Need BLOCKING.md §10a's spikes (L11, L12) and the netlink and D-Bus backends; not started |
| T9 | Done (2026-12-22), run on Xvfb and Xorg's dummy driver, not on a desktop | `x11/`: `capture.rs` (shared memory, one frame per monitor, by the CRTCs since 2026-12-26, `GetImage` without it), `foreground.rs` (the window in front, its program and title), `session.rs` (idle time, DPMS, logind's lock hint), `X11Tamper` (a monitor that keeps failing), wired into `LinuxPlatform::agent_platform` for sessions of type `x11`. Tests: `tests/x11_xvfb.rs`, and `tests/x11_agent.rs`, which runs the agent's real loop on an Xvfb screen. Not in T9: the browser's address (T15), the block screen and Go back (T17), the status icon (T16b) |
| T10 | Done (2026-12-25), run on a headless GNOME Shell 46 and KWin 5.27 and with two X11 screen savers; not on a desktop, nor through a real sleep | `session.rs`, `session/`: `LockedHint` confirmed by the desktop, idle time and its source, Mutter's `PowerSaveMode`, `PrepareForSleep` and the two clocks (§7.3); `SessionFacts`, a handle for other parts of the agent to know when the session is locked, asleep or in use. Tests: `tests/session_fake.rs` (stand-ins for logind, GNOME Shell, KWin and screen savers, and the agent's real loop), `tests/x11_dpms.rs` (a stand-in X server that can switch its display off). KDE's idle time and dark screens: `wayland/` (`conn.rs`, a connection to a compositor that is checked, kept and made again, which the wlroots backend can use; `idle.rs` and `displays.rs`, the rules; `watcher.rs`, what is asked of KWin; `plasma.xml`, Faro's own description of KDE's interfaces). Tests: `tests/wayland_fake.rs`, with a stand-in compositor (`tests/common/wayland.rs`) |
| T11a | Done (2026-12-22) as far as it could be run: against a stand-in portal and, as an ordinary user, a headless GNOME Shell 46; not on a desktop | `portal/`: `helper.rs` (the process that talks to the portal for the agent, `faro-agent portal-share`: §6.5), `wire.rs` and `channel.rs` (what the two say to each other, over a socket pair), `proto.rs` (names, request and session paths, the streams of a share), `rules.rs` (§6.5: when a token is lost, a decline, asking again, restoring on purpose), `client.rs` (the conversation, in the helper: `CreateSession`, `SelectSources` with persist mode 2 and the restore token, `Start`, `OpenPipeWireRemote`; answers taken only from the portal's owner), `mod.rs` (the backend the agent uses: one share held open, the token to and from the service, `permission_revoked` and `wayland_token_lost`, a monitor that keeps failing). Wired into `LinuxPlatform::agent_platform` for GNOME on Wayland, and as the fallback for KDE on Wayland (T13). Tests: `tests/portal_fake.rs`, `tests/portal_agent.rs`. A monitor the share leaves out counts as a display that fails (§6.6), on GNOME only: the layout is asked of Mutter's `DisplayConfig` over D-Bus when a share is made and every 30 seconds, not read from the agent's own Wayland connection as §6.6 says, so nothing new is linked. **Not in it:** Faro's own window before the dialog (T16a), asking the portal again when a monitor is added (§6.6: it is reported, the dialog is not brought back), the same check on KDE, the portal's name-owner check of §5.4 (T18), the app in front on KDE (since built, T13) |
| T11b | Done (2026-12-22), run against a private PipeWire and GNOME Shell 46's screen cast, PipeWire 1.0.5 only | `pipewire.rs`: one stream per monitor held open, at most one frame a second asked for, memory buffers only, the newest buffer read on demand straight into a frame at its final size (`pixels.rs`, shared with X11), a stream that stops streaming ends the share so it is made again. Tests: `tests/pipewire_stream.rs`. A compositor that offers only GPU buffers is a failed capture, not tried. Builds need `libpipewire-0.3-dev` and libclang |
| T12 | Half done (2026-12-22) | Done: `ScreenCastToken` both ways (`faro-ipc`, protocol version unchanged), kept per account and desktop by the service in `accounts/<uid>/screencast.json` (`faro-service/src/screen_cast.rs`, `source/ipc.rs`), carried by the agent (`faro_platform::RestoreTokens`, `faro-agent/src/run.rs`); a declined share is reported as `permission_revoked` with `screen_cast`. Not done: the session type and desktop in `Hello` and the report label |
| T16a, T16b | Not done | GTK 4 needs its C libraries to build; the tray crate considered (`ksni`) is under a licence `deny.toml` doesn't allow |
| T19 | Done | `update/linux_pkg.rs` (`LinuxInstaller`, the policy for `FARO_LINUX_PACKAGE_KEY`), `pkgfile.rs` (the envelope, the version inside each format), `install_cmd.rs` (the tool's command line, `systemd-run`, which format is installed, a busy database), `update/mod.rs` (the platform `linux-deb`, `linux-rpm` or `linux-pacman`), `version_floor.rs` |
| T20 | Partly done | `installers/linux/build-packages.sh`, `nfpm.yaml.in`, `fetch-onnxruntime.sh` (pins from ort-sys's `dist.txt`), the `seal-package` example, `release/build-layout.sh` accepting the envelopes, `third-party.sh linux`. Not done: the release workflow job. Never run |
| T21 | Partly done | `installers/linux/scripts/`, `faro-uninstall`, `check-packages.sh` (container installs). Never run |
| T22 | Done | `diagnose/linux.rs`: the unit, its journal, the sessions, the packages, the distribution, the agent log, the Desktop from `xdg-user-dirs` |
| T23 | Partly done | `examples/x11_probe.rs`, for spike L14; `examples/portal_probe.rs`, for L1, L2, L4 and L15 (the share, the token kept in a file between runs, each frame's size and average colour; never the token or a pixel); `examples/kde_probe.rs`, for L3 (each screen's frame, the time it took, whether KWin or the portal gave it) and, with `--front`, for L7 (the app in front each time it changes, the title only with `--titles`); `examples/gnome_probe.rs`, for L6 (the app in front through the extension, the title only with `--titles`, the signal when the extension is off). `examples/session_probe.rs`, for L8, L13 and L16 (each change of the lock, the idle time and its source, the display and the time slept; with `--sessions`, logind's sessions, no account names) |
| T24 | Partly done | The `test (linux)` job runs the X11 tests on Xvfb, and the portal and PipeWire tests on a private `dbus-daemon` and a private `pipewire` (the job installs `libpipewire-0.3-dev`, `libclang-dev`, `pipewire` and `dbus-daemon`). The headless GNOME Shell and KWin (`crates/faro-platform-linux/rigs`) and the service in a session on them (`crates/faro-service/tests/linux_session.sh`) run by hand only. The network-namespace and package jobs are not added |
| T13 | Done (2026-12-22) as far as it could be run: on a headless KWin 5.27.11, not on a desktop | `kde/`: `proto.rs` (KWin's names, its list of screens, its pictures checked against what it said), `rules.rs` (which process is KWin; when the portal takes over and when KWin is tried again), `client.rs` (the calls, with time limits), `helper.rs` (the short-lived process that makes the call KWin checks, `faro-agent kwin-capture`), `mod.rs` (the capture backend the agent uses), `front.js` (the KWin script) and `front.rs` (loading it, hearing it, loading it again; the app in front and its title, §7.1). Wired into `LinuxPlatform::agent_platform` for KDE on Wayland, the app in front also when the portal captures. What it shares with GNOME's app in front is `front.rs`, one level up. An agent on Linux that stops now waits up to 1.5 seconds for its desktop to be told (`faro-agent/src/platform.rs`): before, the process was gone before the script was unloaded. `installers/linux/org.faro-project.Faro.desktop`, in the package's list of files (no package has been built); it is hidden from the app grid and opens no links yet. Tests: `tests/kde_fake.rs`, `tests/kde_front.rs`. **Not in it:** a signal for a program that pretends to be KWin (T18) or that keeps unloading the script (§7.1), the browser window's place on the screen for the block screen (BLOCKING.md §10a), Plasma 5.24 and 6 |
| T14a | Partly done (2026-12-22): the focus part, run on GNOME Shell 46, 50 and 51 | `installers/linux/gnome-shell-extension/`: `esm/` for GNOME 45 and later, `legacy/` for 42 to 44 (the same code under other imports; **never run**). It tells the agent which window is in front and when that changes, and answers only an agent the service started, by the caller's control group, so window titles don't become readable by every program on the session bus (§7.1; run as an ordinary user with the agent hidden on 2026-12-23, in groups made by hand). Not done: the top-bar menu, the block screen surface, and installing it: the packages don't carry it yet, and one directory holds one copy, so something has to choose the copy for the computer's GNOME |
| T14b | Partly done (2026-12-22), run against a stand-in shell and a headless GNOME Shell 46, 50 and 51 | `gnome.rs`: the extension's name is believed only while the connection that holds `org.gnome.Shell` holds it and that process runs `/usr/bin/gnome-shell`; it must have been loaded from the package's directory; `EnableExtension` once, when the shell first knows it; the app in front (named by the file its process runs) and its title; `permission_revoked` with `gnome_shell_extension` once it has been off for ten seconds of a session in use, and with `gnome_shell_extension_unavailable` when it can't run, or for five minutes refuses the agent or isn't loaded (2026-12-26). Not reported: one the shell has never seen, and a session bus, or a shell on it, that is gone, as at a logout. The service takes that signal from an agent (`agent_tamper.rs`). Wired into `LinuxPlatform::agent_platform` for GNOME on Wayland. Tests: `tests/gnome_fake.rs`, `tests/gnome_extension.rs`, and the app in front in `tests/portal_agent.rs`. Not done: "back on" (the agent has no message for it), telling the member to log out and in anywhere but in the log, the menu client, a held name that isn't the shell's as a tamper signal (T18), the `sessions.toml` table of §5.4 (the shell's path is built in) |
| T25 | Started | The words for a declined or stopped screen share and for the GNOME Shell extension turned off or unable to run (`web/src/lib/feed/describe.ts`, `now.ts`, `linux.test.ts`). Not done: the Linux device card, the package links |
| Rest of wave 2, T28 | Not done | After their spikes |

**What was run for T9 (2026-12-22),** on a Linux computer with no desktop: the tests above against Xvfb (a 24-bit and a 16-bit screen, two monitors defined through RandR, a server that stops and is replaced, the app in front and its title, idle time ended by a key press); by hand with `x11_probe`, Xorg with its dummy driver and two real RandR outputs, side by side (two frames) and mirrored (one); and the release build of `faro-agent` started with the environment the service would give it, against a stand-in for the service, which got the screen as one 768 by 432 frame. With `XDG_SESSION_TYPE=wayland` and the same `DISPLAY`, the agent reported a failed capture and read nothing from the X display. Pointed at Xwayland (23.2, under headless Weston) as if it were an X11 session, the capture was refused, saying the display is Xwayland. **Not run:** anything on a real desktop (L14): a compositing window manager, monitors at different scales, NVIDIA's driver; a display switched off, since neither Xvfb nor the dummy driver can do DPMS; a locked screen (logind's hint needs a desktop); and the agent started by the service itself, which needs root and systemd.

**What was run for T11a, T11b and T12 (2026-12-22),** on a Linux computer with no desktop (Ubuntu 24.04, as root in a container). **As root, the portal took the agent's own calls. For an ordinary user it refuses them,** so at that time nothing below held for a member; "What was run for the portal helper" has the same runs as an ordinary user, with the helper:

- **The tests.** `portal_fake.rs` drives the backend against a stand-in portal on a private session bus: a first share and its token, a restore by token with no dialog, the same display ids after a restore, a decline, a lost token reported once (and a first dialog never called one), a forged answer from another program ignored, a share the desktop stops, a deliberate restore that loses no capture, a monitor that goes dark, a portal that is missing or too old, waiting for the service's token. `pipewire_stream.rs` reads real streams from a test monitor on a private `pipewire`: colours and positions, six pixel formats, padded rows, 2560 by 1440 down to 768 by 432, two monitors, a source that goes away, PipeWire itself going away. `portal_agent.rs` runs the agent's real loop with the real portal client and the real reader against both stand-ins and a stand-in service. The service's side (the token file, its limits, the two messages) is tested in `faro-service` and `faro-ipc`.
- **A real GNOME, by hand.** GNOME Shell 46.2 run headless (`--headless --wayland --virtual-monitor 1280x720`) with `xdg-desktop-portal` 1.18.4, `xdg-desktop-portal-gnome` 46.2, PipeWire 1.0.5 and WirePlumber, logind stood in for by `python-dbusmock`, the dialog pressed through AT-SPI. The portal reported `ScreenCast` version 5. With `portal_probe`: the first run showed GNOME's "Share Screen" dialog with "Remember this selection" ticked; after **Share**, a token came back and each capture gave one 768 by 432 frame of the 1280 by 720 screen, none of it black; the second and third runs restored with the token in about 0.1 s with **no dialog**, with the same display id; **Cancel** gave `permission denied: screen_cast`. GNOME handed back the same token on a restore, where §6.5 expected a new one each time; the code keeps whichever it gets. With the debug build of `faro-agent` and a stand-in service: the first start sent the token to the service and then frames; later starts, given the token by the service, shared with no dialog and their first capture worked.
- **Recovery, by hand, same setup.** With a share open and a capture every second: killing `xdg-desktop-portal-gnome` left the portal calling the session open while the stream was gone. Captures failed for the ten seconds it takes to call a stream stopped, then the share was restored by token with no dialog. Killing and restarting `xdg-desktop-portal` itself lost no capture. Thirty captures over a minute on one share: the probe's memory went from 27.9 MB to 29.2 MB.
- **Spike L5's PipeWire half, PipeWire 1.0.5 only:** with `PIPEWIRE_CONFIG_DIR` set to a directory holding the packaged `client.conf`, the agent captured as usual and did not read a `client.conf.d` drop-in under `~/.config/pipewire`; without the variable it did read it.

**What was run for T13's capture (2026-12-22),** on the same computer: `kwin_wayland --virtual` 5.27.11 (Ubuntu 24.04), drawing in software, on private buses, without the rest of Plasma. KWin and the agent ran as an ordinary user (`nobody`), which is what brought out the two hidden-process findings (§5.4, §6.3). The container can't grant the capability Ubuntu gives `kwin_wayland`, so it was given another one (`cap_sys_nice`), which hides its file in the same way; it was also run with none.

- **The tests.** `kde_fake.rs` drives the backend, with the real helper process, against a stand-in KWin on a private session bus: two screens with their colours, sizes and ids, the call made by another process, a screen that fails reported and never black, pictures shorter, longer or differently shaped than announced, a KWin that never answers or stops halfway, a refusal that brings in the (stand-in) portal and KWin taking over again, a refusal that passes, a KWin without the interface, an unreadable list of screens, a KWin that restarts, a program that isn't KWin, a helper that does nothing.
- **With the packaged desktop file,** and the debug `faro-agent` at `/usr/lib/faro/faro-agent`: a stand-in service got two frames, 768 by 432, at each of four captures. No dialog; `NotRequired` as the permission.
- **With `kde_probe`,** the probe named in a desktop file: two 1280 by 720 screens in 0.2 to 0.3 s a round; one of 2560 by 1440 at scale 2 in 0.4 s; three of 3840 by 2160 in 2.2 s (a debug build, mostly scaling). A test window showed in the frames. A screen switched off, on again, and one rotated between rounds gave one frame, then two with the same ids, then an upright frame, with no failed round.
- **Without a desktop file:** KWin refused at once. The first capture failed after 2 s, the second went to the portal, both with the probe and with `faro-agent`.
- **The fallback did not give a picture.** With `xdg-desktop-portal` 1.18.4 and `xdg-desktop-portal-kde` 5.27.11, the portal refused the probe, which hides itself as the agent does (§6.5). A process that doesn't hide itself got as far as KDE's dialog, which came up without its contents because Plasma's own parts were missing, and nobody could answer it. So no share has been made through KDE's portal. (The refusal is gone since the portal helper; the dialog is as it was. See below.)
- **What KWin checks** (from its source and by trying): `Exec` with arguments, `Exec` naming a symbolic link and `NoDisplay=true` are all accepted; `NotShowIn=KDE`, and a same-named file in the member's own directory, are refused. With two desktop files for one program, KWin allowed it in 2 of 6 starts. Closing the pipe early, at any point, left KWin running.

**Not run for T13:** a real Plasma desktop; Plasma 5.24 or 6; a screen that is off (a locked one was run on 2026-12-25: no answer, a failed capture; see below); mirrored screens; a real graphics card; whether a real desktop shows anything at a capture (headless, nothing could be seen; KWin's source has nothing that would).

**What was run for the portal helper (2026-12-22),** on the same computer, with the whole session and the agent as an ordinary user (`nobody`), and the agent hidden as §5.3 has it (its `/proc/<pid>/exe` could not be read by that user; the helper's could):

- **The failure first.** The debug `faro-agent` as it was, on headless GNOME Shell 46 with `xdg-desktop-portal` 1.18.4: no dialog, and "the screen-cast portal failed: CreateSession: org.freedesktop.DBus.Error.AccessDenied: Portal operation not allowed: Unable to open /proc/1474/root" at each try.
- **The tests.** `portal_fake.rs`, `portal_agent.rs` and `kde_fake.rs` go through the real helper process. New: the calls come from another process, whose arguments and environment hold no token; a helper that can't be started, does nothing, says nonsense, says too much, never answers, hangs, or is killed under an open share (restored by the token); the agent stopped or killed with the share open and with the dialog showing (no helper left, no session left on the stand-in portal); a program that isn't the agent. `portal/wire.rs` and `channel.rs` have their own.
- **`faro-agent` with the helper, on the same GNOME, a stand-in service:** the dialog showed; after **Share** the service got the token and a 768 by 432 frame at each capture. The next start, given the token, shared with no dialog and its first capture worked. **Cancel** gave `permission denied: screen_cast`. No token was in the agent's log at its most detailed setting. The helper used 13 MB of memory. `portal_probe`, which now hides itself too, gave the same: shared 0.1 s after a start with a token.
- **The dialog names nobody:** "An app wants to share your screen. Choose what you'd like to share."
- **Two monitors, one left out:** the agent saw it (so Mutter answers a hidden agent), the service was sent `capture_failing`, and the chosen monitor went on. With both chosen, two frames each time and nothing reported.
- **Recovery.** `xdg-desktop-portal-gnome` killed under an open share: five failed captures in 12 s, then the share was restored with no dialog. `xdg-desktop-portal` killed and started again a second later: no capture lost, no dialog. The helper killed: restored in 2 s with no dialog and no capture lost (one every 2 s).
- **The agent killed** (SIGKILL): the helper was gone within 0.3 s, and GNOME's stream with it.
- **A bug of GNOME's:** `xdg-desktop-portal-gnome` 46.2 crashes when a program takes its request back while the dialog shows, however it does so (a Python program that closed the request, closed the session or just left: seven of seven). So an agent that stops at that moment takes the desktop's portal backend with it. Without the helper it would be the same, since the agent's own connection would close; nothing here can avoid it.
- **PipeWire 1.0.5** counts the agent's connection as the portal's process, with the access WirePlumber gives the portal's clients.
- **KDE's fallback,** on headless KWin 5.27.11 with no desktop file: KWin refused, the agent went to the portal on the second capture, and the portal (`xdg-desktop-portal-kde` 5.27.11) no longer refused. As before, KDE's dialog failed to load its contents, since Plasma's own parts are missing there (seen in the backend's log; the accessibility bus showed no dialog to press), so it could not be answered and there was no picture. The helper was gone when the agent stopped.

**Not run for the portal helper:** a desktop a person uses; any portal but 1.18.4 or GNOME but 46; a share completed on KDE, so also not KWin taking over again from a real one (the stand-in tests cover it); the restore every four hours, except with a short interval in the tests.

**What was run for the X11 screen and the apps' names (2026-12-26),** on a Linux computer with no desktop and no graphics card. Installed for it from Ubuntu 24.04's packages: `xfwm4`, `kwin-x11`, `xserver-xephyr`; unpacked only: `xwayland` 22.1.1 of Ubuntu 22.04, `torbrowser-launcher`, `layer-shell-qt`.

- **A redefined monitor.** Xorg with its dummy driver and two outputs (1920 by 1080, 1280 by 1024), then `xrandr --setmonitor x 10/10x10/10+0+0 DUMMY0`. The probe built before the change captured 10 by 10 pixels and the second monitor; built after it, both monitors whole (768 by 432 and 768 by 614). `tests/x11_xvfb.rs` has the same on Xvfb, with 30 thin strips as well; it fails on the old code. With `--panning` the whole area was one frame.
- **Composited desktops,** the test `a_composited_desktop_is_captured_as_it_looks`: a window of a known colour, one over the whole screen, its next picture, and the first again. xfwm4 4.18, kwin_x11 5.27 (OpenGL on llvmpipe, and `KWIN_COMPOSE=O2`) and GNOME Shell 46 (`--x11`, in the X11 rig, since it needs logind) on Xvfb as `nobody`; xfwm4 and kwin_x11 on Xorg's dummy driver as root. The same three on a screen turned by a quarter (Xephyr, `--rotate left`; the dummy driver and Xvfb can't turn). No frame was black, stale or turned the wrong way. GNOME Shell on the dummy driver was tried without logind only, where it doesn't start.
- **Xwayland 22.1.1** under headless Weston, taken for an X11 session: captured before the change, refused after it. Its output is called `XWAYLAND0`. 23.2.6, whose output was called `headless`, is refused by its extension, as before.
- **Names,** `rigs/app-names.sh`, as an ordinary user in the X11, KWin and GNOME rigs: the rigs' own `ubuntu` in all three, and `nobody` (`RIG_USER=nobody`) in X11 and GNOME. The same id and name on each, unless said otherwise:

| Program | Id | Name |
|---|---|---|
| zenity (its desktop file is `org.gnome.Zenity`, which its window doesn't say) | `zenity` | zenity |
| A Python GTK 3 script without a desktop file | `window.py` | window.py |
| A Python GTK 4 program with `org.example.Diary.desktop` | `org.example.Diary` | My Diary |
| weston-simple-shm (KWin and GNOME) | `weston-simple-shm` | org.freedesktop.weston.simple-shm |
| Weston in an X11 window (X11) | `weston` | Weston Compositor |
| A program called `firefox.real` in `tor-browser/Browser/`, saying "Something else" | `org.torproject.torbrowser` | Tor Browser |
| The same elsewhere, saying "Tor Browser" | `org.torproject.torbrowser` | Tor Browser |
| The same elsewhere, saying "firefox" | `firefox.real` | firefox |

- **A lock,** in the same runs with zenity left open: GNOME Shell's and KWin's own lock screens, and logind's hint alone on X11. No app and no title behind it, and zenity again after the unlock. The probe from before the change named `kwin_wayland` behind KWin's. The script had counted a probe that fails as "no app"; it now wants the probe's own word for that, and says so when the probe fails.
- **A lock the service doesn't believe.** As first built, the app and title stayed away for as long as logind said "locked", also after the service had stopped believing it and captured again, so a word in a title was never found. Repaired. Tests: the facts by themselves with a clock set by hand; each backend; and the agent's real loop on Xvfb with a stand-in service that goes on asking (`tests/x11_agent.rs`). All fail without the repair. In the X11 rig, a probe that goes on capturing behind the hint names zenity again.
- **Several ordinary locks (2026-12-26).** As first repaired, one request that crossed the news of a lock and another that crossed the next lock's some minutes later counted as a lock that isn't believed, and a real lock then hid nothing. Repaired in `facts.rs`. Its tests, with a clock set by hand: six locks of two minutes with one such request each, five blank screens woken at once and then a lasting one, and a script that lets go for a second every twelve; all three fail without the repair. How often a request crosses the news of a lock on a real desktop was not measured. With the repair in, `rigs/app-names.sh xvfb` and `linux_session.sh false_lock` passed again, once each, as `ubuntu` (the latter in 721 seconds).
- **The same with the installed service,** `linux_session.sh false_lock` (new), once, as `ubuntu`, in 815 seconds: the hint set while a stand-in for the mouse moved every five seconds. No captures until the service logged that the lock is in use; then they came back, and the report an ally opens names zenity, opened behind the hint, and counts the word in its title. The three ordinary legs, `x11`, `kwin` and `gnome`, passed once each with the repair in; they have no lock in them.
- **The whole of it in an X11 session,** `linux_session.sh x11` again: the installed service, the agent and the report an ally opens, which names zenity.

**Not run for these:** a real Tor Browser (its site can't be reached from there; the paths and the class are from torbrowser-launcher 0.3.7's AppArmor profile and desktop file, the Flatpak's id from its name); a real Flatpak, Snap, Java, Electron or Wine program (tests with sample desktop files only); NVIDIA's driver, a real screen that is turned or scaled; an X11 screen locker.

**What was run for T13's app in front (2026-12-22),** on the same headless KWin 5.27.11, with KWin, the programs and the agent all as `nobody`, and the agent's process hidden as §5.3 has it:

- **The tests.** `kde_front.rs` drives the backend against a stand-in for KWin's scripting on a private session bus: the window known at once and followed, no window in front, the script unloaded with the agent and its file gone, a script the member unloads, one that goes silent, another script under its name, two scripts with one number, a script that never speaks, a directory that can't be written, a call from a program that isn't KWin, a KWin that isn't the system's, a KWin that starts later and one that restarts. The stand-in makes the script's calls; it doesn't run the script.
- **Following, with `kde_probe --front`:** `weston-terminal`, `zenity` and `weston-simple-shm` were each named with their title and process as they came to the front, and on a switch between them within about a tenth of a second. A title the terminal changed was followed as fast; one changed behind another window was not reported. With every window minimized no app was named. A title of 980 emoji arrived whole.
- **Taking the script away.** Unloaded with `gdbus` as the member: the last window went on being named for 7.7 s, then the script was loaded again and the current one named. With another script loaded after it, KWin gave the new one a number already in use, so running it by number ran the other script; the agent noticed after a second and asked KWin to start every loaded script (`start`), which worked. KWin's `reconfigure`, which also starts every script, left ours alone.
- **A killed agent** (SIGKILL) left the script loaded; it made three more calls to an address nobody had, in nine seconds, and then none. The next agent replaced it.
- **KWin killed:** no app within a tenth of a second. A new KWin on the same bus was given the script and its first window was named.
- **A program that isn't KWin** (`gdbus`, calling the agent's object with the right load number) was refused.
- **`faro-agent`** (debug build, at its packaged path, a stand-in service): the service was sent the app and the title at each change next to the captures from KWin, and the same when KWin refused the capture and the agent was on the portal, whose captures failed as above. No title was in the agent's log. The first run left the script in KWin after the agent had stopped; with the wait added to `faro-agent` it was gone.
- **Plasma 6:** the script asks which names KWin has (`windowActivated` and `activeWindow`, or Plasma 5's `clientActivated` and `activeClient`). That was tried against stand-in objects in Node.js, and **never on Plasma 6**.

**Not run for T13's app in front:** a real Plasma desktop, with its panel, desktop and lock screen as windows; Plasma 5.24 or 6; a window under Xwayland (the rig's Xwayland crashes as soon as a program connects, with nothing of Faro's running, and KWin then hangs), where KWin's process number is the one the window itself gives; Flatpak and Snap apps; `kwin_wayland --replace` or a KWin that systemd restarts; suspend and wake.

**What was run for T14a and T14b (2026-12-22),** as root, who may read every process in `/proc` (see "Solved for T14" below for what that hid), same computer, same headless GNOME Shell 46.0 (started with `--unsafe-mode` so the test could leave the overview, where no window has the focus):

- **The tests.** `gnome_fake.rs` drives the agent's side against a stand-in for the shell with the extension in it: the window in front followed, an extension that is off switched on at the start, turning it off reported once and not switched back on, an extension the shell has never seen not reported, a program that takes the extension's name not believed, a forged change from another program ignored, a shell that is not the system's not believed, a shell that starts later found. `gnome_extension.rs` keeps the two copies of the extension the same code and their names the agent's.
- **Part of L6, on GNOME 46 only, the `esm/` copy.** Installed system-wide **before** the shell started, the shell listed the extension (state "initialized", not enabled), and `EnableExtension` from another program switched it on; it then held its name on the shell's own bus connection. Installed **after** the shell had started, the shell did not know it at all (`GetExtensionInfo` gave nothing): the first install does need a new login, and the agent reported nothing meanwhile. `gdbus` calling `Watch` was refused. With `gnome_probe`: a terminal, then a dialog in front of it, then the terminal again were each named with their title within a second; after `DisableExtension` no app was named, and `permission_revoked` came ten seconds later. With the debug build of `faro-agent` and a stand-in service: the service was told the app in front and its title at each change, next to the captures.

**Part of L15, same day, GNOME Shell 46 headless with two virtual monitors (1280 by 720 and 1024 by 768):** the "Share Screen" dialog offered both monitors, each to be chosen or not, with no single choice for the whole desktop. With one chosen, the agent logged that the share leaves a monitor out, the service was sent `capture_failing` after the third capture, and the chosen monitor went on being captured. With both chosen, each capture gave two frames (768 by 432 and 768 by 576) and nothing was reported. Not tried: a monitor added or removed while a share is open (the stand-in tests cover the agent's side), mirrored monitors, monitors at different scales.

**Solved for T14: the extension knows a hidden agent by its control group.** Until 2026-12-23 the extension read `/proc/<pid>/exe` of its caller to know the agent. For an ordinary user the kernel hides that file for a process that has set `PR_SET_DUMPABLE` to 0, as the agent does (§5.3 rule 3), and GNOME Shell runs as the member, so the extension refused the real agent of an ordinary member and no app in front was reported. **The runs above were made as root, who may read the file: what they say about the extension answering the agent held only for root.** The helper of §6.3 would have been wrong here, because a program that any other can start would pass the titles on to it. As built, the extension looks at the control group the service puts the agent in, and that the caller hides itself (§7.1).

**What was run for it (2026-12-22 and 23),** on the same headless GNOME Shell 46.0, with the session, the extension and the agent (debug build, a stand-in service) all as `nobody`, and the agent hidden (that user could not read its `/proc/<pid>/exe`). There is no systemd there: root made the control groups `user.slice/user-65534.slice/faro-agent-c1.scope` and `system.slice/faro-service.service` by hand in the unified hierarchy and put the agent in, as systemd would.

- **The failure first,** with the extension as it was and its list naming the debug agent: `AccessDenied`, and no app in front. The agent also asked again without a pause, 2,994 times in about 12 seconds. It now waits five seconds, and says once in its log that it is refused.
- **With the new check,** the agent in its scope: the service was sent the app and the title at each change (a terminal, its title changing, a dialog in front of it, the terminal again, another dialog). No title was in the agent's log at `debug` or in the shell's. The same with the agent in the service's own group, and with an agent moved into the scope while it ran, after the next time it asked.
- **Refused:** the same agent outside the scope; `gdbus`; a Python program, hiding itself or not; a program inside the scope that doesn't hide. `faro-agent kwin-capture` and `portal-share` started by hand end at once and never ask. While the agent was answered, every other caller was refused; an agent started after one that was killed was answered.
- **`nobody` could not get in:** writing a process of theirs into either group, or making a group beside them, was "Permission denied", also as root of a user namespace and through a cgroup mount of their own.
- **With a debugger** (this computer has no Yama, so any program may attach to another of the same user): `gdb` could not attach to the agent, could to its portal helper, and could to GNOME Shell itself. A hiding program started from the helper was answered before the extension kept to one caller at a time, and took the agent's place. It is refused now while the agent is being told; one that waited until the agent had been killed was answered.
- **Switched off** over D-Bus: `permission_revoked` for `gnome_shell_extension` ten seconds later.
- **`/proc` mounted with `hidepid=2`:** `nobody` could not read a hidden process's `cgroup` file either (tried with two plain processes, not with the shell). On such a computer the extension would refuse the agent.
- **The tests:** `gnome_extension.rs` runs the extension's own group check in Node.js on the same cases as the Rust one (skipped where there is no `node`); `gnome_fake.rs` has an agent that is refused and later answered.

**Not run for it:** systemd making the scope, so the exact line it gives is from its documentation and `launch.rs`, not seen; Yama; a distribution's own polkit rules; the pid race of §7.1; the `legacy/` copy.

**Not run for T14:** the `legacy/` copy, on any GNOME 42 to 44; the Extensions app and its master switch (only `DisableExtension` over D-Bus); an app under Flatpak or Xwayland in front; a session where the shell is restarted; Ubuntu's own extensions next to it. In that run the desktop's own "Share Screen" dialog was named as app `gnome-shell`, which is what its process runs; not looked into.

**Not run:** anything on a person's desktop, so most of L1 is still open: logging out and in, a reboot, a monitor plugged in or out, lock and unlock (since run on the headless shell: "the share and the lock" below), suspend and wake, **Stop** in GNOME's indicator (the headless shell has none), a GNOME update. Whether any of those makes `wayland_token_lost` a false alarm is unknown. Not L4 either: the agent ran in the session's own environment (since then the service has started it, into a scope that a stand-in made: see "the service in a session" below), and which name the dialog shows for it was not looked at (since then it was, for an agent started by hand: none; see the portal helper's runs). No share on KDE (L2; see T13's runs), or on any other portal backend, on a compositor that sends GPU buffers, or with two real monitors (L15; two monitors were tried on the test PipeWire only). The agent was built against PipeWire 1.0.5; the package build's Ubuntu 22.04 has 0.3.48, not tried. The macOS and Windows builds of the changed crates (`faro-ipc`, `faro-platform`, `faro-platform-linux`, `faro-agent`, `faro-service`) were type-checked only (`cargo check --all-targets` for `aarch64-apple-darwin` and `x86_64-pc-windows-msvc`, warnings as errors, with a stand-in C compiler): not linked, and their tests not run.

**What was run for the session list (2026-12-25),** on the same computer, which has no logind and no systemd:

- **Tests** (`tests/logind_fake.rs`, with a stand-in logind on a private bus, as `nobody`): the first listing; sessions that start, end, are switched away from, change their type or close; one that ends while it is read; a read that fails or lacks a property; a logind that stops answering; the bus replaced by another; a desktop that starts and stops on a text console, in a made-up `/proc`. **500 signals in a row stopped the watcher as it was before, for good,** with the old list still served as good; so did a logind that didn't answer. Both, and the failed read, fail on the old code.
- **Real display servers, by hand as root** (`real_display_servers_are_found_in_their_groups`, ignored in CI): `Xvfb` and a headless `weston` as `nobody`, in control groups made by hand and named as systemd names them.
- **The service's own program,** `faro-service diagnose --print` as root, with `python-dbusmock`'s logind: nothing for three text consoles; with a headless KWin 5.27 started in one and root's `Xvfb` in another, `type=wayland`, `agent=expected` and `type=x11`, `agent=never (root's)`; nothing again once both had stopped.
- **The choice of whom to capture** and **what counts as the screen share being revoked,** with stand-in agents and a scripted source (`source/ipc.rs`, `tests/capture_stall.rs`).

**What was run for the search that no longer holds up the list (2026-12-25),** on the same computer:

- **The problem,** with the stand-in logind and the real `/proc`: 250 processes with 19,000 open files each, in the control group of a text console's session (as root, only to put them there; an ordinary user can open as many). A login was seen after 44 to 92 seconds. With the search on its own thread it was seen after 0.21 seconds, and the console's session was marked as one that couldn't be searched.
- **Tests,** as `nobody`: a login while a search hangs, and what the hanging search counts as; a member with more open than the limit, whose earlier desktop keeps its agent and whose neighbour isn't affected (`tests/logind_fake.rs`, `display_server.rs`); an agent in such a session not counting, and the list unknown for too long (`source/ipc.rs`, with short times). The flood test now fails also when only the time limit rescues the connection.
- **`faro-service diagnose --print`,** as root, with `python-dbusmock`'s logind and processes in control groups made by hand: two accounts' consoles with 30 processes of 19,000 open files each took 3.9 seconds and were both named as too much to look through. It used to wait three seconds and then said `(none)`. It now waits up to 20, and names each session whose search isn't back by then (`agent=not known`): seen with fifteen such accounts. A listener that then moved to another network namespace wasn't found (§9, known limits).

**Not run for it:** a real logind, so the type, class, seat and signals of a real `startx`, `sway` or Plasma from a text console, and of remote sessions (L16), are from documentation; user switching in GDM or SDDM; a second seat; an agent started in a real one (since then the launcher takes the display's address from the display server: see below); the 90-second signal for root's desktop from end to end (its two halves are tested).

**What was run for the launcher and the agent's environment (2026-12-25),** on the same computer (no logind, no systemd, no display manager; kernel 6.18), as root with a throwaway account:

- **The real parts together:** the launcher as the service has it, the service's IPC source with `PeerPolicy::Spawned`, and `faro-agent` at `/usr/lib/faro`, against a stand-in logind. In an X11 session (Xorg with its dummy driver, in the session's control group) the agent was started as the account with only the service's variables, let in (the pidfd included) and captured the screen. After `kill -9` a new one was connected 0.7 s later. When the session became a Wayland one with `kwin_wayland` 5.27 (headless) in it, the agent was replaced, found the socket and "KDE" without a systemd manager to ask, and captured through KWin. When the service stopped, the agent went and none came back. This run found two faults that are fixed: the wait for an Xauthority file made the next restart slow (11 s), and was repeated after each restart.
- **`crates/faro-service/tests/linux_launcher.rs`,** with a small stand-in agent, `Xvfb` as the X server (allowed by the test, refused by default) and a function in place of systemd: a systemd that hangs, refuses or does nothing; a manager socket that never answers; a restart after a kill; a debugger on the agent and on its helper, reported with the account; an agent whose file was replaced, and a helper left in the scope, stopped before the next start; nothing started while the service stops; the member's own `Xvfb` named by the manager refused, with and without a display from logind; two sessions of one account on two displays, and further ones that would share one refused; a desktop started from a text console; the type, desktop and display changing.
- **The log,** with the agent at `/usr/lib/faro` and nothing on its standard error: `~/.local/state/faro` 0700, the file 0600; with a home it can't write to, and with none, it runs on.

**What was run after a second look at it (2026-12-25),** the same way: each of these was seen to go wrong first, and is a test now.

- **A member's own program as the compositor,** in the account's manager and named by it: an agent was started on it. It is refused; the same program as a file of root's is accepted.
- **`Xvfb` under the name `Xorg (deleted)`,** in a mount namespace the member made (`unshare -Urm`): an agent was started on it. It is refused; an `Xorg` whose file was deleted while it ran is still accepted.
- **An X11 `Display` set in a Wayland session** replaced the agent. It stays.
- **The real parts together** once more (Xorg, then `kwin_wayland`, with the instance): after `kill -9` the agent's end was unexpected and one event was sent; when the session became a Wayland one, the service's own replacement was expected and no event was sent. Before, a second one was sent for that.
- **The capture side ending on its own** now tells the launcher; that signal is tested, and the launcher obeying it in the running service was not run.

**What was run after a third look at it (2026-12-25),** the same way: the repair above asked where the process was, and not where its file was mounted. On that code an agent was started in two more cases, and is refused now in both; `a_name_from_the_members_own_mounts_is_not_believed` has them.

- **`Xvfb` mounted as `Xorg (deleted)` in the member's mount namespace, and started from outside it,** through `/proc/<pid>/root`.
- **`Xvfb` mounted as `Xorg` over a directory of the member's,** where the service, which doesn't see that mount, finds a link called `Xorg` to `/usr/bin/Xvfb`: the same file under the same name. Started from inside and from outside.
- **From a mount namespace of the service's own,** as its unit gives it, two servers of root's outside it still count: `/usr/bin/Xvfb`, and one whose file was deleted while it ran (by hand, as root, with `unshare -m`).

**Not run for it:** a real GDM, SDDM or LightDM, so which process is the X server's parent, and whether logind has the display in time, is an assumption; systemd making the scope, or its manager's private socket answering root (tested with a stand-in on the same protocol); GNOME or Plasma in a real user manager; a remote session; a kernel without `SO_PEERPIDFD`; Yama.

**What was run for the service in a session (2026-12-25),** on the same computer: `crates/faro-service/tests/linux_session.sh`, with the rigs in `crates/faro-platform-linux/rigs` (DEVELOPMENT.md has both). The installed service, as root and not a `dev` build, started the real agent in the session of an ordinary account (uid 1000), three times over: X11 (a copy of Xvfb that root installed as `Xorg`, openbox), a headless KWin 5.27.11 with the packaged desktop file, and a headless GNOME Shell 46.0 with its real portal and Faro's extension. The three passed twice in a row. (An earlier version waited too briefly for a capture and failed once in eight runs for that alone: at the shortest setting a capture can be 90 seconds after the last one, and 270 when nobody has touched the keyboard or mouse for five minutes.)

- **The login's order.** logind named the session before it had a display. The first start failed ("DISPLAY is not a local X display with a socket") or waited for the desktop's variables, and the next one worked. The agent then waited up to eight seconds more, because the service opens an account's socket only when it next lists the sessions (every five seconds).
- **In the scope.** The agent had uid and gid 1000 and the control group `/user.slice/user-1000.slice/faro-agent-c1.scope`, and the account could not read `/proc/<pid>/exe`. There, GNOME's portal took the agent's helper and the extension answered the agent; KWin took its helper too. (The scope was made by the test's stand-in, as systemd names it.)
- **The share.** The dialog was answered once. After a stop and a start of the service, and after `kill -9` of the service, the screen was shared again with no dialog, and no `permission_revoked` was sent.
- **To the ally.** A window called "xxx films": the report the ally decrypts counted at least one capture as `low` and named the app. A title alone is rated `low` and makes no `flag` event, which is what carries a title: that takes an address or the image model. So **the title itself has not been seen to arrive**; the browser's address (T15) is what can show it.
- **Refused, killed, ended:** another program of the account's and a hand-started copy of the agent were refused by pid. After `kill -9` of the agent a new one was connected about a second later. With the agent's file not executable, `unmonitored_user_session` reached the ally after 90 to 91 seconds. When logind dropped the session the agent and its helpers ended, and nothing was sent in the two minutes after. (The desktop itself was still running then, which was not noticed at the time: see the next note.)
- **`faro-service enroll`** now leaves activation to the running service (tested with systemd's answers given to it; there is no systemd here to ask).
- **On a computer in use** (later the same day). The rigs now have a network of their own: before, the X11 one failed wherever an X server had `:0`, whose second, abstract socket belongs to the network. With an X server on `:0` outside, the three passed twice in a row again. The copy of the agent must now be refused by the agent's socket itself: the enrollment window's refuses it in the same words, and that alone had satisfied the test. A service changed to let the copy in passed the old check and fails the new one.

**Not run for it:** the real systemd and logind, so also the unit's hardening (its private mounts, its system-call filter) around a service that starts agents; a user manager with a real desktop in it; a display manager; two accounts at once; Plasma's shell; a desktop a person uses.

**What was run for logging out (2026-12-25, later still),** same computer, same test. The rig's `session.sh` died at the test's SIGTERM without ending its desktop, so the logout above had only been a session dropped by logind, with the compositor, the portal and the bus still up. The script now takes the desktop with it, the test checks that the X server or compositor and everything else in the desktop's control group are gone, and there are two logouts with a login in between:

- **Both at once:** logind drops the session and the desktop ends. The agent ended, and nothing was sent in two minutes, in all three desktops.
- **The desktop first, logind 15 seconds later.** On X11 and KWin nothing was sent (on X11 the agent failed a capture, "no X display", and stayed until logind spoke). **On GNOME this sent a false `permission_revoked` for `gnome_shell_extension`:** the agent took a session bus that was gone for the extension having been turned off. Now a lost bus is neither on nor off, the time without one doesn't count towards the ten seconds, and the agent connects to a new one (`gnome.rs`, with a test in `gnome_fake.rs` that fails without the change).
- **Logging in again** (a new session of the same account, `c2`): an agent was started in it, and on GNOME the screen was shared with no dialog, by the token of the first login.
- **Found: an agent stopped while it restores a share loses the approval** (repaired on 2026-12-26: it now waits up to a second for `Start`; see "the share and the lock" below). In one run the test stopped the service a tenth of a second after a new agent had connected. The next agent's token was refused: the dialog came back, and `wayland_token_lost` was raised ten seconds later. Asked directly, the portal (xdg-desktop-portal with GNOME's 46.2) forgot the approval at `SelectSources` and wrote it down again, under the same token, only when `Start` had answered; a program that left in between got the dialog the next time, with a token that had worked a moment before. So a computer shut down, or a service updated, in that moment (about the first second of an agent) costs the member a dialog and their allies an alert. Saving the token sooner doesn't help; an agent that is asked to stop could wait for `Start` to answer first (as it now does). One that is killed can't. The test now waits for a capture before it stops the service.
- After both changes the three desktops passed twice in a row, in 437 to 546 seconds each.

**Not run for it:** a real logout. There the user's manager can keep the session bus after GNOME Shell has ended; at that time the agent would have reported the extension as off after ten seconds (from the code; not tried). Since 2026-12-26 a session bus without GNOME Shell isn't counted as that. Nor a desktop that is gone for minutes while logind lists the session, where captures go on failing.

**What was run for the session's state (2026-12-25),** on the same computer, with the desktop, the agent and `session_probe` as `nobody`, and python-dbusmock in place of logind:

- **The tests.** `session_fake.rs` and `x11_dpms.rs` as root and as `nobody`: every change reported once; a session locked before the agent started; logind and the shell hanging, failing and coming back, each without the other; a sleep reported before it and once; a `PrepareForSleep` some other program sent, which the bus does deliver, ignored; the service hearing `Session` with `locked: true` from the agent's real loop. `portal_fake.rs`: a monitor left out of the share stays so while another program holds Mutter's name, and when the shell is gone.
- **GNOME Shell 46, locked.** It has a lock screen only where GDM's version can be read; a stand-in for that one property (`GNOME_LOCK=1`) is enough, and there is no password to type. `org.gnome.ScreenSaver.Lock` set the hint, and the agent reported the lock. `SetActive(true)` puts the shield up without locking: the hint stays false, and it is not taken for a lock. On `PrepareForSleep(true)` the shell locked itself within a second, and the agent reported the sleep, then the lock.
- **The hint set by hand** (`SetLockedHint` true, no password) with the screen unlocked, on GNOME and KWin: not locked, and one line in the log.
- **A script that took all four names** (`org.gnome.Shell`, the two of Mutter's, `org.gnome.ScreenSaver`): asked by name, it said a day of idle time, a display that was off and a lock. The agent, already running, went on asking the real shell and reported none of it.
- **The display.** `PowerSaveMode` set to 3 and back to 0: off, and on again.
- **Repaired afterwards: the monitors.** The agent looked the shell up by name at each check of what the share leaves out, so a script holding `org.gnome.Shell` froze its list, and a monitor plugged in from then on was never reported. It also gave the shell up after 30 seconds without an answer, so a member could stop the shell's process, take the name and let it go on. Now the shell is remembered in both places; the tests in `portal_fake.rs` and `session_fake.rs` fail without the change. Run on GNOME Shell 46 as an ordinary user: with one of two monitors on and shared, a Python script took `org.gnome.Shell`, then the second monitor was switched on. The agent saw it left out 21 seconds later, and the service was sent `capture_failing`. Stopping the real shell's process was not tried.
- **KWin 5.27 with its lock screen** (`KDE_LOCK=1`): `GetActive` is true from the moment the lock begins, the hint only when the greeter is on the screen. A greeter that can't show (here, without `layer-shell-qt`) leaves the session unlocked for logind and for the agent. KWin sets the hint on session `auto`.
- **X11 screen savers,** on Xvfb with `xfce4-screensaver` 4.18.3 and `mate-screensaver` 1.26.2: both answer under the names above, neither set the hint in the rig, and the agent reported the lock and its end. light-locker 1.8.0 has `org.freedesktop.ScreenSaver` in its program but didn't start here (it looks for its logind session in `/proc`).
- **The service in a session** (`linux_session.sh`, as above) passed once with the change on X11, KWin and GNOME, in 431 to 538 seconds each. It has no lock in it.

**What was run for KDE's idle time and dark screens (2026-12-25),** on KWin 5.27.11 in the rig, with the desktop, the agent and `session_probe` as `nobody`:

- **The tests.** `wayland_fake.rs` as root and eight times as `nobody`: idle time over each of the three interfaces, input that ends it, a video that opens after the ten seconds, a compositor with none of them, two screens going off one after the other, a compositor that hangs and one that starts again, a socket with another program behind it, a locked session that stays idle, and a capture that leaves out a dark screen. That last one fails without the change.
- **Idle time.** It grew second by second, and a key press (`rigs/kwin_act.py key`, over KWin's own `org_kde_kwin_fake_input`) took it back to 0 within half a second. With a window that keeps the screen on, opened after the ten seconds, KWin did keep silent about a key, and idle went to 0 all the same, five seconds later.
- **KWin started by its wrapper** (`KDE_WRAPPER=1`), which then has the socket: accepted, idle as above.
- **Locked** (`KDE_LOCK=1`, `org.freedesktop.ScreenSaver.Lock`): `GetActive` at once, the hint two seconds later, and only then locked for the agent. Idle went on growing behind the lock, to 40 seconds, until a video window was opened there: then 0. KWin gave no picture while locked (`no picture in time`, five times in five). The KWin script named `kwin_wayland`, with no title, as the app in front, and a window opened behind the lock by its own name. After logind's `Unlock` everything was as before.
- **Screens switched off** (`KDE_NESTED=1`): KWin's virtual screens can't be, so KWin ran in windows of another KWin. A headless Weston doesn't serve: it has no keyboard, and KWin 5.27 crashes without one; Weston on Xvfb crashed itself. With one of two screens off nothing was reported; after `kscreen-doctor --dpms off` the service was told `DisplaySleep`, and after `on`, `DisplayWake`.
- **The service in a session** (`linux_session.sh`) passed once with the change on X11 and once on KWin, in 453 and 460 seconds.

**Not run for it:** a capture with one screen dark on the real KWin (nested without a graphics card it draws in software and then has no screenshot interface, so only the stand-in shows it); Plasma 5.24 and 6; `ext_idle_notifier_v1` version 2 and `org_kde_kwin_idle` alone on a real KWin; real monitors; a screen that Plasma itself switches off after a while.

**What was run after a check of it (2026-12-26),** the same way, as `nobody`:

- **A lock of thirteen minutes** (`KDE_LOCK=1`, `session_probe`): locked from beginning to end, with the idle time in step with it to 800 seconds, longer than the eleven minutes a lock is believed without that. This is the agent's side; that the service then goes on believing it is shown by the core's tests, with a stand-in for the agent.
- **A window that keeps the screen on for four seconds,** opened just after an "idle", with a key press in it: KWin kept silent about the key, answered the next question within the 15 seconds, and idle grew on from 14 to 26 seconds as if nobody had been there. A key without such a window took it to 0. This is the limit §7.3 names.
- **Captures asked for behind the lock** by the stand-in service: all failed. The agent sent `CaptureFailing` after the unlock, and not for these: the second screen went on giving no picture. See the next check.
- **Found in the core and repaired:** a false lock taken anew at each pause of 18 seconds was believed for the rest of every minute, all of the time in use, because one report of an untouched lock outweighed everything before it. `lock_claim.rs` now has the bound of ARCHITECTURE.md §3.7, with tests of short pauses and of 300 random patterns. And switching to another session and back no longer clears the account (`capture_stall.rs`).

**What was run after a second check (2026-12-26),** the same way, with two screens of which the second shows nothing that changes:

- **One capture a second after an ordinary lock,** nothing else behind it, then unlocked. Before the repair an agent started afterwards got the first screen only, and sent `CaptureFailing` at the third round. With it (§6.3), both screens in all ten rounds, and no signal.
- **Captures all through a lock of 40 seconds:** three rounds failed. After the unlock, before the repair, the second screen failed in every round and `CaptureFailing` was sent; with it, both screens came in every round, 23 of them, with no signal.
- **KWin asked by hand** in that state: no picture of the second screen in 2.5 seconds, then 8 by 8 pixels of it at once, then its picture at once.
- **The bound on a false lock** was given as eleven minutes more for each real pause. It is about seventeen, as after a start (`lock_claim.rs` now has a test of it).

**What was run after a third check (2026-12-26).** The check found that the test program `kde_fake` had begun to fail in about one run in twenty (8 of 155) as `nobody`, at tests that were not new. The cause was in the tests' stand-ins and not in the agent: the stand-in KWin runs inside the test process and is handed the picture's pipe over D-Bus, where descriptors arrive without close-on-exec, so a daemon or helper that another test started at that moment inherited the writing end, and the picture never ended. Every process the crate starts now gets none of the starting process's open files but its standard three and what it is handed on purpose (`child::inherit_only`: the two helpers and the launcher that starts the agent; `common::only_its_own_files` for the tests' daemons). The real agent was not affected (KWin is another process), but nothing of the root service's now reaches the member's agent, and nothing of the agent's its helpers, by being left open. Run: a unit test that fails without the rule; every test program of the crate as `nobody`; `kde_fake` 120 times in a row as `nobody` with nothing else running, 120 passed.

**Not run for the session's state:** a real logind, so also a real suspend or hibernation and the difference it leaves between the clocks (L13); a lock with a password, and one the desktop starts by itself after idling; a display that goes dark by itself; DPMS on a real X server; `session_probe --sessions` as root or with more than one session (it has listed a single stand-in session, so L16 is open); Plasma 6, Plasma on X11, Cinnamon, light-locker; any GNOME but 46.

**What was run for the extension's states (2026-12-26),** with `rigs/gnome-extension.sh` (DEVELOPMENT.md): the real shell, the real extension and `gnome_probe`, which runs the agent's code, as an ordinary user (uid 1000), with a stand-in for logind. On GNOME Shell 46.0, all of these:

- **Switched off and on:** reported after ten seconds; known again when the member switched it on; five seconds off, not reported.
- **Two locks of twenty seconds** (GNOME's own lock screen, without a password): the extension went off each time and nothing was reported, during them or after. Switched off behind the lock: reported ten seconds after the unlock.
- **Not this GNOME in `metadata.json`,** and **a broken `extension.js`:** `gnome_shell_extension_unavailable`, not "off".
- **A copy in the home directory,** the same files: GNOME Shell loaded that one. Reported as off, and none of what it said was used, until the probe was told to accept it.
- **`/proc` with `hidepid=2`:** refused; reported when it lasted (30 seconds in this run, not the agent's five minutes).
- **An update under a running shell** (a higher version in the installed `metadata.json`, and the shell's own program file replaced): an agent started after it still recognised the shell, named the app in front, and logged that the shell runs the older extension.
- **Not installed:** only the log says so. **An agent started before the shell:** its first question failed, and five seconds later it switched the extension on.

**On GNOME Shell 50.1 and 51.0** (the programs of Ubuntu's packages, laid over the same rig): switched off and on, the locks and `hidepid` on both, and the copy in the home directory on 51, with the same results. Before they were listed, 50.1 refused the extension and that was reported as unable to run. GNOME's notes on porting extensions could not be reached; what the extension uses was compared in the source of 46, 48, 49, 50 and 51.

**What was run after a check of it (2026-12-26),** the same way, on GNOME Shell 46.0. The check found two false "turned off" reports, and a third turned up on the way. All three were seen on the rig first, about ten seconds after the extension went or was switched on, and are gone since; every case above was run again.

- **A blank screen that isn't locked** (automatic locking off): once by the shell's own idle path, where only gnome-session's word that the session is idle was a stand-in's, and once by `ScreenSaver.SetActive`. For twenty seconds each time the extension was off, `GetActive` true and `LockedHint` false: nothing was reported, then or after. Switched off after that: reported.
- **A shell that waits for extensions.gnome.org** before it loads anything (a stand-in that never answers): known to the shell without a `state`, nothing reported; GNOME gave up after a minute, and the app in front was known.
- **An extension that takes 25 seconds to load:** nothing reported, and known once it had loaded.

**Not run for it:** GNOME 42 to 45, 47, 48 and 49, so not the `legacy/` copy; a blank screen and slow loading on 50 and 51; a screen GNOME blanks after a real wait, with gnome-session; systemd making the scope; a lock with a password; a refusal, or a wait for loading, of five minutes; a real package update; the extension on a real desktop, next to others.

**What was run for the share and the lock (2026-12-26),** on the same computer: GNOME Shell 46.0 without a screen, `xdg-desktop-portal` 1.18.4 with GNOME's 46.2, everything as an ordinary account (uid 1000) in the rigs' sandbox.

- **What a lock does, with a plain portal client** (part of L1). As it locks, GNOME Shell tells Mutter to allow no screen share (`inhibit_remote_access`). A headless shell leaves that call out, so it was made by hand through `Eval`. The open share ended within 10 milliseconds. Asked again with the good token, `CreateSession` and `SelectSources` succeeded, the "Share Screen" dialog came up behind the lock, and the approval was gone from the permission store: after the unlock the dialog came again. That is what the agent did at every lock before. Asked only after the unlock, the same token restored the share in about 10 milliseconds with no dialog.
- **The real agent** (a `dev` build with a stand-in service), `rigs/gnome-share.sh`, each case once in its final form and all passed:
  - `lock`: the share approved in the dialog; then the call above and the shell's own `ScreenSaver.Lock`. For fifteen seconds no dialog, nothing asked of the portal, no signal. After the unlock the share was back and captured within the 6 seconds the case allows, with no dialog. The same with the lock screen up and the session not locked.
  - `not_running`: both portal programs stopped before the agent started. The session bus started them at its first call. Stopped again while the screen was shared, the portal was started again and the share restored with no dialog.
  - `unknown_token`: `wayland_token_lost` once after ten seconds, and the share worked again when the dialog was answered.
  - `left_out`: one monitor of two chosen.
  - GNOME showed the notification before the first dialog, for the dialog that came back and for the monitor left out, and took the first away when the dialog was answered.
- **Tests,** as `nobody`, eight times in a row: `portal_fake.rs` with a stand-in portal, shell and logind (a lock, an agent started behind one, a restore on purpose that a lock puts off, time behind a lock not counting, a portal the bus starts, no token, an approval kept when PipeWire fails, a stop during a restore, the ten minutes shortened to three seconds with a changed monitor list, shell version and portal version, the notifications); `session_fake.rs`; the token store and its migration in `faro-service`.
- **The installed service and agent** (`faro-service`'s `tests/linux_session.sh`, `gnome` and `kwin`): each ran to its end once after the change, with GNOME's token kept for `gnome` and its share restored with no question after a restart and after a new login.

**What was run for its repairs (2026-12-26),** after an independent check, on the same computer and rig:

- **A monitor in the place of another,** `rigs/gnome-share.sh docked`: two virtual monitors, of which GNOME uses one at a time, always at (0, 0). With the first shared, GNOME was switched to the second. The real portal refused the token and its dialog came back. The agent saw that the monitors had changed (compared by place, as before, it did not) and the captures that failed said so; for fifteen seconds more nothing was reported, and after an approval the share worked. GNOME left the share of the monitor that was gone open, and the agent went on handing out its last picture, until the share was ended by the call a lock makes (noticed since: "monitors and PipeWire" below).
- **The lock screen without a lock,** the second half of `lock`: the service is now told that the session is locked, so it asks for no captures.
- All five cases once in their final form, as uid 1000.
- **The installed service,** `linux_session.sh gnome`, once with the repairs in: passed, with the share restored without a question after the service started again and at the second login. X11 and KDE were not run again.
- **Tests,** as `nobody`: a monitor swapped and a monitor moved, no notification where there is no portal, a share made while the monitors can't be listed, a stop while the restore is still being set up, the lock screen without a lock; in `faro-service` (`capture_stall.rs`) nine minutes of captures that wait for an approval, a lock in between, a second change after captures worked again, and after a few only. Each was seen to fail without its repair.

**What was run for a second repair (2026-12-26),** after another check:

- **Ten minutes for the account, not for each login** (`capture_stall.rs`, as `nobody`, with the clock moved by hand): nine minutes of captures that wait for an approval, then a new login, or a restart of the service. Both gave ten more minutes before the repair. Now allies are told in the second login. Another account has its own ten minutes, and ten captures that worked give them back, also over two logins.
- **Notifications that hang** (`portal_fake.rs`, as `nobody`): an agent told to stop waited two seconds for them, longer than it has, before it closed the share. Now it closes it at once.
- **On the GNOME rig,** as uid 1000, `rigs/gnome-share.sh` with `left_out` and `unknown_token`, once: both passed, with GNOME showing the notifications. The other cases and the installed service were not run again, and the count over logins has not run with a real agent.

**What was run for monitors and PipeWire (2026-12-26),** on the headless GNOME Shell 46 with its real portal (46.2), PipeWire 1.0.5 and WirePlumber 0.4.17, as uid 1000, with two virtual monitors of different sizes. The first two points used `examples/portal_probe.rs`, the rigs after them the real agent (`dev`, with a stand-in service).

- **What a restore with the token does** (part of L1), with a "remembered" share. No dialog, and exactly the monitors shared before: when nothing changed, when a monitor was added since, when one was added and removed, when the two changed places, when a shared one was removed and put back meanwhile. The dialog came back when a shared monitor was missing. After an approval without it, putting it back brought no dialog and no picture of it: an approval names its monitors, and nothing adds one but another dialog. GNOME leaves the stream of a monitor that is switched off open with its last picture, and the same stream goes on when it is switched on. When two monitors changed places GNOME ended the share.
- **Another program at PipeWire, before the repair.** `pw-metadata` moved a stream to the other monitor. `Pause` on one node froze that monitor's picture for good, with the stream still "streaming". A stopped PipeWire, WirePlumber or portal froze nothing, for twelve seconds each: GNOME hands its buffers to the agent directly.
- **After it,** `rigs/gnome-share.sh streams`: the stream stays where it is; one linked to the other monitor by hand is ended, and the share is made again; a paused node's picture changes again; a stopped PipeWire is "PipeWire does not answer", and good again after `SIGCONT`. A screen on which nothing moved gave 36 good captures in 80 seconds and never failed.
- **Monitors that come and go,** `rigs/gnome-share.sh plugged`, `left_out` and `docked`: a monitor plugged in is asked for after half a minute, declined at no cost to the first, asked for again a minute later and approved, with both captured. Unplugged, its last picture was not handed out 35 seconds later, nothing was reported and no dialog came; plugged in again it was captured in the same share. A lock while the question was open ended the first share only; its own token restored it, and the question was answered afterwards. Two shares were open at once, and the first one's token stayed good. A monitor swapped for another at the same place was noticed at the next look. The older cases (`lock`, `not_running`, `unknown_token`) passed too.
- **What went wrong on the way.** With captures two seconds apart, a stream that no longer answers held the lock so long that the monitors were not looked at for 47 seconds: the look now takes its turn. When the agent withdrew its question at a lock, `xdg-desktop-portal-gnome` crashed (it does when a program goes away while its dialog shows) and no share worked until it was started again: the question now stays.
- **Tests,** as `nobody`, eight times each: `pipewire_stream.rs` (with a real WirePlumber, also a stream that sends nothing, damaged and empty buffers, a frozen one beside a still one, a stopped daemon) and `portal_fake.rs` (unplugged and back, plugged in and approved, declined, approved without the new monitor, not remembered, swapped, all swapped, a lock beside the question, one stream that stops).
- **The installed service from end to end,** `crates/faro-service/tests/linux_session.sh gnome`, twice, passed. The agent it started could open its second PipeWire connection (its log, now kept with the others, has no complaint).
- **After a second look** (2026-12-26), three repairs. A screen that changed by chance while its picture was waited for made the agent believe that the compositor sends pictures again, and on one that doesn't, the next still screen counted as failed; this was seen on the test PipeWire, and no desktop is known to do it. The waits between two questions counted time behind a lock. A second share that was approved was lost when the first ended in the second it took to open. Each has a test, seen to fail without its repair, and run as `nobody` eight times. On the GNOME rig, as an ordinary user, `rigs/gnome-share.sh` with `still` (new), `streams`, `left_out` and `plugged` passed: a still screen's picture came 13 to 27 milliseconds after its stream was started, every time, the agent knew after the third, and a minute of captures of two still monitors had no failure. The other cases and the installed service were not run again.

**Not run for this:** a dock, a cable or any real monitor; mirrored monitors; GPU buffers; PipeWire 0.3.48 (Ubuntu 22.04) and WirePlumber 0.5, whose Lua policy was rewritten and may treat the two properties otherwise (the watch on the links doesn't depend on it); a compositor other than GNOME 46 for the pictures that are sent again; the waits of 5 to 60 minutes at their length.

**Not run for any of these:** a real lock screen on a real seat, where the shell makes the call itself, and so how long after it the lock shows on a slow computer; a lock with a password; sleep and wake; a dock, a real monitor or a real update, so whether an update refuses a token; the ten minutes at their full length; KDE's portal; other versions of GNOME or of the portal.

**Assumptions in place of spikes** (each is a comment in the code where it matters):

- **L4** (`launch.rs`, `portal/helper.rs`): the helper of an agent started by root with `setresuid` into `faro-agent-<session>.scope` in the user's slice is accepted by the portal, as one started by hand is.
- **L6** (`gnome.rs`, the extension): an extension runs in the shell's process and owns its name on the shell's own bus connection (seen on GNOME 46, 50 and 51; assumed for the others); a window's pid as Mutter gives it is the app's own process.
- **L3** (`kde/`): Plasma 5.24 and 6 have `CaptureScreen` and list their screens in `supportInformation` as 5.27 does (if not, the portal takes over); KWin accepts the agent's helper when the service starts the agent; `kwin_wayland` is at `/usr/bin` on every target.
- **L7** (`kde/front.js`, `kde/front.rs`): Plasma 5.24 has the names 5.27 has; Plasma 6 has `windowActivated` and `activeWindow`, still gives scripts `QTimer` and `callDBus`, still lets every program load one, and puts a loaded one at `/Scripting/Script<n>` (if not, `start` runs it).
- **L1** (`portal/rules.rs`): a token the desktop no longer honours shows as the dialog coming back, which is taken for a lost token after ten seconds unanswered, or ten minutes where the monitors or versions changed; a reboot refuses no token; a real lock screen ends the share as `inhibit_remote_access` does, and shows within two seconds of it.
- **L5** (`agent_env.rs`, `launch.rs`, `pipewire-client.conf`): root may read the user's systemd manager environment over its private socket; the copied variables are enough for GTK, the session bus and PipeWire; `PIPEWIRE_CONFIG_DIR` alone keeps the member's PipeWire configuration out (seen with PipeWire 1.0.5, above; other versions assumed).
- **L8** (`session.rs`): GNOME and KDE keep logind's `LockedHint` in step with the lock screen and answer `GetActive` in other versions than GNOME 46 and KWin 5.27, where it was seen; Mutter's `PowerSaveMode` changes when GNOME itself turns the display off.
- **L8** (`wayland/`): KWin of Plasma 5.24 and 6 offers one of the idle interfaces and `org_kde_kwin_dpms` to every program, as 5.27 does (if not, idle is 0 and the display on); it runs as `/usr/bin/kwin_wayland`, started by `/usr/bin/kwin_wayland_wrapper` or making its own socket; its screens have the same names or places over Wayland as in `supportInformation`.
- **L10** (`polkit.rs`): `CheckAuthorization` with the agent's process as subject shows the password dialog in the member's session, and the message shows `$(faro.instance)`.
- **L13** (`boot_clock.rs`): `CLOCK_BOOTTIME` counts every kind of sleep, and `boot_id` changes at every boot.
- **L14** (`x11/capture.rs`, `x11/session.rs`): reading the root window shows what a compositing window manager draws, on every driver (seen without a graphics card, 2026-12-26); the desktop's locker answers on the session bus or sets logind's `LockedHint` (§7.3); a screen locked by one that does neither, such as i3lock, is captured like any other.
- **L16** (`logind.rs`): logind lists every graphical session with the right `Type`, `Class`, `Active` and `Remote`.
- **L12** (`faro-service.service`): the kernel loads nf_tables on the first request, so `ProtectKernelModules=yes` costs nothing (only matters once T8 is built).
- **L19** (`install_cmd.rs`, `scripts/preremove`): a busy package database shows as dpkg's `fcntl` lock or pacman's `db.lck`; pacman goes on after a failed `pre_remove`.

---

## 20. Considered and left out

| Option | Why not |
|---|---|
| A global systemd user unit or XDG autostart for the agent | The user controls how it starts (§5.2) |
| Mutter's private `org.gnome.Mutter.ScreenCast` or GNOME Shell's unsafe mode | Private, no compatibility promise, and goes around the desktop's consent (§4 principle 3) |
| Capturing inside the GNOME Shell extension | Code running in the compositor: a bug ends the member's whole session on Wayland, and frames would pass through JavaScript. The extension only reports and draws |
| Reading the GPU's scan-out buffer (DRM) as the capture path | Works without the session, which is its appeal, but misses overlay planes (full-screen video), needs per-driver handling of tiled formats, and isn't available in remote sessions. Kept as a later cross-check (§5.4, L22) |
| The RemoteDesktop portal | Asks for keyboard and pointer control Faro doesn't need |
| An apt, dnf or pacman repository for updates | A second channel that ignores the instance's pin (§12.1) |
| Flatpak or Snap for Faro | Sandboxed packages can't install a root service |
| IMA/EVM signatures for the agent | Not on by default on any target, and far beyond an installer to set up |
| A separate, untrusted UI process | Fewer libraries in the agent, but two processes and another channel; the Mac and Windows agents draw their own windows. Comes back if L5 finds GTK loading code from the home directory |
| Locking the GNOME extension on with dconf | Also stops the member using other extensions (open question, §21) |
| Reading browser session files for the address | Laggy, private, unstable (§7.2) |
| A TPM2-held device key | Out of scope (decided) |

---

## 21. Decisions, proposals and open questions

### Decided (2026-12-09, by the maintainer)

- **Targets:** Ubuntu 22.04 and later, the Fedora releases the Fedora project still supports (decided 2026-12-12, replacing "Fedora 39 and later", which reached its end of life in 2024), Arch Linux. GNOME and KDE on Wayland first, plus X11. wlroots later: designed for, scheduled last.
- **Out of scope:** a pause control, member settings screens, false-positive marking, a browser extension, hardware-held device keys (TPM2), and Windows on ARM.
- **Testing:** nobody writing the code can test on a real Linux desktop; CI is GitHub's `ubuntu-24.04`. So this document lists what must be confirmed by hand (§18).

### Signed off (2026-12-12, by the maintainer)

- **P1.** The service starts every agent itself, one per graphical logind session (`logind:<id>`), and accepts only the processes it started (`PeerPolicy::Spawned`) in place of a code signature. This replaces the global user unit in ARCHITECTURE.md §3.3 (§5.2, §5.3).
- **P2.** Capture per desktop: X11 directly; GNOME through the portal with a restore token and the stream kept open; KDE through KWin's `ScreenShot2` for programs its desktop file names, with the portal as fallback; wlroots through its capture protocol, later (§6).
- **P3.** Faro's own signed update path on Linux, no repository for now, installing the verified file with the distribution's tool from a `systemd-run` unit; targets `linux-deb`, `linux-rpm`, `linux-pacman` (§12.1). This changes ARCHITECTURE.md's "Linux doesn't self-update".
- **P4.** A project **Linux package key** (Ed25519, its own entry in KEY-CEREMONY.md), whose detached signature the client checks as the second layer, plus the version read from inside the package (§12.2).
- **P5.** Record the highest client version that has run and report a lower one as `integrity_failure` (§12.3).
- **P6.** A Faro GNOME Shell extension, system-wide, turned on by the agent and not locked, for the app in front, the status menu and the block screen; turning it off is reported (§7.1, §10.2).
- **P7.** The agent switches the session's accessibility on to read browser addresses through AT-SPI; switching it off is reported (§7.2).
- **P8.** GTK 4 for the windows, a StatusNotifierItem outside GNOME, and an app-grid "Faro" entry everywhere (§10).
- **P9.** polkit's `org.faro-project.enroll` (`auth_admin`, never kept) approves enrolling from the agent (§10.3).
- **P10.** The restore token is kept by the service, per account (and, since 2026-12-26, per desktop; §6.5), and `wayland_token_lost` and `permission_revoked` (`screen_cast`) are used as §6.5 says.
- **P11.** One build in an `ubuntu:22.04` container, packaged three ways with nFPM; `x86_64` first (§13.3).
- **P12.** A package removal that can't deliver the goodbye fails, unless `FARO_UNINSTALL_FORCE=1` is set, as `faro-uninstall` refuses on a Mac without `--force` (§13.4).
- **P13 (wire change).** W1, `TamperSignal::UnsupportedDesktop { desktop }`, or else rely on `capture_failing` (§8.3).
- **P14.** DNS and the encrypted-DNS firewall as in BLOCKING.md §10a (NetworkManager's global DNS when it runs, systemd-resolved otherwise, `resolv.conf` last; an nftables table owned by the service).

### Open

- **Graphical sessions as root:** built as "no agent, reported as unmonitored" (§9). Is that enough, or should an agent run as root in root's session? GDM and SDDM refuse them by default.
- **Lock the GNOME extension on** with a dconf lock, at the price of the member's other extensions?
- **The DRM cross-check** (L22): worth building later, given that it needs per-driver work?
- **Is a capture path partly run by the member** (§5.4, §16) acceptable for the beta, with the limit stated in the ally guide?
- **`aarch64` Linux** (ARM laptops, the Raspberry Pi as a desktop): when?
- **An AUR package** that installs the project's own package, for discovery?
- **A real lock soon after a disbelieved one names the window behind it** to the service, for up to 16 minutes after the last picture asked for (§7.1). No picture is taken behind a lock the service believes, so nothing of it was found to reach an ally. Is that acceptable, or should the service tell the agent in words which locks it believes (a new message)?
- **Snap and Flatpak browsers:** if L9 shows their addresses can't be read, is "browser without extension" enough, or should setup suggest the distribution's own browser package?
