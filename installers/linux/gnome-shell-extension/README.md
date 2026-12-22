# Faro's GNOME Shell extension

`faro@faro-project.org` (docs/LINUX.md §7.1). It tells Faro's agent which window is in front on GNOME's Wayland session, where GNOME tells no ordinary program. It never reads the screen or a window's contents, and it answers only the installed agent (`/usr/lib/faro/faro-agent`), never whoever asks on the session bus.

Two copies, because GNOME 45 changed how extensions are loaded:

| Directory | GNOME Shell | Run? |
|---|---|---|
| `esm/` | 45 and later | On 46 only, headless (docs/LINUX.md §19) |
| `legacy/` | 42 to 44 | Never |

Everything between the imports and the last class is the same text in both; `crates/faro-platform-linux/tests/gnome_extension.rs` fails if they drift apart. The agent's side is `crates/faro-platform-linux/src/gnome.rs`.

Not built yet: the top-bar menu and the block screen (§10.2, BLOCKING.md §10a). The packages don't install the extension yet: one directory holds one copy, so the package has to pick `esm/` or `legacy/` for the computer's GNOME when it is installed (`installers/linux/scripts/`, task T21).

## The interface

Name `org.faro-project.Shell`, object `/org/faro_project/Shell`, interface `org.faro_project.Shell1`:

- `Watch() → (u version, s app_id, s app_name, s title, u pid)`: the window in front now. From then on the caller, and only the caller, is sent `FocusChanged`. Refused with `AccessDenied` for any caller that isn't the agent.
- `FocusChanged(s app_id, s app_name, s title, u pid)`: another window came to the front, or its title changed. Empty strings and 0: no window has the focus.

To try it by hand in a GNOME session: copy `esm/` (or `legacy/`) to `~/.local/share/gnome-shell/extensions/faro@faro-project.org`, add the probe's own path to `AGENT_PROGRAMS` in that copy, log out and in, and run `cargo run -p faro-platform-linux --example gnome_probe`. The probe prints its path, the app in front at each round, and `permission_revoked` when the extension is switched off.
