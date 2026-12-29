# Faro's GNOME Shell extension

`faro@faro-project.org` (docs/LINUX.md §7.1). It tells Faro's agent which window is in front on GNOME's Wayland session, where GNOME tells no ordinary program. It never reads the screen or a window's contents, and it answers only an agent Faro's service started, never whoever asks on the session bus.

Two copies, because GNOME 45 changed how extensions are loaded:

| Directory | GNOME Shell | Run? |
|---|---|---|
| `esm/` | 45 to 51 | On 46, 50 and 51, headless, as an ordinary user (docs/LINUX.md §19) |
| `legacy/` | 42 to 44 | Never |

Everything between the imports and the last class is the same text in both; `crates/faro-platform-linux/tests/gnome_extension.rs` fails if they drift apart. With every change, raise the version in both `metadata.json`, both `extension.js` and `gnome::VERSION`, and only add to the interface (LINUX.md §7.1). The agent's side is `crates/faro-platform-linux/src/gnome.rs`.

Not built yet: the top-bar menu and the block screen (§10.2, BLOCKING.md §10a). The packages install both copies in `/usr/share/faro/gnome-shell-extension`, and Faro's service puts the one for the computer's GNOME where GNOME looks for it (docs/LINUX.md §13.4, `crates/faro-platform-linux/src/gnome_install.rs`).

## The interface

Name `org.faro-project.Shell`, object `/org/faro_project/Shell`, interface `org.faro_project.Shell1`:

- `Watch() → (u version, s app_id, s app_name, s title, u pid)`: the window in front now. From then on the caller, and only the caller, is sent `FocusChanged`. Refused with `AccessDenied` for any caller that isn't the agent, and with `LimitsExceeded` while another caller is being told.
- `FocusChanged(s app_id, s app_name, s title, u pid)`: another window came to the front, or its title changed. Empty strings and 0: no window has the focus.

## How it knows the agent

Not by the file the caller runs: the agent hides that from the member's other programs, and GNOME Shell is one of them. The caller must be

1. in a control group where only root puts a process: `/user.slice/user-<uid>.slice/faro-agent-<session>.scope`, or the service's own, `/system.slice/faro-service.service`; and
2. hidden itself, as the agent is and the helpers it starts are not.

LINUX.md §7.1 has the reasons and what this doesn't stop. The two paths are also in `crates/faro-platform-linux/src/procfs.rs`; the test holds them together.

## Trying it by hand

Copy `esm/` (or `legacy/`) to `~/.local/share/gnome-shell/extensions/faro@faro-project.org`, unchanged, log out and in, and run `cargo run -p faro-platform-linux --example gnome_probe -- --repeat 100 --extension ~/.local/share/gnome-shell/extensions/faro@faro-project.org` with the full path. Without `--extension` the probe does as the agent and believes only the installed copy. The probe is refused until root puts it in such a group; its own documentation has the command for a computer with systemd (not run yet), docs/DEVELOPMENT.md the way without. It then prints the app in front at each round, and `permission_revoked` when the extension is switched off.
