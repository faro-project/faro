//! The environment the service gives each agent (LINUX.md §5.2, §5.3,
//! §4 principle 2: "The agent's environment is the service's choice").
//!
//! The agent never inherits the user's environment. It gets a short list:
//!
//! * what the service knows itself: `HOME`, `USER`, `LOGNAME`, a fixed
//!   `PATH`, `XDG_RUNTIME_DIR`, the session bus in it, the session's id,
//!   type and desktop from logind;
//! * the display variables, for the display the service found and checked to
//!   be the session's own ([`crate::session_display`]), and `LANG` from the
//!   user's systemd manager environment (spike L5). Each value also passes
//!   its own check ([`check_var`]): a Wayland socket in that user's
//!   `/run/user/<uid>`, a local X display with its socket in
//!   `/tmp/.X11-unix`, an `XAUTHORITY` that is a regular file the user owns;
//! * what keeps code the user controls out: `GSK_RENDERER=cairo` (GTK draws
//!   in software, so the Vulkan loader, which reads implicit layers from
//!   the user's `~/.local/share/vulkan`, is never loaded) and PipeWire
//!   pointed at the client configuration the package owns.
//!
//! So `LD_PRELOAD`, `LD_LIBRARY_PATH`, `GTK_MODULES`, `GIO_EXTRA_MODULES`,
//! `QT_PLUGIN_PATH`, `PIPEWIRE_*` (other than the service's own) and
//! `SPA_PLUGIN_DIR` never reach it: nothing outside this list is copied.

use crate::display_server::{DisplayKind, DisplayServer};
use crate::session_display::{choose_desktop, var, SessionDisplay};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

/// The `PATH` the agent gets: system directories only.
pub const AGENT_PATH: &str = "/usr/local/bin:/usr/bin:/bin";

/// The longest value of a copied variable.
const MAX_VALUE_LEN: usize = 256;

/// What the service knows about the session and its user.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AgentSession {
    /// logind's session id (`2`, `c1`).
    pub session_id: String,
    pub uid: u32,
    pub user: String,
    pub home: PathBuf,
    /// logind's `Type`: `x11` or `wayland`.
    pub kind: String,
    /// logind's `Desktop`.
    pub desktop: String,
    /// logind's `Display` (X11 sessions).
    pub display: String,
    /// logind's `Leader`.
    pub leader: u32,
    /// Not at a seat of this computer: its screen is somewhere else.
    pub remote: bool,
    /// The display server found in a session logind doesn't call graphical
    /// (a desktop started from a text console).
    pub found: Option<DisplayServer>,
}

/// What the checks need to know about files, so they can be tested without
/// a real `/run/user`.
pub trait FileFacts {
    /// `(owner uid, is a socket)` of `path`, not following a final
    /// symbolic link; `None` if it doesn't exist.
    fn socket_owner(&self, path: &Path) -> Option<(u32, bool)>;
    /// `(owner uid, is a regular file)` of `path`, not following a final
    /// symbolic link; `None` if it doesn't exist.
    fn file_owner(&self, path: &Path) -> Option<(u32, bool)>;
}

/// Why a variable was left out. Logged at `debug` with the variable's
/// name; the value is never logged.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum EnvRefusal {
    #[error("{0} is too long or holds characters it shouldn't")]
    Malformed(&'static str),
    #[error("{0} doesn't name a socket of this user in their runtime directory")]
    NotTheUsersSocket(&'static str),
    #[error("DISPLAY is not a local X display with a socket")]
    NotALocalDisplay,
    #[error("XAUTHORITY is not a regular file this user owns")]
    NotTheUsersFile,
}

/// The user's runtime directory.
pub fn runtime_dir(uid: u32) -> PathBuf {
    PathBuf::from(format!("/run/user/{uid}"))
}

/// The display number of a local X display (`:0`, `:1.0`, `unix:0`).
/// `None` for a remote one (`host:0`) or anything else.
pub fn local_display_number(display: &str) -> Option<u32> {
    let rest = display
        .strip_prefix(':')
        .or_else(|| display.strip_prefix("unix:"))?;
    let num = rest.split_once('.').map_or(rest, |(n, _)| n);
    if num.is_empty() || num.len() > 5 || !num.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    num.parse().ok()
}

fn plain(v: &str) -> bool {
    !v.is_empty() && v.len() <= MAX_VALUE_LEN && v.bytes().all(|b| b.is_ascii_graphic())
}

/// Check one copied variable; `Ok(value)` is what the agent gets.
pub fn check_var(
    name: &'static str,
    value: &str,
    s: &AgentSession,
    fs: &dyn FileFacts,
) -> Result<String, EnvRefusal> {
    if !plain(value) {
        return Err(EnvRefusal::Malformed(name));
    }
    match name {
        "WAYLAND_DISPLAY" => {
            // A name in the runtime directory, or an absolute path into it.
            let dir = runtime_dir(s.uid);
            let path = if value.starts_with('/') {
                PathBuf::from(value)
            } else {
                dir.join(value)
            };
            let inside = path.parent() == Some(dir.as_path())
                && path.file_name().is_some_and(|n| n != ".." && n != ".");
            match fs.socket_owner(&path) {
                Some((owner, true)) if inside && owner == s.uid => Ok(value.to_owned()),
                _ => Err(EnvRefusal::NotTheUsersSocket(name)),
            }
        }
        "DISPLAY" => {
            let n = local_display_number(value).ok_or(EnvRefusal::NotALocalDisplay)?;
            let sock = PathBuf::from(format!("/tmp/.X11-unix/X{n}"));
            // The X server's socket belongs to whoever runs the server:
            // root (Xorg started by GDM's or SDDM's helper) or the user
            // (a rootless Xorg, Xwayland). Only its being a socket is
            // checked; who may connect is the X server's own business
            // (XAUTHORITY).
            match fs.socket_owner(&sock) {
                Some((owner, true)) if owner == 0 || owner == s.uid => Ok(value.to_owned()),
                _ => Err(EnvRefusal::NotALocalDisplay),
            }
        }
        "XAUTHORITY" => {
            let path = Path::new(value);
            match fs.file_owner(path) {
                // `starts_with`, not `is_absolute`: a Linux path on every OS.
                Some((owner, true)) if value.starts_with('/') && owner == s.uid => {
                    Ok(value.to_owned())
                }
                _ => Err(EnvRefusal::NotTheUsersFile),
            }
        }
        "XDG_CURRENT_DESKTOP" => {
            if value.len() <= 64
                && value
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b':' | b'-' | b'_' | b'.'))
            {
                Ok(value.to_owned())
            } else {
                Err(EnvRefusal::Malformed(name))
            }
        }
        "LANG" => {
            if value.len() <= 64
                && value
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'@' | b'-'))
            {
                Ok(value.to_owned())
            } else {
                Err(EnvRefusal::Malformed(name))
            }
        }
        _ => Err(EnvRefusal::Malformed(name)),
    }
}

/// The agent's whole environment.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AgentEnvironment {
    pub vars: BTreeMap<String, String>,
    /// Variables that were left out.
    pub refused: Vec<EnvRefusal>,
    /// The sources don't agree about the desktop: a line for the log.
    pub note: Option<&'static str>,
}

/// Build it for an agent on `display`.
///
/// `manager` is the user's systemd manager environment (`KEY=value`
/// strings, as its `Environment` property gives them). `pipewire_conf_dir`
/// is the package's PipeWire client configuration directory.
pub fn agent_environment(
    s: &AgentSession,
    manager: &[String],
    display: &SessionDisplay,
    fs: &dyn FileFacts,
    pipewire_conf_dir: &str,
) -> AgentEnvironment {
    let mut env = BTreeMap::new();
    let mut refused = Vec::new();
    let runtime = runtime_dir(s.uid);
    let mut set = |k: &str, v: String| {
        env.insert(k.to_owned(), v);
    };
    set("HOME", s.home.display().to_string());
    set("USER", s.user.clone());
    set("LOGNAME", s.user.clone());
    set("PATH", AGENT_PATH.to_owned());
    set("XDG_RUNTIME_DIR", runtime.display().to_string());
    set(
        "DBUS_SESSION_BUS_ADDRESS",
        format!("unix:path={}/bus", runtime.display()),
    );
    set("XDG_SESSION_ID", s.session_id.clone());
    set("XDG_SESSION_TYPE", s.kind.clone());
    set("XDG_SESSION_CLASS", "user".to_owned());
    // Spike L5: GTK 4 draws with cairo when asked, so no Vulkan or GL
    // driver (and no loader reading the user's own layer files) is loaded.
    set("GSK_RENDERER", "cairo".to_owned());
    // Spike L5: libpipewire reads its client configuration from
    // `PIPEWIRE_CONFIG_DIR` alone when it is set, so the user's
    // `~/.config/pipewire` can't add modules to the agent.
    set("PIPEWIRE_CONFIG_DIR", pipewire_conf_dir.to_owned());
    // One display only: with both, the agent's toolkit could pick the wrong
    // one (Xwayland) for its windows.
    match display.kind {
        DisplayKind::X11 => set("DISPLAY", display.value.clone()),
        DisplayKind::Wayland => set("WAYLAND_DISPLAY", display.value.clone()),
    }
    if let Some(file) = &display.xauthority {
        set("XAUTHORITY", file.clone());
    }
    let program = display.server.program.as_deref();
    let (desktop, note) = choose_desktop(&s.desktop, program, var(manager, "XDG_CURRENT_DESKTOP"));
    let checked = [
        ("XDG_CURRENT_DESKTOP", desktop.as_deref()),
        ("LANG", var(manager, "LANG")),
    ];
    for (name, value) in checked {
        match value.map(|v| check_var(name, v, s, fs)) {
            Some(Ok(v)) => {
                env.insert(name.to_owned(), v);
            }
            Some(Err(e)) => refused.push(e),
            None => {}
        }
    }
    AgentEnvironment {
        vars: env,
        refused,
        note,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    #[derive(Default)]
    struct Fake {
        sockets: HashMap<PathBuf, u32>,
        files: HashMap<PathBuf, u32>,
    }

    impl FileFacts for Fake {
        fn socket_owner(&self, path: &Path) -> Option<(u32, bool)> {
            self.sockets
                .get(path)
                .map(|o| (*o, true))
                .or_else(|| self.files.get(path).map(|o| (*o, false)))
        }
        fn file_owner(&self, path: &Path) -> Option<(u32, bool)> {
            self.files
                .get(path)
                .map(|o| (*o, true))
                .or_else(|| self.sockets.get(path).map(|o| (*o, false)))
        }
    }

    fn session(kind: &str) -> AgentSession {
        AgentSession {
            session_id: "2".into(),
            uid: 1000,
            user: "alex".into(),
            home: "/home/alex".into(),
            kind: kind.into(),
            desktop: "gnome".into(),
            ..Default::default()
        }
    }

    fn fake() -> Fake {
        let mut f = Fake::default();
        f.sockets.insert("/run/user/1000/wayland-0".into(), 1000);
        f.sockets.insert("/run/user/1001/wayland-0".into(), 1001);
        f.sockets.insert("/tmp/.X11-unix/X0".into(), 0);
        f.sockets.insert("/tmp/.X11-unix/X5".into(), 1001);
        f.files
            .insert("/run/user/1000/.mutter-Xwaylandauth.ABC".into(), 1000);
        f.files.insert("/tmp/someone-elses".into(), 1001);
        f
    }

    fn manager(vars: &[&str]) -> Vec<String> {
        vars.iter().map(|s| s.to_string()).collect()
    }

    fn on(kind: DisplayKind, value: &str) -> SessionDisplay {
        SessionDisplay {
            kind,
            value: value.into(),
            socket: PathBuf::new(),
            server: Default::default(),
            owned: crate::session_display::Owned::Session,
            xauthority: None,
            manager_differs: false,
        }
    }

    #[test]
    fn a_wayland_session_gets_its_display_and_nothing_of_the_users() {
        let m = manager(&[
            "WAYLAND_DISPLAY=wayland-7",
            "DISPLAY=:0",
            "XDG_CURRENT_DESKTOP=KDE",
            "LANG=en_GB.UTF-8",
            "LD_PRELOAD=/home/alex/evil.so",
            "GTK_MODULES=evil",
            "PIPEWIRE_CONFIG_DIR=/home/alex/pw",
            "SPA_PLUGIN_DIR=/home/alex/spa",
            "PATH=/home/alex/bin:/usr/bin",
        ]);
        let display = on(DisplayKind::Wayland, "wayland-0");
        let s = session("wayland");
        let got = agent_environment(&s, &m, &display, &fake(), "/usr/share/faro/pipewire");
        assert!(got.refused.is_empty(), "{got:?}");
        assert!(got.note.is_some(), "the manager says KDE");
        let env = got.vars;
        assert_eq!(env["WAYLAND_DISPLAY"], "wayland-0");
        assert_eq!(env["XDG_CURRENT_DESKTOP"], "GNOME");
        assert_eq!(env["LANG"], "en_GB.UTF-8");
        assert_eq!(env["PATH"], AGENT_PATH);
        assert_eq!(env["PIPEWIRE_CONFIG_DIR"], "/usr/share/faro/pipewire");
        assert_eq!(env["GSK_RENDERER"], "cairo");
        assert_eq!(
            env["DBUS_SESSION_BUS_ADDRESS"],
            "unix:path=/run/user/1000/bus"
        );
        assert_eq!(env["XDG_SESSION_TYPE"], "wayland");
        for k in ["LD_PRELOAD", "GTK_MODULES", "SPA_PLUGIN_DIR", "DISPLAY"] {
            assert!(!env.contains_key(k), "{k}");
        }
    }

    #[test]
    fn an_x11_session_gets_its_display_and_xauthority() {
        let mut display = on(DisplayKind::X11, ":0");
        display.xauthority = Some("/run/user/1000/xauth".into());
        let m = manager(&["WAYLAND_DISPLAY=wayland-0", "LANG=x y"]);
        let got = agent_environment(&session("x11"), &m, &display, &fake(), "/x");
        assert_eq!(got.refused, [EnvRefusal::Malformed("LANG")]);
        assert_eq!(got.note, None);
        assert_eq!(got.vars["DISPLAY"], ":0");
        assert_eq!(got.vars["XAUTHORITY"], "/run/user/1000/xauth");
        assert_eq!(got.vars["XDG_CURRENT_DESKTOP"], "GNOME");
        assert!(!got.vars.contains_key("WAYLAND_DISPLAY"));
    }

    #[test]
    fn sockets_and_files_of_others_are_refused() {
        let s = session("wayland");
        let f = fake();
        for bad in [
            "../1001/wayland-0",
            "/run/user/1001/wayland-0",
            "/run/user/1000/../1001/wayland-0",
            "wayland-9",
            "",
            "wayland 0",
        ] {
            assert!(
                check_var("WAYLAND_DISPLAY", bad, &s, &f).is_err(),
                "{bad:?}"
            );
        }
        assert!(check_var("WAYLAND_DISPLAY", "/run/user/1000/wayland-0", &s, &f).is_ok());
        let x = session("x11");
        assert!(check_var("DISPLAY", ":0", &x, &f).is_ok());
        assert!(check_var("DISPLAY", ":0.0", &x, &f).is_ok());
        // Another user's own X server, a remote one, a missing socket.
        for bad in [":5", "host:0", ":1", ":", ":a", "unix:"] {
            assert!(check_var("DISPLAY", bad, &x, &f).is_err(), "{bad:?}");
        }
        assert!(check_var(
            "XAUTHORITY",
            "/run/user/1000/.mutter-Xwaylandauth.ABC",
            &x,
            &f
        )
        .is_ok());
        for bad in [
            "/tmp/someone-elses",
            "relative/file",
            "/run/user/1000/wayland-0",
        ] {
            assert!(check_var("XAUTHORITY", bad, &x, &f).is_err(), "{bad:?}");
        }
        assert!(check_var("LANG", "en_US.UTF-8 ; rm", &x, &f).is_err());
        assert!(check_var("XDG_CURRENT_DESKTOP", "KDE$(x)", &x, &f).is_err());
        // The name is part of why a capture failed, and these words in it
        // would make the service leave every failure apart for a while.
        for words in [
            faro_platform::screen_cast::NO_WAY_TO_SHARE,
            &faro_platform::screen_cast::ASKING_AFTER_CHANGE[..64],
        ] {
            assert!(check_var("XDG_CURRENT_DESKTOP", words, &x, &f).is_err());
        }
    }

    #[test]
    fn display_numbers() {
        assert_eq!(local_display_number(":0"), Some(0));
        assert_eq!(local_display_number(":12.1"), Some(12));
        assert_eq!(local_display_number("unix:3"), Some(3));
        assert_eq!(local_display_number("localhost:0"), None);
        assert_eq!(local_display_number(":123456"), None);
    }
}
