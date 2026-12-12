//! The environment the service gives each agent (LINUX.md §5.2, §5.3,
//! §4 principle 2: "The agent's environment is the service's choice").
//!
//! The agent never inherits the user's environment. It gets a short list:
//!
//! * what the service knows itself: `HOME`, `USER`, `LOGNAME`, a fixed
//!   `PATH`, `XDG_RUNTIME_DIR`, the session bus in it, the session's id,
//!   type and desktop from logind;
//! * the display variables, copied from the user's systemd manager
//!   environment (where GNOME and KDE put them at login, spike L5) only
//!   after each passes its check ([`check_display_vars`]): a Wayland socket
//!   in that user's `/run/user/<uid>`, a local X display with its socket in
//!   `/tmp/.X11-unix`, an `XAUTHORITY` that is a regular file the user owns;
//! * what keeps code the user controls out: `GSK_RENDERER=cairo` (GTK draws
//!   in software, so the Vulkan loader, which reads implicit layers from
//!   the user's `~/.local/share/vulkan`, is never loaded) and PipeWire
//!   pointed at the client configuration the package owns.
//!
//! So `LD_PRELOAD`, `LD_LIBRARY_PATH`, `GTK_MODULES`, `GIO_EXTRA_MODULES`,
//! `QT_PLUGIN_PATH`, `PIPEWIRE_*` (other than the service's own) and
//! `SPA_PLUGIN_DIR` never reach it: nothing outside this list is copied.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

/// The `PATH` the agent gets: system directories only.
pub const AGENT_PATH: &str = "/usr/local/bin:/usr/bin:/bin";

/// Variables copied from the user's manager environment, each checked.
pub const COPIED_VARS: &[&str] = &[
    "WAYLAND_DISPLAY",
    "DISPLAY",
    "XAUTHORITY",
    "XDG_CURRENT_DESKTOP",
    "LANG",
];

/// The longest value of a copied variable.
const MAX_VALUE_LEN: usize = 256;

/// What the service knows about the session and its user.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgentSession {
    /// logind's session id (`2`, `c1`).
    pub session_id: String,
    pub uid: u32,
    pub user: String,
    pub home: PathBuf,
    /// logind's `Type`: `x11` or `wayland`.
    pub kind: String,
    /// logind's `Desktop`, used when the manager has no
    /// `XDG_CURRENT_DESKTOP`.
    pub desktop: String,
    /// logind's `Display` (X11 sessions).
    pub display: String,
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

/// The agent's whole environment, and the variables that were refused.
///
/// `manager` is the user's systemd manager environment (`KEY=value`
/// strings, as its `Environment` property gives them). `pipewire_conf_dir`
/// is the package's PipeWire client configuration directory.
pub fn agent_environment(
    s: &AgentSession,
    manager: &[String],
    fs: &dyn FileFacts,
    pipewire_conf_dir: &str,
) -> (BTreeMap<String, String>, Vec<EnvRefusal>) {
    let manager: BTreeMap<&str, &str> =
        manager.iter().filter_map(|kv| kv.split_once('=')).collect();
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
    for &name in COPIED_VARS {
        let Some(value) = manager.get(name) else {
            continue;
        };
        // A Wayland session needs no X variables, and an X11 session no
        // Wayland socket: copying them would let the agent's toolkit pick
        // the wrong display (Xwayland) for its windows.
        let wanted = match name {
            "WAYLAND_DISPLAY" => s.kind == "wayland",
            "DISPLAY" | "XAUTHORITY" => s.kind == "x11",
            _ => true,
        };
        if !wanted {
            continue;
        }
        match check_var(name, value, s, fs) {
            Ok(v) => {
                env.insert(name.to_owned(), v);
            }
            Err(e) => refused.push(e),
        }
    }
    // An X11 session whose manager has no DISPLAY: logind's own value,
    // checked the same way.
    if s.kind == "x11" && !env.contains_key("DISPLAY") && !s.display.is_empty() {
        match check_var("DISPLAY", &s.display, s, fs) {
            Ok(v) => {
                env.insert("DISPLAY".to_owned(), v);
            }
            Err(e) => refused.push(e),
        }
    }
    if !env.contains_key("XDG_CURRENT_DESKTOP") && plain(&s.desktop) {
        if let Ok(v) = check_var("XDG_CURRENT_DESKTOP", &s.desktop, s, fs) {
            env.insert("XDG_CURRENT_DESKTOP".to_owned(), v);
        }
    }
    (env, refused)
}

/// Whether the environment is enough to reach the session's display.
pub fn reaches_display(env: &BTreeMap<String, String>) -> bool {
    match env.get("XDG_SESSION_TYPE").map(String::as_str) {
        Some("wayland") => env.contains_key("WAYLAND_DISPLAY"),
        Some("x11") => env.contains_key("DISPLAY"),
        _ => false,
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
            display: String::new(),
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

    #[test]
    fn a_wayland_session_gets_the_checked_socket_and_nothing_of_the_users() {
        let m = manager(&[
            "WAYLAND_DISPLAY=wayland-0",
            "DISPLAY=:0",
            "XDG_CURRENT_DESKTOP=ubuntu:GNOME",
            "LANG=en_GB.UTF-8",
            "LD_PRELOAD=/home/alex/evil.so",
            "GTK_MODULES=evil",
            "PIPEWIRE_CONFIG_DIR=/home/alex/pw",
            "SPA_PLUGIN_DIR=/home/alex/spa",
            "PATH=/home/alex/bin:/usr/bin",
        ]);
        let (env, refused) =
            agent_environment(&session("wayland"), &m, &fake(), "/usr/share/faro/pipewire");
        assert!(refused.is_empty(), "{refused:?}");
        assert_eq!(env["WAYLAND_DISPLAY"], "wayland-0");
        assert_eq!(env["XDG_CURRENT_DESKTOP"], "ubuntu:GNOME");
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
        assert!(reaches_display(&env));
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
    }

    #[test]
    fn an_x11_session_falls_back_to_logind_display() {
        let mut s = session("x11");
        s.display = ":0".into();
        let (env, refused) = agent_environment(
            &s,
            &manager(&["WAYLAND_DISPLAY=wayland-0"]),
            &fake(),
            "/usr/share/faro/pipewire",
        );
        assert!(refused.is_empty());
        assert_eq!(env["DISPLAY"], ":0");
        assert!(!env.contains_key("WAYLAND_DISPLAY"));
        assert_eq!(env["XDG_CURRENT_DESKTOP"], "gnome");
        assert!(reaches_display(&env));
        let (none, _) = agent_environment(&session("x11"), &[], &fake(), "/x");
        assert!(!reaches_display(&none));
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
