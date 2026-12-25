//! Which kind of graphical session the agent runs in, and so which backend
//! it uses (LINUX.md §2, §6).
//!
//! The service starts every agent itself and sets its environment
//! (LINUX.md §5.2, §5.3), including `XDG_SESSION_TYPE` and
//! `XDG_CURRENT_DESKTOP`. The type is logind's (or that of the display server
//! found in the session). The desktop is logind's `Desktop`, or the
//! compositor that is listening on the session's display when logind names
//! none that Faro knows; what the user's own systemd manager says counts only
//! when neither says anything (`crate::session_display`). So the agent reads
//! its session kind from those two variables, and never guesses from whether
//! `DISPLAY` happens to be set: an X11 client on a Wayland session talks to
//! Xwayland and sees only X11 windows (§6.1).

use std::fmt;

/// The display protocol of a session (logind's `Type`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SessionType {
    X11,
    Wayland,
}

impl SessionType {
    /// logind's `Type` (`x11`, `wayland`); anything else (`tty`, `mir`,
    /// `unspecified`) is not a session Faro captures.
    pub fn parse(s: &str) -> Option<SessionType> {
        match s.trim() {
            "x11" => Some(SessionType::X11),
            "wayland" => Some(SessionType::Wayland),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            SessionType::X11 => "x11",
            SessionType::Wayland => "wayland",
        }
    }
}

/// The desktop of a session, as far as Faro's backends care.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Desktop {
    /// GNOME, and Ubuntu's GNOME session (`ubuntu:GNOME`).
    Gnome,
    /// KDE Plasma.
    Kde,
    /// sway, the first wlroots compositor (LINUX.md §6.4, phase D).
    Sway,
    /// Anything else, with logind's or `XDG_CURRENT_DESKTOP`'s value cut to
    /// 64 bytes (W1's `desktop`, LINUX.md §8.3). Empty when unknown.
    Other(String),
}

/// The longest desktop name kept (LINUX.md §8.3).
pub const MAX_DESKTOP_LEN: usize = 64;

impl Desktop {
    /// From `XDG_CURRENT_DESKTOP` (a colon-separated list, most specific
    /// first, `ubuntu:GNOME`) or logind's `Desktop` (`gnome`, `KDE`).
    pub fn parse(s: &str) -> Desktop {
        let parts = || s.split(':').map(str::trim).filter(|p| !p.is_empty());
        if parts().any(|p| p.eq_ignore_ascii_case("gnome")) {
            return Desktop::Gnome;
        }
        if parts().any(|p| p.eq_ignore_ascii_case("kde") || p.eq_ignore_ascii_case("plasma")) {
            return Desktop::Kde;
        }
        if parts().any(|p| p.eq_ignore_ascii_case("sway")) {
            return Desktop::Sway;
        }
        Desktop::Other(cut(s.trim(), MAX_DESKTOP_LEN).to_owned())
    }

    /// A short name for the report's account label and the logs
    /// (`gnome`, `kde`, `sway`, or the desktop's own name).
    pub fn label(&self) -> &str {
        match self {
            Desktop::Gnome => "gnome",
            Desktop::Kde => "kde",
            Desktop::Sway => "sway",
            Desktop::Other(s) if s.is_empty() => "unknown",
            Desktop::Other(s) => s,
        }
    }
}

/// `s` cut to at most `max` bytes on a character boundary.
pub fn cut(s: &str, max: usize) -> &str {
    if s.len() <= max {
        return s;
    }
    let mut end = max;
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

/// A graphical session: its type and desktop.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct SessionKind {
    pub kind: SessionType,
    pub desktop: Desktop,
}

impl fmt::Display for SessionKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.kind.as_str(), self.desktop.label())
    }
}

impl SessionKind {
    /// From the agent's environment (`XDG_SESSION_TYPE`,
    /// `XDG_CURRENT_DESKTOP`), which the service set. `None` without a
    /// graphical session type.
    pub fn from_vars(session_type: Option<&str>, current_desktop: Option<&str>) -> Option<Self> {
        Some(SessionKind {
            kind: SessionType::parse(session_type?)?,
            desktop: Desktop::parse(current_desktop.unwrap_or_default()),
        })
    }

    /// From this process's environment.
    pub fn from_env() -> Option<Self> {
        let t = std::env::var("XDG_SESSION_TYPE").ok();
        let d = std::env::var("XDG_CURRENT_DESKTOP").ok();
        Self::from_vars(t.as_deref(), d.as_deref())
    }

    /// Which capture backend this session gets (LINUX.md §2, §6).
    pub fn capture_backend(&self) -> CaptureBackend {
        match (self.kind, &self.desktop) {
            (SessionType::X11, _) => CaptureBackend::X11,
            (SessionType::Wayland, Desktop::Gnome) => CaptureBackend::Portal,
            (SessionType::Wayland, Desktop::Kde) => CaptureBackend::KwinScreenShot,
            (SessionType::Wayland, Desktop::Sway) => CaptureBackend::Wlroots,
            (SessionType::Wayland, Desktop::Other(_)) => CaptureBackend::Unsupported,
        }
    }
}

/// How a session's screen is captured (LINUX.md §6).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CaptureBackend {
    /// `xcb` with MIT-SHM, per RandR monitor (§6.1). No consent.
    X11,
    /// The screen-cast portal with a restore token (§6.2).
    Portal,
    /// KWin's `ScreenShot2`, the portal as fallback (§6.3).
    KwinScreenShot,
    /// `ext-image-copy-capture-v1` or `wlr-screencopy` (§6.4, phase D).
    Wlroots,
    /// A desktop Faro has no way to capture (§2 "An unknown desktop").
    Unsupported,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn session_kinds_come_from_the_services_variables() {
        let k = |t, d| SessionKind::from_vars(t, d);
        assert_eq!(
            k(Some("wayland"), Some("ubuntu:GNOME")).unwrap(),
            SessionKind {
                kind: SessionType::Wayland,
                desktop: Desktop::Gnome
            }
        );
        assert_eq!(
            k(Some("wayland"), Some("KDE")).unwrap().capture_backend(),
            CaptureBackend::KwinScreenShot
        );
        assert_eq!(
            k(Some("x11"), Some("XFCE")).unwrap().capture_backend(),
            CaptureBackend::X11
        );
        // X11 wins over the desktop: GNOME on Xorg captures with xcb.
        assert_eq!(
            k(Some("x11"), Some("GNOME")).unwrap().capture_backend(),
            CaptureBackend::X11
        );
        assert_eq!(
            k(Some("wayland"), Some("sway")).unwrap().capture_backend(),
            CaptureBackend::Wlroots
        );
        let hypr = k(Some("wayland"), Some("Hyprland")).unwrap();
        assert_eq!(hypr.capture_backend(), CaptureBackend::Unsupported);
        assert_eq!(hypr.desktop.label(), "Hyprland");
        assert_eq!(hypr.to_string(), "wayland/Hyprland");
        assert_eq!(k(Some("tty"), Some("GNOME")), None);
        assert_eq!(k(None, Some("GNOME")), None);
        assert_eq!(k(Some("wayland"), None).unwrap().desktop.label(), "unknown");
    }

    #[test]
    fn desktop_names_are_cut_on_a_character_boundary() {
        let long = "é".repeat(40);
        let Desktop::Other(d) = Desktop::parse(&long) else {
            panic!("not other");
        };
        assert!(d.len() <= MAX_DESKTOP_LEN);
        assert_eq!(d.len(), 64);
        assert_eq!(cut("abc", 2), "ab");
    }
}
