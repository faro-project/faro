//! What the agent asks of a Wayland compositor directly, as any program of
//! the session may: how long nobody has touched the computer, and which
//! screens are off (docs/LINUX.md §7.3). Used on KDE, and as a part of
//! [`crate::wlroots`], which has a client of its own; GNOME's shell tells
//! both over D-Bus ([`crate::session`]).
//!
//! | Part | Module |
//! |---|---|
//! | A connection that is kept, and whom it may be to | `conn` |
//! | The questions about idleness, to any compositor | `asker` |
//! | From the compositor's "idle" to an idle time | [`idle`] |
//! | Which screens are dark | [`displays`] |
//! | KWin's own interfaces, as Faro describes them | `plasma.xml` |
//! | What is asked of KWin | `watcher` |
//!
//! **Idle time** comes from `ext_idle_notifier_v1`: KWin has it from 5.27
//! on. KWin's older `org_kde_kwin_idle` is used where that is missing. With
//! neither, the idle time isn't known, and the agent says 0. What
//! `org.freedesktop.ScreenSaver.GetSessionIdleTime` says on Wayland is
//! always 0 in KWin 5.27, so nobody asks it. Below ten seconds the idle time
//! is 0.
//!
//! In version 1 of the notifier, and in the older interface, a window that
//! keeps the screen on (a video) counts as someone being there. From version
//! 2 only input counts.
//!
//! **A dark screen** is one KWin says is in standby, suspended or off
//! (`org_kde_kwin_dpms`). One that KWin can't switch off counts as on. The
//! display is off when every screen is dark.
//!
//! **Who is believed.** The process that listens at the socket must be the
//! KWin that holds `org.kde.KWin` on the session bus, and that one the
//! system's (§5.4), or the system's `kwin_wayland_wrapper` that started it:
//! in a Plasma session the wrapper makes the socket and hands it to KWin.
//! So a second KWin, which nobody types at, is not taken for the desktop.
//!
//! **When nothing is heard** for [`FORGET_AFTER`] every screen counts as on,
//! and the idle time ends sooner ([`idle::GRACE`]). When the connection ends,
//! both do at once. Then capture goes on as if someone were there.
//!
//! The libraries are Rust alone: no `libwayland` is linked.

pub mod displays;
pub mod idle;

#[cfg(target_os = "linux")]
#[macro_use]
pub(crate) mod asker;
#[cfg(target_os = "linux")]
pub mod conn;
#[cfg(target_os = "linux")]
mod plasma;
#[cfg(target_os = "linux")]
pub(crate) mod watcher;

#[cfg(target_os = "linux")]
pub use watcher::{Options, Watch};

use std::time::Duration;

use crate::session::IdleSource;

/// How long the last word on the screens counts when the compositor gives
/// no sign of life after it.
pub const FORGET_AFTER: Duration = Duration::from_secs(30);

/// What the compositor says now.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Seen {
    /// Milliseconds without input, and which interface says so. `None`:
    /// nobody does.
    pub idle: Option<(u64, IdleSource)>,
    /// Every screen is off.
    pub display_off: bool,
}
