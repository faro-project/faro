//! The app in front and its window title on X11 (LINUX.md §7.1).
//!
//! * **The window in front:** `_NET_ACTIVE_WINDOW` on the root window,
//!   which every window manager of the target desktops keeps (GNOME on
//!   Xorg, KDE's X11 session, Xfce, Cinnamon, MATE). Without it, or while
//!   it names no window (the desktop itself has the focus), no app is
//!   reported: nothing is guessed.
//! * **Its program:** the X server's own record of which process owns the
//!   window (the X-Resource extension's local client pid), then the file
//!   that process runs (`/proc/<pid>/exe`). The server takes the pid from
//!   the client's socket, so it is right for a sandboxed app too, whose
//!   own `_NET_WM_PID` counts inside the sandbox and would name some other
//!   process outside it. A server without X-Resource 1.2 gives no process,
//!   and the app is then named by its `WM_CLASS` alone. What the app is
//!   called: [`crate::front`], as on every desktop.
//! * **The title:** `_NET_WM_NAME`, else `WM_NAME`. It needs no permission
//!   on X11. Titles are sensitive: this module never logs one.
//! * **One window for both:** the app and the title are read from one window,
//!   and once more when another one is in front by then. The agent asks for
//!   the app and then for the title, and gets both from that reading.
//! * **Behind a lock:** neither. `_NET_ACTIVE_WINDOW` goes on naming the
//!   window under a screen locker. A lock that the service doesn't believe
//!   hides nothing ([`SessionFacts::hides_windows`]).
//! * **The browser's address:** through the accessibility bus
//!   ([`crate::atspi`]), for the process that owns the window.
//!
//! Any X client can set these properties on any window, and
//! `_NET_ACTIVE_WINDOW` on the root window (LINUX.md §5.4).

use faro_platform::{AppInfo, BrowserContext, ForegroundInfo};
use x11rb::errors::ReplyError;
use x11rb::protocol::res::{ClientIdMask, ClientIdSpec, ConnectionExt as _};
use x11rb::protocol::xproto::{Atom, AtomEnum, ConnectionExt as _, Window};

use super::conn::{Display, XConn, XError};
use super::props::{self, WmClass};
use crate::atspi::Addresses;
use crate::front::{browser_context, Focus, Pair, Program};
use crate::session::SessionFacts;
use crate::xdg::apps::DesktopFiles;

/// The most of a property read, in 4-byte units: enough for a title of
/// [`props::MAX_TITLE_CHARS`] characters of four bytes each.
const MAX_PROPERTY_UNITS: u32 = props::MAX_TITLE_CHARS as u32;

/// [`ForegroundInfo`] for an X11 session.
pub struct X11Foreground {
    display: Display,
    facts: SessionFacts,
    desktop_files: DesktopFiles,
    addresses: Addresses,
    pair: Pair,
}

/// What a window answered when asked for a property.
enum Property {
    /// The property's bytes and their type.
    Value(Vec<u8>, Atom),
    /// The window doesn't have it.
    Unset,
    /// The window is gone (it can close between two requests).
    NoWindow,
}

fn property(
    x: &XConn,
    window: Window,
    name: Atom,
    kind: impl Into<Atom>,
) -> Result<Property, XError> {
    let reply = x
        .conn
        .get_property(false, window, name, kind, 0, MAX_PROPERTY_UNITS)?
        .reply();
    match reply {
        Ok(r) if r.type_ != u32::from(AtomEnum::NONE) => Ok(Property::Value(r.value, r.type_)),
        Ok(_) => Ok(Property::Unset),
        Err(ReplyError::X11Error(_)) => Ok(Property::NoWindow),
        Err(e) => Err(XError::reply("GetProperty", e)),
    }
}

/// The window `_NET_ACTIVE_WINDOW` names.
fn active_window(x: &XConn) -> Result<Option<Window>, XError> {
    let Property::Value(value, _) =
        property(x, x.root, x.atoms._NET_ACTIVE_WINDOW, AtomEnum::WINDOW)?
    else {
        return Ok(None);
    };
    let window = value
        .first_chunk::<4>()
        .map(|b| u32::from_ne_bytes(*b))
        .filter(|w| *w != 0);
    Ok(window)
}

/// The process that owns `window`, as the server knows it.
pub(crate) fn owner_pid(x: &XConn, window: Window) -> Result<Option<u32>, XError> {
    if !x.client_pids {
        return Ok(None);
    }
    let spec = ClientIdSpec {
        client: window,
        mask: ClientIdMask::LOCAL_CLIENT_PID,
    };
    match x.conn.res_query_client_ids(&[spec])?.reply() {
        Ok(r) => Ok(r
            .ids
            .iter()
            .filter(|id| id.spec.mask.contains(ClientIdMask::LOCAL_CLIENT_PID))
            .find_map(|id| id.value.first().copied())
            .filter(|pid| *pid != 0)),
        Err(ReplyError::X11Error(_)) => Ok(None),
        Err(e) => Err(XError::reply("XResQueryClientIds", e)),
    }
}

/// What `window` says about itself; `None` when it is gone.
fn read(x: &XConn, window: Window) -> Result<Option<Focus>, XError> {
    let class = match property(x, window, AtomEnum::WM_CLASS.into(), AtomEnum::STRING)? {
        Property::Value(bytes, _) => WmClass::parse(&bytes),
        Property::Unset => None,
        // The root window still names a window that has closed. The
        // server would still say which program its id belonged to, but
        // nothing of it is in front.
        Property::NoWindow => return Ok(None),
    };
    let mut app_id = None;
    for name in [
        x.atoms._GTK_APPLICATION_ID,
        x.atoms._KDE_NET_WM_DESKTOP_FILE,
    ] {
        if let Property::Value(bytes, _) = property(x, window, name, x.atoms.UTF8_STRING)? {
            app_id = app_id.or(props::title(&bytes, true));
        }
    }
    let pid = owner_pid(x, window)?.unwrap_or(0);
    Ok(Some(props::focus(app_id, class, title(x, window)?, pid)))
}

/// The window in front.
fn focus(x: &XConn) -> Result<Option<Focus>, XError> {
    let mut window = active_window(x)?;
    let mut retried = false;
    loop {
        let seen = match window {
            Some(w) => read(x, w)?,
            None => None,
        };
        let now = active_window(x)?;
        // A second change in that moment: what was read is still one
        // window's, in front an instant ago.
        if now == window || retried {
            return Ok(seen);
        }
        (window, retried) = (now, true);
    }
}

fn title(x: &XConn, window: Window) -> Result<Option<String>, XError> {
    let utf8 = x.atoms.UTF8_STRING;
    if let Property::Value(bytes, _) = property(x, window, x.atoms._NET_WM_NAME, utf8)? {
        if let Some(t) = props::title(&bytes, true) {
            return Ok(Some(t));
        }
    }
    // The older property, in whichever of the two plain types it has.
    // (Compound text, the third, would need its own decoder; the programs
    // that still set only that are too few to carry one.)
    let Property::Value(bytes, kind) =
        property(x, window, AtomEnum::WM_NAME.into(), AtomEnum::ANY)?
    else {
        return Ok(None);
    };
    if kind == utf8 {
        Ok(props::title(&bytes, true))
    } else if kind == u32::from(AtomEnum::STRING) {
        Ok(props::title(&bytes, false))
    } else {
        Ok(None)
    }
}

impl X11Foreground {
    pub fn new(display: Display) -> X11Foreground {
        X11Foreground {
            display,
            facts: SessionFacts::default(),
            desktop_files: DesktopFiles::default(),
            addresses: Addresses::default(),
            pair: Pair::default(),
        }
    }

    /// Tell nothing behind a lock of the session of `facts`
    /// ([`SessionFacts::hides_windows`]).
    pub fn with_facts(mut self, facts: SessionFacts) -> Self {
        self.facts = facts;
        self
    }

    /// Take the apps' names from other desktop files (tests).
    pub fn with_desktop_files(mut self, files: DesktopFiles) -> Self {
        self.desktop_files = files;
        self
    }

    /// Read browsers' addresses with `addresses`; without it there are none.
    pub fn with_addresses(mut self, addresses: Addresses) -> Self {
        self.addresses = addresses;
        self
    }

    fn focus(&self) -> Option<Focus> {
        if self.facts.hides_windows() {
            return None;
        }
        self.display.with(|x| focus(x)).ok().flatten()
    }
}

impl ForegroundInfo for X11Foreground {
    fn active_app(&self) -> Option<AppInfo> {
        let focus = self.focus();
        self.pair.keep(focus.as_ref().and_then(Focus::window_title));
        let focus = focus?;
        let program = (focus.pid != 0).then(|| Program::of(focus.pid)).flatten();
        focus.app(program.as_ref(), &self.desktop_files.apps())
    }

    fn window_title(&self) -> Option<String> {
        match self.pair.take() {
            Some(_) if self.facts.hides_windows() => None,
            Some(kept) => kept,
            None => self.focus()?.window_title(),
        }
    }
    fn browser(&self) -> Option<BrowserContext> {
        browser_context(
            self.focus(),
            &self.facts,
            &self.desktop_files.apps(),
            &self.addresses,
        )
    }
}
