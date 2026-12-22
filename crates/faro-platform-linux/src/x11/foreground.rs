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
//!   and the app is then named by its `WM_CLASS` alone.
//! * **The title:** `_NET_WM_NAME`, else `WM_NAME`. It needs no permission
//!   on X11. Titles are sensitive: this module never logs one.
//! * **The browser's address:** not read here. It comes through the
//!   accessibility bus (LINUX.md §7.2), which isn't built, so a browser in
//!   front has no address and blocking's layer 2 doesn't see it.
//!
//! Any X client can set these properties on any window, and
//! `_NET_ACTIVE_WINDOW` on the root window (LINUX.md §5.4).

use faro_platform::{AppInfo, ForegroundInfo};
use x11rb::errors::ReplyError;
use x11rb::protocol::res::{ClientIdMask, ClientIdSpec, ConnectionExt as _};
use x11rb::protocol::xproto::{Atom, AtomEnum, ConnectionExt as _, Window};

use super::conn::{Display, XConn, XError};
use super::props::{self, WmClass};

/// The most of a property read, in 4-byte units: enough for a title of
/// [`props::MAX_TITLE_CHARS`] characters of four bytes each.
const MAX_PROPERTY_UNITS: u32 = props::MAX_TITLE_CHARS as u32;

/// [`ForegroundInfo`] for an X11 session.
#[derive(Debug, Clone)]
pub struct X11Foreground {
    display: Display,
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
fn owner_pid(x: &XConn, window: Window) -> Result<Option<u32>, XError> {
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

/// The file name of the program process `pid` runs.
fn program(pid: u32) -> Option<String> {
    let exe = std::fs::read_link(format!("/proc/{pid}/exe")).ok()?;
    props::exe_name(&exe)
}

fn app(x: &XConn) -> Result<Option<AppInfo>, XError> {
    let Some(window) = active_window(x)? else {
        return Ok(None);
    };
    let class = match property(x, window, AtomEnum::WM_CLASS.into(), AtomEnum::STRING)? {
        Property::Value(bytes, _) => WmClass::parse(&bytes),
        Property::Unset => None,
        // The root window still names a window that has closed. The
        // server would still say which program its id belonged to, but
        // nothing of it is in front.
        Property::NoWindow => return Ok(None),
    };
    let exe = owner_pid(x, window)?.and_then(program);
    Ok(props::app_info(exe.as_deref(), class.as_ref()))
}

fn title(x: &XConn) -> Result<Option<String>, XError> {
    let Some(window) = active_window(x)? else {
        return Ok(None);
    };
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
        X11Foreground { display }
    }
}

impl ForegroundInfo for X11Foreground {
    fn active_app(&self) -> Option<AppInfo> {
        self.display.with(|x| app(x)).ok().flatten()
    }

    fn window_title(&self) -> Option<String> {
        self.display.with(|x| title(x)).ok().flatten()
    }
}
