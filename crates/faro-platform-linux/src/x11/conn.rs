//! The agent's connection to the X server, shared by the capture, the
//! foreground reader and the session state.
//!
//! One connection, opened on first use and kept: every reader runs on the
//! agent's platform thread, one call at a time. When the connection breaks
//! (the X server restarted, which ends the session), it is forgotten and
//! the next call opens a new one, so nothing the readers hold outlives the
//! server it came from.
//!
//! Which display: `DISPLAY`, and the cookie in `XAUTHORITY`, both from the
//! environment the service gave the agent after checking them (LINUX.md
//! §5.2). x11rb reads both itself.
//!
//! **A blocked server blocks the caller.** The X protocol has no timeouts,
//! and a member can stop their own X server (`kill -STOP`): a capture then
//! never returns, the agent stops answering, and the service's capture
//! stall check reports it (`capture_failing`), as for any agent that goes
//! quiet.

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use faro_platform::PlatformError;
use x11rb::connection::{Connection, RequestConnection};
use x11rb::errors::{ConnectionError, ReplyError, ReplyOrIdError};
use x11rb::protocol::dpms::ConnectionExt as _;
use x11rb::protocol::randr::ConnectionExt as _;
use x11rb::protocol::res::ConnectionExt as _;
use x11rb::protocol::shm::ConnectionExt as _;
use x11rb::protocol::xproto::{ImageOrder, VisualClass, Window};
use x11rb::rust_connection::RustConnection;

use super::pixels::PixelLayout;

x11rb::atom_manager! {
    /// The atoms the backend reads.
    pub(crate) Atoms: AtomsCookie {
        _NET_ACTIVE_WINDOW,
        _NET_WM_NAME,
        _GTK_APPLICATION_ID,
        _KDE_NET_WM_DESKTOP_FILE,
        UTF8_STRING,
    }
}

/// Why a request to the X server failed.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub(crate) enum XError {
    /// The connection is gone or unusable; the next call opens a new one.
    #[error("the connection to the X server failed: {0}")]
    Connection(String),
    /// The server refused one request. Names the request and the kind of
    /// X error, never anything from the screen.
    #[error("{what} was refused by the X server ({kind})")]
    Request { what: &'static str, kind: String },
    /// This display can't be captured at all.
    #[error("{0}")]
    Unavailable(String),
    /// The server's answer wasn't an image Faro can read.
    #[error("{0}")]
    Image(&'static str),
}

impl XError {
    pub(crate) fn is_connection(&self) -> bool {
        matches!(self, XError::Connection(_))
    }

    /// A reply's error, naming the request it answered.
    pub(crate) fn reply(what: &'static str, e: ReplyError) -> XError {
        match e {
            ReplyError::ConnectionError(e) => XError::Connection(e.to_string()),
            ReplyError::X11Error(e) => XError::Request {
                what,
                kind: format!("{:?}", e.error_kind),
            },
        }
    }
}

impl From<ConnectionError> for XError {
    fn from(e: ConnectionError) -> Self {
        XError::Connection(e.to_string())
    }
}

impl From<ReplyOrIdError> for XError {
    fn from(e: ReplyOrIdError) -> Self {
        match e {
            ReplyOrIdError::IdsExhausted => XError::Connection("no X resource ids left".into()),
            ReplyOrIdError::ConnectionError(e) => XError::Connection(e.to_string()),
            ReplyOrIdError::X11Error(e) => XError::Request {
                what: "a request",
                kind: format!("{:?}", e.error_kind),
            },
        }
    }
}

impl From<XError> for PlatformError {
    fn from(e: XError) -> Self {
        match e {
            XError::Unavailable(why) => PlatformError::Unavailable(why),
            other => PlatformError::Os(other.to_string()),
        }
    }
}

/// One open connection and what was learned about the server when it
/// opened.
pub(crate) struct XConn {
    pub conn: RustConnection,
    pub root: Window,
    pub root_depth: u8,
    pub atoms: Atoms,
    /// The root window's pixel layout; `None` when it isn't one Faro reads
    /// (a palette display).
    pub layout: Option<PixelLayout>,
    pub bits_per_pixel: u8,
    pub scanline_pad: u8,
    /// MIT-SHM 1.2 or later: a segment can be handed over as a file
    /// descriptor.
    pub shm: bool,
    /// RandR 1.5 or later: the server lists monitors.
    pub randr_monitors: bool,
    /// RandR 1.3 or later: the server tells its CRTCs without looking for
    /// new monitors first.
    pub randr_crtcs: bool,
    pub screensaver: bool,
    pub dpms: bool,
    /// X-Resource 1.2 or later: the server says which process owns a window.
    pub client_pids: bool,
    /// The server is Xwayland, which shows only the X11 windows of a
    /// Wayland session.
    pub xwayland: bool,
    /// Which connection this is, so what belongs to an earlier one (a
    /// shared-memory segment) is told apart.
    pub generation: u64,
}

static GENERATION: AtomicU64 = AtomicU64::new(1);

impl XConn {
    fn open(name: Option<&str>) -> Result<XConn, XError> {
        let (conn, screen_num) = RustConnection::connect(name)
            .map_err(|e| XError::Unavailable(format!("no X display to capture: {e}")))?;
        let setup = conn.setup();
        let screen = setup
            .roots
            .get(screen_num)
            .ok_or_else(|| XError::Unavailable("the X display has no such screen".into()))?;
        let (root, root_depth, root_visual) = (screen.root, screen.root_depth, screen.root_visual);
        let format = setup.pixmap_formats.iter().find(|f| f.depth == root_depth);
        let (bits_per_pixel, scanline_pad) =
            format.map_or((0, 0), |f| (f.bits_per_pixel, f.scanline_pad));
        let visual = screen
            .allowed_depths
            .iter()
            .flat_map(|d| d.visuals.iter())
            .find(|v| v.visual_id == root_visual)
            .filter(|v| matches!(v.class, VisualClass::TRUE_COLOR | VisualClass::DIRECT_COLOR));
        let layout = visual.and_then(|v| {
            PixelLayout::new(
                bits_per_pixel,
                setup.image_byte_order == ImageOrder::MSB_FIRST,
                v.red_mask,
                v.green_mask,
                v.blue_mask,
            )
        });

        let atoms = Atoms::new(&conn)?
            .reply()
            .map_err(|e| XError::reply("InternAtom", e))?;
        let has = |name: &'static str| -> Result<bool, XError> {
            Ok(conn.extension_information(name)?.is_some())
        };
        // An extension that is there but doesn't answer its version
        // request is treated as absent.
        let shm = has(x11rb::protocol::shm::X11_EXTENSION_NAME)?
            && conn
                .shm_query_version()?
                .reply()
                .is_ok_and(|v| (v.major_version, v.minor_version) >= (1, 2));
        let randr = if has(x11rb::protocol::randr::X11_EXTENSION_NAME)? {
            let version = conn.randr_query_version(1, 5)?.reply();
            version.map_or((0, 0), |v| (v.major_version, v.minor_version))
        } else {
            (0, 0)
        };
        let randr_monitors = randr >= (1, 5);
        let randr_crtcs = randr >= (1, 3);
        let screensaver = has(x11rb::protocol::screensaver::X11_EXTENSION_NAME)?;
        let dpms = has(x11rb::protocol::dpms::X11_EXTENSION_NAME)?
            && conn.dpms_capable()?.reply().is_ok_and(|c| c.capable);
        let client_pids = has(x11rb::protocol::res::X11_EXTENSION_NAME)?
            && conn
                .res_query_version(1, 2)?
                .reply()
                .is_ok_and(|v| (v.server_major, v.server_minor) >= (1, 2));
        let xwayland = has("XWAYLAND")? || (randr_crtcs && xwayland_outputs(&conn, root)?);

        Ok(XConn {
            conn,
            root,
            root_depth,
            atoms,
            layout,
            bits_per_pixel,
            scanline_pad,
            shm,
            randr_monitors,
            randr_crtcs,
            screensaver,
            dpms,
            client_pids,
            xwayland,
            generation: GENERATION.fetch_add(1, Ordering::Relaxed),
        })
    }
}

/// Whether an output is called `XWAYLAND0` or so, as Xwayland names its own.
/// Its extension came with version 23.1; Ubuntu 22.04 has 22.1.
fn xwayland_outputs(conn: &RustConnection, root: Window) -> Result<bool, XError> {
    let resources = match conn.randr_get_screen_resources_current(root)?.reply() {
        Ok(r) => r,
        Err(ReplyError::X11Error(_)) => return Ok(false),
        Err(e) => return Err(XError::reply("RRGetScreenResourcesCurrent", e)),
    };
    for output in resources.outputs {
        let info = conn.randr_get_output_info(output, resources.config_timestamp)?;
        match info.reply() {
            Ok(i) if i.name.starts_with(b"XWAYLAND") => return Ok(true),
            Ok(_) | Err(ReplyError::X11Error(_)) => {}
            Err(e) => return Err(XError::reply("RRGetOutputInfo", e)),
        }
    }
    Ok(false)
}

struct Inner {
    /// The display's name; `None` for `$DISPLAY`.
    name: Option<String>,
    conn: Mutex<Option<Arc<XConn>>>,
    /// Whether the last attempt to connect failed, so a display that isn't
    /// there is logged once and not at every poll.
    failing: AtomicBool,
}

/// The X display the agent watches. Clones share one connection.
#[derive(Clone)]
pub struct Display(Arc<Inner>);

impl std::fmt::Debug for Display {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Display")
            .field("name", &self.0.name)
            .finish_non_exhaustive()
    }
}

impl Display {
    /// The display named `name` (`:0`), or the one in `$DISPLAY`. Nothing
    /// is opened until it is first used.
    pub fn new(name: Option<String>) -> Display {
        Display(Arc::new(Inner {
            name,
            conn: Mutex::new(None),
            failing: AtomicBool::new(false),
        }))
    }

    /// The open connection, opening one if there is none.
    pub(crate) fn get(&self) -> Result<Arc<XConn>, XError> {
        let mut slot = self.0.conn.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(x) = slot.as_ref() {
            return Ok(x.clone());
        }
        match XConn::open(self.0.name.as_deref()) {
            Ok(x) => {
                tracing::info!(
                    shared_memory = x.shm,
                    monitors = x.randr_monitors,
                    idle = x.screensaver,
                    dpms = x.dpms,
                    client_pids = x.client_pids,
                    "connected to the X display"
                );
                if x.xwayland {
                    tracing::warn!("the X display is Xwayland, which Faro doesn't capture");
                }
                self.0.failing.store(false, Ordering::Relaxed);
                let x = Arc::new(x);
                *slot = Some(x.clone());
                Ok(x)
            }
            Err(e) => {
                if !self.0.failing.swap(true, Ordering::Relaxed) {
                    tracing::warn!(error = %e, "cannot connect to the X display; will retry");
                }
                Err(e)
            }
        }
    }

    /// Forget `x`, if it is still the open connection.
    fn forget(&self, x: &Arc<XConn>) {
        let mut slot = self.0.conn.lock().unwrap_or_else(|e| e.into_inner());
        if slot.as_ref().is_some_and(|cur| Arc::ptr_eq(cur, x)) {
            tracing::warn!("the connection to the X display was lost");
            *slot = None;
        }
    }

    /// Run `f` on the connection. A connection error forgets it, so the
    /// next call starts from a new one.
    pub(crate) fn with<T>(
        &self,
        f: impl FnOnce(&Arc<XConn>) -> Result<T, XError>,
    ) -> Result<T, XError> {
        let x = self.get()?;
        let out = f(&x);
        if out.as_ref().is_err_and(XError::is_connection) {
            self.forget(&x);
        }
        out
    }
}
