//! Screen capture on X11 (LINUX.md §6.1).
//!
//! # How
//!
//! The root window is read with `ShmGetImage` (MIT-SHM), one rectangle for
//! each monitor: what each active CRTC shows, whatever the monitor list,
//! which any program can redefine, says ([`super::monitors`]). The server writes the pixels
//! into memory it shares with the agent, so they never pass through the
//! connection, and a 4K monitor costs one 33 MB write by the server and one
//! read by the agent. Where shared memory can't be used (an X display on
//! another computer, a server without MIT-SHM 1.2), plain `GetImage`
//! returns the same bytes over the connection.
//!
//! The image is box-filtered to at most [`MAX_FRAME_SIDE`] as it is read
//! ([`super::pixels::downscale`]), so no full-size copy is made on the
//! agent's side.
//!
//! No consent is asked for and none can be given or taken away: X11 lets
//! every client read the screen ([`PermissionState::NotRequired`]).
//!
//! # One display failing
//!
//! A round succeeds when at least one monitor gave a frame. A monitor that
//! fails while others work is recorded in the shared [`DisplayHealth`], and
//! [`super::X11Tamper`] reports it after
//! [`faro_platform::DISPLAY_FAIL_AFTER`] rounds, as on a Mac and Windows. One
//! that is over the limit of [`monitors::MAX_MONITORS`] counts as failing.
//!
//! # Never on a Wayland session
//!
//! An X client on a Wayland session talks to Xwayland and sees only X11
//! windows, on a black background where the Wayland ones are. The agent
//! picks this backend from the session's type, which the service gave it,
//! never from `DISPLAY` being set (LINUX.md §6.1). As a second check, a
//! server that announces itself as Xwayland (its `XWAYLAND` extension, or in
//! versions before 23.1 the names of its outputs) is refused: every capture fails saying so, which the service reports.
//!
//! # What a member can do to it
//!
//! Everything, without root: any X client can draw over the screen or put
//! another server in front of this one (LINUX.md §5.4). The report says the
//! capture came from an X11 session.
//!
//! # Privacy
//!
//! Frames exist only in memory. The shared segment is anonymous memory
//! (`memfd_create`, never a file on a disk) that only the agent and the X
//! server hold. It lives for one capture round: it is wiped after every
//! read, and wiped again and unmapped when the round ends, so no screen
//! and no memory the size of one is kept between captures. A
//! `GetImage` reply is wiped as soon as it is read, but its bytes also pass
//! through the connection's read buffer, which this crate doesn't own and
//! can't wipe; that path is the fallback. Errors carry request names,
//! error kinds and sizes only.

use std::os::fd::{FromRawFd, OwnedFd};
use std::ptr::NonNull;
use std::sync::Arc;

use faro_platform::{
    DisplayHealth, Frame, PermissionState, PixelFormat, Result as PlatformResult, ScreenCapture,
    MAX_FRAME_SIDE,
};
use x11rb::connection::Connection;
use x11rb::errors::ReplyError;
use x11rb::protocol::randr::{ConnectionExt as _, SetConfig};
use x11rb::protocol::shm::{self, ConnectionExt as _};
use x11rb::protocol::xproto::{ConnectionExt as _, ImageFormat};
use zeroize::{Zeroize, Zeroizing};

use super::conn::{Display, XConn, XError};
use super::monitors::{self, Monitor, Rect};
use super::pixels::{self, PixelLayout, Scaled};

/// Every plane of the image.
const ALL_PLANES: u32 = !0;

/// Memory the X server writes captured pixels into, for one capture round.
///
/// Anonymous shared memory, mapped here and handed to the server as a file
/// descriptor (`ShmAttachFd`). Wiped and unmapped on drop.
struct Segment {
    owner: Arc<XConn>,
    id: shm::Seg,
    ptr: NonNull<u8>,
    len: usize,
}

// SAFETY: the mapping belongs to this value alone on the agent's side, and
// is only read or written through `&self`/`&mut self`.
unsafe impl Send for Segment {}

impl Segment {
    /// A segment of at least `size` bytes, attached to `x`'s server.
    fn create(x: &Arc<XConn>, size: usize) -> Result<Segment, XError> {
        let os = |what: &str| {
            XError::Unavailable(format!("{what}: {}", std::io::Error::last_os_error()))
        };
        // SAFETY: sysconf has no preconditions.
        let page = usize::try_from(unsafe { libc::sysconf(libc::_SC_PAGESIZE) }).unwrap_or(4096);
        let len = size
            .max(1)
            .checked_next_multiple_of(page.max(1))
            .ok_or(XError::Image("the screen is too large to capture"))?;
        let file_len =
            libc::off_t::try_from(len).map_err(|_| XError::Image("the screen is too large"))?;
        // SAFETY: the name is a NUL-terminated literal.
        let raw = unsafe { libc::memfd_create(c"faro-capture".as_ptr(), libc::MFD_CLOEXEC) };
        if raw < 0 {
            return Err(os("memfd_create"));
        }
        // SAFETY: `raw` was just opened and is owned by nothing else.
        let fd = unsafe { OwnedFd::from_raw_fd(raw) };
        // SAFETY: `raw` is an open descriptor.
        if unsafe { libc::ftruncate(raw, file_len) } != 0 {
            return Err(os("ftruncate"));
        }
        // SAFETY: a new shared mapping of `len` bytes of the file just
        // sized to `len`; the result is checked.
        let map = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                len,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_SHARED,
                raw,
                0,
            )
        };
        if map == libc::MAP_FAILED {
            return Err(os("mmap"));
        }
        let Some(ptr) = NonNull::new(map.cast::<u8>()) else {
            return Err(XError::Unavailable("mmap gave no address".into()));
        };
        // From here the mapping is the segment's, and its drop unmaps it.
        let mut segment = Segment {
            owner: x.clone(),
            id: 0,
            ptr,
            len,
        };
        let id = x.conn.generate_id()?;
        // The descriptor goes to the server, which maps the same memory;
        // x11rb closes this end once it is sent.
        x.conn
            .shm_attach_fd(id, fd, false)?
            .check()
            .map_err(|e| XError::reply("ShmAttachFd", e))?;
        segment.id = id;
        Ok(segment)
    }

    /// The first `len` bytes (at most the whole segment).
    fn bytes(&self, len: usize) -> &[u8] {
        // SAFETY: `ptr` maps `self.len` readable bytes for as long as
        // `self` lives. The server writes to them only while it answers a
        // `ShmGetImage`, and every caller has that answer before reading.
        unsafe { std::slice::from_raw_parts(self.ptr.as_ptr(), len.min(self.len)) }
    }

    /// Overwrite the first `len` bytes with zeros.
    fn wipe(&mut self, len: usize) {
        // SAFETY: as in `bytes`, and `&mut self` makes this the only use.
        unsafe { std::slice::from_raw_parts_mut(self.ptr.as_ptr(), len.min(self.len)) }.zeroize();
    }
}

impl Drop for Segment {
    fn drop(&mut self) {
        self.wipe(self.len);
        // SAFETY: the mapping made in `create`, unmapped once.
        unsafe { libc::munmap(self.ptr.as_ptr().cast(), self.len) };
        if self.id != 0 {
            // The server unmaps its side. On a connection that is gone it
            // already has.
            if let Ok(cookie) = self.owner.conn.shm_detach(self.id) {
                cookie.ignore_error();
            }
            let _ = self.owner.conn.flush();
        }
    }
}

/// [`ScreenCapture`] for an X11 session.
pub struct X11Capture {
    display: Display,
    health: DisplayHealth,
    /// The connection on which shared memory was refused, so it isn't
    /// tried again at every capture.
    shm_refused: Option<u64>,
    use_shm: bool,
    /// Whether the last round read the screen from shared memory.
    shared_last: bool,
    /// Whether the last round found the monitor list to differ from the
    /// screens, so that it is logged once.
    unlisted: bool,
}

impl X11Capture {
    pub fn new(display: Display) -> X11Capture {
        X11Capture {
            display,
            health: DisplayHealth::default(),
            shm_refused: None,
            use_shm: true,
            shared_last: false,
            unlisted: false,
        }
    }

    /// Record displays that fail while others capture in `health`, which
    /// the tamper source reads.
    pub fn with_health(mut self, health: DisplayHealth) -> Self {
        self.health = health;
        self
    }

    /// Always use plain `GetImage`, as on a display without shared memory.
    /// For the probe and the tests, which compare the two paths.
    pub fn without_shared_memory(mut self) -> Self {
        self.use_shm = false;
        self
    }

    /// Whether the last capture read the screen from shared memory.
    pub fn used_shared_memory(&self) -> bool {
        self.shared_last
    }

    /// A segment of at least `size` bytes on `x` for this round, or `None`
    /// where shared memory can't be used.
    fn segment(&mut self, x: &Arc<XConn>, size: usize) -> Option<Segment> {
        if !self.use_shm || !x.shm || self.shm_refused == Some(x.generation) {
            return None;
        }
        match Segment::create(x, size) {
            Ok(s) => Some(s),
            Err(e) => {
                tracing::info!(error = %e, "no shared memory with the X server; capturing with GetImage");
                self.shm_refused = Some(x.generation);
                None
            }
        }
    }

    fn round(&mut self, x: &Arc<XConn>) -> Result<Vec<Frame>, XError> {
        self.shared_last = false;
        if x.xwayland {
            return Err(XError::Unavailable(
                "the X display is Xwayland, which shows only a Wayland session's X11 windows"
                    .into(),
            ));
        }
        let layout = x.layout.ok_or_else(|| {
            XError::Unavailable("the X display's pixel format is not one Faro reads".into())
        })?;
        let root = x
            .conn
            .get_geometry(x.root)?
            .reply()
            .map_err(|e| XError::reply("GetGeometry", e))?;
        let listed = if x.randr_monitors {
            match x.conn.randr_get_monitors(x.root, true)?.reply() {
                Ok(r) => r
                    .monitors
                    .iter()
                    .map(|m| Monitor {
                        id: m.name,
                        rect: Rect {
                            x: m.x.into(),
                            y: m.y.into(),
                            width: m.width.into(),
                            height: m.height.into(),
                        },
                    })
                    .collect(),
                // The whole screen is still there to capture.
                Err(ReplyError::X11Error(_)) => Vec::new(),
                Err(e) => return Err(XError::reply("RRGetMonitors", e)),
            }
        } else {
            Vec::new()
        };
        let crtcs = active_crtcs(x)?;
        let plan = monitors::plan(root.width.into(), root.height.into(), &crtcs, &listed);
        if plan.unlisted != self.unlisted {
            self.unlisted = plan.unlisted;
            if plan.unlisted {
                tracing::info!(
                    listed = listed.len(),
                    active = crtcs.len(),
                    "the X server's monitor list differs from what the screens show \
                     (a program changed it, or a monitor is driven as two); \
                     capturing what the screens show"
                );
            } else {
                tracing::info!("the X server's monitor list matches the screens again");
            }
        }
        let planned = plan.captured;

        // One segment for the round, large enough for the largest monitor.
        let largest = planned
            .iter()
            .filter_map(|m| image_bytes(x, &m.rect).map(|(_, size)| size))
            .max();
        let mut segment = largest.and_then(|size| self.segment(x, size));
        self.shared_last = segment.is_some();

        let (mut frames, mut ok, mut failed) = (Vec::new(), Vec::new(), plan.dropped);
        let mut first_error = None;
        for m in &planned {
            match one(x, &layout, m, segment.as_mut()) {
                Ok(f) => {
                    ok.push(m.id);
                    frames.push(f);
                }
                Err(e) if e.is_connection() => return Err(e),
                Err(e) => {
                    tracing::debug!(display = m.id, error = %e, "a display was not captured");
                    failed.push(m.id);
                    first_error.get_or_insert(e);
                }
            }
        }
        self.health.record(&ok, &failed);
        if frames.is_empty() {
            return Err(first_error
                .unwrap_or_else(|| XError::Unavailable("the X display has no screen".into())));
        }
        Ok(frames)
    }
}

/// What each active CRTC shows, with its X resource id. Empty when that
/// can't be read: the whole root window is captured then.
fn active_crtcs(x: &XConn) -> Result<Vec<Monitor>, XError> {
    if !x.randr_crtcs {
        return Ok(Vec::new());
    }
    let resources = match x.conn.randr_get_screen_resources_current(x.root)?.reply() {
        Ok(r) => r,
        Err(ReplyError::X11Error(_)) => return Ok(Vec::new()),
        Err(e) => return Err(XError::reply("RRGetScreenResourcesCurrent", e)),
    };
    let asked: Vec<_> = resources
        .crtcs
        .iter()
        .map(|c| {
            Ok((
                *c,
                x.conn.randr_get_crtc_info(*c, resources.config_timestamp)?,
            ))
        })
        .collect::<Result<_, XError>>()?;
    let mut active = Vec::new();
    let mut unread = false;
    for (id, reply) in asked {
        match reply.reply() {
            // Its size on the root window: turned with the monitor, and
            // the whole area when a large one is panned over.
            Ok(c) if c.status == SetConfig::SUCCESS => {
                if c.mode != 0 {
                    active.push(Monitor {
                        id,
                        rect: Rect {
                            x: c.x.into(),
                            y: c.y.into(),
                            width: c.width.into(),
                            height: c.height.into(),
                        },
                    });
                }
            }
            // The monitors are being changed at this moment.
            Ok(_) | Err(ReplyError::X11Error(_)) => unread = true,
            Err(e) => return Err(XError::reply("RRGetCrtcInfo", e)),
        }
    }
    if unread {
        active.clear();
    }
    Ok(active)
}

/// The bytes in one row and in the whole image of `rect`, as the server
/// lays it out. `None` for a format or a size Faro doesn't read.
fn image_bytes(x: &XConn, rect: &Rect) -> Option<(usize, usize)> {
    let row = pixels::row_bytes(rect.width, x.bits_per_pixel, x.scanline_pad)?;
    let size = row.checked_mul(usize::try_from(rect.height).ok()?)?;
    Some((row, size))
}

/// One monitor's frame, through `segment` when there is one.
fn one(
    x: &XConn,
    layout: &PixelLayout,
    m: &Monitor,
    segment: Option<&mut Segment>,
) -> Result<Frame, XError> {
    let off_wire = |_| XError::Image("a monitor lies outside what the X protocol can address");
    let (mx, my) = (
        i16::try_from(m.rect.x).map_err(off_wire)?,
        i16::try_from(m.rect.y).map_err(off_wire)?,
    );
    let (w, h) = (
        u16::try_from(m.rect.width).map_err(off_wire)?,
        u16::try_from(m.rect.height).map_err(off_wire)?,
    );
    let (row, size) = image_bytes(x, &m.rect).ok_or(XError::Image(
        "the X display's image format is not one Faro reads",
    ))?;
    let unreadable = XError::Image("the X server's image was not the size or depth asked for");
    let scale = |bytes: &[u8]| {
        pixels::downscale(
            bytes,
            row,
            m.rect.width,
            m.rect.height,
            layout,
            MAX_FRAME_SIDE,
        )
    };

    if let Some(segment) = segment.filter(|s| s.len >= size) {
        let reply = x
            .conn
            .shm_get_image(
                x.root,
                mx,
                my,
                w,
                h,
                ALL_PLANES,
                ImageFormat::Z_PIXMAP.into(),
                segment.id,
                0,
            )?
            .reply();
        match reply {
            Ok(r) => {
                let written = usize::try_from(r.size).unwrap_or(usize::MAX);
                let scaled = (r.depth == x.root_depth && written >= size)
                    .then(|| scale(segment.bytes(size)))
                    .flatten();
                segment.wipe(written.max(size));
                return frame(scaled.ok_or(unreadable)?, m.id);
            }
            // Refused for this rectangle: plain GetImage may still work.
            Err(ReplyError::X11Error(_)) => segment.wipe(size),
            Err(e) => return Err(XError::reply("ShmGetImage", e)),
        }
    }

    let reply = x
        .conn
        .get_image(ImageFormat::Z_PIXMAP, x.root, mx, my, w, h, ALL_PLANES)?
        .reply()
        .map_err(|e| XError::reply("GetImage", e))?;
    let depth = reply.depth;
    let data = Zeroizing::new(reply.data);
    if depth != x.root_depth {
        return Err(unreadable);
    }
    frame(scale(&data).ok_or(unreadable)?, m.id)
}

fn frame(mut scaled: Scaled, display_id: u32) -> Result<Frame, XError> {
    // The buffer moves into the frame, which wipes it when dropped.
    let rgba = std::mem::take(&mut *scaled.rgba);
    Frame::new(
        scaled.width,
        scaled.height,
        PixelFormat::Rgba8,
        display_id,
        rgba,
    )
    .map_err(|_| XError::Image("the captured image had no size"))
}

impl ScreenCapture for X11Capture {
    fn capture_all_displays(&mut self) -> PlatformResult<Vec<Frame>> {
        let display = self.display.clone();
        display.with(|x| self.round(x)).map_err(Into::into)
    }

    fn permission_state(&self) -> PermissionState {
        PermissionState::NotRequired
    }
}
