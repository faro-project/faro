//! The agent's connection to a wlroots compositor: its screens, on request;
//! and what it says by itself of idleness, dark screens and windows.

use std::path::PathBuf;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{mpsc, Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use tokio::sync::{oneshot, Notify};
use wayland_client::protocol::{
    wl_buffer, wl_callback, wl_output, wl_registry, wl_shm, wl_shm_pool,
};
use wayland_client::{event_created_child, Connection, Dispatch, Proxy as _, QueueHandle, WEnum};
use wayland_protocols::ext::image_capture_source::v1::client::{
    ext_image_capture_source_v1 as source,
    ext_output_image_capture_source_manager_v1 as source_manager,
};
use wayland_protocols::ext::image_copy_capture::v1::client::{
    ext_image_copy_capture_frame_v1 as copy_frame,
    ext_image_copy_capture_manager_v1 as copy_manager,
    ext_image_copy_capture_session_v1 as copy_session,
};
use wayland_protocols::xdg::xdg_output::zv1::client::{zxdg_output_manager_v1, zxdg_output_v1};
use wayland_protocols_wlr::foreign_toplevel::v1::client::{
    zwlr_foreign_toplevel_handle_v1 as toplevel, zwlr_foreign_toplevel_manager_v1 as toplevels,
};
use wayland_protocols_wlr::output_power_management::v1::client::{
    zwlr_output_power_manager_v1 as power_manager, zwlr_output_power_v1 as power,
};
use wayland_protocols_wlr::screencopy::v1::client::{
    zwlr_screencopy_frame_v1 as frame, zwlr_screencopy_manager_v1 as screencopy,
};

use super::memory::Memory;
use super::rules::{self, Image, Offered, Way};
use super::sway;
use crate::front::{Focus, FrontWindow, Latest, Worker};
use crate::integrity::others_can_change;
use crate::pixels::{downscale, Scaled, Turn};
use crate::session::SessionFacts;
use crate::wayland::asker::{Asker, Asks};
use crate::wayland::conn::{self, Client, Global, State};
use crate::wayland::idle::{IdleRule, GRACE, TIMEOUT};
use crate::wayland::watcher::Board;
use crate::wayland::{Watch, FORGET_AFTER};
use crate::xdg::apps::DesktopFiles;

/// How sway may take to say whose window is in front, each time it is asked.
const SWAY_LIMIT: Duration = Duration::from_millis(300);
/// How often it is asked about one window whose turn it isn't yet by its own
/// account, and how long after the last time.
const SWAY_TRIES: u32 = 4;
const SWAY_AGAIN: Duration = Duration::from_millis(60);

/// How the compositor is asked. [`Options::new`] is what the agent uses;
/// tests change the socket, the program and the waits.
#[derive(Debug, Clone)]
pub struct Options {
    /// Its Wayland socket; `None`: there is none.
    pub socket: Option<PathBuf>,
    /// The files it may run from. `None`: any program of the system's, as
    /// there are many. The service has looked at it before it started the
    /// agent ([`crate::session_display`]).
    pub programs: Option<Vec<PathBuf>>,
    /// Where sway's own socket is looked for.
    pub runtime_dir: Option<PathBuf>,
    /// See [`TIMEOUT`].
    pub idle_timeout: Duration,
    /// See [`GRACE`].
    pub idle_grace: Duration,
    /// See [`FORGET_AFTER`].
    pub forget_after: Duration,
    /// See [`conn::RETRY`].
    pub retry: Duration,
}

impl Options {
    /// The compositor `WAYLAND_DISPLAY` names.
    pub fn new() -> Options {
        Options {
            socket: conn::socket_from_env(),
            programs: None,
            runtime_dir: std::env::var_os("XDG_RUNTIME_DIR").map(PathBuf::from),
            idle_timeout: TIMEOUT,
            idle_grace: GRACE,
            forget_after: FORGET_AFTER,
            retry: conn::RETRY,
        }
    }
}

impl Default for Options {
    fn default() -> Self {
        Self::new()
    }
}

/// How things stand with the connection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Link {
    /// None yet, and nothing has failed.
    Connecting,
    /// None, and why.
    None(String),
    /// There is one; how the compositor gives its screens, if it does.
    Up(Option<Way>),
}

/// One picture of each screen, or why there is none.
#[derive(Default)]
pub struct Pictures {
    pub taken: Vec<(u32, Scaled)>,
    pub failed: Vec<(u32, String)>,
    /// Off, and so not asked.
    pub dark: Vec<u32>,
}

/// What the capture asks of the connection's thread.
struct Ask {
    /// When there have to be pictures.
    until: Instant,
    answer: mpsc::Sender<Pictures>,
}

struct Shared {
    link: Mutex<Link>,
    changed: Condvar,
    ask: Mutex<Option<Ask>>,
    /// There is an ask, or a word of sway's.
    wake: Notify,
    /// The compositor's process; 0 without a connection.
    pid: AtomicU32,
    board: Arc<Board>,
    latest: Latest,
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

impl Shared {
    fn now(&self, link: Link) {
        *lock(&self.link) = link;
        self.changed.notify_all();
    }
}

/// The connection to the session's compositor, on a thread of its own.
/// Clones share it; it ends with the last.
#[derive(Clone)]
pub struct Compositor {
    shared: Arc<Shared>,
    worker: Option<Arc<Worker>>,
}

impl Compositor {
    pub fn connect(options: Options) -> Compositor {
        let shared = Arc::new(Shared {
            link: Mutex::new(Link::Connecting),
            changed: Condvar::new(),
            ask: Mutex::default(),
            wake: Notify::new(),
            pid: AtomicU32::new(0),
            board: Board::new(options.forget_after),
            latest: Latest::default(),
        });
        let worker = match options.socket.clone() {
            None => {
                shared.now(Link::None("the agent was given no WAYLAND_DISPLAY".into()));
                None
            }
            Some(socket) => Some(Worker::start("faro-wayland", {
                let shared = shared.clone();
                move |stopped| async move {
                    let make = || Seen::new(shared.clone(), options.clone());
                    let lost = |why: &str| shared.now(Link::None(why.to_owned()));
                    conn::keep(&socket, options.retry, stopped, make, lost).await;
                }
            })),
        };
        Compositor { shared, worker }
    }

    /// How things stand, once there is something to say or `limit` is over.
    pub fn link(&self, limit: Duration) -> Link {
        let link = lock(&self.shared.link);
        let still = |l: &mut Link| *l == Link::Connecting;
        let waited = self.shared.changed.wait_timeout_while(link, limit, still);
        waited.unwrap_or_else(PoisonError::into_inner).0.clone()
    }

    /// A picture of every screen that isn't off, all asked for at once, before
    /// `until`. An error when the connection ended meanwhile.
    pub fn pictures(&self, until: Instant) -> Result<Pictures, String> {
        let (answer, answered) = mpsc::channel();
        *lock(&self.shared.ask) = Some(Ask { until, answer });
        self.shared.wake.notify_one();
        // Its thread keeps to the time itself; this is for when it doesn't.
        let limit = until.saturating_duration_since(Instant::now()) + Duration::from_millis(500);
        let got = answered.recv_timeout(limit);
        lock(&self.shared.ask).take();
        got.map_err(|e| match e {
            mpsc::RecvTimeoutError::Timeout => "the compositor gave no answer in time".into(),
            mpsc::RecvTimeoutError::Disconnected => "the connection to the compositor ended".into(),
        })
    }

    /// Idle time and dark screens, for the session's state.
    pub fn watch(&self) -> Watch {
        Watch::of(self.shared.board.clone(), self.worker.clone())
    }

    /// The app in front.
    pub fn foreground(&self, facts: SessionFacts, files: DesktopFiles) -> Option<FrontWindow> {
        let worker = self.worker.clone()?;
        Some(FrontWindow::new(
            self.shared.latest.clone(),
            facts,
            files,
            worker,
        ))
    }

    /// The compositor's process, while there is a connection.
    pub fn pid(&self) -> Option<u32> {
        Some(self.shared.pid.load(Ordering::Relaxed)).filter(|p| *p != 0)
    }
}

/// Whether process `pid` runs a program of the system's: one that is
/// installed and that only root can change; or one that hides its file from
/// the agent because root gave it a capability
/// ([`crate::kde::rules::root_gave_it_capabilities`]), as distributions do
/// with sway.
pub(super) fn is_the_systems(pid: u32) -> bool {
    use std::io::ErrorKind::PermissionDenied;
    match crate::procfs::installed_program(pid) {
        Ok(program) => program.is_some_and(|p| others_can_change(&p).is_none()),
        Err(e) if e.kind() == PermissionDenied => {
            crate::kde::rules::root_gave_it_capabilities(&crate::kde::client::process(pid))
        }
        Err(_) => false,
    }
}

/// Which screen of which round an object is about.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Of {
    round: u64,
    output: u32,
}

/// Everything asked before this has been answered.
struct Settled(u64);

struct Output {
    id: u32,
    output: wl_output::WlOutput,
    xdg: Option<zxdg_output_v1::ZxdgOutputV1>,
    power: Option<power::ZwlrOutputPowerV1>,
    /// `None`: a number the protocol doesn't have.
    turn: Option<Turn>,
    /// In the layout, as the output itself says it (wlroots: always 0, 0),
    /// and as `xdg-output` does.
    position: (i32, i32),
    logical: Option<(i32, i32)>,
}

impl Output {
    fn position(&self) -> (i32, i32) {
        self.logical.unwrap_or(self.position)
    }
}

/// The objects a picture is asked for with. Dropping it ends them.
enum Shot {
    Screencopy(frame::ZwlrScreencopyFrameV1),
    ImageCopy {
        source: source::ExtImageCaptureSourceV1,
        session: copy_session::ExtImageCopyCaptureSessionV1,
        frame: Option<copy_frame::ExtImageCopyCaptureFrameV1>,
    },
}

impl Drop for Shot {
    fn drop(&mut self) {
        match self {
            Shot::Screencopy(f) => f.destroy(),
            Shot::ImageCopy {
                source,
                session,
                frame,
            } => {
                if let Some(f) = frame {
                    f.destroy();
                }
                session.destroy();
                source.destroy();
            }
        }
    }
}

/// Memory the compositor knows as a buffer.
struct Drawn {
    image: Image,
    memory: Memory,
    buffer: wl_buffer::WlBuffer,
}

impl Drop for Drawn {
    fn drop(&mut self) {
        self.buffer.destroy();
    }
}

/// One screen's picture on its way.
struct Picture {
    output: u32,
    shot: Option<Shot>,
    /// What the compositor said of it: the size, and the first format that
    /// can be read.
    size: Option<(u32, u32)>,
    format: Option<u32>,
    image: Option<Image>,
    drawn: Option<Drawn>,
    bottom_up: bool,
    /// Said of this picture; else the screen's own.
    turn: Option<Option<Turn>>,
    result: Option<Result<Scaled, String>>,
}

impl Picture {
    fn end(&mut self, result: Result<Scaled, String>) {
        if self.result.is_none() {
            self.result = Some(result);
            self.shot = None;
            self.drawn = None;
        }
    }
}

struct Round {
    number: u64,
    ask: Ask,
    pictures: Vec<Picture>,
    dark: Vec<u32>,
    /// Waiting to hear whether a screen that failed has gone, or gone dark.
    settling: bool,
}

struct Window {
    number: u64,
    handle: toplevel::ZwlrForeignToplevelHandleV1,
    title: String,
    app_id: String,
    /// When it came to the front, in the order of these; 0: it isn't there.
    active: u64,
    /// What was said since the last `done`.
    next: (Option<String>, Option<String>, Option<bool>),
    /// Its process. `None`: not asked, or no answer yet; 0: sway didn't say,
    /// and is asked again when something changes.
    pid: Option<u32>,
}

/// sway is being asked whose a window is.
struct Asking {
    /// The window's number.
    window: u64,
    /// How often it was asked before.
    tries: u32,
    /// Of this one question. An older one's answer has nowhere to go, and
    /// can't be taken for this one or cover it.
    answer: oneshot::Receiver<Option<sway::Focused>>,
}

/// What one connection knows.
struct Seen {
    shared: Arc<Shared>,
    options: Options,
    asker: Asker,
    shm: Option<wl_shm::WlShm>,
    screencopy: Option<screencopy::ZwlrScreencopyManagerV1>,
    copier: Option<copy_manager::ExtImageCopyCaptureManagerV1>,
    sources: Option<source_manager::ExtOutputImageCaptureSourceManagerV1>,
    xdg: Option<zxdg_output_manager_v1::ZxdgOutputManagerV1>,
    power: Option<power_manager::ZwlrOutputPowerManagerV1>,
    toplevels: Option<toplevels::ZwlrForeignToplevelManagerV1>,
    outputs: Vec<Output>,
    round: Option<Round>,
    windows: Vec<Window>,
    /// Something was said of them that isn't told yet. The window that loses
    /// the front and the one that gets it come one after the other, so it is
    /// told when both have.
    moved: bool,
    counter: u64,
    /// sway's own socket, where this is sway.
    sway: Option<PathBuf>,
    /// The last question to sway that still counts.
    asking: Option<Asking>,
}

impl Drop for Seen {
    /// What a connection said goes with it.
    fn drop(&mut self) {
        self.shared.board.ended();
        self.shared.latest.set(None);
        self.shared.pid.store(0, Ordering::Relaxed);
    }
}

impl Asks for Seen {
    fn asker(&mut self) -> &mut Asker {
        &mut self.asker
    }
}

impl Seen {
    fn new(shared: Arc<Shared>, options: Options) -> Seen {
        let idle = IdleRule::new(options.idle_timeout, options.idle_grace);
        shared.board.connected(idle);
        Seen {
            asker: Asker::new(shared.board.clone(), options.idle_timeout),
            shared,
            options,
            shm: None,
            screencopy: None,
            copier: None,
            sources: None,
            xdg: None,
            power: None,
            toplevels: None,
            outputs: Vec::new(),
            round: None,
            windows: Vec::new(),
            moved: false,
            counter: 0,
            sway: None,
            asking: None,
        }
    }

    fn next_number(&mut self) -> u64 {
        self.counter += 1;
        self.counter
    }

    fn way(&self) -> Option<Way> {
        Offered {
            memory: self.shm.is_some(),
            image_copy: self.copier.is_some(),
            output_source: self.sources.is_some(),
            screencopy: self.screencopy.is_some(),
        }
        .way()
    }

    /// Ask for what is still to be asked of each screen.
    fn watch_outputs(&mut self, qh: &QueueHandle<State<Self>>) {
        for o in &mut self.outputs {
            if let (Some(m), None) = (&self.xdg, &o.xdg) {
                o.xdg = Some(m.get_xdg_output(&o.output, qh, o.id));
            }
            if let (Some(m), None) = (&self.power, &o.power) {
                o.power = Some(m.get_output_power(&o.output, qh, o.id));
            }
        }
    }

    fn output(&mut self, id: u32) -> Option<&mut Output> {
        self.outputs.iter_mut().find(|o| o.id == id)
    }

    fn dark(&self, id: u32) -> bool {
        self.shared.board.with(|h| h.displays.is_dark(id))
    }

    // Pictures.

    /// Ask for a picture of every screen that isn't off.
    fn begin(&mut self, ask: Ask, qh: &QueueHandle<State<Self>>) {
        let number = self.next_number();
        let mut round = Round {
            number,
            ask,
            pictures: Vec::new(),
            dark: Vec::new(),
            settling: false,
        };
        let way = self.way();
        for o in &self.outputs {
            // Nothing is drawn on it, so asking only costs time.
            if self.dark(o.id) {
                round.dark.push(o.id);
                continue;
            }
            let of = Of {
                round: number,
                output: o.id,
            };
            let shot = match (way, &self.copier, &self.sources, &self.screencopy) {
                (Some(Way::ImageCopy), Some(copier), Some(sources), _) => {
                    let source = sources.create_source(&o.output, qh, ());
                    // No options: the pointer isn't drawn.
                    let none = copy_manager::Options::empty();
                    let session = copier.create_session(&source, none, qh, of);
                    Some(Shot::ImageCopy {
                        source,
                        session,
                        frame: None,
                    })
                }
                (Some(Way::Screencopy), _, _, Some(m)) => {
                    // 0: without the pointer.
                    Some(Shot::Screencopy(m.capture_output(0, &o.output, qh, of)))
                }
                _ => None,
            };
            let result = shot
                .is_none()
                .then(|| Err("the compositor gives no pictures any more".into()));
            round.pictures.push(Picture {
                output: o.id,
                shot,
                size: None,
                format: None,
                image: None,
                drawn: None,
                bottom_up: false,
                turn: None,
                result,
            });
        }
        self.round = Some(round);
    }

    fn picture(&mut self, of: Of) -> Option<&mut Picture> {
        let round = self.round.as_mut().filter(|r| r.number == of.round)?;
        round.pictures.iter_mut().find(|p| p.output == of.output)
    }

    /// The compositor has said what the picture will be: give it memory to
    /// draw it into.
    fn draw(&mut self, of: Of, qh: &QueueHandle<State<Self>>) {
        let Some(shm) = self.shm.clone() else { return };
        let Some(p) = self.picture(of).filter(|p| p.drawn.is_none()) else {
            return;
        };
        let image = p.image.or_else(|| {
            let (width, height) = p.size?;
            Image::packed(width, height, p.format?)
        });
        let made = image
            .ok_or("the compositor offers no format Faro reads")
            .and_then(|i| Ok((i, i.checked()?.1)))
            .map_err(str::to_owned)
            .and_then(|(image, bytes)| {
                let memory = Memory::new(bytes).map_err(|e| format!("no memory: {e}"))?;
                Ok((image, bytes, memory))
            });
        let (image, bytes, memory) = match made {
            Ok(m) => m,
            Err(why) => return p.end(Err(why)),
        };
        // They fit: `checked` allows far less.
        let int = |n: u32| i32::try_from(n).unwrap_or(i32::MAX);
        let (width, height) = (int(image.width), int(image.height));
        let size = i32::try_from(bytes).unwrap_or(i32::MAX);
        let pool = shm.create_pool(std::os::fd::AsFd::as_fd(&memory), size, qh, ());
        let format = wl_shm::Format::try_from(image.format);
        let Ok(format) = format else {
            pool.destroy();
            return p.end(Err("the picture's format is not one Faro reads".into()));
        };
        let buffer = pool.create_buffer(0, width, height, int(image.stride), format, qh, ());
        pool.destroy();
        match &mut p.shot {
            Some(Shot::Screencopy(f)) => f.copy(&buffer),
            Some(Shot::ImageCopy { session, frame, .. }) => {
                let f = session.create_frame(qh, of);
                f.attach_buffer(&buffer);
                f.damage_buffer(0, 0, width, height);
                f.capture();
                *frame = Some(f);
            }
            None => {}
        }
        p.drawn = Some(Drawn {
            image,
            memory,
            buffer,
        });
    }

    /// The picture is there: read it once, at its final size, and set it
    /// upright.
    fn drawn(&mut self, of: Of) {
        let turn = self.output(of.output).and_then(|o| o.turn);
        let Some(p) = self.picture(of) else { return };
        let Some(d) = p.drawn.take() else {
            return p.end(Err("a picture without anything to draw it into".into()));
        };
        let read = || {
            let turn = p
                .turn
                .unwrap_or(turn)
                .ok_or("the screen's turn is unknown")?;
            let (layout, _) = d.image.checked()?;
            let (w, h, row) = (d.image.width, d.image.height, d.image.stride as usize);
            downscale(
                d.memory.bytes(),
                row,
                w,
                h,
                &layout,
                faro_platform::MAX_FRAME_SIDE,
            )
            .map(|s| s.upright(turn, p.bottom_up))
            .ok_or("the picture is shorter than announced")
        };
        let result = read().map_err(str::to_owned);
        p.end(result);
    }

    fn failed(&mut self, of: Of, why: &str) {
        if let Some(p) = self.picture(of) {
            p.end(Err(why.to_owned()));
        }
    }

    /// Hand the round over once it is complete, or its time is up. How long
    /// until it is, else.
    fn finish(
        &mut self,
        now: Instant,
        qh: &QueueHandle<State<Self>>,
        conn: &Connection,
    ) -> Duration {
        let Some(round) = &mut self.round else {
            return conn::PING;
        };
        let left = round.ask.until.saturating_duration_since(now);
        let open = round.pictures.iter().any(|p| p.result.is_none());
        if !left.is_zero() && open {
            return left;
        }
        let failed = |p: &Picture| matches!(p.result, None | Some(Err(_)));
        if !left.is_zero() && round.pictures.iter().any(failed) {
            // Was it switched off, or unplugged, while it was asked for? The
            // compositor says so before it answers this.
            if !round.settling {
                round.settling = true;
                conn.display().sync(qh, Settled(round.number));
            }
            return left;
        }
        self.hand_over();
        conn::PING
    }

    fn hand_over(&mut self) {
        let Some(round) = self.round.take() else {
            return;
        };
        let positions: Vec<_> = self.outputs.iter().map(Output::position).collect();
        let ids = rules::display_ids(&positions);
        let id = |output: u32| {
            let at = self.outputs.iter().position(|o| o.id == output)?;
            ids.get(at).copied()
        };
        let mut all = Pictures {
            dark: round.dark.into_iter().filter_map(id).collect(),
            ..Pictures::default()
        };
        for p in round.pictures {
            // One that was unplugged is no screen any more.
            let Some(id) = id(p.output) else { continue };
            match p.result {
                Some(Ok(s)) => all.taken.push((id, s)),
                _ if self.dark(p.output) => all.dark.push(id),
                Some(Err(why)) => all.failed.push((id, why)),
                None => all.failed.push((id, "no answer in time".into())),
            }
        }
        // It may have stopped waiting.
        let _ = round.ask.answer.send(all);
    }

    // Windows.

    fn window(&mut self, handle: &toplevel::ZwlrForeignToplevelHandleV1) -> Option<&mut Window> {
        self.windows.iter_mut().find(|w| w.handle == *handle)
    }

    fn in_front(&self) -> Option<&Window> {
        self.windows
            .iter()
            .filter(|w| w.active != 0)
            .max_by_key(|w| w.active)
    }

    /// Say what is in front, or ask sway first whose it is. Until it has
    /// said so, a moment later, the last window stands: the app would
    /// otherwise go by one name and then by another.
    fn tell_front(&mut self) {
        let Some(w) = self.in_front() else {
            self.asking = None;
            return self.shared.latest.set(Some(Focus::default()));
        };
        let number = w.number;
        if w.pid.is_none() && self.sway.is_some() {
            if self.asking.as_ref().is_none_or(|a| a.window != number) {
                self.ask_sway(number, 0);
            }
            return;
        }
        self.shared.latest.set(Some(Focus {
            app_id: w.app_id.clone(),
            also: String::new(),
            app_name: String::new(),
            title: w.title.clone(),
            pid: w.pid.unwrap_or(0),
        }));
    }

    /// Ask whose window `window` is, after `tries` times in vain.
    fn ask_sway(&mut self, window: u64, tries: u32) {
        let Some(socket) = self.sway.clone() else {
            return;
        };
        let wait = if tries == 0 {
            Duration::ZERO
        } else {
            SWAY_AGAIN
        };
        let (says, answer) = oneshot::channel();
        self.asking = Some(Asking {
            window,
            tries,
            answer,
        });
        let shared = self.shared.clone();
        let pid = shared.pid.load(Ordering::Relaxed);
        tokio::spawn(async move {
            tokio::time::sleep(wait).await;
            let answer = tokio::time::timeout(SWAY_LIMIT, sway::ask(&socket, pid)).await;
            let focused = match answer {
                Ok(Ok(f)) => f,
                Ok(Err(why)) => {
                    tracing::debug!(%why, "sway doesn't say whose window is in front");
                    None
                }
                Err(_) => None,
            };
            // It may no longer be wanted.
            let _ = says.send(focused);
            shared.wake.notify_one();
        });
    }

    /// What sway answered.
    fn heard_from_sway(&mut self) {
        let Some(asking) = &mut self.asking else {
            return;
        };
        let said = match asking.answer.try_recv() {
            Ok(said) => said,
            Err(oneshot::error::TryRecvError::Empty) => return,
            // The question ended without an answer: as when sway has none.
            Err(oneshot::error::TryRecvError::Closed) => None,
        };
        let (number, tries) = (asking.window, asking.tries);
        let last = tries + 1 >= SWAY_TRIES;
        let Some(w) = self.windows.iter_mut().find(|w| w.number == number) else {
            return;
        };
        // The two may be a moment apart. A title that changes all the time
        // is let pass in the end; another app never is.
        let its = said.filter(|f| f.app_id == w.app_id && (f.title == w.title || last));
        if its.is_none() && !last {
            return self.ask_sway(number, tries + 1);
        }
        // 0: it goes by what the compositor says alone, until its title
        // changes or it comes to the front again.
        w.pid = Some(its.map_or(0, |f| f.pid));
        self.asking = None;
        self.tell_front();
    }
}

impl Client for Seen {
    async fn believes(&mut self, peer: u32) -> Result<(), String> {
        // SAFETY: has no preconditions and can't fail.
        let me = unsafe { libc::getuid() };
        let its = crate::procfs::status(peer).map(|s| s.uids[0]);
        let good = match &self.options.programs {
            Some(programs) => crate::kde::client::runs_one_of(peer, programs),
            None => is_the_systems(peer),
        };
        if its != Some(me) || !good {
            return Err("the program at the compositor's socket is not one of the system's".into());
        }
        self.shared.pid.store(peer, Ordering::Relaxed);
        self.sway = self
            .options
            .runtime_dir
            .as_ref()
            .map(|dir| sway::socket(dir, me, peer))
            .filter(|s| s.exists());
        Ok(())
    }

    fn added(
        &mut self,
        g: Global<'_>,
        registry: &wl_registry::WlRegistry,
        qh: &QueueHandle<State<Self>>,
    ) {
        self.asker.added(&g, registry, qh);
        match g.interface {
            "wl_shm" => self.shm = Some(registry.bind(g.name, 1, qh, ())),
            "zwlr_screencopy_manager_v1" => {
                self.screencopy = Some(registry.bind(g.name, g.version.min(3), qh, ()));
            }
            "ext_image_copy_capture_manager_v1" => {
                self.copier = Some(registry.bind(g.name, 1, qh, ()));
            }
            "ext_output_image_capture_source_manager_v1" => {
                self.sources = Some(registry.bind(g.name, 1, qh, ()));
            }
            "zxdg_output_manager_v1" => {
                self.xdg = Some(registry.bind(g.name, g.version.min(3), qh, ()));
            }
            "zwlr_output_power_manager_v1" => {
                self.power = Some(registry.bind(g.name, 1, qh, ()));
            }
            "zwlr_foreign_toplevel_manager_v1" => {
                self.toplevels = Some(registry.bind(g.name, g.version.min(3), qh, ()));
            }
            "wl_output" => {
                self.shared.board.with(|h| h.displays.added(g.name));
                self.outputs.push(Output {
                    id: g.name,
                    output: registry.bind(g.name, g.version.min(4), qh, g.name),
                    xdg: None,
                    power: None,
                    turn: Some(Turn::default()),
                    position: (0, 0),
                    logical: None,
                });
            }
            _ => return,
        }
        self.watch_outputs(qh);
    }

    fn removed(&mut self, name: u32) {
        self.shared.board.with(|h| h.displays.removed(name));
        for o in self.outputs.extract_if(.., |o| o.id == name) {
            if let Some(x) = o.xdg {
                x.destroy();
            }
            if let Some(p) = o.power {
                p.destroy();
            }
            if o.output.version() >= 3 {
                o.output.release();
            }
        }
        let round = self.round.as_mut().map(|r| r.pictures.iter_mut());
        for p in round.into_iter().flatten().filter(|p| p.output == name) {
            p.end(Err("the screen was unplugged".into()));
        }
    }

    fn ready(&mut self, _: &QueueHandle<State<Self>>) {
        let (idle, way) = (self.asker.ready(), self.way());
        tracing::info!(
            ?way,
            ?idle,
            screens_off = self.power.is_some(),
            windows = self.toplevels.is_some(),
            processes = self.sway.is_some(),
            "what the compositor offers"
        );
        self.shared.now(Link::Up(way));
    }

    fn turn(&mut self, now: Instant, qh: &QueueHandle<State<Self>>) -> Duration {
        self.asker.turn(now, qh);
        if std::mem::take(&mut self.moved) {
            self.tell_front();
        }
        self.heard_from_sway();
        if self.round.is_none() {
            let ask = lock(&self.shared.ask).take();
            if let Some(ask) = ask {
                self.begin(ask, qh);
            }
        }
        match self.shm.as_ref().and_then(|s| s.backend().upgrade()) {
            Some(backend) => self.finish(now, qh, &Connection::from_backend(backend)),
            None => {
                self.hand_over();
                conn::PING
            }
        }
    }

    fn answered(&mut self, now: Instant) {
        self.shared.board.with(|h| h.answered = Some(now));
    }

    async fn woken(&mut self) {
        self.shared.wake.notified().await;
    }
}

impl Dispatch<wl_callback::WlCallback, Settled> for State<Seen> {
    fn event(
        state: &mut Self,
        _: &wl_callback::WlCallback,
        _: wl_callback::Event,
        of: &Settled,
        _: &Connection,
        _: &QueueHandle<Self>,
    ) {
        let seen = &mut state.client;
        if seen.round.as_ref().is_some_and(|r| r.number == of.0) {
            seen.hand_over();
        }
    }
}

impl Dispatch<wl_output::WlOutput, u32> for State<Seen> {
    fn event(
        state: &mut Self,
        _: &wl_output::WlOutput,
        event: wl_output::Event,
        id: &u32,
        _: &Connection,
        _: &QueueHandle<Self>,
    ) {
        match event {
            wl_output::Event::Geometry {
                x, y, transform, ..
            } => {
                if let Some(o) = state.client.output(*id) {
                    o.position = (x, y);
                    o.turn = Turn::from_number(transform.into());
                }
            }
            wl_output::Event::Name { name } => {
                state
                    .client
                    .shared
                    .board
                    .with(|h| h.displays.named(*id, name));
            }
            _ => {}
        }
    }
}

impl Dispatch<zxdg_output_v1::ZxdgOutputV1, u32> for State<Seen> {
    fn event(
        state: &mut Self,
        _: &zxdg_output_v1::ZxdgOutputV1,
        event: zxdg_output_v1::Event,
        id: &u32,
        _: &Connection,
        _: &QueueHandle<Self>,
    ) {
        if let zxdg_output_v1::Event::LogicalPosition { x, y } = event {
            if let Some(o) = state.client.output(*id) {
                o.logical = Some((x, y));
            }
        }
    }
}

impl Dispatch<power::ZwlrOutputPowerV1, u32> for State<Seen> {
    fn event(
        state: &mut Self,
        _: &power::ZwlrOutputPowerV1,
        event: power::Event,
        id: &u32,
        _: &Connection,
        _: &QueueHandle<Self>,
    ) {
        let off = match event {
            power::Event::Mode {
                mode: WEnum::Value(power::Mode::Off),
            } => Some(true),
            power::Event::Mode { .. } => Some(false),
            // Another program holds it, or it can't be switched.
            power::Event::Failed => None,
            _ => return,
        };
        state.client.shared.board.with(|h| {
            h.displays.supported(*id, off.is_some());
            h.displays.mode(*id, if off == Some(true) { 3 } else { 0 });
            h.displays.done(*id);
        });
    }
}

impl Dispatch<frame::ZwlrScreencopyFrameV1, Of> for State<Seen> {
    fn event(
        state: &mut Self,
        proxy: &frame::ZwlrScreencopyFrameV1,
        event: frame::Event,
        of: &Of,
        _: &Connection,
        qh: &QueueHandle<Self>,
    ) {
        let seen = &mut state.client;
        match event {
            frame::Event::Buffer {
                format,
                width,
                height,
                stride,
            } => {
                let Some(p) = seen.picture(*of) else { return };
                let format = u32::from(format);
                if p.image.is_none() && rules::layout(format).is_some() {
                    p.image = Some(Image {
                        width,
                        height,
                        stride,
                        format,
                    });
                }
                // From version 3 on, there may be another.
                if proxy.version() < 3 {
                    seen.draw(*of, qh);
                }
            }
            frame::Event::BufferDone => seen.draw(*of, qh),
            frame::Event::Flags { flags } => {
                if let Some(p) = seen.picture(*of) {
                    let flags = flags.into_result().unwrap_or(frame::Flags::empty());
                    p.bottom_up = flags.contains(frame::Flags::YInvert);
                }
            }
            frame::Event::Ready { .. } => seen.drawn(*of),
            frame::Event::Failed => seen.failed(*of, "the compositor gave no picture"),
            _ => {}
        }
    }
}

impl Dispatch<copy_session::ExtImageCopyCaptureSessionV1, Of> for State<Seen> {
    fn event(
        state: &mut Self,
        _: &copy_session::ExtImageCopyCaptureSessionV1,
        event: copy_session::Event,
        of: &Of,
        _: &Connection,
        qh: &QueueHandle<Self>,
    ) {
        let seen = &mut state.client;
        match event {
            copy_session::Event::BufferSize { width, height } => {
                if let Some(p) = seen.picture(*of) {
                    p.size = Some((width, height));
                }
            }
            copy_session::Event::ShmFormat { format } => {
                let format = u32::from(format);
                if let Some(p) = seen.picture(*of) {
                    if p.format.is_none() && rules::layout(format).is_some() {
                        p.format = Some(format);
                    }
                }
            }
            copy_session::Event::Done => seen.draw(*of, qh),
            copy_session::Event::Stopped => {
                seen.failed(*of, "the compositor stopped the capture");
            }
            _ => {}
        }
    }
}

impl Dispatch<copy_frame::ExtImageCopyCaptureFrameV1, Of> for State<Seen> {
    fn event(
        state: &mut Self,
        _: &copy_frame::ExtImageCopyCaptureFrameV1,
        event: copy_frame::Event,
        of: &Of,
        _: &Connection,
        _: &QueueHandle<Self>,
    ) {
        let seen = &mut state.client;
        match event {
            copy_frame::Event::Transform { transform } => {
                if let Some(p) = seen.picture(*of) {
                    p.turn = Some(Turn::from_number(transform.into()));
                }
            }
            copy_frame::Event::Ready => seen.drawn(*of),
            copy_frame::Event::Failed { .. } => {
                seen.failed(*of, "the compositor gave no picture");
            }
            _ => {}
        }
    }
}

impl Dispatch<toplevels::ZwlrForeignToplevelManagerV1, ()> for State<Seen> {
    fn event(
        state: &mut Self,
        _: &toplevels::ZwlrForeignToplevelManagerV1,
        event: toplevels::Event,
        (): &(),
        _: &Connection,
        _: &QueueHandle<Self>,
    ) {
        let seen = &mut state.client;
        match event {
            toplevels::Event::Toplevel { toplevel } => {
                let number = seen.next_number();
                seen.windows.push(Window {
                    number,
                    handle: toplevel,
                    title: String::new(),
                    app_id: String::new(),
                    active: 0,
                    next: (None, None, None),
                    pid: None,
                });
            }
            toplevels::Event::Finished => {
                seen.toplevels = None;
                seen.windows.clear();
                seen.shared.latest.set(None);
            }
            _ => {}
        }
    }

    event_created_child!(State<Seen>, toplevels::ZwlrForeignToplevelManagerV1, [
        toplevels::EVT_TOPLEVEL_OPCODE => (toplevel::ZwlrForeignToplevelHandleV1, ()),
    ]);
}

impl Dispatch<toplevel::ZwlrForeignToplevelHandleV1, ()> for State<Seen> {
    fn event(
        state: &mut Self,
        handle: &toplevel::ZwlrForeignToplevelHandleV1,
        event: toplevel::Event,
        (): &(),
        _: &Connection,
        _: &QueueHandle<Self>,
    ) {
        let seen = &mut state.client;
        if matches!(event, toplevel::Event::Closed) {
            seen.windows.retain(|w| w.handle != *handle);
            handle.destroy();
            seen.moved = true;
            return;
        }
        let number = seen.next_number();
        let Some(w) = seen.window(handle) else { return };
        match event {
            toplevel::Event::Title { title } => w.next.0 = Some(title),
            toplevel::Event::AppId { app_id } => w.next.1 = Some(app_id),
            toplevel::Event::State { state } => {
                let activated = toplevel::State::Activated as u32;
                w.next.2 = Some(
                    state
                        .as_chunks::<4>()
                        .0
                        .iter()
                        .any(|n| *n == activated.to_ne_bytes()),
                );
            }
            toplevel::Event::Done => {
                let (title, app_id, active) = std::mem::take(&mut w.next);
                let to_front = active == Some(true) && w.active == 0;
                // sway may only have been slow, as at a login.
                if w.pid == Some(0) && (to_front || title.is_some()) {
                    w.pid = None;
                }
                if let Some(t) = title {
                    w.title = t;
                }
                if let Some(a) = app_id {
                    w.app_id = a;
                }
                if to_front {
                    w.active = number;
                } else if active == Some(false) {
                    w.active = 0;
                }
                seen.moved = true;
            }
            _ => {}
        }
    }
}

trait Its: Client {}
impl Its for Seen {}
silent!(
    Its;
    wl_shm::WlShm,
    wl_shm_pool::WlShmPool,
    wl_buffer::WlBuffer,
    screencopy::ZwlrScreencopyManagerV1,
    copy_manager::ExtImageCopyCaptureManagerV1,
    source_manager::ExtOutputImageCaptureSourceManagerV1,
    source::ExtImageCaptureSourceV1,
    zxdg_output_manager_v1::ZxdgOutputManagerV1,
    power_manager::ZwlrOutputPowerManagerV1,
);
