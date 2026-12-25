//! [`Watch`]: idle time and dark screens from the session's KWin.

use std::path::PathBuf;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use wayland_client::protocol::{wl_output, wl_registry, wl_seat};
use wayland_client::{Connection, Dispatch, Proxy as _, QueueHandle};
use wayland_protocols::ext::idle_notify::v1::client::{
    ext_idle_notification_v1, ext_idle_notifier_v1,
};

use super::conn::{self, Client, Global, State};
use super::displays::{Displays, Screen};
use super::idle::{IdleRule, GRACE, TIMEOUT};
use super::plasma::{
    org_kde_kwin_dpms, org_kde_kwin_dpms_manager, org_kde_kwin_idle, org_kde_kwin_idle_timeout,
};
use super::{Seen, FORGET_AFTER};
use crate::front::Worker;
use crate::kde;
use crate::session::IdleSource;

/// How KWin is watched. [`Options::new`] is what the agent uses; tests
/// change the socket, the bus, the programs and the waits.
#[derive(Debug, Clone)]
pub struct Options {
    /// KWin's Wayland socket; `None`: there is none to watch.
    pub socket: Option<PathBuf>,
    /// The bus KWin has its name on; the session bus when `None`.
    pub bus_address: Option<String>,
    /// The files KWin may run from.
    pub kwin_programs: Vec<PathBuf>,
    /// The files its wrapper may run from.
    pub wrappers: Vec<PathBuf>,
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
            bus_address: None,
            kwin_programs: kde::KWIN_PROGRAMS.iter().map(Into::into).collect(),
            wrappers: kde::KWIN_WRAPPERS.iter().map(Into::into).collect(),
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

/// What one connection has said.
struct Heard {
    source: Option<IdleSource>,
    idle: IdleRule,
    displays: Displays,
    answered: Option<Instant>,
}

struct Board {
    forget_after: Duration,
    /// `None` without a connection.
    heard: Mutex<Option<Heard>>,
}

impl Board {
    fn lock(&self) -> MutexGuard<'_, Option<Heard>> {
        self.heard.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Change what this connection has said.
    fn with<R: Default>(&self, f: impl FnOnce(&mut Heard) -> R) -> R {
        self.lock().as_mut().map(f).unwrap_or_default()
    }

    /// The word on the screens, while it counts.
    fn displays<R: Default>(&self, f: impl FnOnce(&Displays) -> R) -> R {
        let heard = self.lock();
        match heard.as_ref() {
            Some(h) if h.answered.is_some_and(|t| t.elapsed() < self.forget_after) => {
                f(&h.displays)
            }
            _ => R::default(),
        }
    }
}

/// A thread that listens to KWin, and what it has heard. Clones share it;
/// it ends with the last. Asking costs nothing.
#[derive(Clone)]
pub struct Watch {
    board: Arc<Board>,
    _worker: Option<Arc<Worker>>,
}

impl Watch {
    pub fn start(options: Options) -> Watch {
        let board = Arc::new(Board {
            forget_after: options.forget_after,
            heard: Mutex::new(None),
        });
        let worker = match options.socket.clone() {
            None => {
                tracing::warn!("no WAYLAND_DISPLAY: idle time and dark screens are not known");
                None
            }
            Some(socket) => Some(Worker::start("faro-wayland", {
                let board = board.clone();
                move |stopped| async move {
                    let make = || Watcher::new(board.clone(), options.clone());
                    conn::keep(&socket, options.retry, stopped, make).await;
                }
            })),
        };
        Watch {
            board,
            _worker: worker,
        }
    }

    pub fn seen(&self) -> Seen {
        let now = Instant::now();
        let idle = self.board.with(|h| {
            let ms = u64::try_from(h.idle.idle(now).as_millis()).unwrap_or(u64::MAX);
            h.source.map(|s| (ms, s))
        });
        Seen {
            idle,
            display_off: self.board.displays(Displays::all_dark),
        }
    }

    /// The screens that are off.
    pub fn dark_screens(&self) -> Vec<Screen> {
        self.board.displays(Displays::dark)
    }
}

/// The interface that tells of idleness.
enum Notifier {
    Ext(ext_idle_notifier_v1::ExtIdleNotifierV1),
    Kde(org_kde_kwin_idle::OrgKdeKwinIdle),
}

/// A question to it.
#[derive(PartialEq)]
enum Note {
    Ext(ext_idle_notification_v1::ExtIdleNotificationV1),
    Kde(org_kde_kwin_idle_timeout::OrgKdeKwinIdleTimeout),
}

impl Note {
    fn close(self) {
        match self {
            Note::Ext(n) => n.destroy(),
            Note::Kde(n) => n.release(),
        }
    }
}

struct Watcher {
    board: Arc<Board>,
    options: Options,
    seat: Option<wl_seat::WlSeat>,
    ext: Option<ext_idle_notifier_v1::ExtIdleNotifierV1>,
    kde: Option<org_kde_kwin_idle::OrgKdeKwinIdle>,
    /// Which of the two is asked.
    notifier: Option<Notifier>,
    /// The question that is open, and the last that was answered: it is the
    /// one that hears of input.
    open: Option<Note>,
    answered: Option<Note>,
    dpms: Option<org_kde_kwin_dpms_manager::OrgKdeKwinDpmsManager>,
    outputs: Vec<Output>,
}

struct Output {
    id: u32,
    output: wl_output::WlOutput,
    dpms: Option<org_kde_kwin_dpms::OrgKdeKwinDpms>,
}

impl Drop for Watcher {
    /// What a connection said goes with it.
    fn drop(&mut self) {
        *self.board.lock() = None;
    }
}

impl Watcher {
    fn new(board: Arc<Board>, options: Options) -> Watcher {
        *board.lock() = Some(Heard {
            source: None,
            idle: IdleRule::new(options.idle_timeout, options.idle_grace),
            displays: Displays::default(),
            answered: None,
        });
        Watcher {
            board,
            options,
            seat: None,
            ext: None,
            kde: None,
            notifier: None,
            open: None,
            answered: None,
            dpms: None,
            outputs: Vec::new(),
        }
    }

    fn watch_outputs(&mut self, qh: &QueueHandle<State<Self>>) {
        let Some(manager) = &self.dpms else { return };
        for o in self.outputs.iter_mut().filter(|o| o.dpms.is_none()) {
            o.dpms = Some(manager.get(&o.output, qh, o.id));
        }
    }

    fn ask(&self, qh: &QueueHandle<State<Self>>) -> Option<Note> {
        let seat = self.seat.as_ref()?;
        let ms = u32::try_from(self.options.idle_timeout.as_millis()).unwrap_or(u32::MAX);
        Some(match self.notifier.as_ref()? {
            Notifier::Ext(n) if n.version() >= 2 => {
                Note::Ext(n.get_input_idle_notification(ms, seat, qh, ()))
            }
            Notifier::Ext(n) => Note::Ext(n.get_idle_notification(ms, seat, qh, ())),
            Notifier::Kde(n) => Note::Kde(n.get_idle_timeout(seat, ms, qh, ())),
        })
    }

    fn idled(&mut self, note: &Note) {
        if self.open.as_ref() != Some(note) {
            return;
        }
        self.board.with(|h| h.idle.idled(Instant::now()));
        if let Some(old) = std::mem::replace(&mut self.answered, self.open.take()) {
            old.close();
        }
    }

    fn resumed(&mut self, note: &Note) {
        self.board.with(|h| h.idle.resumed());
        // It would answer again, beside the question that is open.
        if self.answered.as_ref() == Some(note) {
            if let Some(old) = self.answered.take() {
                old.close();
            }
        }
    }
}

impl Client for Watcher {
    /// The session's KWin, or the wrapper that made the socket for it.
    async fn believes(&mut self, peer: u32) -> Result<(), String> {
        let bus = kde::client::connect(self.options.bus_address.as_deref())
            .await
            .map_err(|e| e.to_string())?;
        let (_, kwin) = kde::client::find_process(&bus, &self.options.kwin_programs)
            .await
            .map_err(|e| e.to_string())?;
        if peer == kwin || kde::client::started_by(kwin, peer, &self.options.wrappers) {
            return Ok(());
        }
        Err("another program than the session's KWin is at its socket".into())
    }

    fn added(
        &mut self,
        g: Global<'_>,
        registry: &wl_registry::WlRegistry,
        qh: &QueueHandle<State<Self>>,
    ) {
        match g.interface {
            "wl_seat" if self.seat.is_none() => {
                self.seat = Some(registry.bind(g.name, 1, qh, ()));
            }
            "ext_idle_notifier_v1" => {
                self.ext = Some(registry.bind(g.name, g.version.min(2), qh, ()));
            }
            "org_kde_kwin_idle" => {
                self.kde = Some(registry.bind(g.name, 1, qh, ()));
            }
            "org_kde_kwin_dpms_manager" => {
                self.dpms = Some(registry.bind(g.name, 1, qh, ()));
                self.watch_outputs(qh);
            }
            "wl_output" => {
                self.board.with(|h| h.displays.added(g.name));
                self.outputs.push(Output {
                    id: g.name,
                    output: registry.bind(g.name, g.version.min(4), qh, g.name),
                    dpms: None,
                });
                self.watch_outputs(qh);
            }
            _ => {}
        }
    }

    fn removed(&mut self, name: u32) {
        self.board.with(|h| h.displays.removed(name));
        let gone = |o: &mut Output| o.id == name;
        for o in self.outputs.extract_if(.., gone) {
            if let Some(d) = o.dpms {
                d.release();
            }
            if o.output.version() >= 3 {
                o.output.release();
            }
        }
    }

    fn ready(&mut self, _: &QueueHandle<State<Self>>) {
        let (notifier, source) = match (self.ext.take(), self.kde.take()) {
            _ if self.seat.is_none() => (None, None),
            (Some(n), _) => (Some(Notifier::Ext(n)), Some(IdleSource::IdleNotify)),
            (None, Some(n)) => (Some(Notifier::Kde(n)), Some(IdleSource::KwinIdle)),
            (None, None) => (None, None),
        };
        self.notifier = notifier;
        self.board.with(|h| h.source = source);
        let screens = self.dpms.is_some();
        match source {
            Some(source) => tracing::info!(?source, screens, "idle time from the compositor"),
            None => tracing::warn!(screens, "KWin offers no idle time: taken as in use"),
        }
    }

    fn turn(&mut self, now: Instant, qh: &QueueHandle<State<Self>>) -> Duration {
        if self.notifier.is_some() && self.board.with(|h| h.idle.due(now)) {
            self.open = self.ask(qh);
        }
        // Only an answer makes another question due.
        conn::PING
    }

    fn answered(&mut self, now: Instant) {
        self.board.with(|h| h.answered = Some(now));
    }
}

impl Dispatch<wl_output::WlOutput, u32> for State<Watcher> {
    fn event(
        state: &mut Self,
        _: &wl_output::WlOutput,
        event: wl_output::Event,
        id: &u32,
        _: &Connection,
        _: &QueueHandle<Self>,
    ) {
        state.client.board.with(|h| match event {
            wl_output::Event::Name { name } => h.displays.named(*id, name),
            wl_output::Event::Geometry { x, y, .. } => h.displays.placed(*id, (x, y)),
            _ => {}
        });
    }
}

impl Dispatch<org_kde_kwin_dpms::OrgKdeKwinDpms, u32> for State<Watcher> {
    fn event(
        state: &mut Self,
        _: &org_kde_kwin_dpms::OrgKdeKwinDpms,
        event: org_kde_kwin_dpms::Event,
        id: &u32,
        _: &Connection,
        _: &QueueHandle<Self>,
    ) {
        use org_kde_kwin_dpms::Event;
        state.client.board.with(|h| match event {
            Event::Supported { supported } => h.displays.supported(*id, supported != 0),
            Event::Mode { mode } => h.displays.mode(*id, mode),
            Event::Done => h.displays.done(*id),
        });
    }
}

impl Dispatch<ext_idle_notification_v1::ExtIdleNotificationV1, ()> for State<Watcher> {
    fn event(
        state: &mut Self,
        note: &ext_idle_notification_v1::ExtIdleNotificationV1,
        event: ext_idle_notification_v1::Event,
        (): &(),
        _: &Connection,
        _: &QueueHandle<Self>,
    ) {
        let note = Note::Ext(note.clone());
        match event {
            ext_idle_notification_v1::Event::Idled => state.client.idled(&note),
            ext_idle_notification_v1::Event::Resumed => state.client.resumed(&note),
            _ => {}
        }
    }
}

impl Dispatch<org_kde_kwin_idle_timeout::OrgKdeKwinIdleTimeout, ()> for State<Watcher> {
    fn event(
        state: &mut Self,
        note: &org_kde_kwin_idle_timeout::OrgKdeKwinIdleTimeout,
        event: org_kde_kwin_idle_timeout::Event,
        (): &(),
        _: &Connection,
        _: &QueueHandle<Self>,
    ) {
        let note = Note::Kde(note.clone());
        match event {
            org_kde_kwin_idle_timeout::Event::Idle => state.client.idled(&note),
            org_kde_kwin_idle_timeout::Event::Resumed => state.client.resumed(&note),
        }
    }
}

/// Interfaces that say nothing, or nothing that matters here.
macro_rules! silent {
    ($($of:ty),* $(,)?) => {$(
        impl Dispatch<$of, ()> for State<Watcher> {
            fn event(
                _: &mut Self,
                _: &$of,
                _: <$of as wayland_client::Proxy>::Event,
                (): &(),
                _: &Connection,
                _: &QueueHandle<Self>,
            ) {
            }
        }
    )*};
}
silent!(
    wl_seat::WlSeat,
    ext_idle_notifier_v1::ExtIdleNotifierV1,
    org_kde_kwin_idle::OrgKdeKwinIdle,
    org_kde_kwin_dpms_manager::OrgKdeKwinDpmsManager,
);
