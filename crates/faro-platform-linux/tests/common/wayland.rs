//! A stand-in for KWin's Wayland side: a seat, one of the two interfaces
//! that tell of idleness, and screens that can be switched off. With
//! [`wlr::Offers`] it is one for a wlroots compositor instead, which gives
//! pictures of its screens and tells of its windows ([`wlr`]).
//!
//! It answers as KWin 5.27 does in what the agent can see (its source:
//! `idledetector.cpp`, `dpms_interface.cpp`): a question starts its own
//! count; input starts every count again and wakes the ones that are idle;
//! while something inhibits idling, no count runs, and one that is already
//! idle hears of no input.
//!
//! It runs in the test's process, so the process at its socket is the
//! test's. Who that is taken for is the test's to say, with a name on its
//! private session bus.

pub mod wlr;

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use wayland_protocols::ext::idle_notify::v1::server::{
    ext_idle_notification_v1 as ext_note, ext_idle_notifier_v1 as ext,
};
use wayland_server::protocol::{wl_output, wl_seat};
use wayland_server::{
    Client, DataInit, Dispatch, Display, DisplayHandle, GlobalDispatch, ListeningSocket, New,
    Resource as _,
};

use plasma::{
    org_kde_kwin_dpms as dpms, org_kde_kwin_dpms_manager as dpms_manager, org_kde_kwin_idle as kde,
    org_kde_kwin_idle_timeout as kde_note,
};

#[allow(
    dead_code,
    non_camel_case_types,
    unused_unsafe,
    unused_variables,
    non_upper_case_globals,
    non_snake_case,
    unused_imports,
    missing_docs,
    clippy::all
)]
mod plasma {
    use wayland_server;
    use wayland_server::protocol::*;

    pub mod __interfaces {
        use wayland_server::protocol::__interfaces::*;
        wayland_scanner::generate_interfaces!("src/wayland/plasma.xml");
    }
    use self::__interfaces::*;
    wayland_scanner::generate_server_code!("src/wayland/plasma.xml");
}

/// What it offers.
#[derive(Debug, Clone)]
pub struct Offers {
    /// `ext_idle_notifier_v1`, in this version.
    pub ext_idle: Option<u32>,
    pub kde_idle: bool,
    pub dpms: bool,
    pub screens: Vec<Screen>,
    pub wlr: wlr::Offers,
}

impl Default for Offers {
    /// As KWin 5.27.
    fn default() -> Self {
        Offers {
            ext_idle: Some(1),
            kde_idle: true,
            dpms: true,
            screens: vec![Screen::new("eDP-1", (0, 0))],
            wlr: wlr::Offers::default(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Screen {
    pub name: &'static str,
    pub position: (i32, i32),
    /// It can be switched off.
    pub supported: bool,
    /// Its `dpms` mode.
    pub mode: u32,
    /// How it stands: a number of `wl_output.transform`.
    pub transform: u32,
    /// What becomes of a request for its picture.
    pub shot: wlr::Shot,
}

impl Screen {
    pub fn new(name: &'static str, position: (i32, i32)) -> Screen {
        Screen {
            name,
            position,
            supported: true,
            mode: 0,
            transform: 0,
            shot: wlr::Shot::Good,
        }
    }
}

enum Note {
    Ext(ext_note::ExtIdleNotificationV1),
    Kde(kde_note::OrgKdeKwinIdleTimeout),
}

struct Count {
    note: Note,
    timeout: Duration,
    /// `None`: it doesn't run.
    since: Option<Instant>,
    idle: bool,
    /// It takes no notice of inhibitors.
    input_only: bool,
}

struct World {
    offers: Offers,
    counts: Vec<Count>,
    inhibited: bool,
    dpms: Vec<(usize, dpms::OrgKdeKwinDpms)>,
    /// How many questions were asked, and of which kind the last was.
    asked: u32,
    asked_input: bool,
    /// Doesn't read or answer.
    hangs: bool,
    /// The screens' globals.
    globals: Vec<wayland_server::backend::GlobalId>,
    handle: DisplayHandle,
    wlr: wlr::Side,
}

impl World {
    fn ask(&mut self, note: Note, ms: u32, input_only: bool) {
        self.asked += 1;
        self.asked_input = input_only;
        self.counts.push(Count {
            note,
            timeout: Duration::from_millis(ms.into()),
            since: (input_only || !self.inhibited).then(Instant::now),
            idle: false,
            input_only,
        });
    }

    fn look(&mut self) {
        for c in &mut self.counts {
            if !c.idle && c.since.is_some_and(|s| s.elapsed() >= c.timeout) {
                c.idle = true;
                c.since = None;
                match &c.note {
                    Note::Ext(n) => n.idled(),
                    Note::Kde(n) => n.idle(),
                }
            }
        }
    }

    fn input(&mut self) {
        for c in &mut self.counts {
            if self.inhibited && !c.input_only {
                continue;
            }
            c.since = Some(Instant::now());
            if std::mem::take(&mut c.idle) {
                match &c.note {
                    Note::Ext(n) => n.resumed(),
                    Note::Kde(n) => n.resumed(),
                }
            }
        }
    }

    fn inhibit(&mut self, on: bool) {
        self.inhibited = on;
        for c in self.counts.iter_mut().filter(|c| !c.input_only) {
            c.since = (!on).then(Instant::now);
        }
    }

    fn tell_mode(&self, screen: usize) {
        let s = &self.offers.screens[screen];
        for (_, d) in self.dpms.iter().filter(|(i, _)| *i == screen) {
            d.supported(s.supported.into());
            d.mode(s.mode);
            d.done();
        }
    }
}

pub struct FakeCompositor {
    world: Arc<Mutex<World>>,
    stop: Arc<AtomicBool>,
    thread: Option<std::thread::JoinHandle<()>>,
    pub socket: PathBuf,
}

impl FakeCompositor {
    /// Listening at `socket`.
    pub fn start(socket: &Path, offers: Offers) -> FakeCompositor {
        let _ = std::fs::remove_file(socket);
        let listening = ListeningSocket::bind_absolute(socket.to_owned()).expect("a socket");
        let mut display: Display<World> = Display::new().expect("a display");
        let handle = display.handle();
        handle.create_global::<World, wl_seat::WlSeat, ()>(7, ());
        let globals = (0..offers.screens.len())
            .map(|i| handle.create_global::<World, wl_output::WlOutput, usize>(4, i))
            .collect();
        wlr::offer(&handle, &offers.wlr);
        if offers.dpms {
            handle.create_global::<World, dpms_manager::OrgKdeKwinDpmsManager, ()>(1, ());
        }
        if let Some(version) = offers.ext_idle {
            handle.create_global::<World, ext::ExtIdleNotifierV1, ()>(version, ());
        }
        if offers.kde_idle {
            handle.create_global::<World, kde::OrgKdeKwinIdle, ()>(1, ());
        }
        let world = Arc::new(Mutex::new(World {
            offers,
            counts: Vec::new(),
            inhibited: false,
            dpms: Vec::new(),
            asked: 0,
            asked_input: false,
            hangs: false,
            globals,
            handle: handle.clone(),
            wlr: wlr::Side::default(),
        }));
        let stop = Arc::new(AtomicBool::new(false));
        let thread = std::thread::spawn({
            let (world, stop) = (world.clone(), stop.clone());
            let mut handle = display.handle();
            move || {
                while !stop.load(Ordering::Relaxed) {
                    let mut w = world.lock().unwrap();
                    if !w.hangs {
                        while let Ok(Some(client)) = listening.accept() {
                            handle
                                .insert_client(client, Arc::new(()))
                                .expect("a client");
                        }
                        display.dispatch_clients(&mut w).expect("dispatch");
                        w.look();
                        display.flush_clients().expect("flush");
                    }
                    drop(w);
                    std::thread::sleep(Duration::from_millis(2));
                }
            }
        });
        FakeCompositor {
            world,
            stop,
            thread: Some(thread),
            socket: socket.to_owned(),
        }
    }

    fn with<R>(&self, f: impl FnOnce(&mut World) -> R) -> R {
        f(&mut self.world.lock().unwrap())
    }

    /// Someone presses a key.
    pub fn input(&self) {
        self.with(World::input);
    }

    /// A window that keeps the screen on opens, or closes.
    pub fn inhibit(&self, on: bool) {
        self.with(|w| w.inhibit(on));
    }

    pub fn hang(&self, on: bool) {
        self.with(|w| w.hangs = on);
    }

    /// Switch a screen to `mode`.
    pub fn switch(&self, screen: usize, mode: u32) {
        self.with(|w| {
            w.offers.screens[screen].mode = mode;
            w.tell_mode(screen);
        });
    }

    /// How many questions were asked, and whether the last was about input
    /// alone.
    pub fn asked(&self) -> (u32, bool) {
        self.with(|w| (w.asked, w.asked_input))
    }

    /// How many questions aren't taken back.
    pub fn open(&self) -> usize {
        self.with(|w| w.counts.len())
    }
}

/// It is gone, and every connection to it.
impl Drop for FakeCompositor {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

impl GlobalDispatch<wl_seat::WlSeat, ()> for World {
    fn bind(
        _: &mut Self,
        _: &DisplayHandle,
        _: &Client,
        new: New<wl_seat::WlSeat>,
        (): &(),
        init: &mut DataInit<'_, Self>,
    ) {
        init.init(new, ());
    }
}

impl GlobalDispatch<wl_output::WlOutput, usize> for World {
    fn bind(
        world: &mut Self,
        _: &DisplayHandle,
        _: &Client,
        new: New<wl_output::WlOutput>,
        screen: &usize,
        init: &mut DataInit<'_, Self>,
    ) {
        let output = init.init(new, *screen);
        let s = &world.offers.screens[*screen];
        let transform = wl_output::Transform::try_from(s.transform).expect("a transform");
        // wlroots leaves the place to xdg-output.
        let wlroots = world.offers.wlr != wlr::Offers::default();
        let (x, y) = if wlroots { (0, 0) } else { s.position };
        output.geometry(
            x,
            y,
            300,
            200,
            wl_output::Subpixel::Unknown,
            "Faro".into(),
            "Stand-in".into(),
            transform,
        );
        if output.version() >= 4 {
            output.name(s.name.into());
        }
        if output.version() >= 2 {
            output.done();
        }
    }
}

macro_rules! plain_global {
    ($($of:ty),*) => {$(
        impl GlobalDispatch<$of, ()> for World {
            fn bind(
                _: &mut Self,
                _: &DisplayHandle,
                _: &Client,
                new: New<$of>,
                (): &(),
                init: &mut DataInit<'_, Self>,
            ) {
                init.init(new, ());
            }
        }
    )*};
}
plain_global!(
    dpms_manager::OrgKdeKwinDpmsManager,
    ext::ExtIdleNotifierV1,
    kde::OrgKdeKwinIdle
);

/// Requests of `$of` that need nothing done but the object's end, which the
/// library sees to.
macro_rules! nothing_to_do {
    ($($of:ty: $data:ty),*) => {$(
        impl Dispatch<$of, $data> for World {
            fn request(
                _: &mut Self,
                _: &Client,
                _: &$of,
                _: <$of as wayland_server::Resource>::Request,
                _: &$data,
                _: &DisplayHandle,
                _: &mut DataInit<'_, Self>,
            ) {
            }
        }
    )*};
}
nothing_to_do!(
    wl_seat::WlSeat: (),
    wl_output::WlOutput: usize,
    dpms::OrgKdeKwinDpms: usize
);

impl Dispatch<dpms_manager::OrgKdeKwinDpmsManager, ()> for World {
    fn request(
        world: &mut Self,
        _: &Client,
        _: &dpms_manager::OrgKdeKwinDpmsManager,
        request: dpms_manager::Request,
        (): &(),
        _: &DisplayHandle,
        init: &mut DataInit<'_, Self>,
    ) {
        let dpms_manager::Request::Get { id, output } = request;
        let screen = *output.data::<usize>().expect("its number");
        let object = init.init(id, screen);
        world.dpms.push((screen, object));
        world.tell_mode(screen);
    }
}

impl Dispatch<ext::ExtIdleNotifierV1, ()> for World {
    fn request(
        world: &mut Self,
        _: &Client,
        _: &ext::ExtIdleNotifierV1,
        request: ext::Request,
        (): &(),
        _: &DisplayHandle,
        init: &mut DataInit<'_, Self>,
    ) {
        match request {
            ext::Request::GetIdleNotification { id, timeout, .. } => {
                let note = Note::Ext(init.init(id, ()));
                world.ask(note, timeout, false);
            }
            ext::Request::GetInputIdleNotification { id, timeout, .. } => {
                let note = Note::Ext(init.init(id, ()));
                world.ask(note, timeout, true);
            }
            _ => {}
        }
    }
}

impl Dispatch<ext_note::ExtIdleNotificationV1, ()> for World {
    fn request(
        world: &mut Self,
        _: &Client,
        note: &ext_note::ExtIdleNotificationV1,
        _: ext_note::Request,
        (): &(),
        _: &DisplayHandle,
        _: &mut DataInit<'_, Self>,
    ) {
        world
            .counts
            .retain(|c| !matches!(&c.note, Note::Ext(n) if n == note));
    }
}

impl Dispatch<kde::OrgKdeKwinIdle, ()> for World {
    fn request(
        world: &mut Self,
        _: &Client,
        _: &kde::OrgKdeKwinIdle,
        request: kde::Request,
        (): &(),
        _: &DisplayHandle,
        init: &mut DataInit<'_, Self>,
    ) {
        let kde::Request::GetIdleTimeout { id, timeout, .. } = request;
        let note = Note::Kde(init.init(id, ()));
        world.ask(note, timeout, false);
    }
}

impl Dispatch<kde_note::OrgKdeKwinIdleTimeout, ()> for World {
    fn request(
        world: &mut Self,
        _: &Client,
        note: &kde_note::OrgKdeKwinIdleTimeout,
        request: kde_note::Request,
        (): &(),
        _: &DisplayHandle,
        _: &mut DataInit<'_, Self>,
    ) {
        if let kde_note::Request::Release = request {
            world
                .counts
                .retain(|c| !matches!(&c.note, Note::Kde(n) if n == note));
        }
    }
}
