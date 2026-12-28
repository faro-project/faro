//! What wlroots' compositors have besides: pictures of the screens, by either
//! protocol, screens that are off, and the windows.
//!
//! Every screen shows the same picture: red, green, blue and white in its
//! four quarters, from the top left on. It is turned as the screen is before
//! it is handed over.

use std::os::fd::OwnedFd;
use std::os::unix::fs::FileExt as _;
use std::sync::Arc;

use wayland_protocols::ext::image_capture_source::v1::server::{
    ext_image_capture_source_v1 as source,
    ext_output_image_capture_source_manager_v1 as source_manager,
};
use wayland_protocols::ext::image_copy_capture::v1::server::{
    ext_image_copy_capture_frame_v1 as copy_frame,
    ext_image_copy_capture_manager_v1 as copy_manager,
    ext_image_copy_capture_session_v1 as copy_session,
};
use wayland_protocols::xdg::xdg_output::zv1::server::{zxdg_output_manager_v1, zxdg_output_v1};
use wayland_protocols_wlr::foreign_toplevel::v1::server::{
    zwlr_foreign_toplevel_handle_v1 as toplevel, zwlr_foreign_toplevel_manager_v1 as toplevels,
};
use wayland_protocols_wlr::output_power_management::v1::server::{
    zwlr_output_power_manager_v1 as power_manager, zwlr_output_power_v1 as power,
};
use wayland_protocols_wlr::screencopy::v1::server::{
    zwlr_screencopy_frame_v1 as frame, zwlr_screencopy_manager_v1 as screencopy,
};
use wayland_server::protocol::{wl_buffer, wl_output, wl_shm, wl_shm_pool};
use wayland_server::{
    Client, DataInit, Dispatch, DisplayHandle, GlobalDispatch, New, Resource as _,
};

use super::{FakeCompositor, World};

/// The size of the screens, before they are turned.
pub const SIZE: (u32, u32) = (320, 200);

/// What it offers.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Offers {
    pub shm: bool,
    /// `zwlr_screencopy_manager_v1`, in this version.
    pub screencopy: Option<u32>,
    /// Its pictures come with the last row first.
    pub bottom_up: bool,
    /// `ext-image-copy-capture-v1`.
    pub image_copy: bool,
    pub power: bool,
    pub windows: bool,
}

impl Offers {
    /// As sway 1.9.
    pub fn sway() -> Offers {
        Offers {
            shm: true,
            screencopy: Some(3),
            power: true,
            windows: true,
            ..Offers::default()
        }
    }
}

/// What becomes of a request for a screen's picture.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Shot {
    Good,
    Fails,
    /// Nothing is said.
    Silent,
    /// The screen is switched off, and then it fails.
    GoesDark,
    /// The screen is unplugged, and then nothing is said.
    Unplugged,
    /// It fails, and that the screen is off comes a moment later.
    FailsThenDark,
    /// It fails, and that the screen is unplugged comes a moment later.
    FailsThenUnplugged,
    /// It is announced in this size.
    Sized(u32, u32),
}

#[derive(Default)]
pub struct Side {
    powers: Vec<(usize, power::ZwlrOutputPowerV1)>,
    windows: Vec<toplevel::ZwlrForeignToplevelHandleV1>,
    manager: Option<(Client, toplevels::ZwlrForeignToplevelManagerV1)>,
    /// How many pictures were asked for.
    shots: u32,
}

pub fn offer(h: &DisplayHandle, o: &Offers) {
    if o.shm {
        h.create_global::<World, wl_shm::WlShm, ()>(1, ());
    }
    if let Some(version) = o.screencopy {
        h.create_global::<World, screencopy::ZwlrScreencopyManagerV1, ()>(version, ());
    }
    if o.image_copy {
        h.create_global::<World, copy_manager::ExtImageCopyCaptureManagerV1, ()>(1, ());
        h.create_global::<World, source_manager::ExtOutputImageCaptureSourceManagerV1, ()>(1, ());
    }
    if o.power {
        h.create_global::<World, power_manager::ZwlrOutputPowerManagerV1, ()>(1, ());
    }
    if o.windows {
        h.create_global::<World, toplevels::ZwlrForeignToplevelManagerV1, ()>(3, ());
    }
    if *o != Offers::default() {
        h.create_global::<World, zxdg_output_manager_v1::ZxdgOutputManagerV1, ()>(3, ());
    }
}

impl FakeCompositor {
    pub fn shot(&self, screen: usize, shot: Shot) {
        self.with(|w| w.offers.screens[screen].shot = shot);
    }

    /// Switch a screen on or off.
    pub fn power(&self, screen: usize, on: bool) {
        self.with(|w| w.power(screen, on));
    }

    pub fn shots(&self) -> u32 {
        self.with(|w| w.wlr.shots)
    }

    /// Open a window in front of the others. Its number.
    pub fn open_window(&self, app_id: &str, title: &str) -> usize {
        crate::common::dbus::wait_until("someone who listens", || {
            self.with(|w| w.wlr.manager.is_some())
        });
        self.with(|w| {
            let (client, manager) = w.wlr.manager.clone().expect("someone who listens");
            let handle = w.handle.clone();
            let t = client
                .create_resource::<toplevel::ZwlrForeignToplevelHandleV1, (), World>(
                    &handle,
                    manager.version(),
                    (),
                )
                .expect("a window");
            manager.toplevel(&t);
            t.title(title.into());
            t.app_id(app_id.into());
            t.state(Vec::new());
            t.done();
            w.wlr.windows.push(t);
        });
        let n = self.with(|w| w.wlr.windows.len() - 1);
        self.focus(Some(n));
        n
    }

    /// Give a window the focus.
    pub fn focus(&self, window: Option<usize>) {
        self.with(|w| {
            for (i, t) in w
                .wlr
                .windows
                .iter()
                .enumerate()
                .filter(|(_, t)| t.is_alive())
            {
                let active = (toplevel::State::Activated as u32).to_ne_bytes();
                t.state(if window == Some(i) {
                    active.to_vec()
                } else {
                    Vec::new()
                });
                t.done();
            }
        });
    }

    pub fn retitle(&self, window: usize, title: &str) {
        self.with(|w| {
            w.wlr.windows[window].title(title.into());
            w.wlr.windows[window].done();
        });
    }

    pub fn close_window(&self, window: usize) {
        self.with(|w| w.wlr.windows[window].closed());
    }
}

/// The screens' picture as it is handed over: (width, height, BGRX).
fn picture(transform: u32, bottom_up: bool) -> (u32, u32, Vec<u8>) {
    let (w, h) = SIZE;
    let mut rows: Vec<Vec<[u8; 4]>> = (0..h)
        .map(|y| {
            let of = |x| match (x < w / 2, y < h / 2) {
                (true, true) => [0, 0, 255, 0],
                (false, true) => [0, 255, 0, 0],
                (true, false) => [255, 0, 0, 0],
                (false, false) => [255, 255, 255, 0],
            };
            (0..w).map(of).collect()
        })
        .collect();
    if transform >= 4 {
        rows.iter_mut().for_each(|r| r.reverse());
    }
    // A quarter against the clock: the last column becomes the first row.
    for _ in 0..transform % 4 {
        let width = rows[0].len();
        rows = (0..width)
            .rev()
            .map(|x| rows.iter().map(|r| r[x]).collect())
            .collect();
    }
    if bottom_up {
        rows.reverse();
    }
    let size = (rows[0].len() as u32, rows.len() as u32);
    (size.0, size.1, rows.concat().concat())
}

pub struct Buffer {
    memory: Arc<OwnedFd>,
    offset: u64,
}

impl World {
    fn power(&mut self, screen: usize, on: bool) {
        self.offers.screens[screen].mode = if on { 0 } else { 3 };
        for (_, p) in self.wlr.powers.iter().filter(|(i, _)| *i == screen) {
            p.mode(if on {
                power::Mode::On
            } else {
                power::Mode::Off
            });
        }
    }

    /// The size and row length a screen's picture is announced with.
    fn announced(&self, screen: usize) -> (u32, u32, u32) {
        let s = &self.offers.screens[screen];
        let (w, h) = match s.shot {
            Shot::Sized(w, h) => (w, h),
            _ => {
                let (w, h, _) = picture(s.transform, false);
                (w, h)
            }
        };
        (w, h, w.wrapping_mul(4))
    }

    /// Draw a screen into `buffer`. `None`: say nothing; `false`: it failed.
    fn draw(
        &mut self,
        h: &DisplayHandle,
        screen: usize,
        buffer: &wl_buffer::WlBuffer,
    ) -> Option<bool> {
        self.wlr.shots += 1;
        let s = self.offers.screens[screen].clone();
        match s.shot {
            Shot::Good => {
                let (_, _, bytes) = picture(s.transform, self.offers.wlr.bottom_up);
                let b = buffer.data::<Buffer>().expect("a buffer");
                let file = std::fs::File::from(b.memory.try_clone().expect("its memory"));
                file.write_all_at(&bytes, b.offset)
                    .expect("room for the picture");
                Some(true)
            }
            // What comes later: [`World::afterwards`].
            Shot::Fails | Shot::FailsThenDark | Shot::FailsThenUnplugged => Some(false),
            Shot::Silent | Shot::Sized(..) => None,
            Shot::GoesDark => {
                self.power(screen, false);
                Some(false)
            }
            Shot::Unplugged => {
                self.unplug(h, screen);
                None
            }
        }
    }

    fn unplug(&self, h: &DisplayHandle, screen: usize) {
        h.remove_global::<World>(self.globals[screen].clone());
    }

    /// What becomes of the screen after its picture has failed. The failure
    /// has been read by then. What the client asks meanwhile waits, as it
    /// does in a compositor that is busy with the screen.
    fn afterwards(&mut self, h: &DisplayHandle, screen: usize) {
        let shot = self.offers.screens[screen].shot;
        if !matches!(shot, Shot::FailsThenDark | Shot::FailsThenUnplugged) {
            return;
        }
        h.clone().flush_clients().expect("flush");
        std::thread::sleep(std::time::Duration::from_millis(100));
        match shot {
            Shot::FailsThenDark => self.power(screen, false),
            _ => self.unplug(h, screen),
        }
    }
}

macro_rules! globals {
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
globals!(
    screencopy::ZwlrScreencopyManagerV1,
    copy_manager::ExtImageCopyCaptureManagerV1,
    source_manager::ExtOutputImageCaptureSourceManagerV1,
    power_manager::ZwlrOutputPowerManagerV1,
    zxdg_output_manager_v1::ZxdgOutputManagerV1
);

impl GlobalDispatch<wl_shm::WlShm, ()> for World {
    fn bind(
        _: &mut Self,
        _: &DisplayHandle,
        _: &Client,
        new: New<wl_shm::WlShm>,
        (): &(),
        init: &mut DataInit<'_, Self>,
    ) {
        init.init(new, ()).format(wl_shm::Format::Xrgb8888);
    }
}

impl GlobalDispatch<toplevels::ZwlrForeignToplevelManagerV1, ()> for World {
    fn bind(
        world: &mut Self,
        h: &DisplayHandle,
        client: &Client,
        new: New<toplevels::ZwlrForeignToplevelManagerV1>,
        (): &(),
        init: &mut DataInit<'_, Self>,
    ) {
        world.handle = h.clone();
        world.wlr.manager = Some((client.clone(), init.init(new, ())));
    }
}

/// `requests!(type: data; |world, handle, object, request, data, init| ...)`
macro_rules! requests {
    ($of:ty: $data:ty; |$world:pat_param, $h:pat_param, $object:pat_param, $request:pat_param, $its:pat_param, $init:pat_param| $do:expr) => {
        impl Dispatch<$of, $data> for World {
            fn request(
                $world: &mut Self,
                _: &Client,
                $object: &$of,
                $request: <$of as wayland_server::Resource>::Request,
                $its: &$data,
                $h: &DisplayHandle,
                $init: &mut DataInit<'_, Self>,
            ) {
                $do
            }
        }
    };
}

requests!(wl_shm::WlShm: (); |_, _, _, request, _, init| {
    if let wl_shm::Request::CreatePool { id, fd, .. } = request {
        init.init(id, Arc::new(fd));
    }
});
requests!(wl_shm_pool::WlShmPool: Arc<OwnedFd>; |_, _, _, request, memory, init| {
    if let wl_shm_pool::Request::CreateBuffer { id, offset, .. } = request {
        let offset = offset.try_into().expect("an offset");
        init.init(id, Buffer { memory: memory.clone(), offset });
    }
});
requests!(wl_buffer::WlBuffer: Buffer; |_, _, _, _, _, _| ());
requests!(screencopy::ZwlrScreencopyManagerV1: (); |world, _, _, request, _, init| {
    if let screencopy::Request::CaptureOutput { frame, output, overlay_cursor } = request {
        assert_eq!(overlay_cursor, 0, "without the pointer");
        let screen = *output.data::<usize>().expect("its number");
        let f = init.init(frame, screen);
        let (w, h, stride) = world.announced(screen);
        f.buffer(wl_shm::Format::Xrgb8888, w, h, stride);
        if f.version() >= 3 {
            f.linux_dmabuf(0x3432_5258, w, h);
            f.buffer_done();
        }
    }
});
requests!(frame::ZwlrScreencopyFrameV1: usize; |world, h, f, request, screen, _| {
    if let frame::Request::Copy { buffer } = request {
        match world.draw(h, *screen, &buffer) {
            Some(true) => {
                let turned = world.offers.wlr.bottom_up;
                f.flags(if turned { frame::Flags::YInvert } else { frame::Flags::empty() });
                f.ready(0, 0, 0);
            }
            Some(false) => {
                f.failed();
                world.afterwards(h, *screen);
            }
            None => {}
        }
    }
});
requests!(source_manager::ExtOutputImageCaptureSourceManagerV1: (); |_, _, _, request, _, init| {
    if let source_manager::Request::CreateSource { source, output } = request {
        init.init(source, *output.data::<usize>().expect("its number"));
    }
});
requests!(source::ExtImageCaptureSourceV1: usize; |_, _, _, _, _, _| ());
requests!(copy_manager::ExtImageCopyCaptureManagerV1: (); |world, _, _, request, _, init| {
    if let copy_manager::Request::CreateSession { session, source, options } = request {
        let options = options.into_result().expect("options");
        assert!(options.is_empty(), "without the pointer");
        let screen = *source.data::<usize>().expect("its number");
        let s = init.init(session, screen);
        let (w, h, _) = world.announced(screen);
        s.buffer_size(w, h);
        // One Faro doesn't read, first.
        s.shm_format(wl_shm::Format::Nv12);
        s.shm_format(wl_shm::Format::Xrgb8888);
        s.done();
    }
});
requests!(copy_session::ExtImageCopyCaptureSessionV1: usize; |_, _, _, request, screen, init| {
    if let copy_session::Request::CreateFrame { frame } = request {
        init.init(frame, Shooting { screen: *screen, buffer: std::sync::Mutex::default() });
    }
});

pub struct Shooting {
    screen: usize,
    buffer: std::sync::Mutex<Option<wl_buffer::WlBuffer>>,
}

requests!(copy_frame::ExtImageCopyCaptureFrameV1: Shooting; |world, h, f, request, its, _| {
    match request {
        copy_frame::Request::AttachBuffer { buffer } => {
            *its.buffer.lock().unwrap() = Some(buffer);
        }
        copy_frame::Request::Capture => {
            let buffer = its.buffer.lock().unwrap().clone().expect("a buffer first");
            match world.draw(h, its.screen, &buffer) {
                Some(true) => {
                    let n = world.offers.screens[its.screen].transform;
                    f.transform(wl_output::Transform::try_from(n).expect("a transform"));
                    f.damage(0, 0, 1, 1);
                    f.ready();
                }
                Some(false) => {
                    f.failed(copy_frame::FailureReason::Unknown);
                    world.afterwards(h, its.screen);
                }
                None => {}
            }
        }
        _ => {}
    }
});
requests!(power_manager::ZwlrOutputPowerManagerV1: (); |world, _, _, request, _, init| {
    if let power_manager::Request::GetOutputPower { id, output } = request {
        let screen = *output.data::<usize>().expect("its number");
        let p = init.init(id, screen);
        let s = &world.offers.screens[screen];
        if s.supported {
            p.mode(if s.mode == 0 { power::Mode::On } else { power::Mode::Off });
        } else {
            p.failed();
        }
        world.wlr.powers.push((screen, p));
    }
});
requests!(power::ZwlrOutputPowerV1: usize; |_, _, _, _, _, _| ());
requests!(zxdg_output_manager_v1::ZxdgOutputManagerV1: (); |world, _, _, request, _, init| {
    if let zxdg_output_manager_v1::Request::GetXdgOutput { id, output } = request {
        let screen = *output.data::<usize>().expect("its number");
        let x = init.init(id, ());
        let (left, top) = world.offers.screens[screen].position;
        x.logical_position(left, top);
        output.done();
    }
});
requests!(zxdg_output_v1::ZxdgOutputV1: (); |_, _, _, _, _, _| ());
requests!(toplevels::ZwlrForeignToplevelManagerV1: (); |_, _, _, _, _, _| ());
requests!(toplevel::ZwlrForeignToplevelHandleV1: (); |_, _, _, _, _, _| ());
