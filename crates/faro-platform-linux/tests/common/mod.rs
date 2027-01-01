//! A private X server for a test: Xvfb, on a display number it picks
//! itself, stopped when the value is dropped.
//!
//! The tests draw with their own connection (windows with a background
//! colour, properties on the root window) and read the screen back through
//! the backend under test.
//!
//! Without Xvfb installed the tests are skipped with a message, except in
//! CI (`CI` set), where a missing Xvfb is a failure: a job that silently
//! tests nothing is worse than one that fails.

#![allow(dead_code)] // each test file uses its own part

pub mod atspi;
pub mod dbus;
pub mod kwin;
pub mod lock;
pub mod login1;
pub mod nm1;
pub mod pw;
pub mod resolve1;
pub mod shell;
pub mod wayland;

use std::io::{BufRead, BufReader};
use std::process::{Child, Command, Stdio};
use std::time::Duration;

use x11rb::connection::Connection;
use x11rb::protocol::xproto::{
    AtomEnum, ConnectionExt as _, CreateWindowAux, PropMode, Window, WindowClass,
};
use x11rb::rust_connection::RustConnection;
use x11rb::wrapper::ConnectionExt as _;

/// Have the kernel stop `command`'s program when the test thread that
/// starts it is gone, so a test process that crashes leaves no daemon
/// behind. (A test that ends normally stops its daemons itself.) It also
/// gets [`only_its_own_files`].
pub fn die_with_the_test(command: &mut Command) {
    use std::os::unix::process::CommandExt as _;
    // SAFETY: `prctl` is async-signal-safe, and nothing else runs between
    // fork and exec here.
    unsafe {
        command.pre_exec(|| {
            libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL);
            Ok(())
        });
    }
    only_its_own_files(command);
}

/// Give `command`'s program none of the test process's open files but its
/// standard three.
///
/// The stand-ins run inside the test process and are handed descriptors
/// over D-Bus, which arrive without close-on-exec. A daemon another test
/// starts at that moment would inherit the writing end of a picture's pipe
/// and hold it open for as long as it runs, and the picture would never
/// end.
pub fn only_its_own_files(command: &mut Command) {
    use std::os::unix::process::CommandExt as _;
    // SAFETY: `close_range` is async-signal-safe, and nothing else runs
    // between fork and exec here.
    unsafe {
        command.pre_exec(|| {
            libc::syscall(
                libc::SYS_close_range,
                3 as libc::c_uint,
                libc::c_uint::MAX,
                libc::CLOSE_RANGE_CLOEXEC,
            );
            Ok(())
        });
    }
}

pub struct Xvfb {
    child: Child,
    /// `:N`.
    pub display: String,
}

impl Xvfb {
    /// Start a server with one screen of `geometry` (`1600x900x24`).
    /// `None` when Xvfb isn't installed and this isn't CI.
    pub fn start(geometry: &str) -> Option<Xvfb> {
        Self::spawn(geometry, None)
    }

    /// As [`Self::start`], on display `display` (`:N`), which must be free.
    pub fn start_on(geometry: &str, display: &str) -> Option<Xvfb> {
        Self::spawn(geometry, Some(display))
    }

    fn spawn(geometry: &str, display: Option<&str>) -> Option<Xvfb> {
        let mut cmd = Command::new("Xvfb");
        if let Some(d) = display {
            cmd.arg(d);
        }
        // `-displayfd 1`: the server picks a free display (unless one was
        // given) and writes its number to stdout once it accepts clients.
        cmd.args(["-displayfd", "1", "-screen", "0", geometry])
            .args(["-nolisten", "tcp", "-noreset"])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null());
        only_its_own_files(&mut cmd);
        let mut child = match cmd.spawn() {
            Ok(c) => c,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                assert!(
                    std::env::var_os("CI").is_none(),
                    "Xvfb is not installed, and the X11 tests must run in CI"
                );
                eprintln!("skipped: Xvfb is not installed (apt install xvfb)");
                return None;
            }
            Err(e) => panic!("cannot start Xvfb: {e}"),
        };
        let mut line = String::new();
        BufReader::new(child.stdout.take().expect("piped stdout"))
            .read_line(&mut line)
            .expect("Xvfb's display number");
        let number: u32 = line
            .trim()
            .parse()
            .unwrap_or_else(|_| panic!("Xvfb did not start (it wrote {line:?})"));
        Some(Xvfb {
            child,
            display: format!(":{number}"),
        })
    }

    /// A connection of the test's own.
    pub fn connect(&self) -> (RustConnection, Window) {
        let (conn, screen) = RustConnection::connect(Some(&self.display)).expect("connect");
        let root = conn.setup().roots[screen].root;
        (conn, root)
    }

    /// Stop the server the way a session's end does (SIGTERM), so it
    /// removes its lock file and the display number is free again.
    pub fn stop(mut self) {
        self.terminate();
    }

    /// Stop answering, as a server the member sent `SIGSTOP`.
    #[allow(dead_code)]
    pub fn pause(&self) {
        self.signal(libc::SIGSTOP);
    }

    fn signal(&self, signal: libc::c_int) {
        // SAFETY: the pid is this value's own child, not yet waited for.
        unsafe { libc::kill(self.child.id() as libc::pid_t, signal) };
    }

    fn terminate(&mut self) {
        self.signal(libc::SIGTERM);
        // It may be paused.
        self.signal(libc::SIGCONT);
        for _ in 0..200 {
            if matches!(self.child.try_wait(), Ok(Some(_))) {
                return;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

impl Drop for Xvfb {
    fn drop(&mut self) {
        if matches!(self.child.try_wait(), Ok(None)) {
            self.terminate();
        }
    }
}

/// The pixel value of a colour on a 24-bit screen.
pub fn rgb24(r: u8, g: u8, b: u8) -> u32 {
    (u32::from(r) << 16) | (u32::from(g) << 8) | u32::from(b)
}

/// Cover a rectangle of the screen with one colour (`pixel` in the
/// screen's own format): a window no window manager would touch.
pub fn fill(conn: &RustConnection, root: Window, rect: (i16, i16, u16, u16), pixel: u32) -> Window {
    let window = conn.generate_id().expect("id");
    let aux = CreateWindowAux::new()
        .background_pixel(pixel)
        .override_redirect(1);
    conn.create_window(
        x11rb::COPY_DEPTH_FROM_PARENT,
        window,
        root,
        rect.0,
        rect.1,
        rect.2,
        rect.3,
        0,
        WindowClass::INPUT_OUTPUT,
        x11rb::COPY_FROM_PARENT,
        &aux,
    )
    .expect("create window");
    conn.map_window(window).expect("map window");
    sync(conn);
    window
}

/// Wait until the server has done everything sent so far.
pub fn sync(conn: &RustConnection) {
    conn.get_input_focus()
        .expect("send")
        .reply()
        .expect("the server answers");
}

/// A window that describes itself as an app's would.
pub fn app_window(
    conn: &RustConnection,
    root: Window,
    class: &[u8],
    net_wm_name: Option<&str>,
    wm_name: Option<&[u8]>,
) -> Window {
    let window = fill(conn, root, (10, 10, 200, 100), 0);
    conn.change_property8(
        PropMode::REPLACE,
        window,
        AtomEnum::WM_CLASS,
        AtomEnum::STRING,
        class,
    )
    .expect("WM_CLASS");
    if let Some(name) = net_wm_name {
        let net_wm_name_atom = atom(conn, "_NET_WM_NAME");
        let utf8 = atom(conn, "UTF8_STRING");
        conn.change_property8(
            PropMode::REPLACE,
            window,
            net_wm_name_atom,
            utf8,
            name.as_bytes(),
        )
        .expect("_NET_WM_NAME");
    }
    if let Some(name) = wm_name {
        conn.change_property8(
            PropMode::REPLACE,
            window,
            AtomEnum::WM_NAME,
            AtomEnum::STRING,
            name,
        )
        .expect("WM_NAME");
    }
    sync(conn);
    window
}

/// Say which window is in front, as a window manager does.
pub fn set_active(conn: &RustConnection, root: Window, window: Window) {
    let active = atom(conn, "_NET_ACTIVE_WINDOW");
    conn.change_property32(PropMode::REPLACE, root, active, AtomEnum::WINDOW, &[window])
        .expect("_NET_ACTIVE_WINDOW");
    sync(conn);
}

pub fn atom(conn: &RustConnection, name: &str) -> u32 {
    conn.intern_atom(false, name.as_bytes())
        .expect("send")
        .reply()
        .expect("atom")
        .atom
}

/// Red, green, blue and alpha of a frame's pixel.
pub fn pixel(frame: &faro_platform::Frame, x: u32, y: u32) -> [u8; 4] {
    assert_eq!(frame.format(), faro_platform::PixelFormat::Rgba8);
    let o = ((y * frame.width() + x) * 4) as usize;
    frame.pixels()[o..o + 4].try_into().expect("four bytes")
}
