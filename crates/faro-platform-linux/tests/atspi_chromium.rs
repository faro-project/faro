//! The address of a real Chromium through the accessibility bus (`atspi`):
//! on a private X server and session bus, with the computer's own
//! `at-spi-bus-launcher`, and pages this test serves on 127.0.0.1.
//!
//! Needs `Xvfb`, `dbus-daemon`, at-spi2-core and a Chromium or Chrome
//! (`FARO_TEST_CHROMIUM`, or one of the usual places); skipped with a message
//! without them, except in CI.

#![cfg(target_os = "linux")]

mod common;

use std::io::{BufRead as _, BufReader, Read as _, Write as _};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use faro_platform::browser_hold::Source;
use faro_platform::ForegroundInfo as _;
use faro_platform_linux::atspi::{Addresses, Options, BUDGET};
use faro_platform_linux::session::SessionFacts;
use faro_platform_linux::x11::{Display, X11Foreground};
use x11rb::connection::Connection as _;
use x11rb::protocol::xproto::{
    AtomEnum, ConnectionExt as _, InputFocus, MapState, Window, BUTTON_PRESS_EVENT,
    BUTTON_RELEASE_EVENT, KEY_PRESS_EVENT, KEY_RELEASE_EVENT, MOTION_NOTIFY_EVENT,
};
use x11rb::protocol::xtest::ConnectionExt as _;
use x11rb::rust_connection::RustConnection;

const LAUNCHERS: [&str; 3] = [
    "/usr/libexec/at-spi-bus-launcher",
    "/usr/lib/at-spi2-core/at-spi-bus-launcher",
    "/usr/lib/at-spi-bus-launcher",
];

const CHROMIUMS: [&str; 5] = [
    "/usr/bin/google-chrome",
    "/usr/bin/google-chrome-stable",
    "/usr/bin/chromium",
    "/opt/google/chrome/chrome",
    "/opt/pw-browsers/chromium",
];

/// The first that exists; without one the test is skipped, but not in CI.
fn needed(what: &str, places: impl IntoIterator<Item = PathBuf>) -> Option<PathBuf> {
    let found = places.into_iter().find(|p| p.is_file());
    if found.is_none() {
        assert!(std::env::var_os("CI").is_none(), "CI must have {what}");
        eprintln!("skipped: no {what}");
    }
    found
}

fn chromium() -> Option<PathBuf> {
    // Playwright's, which has its version in the path.
    let playwright = std::fs::read_dir("/opt/pw-browsers")
        .into_iter()
        .flatten()
        .flatten()
        .map(|e| e.path().join("chrome-linux64/chrome"));
    let named = std::env::var_os("FARO_TEST_CHROMIUM").map(PathBuf::from);
    needed(
        "a Chromium",
        (named.into_iter())
            .chain(CHROMIUMS.map(PathBuf::from))
            .chain(playwright),
    )
}

/// A program of the test's, stopped with it.
struct Running(Child);

impl Running {
    fn start(program: &Path, set_up: impl FnOnce(&mut Command)) -> Running {
        let mut command = Command::new(program);
        command.stdout(Stdio::null()).stderr(Stdio::null());
        common::die_with_the_test(&mut command);
        set_up(&mut command);
        Running(command.spawn().expect("a program that starts"))
    }
}

impl Drop for Running {
    fn drop(&mut self) {
        // Asked first, so that it stops its own processes too.
        // SAFETY: a signal to this test's own child, which isn't waited for
        // yet.
        unsafe { libc::kill(self.0.id() as i32, libc::SIGTERM) };
        let asked = Instant::now();
        while asked.elapsed() < Duration::from_secs(5) {
            if !matches!(self.0.try_wait(), Ok(None)) {
                return;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// Every path is the same page: a field that shows another address and has
/// the focus, and with `/busy` a script that keeps the page from answering.
fn serve_pages() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").expect("a port");
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            std::thread::spawn(move || {
                let mut line = String::new();
                let mut reader = BufReader::new(&stream);
                let _ = reader.read_line(&mut line);
                let busy = if line.contains("/busy") {
                    "setTimeout(() => { for (const t = Date.now(); Date.now() - t < 5000;); }, 500)"
                } else {
                    ""
                };
                let page = format!(
                    "<!DOCTYPE html><title>A page</title><h1>Hello</h1>\
                     <input value='trap.example/x' aria-label='Address and search bar' \
                     autofocus><script>{busy}</script>"
                );
                let _ = write!(
                    &stream,
                    "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\n\
                     Connection: close\r\n\r\n{page}",
                    page.len()
                );
            });
        }
    });
    port
}

/// One request to the browser's own DevTools, to open and choose tabs.
fn devtools(port: u16, method: &str, path: &str) -> String {
    let mut stream = TcpStream::connect(("127.0.0.1", port)).expect("DevTools");
    write!(
        stream,
        "{method} {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n"
    )
    .unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    let mut answer = Vec::new();
    // It needn't close the connection: what came in time will do.
    let _ = stream.read_to_end(&mut answer);
    String::from_utf8_lossy(&answer).into_owned()
}

/// The id of the tab that `answer` describes.
fn id(answer: &str) -> String {
    let (_, rest) = answer.split_once("\"id\": \"").expect("a tab");
    rest.split('"').next().unwrap().to_owned()
}

const RETURN: u32 = 0xff0d;
const SHIFT: u32 = 0xffe1;
const CONTROL: u32 = 0xffe3;

/// Press these keys, by their key symbols, and let them go.
fn press(conn: &RustConnection, keys: &[u32]) {
    let setup = conn.setup();
    let (min, max) = (setup.min_keycode, setup.max_keycode);
    let map = (conn.get_keyboard_mapping(min, max - min + 1).unwrap())
        .reply()
        .unwrap();
    let per = usize::from(map.keysyms_per_keycode);
    let code = |key: &u32| {
        let at = map.keysyms.chunks(per).position(|k| k.contains(key));
        min + at.expect("a key") as u8
    };
    let codes: Vec<u8> = keys.iter().map(code).collect();
    let down = codes.iter().map(|c| (KEY_PRESS_EVENT, *c));
    let up = codes.iter().rev().map(|c| (KEY_RELEASE_EVENT, *c));
    for (kind, code) in down.chain(up) {
        conn.xtest_fake_input(kind, code, 0, 0, 0, 0, 0).unwrap();
        conn.flush().unwrap();
        std::thread::sleep(Duration::from_millis(10));
    }
}

fn type_byte(conn: &RustConnection, c: u8) {
    match c {
        b':' => press(conn, &[SHIFT, u32::from(b':')]),
        c => press(conn, &[u32::from(c)]),
    }
}

/// Click near the bottom left corner of `window`: in the page, beside what a
/// new tab has in its middle.
fn click_in_page(conn: &RustConnection, root: Window, window: Window) {
    let size = conn.get_geometry(window).unwrap().reply().unwrap();
    let to = conn
        .translate_coordinates(window, root, 40, size.height as i16 - 40)
        .unwrap()
        .reply()
        .unwrap();
    for (kind, detail) in [
        (MOTION_NOTIFY_EVENT, 0),
        (BUTTON_PRESS_EVENT, 1),
        (BUTTON_RELEASE_EVENT, 1),
    ] {
        conn.xtest_fake_input(kind, detail, 0, root, to.dst_x, to.dst_y, 0)
            .unwrap();
        conn.flush().unwrap();
        std::thread::sleep(Duration::from_millis(30));
    }
}

#[test]
fn a_real_chromium_shows_its_address() {
    let (Some(launcher), Some(chromium)) = (
        needed("at-spi2-core", LAUNCHERS.map(PathBuf::from)),
        chromium(),
    ) else {
        return;
    };
    let (Some(xvfb), Some(bus)) = (
        common::Xvfb::start("1280x800x24"),
        common::dbus::Bus::start(),
    ) else {
        return;
    };
    let dir = tempfile::tempdir().expect("a temporary directory");
    let profile = dir.path().join("profile");
    let session = |c: &mut Command| {
        c.env("DBUS_SESSION_BUS_ADDRESS", &bus.address)
            .env("DISPLAY", &xvfb.display)
            .env("HOME", dir.path())
            .env("XDG_RUNTIME_DIR", dir.path())
            .env("GSETTINGS_BACKEND", "memory")
            .env_remove("WAYLAND_DISPLAY")
            .env_remove("XDG_CONFIG_HOME")
            .env_remove("AT_SPI_BUS_ADDRESS")
            .env_remove("NO_AT_BRIDGE");
    };
    let _launcher = Running::start(&launcher, session);

    // The real check of whose the launcher is, as in the agent.
    let addresses = Addresses::default();
    addresses.start(Options {
        bus_address: Some(bus.address.clone()),
        check_every: Duration::from_millis(100),
        ..Options::new(SessionFacts::default())
    });
    common::dbus::wait_until("accessibility is on", || {
        addresses.switched_on() == Some(true)
    });

    let port = serve_pages();
    let at = |host: &str, path: &str| format!("http://{host}:{port}/{path}");
    let _browser = Running::start(&chromium, |c| {
        session(c);
        c.arg(format!("--user-data-dir={}", profile.display()))
            .args([
                "--no-first-run",
                "--no-default-browser-check",
                "--password-store=basic",
                // The pages are this test's, and CI's containers and runners
                // allow no sandbox.
                "--no-sandbox",
                "--disable-gpu",
                "--no-proxy-server",
                "--remote-debugging-port=0",
                "--host-resolver-rules=MAP * 127.0.0.1",
            ])
            .arg(at("one.example", "private?q=secret"));
    });

    // There is no window manager, so this test says what is in front.
    let (conn, root) = xvfb.connect();
    let started = Instant::now();
    let window = loop {
        let tree = conn.query_tree(root).unwrap().reply().unwrap();
        let shown = tree.children.into_iter().find(|w| {
            let mapped = (conn.get_window_attributes(*w).unwrap().reply())
                .is_ok_and(|a| a.map_state == MapState::VIEWABLE);
            let class = conn
                .get_property(false, *w, AtomEnum::WM_CLASS, AtomEnum::STRING, 0, 64)
                .unwrap()
                .reply()
                .map(|p| p.value.to_ascii_lowercase())
                .unwrap_or_default();
            mapped && class.windows(5).any(|c| c == b"chrom")
        });
        if let Some(w) = shown {
            break w;
        }
        assert!(started.elapsed() < Duration::from_secs(60), "no window");
        std::thread::sleep(Duration::from_millis(100));
    };
    common::set_active(&conn, root, window);

    let front = X11Foreground::new(Display::new(Some(xvfb.display.clone())))
        .with_addresses(addresses.clone());
    let mut longest = Duration::ZERO;
    let mut shows = |host: Option<&str>| {
        let want = host.map(|h| format!("http://{h}/"));
        let started = Instant::now();
        loop {
            let asked = Instant::now();
            let url = front.browser().and_then(|b| b.url);
            longest = longest.max(asked.elapsed());
            assert!(!url.as_ref().is_some_and(|u| u.contains("trap")));
            if url == want {
                break;
            }
            let waited = started.elapsed();
            assert!(waited < Duration::from_secs(30), "{want:?}, not {url:?}");
            std::thread::sleep(Duration::from_millis(100));
        }
    };
    shows(Some("one.example"));

    let port_file = profile.join("DevToolsActivePort");
    let text = std::fs::read_to_string(port_file).expect("DevTools' port");
    let tools: u16 = text.lines().next().unwrap().parse().unwrap();
    // The list also has pages of the browser's own that are no tabs.
    let list = devtools(tools, "GET", "/json/list");
    let first = list.split('}').find(|t| t.contains("://one.example"));
    let first = id(first.expect("the first tab"));
    let open = |url: &str| id(&devtools(tools, "PUT", &format!("/json/new?{url}")));
    let choose = |tab: &str| devtools(tools, "GET", &format!("/json/activate/{tab}"));

    let second = open(&at("two.example", ""));
    shows(Some("two.example"));
    choose(&first);
    shows(Some("one.example"));
    choose(&second);
    shows(Some("two.example"));
    // The browser's own page: no address, and yet it can be read.
    open("chrome://version/");
    shows(None);
    let looked = addresses.looked().expect("a look");
    assert_eq!(looked.readable, Some(true));

    // An address on its way to being typed is not one that was visited. The
    // new tab's address field has the focus by itself.
    let typed = format!("typed.example:{port}");
    conn.set_input_focus(InputFocus::PARENT, window, 0u32)
        .unwrap();
    press(&conn, &[CONTROL, u32::from(b't')]);
    shows(None);
    std::thread::sleep(Duration::from_secs(1));
    for c in typed.bytes() {
        type_byte(&conn, c);
    }
    let mut stays_none = |secs| {
        let started = Instant::now();
        while started.elapsed() < Duration::from_secs(secs) {
            shows(None);
            let looked = addresses.looked().expect("a look");
            assert_eq!(looked.source, Source::Nothing);
            assert_eq!(looked.readable, Some(true));
        }
    };
    stays_none(2);
    // Nor is one that was typed and left there. The Return key shows that the
    // field has lost the focus: it opens nothing.
    click_in_page(&conn, root, window);
    stays_none(2);
    press(&conn, &[RETURN]);
    stays_none(2);
    // Typed again, and opened.
    press(&conn, &[CONTROL, u32::from(b'l')]);
    for c in typed.bytes() {
        type_byte(&conn, c);
    }
    press(&conn, &[RETURN]);
    shows(Some("typed.example"));

    // A page that is busy.
    open(&at("busy.example", "busy"));
    shows(Some("busy.example"));
    let started = Instant::now();
    while started.elapsed() < Duration::from_secs(3) {
        shows(Some("busy.example"));
    }
    assert!(
        longest < BUDGET + Duration::from_millis(150),
        "a look took {longest:?}"
    );
    eprintln!("the longest look took {longest:?}");
}
