//! The browser's address through the accessibility bus (`atspi`), against a
//! stand-in browser on a private bus (`common/atspi.rs`): what is read, what
//! never, whom it believes, and how long it takes. A real browser is in
//! `atspi_chromium.rs`.
//!
//! Needs `dbus-daemon`; skipped with a message without it, except in CI.

#![cfg(target_os = "linux")]

mod common;

use std::sync::atomic::{AtomicU32, Ordering};
use std::time::{Duration, Instant};

use common::atspi::{front, Desk, Node, COMBO_BOX, DOCUMENT_WEB, FOCUSED, HIDDEN, PANEL};
use common::atspi::{ENTRY, SHOWING};
use common::dbus::wait_until;
use common::lock::Lock;
use faro_platform::browser_hold::Source;
use faro_platform::{ForegroundInfo as _, TamperSignals as _};
use faro_platform_linux::atspi::{Addresses, Launcher, Options, BUDGET};
use faro_platform_linux::session::SessionFacts;
use faro_platform_linux::x11::{Display, X11Foreground};

fn me() -> u32 {
    std::process::id()
}

fn is(url: &str, source: Source) -> (Option<String>, Source) {
    (Some(url.to_owned()), source)
}

const NOTHING: (Option<String>, Source) = (None, Source::Nothing);

/// A window with tabs, an address field and pages, as Firefox has it.
fn firefox(field: Node, pages: Vec<Node>) -> Node {
    let bar = Node::new(PANEL, vec![Node::new(COMBO_BOX, vec![field])]);
    let pages = pages
        .into_iter()
        .map(|p| Node::new(PANEL, vec![p]))
        .collect();
    Node::window("A title", vec![bar, Node::new(PANEL, pages)])
}

#[test]
fn a_pages_address_is_read_and_reduced() {
    let Some(desk) = Desk::started() else { return };
    let (deep, short) = (
        "https://user:pw@www.example.com:8443/private/page?q=secret#x",
        "https://www.example.com/",
    );
    // Each engine has its own name for it.
    for (program, key) in [
        ("firefox", "DocURL"),
        ("chrome", "URI"),
        ("epiphany", "URI"),
    ] {
        desk.show(vec![firefox(
            Node::firefox_field("other.example/x"),
            vec![Node::page(key, deep)],
        )]);
        let read = desk.addresses.read(&front(program, me()));
        assert_eq!(read, is(short, Source::Page), "{program}");
    }
}

#[test]
fn a_page_is_never_entered() {
    let Some(desk) = Desk::started() else { return };
    // The page gives no web address, so the walk goes on looking for the
    // address field; the only ones there are in the page.
    for (program, url) in [("firefox", "about:reader"), ("chrome", "")] {
        desk.show(vec![Node::window(
            "A title",
            vec![Node::new(PANEL, vec![Node::page("DocURL", url)])],
        )]);
        assert_eq!(desk.addresses.read(&front(program, me())), NOTHING);
        assert_eq!(desk.asked_of(ENTRY), [""; 0], "{program}");
        let mut asked = desk.asked_of(DOCUMENT_WEB);
        asked.sort();
        asked.dedup();
        assert_eq!(asked, ["GetAttributeValue", "GetRole", "GetState"]);
    }
}

#[test]
fn the_address_field_is_read_unless_it_has_the_focus() {
    let Some(desk) = Desk::started() else { return };
    // A page that gives no address.
    let page = || Node::page("DocURL", "");
    let field = Node::firefox_field("example.org/private?q=1");
    desk.show(vec![firefox(field.clone(), vec![page()])]);
    let read = desk.addresses.read(&front("firefox", me()));
    assert_eq!(read, is("https://example.org/", Source::Address));
    // Being typed in: not even asked for its text.
    desk.show(vec![firefox(field.states(SHOWING | FOCUSED), vec![page()])]);
    assert_eq!(desk.addresses.read(&front("firefox", me())), NOTHING);
    assert!(!desk.asked_of(ENTRY).contains(&"GetText".to_owned()));
    // The page's own address stands, whatever is being typed.
    desk.show(vec![firefox(
        Node::firefox_field("typed.example").states(SHOWING | FOCUSED),
        vec![Node::page("DocURL", "http://example.net/a")],
    )]);
    let read = desk.addresses.read(&front("firefox", me()));
    assert_eq!(read, is("http://example.net/", Source::Page));
    // A field of another kind, such as the one that searches in a page.
    desk.show(vec![Node::window(
        "A title",
        vec![Node {
            attributes: [("class".to_owned(), "Textfield".to_owned())].into(),
            ..Node::chromium_field("found.example")
        }],
    )]);
    assert_eq!(desk.addresses.read(&front("chrome", me())), NOTHING);
}

/// Typed into the field of a new tab, and left there.
#[test]
fn a_text_left_in_the_address_field_is_not_the_page() {
    let Some(desk) = Desk::started() else { return };
    let left = "typed.example";
    for (program, key, url) in [
        ("firefox", "DocURL", "about:newtab"),
        ("firefox", "DocURL", "about:blank"),
        ("chrome", "URI", "chrome://newtab/"),
        // A new tab that an extension provides.
        ("chrome", "URI", "chrome-extension://abc/tab.html"),
    ] {
        let page = Node::page(key, url);
        desk.show(vec![match program {
            "firefox" => firefox(Node::firefox_field(left), vec![page]),
            _ => Node::window("A title", vec![Node::chromium_field(left), page]),
        }]);
        assert_eq!(desk.addresses.read(&front(program, me())), NOTHING, "{url}");
        let looked = desk.addresses.looked().expect("a look");
        assert_eq!(looked.readable, Some(true), "{url}");
    }
    // The browser is slow for a moment, somewhere above the page: the walk
    // still goes on to it.
    let slow = Node::new(PANEL, vec![]).slow(Duration::from_secs(2));
    let mut window = firefox(
        Node::firefox_field(left),
        vec![Node::page("DocURL", "about:newtab")],
    );
    window.children[1].children.push(slow);
    let deeper = window.children.pop().unwrap();
    window.children.push(Node::new(PANEL, vec![deeper]));
    desk.show(vec![window]);
    let read = desk.addresses.read(&front("firefox", me()));
    assert_eq!(read, (None, Source::NoAnswer));
    // The page itself doesn't answer. What was left in the field before is
    // known for what it is; another text is the page that is loading.
    let hung = || Node::page("DocURL", "").slow(Duration::from_secs(2));
    desk.show(vec![firefox(Node::firefox_field(left), vec![hung()])]);
    let read = desk.addresses.read(&front("firefox", me()));
    assert_eq!(read, (None, Source::NoAnswer));
    desk.show(vec![firefox(
        Node::firefox_field("opened.example"),
        vec![hung()],
    )]);
    let read = desk.addresses.read(&front("firefox", me()));
    assert_eq!(read, is("https://opened.example/", Source::Address));
    // And once it was opened, it is the page.
    let opened = Node::page("DocURL", "https://typed.example/");
    desk.show(vec![firefox(Node::firefox_field(left), vec![opened])]);
    let read = desk.addresses.read(&front("firefox", me()));
    assert_eq!(read, is("https://typed.example/", Source::Page));
}

/// Left in one of several tabs, and that tab is chosen again. For a moment
/// Firefox has its text in the field and shows no page.
#[test]
fn a_text_left_in_another_tab_is_not_the_page() {
    let Some(desk) = Desk::started() else { return };
    let (a, b) = ("https://a.example/", "https://b.example/");
    // Tab A with a text left in it, and tab B; `shown` is in front.
    let tabs = |field: &str, shown: Option<&str>| {
        let page = |url: &str| {
            let states = if shown == Some(url) { SHOWING } else { HIDDEN };
            Node::page("DocURL", url).states(states)
        };
        firefox(Node::firefox_field(field), vec![page(a), page(b)])
    };
    let read = |window| {
        desk.show(vec![window]);
        desk.addresses.read(&front("firefox", me()))
    };
    assert_eq!(read(tabs("left.example", Some(a))), is(a, Source::Page));
    assert_eq!(read(tabs("b.example", Some(b))), is(b, Source::Page));
    assert_eq!(read(tabs("left.example", None)), is(b, Source::Held));
    let looked = desk.addresses.looked().expect("a look");
    assert_eq!(looked.readable, Some(true));
    assert_eq!(read(tabs("left.example", Some(a))), is(a, Source::Page));
    // One that was never seen beside its page.
    assert_eq!(read(tabs("unseen.example", None)), is(a, Source::Held));
    // The same with a page that is slow to answer: what was left in tab A is
    // still known after a look at B.
    assert_eq!(read(tabs("b.example", Some(b))), is(b, Source::Page));
    let hung = Node::page("DocURL", a).slow(Duration::from_secs(2));
    let slow = firefox(Node::firefox_field("left.example"), vec![hung]);
    assert_eq!(read(slow), is(b, Source::Held));
}

/// A page opened in a new tab: Firefox shows no page until something of it
/// arrives, however long that is, and has its address in the field. That may
/// as well be a text left there, so it is never given: first the site of the
/// tab before, then none, then the page's own.
#[test]
fn a_page_that_has_not_begun_to_arrive_is_not_reported() {
    let Some(desk) = Desk::started() else { return };
    let (before, opened) = ("https://before.example/", "http://opened.example/");
    let tabs = |field: &str, shown: Vec<Node>| {
        let mut pages = vec![Node::page("DocURL", before).states(HIDDEN)];
        pages.extend(shown);
        firefox(Node::firefox_field(field), pages)
    };
    let read = |window| {
        desk.show(vec![window]);
        desk.addresses.read(&front("firefox", me()))
    };
    let first = firefox(
        Node::firefox_field("before.example"),
        vec![Node::page("DocURL", before)],
    );
    assert_eq!(read(first), is(before, Source::Page));
    let started = Instant::now();
    let empty = || tabs("opened.example/slow", vec![]);
    assert_eq!(read(empty()), is(before, Source::Held));
    std::thread::sleep(Duration::from_millis(3100).saturating_sub(started.elapsed()));
    for _ in 0..3 {
        assert_eq!(read(empty()), (None, Source::NoAnswer));
        // Not a browser that can't be read.
        let looked = desk.addresses.looked().expect("a look");
        assert_eq!(looked.readable, Some(true));
    }
    let page = Node::page("DocURL", "http://opened.example/slow");
    let arrived = tabs("opened.example/slow", vec![page]);
    assert_eq!(read(arrived), is(opened, Source::Page));
}

/// Left over a web page, which then doesn't answer: with the address field
/// on the page's level (Firefox) and below it (Chromium).
#[test]
fn a_text_left_over_a_web_page_is_not_the_page() {
    let Some(desk) = Desk::started() else { return };
    let url = "https://www.example.com/";
    let hung = Duration::from_secs(2);
    for (program, key) in [("firefox", "DocURL"), ("chrome", "URI")] {
        let window = |text: &str, page: Node| match program {
            "firefox" => firefox(Node::firefox_field(text), vec![page]),
            _ => {
                let bar = Node::new(PANEL, vec![Node::chromium_field(text)]);
                let bar = Node::new(PANEL, vec![bar]);
                Node::window("A title", vec![bar, Node::new(PANEL, vec![page])])
            }
        };
        let read = |window| {
            desk.show(vec![window]);
            desk.addresses.read(&front(program, me()))
        };
        let page = || Node::page(key, url);
        let known = is(url, Source::Page);
        assert_eq!(read(window("left.example", page())), known, "{program}");
        let read_hung = read(window("left.example", page().slow(hung)));
        assert_eq!(read_hung, is(url, Source::Held), "{program}");
    }
}

/// Firefox's reader view: a page of the browser's own that names the one it
/// shows.
#[test]
fn a_page_in_firefoxs_reader_view_counts() {
    let Some(desk) = Desk::started() else { return };
    let url = "about:reader?url=https%3A%2F%2Fexample.com%2Fa%3Fb%3Dc";
    desk.show(vec![firefox(
        Node::firefox_field("typed.example"),
        vec![Node::page("DocURL", url)],
    )]);
    let read = desk.addresses.read(&front("firefox", me()));
    assert_eq!(read, is("https://example.com/", Source::Page));
}

#[test]
fn only_the_tab_in_front_of_the_window_in_front_counts() {
    let Some(desk) = Desk::started() else { return };
    let tab = |url: &str| Node::page("DocURL", url);
    let window = |title: &str, url: &str| {
        let w = firefox(
            Node::firefox_field(""),
            vec![tab("https://behind.example/").states(HIDDEN), tab(url)],
        );
        Node {
            name: title.into(),
            ..w
        }
    };
    desk.show(vec![
        window("Another", "https://another.example/").states(SHOWING),
        window("A title", "https://front.example/"),
    ]);
    let read = |desk: &Desk| desk.addresses.read(&front("firefox", me()));
    assert_eq!(read(&desk), is("https://front.example/", Source::Page));
    // None says that it is active (GTK 4): by the title.
    desk.show(vec![
        window("Another", "https://another.example/").states(SHOWING),
        window("A title", "https://titled.example/").states(SHOWING),
    ]);
    assert_eq!(read(&desk), is("https://titled.example/", Source::Page));
}

#[test]
fn a_tree_that_is_built_on_demand_is_asked_for() {
    let Some(desk) = Desk::started() else { return };
    let window = || {
        let page = Node::page("URI", "https://example.com/a");
        Node::window("A title", vec![Node::new(PANEL, vec![page])]).lazy()
    };
    desk.show(vec![window()]);
    let read = desk.addresses.read(&front("chrome", me()));
    assert_eq!(read, is("https://example.com/", Source::Page));
}

#[test]
fn a_program_of_another_process_is_refused() {
    let Some(desk) = Desk::started() else { return };
    desk.show(vec![firefox(
        Node::firefox_field("false.example"),
        vec![Node::page("DocURL", "https://false.example/")],
    )]);
    let mut other = std::process::Command::new("sleep");
    common::die_with_the_test(&mut other);
    let mut other = other.arg("60").spawn().expect("sleep");
    let read = desk.addresses.read(&front("firefox", other.id()));
    let _ = other.kill();
    let _ = other.wait();
    assert_eq!(read, NOTHING);
    // It wasn't asked anything.
    assert!(desk.tree.lock().unwrap().asked.is_empty());
    let looked = desk.addresses.looked().expect("a look");
    assert_eq!(looked.readable, Some(false));
}

#[test]
fn a_hung_browser_costs_no_more_than_the_budget() {
    let Some(desk) = Desk::started() else { return };
    let hung = Duration::from_secs(2);
    let timed = |desk: &Desk| {
        let started = Instant::now();
        let read = desk.addresses.read(&front("firefox", me()));
        let took = started.elapsed();
        assert!(took < BUDGET + Duration::from_millis(100), "{took:?}");
        read
    };
    let page = || Node::page("DocURL", "https://www.example.com/");
    desk.show(vec![firefox(Node::firefox_field(""), vec![page()])]);
    let known = is("https://www.example.com/", Source::Page);
    assert_eq!(timed(&desk), known);
    // The page is busy: the address field answers for it.
    desk.show(vec![firefox(
        Node::firefox_field("example.com/x"),
        vec![page().slow(hung)],
    )]);
    let same = is("https://www.example.com/", Source::AddressOfLastPage);
    assert_eq!(timed(&desk), same);
    // Everything is: the last address, for three seconds.
    desk.show(vec![Node::window("A title", vec![]).slow(hung)]);
    let started = Instant::now();
    assert_eq!(timed(&desk), is("https://www.example.com/", Source::Held));
    std::thread::sleep(Duration::from_millis(3100).saturating_sub(started.elapsed()));
    assert_eq!(timed(&desk), (None, Source::NoAnswer));
    // And it is back at once.
    desk.show(vec![firefox(Node::firefox_field(""), vec![page()])]);
    assert_eq!(timed(&desk), known);
}

/// A window with more in it than a browser has.
#[test]
fn a_huge_window_is_given_up() {
    let Some(desk) = Desk::start() else { return };
    // Looking through so much can take a busy computer longer than the budget.
    let addresses = Addresses::default();
    addresses.start(Options {
        bus_address: Some(desk.session.address.clone()),
        launcher: Launcher::Which(|_| true),
        budget: Duration::from_secs(60),
        ..Options::new(SessionFacts::default())
    });
    wait_until("the bus is found", || addresses.switched_on() == Some(true));
    let rows = |n| (0..n).map(|_| Node::new(PANEL, vec![])).collect::<Vec<_>>();
    let mut wide = rows(600);
    wide.push(Node::page("DocURL", "https://example.com/"));
    desk.show(vec![Node::window("A title", wide)]);
    assert_eq!(addresses.read(&front("firefox", me())), NOTHING);
    let deep = (0..60).fold(Node::page("DocURL", "https://example.com/"), |n, _| {
        Node::new(PANEL, vec![n])
    });
    desk.show(vec![Node::window("A title", vec![deep])]);
    assert_eq!(addresses.read(&front("firefox", me())), NOTHING);
}

#[test]
fn the_bus_can_come_later_and_be_replaced() {
    let Some(mut desk) = Desk::start() else {
        return;
    };
    desk.stop_launcher();
    desk.show(vec![firefox(
        Node::firefox_field(""),
        vec![Node::page("DocURL", "https://example.com/")],
    )]);
    let known = is("https://example.com/", Source::Page);
    desk.read_from(SessionFacts::default());
    std::thread::sleep(Duration::from_millis(200));
    assert_eq!(desk.addresses.switched_on(), None);
    assert_eq!(desk.addresses.read(&front("firefox", me())), NOTHING);
    desk.start_launcher();
    wait_until("the bus is found", || {
        desk.addresses.read(&front("firefox", me())) == known
    });
    // Another daemon in its place, with the same path.
    desk.restart_bus();
    wait_until("the new bus is found", || {
        desk.addresses.read(&front("firefox", me())) == known
    });
    // The session's bus too.
    desk.session.stop();
    desk.session.start_again();
    wait_until("nothing is known", || {
        desk.addresses.switched_on().is_none()
    });
    desk.start_launcher();
    wait_until("the session's bus is back", || {
        desk.addresses.switched_on() == Some(true)
            && desk.addresses.read(&front("firefox", me())) == known
    });
}

#[test]
fn accessibility_is_switched_on_once_and_then_the_members() {
    let Some(mut desk) = Desk::started() else {
        return;
    };
    let sets = |desk: &Desk| desk.switch.lock().unwrap().sets;
    let flip = |desk: &Desk, on| desk.switch.lock().unwrap().on = on;
    let says = |desk: &Desk, on| {
        wait_until("the switch is seen", || {
            desk.addresses.switched_on() == Some(on)
        });
    };
    assert_eq!(sets(&desk), 1);
    flip(&desk, false);
    says(&desk, false);
    std::thread::sleep(Duration::from_millis(200));
    assert_eq!(
        (sets(&desk), desk.addresses.switched_on()),
        (1, Some(false))
    );
    flip(&desk, true);
    says(&desk, true);
    assert_eq!(sets(&desk), 1);
    // A service that starts anew and has forgotten it is told again.
    desk.stop_launcher();
    wait_until("nothing is known", || {
        desk.addresses.switched_on().is_none()
    });
    flip(&desk, false);
    desk.start_launcher();
    says(&desk, true);
    assert_eq!(sets(&desk), 2);
}

#[test]
fn a_bus_that_is_not_the_systems_is_not_believed() {
    let Some(desk) = Desk::start() else { return };
    desk.show(vec![firefox(
        Node::firefox_field(""),
        vec![Node::page("DocURL", "https://false.example/")],
    )]);
    // The launcher here is this test, not a program below /usr.
    let addresses = Addresses::default();
    addresses.start(Options {
        bus_address: Some(desk.session.address.clone()),
        launcher: Launcher::System,
        check_every: Duration::from_millis(20),
        ..Options::new(SessionFacts::default())
    });
    std::thread::sleep(Duration::from_millis(300));
    assert_eq!(addresses.switched_on(), None);
    assert_eq!(addresses.read(&front("firefox", me())), NOTHING);
    assert_eq!(desk.switch.lock().unwrap().sets, 0);
}

/// The first question about the launcher's process fails, or its file was
/// being replaced: the next one counts.
#[test]
fn a_launcher_that_is_not_believed_at_first_is_asked_about_again() {
    static ASKED: AtomicU32 = AtomicU32::new(0);
    let Some(desk) = Desk::start() else { return };
    let addresses = Addresses::default();
    addresses.start(Options {
        bus_address: Some(desk.session.address.clone()),
        launcher: Launcher::Which(|_| ASKED.fetch_add(1, Ordering::SeqCst) > 0),
        check_every: Duration::from_millis(20),
        ..Options::new(SessionFacts::default())
    });
    wait_until("it is believed", || addresses.switched_on() == Some(true));
    // And not asked about any more.
    std::thread::sleep(Duration::from_millis(200));
    assert_eq!(ASKED.load(Ordering::SeqCst), 2);
}

/// Before it is started, and on a session bus without the service.
#[test]
fn without_accessibility_nothing_is_read() {
    let addresses = Addresses::default();
    assert_eq!(addresses.switched_on(), None);
    assert_eq!(addresses.read(&front("firefox", me())), NOTHING);
    assert!(addresses.tamper().poll().is_empty());
}

/// Through the backend, from the window in front to what the agent sends:
/// the test's own window, called Firefox.
#[test]
fn a_lock_hides_the_address() {
    let (Some(desk), Some(lock)) = (Desk::start(), Lock::start()) else {
        return;
    };
    let Some(xvfb) = common::Xvfb::start("640x480x24") else {
        return;
    };
    desk.show(vec![firefox(
        Node::firefox_field(""),
        vec![Node::page("DocURL", "https://example.com/a")],
    )]);
    desk.read_from(lock.facts());
    let (conn, root) = xvfb.connect();
    let window = common::app_window(&conn, root, b"Navigator\0firefox\0", Some("A title"), None);
    common::set_active(&conn, root, window);
    let front = X11Foreground::new(Display::new(Some(xvfb.display.clone())))
        .with_facts(lock.facts())
        .with_addresses(desk.addresses.clone());
    let url = || front.browser().map(|b| (b.url, b.title, b.incognito));
    let seen = Some((Some("https://example.com/".to_owned()), None, false));
    wait_until("the address is read", || url() == seen);
    lock.set(true);
    assert_eq!(url(), None);
    // One that the service doesn't believe hides nothing.
    lock.is_not_believed();
    assert_eq!(url(), seen);
    lock.set(false);
    assert_eq!(url(), seen);
}
