//! The service's list of logind sessions (`logind.rs`), against a stand-in
//! logind on a private bus (`common/login1.rs`): what is listed, how soon a
//! change is seen, and that trouble with logind or the bus is never taken
//! for "nobody is logged in". No real logind takes part.
#![cfg(target_os = "linux")]

mod common;

use std::time::{Duration, Instant};

use common::dbus::Bus;
use common::login1::{FakeLogind, Session, Trouble};
use faro_platform_linux::logind::{graphical_sessions, LogindSession, WatchOptions, Watcher};
use zbus::zvariant::Value;

/// Long enough for anything that should happen, on a slow machine.
const SOON: Duration = Duration::from_secs(10);

/// Looks again only when a signal says so (or after a failure).
fn options(bus: &Bus) -> WatchOptions {
    WatchOptions {
        address: Some(bus.lasting_address()),
        relist: Duration::from_secs(600),
        reconnect: Duration::from_millis(50),
        debounce: Duration::from_millis(20),
        timeout: Duration::from_secs(5),
    }
}

type List = Option<Vec<LogindSession>>;

async fn until(w: &Watcher, what: &str, mut pred: impl FnMut(&List) -> bool) -> List {
    let deadline = Instant::now() + SOON;
    loop {
        let list = w.sessions();
        if pred(&list) {
            return list;
        }
        assert!(Instant::now() < deadline, "never: {what}. Now: {list:?}");
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
}

/// The ids in the list, in its order; `None` while it isn't known.
fn ids(list: &List) -> Option<Vec<&str>> {
    Some(list.as_ref()?.iter().map(|s| s.id.as_str()).collect())
}

/// The ids of the sessions that get an agent.
fn agents(list: &List) -> Vec<String> {
    let all = list.as_deref().unwrap_or_default();
    graphical_sessions(all).into_iter().map(|s| s.id).collect()
}

#[tokio::test(flavor = "multi_thread")]
async fn sessions_are_listed_and_followed() {
    let Some(bus) = Bus::start() else { return };
    let logind = FakeLogind::start(&bus.address).await;
    logind.already(
        Session::new("2", 1000, "alex", "wayland")
            .with("Desktop", "ubuntu")
            .with("LockedHint", true),
    );
    logind.already(
        Session::new("c1", 120, "gdm", "wayland")
            .with("Class", "greeter")
            .in_background(),
    );
    logind.already(Session::new("3", 1000, "alex", "tty").in_background());
    let watcher = Watcher::spawn_with(options(&bus)).unwrap();
    let changes = watcher.changes();
    let list = until(&watcher, "the first listing", Option::is_some).await;
    assert_eq!(ids(&list), Some(vec!["2", "3", "c1"]));
    assert_eq!(
        list.as_ref().unwrap()[0],
        LogindSession {
            id: "2".into(),
            uid: 1000,
            user: "alex".into(),
            kind: "wayland".into(),
            class: "user".into(),
            state: "active".into(),
            active: true,
            desktop: "ubuntu".into(),
            seat: "seat0".into(),
            leader: 4242,
            locked: true,
            ..Default::default()
        }
    );
    assert_eq!(agents(&list), ["2"], "no greeter, no text console");
    assert!(changes.has_changed().unwrap());

    // Someone else logs in while alex stays logged in.
    let bea = Session::new("5", 1001, "bea", "x11").with("Display", ":1");
    logind.log_in(bea).await;
    logind
        .change("2", &[("Active", false.into()), ("State", "online".into())])
        .await;
    until(&watcher, "bea at the screen", |l| {
        agents(l) == ["2", "5"] && !l.as_ref().unwrap()[0].active
    })
    .await;

    // A session whose display server says what it is after it started.
    logind
        .log_in(Session::new("7", 1002, "sam", "tty").in_background())
        .await;
    let list = until(&watcher, "sam's console", |l| {
        l.as_ref().is_some_and(|l| l.len() == 5)
    })
    .await;
    assert_eq!(agents(&list), ["2", "5"]);
    logind.change("7", &[("Type", "wayland".into())]).await;
    until(&watcher, "sam's desktop", |l| agents(l) == ["2", "5", "7"]).await;

    // One session is closing, another is gone.
    logind.change("7", &[("State", "closing".into())]).await;
    logind.log_out("5").await;
    let list = until(&watcher, "only alex", |l| agents(l) == ["2"]).await;
    assert_eq!(ids(&list), Some(vec!["2", "3", "7", "c1"]));
}

/// A session that ends between the listing and the read of its properties
/// is left out, and the others are not.
#[tokio::test(flavor = "multi_thread")]
async fn a_session_that_ends_while_it_is_read_is_left_out() {
    let Some(bus) = Bus::start() else { return };
    let logind = FakeLogind::start(&bus.address).await;
    for id in ["2", "3", "4"] {
        logind.already(Session::new(id, 1000, "alex", "x11"));
    }
    logind.trouble("3", Some(Trouble::Gone));
    let watcher = Watcher::spawn_with(options(&bus)).unwrap();
    let list = until(&watcher, "a listing", Option::is_some).await;
    assert_eq!(ids(&list), Some(vec!["2", "4"]));
}

/// Any other failure while a session is read is not a shorter list: the
/// launcher would stop that session's agent. The list isn't known until
/// logind answers properly again.
#[tokio::test(flavor = "multi_thread")]
async fn a_failed_read_is_never_a_shorter_list() {
    let Some(bus) = Bus::start() else { return };
    let logind = FakeLogind::start(&bus.address).await;
    logind.already(Session::new("2", 1000, "alex", "wayland"));
    logind.already(Session::new("3", 1001, "bea", "x11").in_background());
    let watcher = Watcher::spawn_with(options(&bus)).unwrap();
    until(&watcher, "a listing", Option::is_some).await;
    for trouble in [
        Trouble::Fails("org.freedesktop.DBus.Error.NoReply"),
        Trouble::Fails("org.freedesktop.DBus.Error.AccessDenied"),
        Trouble::Without("Type"),
        Trouble::Without("Class"),
    ] {
        logind.trouble("3", Some(trouble.clone()));
        logind.change("2", &[("IdleHint", true.into())]).await;
        let both_or_unknown = |l: &List| {
            assert!(
                l.is_none() || ids(l) == Some(vec!["2", "3"]),
                "{trouble:?}: {l:?}"
            );
            l.is_none()
        };
        until(&watcher, "not known", both_or_unknown).await;
        // It goes on trying, and goes on not knowing.
        let listings = logind.listings();
        until(&watcher, "more tries", |l| {
            assert_eq!(*l, None, "{trouble:?}");
            logind.listings() > listings + 2
        })
        .await;
        logind.trouble("3", None);
        let list = until(&watcher, "the list again", Option::is_some).await;
        assert_eq!(ids(&list), Some(vec!["2", "3"]), "{trouble:?}");
    }
}

/// A logind that stops answering: the list isn't known after the time
/// limit, and comes back with the answers.
#[tokio::test(flavor = "multi_thread")]
async fn a_logind_that_hangs_is_noticed() {
    let Some(bus) = Bus::start() else { return };
    let logind = FakeLogind::start(&bus.address).await;
    logind.already(Session::new("2", 1000, "alex", "wayland"));
    let watcher = Watcher::spawn_with(WatchOptions {
        timeout: Duration::from_millis(300),
        ..options(&bus)
    })
    .unwrap();
    until(&watcher, "a listing", Option::is_some).await;
    logind.silent(true);
    logind.change("2", &[("LockedHint", true.into())]).await;
    until(&watcher, "not known", Option::is_none).await;
    logind.silent(false);
    let list = until(&watcher, "the list again", Option::is_some).await;
    assert!(list.unwrap()[0].locked);
}

/// The bus goes away (an upgrade restarts it) and another takes its place.
#[tokio::test(flavor = "multi_thread")]
async fn a_bus_that_comes_back_is_found_again() {
    let Some(mut bus) = Bus::start() else { return };
    let logind = FakeLogind::start(&bus.address).await;
    logind.already(Session::new("2", 1000, "alex", "wayland"));
    let watcher = Watcher::spawn_with(options(&bus)).unwrap();
    until(&watcher, "a listing", Option::is_some).await;
    bus.stop();
    drop(logind);
    until(&watcher, "not known", Option::is_none).await;
    bus.start_again();
    let logind = FakeLogind::start(&bus.address).await;
    logind.already(Session::new("2", 1000, "alex", "wayland"));
    until(&watcher, "the list again", |l| ids(l) == Some(vec!["2"])).await;
    // And its signals are followed.
    logind.log_in(Session::new("4", 1001, "bea", "x11")).await;
    until(&watcher, "bea", |l| ids(l) == Some(vec!["2", "4"])).await;
}

/// Any member can have logind send signals as fast as they like
/// (`SetLockedHint` on their own session). The watcher must keep up: more
/// signals than fit its queues (64 each) while it lists used to stop the
/// connection for good, with the last list still served as good.
#[tokio::test(flavor = "multi_thread")]
async fn a_flood_of_signals_does_not_stop_the_watcher() {
    let Some(bus) = Bus::start() else { return };
    let logind = FakeLogind::start(&bus.address).await;
    logind.already(Session::new("2", 1000, "alex", "wayland"));
    let watcher = Watcher::spawn_with(options(&bus)).unwrap();
    until(&watcher, "a listing", Option::is_some).await;
    let before = logind.listings();
    for i in 0..500 {
        let locked: Value<'_> = (i % 2 == 0).into();
        logind.change("2", &[("LockedHint", locked)]).await;
    }
    logind.log_in(Session::new("4", 1001, "bea", "x11")).await;
    until(&watcher, "the login after the flood", |l| {
        ids(l) == Some(vec!["2", "4"])
    })
    .await;
    // One listing answers many signals.
    let listings = logind.listings() - before;
    assert!(listings < 250, "{listings} listings for 501 signals");
}
