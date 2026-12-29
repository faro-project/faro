//! The address of the browser in front, read through the accessibility bus
//! (AT-SPI, LINUX.md §7.2), on X11, GNOME and KDE alike.
//!
//! There is no browser extension, and on Linux no other general way to ask a
//! browser what it shows. AT-SPI is what screen readers use: each program
//! that takes part joins a D-Bus daemon of its own kind and answers questions
//! about its windows as a tree of nodes. The agent joins too, finds the
//! program that owns the window in front, and looks for the page's address
//! or, failing that, the address field's text.
//!
//! | File | What |
//! |---|---|
//! | `browsers.rs` | Which programs are browsers, and their engines |
//! | `sandbox.rs` | Whose connection on the bus is the browser's |
//! | `rules.rs` | What a node is, which window is in front |
//! | `reader.rs` | One read, with its limits |
//! | `switch.rs` | When accessibility counts as off, and a browser as unreadable |
//!
//! # Switching it on
//!
//! Browsers build their tree only when the session's accessibility is on:
//! `IsEnabled` of `org.a11y.Status`, which `at-spi-bus-launcher` serves on
//! the session bus. On GNOME that is the setting `toolkit-accessibility`,
//! and stays on after Faro. The agent switches it on **once, when it starts**
//! ([`Switch`](switch::Switch)). Switched off after that it stays off, and
//! allies are told: the answer goes out as the agent's `accessibility`
//! permission ([`Addresses::switched_on`]), which the service turns into
//! `permission_revoked`, and into "back on".
//!
//! A browser looks at the switch **when it starts**. One that was running
//! before the first agent of a session switched it on shows nothing until it
//! is started again (seen with Chromium). On GNOME that can only happen once,
//! since the setting is kept.
//!
//! # The three engines
//!
//! * **Chromium** (seen with 158). With the switch on it joins the bus and
//!   shows its window, but nothing in it: the window's only child is a null
//!   reference, whatever is asked about names, roles and states. The first
//!   question for a node's *attributes* makes it build the rest, within
//!   milliseconds, so each read asks the window for them. The page is a
//!   `document web` whose address is the attribute `URI` (`DocURL` is there
//!   and empty). The address field is the entry of class `OmniboxViewViews`.
//! * **Firefox** (seen with 136). The whole tree is there when the switch was
//!   on at its start. The page's address is `DocURL`, and the tabs that
//!   aren't in front are in the tree too, without the state `showing`. At
//!   times none has it: for some milliseconds when another tab is chosen, and
//!   in a tab that a page is opened in for as long as Firefox has nothing of
//!   that page to show. The address field has the id `urlbar-input`.
//! * **WebKitGTK** (seen with GNOME Web 46). The page is the tree of the
//!   page's own process, on a connection of its own, some twenty levels down.
//!   GNOME Web's address field hands out no text, so there is only the page.
//!
//! # What is read, and what never
//!
//! The walk goes through the browser's own interface only. A page is asked
//! for its address and its states, and **never entered**, so neither its text
//! nor a field in it that poses as an address field is ever seen. An address
//! field that has the focus is skipped: it holds what the member is typing.
//! Without the focus it can still hold what was typed and left there, so its
//! text counts only where no page gave an address of its own. A new tab, a
//! settings page and an extension's page do give one, and then there is no
//! web address. While Firefox shows no page the field has the new tab's text
//! already, and that can as well be one that was left there as the one that
//! is being opened: such a read counts as one without an answer
//! (`rules::Found::sort_out_gap`). So while a page opened in a new tab has not
//! begun to arrive, the site of the tab before stands in for up to three
//! seconds, and then there is no address. Once Firefox shows any of the page
//! it is read as every other. A site that never answers is never reported,
//! unless Firefox gives up on it: its error page names the site.
//! What was seen in the field beside a page with another address is
//! remembered, for all tabs, so that it isn't taken for the page's when the
//! page doesn't answer another time (`rules::LeftText`). What remains: the
//! browser doesn't answer for a page, but does for the field, before the
//! reader has once seen the text that was left there beside that page's
//! address.
//! The address is reduced to `scheme://host/`
//! ([`faro_platform::browser_url`]) in the function that receives it, and is
//! never logged. Private windows can't be told from others (`incognito` is
//! always false), as on a Mac and Windows.
//!
//! # Whom it believes
//!
//! Any program of the member's can join the bus. Only the connection of the
//! process that owns the window in front counts (`sandbox.rs`, also for
//! Flatpak and for WebKitGTK's page processes), and only on a bus that the
//! system's own `at-spi-bus-launcher` gave out. What is on the bus is still
//! the browser's word, and the member can change their browser.
//!
//! # Time
//!
//! The agent's platform thread asks, and waits [`BUDGET`] at most; the work
//! is done on a thread of its own. Each question has a quarter of a second,
//! and once something hasn't answered, a tenth. When nothing that answered
//! names a page, the last address stands in for three seconds
//! ([`faro_platform::browser_hold`]).
//!
//! A read looks at 400 nodes at most, and every tab is one of them. A Firefox
//! window with more than about 350 tabs therefore can't be read (330 could,
//! 370 couldn't).
//!
//! # A browser that can't be read
//!
//! One that is in front for five minutes of use and shows neither a page's
//! address nor an address field is named to allies, once in an agent's life
//! (`browser_without_extension`, [`Unread`](switch::Unread)), so that a
//! report without domains isn't taken for a day without a browser. Not while
//! accessibility is off: that is said already.

pub mod browsers;
pub mod rules;
pub mod sandbox;
pub mod switch;

#[cfg(target_os = "linux")]
mod keeper;
#[cfg(target_os = "linux")]
mod reader;

use std::time::Duration;

pub use browsers::{Browser, Engine};

/// The longest that a question for the address keeps its asker waiting.
pub const BUDGET: Duration = Duration::from_millis(500);

/// The browser in front, as the desktop describes its window.
#[derive(Clone, PartialEq, Eq)]
pub struct Front {
    /// The process that owns the window.
    pub pid: u32,
    pub browser: Browser,
    /// The window's title. Sensitive: only compared with what the browser
    /// says its windows are called.
    pub title: String,
    /// What the browser is called, for allies.
    pub name: String,
}

/// Never the title.
impl std::fmt::Debug for Front {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Front")
            .field("pid", &self.pid)
            .field("browser", &self.browser)
            .finish_non_exhaustive()
    }
}

#[cfg(target_os = "linux")]
pub use imp::{Addresses, Launcher, Looked, Options};

/// Where there is no Linux there is nothing to read.
#[cfg(not(target_os = "linux"))]
#[derive(Debug, Clone, Default)]
pub struct Addresses(());

#[cfg(target_os = "linux")]
mod imp {
    use std::sync::{mpsc, Arc, Mutex, OnceLock, PoisonError};
    use std::time::{Duration, Instant};

    use faro_platform::browser_hold::{LastAddress, Source};
    use faro_platform::{TamperSignal, TamperSignals};
    use tokio::sync::{mpsc as tokio_mpsc, watch};

    use super::keeper;
    use super::reader::Reader;
    use super::rules::Read;
    use super::switch::Unread;
    use super::{Front, BUDGET};
    use crate::front::Worker;
    use crate::session::SessionFacts;

    /// How much sooner than the asker the reader stops, so that what it has
    /// found by then arrives.
    const MARGIN: Duration = Duration::from_millis(30);

    /// Which program is believed to be the accessibility bus's launcher.
    #[derive(Debug, Clone, Copy)]
    pub enum Launcher {
        /// One of the system's ([`crate::procfs::runs_system_file`]).
        System,
        /// One whose process this says yes to (tests, whose stand-in is the
        /// test itself).
        Which(fn(u32) -> bool),
    }

    #[derive(Debug, Clone)]
    pub struct Options {
        /// Another session bus than the environment's (tests).
        pub bus_address: Option<String>,
        pub launcher: Launcher,
        /// How often the switch is looked at.
        pub check_every: Duration,
        /// How long a look may take: [`BUDGET`], but where a test is about
        /// what is found and not about when.
        pub budget: Duration,
        pub facts: SessionFacts,
    }

    impl Options {
        pub fn new(facts: SessionFacts) -> Options {
            Options {
                bus_address: None,
                launcher: Launcher::System,
                check_every: Duration::from_secs(5),
                budget: BUDGET,
                facts,
            }
        }
    }

    struct Question {
        front: Front,
        deadline: Instant,
        answer: mpsc::SyncSender<Read>,
    }

    struct Inner {
        questions: tokio_mpsc::UnboundedSender<Question>,
        is_on: watch::Receiver<Option<bool>>,
        budget: Duration,
        facts: SessionFacts,
        last: Mutex<LastAddress>,
        looked: Mutex<Option<Looked>>,
        unread: Mutex<Unread>,
        _worker: Arc<Worker>,
    }

    /// How the last read went, for the probe. Not what it found.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct Looked {
        pub source: Source,
        pub took: Duration,
        /// Whether the browser counts as one that can be read
        /// ([`Read::readable`]).
        pub readable: Option<bool>,
    }

    /// The reader, shared by those who ask it: the app in front, the tamper
    /// signals, and the agent for its accessibility permission. Until
    /// [`Self::start`] nothing is on, and nothing is read.
    #[derive(Clone, Default)]
    pub struct Addresses(Arc<OnceLock<Inner>>);

    impl std::fmt::Debug for Addresses {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.debug_struct("Addresses")
                .field("started", &self.0.get().is_some())
                .finish()
        }
    }

    impl Addresses {
        /// Start the reader's thread, which switches accessibility on. Only
        /// the first call counts.
        pub fn start(&self, options: Options) {
            self.0.get_or_init(|| {
                let (questions, mut asked) = tokio_mpsc::unbounded_channel::<Question>();
                let (say, is_on) = watch::channel(None);
                let (facts, budget) = (options.facts.clone(), options.budget);
                let worker = Worker::start("faro-atspi", async move |stopped| {
                    let (give, address) = watch::channel(None);
                    let mut until = stopped.clone();
                    let read = async {
                        let mut reader = Reader::new(address, budget);
                        while let Some(q) = asked.recv().await {
                            let read = reader.read(&q.front, q.deadline).await;
                            // Nobody waits for it any more: they say so.
                            let _ = q.answer.try_send(read);
                        }
                    };
                    tokio::select! {
                        () = keeper::keep(&options, &give, &say, stopped) => {}
                        () = read => {}
                        _ = until.wait_for(|s| *s) => {}
                    }
                });
                Inner {
                    questions,
                    is_on,
                    budget,
                    facts,
                    last: Mutex::default(),
                    looked: Mutex::default(),
                    unread: Mutex::default(),
                    _worker: worker,
                }
            });
        }

        /// Whether the session's accessibility is on. `None` while that isn't
        /// known: no accessibility bus, or it doesn't answer.
        pub fn switched_on(&self) -> Option<bool> {
            self.0.get().and_then(|i| *i.is_on.borrow())
        }

        /// The reduced address of the browser in front, and where it came
        /// from. Waits [`BUDGET`] at most.
        pub fn read(&self, front: &Front) -> (Option<String>, Source) {
            let Some(inner) = self.0.get() else {
                return (None, Source::Nothing);
            };
            let asked_at = Instant::now();
            let deadline = asked_at + inner.budget;
            let (answer, answered) = mpsc::sync_channel(1);
            let asked = inner.questions.send(Question {
                front: front.clone(),
                deadline: deadline - MARGIN,
                answer,
            });
            let read = asked
                .ok()
                .and_then(|()| answered.recv_timeout(inner.budget).ok())
                .unwrap_or(Read::SILENT);
            let now = Instant::now();
            // While accessibility is off there is nothing to find, and allies
            // hear of that.
            if self.switched_on() != Some(false) && inner.facts.now().in_use() {
                inner
                    .unread
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .saw(front.browser.name, &front.name, read.readable, now);
            }
            let (url, source) = inner
                .last
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .settle(read.reading, front.pid, now);
            *inner.looked.lock().unwrap_or_else(PoisonError::into_inner) = Some(Looked {
                source,
                took: now.saturating_duration_since(asked_at),
                readable: read.readable,
            });
            (url, source)
        }

        /// How the last read went, once.
        pub fn looked(&self) -> Option<Looked> {
            let mut looked = self.0.get()?.looked.lock();
            looked
                .as_mut()
                .map_or_else(|e| e.get_mut().take(), |l| l.take())
        }

        /// Says which browsers can't be read.
        pub fn tamper(&self) -> impl TamperSignals {
            Unreadable(self.clone())
        }
    }

    struct Unreadable(Addresses);

    impl TamperSignals for Unreadable {
        fn poll(&mut self) -> Vec<TamperSignal> {
            self.0 .0.get().map_or_else(Vec::new, |i| {
                i.unread
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .take()
            })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_title_is_never_in_the_debug_text() {
        let front = Front {
            pid: 7,
            browser: Browser::of(Some("firefox"), &[]).unwrap(),
            title: "a private title".into(),
            name: "Firefox".into(),
        };
        assert!(!format!("{front:?}").contains("private"));
    }
}
