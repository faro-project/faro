//! One read of the browser in front, on the accessibility bus. What the
//! nodes mean is `rules.rs`'s; whose connection is believed, `sandbox.rs`'s.
//!
//! Nothing that a browser answers is logged, not even in an error.

use std::cell::Cell;
use std::collections::HashMap;
use std::time::{Duration, Instant};

use faro_platform::browser_url::reduce_address_text;
use futures_util::future::{join, join3, join_all};
use tokio::sync::watch;
use tokio::time::timeout;
use zbus::export::serde::Serialize;
use zbus::zvariant::{DynamicType, OwnedObjectPath};

use super::browsers::Engine;
use super::rules::{self, front_window, state, Found, LeftText, Node, Read, States, Window};
use super::sandbox::{is_part_of, is_the_browser, Process};
use super::Front;

/// The longest one question may take: this part of the whole budget (250 ms
/// of [`super::BUDGET`]).
const CALL_LIMIT: u32 = 2;
/// The same once something hasn't answered in this read: it is probably the
/// page, and whatever else is asked of it should cost less.
const LIMIT_AFTER_STALL: u32 = 5;
/// Rounds of questions that may go unanswered before the read gives up.
const MAX_STALLS: u32 = 3;

/// Programs on the bus, and windows of the browser's, that are looked at.
const MAX_PROGRAMS: usize = 256;
const MAX_WINDOWS: usize = 32;
/// Nodes of the window that are looked at, and how deep.
const MAX_NODES: usize = 400;
const MAX_DEPTH: usize = 32;
/// Levels below the page's that are searched for the address field, whose
/// text is compared with the page's address ([`LeftText`]). Chromium 158 has
/// it one level below, Firefox 136 on the same.
const LEVELS_PAST_PAGE: usize = 3;

const ACCESSIBLE: &str = "org.a11y.atspi.Accessible";
const DOCUMENT: &str = "org.a11y.atspi.Document";
const TEXT: &str = "org.a11y.atspi.Text";

/// Where a node is: a connection on the bus and an object of its.
#[derive(Clone)]
struct Place {
    bus: String,
    path: String,
}

/// Why there is no answer.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Miss {
    /// Not in time.
    Late,
    /// It isn't there any more, or doesn't know the question.
    Refused,
}

/// Reads browsers on the bus whose address `address` holds.
pub(super) struct Reader {
    address: watch::Receiver<Option<String>>,
    budget: Duration,
    /// The bus joined, and by which address.
    conn: Option<(String, zbus::Connection)>,
    /// The process behind each connection seen there. The bus gives a
    /// connection's own name (`:1.7`) to nobody else later.
    pids: HashMap<String, u32>,
    left: LeftText,
}

impl Reader {
    pub(super) fn new(address: watch::Receiver<Option<String>>, budget: Duration) -> Reader {
        Reader {
            address,
            budget,
            conn: None,
            pids: HashMap::new(),
            left: LeftText::default(),
        }
    }

    /// The bus, joined anew if its address changed or the connection is
    /// gone. `None`: there is none to join.
    async fn bus(&mut self) -> Option<zbus::Connection> {
        let address = self.address.borrow().clone()?;
        if let Some((_, conn)) = self.conn.as_ref().filter(|(a, _)| *a == address) {
            return Some(conn.clone());
        }
        self.leave();
        let conn = timeout(self.budget / CALL_LIMIT, async {
            zbus::connection::Builder::address(address.as_str())?
                .build()
                .await
        })
        .await
        .ok()?
        .ok()?;
        self.conn = Some((address, conn.clone()));
        Some(conn)
    }

    fn leave(&mut self) {
        self.conn = None;
        self.pids.clear();
    }

    /// What the browser in front shows, by `deadline`.
    pub(super) async fn read(&mut self, front: &Front, deadline: Instant) -> Read {
        // A second try for a bus that was replaced since the last read.
        for _ in 0..2 {
            let Some(conn) = self.bus().await else {
                return Read::UNREADABLE;
            };
            let bus = Bus {
                conn: &conn,
                deadline,
                budget: self.budget,
                stalls: Cell::new(0),
            };
            let registry = Place {
                bus: "org.a11y.atspi.Registry".into(),
                path: "/org/a11y/atspi/accessible/root".into(),
            };
            match bus.children(&registry).await {
                Ok(programs) => return self.read_on(&bus, programs, front).await,
                Err(Miss::Late) => {
                    self.leave();
                    return Read::SILENT;
                }
                Err(Miss::Refused) => self.leave(),
            }
        }
        Read::UNREADABLE
    }

    async fn read_on(&mut self, bus: &Bus<'_>, mut programs: Vec<Place>, front: &Front) -> Read {
        programs.truncate(MAX_PROGRAMS);
        let browser = Process::read(front.pid);
        let mut own = Vec::new();
        self.learn_pids(bus, &programs).await;
        for p in programs {
            let Some(pid) = self.pids.get(&p.bus) else {
                continue;
            };
            if *pid == browser.pid || is_the_browser(&Process::read(*pid), &browser) {
                own.push(p);
            }
        }
        let mut places = Vec::new();
        for (p, children) in own
            .iter()
            .zip(join_all(own.iter().map(|p| bus.children(p))).await)
        {
            match children {
                Ok(c) => places.extend(c.into_iter().filter(|c| c.bus == p.bus)),
                Err(Miss::Late) => return Read::SILENT,
                Err(Miss::Refused) => {}
            }
        }
        places.truncate(MAX_WINDOWS);
        let mut windows = Vec::new();
        for w in join_all(places.iter().map(|p| bus.window(p))).await {
            match w {
                Ok(w) => windows.push(w),
                Err(Miss::Late) => return Read::SILENT,
                Err(Miss::Refused) => windows.push(Window::default()),
            }
        }
        if windows.is_empty() {
            return Read::UNREADABLE;
        }
        let window = front_window(&windows, &front.title).and_then(|i| places.into_iter().nth(i));
        let Some(window) = window else {
            return Read {
                readable: None,
                ..Read::UNREADABLE
            };
        };
        if front.browser.engine == Engine::Chromium {
            // Chromium shows nothing of what is in its window until somebody
            // asks for a node's attributes, and has it all at once then
            // (module docs).
            let _ = bus.attributes(&window).await;
        }
        let mut found = self.walk(bus, window, front.browser.engine, &browser).await;
        found.sort_out_gap(front.browser.engine);
        self.left.sort_out(browser.pid, &mut found);
        found.into()
    }

    async fn learn_pids(&mut self, bus: &Bus<'_>, programs: &[Place]) {
        self.pids
            .retain(|name, _| programs.iter().any(|p| p.bus == *name));
        let new: Vec<_> = programs
            .iter()
            .filter(|p| !self.pids.contains_key(&p.bus))
            .collect();
        for (p, pid) in new
            .iter()
            .zip(join_all(new.iter().map(|p| bus.pid(&p.bus))).await)
        {
            if let Ok(pid) = pid {
                self.pids.insert(p.bus.clone(), pid);
            }
        }
    }

    /// Breadth first through `window`, one level at a time, to the first web
    /// page, and a little further to an address field that wasn't seen by
    /// then: what stands there is only known to be no page's address by
    /// seeing it beside one. Everything on a level is asked at once, so a level costs one
    /// answer's time, whatever is on it.
    async fn walk(&self, bus: &Bus<'_>, window: Place, engine: Engine, browser: &Process) -> Found {
        let mut found = Found::default();
        let mut level = vec![window];
        let mut looked_at = 0;
        let mut saw_field = engine == Engine::WebKitGtk; // hands out no text
        let mut past_page = 0;
        // Connections of the browser's other processes, once checked.
        let mut parts = HashMap::from([(level[0].bus.clone(), true)]);
        for _ in 0..MAX_DEPTH {
            level.truncate(MAX_NODES - looked_at);
            if level.is_empty() || bus.gave_up() {
                break;
            }
            looked_at += level.len();
            let nodes = bus
                .level(level.iter().map(|p| bus.node(p)), &mut found)
                .await;
            let (mut pages, mut fields, mut inside) = (Vec::new(), Vec::new(), Vec::new());
            for (place, node) in level.iter().zip(nodes) {
                match node {
                    Some((Node::Page, _)) => pages.push(place),
                    Some((Node::Field { enter }, s)) => fields.push((place, enter, s)),
                    Some((Node::Inside, _)) => inside.push(place),
                    Some((Node::Skip, _)) | None => {}
                }
            }
            found.shows_page |= !pages.is_empty();
            for url in bus
                .level(pages.iter().map(|p| bus.url(p)), &mut found)
                .await
            {
                let Some(url) = url else { continue };
                found.readable |= rules::is_browsers_own(&url);
                let web = rules::web_address(&url);
                found.other_page |= web.is_none() && !url.is_empty();
                found.page = found.page.take().or(web);
            }
            if found.page.is_some() {
                if saw_field || found.stalled || past_page == LEVELS_PAST_PAGE {
                    break;
                }
                past_page += 1;
            }
            let looks = fields
                .iter()
                .map(|(p, _, states)| bus.field(p, engine, *states));
            let seen = bus.level(looks, &mut found).await;
            for ((place, enter, _), field) in fields.into_iter().zip(seen) {
                match field {
                    Some(Field::Address(text)) => {
                        saw_field = true;
                        found.readable = true;
                        found.address = found.address.take().or(text);
                    }
                    Some(Field::Maybe(text)) => {
                        saw_field |= text.is_some();
                        found.readable |= text.is_some();
                        found.address = found.address.take().or(text);
                    }
                    _ if enter => inside.push(place),
                    _ => {}
                }
            }
            if found.page.is_some() && saw_field {
                break;
            }
            // Also when the address field was seen and something else didn't
            // answer: only the page can say that the text there is not its
            // address.
            let children = bus
                .level(inside.iter().map(|p| bus.children(p)), &mut found)
                .await;
            let mut next = Vec::new();
            for child in children.into_iter().flatten().flatten() {
                let ours = match parts.get(&child.bus) {
                    Some(ours) => *ours,
                    None => {
                        let ours = match bus.pid(&child.bus).await {
                            Ok(pid) => is_part_of(&Process::read(pid), browser),
                            Err(_) => false,
                        };
                        parts.insert(child.bus.clone(), ours);
                        ours
                    }
                };
                if ours {
                    next.push(child);
                }
            }
            level = next;
        }
        found
    }
}

/// What a text field turned out to be. The texts are reduced addresses.
enum Field {
    /// The address field; no text while it is being typed in, or when that
    /// is no address.
    Address(Option<String>),
    /// A field that doesn't say what it is, in a browser whose address field
    /// needn't.
    Maybe(Option<String>),
    Other,
}

/// The bus for the time of one read.
struct Bus<'a> {
    conn: &'a zbus::Connection,
    deadline: Instant,
    budget: Duration,
    stalls: Cell<u32>,
}

impl Bus<'_> {
    fn left(&self) -> Duration {
        self.deadline.saturating_duration_since(Instant::now())
    }

    fn gave_up(&self) -> bool {
        self.stalls.get() >= MAX_STALLS || self.left().is_zero()
    }

    /// The answers to `questions`, asked at once. One that didn't come in
    /// time makes this a stalled read.
    async fn level<T>(
        &self,
        questions: impl Iterator<Item = impl std::future::Future<Output = Result<T, Miss>>>,
        found: &mut Found,
    ) -> Vec<Option<T>> {
        let answers = join_all(questions).await;
        if answers.iter().any(|a| matches!(a, Err(Miss::Late))) {
            self.stalls.set(self.stalls.get() + 1);
            found.stalled = true;
        }
        answers.into_iter().map(Result::ok).collect()
    }

    async fn ask<B>(
        &self,
        to: &Place,
        interface: &str,
        method: &str,
        body: &B,
    ) -> Result<zbus::Message, Miss>
    where
        B: Serialize + DynamicType,
    {
        let limit = self.budget
            / if self.stalls.get() == 0 {
                CALL_LIMIT
            } else {
                LIMIT_AFTER_STALL
            };
        let call = self.conn.call_method(
            Some(to.bus.as_str()),
            to.path.as_str(),
            Some(interface),
            method,
            body,
        );
        match timeout(limit.min(self.left()), call).await {
            Ok(Ok(answer)) => Ok(answer),
            Ok(Err(_)) => Err(Miss::Refused),
            Err(_) => Err(Miss::Late),
        }
    }

    /// The process behind a connection, by the bus's word.
    async fn pid(&self, name: &str) -> Result<u32, Miss> {
        let bus = Place {
            bus: "org.freedesktop.DBus".into(),
            path: "/org/freedesktop/DBus".into(),
        };
        let method = "GetConnectionUnixProcessID";
        let answer = self.ask(&bus, &bus.bus, method, &(name,)).await?;
        answer.body().deserialize().map_err(|_| Miss::Refused)
    }

    async fn children(&self, of: &Place) -> Result<Vec<Place>, Miss> {
        let answer = self.ask(of, ACCESSIBLE, "GetChildren", &()).await?;
        let list: Vec<(String, OwnedObjectPath)> =
            answer.body().deserialize().map_err(|_| Miss::Refused)?;
        Ok(list
            .into_iter()
            .map(|(bus, path)| Place {
                bus: if bus.is_empty() { of.bus.clone() } else { bus },
                path: path.to_string(),
            })
            .filter(|p| !p.path.ends_with("/null"))
            .collect())
    }

    async fn role(&self, of: &Place) -> Result<u32, Miss> {
        let answer = self.ask(of, ACCESSIBLE, "GetRole", &()).await?;
        answer.body().deserialize().map_err(|_| Miss::Refused)
    }

    async fn states(&self, of: &Place) -> Result<States, Miss> {
        let answer = self.ask(of, ACCESSIBLE, "GetState", &()).await?;
        let halves: Vec<u32> = answer.body().deserialize().map_err(|_| Miss::Refused)?;
        Ok(States::from_halves(&halves))
    }

    async fn attributes(&self, of: &Place) -> Result<HashMap<String, String>, Miss> {
        let answer = self.ask(of, ACCESSIBLE, "GetAttributes", &()).await?;
        answer.body().deserialize().map_err(|_| Miss::Refused)
    }

    async fn window(&self, of: &Place) -> Result<Window, Miss> {
        let title = async {
            let get = &(ACCESSIBLE, "Name");
            let answer = self
                .ask(of, "org.freedesktop.DBus.Properties", "Get", get)
                .await?;
            let value: zbus::zvariant::OwnedValue =
                answer.body().deserialize().map_err(|_| Miss::Refused)?;
            String::try_from(value).map_err(|_| Miss::Refused)
        };
        let (role, states, title) = join3(self.role(of), self.states(of), title).await;
        Ok(Window {
            role: role?,
            states: states?,
            title: match title {
                Err(Miss::Late) => return Err(Miss::Late),
                t => t.unwrap_or_default(),
            },
        })
    }

    async fn node(&self, of: &Place) -> Result<(Node, States), Miss> {
        let (role, states) = join(self.role(of), self.states(of)).await;
        let states = states?;
        Ok((rules::classify(role?, states), states))
    }

    /// A page's own address, as the browser gives it; empty when it doesn't.
    /// Chromium and WebKitGTK call it `URI`, Firefox `DocURL`; each answers
    /// the other name with an empty text.
    async fn url(&self, page: &Place) -> Result<String, Miss> {
        let get = |name: &'static str| async move {
            let answer = self
                .ask(page, DOCUMENT, "GetAttributeValue", &(name,))
                .await?;
            answer
                .body()
                .deserialize::<String>()
                .map_err(|_| Miss::Refused)
        };
        match join(get("URI"), get("DocURL")).await {
            (Ok(url), _) | (_, Ok(url)) if !url.is_empty() => Ok(url),
            (Err(Miss::Late), _) | (_, Err(Miss::Late)) => Err(Miss::Late),
            (_, Ok(url)) => Ok(url),
            _ => Ok(String::new()),
        }
    }

    /// What the text field `of` is. Its text is read only if it can be the
    /// address field, and not while it has the focus: it then holds what the
    /// member is typing, not the page they are on.
    async fn field(&self, of: &Place, engine: Engine, states: States) -> Result<Field, Miss> {
        let attributes = self.attributes(of).await?;
        let (id, class) = (attributes.get("id"), attributes.get("class"));
        let class = class.map(String::as_str);
        if !rules::is_address_field(engine, id.map(String::as_str), class) {
            return Ok(Field::Other);
        }
        let is_sure = engine == Engine::Firefox || class.is_some();
        let text = if states.has(state::FOCUSED) {
            None
        } else {
            let answer = self.ask(of, TEXT, "GetText", &(0i32, -1i32)).await?;
            let text: String = answer.body().deserialize().map_err(|_| Miss::Refused)?;
            reduce_address_text(&text)
        };
        Ok(if is_sure {
            Field::Address(text)
        } else {
            Field::Maybe(text)
        })
    }
}
