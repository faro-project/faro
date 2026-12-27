//! A stand-in for a session's accessibility: the service with the switch
//! (`org.a11y.Bus`) on a private session bus, and a second private bus where
//! a browser made of [`Node`]s answers, as the registry and the browser do.
//!
//! The browser is the test process itself, so that is the process that must
//! own the window in front. Every question it was asked is noted, by node,
//! so that a test can see that a page wasn't entered.

use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use faro_platform_linux::atspi::{Addresses, Browser, Front, Launcher, Options};
use faro_platform_linux::session::SessionFacts;
use zbus::zvariant::OwnedObjectPath;

use super::dbus::{wait_until, Bus};

/// The states of a node that shows, and of one that doesn't.
pub const SHOWING: u64 = 1 << 25 | 1 << 30;
pub const HIDDEN: u64 = 1 << 30;
pub const ACTIVE: u64 = 1 << 1;
pub const FOCUSED: u64 = 1 << 12;

pub const FRAME: u32 = 23;
pub const PANEL: u32 = 39;
pub const COMBO_BOX: u32 = 11;
pub const ENTRY: u32 = 79;
pub const DOCUMENT_WEB: u32 = 95;

#[derive(Clone, Default)]
pub struct Node {
    pub role: u32,
    pub states: u64,
    pub name: String,
    pub text: String,
    pub attributes: HashMap<String, String>,
    /// A page's address, and the name it goes by.
    pub url: Option<(&'static str, String)>,
    pub children: Vec<Node>,
    /// How long each answer takes.
    pub slow: Duration,
    /// Its children are null references until somebody asks the window for
    /// its attributes, as Chromium does.
    pub lazy: bool,
}

impl Node {
    pub fn new(role: u32, children: Vec<Node>) -> Node {
        Node {
            role,
            states: SHOWING,
            children,
            ..Node::default()
        }
    }

    /// A page that calls its address `key`, with a text field in it that
    /// shows another address.
    pub fn page(key: &'static str, url: &str) -> Node {
        Node {
            url: Some((key, url.to_owned())),
            name: "a page".into(),
            ..Node::new(
                DOCUMENT_WEB,
                vec![
                    Node::firefox_field("inside.example"),
                    Node::chromium_field("inside.example"),
                ],
            )
        }
    }

    pub fn firefox_field(text: &str) -> Node {
        Node::field(text, "id", "urlbar-input")
    }

    pub fn chromium_field(text: &str) -> Node {
        Node::field(text, "class", "OmniboxViewViews")
    }

    fn field(text: &str, key: &str, value: &str) -> Node {
        Node {
            text: text.to_owned(),
            attributes: [(key.to_owned(), value.to_owned())].into(),
            ..Node::new(ENTRY, Vec::new())
        }
    }

    pub fn window(title: &str, children: Vec<Node>) -> Node {
        Node {
            states: SHOWING | ACTIVE,
            name: title.to_owned(),
            ..Node::new(FRAME, children)
        }
    }

    pub fn states(mut self, states: u64) -> Node {
        self.states = states;
        self
    }

    pub fn slow(mut self, by: Duration) -> Node {
        self.slow = by;
        self
    }

    pub fn lazy(mut self) -> Node {
        self.lazy = true;
        self
    }
}

/// What the browser is made of now, and what it was asked.
#[derive(Default)]
pub struct Tree {
    nodes: BTreeMap<String, Node>,
    /// The browser isn't on the bus.
    pub away: bool,
    built: bool,
    pub asked: Vec<(String, String)>,
}

type Shared = Arc<Mutex<Tree>>;

const ROOT: &str = "/org/a11y/atspi/accessible/root";

/// Any node: one object for each path, which looks it up when asked.
struct Served {
    path: String,
    tree: Shared,
}

impl Served {
    async fn node(&self, question: &str) -> zbus::fdo::Result<Node> {
        let node = {
            let mut t = self.tree.lock().unwrap();
            t.asked.push((self.path.clone(), question.to_owned()));
            t.nodes.get(&self.path).cloned()
        };
        let node = node.ok_or_else(|| zbus::fdo::Error::UnknownObject(self.path.clone()))?;
        tokio::time::sleep(node.slow).await;
        Ok(node)
    }
}

struct Accessible(Served);

#[zbus::interface(name = "org.a11y.atspi.Accessible")]
impl Accessible {
    async fn get_role(&self) -> zbus::fdo::Result<u32> {
        Ok(self.0.node("GetRole").await?.role)
    }

    async fn get_state(&self) -> zbus::fdo::Result<Vec<u32>> {
        let s = self.0.node("GetState").await?.states;
        Ok(vec![s as u32, (s >> 32) as u32])
    }

    async fn get_attributes(&self) -> zbus::fdo::Result<HashMap<String, String>> {
        let node = self.0.node("GetAttributes").await?;
        self.0.tree.lock().unwrap().built = true;
        Ok(node.attributes)
    }

    async fn get_children(
        &self,
        #[zbus(connection)] conn: &zbus::Connection,
    ) -> zbus::fdo::Result<Vec<(String, OwnedObjectPath)>> {
        let node = self.0.node("GetChildren").await?;
        let me = conn.unique_name().unwrap().to_string();
        let path = |p: String| OwnedObjectPath::try_from(p).unwrap();
        if node.lazy && !self.0.tree.lock().unwrap().built {
            return Ok(vec![(me, path("/org/a11y/atspi/null".into()))]);
        }
        Ok((0..node.children.len())
            .map(|i| (me.clone(), path(format!("{}_{i}", self.0.path))))
            .collect())
    }

    #[zbus(property)]
    async fn name(&self) -> zbus::fdo::Result<String> {
        Ok(self.0.node("Name").await?.name)
    }
}

struct Document(Served);

#[zbus::interface(name = "org.a11y.atspi.Document")]
impl Document {
    async fn get_attribute_value(&self, name: String) -> zbus::fdo::Result<String> {
        let url = self.0.node("GetAttributeValue").await?.url;
        Ok(url
            .filter(|(n, _)| *n == name)
            .map(|(_, u)| u)
            .unwrap_or_default())
    }
}

struct Text(Served);

#[zbus::interface(name = "org.a11y.atspi.Text")]
impl Text {
    async fn get_text(&self, _start: i32, _end: i32) -> zbus::fdo::Result<String> {
        Ok(self.0.node("GetText").await?.text)
    }
}

/// The registry's list of programs.
struct Registry {
    browser: String,
    tree: Shared,
}

#[zbus::interface(name = "org.a11y.atspi.Accessible")]
impl Registry {
    async fn get_children(&self) -> Vec<(String, OwnedObjectPath)> {
        if self.tree.lock().unwrap().away {
            return Vec::new();
        }
        vec![(self.browser.clone(), ROOT.try_into().unwrap())]
    }
}

/// `org.a11y.Bus`.
#[derive(Default)]
pub struct Switch {
    pub on: bool,
    /// How often it was set.
    pub sets: u32,
    pub address: String,
}

struct Status(Arc<Mutex<Switch>>);

#[zbus::interface(name = "org.a11y.Status")]
impl Status {
    #[zbus(property)]
    async fn is_enabled(&self) -> bool {
        self.0.lock().unwrap().on
    }

    #[zbus(property)]
    async fn set_is_enabled(&mut self, on: bool) {
        let mut s = self.0.lock().unwrap();
        s.on = on;
        s.sets += 1;
    }
}

struct BusName(Arc<Mutex<Switch>>);

#[zbus::interface(name = "org.a11y.Bus")]
impl BusName {
    async fn get_address(&self) -> String {
        self.0.lock().unwrap().address.clone()
    }
}

/// The session: both buses, what is on them, and the reader under test.
pub struct Desk {
    rt: tokio::runtime::Runtime,
    pub session: Bus,
    pub bus: Bus,
    pub switch: Arc<Mutex<Switch>>,
    pub tree: Shared,
    launcher: Option<zbus::Connection>,
    browser: Vec<zbus::Connection>,
    pub addresses: Addresses,
}

impl Desk {
    /// `None` without `dbus-daemon`. The reader isn't started.
    pub fn start() -> Option<Desk> {
        let (session, bus) = (Bus::start()?, Bus::start()?);
        let mut desk = Desk {
            rt: tokio::runtime::Builder::new_multi_thread()
                .worker_threads(2)
                .enable_all()
                .build()
                .unwrap(),
            session,
            bus,
            switch: Arc::default(),
            tree: Arc::default(),
            launcher: None,
            browser: Vec::new(),
            addresses: Addresses::default(),
        };
        desk.serve_browser();
        desk.start_launcher();
        Some(desk)
    }

    /// The reader, with the switch looked at every fiftieth of a second.
    pub fn read_from(&self, facts: SessionFacts) {
        self.addresses.start(Options {
            bus_address: Some(self.session.lasting_address()),
            launcher: Launcher::Which(|_| true),
            check_every: Duration::from_millis(20),
            ..Options::new(facts)
        });
    }

    /// Started, and accessibility is on.
    pub fn started() -> Option<Desk> {
        let desk = Desk::start()?;
        desk.read_from(SessionFacts::default());
        wait_until("accessibility is on", || {
            desk.addresses.switched_on() == Some(true)
        });
        Some(desk)
    }

    /// The service with the switch joins the session, as it was left.
    pub fn start_launcher(&mut self) {
        self.switch.lock().unwrap().address = self.bus.address.clone();
        let switch = self.switch.clone();
        let address = self.session.address.clone();
        self.launcher = Some(self.rt.block_on(async move {
            let path = "/org/a11y/bus";
            zbus::connection::Builder::address(address.as_str())
                .unwrap()
                .serve_at(path, Status(switch.clone()))
                .unwrap()
                .serve_at(path, BusName(switch))
                .unwrap()
                .name("org.a11y.Bus")
                .unwrap()
                .build()
                .await
                .expect("the launcher")
        }));
    }

    pub fn stop_launcher(&mut self) {
        if let Some(l) = self.launcher.take() {
            self.rt.block_on(l.close()).expect("closing");
        }
    }

    /// The browser and the registry join the accessibility bus.
    pub fn serve_browser(&mut self) {
        let (address, tree) = (self.bus.address.clone(), self.tree.clone());
        self.browser = self.rt.block_on(async move {
            let connect = async || {
                zbus::connection::Builder::address(address.as_str())
                    .unwrap()
                    .build()
                    .await
                    .expect("the accessibility bus")
            };
            let (browser, registry) = (connect().await, connect().await);
            let list = Registry {
                browser: browser.unique_name().unwrap().to_string(),
                tree,
            };
            registry.object_server().at(ROOT, list).await.unwrap();
            registry
                .request_name("org.a11y.atspi.Registry")
                .await
                .unwrap();
            vec![browser, registry]
        });
        let paths: Vec<_> = self.tree.lock().unwrap().nodes.keys().cloned().collect();
        self.serve(paths);
    }

    /// The accessibility bus is replaced, and with it who was on it.
    pub fn restart_bus(&mut self) {
        self.bus.stop();
        self.bus.start_again();
        self.serve_browser();
        self.switch.lock().unwrap().address = self.bus.address.clone();
    }

    fn serve(&self, paths: Vec<String>) {
        let (browser, tree) = (self.browser[0].clone(), self.tree.clone());
        self.rt.block_on(async move {
            for path in paths {
                let served = || Served {
                    path: path.clone(),
                    tree: tree.clone(),
                };
                let on = browser.object_server();
                let p = path.as_str();
                on.at(p, Accessible(served())).await.unwrap();
                on.at(p, Document(served())).await.unwrap();
                on.at(p, Text(served())).await.unwrap();
            }
        });
    }

    /// The browser's windows are these from now on.
    pub fn show(&self, windows: Vec<Node>) {
        fn add(nodes: &mut BTreeMap<String, Node>, path: String, node: Node) {
            for (i, child) in node.children.iter().enumerate() {
                add(nodes, format!("{path}_{i}"), child.clone());
            }
            nodes.insert(path, node);
        }
        let mut nodes = BTreeMap::new();
        add(&mut nodes, ROOT.into(), Node::new(75, windows));
        let paths = nodes.keys().cloned().collect();
        {
            let mut t = self.tree.lock().unwrap();
            t.nodes = nodes;
            t.built = false;
            t.asked.clear();
        }
        self.serve(paths);
    }

    /// The questions asked since the last [`Self::show`], by the role of the
    /// node.
    pub fn asked_of(&self, role: u32) -> Vec<String> {
        let t = self.tree.lock().unwrap();
        t.asked
            .iter()
            .filter(|(p, _)| t.nodes.get(p).is_some_and(|n| n.role == role))
            .map(|(_, q)| q.clone())
            .collect()
    }
}

/// The browser `program`, in front with a window of process `pid`.
pub fn front(program: &str, pid: u32) -> Front {
    let browser = Browser::of(Some(program), &[]).expect("a browser");
    Front {
        pid,
        browser,
        title: "A title".into(),
        name: browser.name.into(),
    }
}
