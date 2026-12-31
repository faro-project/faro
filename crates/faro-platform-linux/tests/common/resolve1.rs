//! A stand-in for systemd-resolved (`org.freedesktop.resolve1`), and for the
//! parts of systemd and systemd-networkd that Faro uses with it, on a private
//! bus ([`super::dbus::Bus`]).
//!
//! It has the servers and links the test gives it, and reads its own servers
//! from the drop-ins in a folder of the test's when it is restarted, as the
//! real one does: in the order of their names, an empty value emptying the
//! list. Like systemd 255's it can't be reloaded, unless [`State::reload`].
//! While it restarts it isn't on the bus. As the real one, it announces its
//! servers and not its domains.
//!
//! The answers are by hand, as in [`super::login1`].

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use futures_util::StreamExt as _;
use zbus::message::{Message, Type};
use zbus::zvariant::{DynamicType, OwnedObjectPath, OwnedValue, Value};

const RESOLVED: &str = "org.freedesktop.resolve1";
const PATH: &str = "/org/freedesktop/resolve1";
const SYSTEMD: &str = "org.freedesktop.systemd1";
const NETWORKD: &str = "org.freedesktop.network1";
const PROPERTIES: &str = "org.freedesktop.DBus.Properties";
const UNIT: &str = "/org/freedesktop/systemd1/unit/systemd_2dresolved_2eservice";

#[derive(Debug, Clone, Default)]
pub struct Link {
    pub index: i32,
    pub servers: Vec<[u8; 4]>,
    /// `~` before the ones that are only for the choice.
    pub domains: Vec<String>,
    pub default_route: bool,
    pub over_tls: &'static str,
    /// systemd-networkd's: resolved refuses to change it.
    pub managed: bool,
}

/// What it does and what was done to it.
#[derive(Default)]
pub struct State {
    pub links: Vec<Link>,
    /// It can read its files without a restart.
    pub reload: bool,
    /// So many restarts end with it dead, as after too many of them.
    pub failing: u32,
    /// The computer shuts down.
    pub stopping: bool,
    /// Every call to systemd, and what was called of the others.
    pub calls: Vec<String>,
    /// The number of its run, and since when it is as it is.
    pub run: u8,
    pub since: u64,
    folder: PathBuf,
    active: &'static str,
    job: bool,
    servers: Vec<Vec<u8>>,
    domains: Vec<String>,
    over_tls: String,
}

impl State {
    fn read(&mut self) {
        self.since += 1;
        self.servers.clear();
        self.domains.clear();
        self.over_tls = "no".into();
        let mut files: Vec<PathBuf> = std::fs::read_dir(&self.folder)
            .map(|d| d.map(|e| e.unwrap().path()).collect())
            .unwrap_or_default();
        files.sort();
        for f in files {
            let text = std::fs::read_to_string(f).unwrap();
            for (key, value) in text.lines().filter_map(|l| l.split_once('=')) {
                match (key, value) {
                    ("DNS", "") => self.servers.clear(),
                    ("DNS", v) => self.servers.extend(v.split(' ').map(|s| {
                        match s.parse().expect("an address") {
                            std::net::IpAddr::V4(a) => a.octets().to_vec(),
                            std::net::IpAddr::V6(a) => a.octets().to_vec(),
                        }
                    })),
                    ("Domains", "") => self.domains.clear(),
                    ("Domains", v) => self.domains.extend(v.split(' ').map(str::to_owned)),
                    ("DNSOverTLS", v) => self.over_tls = v.into(),
                    _ => {}
                }
            }
        }
    }

    fn manager(&self) -> HashMap<&'static str, OwnedValue> {
        type Server = (i32, i32, Vec<u8>, u16, String);
        let family = |ip: &[u8]| if ip.len() == 4 { 2 } else { 10 };
        let server =
            |link: i32, ip: &[u8]| -> Server { (link, family(ip), ip.to_vec(), 53, String::new()) };
        // A server on this computer has the number of its loopback.
        let through = |ip: &[u8]| i32::from(ip[0] == 127 || (ip.len() == 16 && ip[0] == 0));
        let global = self.servers.iter().map(|s| server(through(s), s));
        let mut dns: Vec<Server> = global.collect();
        let domain = |link: i32, d: &String| {
            let name = d.trim_start_matches('~').to_owned();
            (link, name, d.starts_with('~'))
        };
        let mut domains: Vec<_> = self.domains.iter().map(|d| domain(0, d)).collect();
        for l in &self.links {
            dns.extend(l.servers.iter().map(|s| server(l.index, s)));
            domains.extend(l.domains.iter().map(|d| domain(l.index, d)));
        }
        HashMap::from([
            ("DNSEx", owned(dns)),
            ("FallbackDNSEx", owned(vec![server(0, &[9, 9, 9, 9])])),
            ("Domains", owned(domains)),
            ("DNSOverTLS", owned(self.over_tls.clone())),
        ])
    }

    fn unit(&self) -> HashMap<&'static str, OwnedValue> {
        let path = OwnedObjectPath::try_from("/job").unwrap();
        HashMap::from([
            ("ActiveState", owned(self.active)),
            ("CanReload", owned(self.reload)),
            ("InvocationID", owned(vec![self.run])),
            ("StateChangeTimestampMonotonic", owned(self.since)),
            ("Job", owned((u32::from(self.job), path))),
        ])
    }
}

fn owned<'a>(value: impl Into<Value<'a>>) -> OwnedValue {
    value.into().try_to_owned().expect("a value")
}

pub struct FakeResolved {
    me: Arc<Me>,
    task: tokio::task::JoinHandle<()>,
}

struct Me {
    conn: zbus::Connection,
    state: Mutex<State>,
}

impl FakeResolved {
    /// `folder`: its folder of drop-ins.
    pub async fn start(address: &str, folder: PathBuf, links: Vec<Link>) -> FakeResolved {
        let conn = zbus::connection::Builder::address(address)
            .expect("the address")
            .build()
            .await
            .expect("connect to the private bus");
        let mut state = State {
            links,
            folder,
            active: "active",
            ..State::default()
        };
        state.read();
        let mut calls = zbus::MessageStream::from(&conn);
        for name in [RESOLVED, SYSTEMD, NETWORKD] {
            conn.request_name(name).await.expect("the name");
        }
        let me = Arc::new(Me {
            conn,
            state: state.into(),
        });
        let task = {
            let me = me.clone();
            tokio::spawn(async move {
                while let Some(Ok(m)) = calls.next().await {
                    if m.message_type() == Type::MethodCall {
                        // One that is late doesn't hold up the others.
                        tokio::spawn(answer(me.clone(), m));
                    }
                }
            })
        };
        FakeResolved { me, task }
    }

    pub fn state(&self) -> MutexGuard<'_, State> {
        self.me.state.lock().unwrap()
    }

    pub fn calls(&self) -> Vec<String> {
        std::mem::take(&mut self.state().calls)
    }

    /// It stops (`systemctl stop`).
    pub async fn stop(&self) {
        self.state().active = "inactive";
        self.me.conn.release_name(RESOLVED).await.unwrap();
    }

    pub async fn begin(&self) {
        self.me.begin().await;
    }

    /// It goes on running, as after a restart of the bus.
    pub async fn loses_the_bus(&self) {
        self.me.conn.release_name(RESOLVED).await.unwrap();
    }

    /// It says that something changed.
    pub async fn says(&self, property: &str) {
        let nothing = HashMap::<String, OwnedValue>::new();
        let interface = format!("{RESOLVED}.Manager");
        let body = (interface, nothing, vec![property]);
        let conn = &self.me.conn;
        conn.emit_signal(None::<&str>, PATH, PROPERTIES, "PropertiesChanged", &body)
            .await
            .unwrap();
    }
}

impl Drop for FakeResolved {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl Me {
    async fn begin(&self) {
        {
            let mut s = self.state.lock().unwrap();
            s.read();
            s.active = "active";
        }
        let _ = self.conn.request_name(RESOLVED).await;
    }

    async fn restart(&self) {
        let _ = self.conn.release_name(RESOLVED).await;
        tokio::time::sleep(Duration::from_millis(150)).await;
        let dead = {
            let mut s = self.state.lock().unwrap();
            s.run += 1;
            let dead = s.failing > 0;
            s.failing = s.failing.saturating_sub(1);
            dead
        };
        if dead {
            self.state.lock().unwrap().active = "failed";
        } else {
            self.begin().await;
        }
        self.state.lock().unwrap().job = false;
    }

    async fn reply<B: serde::Serialize + DynamicType>(&self, m: &Message, body: &B) {
        // A caller that has left meanwhile is no matter.
        let _ = self.conn.reply(&m.header(), body).await;
    }

    async fn refuse(&self, m: &Message, name: &str) {
        let _ = self
            .conn
            .reply_error(&m.header(), name, &"as the real one")
            .await;
    }
}

async fn answer(me: Arc<Me>, m: Message) {
    let header = m.header();
    let (Some(path), Some(member)) = (header.path(), header.member()) else {
        return;
    };
    let interface = header.interface().map(|i| i.as_str()).unwrap_or_default();
    let (path, member) = (path.as_str().to_owned(), member.as_str().to_owned());
    let said = |what: String| me.state.lock().unwrap().calls.push(what);
    match (interface, member.as_str()) {
        (PROPERTIES, "GetAll") => {
            let link = path.strip_prefix("/link/").map(|l| l.parse::<i32>());
            let all = {
                let s = me.state.lock().unwrap();
                match (path.as_str(), link) {
                    (PATH, _) => Some(s.manager()),
                    (UNIT, _) => Some(s.unit()),
                    (_, Some(l)) => {
                        let loopback = Link::default();
                        let l = if l == Ok(1) {
                            Some(&loopback)
                        } else {
                            s.links.iter().find(|x| Ok(x.index) == l)
                        };
                        l.map(|l| {
                            let servers = l.servers.iter();
                            let servers: Vec<_> = servers
                                .map(|s| (2, s.to_vec(), 53u16, String::new()))
                                .collect();
                            HashMap::from([
                                ("DNSEx", owned(servers)),
                                ("DefaultRoute", owned(l.default_route)),
                                ("DNSOverTLS", owned(l.over_tls)),
                            ])
                        })
                    }
                    _ => {
                        let how = if s.stopping { "stopping" } else { "running" };
                        Some(HashMap::from([("SystemState", owned(how))]))
                    }
                }
            };
            match all {
                Some(all) => me.reply(&m, &(all,)).await,
                None => {
                    me.refuse(&m, "org.freedesktop.DBus.Error.UnknownObject")
                        .await;
                }
            }
        }
        (_, "GetLink") => {
            let link: i32 = m.body().deserialize().unwrap();
            let path = OwnedObjectPath::try_from(format!("/link/{link}")).unwrap();
            me.reply(&m, &(path,)).await;
        }
        ("org.freedesktop.systemd1.Manager", "GetUnit") => {
            me.reply(&m, &(OwnedObjectPath::try_from(UNIT).unwrap(),))
                .await;
        }
        ("org.freedesktop.systemd1.Manager", "ResetFailedUnit") => {
            said(member);
            me.reply(&m, &()).await;
        }
        ("org.freedesktop.systemd1.Manager", _) => {
            me.state.lock().unwrap().job = true;
            said(member.clone());
            me.reply(&m, &(OwnedObjectPath::try_from("/job").unwrap(),))
                .await;
            if member == "ReloadUnit" {
                me.begin().await;
                me.state.lock().unwrap().job = false;
            } else {
                me.restart().await;
            }
        }
        (_, "FlushCaches") => {
            said(member);
            me.reply(&m, &()).await;
        }
        (_, "SetLinkDomains") => {
            let (link, domains): (i32, Vec<(String, bool)>) = m.body().deserialize().unwrap();
            let by_networkd = interface.starts_with(NETWORKD);
            let refused = {
                let mut s = me.state.lock().unwrap();
                let l = s.links.iter_mut().find(|l| l.index == link).unwrap();
                let refused = l.managed && !by_networkd;
                if !refused {
                    let words = domains.iter();
                    l.domains = words
                        .map(|(n, only)| format!("{}{n}", if *only { "~" } else { "" }))
                        .collect();
                }
                refused
            };
            if refused {
                me.refuse(&m, "org.freedesktop.resolve1.LinkBusy").await;
            } else {
                said(format!("{interface} {member}"));
                me.reply(&m, &()).await;
            }
        }
        _ => {
            me.refuse(&m, "org.freedesktop.DBus.Error.UnknownMethod")
                .await
        }
    }
}
