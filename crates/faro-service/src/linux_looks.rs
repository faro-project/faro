//! What the Linux service looks at once a minute, and what it says of it
//! (LINUX.md §8.1): Faro's own files and unit
//! ([`faro_platform_linux::integrity`]), the programs each member's session
//! is seen through ([`faro_platform_linux::session_programs`]), and whether
//! the computer is a virtual machine, behind a VPN or used from elsewhere
//! ([`faro_platform_linux::tamper`]).
//!
//! [`look`] takes one look; `cli.rs` runs it beside its loop, which it must
//! not hold up. [`Reports`] decides what is reported:
//!
//! * **What is wrong is reported once,** when a second look a few seconds
//!   later ([`AGAIN_AFTER`]) finds it too: a package being updated or a
//!   desktop that is closing down can look wrong for a moment.
//! * **It is armed again when it is over,** so the same thing next week is
//!   reported again. A look that couldn't see it is not its end.
//! * **Nothing is lost while the service isn't ready:** it is offered until
//!   the core takes it, as is what happened once ([`Reports::once`]).

use crate::linux;
use faro_platform_linux::desktop::SessionKind;
use faro_platform_linux::session_programs::{self, Role};
use faro_platform_linux::tamper::{self, By, Edge, Observation, Remote};
use faro_platform_linux::{integrity, launch};
use faro_proto::body::TamperSignal;
use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;

/// How often everything is looked at.
pub const EVERY: Duration = Duration::from_secs(60);
/// How long until the second look at something that was wrong.
pub const AGAIN_AFTER: Duration = Duration::from_secs(5);
/// How many looks have to find it.
const LOOKS: u32 = 2;

/// What a look is at.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub enum Subject {
    /// Faro's files and unit.
    Files,
    /// The session programs of an account, by its uid.
    Account(u32),
}

/// What one look at one [`Subject`] found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Found {
    pub subject: Subject,
    /// The name to report it for (§3.6).
    pub account: Option<String>,
    /// The `integrity_failure` components.
    pub components: BTreeSet<String>,
    /// Everything could be seen: what isn't in `components` is in order.
    pub complete: bool,
}

/// Everything one look found.
#[derive(Debug)]
pub struct Looked {
    pub found: Vec<Found>,
    /// Only in the minute's look, not in the second one.
    pub context: Option<Observation>,
}

/// One thing that is wrong and stays so.
#[derive(Debug)]
struct Standing {
    account: Option<String>,
    looks: u32,
    taken: bool,
}

/// What is to be reported, and what has been.
#[derive(Debug, Default)]
pub struct Reports {
    once: Vec<(TamperSignal, Option<String>)>,
    standing: BTreeMap<(Subject, String), Standing>,
    context: tamper::Seen,
}

fn integrity_failure(component: &str) -> TamperSignal {
    TamperSignal::IntegrityFailure {
        component: component.to_owned(),
    }
}

impl Reports {
    /// Something that happened, whatever is found later. The account is
    /// `None` where there is none to name.
    pub fn once(&mut self, signal: TamperSignal, account: Option<String>) {
        let it = (signal, account);
        if !self.once.contains(&it) {
            self.once.push(it);
        }
    }

    /// Take in what a look found. `name`: an account's name.
    pub fn looked(&mut self, looked: Looked, name: impl Fn(u32) -> String) {
        let subjects: BTreeSet<Subject> = looked.found.iter().map(|f| f.subject.clone()).collect();
        // The account has no session any more.
        self.standing
            .retain(|(s, _), _| *s == Subject::Files || subjects.contains(s));
        for found in looked.found {
            if found.complete {
                let over = |(s, c): &(Subject, String)| {
                    *s == found.subject && !found.components.contains(c)
                };
                let over: Vec<_> = self.standing.keys().filter(|k| over(k)).cloned().collect();
                for key in over {
                    let was = self.standing.remove(&key);
                    // It was there, and nobody has heard of it.
                    if let Some(s) = was.filter(|s| s.looks >= LOOKS && !s.taken) {
                        self.once(integrity_failure(&key.1), s.account);
                    }
                }
            }
            for component in found.components {
                let key = (found.subject.clone(), component);
                let standing = self.standing.entry(key).or_insert_with(|| Standing {
                    account: found.account.clone(),
                    looks: 0,
                    taken: false,
                });
                standing.looks = standing.looks.saturating_add(1);
            }
        }
        for edge in looked
            .context
            .map_or_else(Vec::new, |c| self.context.edges(c))
        {
            match edge {
                Edge::VirtualMachine => self.once(TamperSignal::VirtualMachine, None),
                Edge::Vpn => self.once(TamperSignal::VpnActive, None),
                Edge::Remote(Remote { uid, by }) => {
                    let by = match by {
                        By::Session(_) => "a session over the network",
                        By::Server(program) => program,
                    };
                    tracing::info!(%by, "the desktop is used or shown over the network");
                    self.once(TamperSignal::RemoteDesktop, uid.map(&name));
                }
            }
        }
    }

    /// Whether something is waiting for a second look.
    pub fn look_again(&self) -> bool {
        self.standing.values().any(|s| s.looks < LOOKS)
    }

    /// Hand what is due to `take`, which says whether it took it.
    pub fn offer(&mut self, take: impl Fn(TamperSignal, Option<String>) -> bool) {
        self.once.retain(|(s, a)| !take(s.clone(), a.clone()));
        for ((subject, component), s) in &mut self.standing {
            if s.looks >= LOOKS && !s.taken {
                s.taken = take(integrity_failure(component), s.account.clone());
                if s.taken {
                    tracing::error!(?subject, problem = %component, "Faro's files, its settings or what it sees the screen through were changed");
                }
            }
        }
    }
}

/// Take a look. `context`: also at the things [`Observation`] is about.
/// `packaged`: a package installed this service.
pub async fn look(context: bool, packaged: bool) -> Looked {
    let unit = integrity::loaded_unit().await;
    if let Err(e) = &unit {
        tracing::debug!(error = %e, "systemd doesn't say which files Faro's unit has");
    }
    let unit = unit.ok();
    // Without systemd's answer a file only it knows of isn't seen.
    let complete = unit.is_some();
    let files = tokio::task::spawn_blocking(move || {
        integrity::installed_files_tamper(packaged, unit.as_ref())
    })
    .await;
    let mut found: Vec<Found> = files
        .into_iter()
        .map(|files| Found {
            subject: Subject::Files,
            account: None,
            components: files.into_iter().collect(),
            complete,
        })
        .collect();
    let agents = linux::launched();
    let kinds = agents.values().map(|a| (a.uid, a.kind.as_ref()));
    for (uid, roles) in roles(kinds) {
        let look = session_programs::look(uid, &roles).await;
        found.push(Found {
            subject: Subject::Account(uid),
            account: Some(account_name(uid)),
            components: look.found.into_iter().map(|f| f.component()).collect(),
            complete: look.complete,
        });
    }
    let context = if context {
        let sessions = linux::logind().and_then(|w| w.sessions());
        Some(tamper::observe(sessions.as_deref()).await)
    } else {
        None
    };
    Looked { found, context }
}

/// What to look at in each account: its sessions have one bus and one
/// PipeWire together.
fn roles<'a>(
    agents: impl Iterator<Item = (u32, Option<&'a SessionKind>)>,
) -> BTreeMap<u32, Vec<Role>> {
    let mut out: BTreeMap<u32, BTreeSet<Role>> = BTreeMap::new();
    for (uid, kind) in agents {
        let roles = kind.map_or(&[Role::Bus][..], Role::of);
        out.entry(uid).or_default().extend(roles);
    }
    out.into_iter()
        .map(|(uid, roles)| (uid, roles.into_iter().collect()))
        .collect()
}

/// The account's name, as events carry it.
pub fn account_name(uid: u32) -> String {
    launch::user_info(uid).map_or_else(|_| format!("uid:{uid}"), |u| u.name)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;

    type Taken = Vec<(String, Option<String>)>;

    fn found(subject: Subject, components: &[&str], complete: bool) -> Found {
        let account = match &subject {
            Subject::Files => None,
            Subject::Account(uid) => Some(format!("u{uid}")),
        };
        Found {
            subject,
            account,
            components: components.iter().map(|c| (*c).to_owned()).collect(),
            complete,
        }
    }

    impl Reports {
        /// After a look that found this: what the core took.
        fn after(&mut self, found: Vec<Found>) -> Taken {
            self.looked(
                Looked {
                    found,
                    context: None,
                },
                |uid| format!("u{uid}"),
            );
            self.taken()
        }

        fn taken(&mut self) -> Taken {
            let taken = RefCell::new(Vec::new());
            self.offer(|s, a| {
                let what = match s {
                    TamperSignal::IntegrityFailure { component } => component,
                    other => format!("{other:?}"),
                };
                taken.borrow_mut().push((what, a));
                true
            });
            taken.into_inner()
        }
    }

    fn files(components: &[&str]) -> Vec<Found> {
        vec![found(Subject::Files, components, true)]
    }

    const NONE: Taken = Vec::new();

    #[test]
    fn what_stays_wrong_is_reported_once() {
        let mut r = Reports::default();
        assert_eq!(r.after(files(&["a"])), NONE);
        assert!(r.look_again());
        assert_eq!(r.after(files(&["a"])), [("a".to_owned(), None)]);
        assert!(!r.look_again());
        assert_eq!(r.after(files(&["a"])), NONE);
        // Another one beside it.
        assert_eq!(r.after(files(&["a", "b"])), NONE);
        assert_eq!(r.after(files(&["a", "b"])), [("b".to_owned(), None)]);
        // Over, and back.
        assert_eq!(r.after(files(&["b"])), NONE);
        assert_eq!(r.after(files(&["a", "b"])), NONE);
        assert_eq!(r.after(files(&["a", "b"])), [("a".to_owned(), None)]);
    }

    #[test]
    fn what_is_wrong_for_a_moment_is_not_reported() {
        let mut r = Reports::default();
        for _ in 0..3 {
            assert_eq!(r.after(files(&["a"])), NONE);
            assert_eq!(r.after(files(&[])), NONE);
            assert!(!r.look_again());
        }
    }

    #[test]
    fn what_could_not_be_seen_is_not_over() {
        let mut r = Reports::default();
        let account = |c: &[&str], complete| vec![found(Subject::Account(1000), c, complete)];
        let reported = [("a".to_owned(), Some("u1000".to_owned()))];
        assert_eq!(r.after(account(&["a"], true)), NONE);
        assert_eq!(r.after(account(&[], false)), NONE);
        assert_eq!(r.after(account(&["a"], true)), reported);
        assert_eq!(r.after(account(&[], false)), NONE);
        assert_eq!(r.after(account(&["a"], true)), NONE);
        // Logged out: the next session starts anew.
        assert_eq!(r.after(files(&[])), NONE);
        assert_eq!(r.after(account(&["a"], true)), NONE);
        assert_eq!(r.after(account(&["a"], true)), reported);
    }

    #[test]
    fn each_account_by_itself() {
        let mut r = Reports::default();
        let both = || {
            [1000, 1001]
                .map(|u| found(Subject::Account(u), &["a"], true))
                .to_vec()
        };
        assert_eq!(r.after(both()), NONE);
        let want = ["u1000", "u1001"].map(|u| ("a".to_owned(), Some(u.to_owned())));
        assert_eq!(r.after(both()), want);
    }

    #[test]
    fn offered_until_it_is_taken() {
        let mut r = Reports::default();
        r.once(TamperSignal::VpnActive, None);
        r.once(TamperSignal::VpnActive, None);
        for _ in 0..2 {
            let looked = Looked {
                found: files(&["a"]),
                context: None,
            };
            r.looked(looked, |_| String::new());
            r.offer(|_, _| false);
        }
        let want = [("VpnActive".to_owned(), None), ("a".to_owned(), None)];
        // Also when it is over by then.
        assert_eq!(r.after(files(&[])), want);
        assert_eq!(r.taken(), NONE);
    }

    #[test]
    fn context_is_reported_when_it_starts() {
        let mut r = Reports::default();
        let remote = |uid| Remote {
            uid,
            by: By::Server("wayvnc"),
        };
        let see = |r: &mut Reports, now: &Observation| {
            let looked = Looked {
                found: Vec::new(),
                context: Some(now.clone()),
            };
            r.looked(looked, |uid| format!("u{uid}"));
            r.taken()
        };
        let now = Observation {
            virtual_machine: true,
            vpn: Some(true),
            remote: Some([remote(None), remote(Some(1000))].into()),
        };
        let want = [
            ("VirtualMachine", None),
            ("VpnActive", None),
            ("RemoteDesktop", None),
            ("RemoteDesktop", Some("u1000")),
        ]
        .map(|(s, a)| (s.to_owned(), a.map(str::to_owned)));
        assert_eq!(see(&mut r, &now), want);
        assert_eq!(see(&mut r, &now), NONE);
        let over = Observation {
            remote: Some(BTreeSet::new()),
            vpn: Some(false),
            virtual_machine: false,
        };
        assert_eq!(see(&mut r, &over), NONE);
        assert_eq!(see(&mut r, &now).len(), 4);
    }

    #[test]
    fn an_account_s_sessions_are_looked_at_together() {
        let kind = |t, d| SessionKind::from_vars(Some(t), Some(d)).unwrap();
        let (gnome, x11) = (kind("wayland", "GNOME"), kind("x11", "KDE"));
        let agents = [
            (1000, Some(&gnome)),
            (1000, Some(&x11)),
            (1001, Some(&x11)),
            (1002, None),
        ];
        let roles = roles(agents.into_iter());
        assert_eq!(roles[&1000], Role::of(&gnome));
        assert_eq!(roles[&1001], [Role::Bus]);
        assert_eq!(roles[&1002], [Role::Bus]);
    }
}
