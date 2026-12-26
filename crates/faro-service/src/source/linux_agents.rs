//! Starting and keeping the session agents on Linux (LINUX.md §5.2,
//! `faro_platform_linux::launch`).
//!
//! The root service starts one agent in every graphical logind session of
//! class `user` itself, never through the user's systemd manager or XDG
//! autostart, which the user controls (LINUX.md §5.2 "Rejected"):
//!
//! * **Before every start** what is left of earlier agents in the session is
//!   stopped (the service restarted, was updated, or crashed; agents live in
//!   scopes of their own and outlive it). It is never adopted: the service
//!   holds no child or pidfd it can trust for it. That is every process of
//!   the user in the session's agent scope, and every one that runs the
//!   installed agent file, or the one an update replaced, and names the
//!   session.
//! * **The session is read again** from logind's list at every start, since
//!   its type, desktop and display can be set after it has begun. If they
//!   change while an agent runs, that agent is replaced. Nobody killed it,
//!   so the IPC source is told (`crate::linux::set_replaced`) and allies
//!   aren't. That holds for [`QUIET_REPLACEMENTS`] in an hour: a member's
//!   program that controls the session can change its display over and over,
//!   and each change leaves it without an agent for a moment.
//! * **The display** is found and checked to be the session's own
//!   (`faro_platform_linux::session_display`); the rest of the environment is
//!   the service's (`faro_platform_linux::agent_env`). A session whose
//!   display isn't published yet, or isn't its own, gets no agent: it is
//!   tried again after a growing delay, and the IPC source reports it
//!   (`unmonitored_user_session`) if it stays so.
//! * **One display, one agent.** Two graphical sessions of one account share
//!   the account's systemd manager, and could both be led to one display. The
//!   second one gets no agent ([`whose_display`]).
//! * **Relaunch.** The agent's pidfd is watched, so a killed agent is
//!   noticed at once; each restart is logged as `agent_restarted` and
//!   started again after a short, growing delay. The *tamper* signal is
//!   not made here: the agent's socket closing is what
//!   [`super::ipc::IpcFrameSource`] classifies and reports (§3.7).
//! * **Its own scope.** systemd is asked to move the agent into a scope of
//!   its own; if that fails the agent runs on, and it is tried again until
//!   the kernel says the agent is there.
//! * **Sessions.** The list comes from the logind watcher
//!   (`crate::linux::logind`), read again at once on every change and
//!   every few seconds. A session that ends has its agent stopped.
//! * **Trust.** The launcher records each agent's pid
//!   (`crate::linux::set_launched`) as soon as it has it, before anything
//!   that can take time, since the agent connects at once. It forgets it
//!   before reaping the process, so the pid the IPC source admits
//!   (`PeerPolicy::Spawned`) can't name a recycled process. Each minute it
//!   checks that nobody is tracing an agent or one of its helpers (LINUX.md
//!   §5.3 rule 3). One who attaches for less than that can be missed.
//! * **No wait is without an end,** and the end of the session or of the
//!   service cuts every one short.
//!
//! **When the service stops,** [`Stopping::stop`] comes first and nothing is
//! started from then on. The IPC source then tells the agents
//! (`ServiceStopping`), and they exit; one that was not connected stays, and
//! the next service run replaces it.

use crate::backoff::Backoff;
use crate::linux::{forget_launched, portal_desktop, set_launched, set_replaced, Launched};
use faro_platform_linux::agent_env::{agent_environment, AgentSession};
use faro_platform_linux::display_server::DisplayServer;
use faro_platform_linux::launch::{self, AgentCommand};
use faro_platform_linux::logind::{self, LogindSession, Watcher};
use faro_platform_linux::session_display::{
    find_display, DisplayProblem, Owned, SessionDisplay, XServers,
};
use faro_platform_linux::{layout, procfs, SessionKind};
use std::collections::BTreeMap;
use std::future::Future;
use std::os::fd::OwnedFd;
use std::path::PathBuf;
use std::pin::Pin;
use std::process::Child;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;
use tokio::io::unix::AsyncFd;
use tokio::io::Interest;
use tokio::sync::{mpsc, watch};
use tokio::task::JoinHandle;
use tokio::time::Instant;

/// The `integrity_failure` component for an agent being debugged.
pub const AGENT_TRACED: &str = "agent (being debugged)";
/// The same for one of its helper processes.
pub const HELPER_TRACED: &str = "agent helper (being debugged)";

/// How often an X11 session's agent isn't started because its Xauthority
/// file isn't published. After that the agent goes by `~/.Xauthority`. With
/// [`Timing::retry`] these are ten seconds or so.
const XAUTHORITY_TRIES: u32 = 4;

/// How many times in [`QUIET_FOR`] a session's agent is replaced as a matter
/// of course. A login sets the type, the desktop and the display, each once;
/// beyond that a replaced agent counts as one that was killed.
const QUIET_REPLACEMENTS: usize = 3;
const QUIET_FOR: Duration = Duration::from_secs(60 * 60);

type Answer<T> = Pin<Box<dyn Future<Output = Result<T, String>> + Send>>;

/// Reads the environment of an account's systemd manager.
pub type ManagerSource = Arc<dyn Fn(u32) -> Answer<Vec<String>> + Send + Sync>;

/// Moves an agent (its pid, its account, its session) into its scope.
pub type ScopeMover = Arc<dyn Fn(u32, u32, String) -> Answer<()> + Send + Sync>;

/// How long the launcher waits for what.
#[derive(Debug, Clone)]
pub struct Timing {
    /// How often the session list is re-read when nothing reports a change.
    pub relist: Duration,
    /// The first delay before an agent that ended is started again, and
    /// the longest.
    pub retry: (Duration, Duration),
    /// The longest delay before the next try when none could be started: a
    /// desktop may take a while to publish its display, and a session
    /// without an agent for 90 seconds is reported.
    pub display_retry: Duration,
    /// How long an agent must have run for its next restart to be immediate.
    pub healthy_after: Duration,
    /// How long a stopped agent gets to exit before it is killed.
    pub stop_grace: Duration,
    /// How often each agent is checked for a tracer.
    pub tracer_every: Duration,
    /// The first delay before the scope is looked at or asked for again,
    /// and the longest.
    pub scope: (Duration, Duration),
}

impl Default for Timing {
    fn default() -> Self {
        let s = Duration::from_secs;
        Timing {
            relist: s(5),
            retry: (s(1), s(60)),
            display_retry: s(15),
            healthy_after: s(60),
            stop_grace: s(5),
            tracer_every: s(60),
            scope: (s(1), s(60)),
        }
    }
}

/// Says that the service is stopping. See the module docs.
#[derive(Debug, Clone)]
pub struct Stopping(Arc<watch::Sender<bool>>);

impl Default for Stopping {
    fn default() -> Self {
        Stopping(Arc::new(watch::Sender::new(false)))
    }
}

impl Stopping {
    /// From when this returns, no agent is started.
    pub fn stop(&self) {
        self.0.send_replace(true);
    }

    /// Run `start`, unless the service is stopping. [`Self::stop`] waits
    /// for one that is under way.
    fn unless_stopping<T>(&self, start: impl FnOnce() -> T) -> Option<T> {
        let mut out = None;
        self.0.send_if_modified(|stopping| {
            if !*stopping {
                out = Some(start());
            }
            false
        });
        out
    }

    fn is_set(&self) -> bool {
        *self.0.borrow()
    }

    async fn wait(&self) {
        wait_until_set(&mut self.0.subscribe()).await;
    }
}

/// Returns once `flag` is true, or can't become it any more.
async fn wait_until_set(flag: &mut watch::Receiver<bool>) {
    let _ = flag.wait_for(|set| *set).await;
}

/// Launches agents. See the module docs.
#[derive(Clone)]
pub struct AgentLauncher {
    pub program: PathBuf,
    /// The base agent socket (`--socket`); each agent connects to its
    /// account's socket beside it.
    pub socket: PathBuf,
    /// Where the session list comes from; `None`: there is none.
    pub watcher: Option<Watcher>,
    pub manager: ManagerSource,
    pub scope: ScopeMover,
    pub x_servers: XServers,
    pub timing: Timing,
    pub stopping: Stopping,
    /// The displays that have an agent, by session.
    claims: Claims,
}

/// What a session's task tells the launcher it saw.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LauncherEvent {
    /// An agent, or a helper of one, is being traced (LINUX.md §5.3 rule 3).
    Traced {
        session: String,
        /// The account's name, as events carry it.
        account: String,
        /// The `integrity_failure` component.
        component: &'static str,
    },
}

impl AgentLauncher {
    /// The production launcher: the installed agent, the configured socket.
    pub fn production(socket: PathBuf) -> Self {
        Self::new(socket, crate::linux::logind().cloned())
    }

    /// As [`Self::production`], for the sessions of this watcher.
    pub fn new(socket: PathBuf, watcher: Option<Watcher>) -> Self {
        AgentLauncher {
            program: PathBuf::from(layout::AGENT_PROGRAM),
            socket,
            watcher,
            manager: Arc::new(|uid| {
                Box::pin(async move {
                    launch::manager_environment(uid)
                        .await
                        .map_err(|e| e.to_string())
                })
            }),
            scope: Arc::new(|pid, uid, session| {
                Box::pin(async move {
                    launch::move_to_scope(pid, uid, &session)
                        .await
                        .map_err(|e| e.to_string())
                })
            }),
            x_servers: XServers::default(),
            timing: Timing::default(),
            stopping: Stopping::default(),
            claims: Claims::default(),
        }
    }

    /// Run until the task is aborted. `events` gets what the tasks saw.
    pub async fn run(self, events: mpsc::Sender<LauncherEvent>) {
        let Some(watcher) = self.watcher.clone() else {
            tracing::error!("no session list; no agents can be started");
            return;
        };
        let mut changes = watcher.changes();
        let mut tasks: BTreeMap<String, SessionTask> = BTreeMap::new();
        while !self.stopping.is_set() {
            if let Some(all) = watcher.sessions() {
                let wanted: BTreeMap<String, LogindSession> = logind::graphical_sessions(&all)
                    .into_iter()
                    .map(|s| (s.id.clone(), s))
                    .collect();
                tasks.retain(|id, t| {
                    let keep = wanted.contains_key(id) && !t.finished();
                    if !keep {
                        // The session ended: its agent goes with it. The
                        // task stops it and returns on its own.
                        t.end();
                    }
                    keep
                });
                for (id, s) in wanted {
                    tasks.entry(id).or_insert_with(|| {
                        let (stop, stopped) = watch::channel(false);
                        let keeper = Keeper {
                            launcher: self.clone(),
                            session: s,
                            changes: watcher.changes(),
                            stop: stopped,
                            events: events.clone(),
                            xauthority_tries: 0,
                            replaced: Vec::new(),
                            said: String::new(),
                            manager_said: String::new(),
                        };
                        SessionTask {
                            handle: Some(tokio::spawn(keeper.run())),
                            stop,
                        }
                    });
                }
            }
            tokio::select! {
                () = tokio::time::sleep(self.timing.relist) => {}
                _ = changes.changed() => {}
                () = self.stopping.wait() => {}
            }
        }
        // The tasks stay: an agent that has just been started may still be
        // introducing itself to the service.
        std::future::pending::<()>().await;
    }
}

/// The task of one session.
struct SessionTask {
    /// `None` once the task is on its own ([`Self::end`]).
    handle: Option<JoinHandle<()>>,
    stop: watch::Sender<bool>,
}

impl SessionTask {
    fn finished(&self) -> bool {
        self.handle.as_ref().is_none_or(JoinHandle::is_finished)
    }

    /// The session ended: let the task stop its agent and finish.
    fn end(&mut self) {
        self.stop.send_replace(true);
        self.handle = None;
    }
}

impl Drop for SessionTask {
    fn drop(&mut self) {
        // The launcher itself went (the service has stopped): leave the
        // agent running, and only stop watching it.
        if let Some(h) = self.handle.take() {
            h.abort();
        }
    }
}

/// How a watched agent ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Ended {
    /// It exited on its own (or was killed by someone).
    Exited,
    /// The session is another one than it was started for; it was stopped.
    Replaced,
    /// The session ended and the agent was stopped.
    Stopped,
}

/// Keeps one session's agent running until the session ends.
struct Keeper {
    launcher: AgentLauncher,
    /// As it was at the last start.
    session: LogindSession,
    changes: watch::Receiver<u64>,
    /// Set when the session has ended.
    stop: watch::Receiver<bool>,
    events: mpsc::Sender<LauncherEvent>,
    /// Starts put off so far because no Xauthority file was published for
    /// the session's display. A session that once went without one isn't
    /// waited for again.
    xauthority_tries: u32,
    /// When the agent was replaced without that counting as a kill.
    replaced: Vec<Instant>,
    /// Why the last start failed, so that the same reason isn't a new
    /// warning each time.
    said: String,
    /// The same for the account's systemd manager.
    manager_said: String,
}

impl Keeper {
    async fn run(mut self) {
        let (first, longest) = self.launcher.timing.retry;
        let mut backoff = Backoff::new(first, longest);
        // Its own delay: waiting for a display is no reason to be slow when
        // the agent is killed later.
        let mut no_start = Backoff::new(first, self.launcher.timing.display_retry);
        loop {
            let mut stop = self.stop.clone();
            let stopping = self.launcher.stopping.clone();
            let started = Instant::now();
            // The start isn't left half done: what it waits for can all be
            // given up, and between the start of the process and the end
            // there is nothing to wait for.
            let agent = tokio::select! {
                a = self.start() => a,
                () = wait_until_set(&mut stop) => return,
                () = stopping.wait() => return,
            };
            match agent {
                Ok(Some(agent)) => {
                    self.said.clear();
                    no_start.reset();
                    let pid = agent.pid;
                    let ended = self.watch(agent).await;
                    if ended == Ended::Stopped || stopping.is_set() {
                        return;
                    }
                    if started.elapsed() > self.launcher.timing.healthy_after {
                        backoff.reset();
                    }
                    let delay = backoff.next_delay();
                    let restart_in_ms = u64::try_from(delay.as_millis()).unwrap_or(u64::MAX);
                    if ended == Ended::Exited {
                        tracing::warn!(
                            event = "agent_restarted",
                            session = %self.session.id,
                            pid,
                            restart_in_ms,
                            "the session's agent exited; starting it again"
                        );
                    }
                    if self.pause(delay, false).await {
                        return;
                    }
                }
                Ok(None) => return,
                Err(e) => {
                    let id = &self.session.id;
                    if self.said == e {
                        tracing::debug!(session = %id, error = %e, "still no agent in a session");
                    } else {
                        tracing::warn!(session = %id, error = %e, "cannot start the agent in a session; will retry");
                        self.said = e;
                    }
                    if self.pause(no_start.next_delay(), true).await {
                        return;
                    }
                }
            }
        }
    }

    /// Wait before the next start; `early`: only until the session changes.
    /// Returns whether there is to be no next start.
    async fn pause(&mut self, delay: Duration, early: bool) -> bool {
        let until = Instant::now() + delay;
        let mut stop = self.stop.clone();
        loop {
            tokio::select! {
                () = tokio::time::sleep_until(until) => return false,
                () = wait_until_set(&mut stop) => return true,
                () = self.launcher.stopping.wait() => return true,
                Ok(()) = self.changes.changed(), if early => {
                    if self.now().is_some_and(|s| differs(&self.session, &s)) {
                        return false;
                    }
                }
            }
        }
    }

    /// The session as logind has it now. `None` if the list isn't known, or
    /// has it no longer (the launcher then ends this task).
    fn now(&self) -> Option<LogindSession> {
        let all = self.launcher.watcher.as_ref()?.sessions()?;
        let mut sessions = logind::graphical_sessions(&all).into_iter();
        sessions.find(|s| s.id == self.session.id && s.uid == self.session.uid)
    }

    /// Start the session's agent: stop what is left from before, find its
    /// display, build its environment, and spawn it as the user. `None` if
    /// the service is stopping.
    async fn start(&mut self) -> Result<Option<Agent>, String> {
        if let Some(s) = self.now() {
            if (&s.kind, &s.display) != (&self.session.kind, &self.session.display) {
                self.xauthority_tries = 0;
            }
            self.session = s;
        }
        let launcher = self.launcher.clone();
        let s = self.session.clone();
        let user = {
            let (l, s) = (launcher.clone(), s.clone());
            blocking(move || {
                l.stop_leftovers(&s);
                launch::user_info(s.uid).map_err(|e| format!("cannot look up the account: {e}"))
            })
            .await??
        };
        let manager = match (launcher.manager)(s.uid).await {
            Ok(vars) => {
                self.manager_said.clear();
                vars
            }
            // Not fatal: logind's own values may be enough (X11).
            Err(e) => {
                if self.manager_said != e {
                    tracing::info!(session = %s.id, error = %e, "cannot read the account's systemd manager environment");
                    self.manager_said = e;
                }
                Vec::new()
            }
        };
        let session = AgentSession {
            session_id: s.id.clone(),
            uid: s.uid,
            user: user.name.clone(),
            home: user.home.clone(),
            kind: s.kind.clone(),
            desktop: s.desktop.clone(),
            display: s.display.clone(),
            leader: s.leader,
            remote: s.remote || s.seat.is_empty(),
            found: s.display_server.clone(),
        };
        let wait = self.xauthority_tries < XAUTHORITY_TRIES;
        let (display, env) = {
            let l = launcher.clone();
            blocking(move || {
                let files = launch::RealFiles;
                let display = find_display(&session, &manager, &files, &l.x_servers, wait)?;
                let pipewire = std::path::Path::new(layout::PIPEWIRE_CLIENT_CONF)
                    .parent()
                    .map(|p| p.display().to_string())
                    .unwrap_or_default();
                let env = agent_environment(&session, &manager, &display, &files, &pipewire);
                Ok::<_, DisplayProblem>((display, env))
            })
            .await?
            .map_err(|e| {
                if e == DisplayProblem::NoXauthority {
                    self.xauthority_tries += 1;
                }
                e.to_string()
            })?
        };
        // Taken until the agent has ended, or could not be started.
        let claim = self.claim(&display)?;
        if display.manager_differs {
            tracing::warn!(session = %s.id, "the account's systemd manager names another display than the session's own; it was not used");
        }
        if let Some(note) = env.note {
            tracing::warn!(session = %s.id, "{note}");
        }
        for r in &env.refused {
            tracing::warn!(session = %s.id, refused = %r, "left a variable out of the agent's environment");
        }
        let var = |name: &str| env.vars.get(name).map(String::as_str);
        let desktop = portal_desktop(SessionKind::from_vars(
            var("XDG_SESSION_TYPE"),
            var("XDG_CURRENT_DESKTOP"),
        ));
        let command = AgentCommand {
            program: launcher.program.clone(),
            args: vec![
                "run".into(),
                "--socket".into(),
                launcher.socket.clone().into_os_string(),
                "--session".into(),
                s.service_id().into(),
                "--user".into(),
                user.name.clone().into(),
            ],
            user,
            env: env.vars,
        };
        // Not on another thread: a start that was given up while it ran
        // would leave an agent nobody watches.
        let Some(spawned) = launcher.stopping.unless_stopping(|| {
            let agent = launch::spawn(&command)?;
            // Before anything else: it connects at once.
            set_launched(
                &s.id,
                Launched {
                    uid: s.uid,
                    pid: agent.pid,
                    desktop,
                },
            );
            Ok::<_, std::io::Error>((
                Recorded {
                    session: s.id.clone(),
                    pid: agent.pid,
                },
                agent,
            ))
        }) else {
            return Ok(None);
        };
        let (recorded, agent) = spawned.map_err(|e| format!("cannot start the agent: {e}"))?;
        // SAFETY: an `OwnedFd` is one open descriptor for as long as it lives.
        let pidfd = unsafe { AsyncFd::register_with_interest(agent.pidfd, Interest::READABLE) };
        let pidfd = match pidfd {
            Ok(fd) => fd,
            Err(e) => {
                let mut child = agent.child;
                let _ = child.kill();
                drop(recorded);
                let _ = child.wait();
                return Err(format!("cannot watch the agent: {e}"));
            }
        };
        tracing::info!(session = %s.id, pid = agent.pid, "agent running in a session");
        Ok(Some(Agent {
            pid: agent.pid,
            pidfd,
            child: agent.child,
            recorded,
            socket: display.socket,
            _claim: claim,
        }))
    }

    /// Keep the display for this session, or say why it can't have it.
    fn claim(&self, display: &SessionDisplay) -> Result<Claim, String> {
        let all = self.launcher.watcher.as_ref().and_then(Watcher::sessions);
        let others: Vec<Other> = logind::graphical_sessions(&all.unwrap_or_default())
            .into_iter()
            .filter(|o| o.uid == self.session.uid && o.id != self.session.id)
            .map(|o| Other {
                later: procfs::start_time(o.leader) > procfs::start_time(self.session.leader),
                may_have_it: o.kind == self.session.kind && o.display_server.is_none(),
                id: o.id,
            })
            .collect();
        self.launcher
            .claims
            .take(&self.session.id, display, &others)
    }

    /// Wait until the agent exits, the session ends or becomes another one;
    /// see to its scope and check for a tracer meanwhile. The pid is
    /// forgotten before the process is reaped.
    async fn watch(&mut self, agent: Agent) -> Ended {
        let timing = self.launcher.timing.clone();
        let (pid, uid, id) = (agent.pid, self.session.uid, self.session.id.clone());
        let mut stop = self.stop.clone();
        let mut tracer =
            tokio::time::interval_at(Instant::now() + timing.tracer_every, timing.tracer_every);
        tracer.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        let mut traced: Vec<&'static str> = Vec::new();
        let scope = keep_in_scope(self.launcher.clone(), pid, uid, id.clone());
        tokio::pin!(scope);
        let mut scoped = false;
        let ended = loop {
            tokio::select! {
                _ = agent.pidfd.readable() => break Ended::Exited,
                () = wait_until_set(&mut stop) => break Ended::Stopped,
                () = &mut scope, if !scoped => scoped = true,
                Ok(()) = self.changes.changed() => {
                    let changed = self.now().is_some_and(|s| {
                        differs(&self.session, &s) && !same_display(&self.session, &s, &agent.socket)
                    });
                    if changed {
                        tracing::info!(session = %id, pid, "the session's type, desktop or display changed; replacing its agent");
                        break Ended::Replaced;
                    }
                }
                _ = tracer.tick() => {
                    let who = id.clone();
                    let found = blocking(move || being_traced(pid, uid, &who)).await.unwrap_or_default();
                    // Told once for as long as it lasts, and again if the
                    // queue was full.
                    traced.retain(|c| found.contains(c));
                    for component in found {
                        if traced.contains(&component) {
                            continue;
                        }
                        tracing::error!(session = %id, pid, component, "a process of the agent is being debugged");
                        let event = LauncherEvent::Traced {
                            session: id.clone(),
                            account: self.session.account(),
                            component,
                        };
                        if self.events.try_send(event).is_ok() {
                            traced.push(component);
                        }
                    }
                }
            }
        };
        if ended == Ended::Replaced {
            self.replaced.retain(|at| at.elapsed() < QUIET_FOR);
            if self.replaced.len() < QUIET_REPLACEMENTS {
                self.replaced.push(Instant::now());
                // Before it is told to go.
                set_replaced(&id, pid);
            } else {
                tracing::warn!(session = %id, "the session keeps changing; its agent's end counts as a kill");
            }
        }
        if ended != Ended::Exited {
            let _ = launch::pidfd_signal(agent.pidfd.get_ref(), libc::SIGTERM);
            let gone = agent.pidfd.readable();
            if tokio::time::timeout(timing.stop_grace, gone).await.is_err() {
                let _ = launch::pidfd_signal(agent.pidfd.get_ref(), libc::SIGKILL);
                let _ = agent.pidfd.readable().await;
            }
        }
        let Agent {
            recorded,
            mut child,
            ..
        } = agent;
        drop(recorded);
        let _ = child.wait();
        if ended == Ended::Stopped {
            tracing::info!(session = %id, "the session ended; its agent was stopped");
        }
        ended
    }
}

impl AgentLauncher {
    /// Stop agents of this session the service didn't start, or has lost.
    fn stop_leftovers(&self, s: &LogindSession) {
        let (stopped, left) =
            launch::stop_session_agents(&self.program, s.uid, &s.id, self.timing.stop_grace);
        if !stopped.is_empty() {
            tracing::warn!(session = %s.id, pids = ?stopped, "stopped what was left of an earlier agent in a session");
        }
        if left {
            tracing::warn!(session = %s.id, "cannot stop what is left of an earlier agent; it will be refused on the agent socket");
        }
    }
}

/// A started agent. The service is its parent and reaps it.
struct Agent {
    pid: u32,
    /// Readable once it has exited.
    pidfd: AsyncFd<OwnedFd>,
    child: Child,
    recorded: Recorded,
    /// The socket of the display it is on.
    socket: PathBuf,
    _claim: Claim,
}

/// The agent's entry in [`crate::linux`], taken back when dropped.
struct Recorded {
    session: String,
    pid: u32,
}

impl Drop for Recorded {
    fn drop(&mut self) {
        forget_launched(&self.session, self.pid);
    }
}

async fn blocking<T: Send + 'static>(
    work: impl FnOnce() -> T + Send + 'static,
) -> Result<T, String> {
    tokio::task::spawn_blocking(work)
        .await
        .map_err(|e| e.to_string())
}

/// What an agent is started for; when it changes, so must the agent.
/// logind's `Display` is an X11 display: it counts only where `find_display`
/// goes by it.
fn differs(a: &LogindSession, b: &LogindSession) -> bool {
    let server = |s: &LogindSession| {
        s.display_server
            .as_ref()
            .map(|d: &DisplayServer| (d.pid, d.started, d.address.clone()))
    };
    let display = |s: &LogindSession| {
        (s.kind == "x11" && s.display_server.is_none()).then(|| s.display.clone())
    };
    (&a.kind, &a.desktop, display(a), server(a)) != (&b.kind, &b.desktop, display(b), server(b))
}

/// Whether nothing changed but logind's `Display`, and it now names the
/// display the agent is on already, or none.
fn same_display(a: &LogindSession, b: &LogindSession, socket: &std::path::Path) -> bool {
    let named = faro_platform_linux::agent_env::local_display_number(&b.display);
    let on_it = named.is_some_and(|n| socket == PathBuf::from(format!("/tmp/.X11-unix/X{n}")));
    let mut b = b.clone();
    let unnamed = b.display.is_empty();
    b.display.clone_from(&a.display);
    (on_it || unnamed) && !differs(a, &b)
}

/// Ask for the agent's scope until the agent is in it.
async fn keep_in_scope(l: AgentLauncher, pid: u32, uid: u32, session: String) {
    let (first, longest) = l.timing.scope;
    let mut wait = first;
    let mut said = String::new();
    loop {
        let asked = (l.scope)(pid, uid, session.clone()).await;
        let why = match &asked {
            Ok(()) => "systemd took the request, and the agent isn't there yet".to_owned(),
            Err(e) => e.clone(),
        };
        // systemd answers before it has moved the process.
        tokio::time::sleep(if asked.is_ok() { first } else { wait }).await;
        if procfs::cgroup(pid).is_some_and(|c| procfs::in_agent_scope(&c, uid, &session)) {
            if !said.is_empty() {
                tracing::info!(session, pid, "the agent is in a scope of its own now");
            }
            return;
        }
        if said != why {
            tracing::warn!(session, pid, error = %why, "cannot move the agent into a scope of its own; until that works it stops with the service");
            said = why;
        }
        if asked.is_ok() {
            tokio::time::sleep(wait).await;
        }
        wait = (wait * 2).min(longest);
    }
}

/// The components to report for the agent and its helpers.
fn being_traced(agent: u32, uid: u32, session: &str) -> Vec<&'static str> {
    let mut found = Vec::new();
    for pid in launch::agent_processes(agent, uid, session) {
        let component = if pid == agent {
            AGENT_TRACED
        } else {
            HELPER_TRACED
        };
        if procfs::tracer(pid).is_some() && !found.contains(&component) {
            found.push(component);
        }
    }
    found
}

/// Another graphical session of the same account.
#[derive(Debug, Clone)]
struct Other {
    id: String,
    /// It began after this one.
    later: bool,
    /// It could be on a display that belongs to the account and not to one
    /// session.
    may_have_it: bool,
}

/// Which session's agent has which display.
#[derive(Debug, Clone, Default)]
struct Claims(Arc<Mutex<BTreeMap<String, PathBuf>>>);

/// A session's place in [`Claims`], given back when dropped.
#[derive(Debug)]
struct Claim {
    claims: Claims,
    session: String,
}

impl Claims {
    fn all(&self) -> MutexGuard<'_, BTreeMap<String, PathBuf>> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn take(
        &self,
        session: &str,
        display: &SessionDisplay,
        others: &[Other],
    ) -> Result<Claim, String> {
        let mut all = self.all();
        if let Some(other) = whose_display(session, display, others, &all) {
            return Err(format!("its display is that of session {other}"));
        }
        all.insert(session.to_owned(), display.socket.clone());
        Ok(Claim {
            claims: self.clone(),
            session: session.to_owned(),
        })
    }
}

impl Drop for Claim {
    fn drop(&mut self) {
        self.claims.all().remove(&self.session);
    }
}

/// The other session that has this display, if one does.
///
/// A display that has an agent isn't given another. Beyond that, one that
/// runs in the session is the session's
/// (`faro_platform_linux::session_display` has seen to that). One that runs
/// in the account's systemd manager is the one the manager's environment
/// names, and that is the session that logged in last: it goes to the later
/// session of the account (`others`), until that one has another.
fn whose_display<'a>(
    session: &str,
    display: &SessionDisplay,
    others: &'a [Other],
    claimed: &'a BTreeMap<String, PathBuf>,
) -> Option<&'a str> {
    let taken = claimed
        .iter()
        .find(|(id, socket)| *id != session && **socket == display.socket)
        .map(|(id, _)| id.as_str());
    taken.or_else(|| {
        others
            .iter()
            .find(|o| {
                display.owned == Owned::Account
                    && o.later
                    && o.may_have_it
                    && !claimed.contains_key(&o.id)
            })
            .map(|o| o.id.as_str())
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use faro_platform_linux::display_server::DisplayKind;

    fn display(socket: &str, owned: Owned) -> SessionDisplay {
        SessionDisplay {
            kind: DisplayKind::Wayland,
            value: String::new(),
            socket: socket.into(),
            server: Default::default(),
            owned,
            xauthority: None,
            manager_differs: false,
        }
    }

    fn other(id: &str, later: bool) -> Other {
        Other {
            id: id.into(),
            later,
            may_have_it: true,
        }
    }

    /// One account at the screen (2) and over the network (5), both with
    /// their compositor in the account's manager.
    #[test]
    fn a_display_gets_one_agent() {
        let claims = Claims::default();
        let theirs = display("wayland-1", Owned::Account);
        // Both starts find the display of the later session.
        let e = claims.take("2", &theirs, &[other("5", true)]).unwrap_err();
        assert!(e.contains("session 5"), "{e}");
        let five = claims.take("5", &theirs, &[other("2", false)]).unwrap();
        assert!(claims.take("2", &theirs, &[other("5", true)]).is_err());
        // 5 is known to be on its own: 2 may have another.
        let own = display("wayland-0", Owned::Account);
        let two = claims.take("2", &own, &[other("5", true)]).unwrap();
        drop(two);
        // Its own beyond doubt: nobody has to be waited for.
        drop(five);
        let own = display("wayland-0", Owned::Session);
        let two = claims.take("2", &own, &[other("5", true)]).unwrap();
        assert!(claims.take("5", &own, &[other("2", false)]).is_err());
        drop(two);
        assert!(claims.take("5", &own, &[other("2", false)]).is_ok());
    }

    #[test]
    fn what_replaces_an_agent() {
        let s = LogindSession {
            id: "2".into(),
            kind: "x11".into(),
            desktop: "KDE".into(),
            ..Default::default()
        };
        let with = |f: &dyn Fn(&mut LogindSession)| {
            let mut o = s.clone();
            f(&mut o);
            o
        };
        let on = std::path::Path::new("/tmp/.X11-unix/X0");
        let replaced = |b: &LogindSession| differs(&s, b) && !same_display(&s, b, on);
        assert!(!replaced(&with(&|o| o.active = true)));
        assert!(replaced(&with(&|o| o.kind = "wayland".into())));
        assert!(replaced(&with(&|o| o.desktop = "gnome".into())));
        assert!(replaced(&with(&|o| o.display = ":1".into())));
        // logind learns the display the agent is on already.
        assert!(!replaced(&with(&|o| o.display = ":0".into())));
        assert!(replaced(&with(&|o| {
            o.display = ":0".into();
            o.kind = "wayland".into();
        })));
        // A Wayland session's agent isn't on that display, and neither is
        // one whose X server was found in the session.
        let wayland = with(&|o| o.kind = "wayland".into());
        let named = LogindSession {
            display: ":5".into(),
            ..wayland.clone()
        };
        assert!(!differs(&wayland, &named) && !differs(&named, &wayland));
        let found = with(&|o| {
            o.display_server = Some(DisplayServer {
                pid: 9,
                uid: 1000,
                kind: DisplayKind::X11,
                address: ":0".into(),
                started: 1,
            });
        });
        let named = LogindSession {
            display: ":5".into(),
            ..found.clone()
        };
        assert!(!differs(&found, &named));
    }

    #[test]
    fn nothing_starts_once_the_service_is_stopping() {
        let s = Stopping::default();
        assert_eq!(s.unless_stopping(|| 1), Some(1));
        s.clone().stop();
        assert_eq!(s.unless_stopping(|| 1), None);
    }
}
