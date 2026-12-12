//! Starting and keeping the session agents on Linux (LINUX.md §5.2,
//! `faro_platform_linux::launch`).
//!
//! The root service starts one agent in every graphical logind session of
//! class `user` itself, never through the user's systemd manager or XDG
//! autostart, which the user controls (LINUX.md §5.2 "Rejected"):
//!
//! * **Startup.** An agent already running in a session (the service
//!   restarted; agents live in scopes of their own and outlive it) is
//!   **not** adopted: the service holds no child or pidfd it can trust for
//!   it. It is stopped and replaced, as on Windows. Only processes running
//!   the installed agent file as that user and naming that session (or
//!   sitting in its scope) are stopped.
//! * **The environment** is the service's: built from logind and the
//!   user's systemd manager, every copied variable checked
//!   (`faro_platform_linux::agent_env`). A session whose display can't be
//!   reached yet (the desktop hasn't published it) is tried again after a
//!   short, growing delay.
//! * **Relaunch.** The agent's pidfd is watched, so a killed agent is
//!   noticed at once; each restart is logged as `agent_restarted` and
//!   started again after a short, growing delay. The *tamper* signal is
//!   not made here: the agent's socket closing is what
//!   [`super::ipc::IpcFrameSource`] classifies and reports (§3.7).
//! * **Sessions.** The list comes from the logind watcher
//!   (`crate::linux::logind`), read again at once on every change and
//!   every few seconds. A session that ends has its agent stopped.
//! * **Trust.** The launcher records each agent's pid
//!   (`crate::linux::set_launched`) and forgets it before reaping the
//!   process, so the pid the IPC source admits (`PeerPolicy::Spawned`)
//!   can't name a recycled process. Each minute it checks that nobody is
//!   tracing an agent (LINUX.md §5.3 rule 3).
//!
//! Nothing here stops an agent when the service stops: the IPC source
//! tells them `ServiceStopping`, and the next service run replaces them.

use crate::backoff::Backoff;
use crate::linux::{set_launched, Launched};
use faro_platform_linux::agent_env::{agent_environment, reaches_display, AgentSession};
use faro_platform_linux::launch::{self, AgentCommand, SpawnedAgent};
use faro_platform_linux::logind::{self, LogindSession};
use faro_platform_linux::{layout, procfs};
use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::task::JoinHandle;

/// How often the session list is re-read when nothing reports a change.
const RELIST: Duration = Duration::from_secs(5);
/// How long an agent must have run for its next restart to be immediate.
const HEALTHY_AFTER: Duration = Duration::from_secs(60);
/// How long a stopped agent gets to exit before it is killed.
const STOP_GRACE: Duration = Duration::from_secs(5);
/// How often each agent is checked for a tracer.
const TRACER_EVERY: Duration = Duration::from_secs(60);

/// The `integrity_failure` component for an agent being debugged.
pub const AGENT_TRACED: &str = "agent (being debugged)";

/// Launches agents. See the module docs.
#[derive(Debug, Clone)]
pub struct AgentLauncher {
    program: PathBuf,
    /// The base agent socket (`--socket`); each agent connects to its
    /// account's socket beside it.
    socket: PathBuf,
    relist: Duration,
}

/// What a session's task tells the launcher it saw.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LauncherEvent {
    /// An agent is being traced (LINUX.md §5.3 rule 3).
    Traced { session: String, uid: u32 },
}

impl AgentLauncher {
    /// The production launcher: the installed agent, the configured socket.
    pub fn production(socket: PathBuf) -> Self {
        AgentLauncher {
            program: PathBuf::from(layout::AGENT_PROGRAM),
            socket,
            relist: RELIST,
        }
    }

    /// Run until the task is aborted. `events` gets what the tasks saw.
    pub async fn run(self, events: tokio::sync::mpsc::Sender<LauncherEvent>) {
        let Some(watcher) = crate::linux::logind() else {
            tracing::error!("no session list; no agents can be started");
            return;
        };
        let mut changes = watcher.changes();
        let mut tasks: BTreeMap<String, SessionTask> = BTreeMap::new();
        loop {
            if let Some(all) = watcher.sessions() {
                let wanted: BTreeMap<String, LogindSession> = logind::graphical_sessions(&all)
                    .into_iter()
                    .map(|s| (s.id.clone(), s))
                    .collect();
                let ended: Vec<String> = tasks
                    .iter()
                    .filter(|(id, t)| !wanted.contains_key(*id) || t.finished())
                    .map(|(id, _)| id.clone())
                    .collect();
                for id in ended {
                    if let Some(t) = tasks.remove(&id) {
                        // The session ended: its agent goes with it. The
                        // task stops it and returns on its own.
                        t.detach_and_stop();
                    }
                }
                for (id, s) in wanted {
                    tasks.entry(id).or_insert_with(|| {
                        let stop = Arc::new(AtomicBool::new(false));
                        let handle =
                            tokio::spawn(keep_agent(self.clone(), s, stop.clone(), events.clone()));
                        SessionTask {
                            handle: Some(handle),
                            stop,
                        }
                    });
                }
            }
            tokio::select! {
                _ = tokio::time::sleep(self.relist) => {}
                _ = changes.changed() => {}
            }
        }
    }

    fn command(
        &self,
        s: &LogindSession,
        user: launch::UserInfo,
        manager: &[String],
    ) -> AgentCommand {
        let session = AgentSession {
            session_id: s.id.clone(),
            uid: s.uid,
            user: user.name.clone(),
            home: user.home.clone(),
            kind: s.kind.clone(),
            desktop: s.desktop.clone(),
            display: s.display.clone(),
        };
        let pipewire = std::path::Path::new(layout::PIPEWIRE_CLIENT_CONF)
            .parent()
            .map(|p| p.display().to_string())
            .unwrap_or_default();
        let (env, refused) = agent_environment(&session, manager, &launch::RealFiles, &pipewire);
        for r in refused {
            tracing::warn!(session = %s.id, refused = %r, "left a variable out of the agent's environment");
        }
        AgentCommand {
            program: self.program.clone(),
            args: vec![
                "run".into(),
                "--socket".into(),
                self.socket.clone().into_os_string(),
                "--session".into(),
                s.service_id().into(),
                "--user".into(),
                user.name.clone().into(),
            ],
            user,
            env,
        }
    }
}

struct SessionTask {
    handle: Option<JoinHandle<()>>,
    /// Set when the session ended: the task stops its agent and returns.
    stop: Arc<AtomicBool>,
}

impl SessionTask {
    fn finished(&self) -> bool {
        self.handle.as_ref().is_none_or(JoinHandle::is_finished)
    }

    /// The session ended: let the task stop its agent and finish.
    fn detach_and_stop(mut self) {
        self.stop.store(true, Ordering::Relaxed);
        self.handle = None;
    }
}

impl Drop for SessionTask {
    fn drop(&mut self) {
        // The launcher itself stopped (the service is stopping): leave the
        // agent running, and only stop watching it.
        if let Some(h) = self.handle.take() {
            h.abort();
        }
    }
}

/// How a watched agent ended.
enum Ended {
    /// It exited on its own (or was killed by someone).
    Exited,
    /// The session ended and the agent was stopped.
    Stopped,
    /// The launcher stopped; the agent was left running.
    Abandoned,
}

/// Keep one session's agent running until the session ends.
async fn keep_agent(
    launcher: AgentLauncher,
    s: LogindSession,
    stop: Arc<AtomicBool>,
    events: tokio::sync::mpsc::Sender<LauncherEvent>,
) {
    let mut backoff = Backoff::new(Duration::from_secs(1), Duration::from_secs(60));
    let mut first = true;
    while !stop.load(Ordering::Relaxed) {
        let started = Instant::now();
        let agent = match start(&launcher, &s, first).await {
            Ok(a) => a,
            Err(e) => {
                tracing::warn!(session = %s.id, error = %e, "cannot start the agent in a session; will retry");
                tokio::time::sleep(backoff.next_delay()).await;
                continue;
            }
        };
        first = false;
        let pid = agent.pid;
        tracing::info!(session = %s.id, pid, "agent running in a session");
        set_launched(&s.id, Some(Launched { uid: s.uid, pid }));
        // Abandoned (not stopped) if this task is aborted.
        let abandon = Arc::new(AtomicBool::new(false));
        let _guard = AbandonOnDrop(abandon.clone());
        let session = s.id.clone();
        let stop_w = stop.clone();
        let events_w = events.clone();
        let uid = s.uid;
        let ended = tokio::task::spawn_blocking(move || {
            watch_agent(agent, &session, uid, &stop_w, &abandon, &events_w)
        })
        .await
        .unwrap_or(Ended::Abandoned);
        match ended {
            Ended::Stopped | Ended::Abandoned => return,
            Ended::Exited => {}
        }
        if started.elapsed() > HEALTHY_AFTER {
            backoff.reset();
        }
        let delay = backoff.next_delay();
        tracing::warn!(
            event = "agent_restarted",
            session = %s.id,
            pid,
            restart_in_ms = delay.as_millis() as u64,
            "the session's agent exited; starting it again"
        );
        tokio::time::sleep(delay).await;
    }
}

struct AbandonOnDrop(Arc<AtomicBool>);

impl Drop for AbandonOnDrop {
    fn drop(&mut self) {
        self.0.store(true, Ordering::Relaxed);
    }
}

/// Start the session's agent: replace any left from before, build its
/// environment, spawn it as the user and move it into its scope.
async fn start(
    launcher: &AgentLauncher,
    s: &LogindSession,
    first: bool,
) -> Result<SpawnedAgent, String> {
    if first {
        let (program, uid, id) = (launcher.program.clone(), s.uid, s.id.clone());
        tokio::task::spawn_blocking(move || stop_foreign(&program, uid, &id))
            .await
            .map_err(|e| e.to_string())?;
    }
    let uid = s.uid;
    let user = tokio::task::spawn_blocking(move || launch::user_info(uid))
        .await
        .map_err(|e| e.to_string())?
        .map_err(|e| format!("cannot look up the account: {e}"))?;
    let manager = match launch::manager_environment(s.uid).await {
        Ok(m) => m,
        Err(e) => {
            // Logged, not fatal: logind's own values may be enough (X11).
            tracing::debug!(session = %s.id, error = %e, "cannot read the user's systemd manager environment");
            Vec::new()
        }
    };
    let cmd = launcher.command(s, user, &manager);
    if !reaches_display(&cmd.env) {
        return Err("the session's display isn't published yet".into());
    }
    let agent = tokio::task::spawn_blocking(move || launch::spawn(&cmd))
        .await
        .map_err(|e| e.to_string())?
        .map_err(|e| format!("cannot start the agent: {e}"))?;
    if let Err(e) = launch::move_to_scope(agent.pid, s.uid, &s.id).await {
        tracing::warn!(session = %s.id, error = %e, "cannot move the agent into a scope of its own; it stops with the service");
    }
    Ok(agent)
}

/// Stop agents of this session the service didn't start in this run.
fn stop_foreign(program: &std::path::Path, uid: u32, session: &str) {
    for pid in launch::find_session_agents(program, uid, session) {
        tracing::warn!(
            session,
            pid,
            "an agent the service did not start is running here; stopping it and starting our own"
        );
        if let Err(e) = launch::stop_pid(pid, STOP_GRACE) {
            tracing::warn!(pid, error = %e, "cannot stop it; it will be refused on the agent socket");
        }
    }
}

/// Wait until the agent exits, the session ends (`stop`) or the launcher
/// stops (`abandon`); check for a tracer every minute meanwhile. The pid
/// is forgotten before the process is reaped.
fn watch_agent(
    mut agent: SpawnedAgent,
    session: &str,
    uid: u32,
    stop: &AtomicBool,
    abandon: &AtomicBool,
    events: &tokio::sync::mpsc::Sender<LauncherEvent>,
) -> Ended {
    let mut last_check = Instant::now();
    let mut traced_reported = false;
    loop {
        if launch::pidfd_wait(&agent.pidfd, Duration::from_secs(1)) {
            set_launched(session, None);
            let _ = agent.child.wait();
            return Ended::Exited;
        }
        if stop.load(Ordering::Relaxed) {
            set_launched(session, None);
            let _ = launch::pidfd_signal(&agent.pidfd, libc::SIGTERM);
            if !launch::pidfd_wait(&agent.pidfd, STOP_GRACE) {
                let _ = launch::pidfd_signal(&agent.pidfd, libc::SIGKILL);
            }
            let _ = agent.child.wait();
            tracing::info!(session, "the session ended; its agent was stopped");
            return Ended::Stopped;
        }
        if abandon.load(Ordering::Relaxed) {
            set_launched(session, None);
            return Ended::Abandoned;
        }
        if last_check.elapsed() >= TRACER_EVERY {
            last_check = Instant::now();
            let traced = procfs::status(agent.pid).is_some_and(|s| s.tracer_pid != 0);
            if traced && !traced_reported {
                tracing::error!(session, pid = agent.pid, "the agent is being debugged");
                traced_reported = events
                    .try_send(LauncherEvent::Traced {
                        session: session.to_owned(),
                        uid,
                    })
                    .is_ok();
            }
            if !traced {
                traced_reported = false;
            }
        }
    }
}
