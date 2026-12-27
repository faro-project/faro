//! A dedicated thread that owns the [`AgentPlatform`].
//!
//! The platform traits are synchronous and some calls can block for seconds
//! (a ScreenCaptureKit round trip is bounded at 5 s per display, and
//! `replayd` stalls while a TCC re-confirmation dialog is up). Running them
//! on their own thread keeps the async IPC loop responsive, so a slow
//! capture never delays a `Pong` and the service does not mistake a busy
//! agent for a hung one.
//!
//! One long-lived thread (rather than `spawn_blocking`) also keeps every OS
//! object the platform creates on a single thread, which is what the macOS
//! layer's autorelease-pool handling assumes.
//!
//! Requests are served strictly in order. Results come back on one-shot
//! channels; if the requester has gone away (the connection dropped) a
//! capture's frames are dropped on this thread, which zeroizes them.

use std::sync::mpsc;
use std::thread::JoinHandle;

use faro_ipc::{WireFrame, WireFrameError};
use faro_platform::{
    AgentPlatform, AppInfo, BrowserContext, BrowserWindow, PermissionState, PlatformError,
    SessionChange, TamperSignal,
};
use tokio::sync::oneshot;

use crate::frames::capture_to_wire;
use crate::identity::mono_ms;

/// Reports whether the agent may use the desktop's accessibility: on macOS
/// the permission of that name (window titles, browser addresses), on Linux
/// whether the session's accessibility bus is switched on (browser
/// addresses). `None` while that can't be told. Platforms without such a
/// thing pass no probe and report `accessibility: None`.
pub type AccessibilityProbe = Box<dyn Fn() -> Option<bool> + Send>;

/// One sample of everything the agent reports besides frames.
pub struct Observation {
    pub app: Option<AppInfo>,
    /// Sensitive; see the crate docs. Not printed by `Debug`.
    pub title: Option<String>,
    /// The active browser tab, already reduced by the platform. Sensitive:
    /// not printed by `Debug`.
    pub browser: Option<BrowserContext>,
    /// The window of that browser, for the block screen.
    pub window: Option<BrowserWindow>,
    pub idle_secs: u64,
    pub locked: bool,
    pub display_asleep: bool,
    /// Session edges since the previous observation.
    pub changes: Vec<SessionChange>,
    /// Tamper/context signals since the previous observation (the platform
    /// edge-triggers them).
    pub tamper: Vec<TamperSignal>,
    /// Signals whose condition has ended since then, later than `tamper`.
    pub restored: Vec<TamperSignal>,
    pub permission: PermissionState,
    pub accessibility: Option<bool>,
}

impl std::fmt::Debug for Observation {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Observation")
            .field("app", &self.app)
            .field("title", &self.title.as_ref().map(|_| "<redacted>"))
            .field("browser", &self.browser.as_ref().map(|_| "<redacted>"))
            .field("window", &self.window.is_some())
            .field("idle_secs", &self.idle_secs)
            .field("locked", &self.locked)
            .field("display_asleep", &self.display_asleep)
            .field("changes", &self.changes)
            .field("tamper", &self.tamper)
            .field("restored", &self.restored)
            .field("permission", &self.permission)
            .field("accessibility", &self.accessibility)
            .finish()
    }
}

/// A quick look at the front browser, between observations: what the block
/// screen needs to react within half a second (docs/BLOCKING.md §9). It
/// never drains session edges or tamper signals.
pub struct Probe {
    pub app: Option<AppInfo>,
    /// Sensitive; not printed by `Debug`.
    pub browser: Option<BrowserContext>,
    pub window: Option<BrowserWindow>,
}

impl std::fmt::Debug for Probe {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Probe")
            .field("app", &self.app)
            .field("browser", &self.browser.as_ref().map(|_| "<redacted>"))
            .field("window", &self.window.is_some())
            .finish()
    }
}

/// Why a capture produced no frames.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum CaptureError {
    #[error("capture failed: {0}")]
    Platform(#[from] PlatformError),
    #[error("platform produced an invalid frame: {0}")]
    InvalidFrame(#[from] WireFrameError),
    #[error("no displays were captured")]
    NoDisplays,
    #[error("monotonic clock unavailable")]
    Clock,
}

impl CaptureError {
    /// Whether the OS refused the capture permission.
    pub fn is_permission_denied(&self) -> bool {
        matches!(
            self,
            CaptureError::Platform(PlatformError::PermissionDenied(_))
        )
    }
}

/// One capture of every display, ready to send.
#[derive(Debug)]
pub struct Capture {
    pub captured_at_mono_ms: u64,
    pub frames: Vec<WireFrame>,
}

/// The result of a capture request plus the permission state sampled right
/// after it, so a denial can be reported with the current state.
#[derive(Debug)]
pub struct CaptureOutcome {
    pub result: Result<Capture, CaptureError>,
    pub permission: PermissionState,
    pub accessibility: Option<bool>,
}

enum Request {
    Capture(oneshot::Sender<CaptureOutcome>),
    Observe(oneshot::Sender<Observation>),
    Probe(oneshot::Sender<Probe>),
}

/// The platform thread has exited (it panicked inside a platform call).
/// The agent cannot do its job without it and should exit, so the OS
/// relaunches it and the service logs `agent_restarted`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("the platform thread is gone")]
pub struct WorkerGone;

/// Handle to the platform thread. Dropping it lets the thread exit once its
/// current call returns. On Linux the drop waits up to [`PUT_BACK_LIMIT`]
/// for that.
#[derive(Debug)]
pub struct PlatformWorker {
    /// The thread ends when this is dropped; `None` only while dropping.
    tx: Option<mpsc::Sender<Request>>,
    // Never joined without a limit: a capture stuck inside the OS must not
    // block the agent from exiting.
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    thread: JoinHandle<()>,
}

/// How long an agent that stops waits for its platform to be put away. On
/// Linux that asks the desktop for something (KWin to unload Faro's script,
/// the portal to close the share), and the process would otherwise be gone
/// before it did.
#[cfg(target_os = "linux")]
const PUT_BACK_LIMIT: std::time::Duration = std::time::Duration::from_millis(1500);

#[cfg(target_os = "linux")]
impl Drop for PlatformWorker {
    fn drop(&mut self) {
        self.tx = None;
        let started = std::time::Instant::now();
        while !self.thread.is_finished() && started.elapsed() < PUT_BACK_LIMIT {
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
    }
}

impl PlatformWorker {
    pub fn spawn(
        platform: AgentPlatform,
        accessibility: Option<AccessibilityProbe>,
    ) -> std::io::Result<Self> {
        let (tx, rx) = mpsc::channel();
        let thread = std::thread::Builder::new()
            .name("faro-platform".into())
            .spawn(move || serve(platform, accessibility, rx))?;
        Ok(PlatformWorker {
            tx: Some(tx),
            thread,
        })
    }

    fn send(&self, request: Request) -> Result<(), WorkerGone> {
        self.tx
            .as_ref()
            .and_then(|tx| tx.send(request).ok())
            .ok_or(WorkerGone)
    }

    /// Ask for a capture of every display.
    pub fn capture(&self) -> Result<oneshot::Receiver<CaptureOutcome>, WorkerGone> {
        let (tx, rx) = oneshot::channel();
        self.send(Request::Capture(tx))?;
        Ok(rx)
    }

    /// Ask for a quick look at the front browser ([`Probe`]).
    pub fn probe(&self) -> Result<oneshot::Receiver<Probe>, WorkerGone> {
        let (tx, rx) = oneshot::channel();
        self.send(Request::Probe(tx))?;
        Ok(rx)
    }

    /// Ask for a state observation.
    pub fn observe(&self) -> Result<oneshot::Receiver<Observation>, WorkerGone> {
        let (tx, rx) = oneshot::channel();
        self.send(Request::Observe(tx))?;
        Ok(rx)
    }
}

fn serve(
    mut p: AgentPlatform,
    accessibility: Option<AccessibilityProbe>,
    rx: mpsc::Receiver<Request>,
) {
    let accessibility = || accessibility.as_ref().and_then(|probe| probe());
    while let Ok(req) = rx.recv() {
        match req {
            Request::Capture(reply) => {
                let result = capture(&mut p);
                let outcome = CaptureOutcome {
                    result,
                    permission: p.capture.permission_state(),
                    accessibility: accessibility(),
                };
                // If the receiver is gone the outcome comes back and drops
                // here, zeroizing any frames.
                let _ = reply.send(outcome);
            }
            Request::Probe(reply) => {
                let app = p.foreground.active_app();
                // Only a browser has a tab; reading one costs Accessibility
                // requests, so don't, for any other app.
                let browser = p.foreground.browser();
                let window = browser.as_ref().and_then(|_| p.foreground.browser_window());
                let _ = reply.send(Probe {
                    app,
                    browser,
                    window,
                });
            }
            Request::Observe(reply) => {
                let browser = p.foreground.browser();
                let window = browser.as_ref().and_then(|_| p.foreground.browser_window());
                let obs = Observation {
                    app: p.foreground.active_app(),
                    title: p.foreground.window_title(),
                    browser,
                    window,
                    idle_secs: p.session.idle_secs(),
                    locked: p.session.is_locked(),
                    display_asleep: p.session.display_asleep(),
                    changes: p.session.poll_changes(),
                    tamper: p.tamper.poll(),
                    restored: p.tamper.poll_restored(),
                    permission: p.capture.permission_state(),
                    accessibility: accessibility(),
                };
                if let Err(lost) = reply.send(obs) {
                    // The requester vanished between asking and now. Session
                    // edges and tamper signals were drained from the
                    // platform and must not vanish with it.
                    tracing::warn!(
                        changes = lost.changes.len(),
                        tamper = lost.tamper.len(),
                        restored = lost.restored.len(),
                        "observation requester went away; signals in it are lost"
                    );
                }
            }
        }
    }
}

fn capture(p: &mut AgentPlatform) -> Result<Capture, CaptureError> {
    let captured_at_mono_ms = mono_ms().ok_or(CaptureError::Clock)?;
    let frames = p.capture.capture_all_displays()?;
    if frames.is_empty() {
        return Err(CaptureError::NoDisplays);
    }
    let frames = capture_to_wire(frames)?;
    Ok(Capture {
        captured_at_mono_ms,
        frames,
    })
}

#[cfg(all(test, any(unix, windows)))]
mod tests {
    use super::*;
    use faro_platform::synthetic::Script;

    #[tokio::test]
    async fn capture_and_observe_round_trip() {
        let script = Script::new();
        script.with(|s| {
            s.displays = 2;
            s.tamper.push(TamperSignal::VpnActive);
            s.restored.push(TamperSignal::WaylandTokenLost);
            s.browser = Some(BrowserContext {
                url: Some("https://example.test/".into()),
                title: None,
                incognito: false,
            });
        });
        let w = PlatformWorker::spawn(script.platform(), Some(Box::new(|| Some(true)))).unwrap();
        let out = w.capture().unwrap().await.unwrap();
        let cap = out.result.unwrap();
        assert_eq!(cap.frames.len(), 2);
        assert_eq!(out.permission, PermissionState::Granted);
        assert_eq!(out.accessibility, Some(true));

        let obs = w.observe().unwrap().await.unwrap();
        assert_eq!(obs.tamper, vec![TamperSignal::VpnActive]);
        assert_eq!(obs.restored, vec![TamperSignal::WaylandTokenLost]);
        assert!(obs.browser.is_some());
        let debug = format!("{obs:?}");
        assert!(!debug.contains("Untitled"), "title redacted");
        assert!(!debug.contains("example.test"), "URL redacted");
    }

    /// A platform that takes a moment to put away, or for ever.
    #[cfg(target_os = "linux")]
    struct SlowToGo(std::time::Duration, mpsc::Sender<()>);

    #[cfg(target_os = "linux")]
    impl faro_platform::TamperSignals for SlowToGo {
        fn poll(&mut self) -> Vec<TamperSignal> {
            Vec::new()
        }
    }

    #[cfg(target_os = "linux")]
    impl Drop for SlowToGo {
        fn drop(&mut self) {
            std::thread::sleep(self.0);
            let _ = self.1.send(());
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn stopping_waits_for_the_platform_but_not_for_ever() {
        use std::time::{Duration, Instant};
        let spawn = |takes| {
            let (gone, went) = mpsc::channel();
            let platform = AgentPlatform {
                tamper: Box::new(SlowToGo(takes, gone)),
                ..Script::new().platform()
            };
            (PlatformWorker::spawn(platform, None).unwrap(), went)
        };
        let (worker, went) = spawn(Duration::from_millis(200));
        drop(worker);
        assert!(went.try_recv().is_ok(), "it was put away first");
        let (worker, went) = spawn(Duration::from_secs(20));
        let started = Instant::now();
        drop(worker);
        assert!(started.elapsed() < Duration::from_secs(10));
        assert!(went.try_recv().is_err());
    }

    #[tokio::test]
    async fn denied_capture_reports_permission() {
        let script = Script::new();
        script.with(|s| s.permission = PermissionState::Denied);
        let w = PlatformWorker::spawn(script.platform(), None).unwrap();
        let out = w.capture().unwrap().await.unwrap();
        assert!(out.result.unwrap_err().is_permission_denied());
        assert_eq!(out.permission, PermissionState::Denied);
        assert_eq!(out.accessibility, None);
    }

    #[tokio::test]
    async fn zero_displays_is_an_error() {
        let script = Script::new();
        script.with(|s| s.displays = 0);
        let w = PlatformWorker::spawn(script.platform(), None).unwrap();
        let out = w.capture().unwrap().await.unwrap();
        assert_eq!(out.result.unwrap_err(), CaptureError::NoDisplays);
    }
}
