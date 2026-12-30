//! The core's safety net for silent capture stops (#80): the session at the
//! screen has its agent connected, nothing pauses capture, and yet the core
//! has no capture target or makes no capture attempt. After
//! `capture_stall_ms` of awake time that is urgent `capture_failing` tamper
//! for the account.
//!
//! The service runs against the real instance with a scripted capture side
//! (`Scripted`), so a test can send the core exactly what a source would,
//! including what the IPC source sent before #79: an agent restarting in
//! the same session announced as connected again, but never as the capture
//! target. Every capture request is answered with a plain frame.
//!
//! The same harness covers the core's other "can't happen" branches (#206):
//! the capture side ending, the detector panicking and the image model
//! failing on every frame. Each must raise an urgent signal, never leave the
//! device heartbeating as if it were monitored.

// Shared with tests/e2e.rs; not every helper is used here.
#[allow(dead_code)]
mod e2e_support;

use e2e_support::*;
use faro_core::Clock as _;
use faro_platform::{Frame, PermissionState, PixelFormat, SessionChange};
use faro_proto::body::{EventBody, TamperSignal};
use faro_proto::{EventKind, Urgency};
use faro_service::runtime::{
    capture_stall_ms, AGENT_ABSENT_MS, ASKING_MAX_MS, MAX_PAUSE, NO_WAY_MAX_MS,
};
use faro_service::source::{BoxFuture, CaptureTarget, SessionStatus};
use faro_service::{
    FrameSource, PauseRequest, Phase, ServiceStatus, SourceCommand, SourceEvent, SourceIo,
};
use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::{mpsc, oneshot};

const ALEX: &str = "uid:501";
const BEA: &str = "uid:502";

/// A capture side that forwards what the test sends and answers every
/// capture request with one frame, a different picture each time (so the
/// detector's dedupe never skips the classifier). It returns, as no real
/// source does while the service runs, when `end` fires.
struct Scripted {
    /// What `capture_permission` says.
    permission: &'static str,
    events: mpsc::UnboundedReceiver<SourceEvent>,
    end: oneshot::Receiver<()>,
    /// Why every capture fails, while it does.
    fails: Fails,
    asked: Asked,
}

/// What the core asked of the capture side, in order.
type Asked = Arc<std::sync::Mutex<Vec<SourceCommand>>>;

type Fails = Arc<std::sync::Mutex<Option<String>>>;

/// Blocks whose brightness depends on `seed`, so that each seed has its own
/// dHash.
fn frame(seed: u32) -> Frame {
    let (w, h) = (64u32, 48u32);
    let mut px = Vec::with_capacity((w * h * 4) as usize);
    for y in 0..h {
        for x in 0..w {
            let v = ((x / 8 + y / 6) * 37 + seed * 101) % 251;
            px.extend_from_slice(&[v as u8, (v / 2) as u8, 255 - v as u8, 255]);
        }
    }
    Frame::new(w, h, PixelFormat::Rgba8, 0, px).expect("frame")
}

impl FrameSource for Scripted {
    fn run(self: Box<Self>, mut io: SourceIo) -> BoxFuture {
        let mut events = self.events;
        let mut end = self.end;
        let fails = self.fails;
        let asked = self.asked;
        Box::pin(async move {
            let mut open = true;
            let mut seed = 0;
            loop {
                tokio::select! {
                    _ = &mut end => return,
                    ev = events.recv(), if open => match ev {
                        Some(ev) => {
                            if io.events.send(ev).await.is_err() {
                                return;
                            }
                        }
                        None => open = false,
                    },
                    cmd = io.commands.recv() => match cmd.inspect(|c| asked.lock().unwrap().push(c.clone())) {
                        Some(SourceCommand::CaptureNow(_)) => {
                            seed += 1;
                            let answer = match fails.lock().unwrap().clone() {
                                Some(reason) => SourceEvent::CaptureFailed { reason },
                                None => SourceEvent::Frames(vec![frame(seed)]),
                            };
                            if io.events.send(answer).await.is_err() {
                                return;
                            }
                        }
                        Some(SourceCommand::ShowNotice { .. }) => {}
                        Some(SourceCommand::LockBelieved { .. }) => {}
                        Some(SourceCommand::Shutdown) | None => return,
                    },
                }
            }
        })
    }

    fn name(&self) -> &'static str {
        "scripted"
    }

    fn capture_permission(&self) -> &'static str {
        self.permission
    }
}

struct Setup {
    w: World,
    dev: Device,
    tx: mpsc::UnboundedSender<SourceEvent>,
    /// Makes the capture side return.
    end: Option<oneshot::Sender<()>>,
    fails: Fails,
    asked: Asked,
}

impl Setup {
    /// Cut the device off from the instance. These tests drive the device
    /// clock far beyond the instance's (which stays put), and the device's
    /// `ClockGuard` would rightly call a 10-minute skew in a heartbeat
    /// answer clock manipulation. Offline, the core still counts every
    /// tamper signal in its status.
    fn offline(&self) {
        self.w.gate.cut();
    }

    fn send(&self, ev: SourceEvent) {
        self.tx.send(ev).expect("source running");
    }

    fn sessions(&self, list: &[(&str, &str, bool)]) {
        self.send(SourceEvent::Sessions(
            list.iter()
                .map(|(id, account, active)| SessionStatus {
                    id: (*id).to_owned(),
                    account: (*account).to_owned(),
                    active: *active,
                    agent: true,
                    kind: None,
                })
                .collect(),
        ));
    }

    fn connected(&self, session: &str, account: &str) {
        self.send(SourceEvent::AgentConnected {
            session: session.to_owned(),
            account: account.to_owned(),
            agent_version: "test".to_owned(),
        });
    }

    fn disconnected(&self, session: &str, account: &str, expected: bool) {
        self.send(SourceEvent::AgentDisconnected {
            session: session.to_owned(),
            account: account.to_owned(),
            reason: "test".to_owned(),
            expected,
        });
    }

    /// What the agent says about its capture permission.
    async fn permission(&self, screen: PermissionState) {
        self.send(SourceEvent::Permission {
            screen,
            accessibility: None,
        });
        self.dev
            .wait("the permission in the status", |st| {
                st.permissions.screen_recording == Some(screen.into())
            })
            .await;
    }

    /// The same with what it says of the session's accessibility.
    #[cfg(target_os = "linux")]
    async fn accessibility(&self, on: Option<bool>) {
        self.send(SourceEvent::Permission {
            screen: PermissionState::NotRequired,
            accessibility: on,
        });
        self.dev
            .wait("the accessibility in the status", |st| {
                st.permissions.accessibility == on
            })
            .await;
    }

    /// A new agent is captured from (a login, a restart): what the last
    /// one said is forgotten.
    async fn new_agent(&self) {
        self.target(None);
        self.dev
            .wait("no target", |st| st.capture_account.is_none())
            .await;
        self.target(Some((ALEX, "alex")));
        self.dev
            .wait("a target", |st| st.capture_account.is_some())
            .await;
    }

    /// What the core last said of the locks of `session`.
    fn believed(&self, session: &str) -> Option<bool> {
        let asked = self.asked.lock().unwrap();
        asked.iter().rev().find_map(|c| match c {
            SourceCommand::LockBelieved {
                session: s,
                believed,
            } if s == session => Some(*believed),
            _ => None,
        })
    }

    /// Wait until that is `believed`.
    async fn wait_believed(&self, session: &str, believed: bool) {
        for _ in 0..200 {
            if self.believed(session) == Some(believed) {
                return;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        panic!("{session} is not told {believed}: {:?}", self.asked);
    }

    /// The only one logged in logs out.
    async fn log_out(&self, session: &str, account: &str) {
        self.disconnected(session, account, true);
        self.sessions(&[]);
        self.dev
            .wait("nobody logged in", |st| st.sessions == 0 && st.agents == 0)
            .await;
    }

    /// `account` logs in, the only one, in a session that is new.
    async fn log_in(&self, session: &str, account: &str) {
        self.sessions(&[(session, account, true)]);
        self.connected(session, account);
        self.target(Some((session, account)));
        self.dev
            .wait("capturing from the new login", |st| {
                st.capture_account.as_deref() == Some(account)
            })
            .await;
    }

    async fn capture(&self) {
        let n = self.dev.status().captures;
        self.dev
            .drive_until("a capture", |st| st.captures > n)
            .await;
    }

    /// Another app comes to the front, which brings a capture forward: a
    /// few seconds, not the minute or two that [`Setup::capture`] can take.
    async fn capture_of(&self, app: &str) {
        self.send(SourceEvent::Foreground {
            app: Some(faro_platform::AppInfo {
                id: app.to_owned(),
                name: None,
            }),
            title: None,
        });
        self.capture().await;
    }

    fn target(&self, t: Option<(&str, &str)>) {
        self.send(SourceEvent::CaptureTarget(t.map(|(session, account)| {
            CaptureTarget {
                session: session.to_owned(),
                account: account.to_owned(),
            }
        })));
    }
}

/// An endorsed, running device whose capture side is [`Scripted`], with
/// alex logged in at the screen, their agent connected and captured from.
async fn setup() -> Setup {
    setup_with(quiet_classifier(), None).await
}

/// [`setup`] as on Linux: the permission is the desktop's screen share.
async fn setup_screen_cast() -> Setup {
    setup_permission(
        quiet_classifier(),
        None,
        faro_service::screen_cast::PERMISSION,
    )
    .await
}

/// [`setup`] with this classifier and domain list.
async fn setup_with(
    classifier: Box<dyn faro_detect::Classifier>,
    domains: Option<faro_detect::DomainCategorizer>,
) -> Setup {
    let permission = faro_service::runtime::SCREEN_RECORDING;
    setup_permission(classifier, domains, permission).await
}

/// A capture side, what sends its events, and what makes it return.
fn scripted(
    permission: &'static str,
    fails: Fails,
    asked: Asked,
) -> (
    Box<Scripted>,
    mpsc::UnboundedSender<SourceEvent>,
    oneshot::Sender<()>,
) {
    let (tx, events) = mpsc::unbounded_channel();
    let (end_tx, end) = oneshot::channel();
    let source = Scripted {
        permission,
        events,
        end,
        fails,
        asked,
    };
    (Box::new(source), tx, end_tx)
}

async fn setup_permission(
    classifier: Box<dyn faro_detect::Classifier>,
    domains: Option<faro_detect::DomainCategorizer>,
    permission: &'static str,
) -> Setup {
    let w = World::new().await;
    let mut dev = w.enroll_device().await;
    dev.domains = domains;
    let fails = Fails::default();
    let asked = Asked::default();
    let (source, tx, end) = scripted(permission, fails.clone(), asked.clone());
    dev.start_with(classifier, source);
    dev.wait("awaiting endorsement", |s| {
        s.phase == Phase::AwaitingEndorsement
    })
    .await;
    w.endorse(&dev).await;
    dev.wait("running with boot sealed", |s| {
        s.phase == Phase::Running && s.last_seq.is_some()
    })
    .await;
    let s = Setup {
        w,
        dev,
        tx,
        end: Some(end),
        fails,
        asked,
    };
    s.sessions(&[(ALEX, "alex", true)]);
    s.connected(ALEX, "alex");
    s.target(Some((ALEX, "alex")));
    s.dev
        .wait("capturing from alex", |st| {
            st.capture_account.as_deref() == Some("alex")
        })
        .await;
    let n = s.dev.status().captures;
    s.dev.drive_until("a capture", |st| st.captures > n).await;
    s
}

/// The default capture mean is 60 s.
fn stall_ms() -> u64 {
    capture_stall_ms(60)
}

/// Move the device clock forward by `ms` in 500 ms steps (the core counts
/// awake time per tick, capped at 5 s), stopping early once `pred` holds.
async fn advance(
    dev: &Device,
    ms: u64,
    mut pred: impl FnMut(&ServiceStatus) -> bool,
) -> ServiceStatus {
    let mut driven = 0;
    loop {
        let st = dev.status();
        if pred(&st) || driven >= ms {
            return st;
        }
        dev.clock.advance(500);
        driven += 500;
        tokio::time::sleep(Duration::from_millis(3)).await;
    }
}

/// [`advance`] by `ms`, all of which the core counts as awake time: the
/// clock doesn't run on while the core is held up (it writes files and waits
/// for the disk), when a tick would count only 5 s of it. Not during a
/// member pause, which this would end.
async fn advance_counted(dev: &Device, ms: u64) -> ServiceStatus {
    let mut left = ms;
    while left > 0 {
        let step = left.min(2_000);
        advance(dev, step, |_| false).await;
        left -= step;
        // Answered by the core's own loop; without a pause it changes
        // nothing.
        dev.handle().resume().await;
    }
    dev.status()
}

/// Let the core take in what was just sent.
async fn settle() {
    tokio::time::sleep(Duration::from_millis(100)).await;
}

/// [`off_and_on`] once it has `n` at least: what is said last can still be
/// on its way into the event log, which takes as long as the disk does.
async fn off_and_on_of(n: usize, s: &Setup) -> Vec<EventBody> {
    for _ in 0..200 {
        let told = off_and_on(&s.w, &s.dev).await;
        if told.len() >= n {
            return told;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("not {n}: {:?}", off_and_on(&s.w, &s.dev).await);
}

/// The agent restarts and the core is told it connected again, but not
/// that it is the capture target (what the IPC source did before #79).
/// Raises `capture_failing` for alex once, after the stall threshold.
async fn restart_without_target(s: &Setup) -> ServiceStatus {
    let tampers = s.dev.status().tamper_events;
    s.disconnected(ALEX, "alex", false);
    s.connected(ALEX, "alex");
    s.sessions(&[(ALEX, "alex", true)]);
    s.dev
        .wait("no capture target", |st| {
            !st.agent_connected && st.agents == 1
        })
        .await;
    let st = advance(&s.dev, stall_ms() * 3, |st| st.tamper_events > tampers).await;
    assert!(
        st.tamper_events > tampers,
        "no tamper after {} ms without captures: {st:?}",
        stall_ms() * 3
    );
    st
}

/// Decrypt `dev`'s event `seq` as the ally.
async fn ally_body(w: &World, dev: &Device, seq: u64) -> EventBody {
    let item = w.event_item(&w.ally.session, dev, seq).await;
    serde_json::from_slice(
        &open_event(&item, dev, seq, &w.ally.id, &w.ally.keys.enc).expect("ally opens it"),
    )
    .expect("EventBody")
}

/// The #79 bug, reintroduced: the agent restarts in the same session and
/// the core never gets a capture target back. Before #80 nothing noticed;
/// now allies get an urgent alert naming the account, once, and the net
/// re-arms when captures resume.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_connected_agent_nothing_captures_from_is_tamper() {
    let mut s = setup().await;
    let captures = s.dev.status().captures;

    let st = restart_without_target(&s).await;
    assert_eq!(st.tamper_events, 1, "{st:?}");
    assert_eq!(st.captures, captures, "nothing was captured: {st:?}");
    let seq = s.dev.upload_all().await;
    let ev = s.w.feed_event(&s.w.ally.session, &s.dev, seq).await;
    assert_eq!((ev.kind, ev.urgency), (EventKind::Tamper, Urgency::Urgent));
    match ally_body(&s.w, &s.dev, seq).await {
        EventBody::Tamper {
            signal:
                TamperSignal::CaptureFailing {
                    consecutive_failures,
                    one_display: false,
                },
            account,
        } => {
            // The captures missed at the 60 s mean.
            assert_eq!(u64::from(consecutive_failures), stall_ms() / 60_000);
            assert_eq!(account.as_deref(), Some("alex"));
        }
        other => panic!("{other:?}"),
    }
    s.offline();

    // Reported once while it lasts.
    let st = advance(&s.dev, stall_ms() * 2, |_| false).await;
    assert_eq!(st.tamper_events, 1, "reported once: {st:?}");

    // Captures resume: no further alert, and a later stall is reported
    // again.
    s.target(Some((ALEX, "alex")));
    s.dev
        .drive_until("captures again", |st| st.captures > captures)
        .await;
    let st = advance(&s.dev, stall_ms() * 2, |_| false).await;
    assert_eq!(st.tamper_events, 1, "{st:?}");
    let st = restart_without_target(&s).await;
    assert_eq!(st.tamper_events, 2, "{st:?}");

    s.dev.shutdown().await;
}

/// No capture for well over the threshold, for reasons that are not
/// tamper: a member pause, a locked screen, the display asleep, fast user
/// switching (to another account and to the login window) and logging
/// out. None of them raises anything. At the end the same amount of time
/// with the #79 bug does, so the time driven was enough to notice.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn pauses_locks_logouts_and_user_switching_are_not_tamper() {
    use faro_ipc::status::CaptureState;
    let mut s = setup().await;
    s.offline();
    let long = stall_ms() * 2;
    let quiet = |st: &ServiceStatus| st.tamper_events > 0;

    // A member pause (allies are told with a `paused` event).
    s.dev
        .handle()
        .pause(PauseRequest {
            reason: None,
            duration: None,
        })
        .await;
    settle().await;
    let before = s.dev.status().captures;
    let st = advance(&s.dev, long, quiet).await;
    assert_eq!(st.tamper_events, 0, "paused: {st:?}");
    assert_eq!(st.captures, before, "nothing captured while paused: {st:?}");
    s.dev.handle().resume().await;
    s.dev
        .drive_until("captures after the pause", |st| st.captures > before)
        .await;

    // The screen locked, then the display asleep.
    for (start, end, state) in [
        (
            SessionChange::Locked,
            SessionChange::Unlocked,
            CaptureState::Locked,
        ),
        (
            SessionChange::DisplaySleep,
            SessionChange::DisplayWake,
            CaptureState::Idle,
        ),
    ] {
        s.send(SourceEvent::SessionChanged(start));
        // The clock stands still until the core knows: it would ask for the
        // next picture of the schedule otherwise.
        s.dev
            .wait("no captures", |st| st.capture.state == state)
            .await;
        let before = s.dev.status().captures;
        let st = advance(&s.dev, long, quiet).await;
        assert_eq!(st.tamper_events, 0, "{start:?}: {st:?}");
        assert_eq!(st.captures, before, "{start:?}: {st:?}");
        s.send(SourceEvent::SessionChanged(end));
        s.dev
            .drive_until("captures again", |st| st.captures > before)
            .await;
    }

    // Fast user switching: bea logs in and comes to the screen; captures
    // follow her.
    s.sessions(&[(ALEX, "alex", false), (BEA, "bea", true)]);
    s.connected(BEA, "bea");
    s.target(Some((BEA, "bea")));
    s.dev
        .wait("capturing from bea", |st| {
            st.capture_account.as_deref() == Some("bea")
        })
        .await;
    let st = advance(&s.dev, long, quiet).await;
    assert_eq!(st.tamper_events, 0, "switched to bea: {st:?}");

    // Switching to the login window: both sessions continue in the
    // background, nobody is at the screen.
    s.sessions(&[(ALEX, "alex", false), (BEA, "bea", false)]);
    s.target(None);
    s.dev
        .wait("no capture target", |st| !st.agent_connected)
        .await;
    let st = advance(&s.dev, long, quiet).await;
    assert_eq!(st.tamper_events, 0, "login window: {st:?}");

    // Both log out.
    s.disconnected(BEA, "bea", true);
    s.disconnected(ALEX, "alex", true);
    s.send(SourceEvent::Sessions(Vec::new()));
    s.dev
        .wait("no sessions or agents", |st| st.agents == 0)
        .await;
    let st = advance(&s.dev, long, quiet).await;
    assert_eq!(st.tamper_events, 0, "logged out: {st:?}");

    // Control: alex logs in again and the agent is never made the capture
    // target. That is noticed within the same time.
    s.sessions(&[(ALEX, "alex", true)]);
    s.connected(ALEX, "alex");
    s.dev.wait("alex's agent", |st| st.agents == 1).await;
    let st = advance(&s.dev, long, quiet).await;
    assert_eq!(st.tamper_events, 1, "the stall is noticed: {st:?}");

    s.dev.shutdown().await;
}

/// What the agent says about the session at the screen, resent as a real
/// agent does.
fn session_state(s: &Setup, idle_secs: u64, locked: bool) {
    s.send(SourceEvent::Session {
        idle_secs,
        locked,
        display_asleep: false,
    });
}

/// #192: a screen claimed locked while input keeps arriving (it never goes
/// idle) is someone at the computer: after a bounded stretch the claim is
/// no longer believed and capture resumes. Idle again, a lock is believed.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_locked_screen_in_use_is_not_believed_for_long() {
    use faro_ipc::status::CaptureState;
    use faro_ipc::CaptureReason;
    let s = setup().await;
    s.offline();
    session_state(&s, 0, true);
    let st = s
        .dev
        .wait("locked", |st| st.capture.state == CaptureState::Locked)
        .await;
    // When a picture was last asked for: nothing more is while the lock is
    // believed.
    let before = st.capture.last_attempt_ms;
    // The agent resending "locked, in use" every minute. The claim is
    // believed for ten minutes of awake time, which the core counts per
    // tick and caps at 5 s a tick: on a slow machine the test's clock
    // outruns the ticks and some of each minute isn't counted. So the clock
    // may run for up to an hour, and stops as soon as capture resumes.
    let mut st = s.dev.status();
    for _ in 0..60 {
        session_state(&s, 0, true);
        st = advance(&s.dev, 60_000, |st| {
            let locked = st.capture.state == CaptureState::Locked;
            assert!(
                !locked || st.capture.last_attempt_ms == before,
                "a picture behind a lock that is believed: {st:?}"
            );
            !locked
        })
        .await;
        if st.capture.state != CaptureState::Locked {
            break;
        }
    }
    assert_eq!(st.capture.state, CaptureState::Active, "{st:?}");
    // The picture asked for as capture resumes, answered. Not one more than
    // are counted by now ([`Setup::capture`]): when the core is held up for
    // a moment the clock runs on, and this one can be counted already.
    s.dev
        .drive_until("a capture after the lock", |st| {
            let c = &st.capture;
            c.last_attempt_ms > before && c.last_success_ms >= c.last_attempt_ms
        })
        .await;
    // The agent keeps the app back until it is told, so it is told before
    // the first picture is asked for. That one is for the resumed session,
    // and the only one for it. The clock may have run on to the next of the
    // schedule, at least 15 s later.
    let asked = std::mem::take(&mut *s.asked.lock().unwrap());
    let told = asked.iter().rposition(|c| {
        let session = ALEX.to_owned();
        *c == SourceCommand::LockBelieved {
            session,
            believed: false,
        }
    });
    let told = told.expect("the agent is told");
    let mut pictures = asked[told..].iter().filter_map(|c| match c {
        SourceCommand::CaptureNow(why) => Some(*why),
        _ => None,
    });
    assert_eq!(
        pictures.next(),
        Some(CaptureReason::SessionResumed),
        "{asked:?}"
    );
    assert!(
        pictures.all(|why| why == CaptureReason::Scheduled),
        "{asked:?}"
    );
    // Letting go of it for a moment forgives less than it adds, so the next
    // lock is no news and hides nothing either.
    advance(&s.dev, 60_000, |_| false).await;
    for locked in [false, true, false, true] {
        session_state(&s, 0, locked);
        settle().await;
        advance(&s.dev, 10_000, |_| false).await;
    }
    assert_eq!(s.believed(ALEX), None, "{:?}", s.asked);
    // Resending the claim does not restore it.
    session_state(&s, 0, true);
    settle().await;
    let n = s.dev.status().captures;
    let st = s.dev.drive_until("a capture", |st| st.captures > n).await;
    assert_eq!(st.capture.state, CaptureState::Active, "{st:?}");
    // It was a real lock, over a video, and KWin gives no picture behind it:
    // the service's own count of failed captures tells allies.
    let tampers = st.tamper_events;
    for _ in 0..5 {
        s.send(SourceEvent::CaptureFailed {
            reason: "no picture in time".into(),
        });
    }
    s.dev
        .wait("the failures told", |st| st.tamper_events == tampers + 1)
        .await;
    // Locked and idle: believed.
    session_state(&s, 400, true);
    s.dev
        .wait("locked again", |st| {
            st.capture.state == CaptureState::Locked
        })
        .await;
    s.wait_believed(ALEX, true).await;
}

/// A lock on a computer nobody touches, for as long as it likes: no
/// capture, and nobody is told anything.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn half_an_hour_locked_and_idle_is_quiet() {
    use faro_ipc::status::CaptureState;
    let s = setup().await;
    s.offline();
    s.send(SourceEvent::SessionChanged(SessionChange::Locked));
    session_state(&s, 0, true);
    s.dev
        .wait("locked", |st| st.capture.state == CaptureState::Locked)
        .await;
    let before = s.dev.status();
    for minute in 1..=30 {
        advance(&s.dev, 60_000, |_| false).await;
        session_state(&s, minute * 60, true);
        settle().await;
        let st = s.dev.status();
        assert_eq!(st.capture.state, CaptureState::Locked, "minute {minute}");
        assert_eq!(st.captures, before.captures, "minute {minute}");
    }
    let st = s.dev.status();
    assert_eq!(
        (st.capture_failures, st.tamper_events),
        (before.capture_failures, before.tamper_events),
        "{st:?}"
    );
    // Back at the computer.
    s.send(SourceEvent::SessionChanged(SessionChange::Unlocked));
    session_state(&s, 0, false);
    s.capture().await;
}

/// Letting go of a false lock for a moment every few minutes doesn't renew
/// it, and nor does starting the agent again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_lock_let_go_now_and_then_is_not_believed_for_ever() {
    use faro_ipc::status::CaptureState;
    let s = setup().await;
    s.offline();
    let mut disbelieved = false;
    'hour: for round in 0..12 {
        s.send(SourceEvent::SessionChanged(SessionChange::Locked));
        session_state(&s, 0, true);
        for _ in 0..5 {
            settle().await;
            if s.dev.status().capture.state == CaptureState::Active {
                disbelieved = true;
                break 'hour;
            }
            advance(&s.dev, 60_000, |_| false).await;
            session_state(&s, 0, true);
        }
        s.send(SourceEvent::SessionChanged(SessionChange::Unlocked));
        session_state(&s, 0, false);
        settle().await;
        if round == 0 {
            s.new_agent().await;
        }
    }
    assert!(disbelieved, "{:?}", s.dev.status());
    s.capture().await;
}

/// Switching to another session and back doesn't renew a false lock.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_false_lock_is_not_renewed_by_switching_sessions() {
    use faro_ipc::status::CaptureState;
    let s = setup().await;
    s.offline();
    let state = || s.dev.status().capture.state;
    let mut disbelieved = false;
    // As above, the clock may outrun what the core counts: up to an hour.
    for _ in 0..60 {
        session_state(&s, 0, true);
        settle().await;
        advance(&s.dev, 60_000, |st| {
            st.capture.state != CaptureState::Locked
        })
        .await;
        if state() == CaptureState::Active {
            disbelieved = true;
            break;
        }
    }
    assert!(disbelieved, "{:?}", s.dev.status());
    s.wait_believed(ALEX, false).await;

    s.sessions(&[(ALEX, "alex", false), (BEA, "bea", true)]);
    s.connected(BEA, "bea");
    s.target(Some((BEA, "bea")));
    s.dev
        .wait("capturing from bea", |st| {
            st.capture_account.as_deref() == Some("bea")
        })
        .await;
    // Bea's own locks owe nothing.
    session_state(&s, 0, true);
    s.dev
        .wait("bea's lock", |st| st.capture.state == CaptureState::Locked)
        .await;
    s.wait_believed(BEA, true).await;
    // Nobody keeps up its account now: what an agent starts with.
    s.wait_believed(ALEX, true).await;
    s.sessions(&[(ALEX, "alex", true), (BEA, "bea", false)]);
    s.target(Some((ALEX, "alex")));
    s.dev
        .wait("capturing from alex", |st| {
            st.capture_account.as_deref() == Some("alex")
        })
        .await;
    session_state(&s, 0, true);
    settle().await;
    assert_eq!(state(), CaptureState::Active);
    s.wait_believed(ALEX, false).await;
    s.capture().await;
}

/// An agent takes every lock for one that is believed until it is told
/// otherwise. So one that starts again in the same session, behind a lock
/// that isn't, is told so again, and before it is asked for a picture.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_agent_that_starts_again_is_told_again_of_a_false_lock() {
    let s = setup().await;
    s.offline();
    // As above, the clock may outrun what the core counts: up to an hour.
    for _ in 0..60 {
        session_state(&s, 0, true);
        settle().await;
        advance(&s.dev, 60_000, |_| s.believed(ALEX) == Some(false)).await;
        if s.believed(ALEX) == Some(false) {
            break;
        }
    }
    s.wait_believed(ALEX, false).await;

    // Whether or not the source says in between that there is no target.
    for says_none in [true, false] {
        s.disconnected(ALEX, "alex", false);
        if says_none {
            s.target(None);
        }
        s.dev
            .wait("no target", |st| st.capture_account.is_none())
            .await;
        s.wait_believed(ALEX, true).await;
        s.asked.lock().unwrap().clear();
        s.connected(ALEX, "alex");
        s.target(Some((ALEX, "alex")));
        session_state(&s, 0, true);
        s.wait_believed(ALEX, false).await;
        s.capture().await;
        let asked = s.asked.lock().unwrap();
        assert!(
            matches!(asked[0], SourceCommand::LockBelieved { .. }),
            "{asked:?}"
        );
    }
}

/// #192: the awake time a sleep claim is believed for is spent across
/// claims; only the machine really sleeping restores it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn sleep_claims_are_bounded_until_the_machine_sleeps() {
    use faro_ipc::status::CaptureState;
    let s = setup().await;
    s.offline();
    s.send(SourceEvent::SessionChanged(SessionChange::SystemSleep));
    s.dev
        .wait("asleep", |st| st.capture.state == CaptureState::Asleep)
        .await;
    let st = advance(&s.dev, 700_000, |st| {
        st.capture.state != CaptureState::Asleep
    })
    .await;
    assert_eq!(st.capture.state, CaptureState::Active, "{st:?}");
    // Wake and sleep again, without the machine sleeping: not believed.
    s.send(SourceEvent::SessionChanged(SessionChange::SystemWake));
    s.send(SourceEvent::SessionChanged(SessionChange::SystemSleep));
    settle().await;
    let st = advance(&s.dev, 5_000, |_| false).await;
    assert_eq!(st.capture.state, CaptureState::Active, "{st:?}");
    // The machine really sleeps (the service does not tick for a minute):
    // the next claim is believed.
    s.dev.clock.advance(60_000);
    settle().await;
    s.send(SourceEvent::SessionChanged(SessionChange::SystemSleep));
    s.dev
        .wait("asleep again", |st| {
            st.capture.state == CaptureState::Asleep
        })
        .await;
}

/// What [`Flaky`] does on its next frames.
const RATE: u8 = 0;
const PANIC_ONCE: u8 = 1;
const FAIL: u8 = 2;

/// An image model the test can make panic or fail.
struct Flaky {
    info: faro_detect::ModelInfo,
    mode: Arc<AtomicU8>,
}

impl Flaky {
    fn model() -> (Box<dyn faro_detect::Classifier>, Arc<AtomicU8>) {
        let mut info = faro_detect::Classifier::info(&faro_detect::NullClassifier::new()).clone();
        info.name = "flaky".into();
        info.version = "1.0.0".into();
        let mode = Arc::new(AtomicU8::new(RATE));
        let c = Flaky {
            info,
            mode: mode.clone(),
        };
        (Box::new(c), mode)
    }
}

impl faro_detect::Classifier for Flaky {
    fn info(&self) -> &faro_detect::ModelInfo {
        &self.info
    }

    fn classify(
        &mut self,
        _f: &Frame,
    ) -> Result<faro_detect::ImageScores, faro_detect::DetectError> {
        match self.mode.load(Ordering::SeqCst) {
            PANIC_ONCE => {
                self.mode.store(RATE, Ordering::SeqCst);
                panic!("the test model panics");
            }
            FAIL => Err(faro_detect::DetectError::Classifier(
                "the test model fails".into(),
            )),
            _ => Ok(faro_detect::ImageScores::empty()),
        }
    }
}

/// The signal of `dev`'s tamper event `seq`, as the ally reads it.
async fn tamper_at(w: &World, dev: &Device, seq: u64) -> TamperSignal {
    let ev = w.feed_event(&w.ally.session, dev, seq).await;
    assert_eq!((ev.kind, ev.urgency), (EventKind::Tamper, Urgency::Urgent));
    match ally_body(w, dev, seq).await {
        EventBody::Tamper { signal, .. } => signal,
        other => panic!("{other:?}"),
    }
}

/// #206: the capture side ends (as no source does while the service runs:
/// a panic). Allies get an urgent `integrity_failure`, and the service
/// stops with an error, so that launchd or the Service Control Manager
/// starts it again, rather than heartbeating `idle` with nothing captured.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_capture_side_ending_is_reported_and_stops_the_service() {
    let mut s = setup().await;
    let before = s.dev.status().last_seq.expect("boot");
    // What the Linux launcher of the agents goes by.
    let signals = s.dev.signals.clone().expect("signals");
    let stopping = tokio::spawn(async move { signals.stopping().await });
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(!stopping.is_finished(), "it runs");
    s.end
        .take()
        .expect("end")
        .send(())
        .expect("capture side running");
    let r = s.dev.exited().await;
    let told = tokio::time::timeout(Duration::from_secs(1), stopping).await;
    told.expect("told that the service stops").unwrap();
    assert!(
        matches!(r, Err(faro_service::ServiceError::CaptureStopped)),
        "{r:?}"
    );
    // The final upload on the way out took it to the instance.
    let tamper =
        s.w.feed_events(&s.w.ally.session)
            .await
            .into_iter()
            .find(|e| e.seq > before && e.kind == EventKind::Tamper)
            .expect("a tamper event after the capture side ended");
    assert_eq!(
        tamper_at(&s.w, &s.dev, tamper.seq).await,
        TamperSignal::IntegrityFailure {
            component: "capture driver (stopped)".into()
        }
    );
}

/// #206: the detector panics on a frame. Allies get an urgent
/// `integrity_failure`, the status says there is no image model now, and
/// captures go on from context with the domain list kept.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_detector_panic_is_reported_and_context_detection_goes_on() {
    use faro_detect::{Category, DomainCategorizerBuilder};
    let mut b = DomainCategorizerBuilder::new();
    b.add_domain("adult.test", Category::Adult).expect("domain");
    let (model, mode) = Flaky::model();
    let mut s = setup_with(model, Some(b.build().expect("list"))).await;
    assert!(s.dev.status().detection.model.is_some());
    let tampers = s.dev.status().tamper_events;

    mode.store(PANIC_ONCE, Ordering::SeqCst);
    let st = s
        .dev
        .drive_until("the panic reported", |st| st.tamper_events > tampers)
        .await;
    assert_eq!(st.detection.model, None, "{st:?}");
    assert!(
        st.detection
            .model_missing
            .as_deref()
            .is_some_and(|m| m.starts_with("image model (panicked)")),
        "{st:?}"
    );
    let seq = s.dev.upload_all().await;
    assert_eq!(
        tamper_at(&s.w, &s.dev, seq).await,
        TamperSignal::IntegrityFailure {
            component: "image model (panicked)".into()
        }
    );

    // Captures go on, and the domain list still flags an adult site.
    let n = st.captures;
    s.dev
        .drive_until("captures go on", |st| st.captures > n)
        .await;
    s.send(SourceEvent::Browser(faro_proto::body::BrowserContext {
        url: Some("https://adult.test/".into()),
        title: None,
        incognito: false,
    }));
    let flags = s.dev.status().flags;
    s.dev
        .drive_until("a flag from the domain list", |st| st.flags > flags)
        .await;
    s.dev.shutdown().await;
}

/// #206: the image model fails on every frame. Those frames are rated from
/// context (captures, not failed ones), and after the capture failure
/// threshold allies get an urgent `integrity_failure` naming the model,
/// once. When the model rates frames again the status says so.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_failing_model_is_a_model_fault_not_a_capture_failure() {
    let (model, mode) = Flaky::model();
    let mut s = setup_with(model, None).await;
    let tampers = s.dev.status().tamper_events;
    let captures = s.dev.status().captures;

    mode.store(FAIL, Ordering::SeqCst);
    // Five failed frames at the 60 s mean: well within half an hour. The
    // core raises the signal before it counts the fifth frame as a capture,
    // so wait for both.
    let st = advance(&s.dev, 30 * 60_000, |st| {
        st.tamper_events > tampers && st.captures >= captures + 5
    })
    .await;
    assert_eq!(st.tamper_events, tampers + 1, "{st:?}");
    assert_eq!(st.capture_failures, 0, "{st:?}");
    assert!(st.captures >= captures + 5, "{st:?}");
    assert!(
        st.detection
            .model_missing
            .as_deref()
            .is_some_and(|m| m.starts_with("image model (failing)")),
        "{st:?}"
    );
    let seq = s.dev.upload_all().await;
    assert_eq!(
        tamper_at(&s.w, &s.dev, seq).await,
        TamperSignal::IntegrityFailure {
            component: "image model (failing)".into()
        }
    );

    // Once while it lasts.
    let n = s.dev.status().captures;
    let st = advance(&s.dev, 30 * 60_000, |st| st.captures > n + 5).await;
    assert!(st.captures > n + 5, "{st:?}");
    assert_eq!(st.tamper_events, tampers + 1, "{st:?}");

    // The model rates again: the status clears.
    mode.store(RATE, Ordering::SeqCst);
    let st = advance(&s.dev, 10 * 60_000, |st| {
        st.detection.model_missing.is_none()
    })
    .await;
    assert_eq!(st.detection.model_missing, None, "{st:?}");
    s.dev.shutdown().await;
}

/// The account a `capture_failing` event `seq` names.
async fn failing_account(w: &World, dev: &Device, seq: u64) -> Option<String> {
    match ally_body(w, dev, seq).await {
        EventBody::Tamper {
            signal: TamperSignal::CaptureFailing { .. },
            account,
        } => account,
        other => panic!("{other:?}"),
    }
}

/// #255: capture failures are counted per capture target. alex's captures
/// fail until allies are told; after a switch to bea, her failures are
/// reported for her (before, alex's report kept hers quiet until a capture
/// worked), and switching back to alex doesn't report his again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn capture_failures_are_counted_per_capture_target() {
    let mut s = setup().await;
    let fail = |s: &Setup, n: usize| {
        for _ in 0..n {
            s.send(SourceEvent::CaptureFailed {
                reason: "test".into(),
            });
        }
    };
    fail(&s, 5);
    s.dev
        .wait("alex reported", |st| st.tamper_events == 1)
        .await;
    let seq = s.dev.upload_all().await;
    assert_eq!(
        failing_account(&s.w, &s.dev, seq).await.as_deref(),
        Some("alex")
    );

    s.sessions(&[(ALEX, "alex", false), (BEA, "bea", true)]);
    s.connected(BEA, "bea");
    s.target(Some((BEA, "bea")));
    let st = s
        .dev
        .wait("capturing from bea", |st| {
            st.capture_account.as_deref() == Some("bea")
        })
        .await;
    assert_eq!(
        st.capture.consecutive_failures, 0,
        "bea's own count: {st:?}"
    );
    fail(&s, 5);
    s.dev.wait("bea reported", |st| st.tamper_events == 2).await;
    let seq = s.dev.upload_all().await;
    assert_eq!(
        failing_account(&s.w, &s.dev, seq).await.as_deref(),
        Some("bea")
    );

    // Back to alex, whose run was reported: one more failure is not news.
    s.sessions(&[(ALEX, "alex", true), (BEA, "bea", false)]);
    s.target(Some((ALEX, "alex")));
    let st = s
        .dev
        .wait("capturing from alex", |st| {
            st.capture_account.as_deref() == Some("alex")
        })
        .await;
    assert_eq!(
        st.capture.consecutive_failures, 5,
        "alex's own count: {st:?}"
    );
    fail(&s, 1);
    settle().await;
    assert_eq!(s.dev.status().tamper_events, 2);
    s.dev.shutdown().await;
}

/// The desktop changed (a dock) and asks the member again. `ms` go by.
async fn asking_again(s: &Setup, ms: u64) -> ServiceStatus {
    // As the agent sends it.
    let e = faro_platform::PlatformError::Unavailable(
        faro_platform::screen_cast::ASKING_AFTER_CHANGE.into(),
    );
    *s.fails.lock().unwrap() = Some(e.to_string());
    advance(&s.dev, ms, |_| false).await
}

const MINUTE: u64 = 60_000;

/// The member has ten minutes to approve before allies hear of it, from the
/// agent (`wayland_token_lost`); the captures that fail meanwhile don't tell
/// them sooner (docs/LINUX.md §6.5).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn captures_that_wait_for_a_new_approval_are_not_capture_failing_yet() {
    let mut s = setup_screen_cast().await;
    s.offline();
    let st = asking_again(&s, ASKING_MAX_MS - MINUTE).await;
    assert_eq!(st.tamper_events, 0, "{st:?}");
    assert!(st.capture_failures > 5, "they are counted: {st:?}");
    assert!(st.capture.last_failure.is_some());

    // Time behind a lock isn't the member's to answer in.
    s.send(SourceEvent::SessionChanged(SessionChange::Locked));
    let locked = |locked, idle_secs| SourceEvent::Session {
        idle_secs,
        locked,
        display_asleep: false,
    };
    s.send(locked(true, 3_600));
    settle().await;
    let st = advance(&s.dev, ASKING_MAX_MS + MINUTE, |_| false).await;
    assert_eq!(st.tamper_events, 0, "{st:?}");
    s.send(SourceEvent::SessionChanged(SessionChange::Unlocked));
    s.send(locked(false, 0));
    settle().await;

    // Approved in time, and docked again after a while.
    *s.fails.lock().unwrap() = None;
    let enough = s.dev.status().captures + 12;
    let st = advance(&s.dev, 60 * MINUTE, |st| st.captures >= enough).await;
    assert!(st.captures >= enough, "{st:?}");
    let st = asking_again(&s, ASKING_MAX_MS - MINUTE).await;
    assert_eq!(st.tamper_events, 0, "{st:?}");

    // The service doesn't take the agent's word for longer than that.
    let st = advance(&s.dev, 20 * MINUTE, |st| st.tamper_events > 0).await;
    assert_eq!(st.tamper_events, 1, "{st:?}");
    s.dev.shutdown().await;
}

/// A monitor plugged in and out again and again hides nothing for longer.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_capture_or_two_in_between_give_no_more_time() {
    let mut s = setup_screen_cast().await;
    s.offline();
    // Captures have long worked, which doesn't count either.
    let long = s.dev.status().captures + 12;
    advance(&s.dev, 60 * MINUTE, |st| st.captures >= long).await;
    let st = asking_again(&s, ASKING_MAX_MS - MINUTE).await;
    assert_eq!(st.tamper_events, 0, "{st:?}");
    *s.fails.lock().unwrap() = None;
    let a_few = s.dev.status().captures + 3;
    advance(&s.dev, 60 * MINUTE, |st| st.captures >= a_few).await;
    asking_again(&s, ASKING_MAX_MS + 5 * MINUTE).await;
    s.dev.wait("told", |st| st.tamper_events == 1).await;
    s.dev.shutdown().await;
}

/// The ten minutes are the account's: logging out and in again gives no
/// others, and neither does logging in as somebody else in between.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_new_login_gives_no_more_time() {
    let mut s = setup_screen_cast().await;
    s.offline();
    let st = asking_again(&s, ASKING_MAX_MS - MINUTE).await;
    assert_eq!(st.tamper_events, 0, "{st:?}");

    s.log_out(ALEX, "alex").await;
    s.log_in(BEA, "bea").await;
    let st = asking_again(&s, ASKING_MAX_MS - MINUTE).await;
    assert_eq!(st.tamper_events, 0, "bea's own ten minutes: {st:?}");

    s.log_out(BEA, "bea").await;
    s.log_in("uid:501#2", "alex").await;
    advance(&s.dev, ASKING_MAX_MS, |st| st.tamper_events > 0).await;
    // The capture that raises it can be among the last of that time, and
    // the report is counted once it is committed.
    s.dev.wait("told", |st| st.tamper_events == 1).await;

    // Captures that work give the time back, also over two logins.
    *s.fails.lock().unwrap() = None;
    for (old, new) in [("uid:501#2", "uid:501#3"), ("uid:501#3", "uid:501#4")] {
        s.log_out(old, "alex").await;
        s.log_in(new, "alex").await;
        let enough = s.dev.status().captures + 6;
        let st = advance(&s.dev, 60 * MINUTE, |st| st.captures >= enough).await;
        assert!(st.captures >= enough, "{st:?}");
    }
    let before = s.dev.status().tamper_events;
    let st = asking_again(&s, ASKING_MAX_MS - MINUTE).await;
    assert_eq!(st.tamper_events, before, "{st:?}");
    s.dev.shutdown().await;
}

/// Nor does restarting the computer.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_restart_of_the_service_gives_no_more_time() {
    let mut s = setup_screen_cast().await;
    s.offline();
    let st = asking_again(&s, ASKING_MAX_MS - MINUTE).await;
    assert_eq!(st.tamper_events, 0, "{st:?}");

    s.dev.shutdown().await;
    let (source, tx, end) = scripted(
        faro_service::screen_cast::PERMISSION,
        s.fails.clone(),
        s.asked.clone(),
    );
    s.dev.start_with(quiet_classifier(), source);
    (s.tx, s.end) = (tx, Some(end));
    s.dev
        .wait("running again", |st| st.phase == Phase::Running)
        .await;
    s.log_in(ALEX, "alex").await;
    advance(&s.dev, ASKING_MAX_MS, |st| st.tamper_events > 0).await;
    s.dev.wait("told", |st| st.tamper_events == 1).await;
    s.dev.shutdown().await;
}

fn permission_off(permission: &str) -> TamperSignal {
    TamperSignal::PermissionRevoked {
        permission: permission.into(),
        never_granted: false,
    }
}

fn monitor_off() -> TamperSignal {
    TamperSignal::CaptureFailing {
        consecutive_failures: 3,
        one_display: true,
    }
}

impl Setup {
    /// An agent of `account` says that something is off, or that it isn't.
    fn says(&self, signal: TamperSignal, off: bool, account: &str) {
        let account = Some(account.to_owned());
        self.send(if off {
            SourceEvent::Tamper {
                signal,
                account,
                session: None,
            }
        } else {
            SourceEvent::Restored { signal, account }
        });
    }

    /// The service stops, and starts again with nothing left in memory.
    async fn restart(&mut self) {
        self.dev.shutdown().await;
        let permission = faro_service::screen_cast::PERMISSION;
        let (source, tx, end) = scripted(permission, self.fails.clone(), self.asked.clone());
        self.dev.start_with(quiet_classifier(), source);
        (self.tx, self.end) = (tx, Some(end));
        self.dev
            .wait("running again", |st| st.phase == Phase::Running)
            .await;
    }
}

fn off_of(signal: TamperSignal, account: &str) -> EventBody {
    EventBody::Tamper {
        signal,
        account: Some(account.to_owned()),
    }
}

fn on_of(signal: TamperSignal, account: &str) -> EventBody {
    EventBody::restored(&signal, Some(account.to_owned()))
}

/// What only an agent sees come back is passed on, once, for the account
/// that was told of, and only when it was.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn back_on_is_said_only_of_what_was_reported() {
    let mut s = setup_screen_cast().await;
    let extension = || permission_off("gnome_shell_extension");
    // A new agent says what it finds; nobody was told of any of it.
    for signal in [
        extension(),
        permission_off("gnome_shell_extension_unavailable"),
        permission_off("kwin_script"),
        permission_off("kwin_screenshot"),
        permission_off("accessibility"),
        monitor_off(),
        TamperSignal::WaylandTokenLost,
    ] {
        s.says(signal, false, "alex");
    }
    settle().await;
    advance(&s.dev, 2_000, |_| false).await;
    assert_eq!(off_and_on(&s.w, &s.dev).await, []);

    s.says(extension(), true, "alex");
    s.says(monitor_off(), true, "alex");
    s.dev.wait("both", |st| st.tamper_events == 2).await;
    // Another account's agent, and another condition, end nothing.
    s.says(extension(), false, "bea");
    s.says(
        permission_off("gnome_shell_extension_unavailable"),
        false,
        "alex",
    );
    settle().await;
    advance(&s.dev, 61_000, |_| false).await;
    let mut told = vec![off_of(extension(), "alex"), off_of(monitor_off(), "alex")];
    assert_eq!(off_and_on(&s.w, &s.dev).await, told);

    s.says(monitor_off(), false, "alex");
    s.says(monitor_off(), false, "alex");
    settle().await;
    told.push(on_of(monitor_off(), "alex"));
    assert_eq!(off_and_on_of(3, &s).await, told);
    assert!(!told.contains(&on_of(extension(), "alex")));
    s.dev.shutdown().await;
}

/// The agent switches the session's accessibility on when it starts, so on
/// Linux one that says "off" first says something: once, whatever is
/// restarted, until it is on again.
#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn accessibility_that_stays_off_is_reported_once_on_linux() {
    let mut s = setup_screen_cast().await;
    let off = || permission_off("accessibility");
    // Not known yet: nothing to say.
    s.accessibility(None).await;
    s.accessibility(Some(false)).await;
    s.dev
        .wait("it is reported", |st| st.tamper_events == 1)
        .await;
    let mut told = vec![off_of(off(), "alex")];
    assert_eq!(off_and_on(&s.w, &s.dev).await, told);
    // The next agent couldn't switch it on either.
    s.new_agent().await;
    advance(&s.dev, 400_000, |_| false).await;
    s.accessibility(Some(false)).await;
    settle().await;
    assert_eq!(off_and_on(&s.w, &s.dev).await, told);
    // And the one after that could.
    s.new_agent().await;
    s.accessibility(Some(true)).await;
    settle().await;
    advance(&s.dev, 61_000, |_| false).await;
    told.push(on_of(off(), "alex"));
    assert_eq!(off_and_on_of(2, &s).await, told);
    s.dev.shutdown().await;
}

/// The last word allies get is the true one, however fast it comes and goes,
/// and it doesn't become one event for every change.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn what_comes_and_goes_ends_with_the_truth() {
    let mut s = setup_screen_cast().await;
    let extension = || permission_off("gnome_shell_extension");
    for _ in 0..5 {
        s.says(extension(), true, "alex");
        s.says(extension(), false, "alex");
    }
    s.says(extension(), true, "alex");
    s.dev.wait("off", |st| st.tamper_events == 1).await;
    settle().await;
    advance(&s.dev, 61_000, |_| false).await;
    let off = || off_of(extension(), "alex");
    let on = || on_of(extension(), "alex");
    assert_eq!(off_and_on(&s.w, &s.dev).await, [off()], "still off");

    // Off and on again, both within the time a repeat is left out in.
    s.says(extension(), true, "alex");
    s.dev.wait("off again", |st| st.tamper_events == 2).await;
    s.says(extension(), false, "alex");
    settle().await;
    advance(&s.dev, 30_000, |_| false).await;
    assert_eq!(off_and_on(&s.w, &s.dev).await, [off(), off()], "not yet");
    advance(&s.dev, 31_000, |_| false).await;
    settle().await;
    assert_eq!(off_and_on_of(3, &s).await, [off(), off(), on()]);
    // And off at once: no longer a repeat.
    s.says(extension(), true, "alex");
    s.dev
        .wait("off once more", |st| st.tamper_events == 3)
        .await;
    assert_eq!(off_and_on(&s.w, &s.dev).await, [off(), off(), on(), off()]);
    s.dev.shutdown().await;
}

/// What a member can take away on KDE is told, and that it is back.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn what_was_taken_away_on_kde_is_told_and_ended() {
    let mut s = setup_screen_cast().await;
    let both = [
        permission_off("kwin_script"),
        permission_off("kwin_screenshot"),
    ];
    for signal in both.clone() {
        s.says(signal, true, "alex");
    }
    s.dev.wait("both", |st| st.tamper_events == 2).await;
    settle().await;
    advance(&s.dev, 61_000, |_| false).await;
    for signal in both.clone() {
        s.says(signal, false, "alex");
    }
    settle().await;
    let [script, screenshot] = both;
    assert_eq!(
        off_and_on_of(4, &s).await,
        [
            off_of(script.clone(), "alex"),
            off_of(screenshot.clone(), "alex"),
            on_of(script, "alex"),
            on_of(screenshot, "alex"),
        ]
    );
    s.dev.shutdown().await;
}

/// The agent that reported it is gone, and so is the service that heard it:
/// the next agent finds the extension on, and the alert is cleared.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_condition_outlives_the_agent_and_the_service() {
    let mut s = setup_screen_cast().await;
    let extension = || permission_off("gnome_shell_extension");
    s.says(extension(), true, "alex");
    s.says(TamperSignal::WaylandTokenLost, true, "alex");
    s.dev.wait("both", |st| st.tamper_events == 2).await;
    // Seen on again, too soon to be said.
    s.says(extension(), false, "alex");
    settle().await;
    s.restart().await;
    s.log_in("logind:9", "alex").await;
    advance(&s.dev, 2_000, |_| false).await;
    s.says(TamperSignal::WaylandTokenLost, false, "alex");
    settle().await;
    advance(&s.dev, 2_000, |_| false).await;
    assert_eq!(
        off_and_on_of(4, &s).await,
        [
            off_of(extension(), "alex"),
            off_of(TamperSignal::WaylandTokenLost, "alex"),
            on_of(extension(), "alex"),
            on_of(TamperSignal::WaylandTokenLost, "alex"),
        ]
    );
    // Said, so forgotten.
    s.restart().await;
    s.log_in("logind:10", "alex").await;
    s.says(extension(), false, "alex");
    settle().await;
    assert_eq!(off_and_on(&s.w, &s.dev).await.len(), 4);
    s.dev.shutdown().await;
}

/// A desktop Faro can't capture: allies are told that, once, and not also
/// that captures fail there. Another session says what it always did, and a
/// capture that works ends it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_unsupported_desktop_is_one_signal() {
    let mut s = setup_screen_cast().await;
    const HYPR: &str = "logind:7";
    const GNOME: &str = "logind:8";
    let unsupported = || TamperSignal::UnsupportedDesktop {
        desktop: "Hyprland".into(),
    };
    s.log_out(ALEX, "alex").await;
    *s.fails.lock().unwrap() = Some("wayland/Hyprland: no capture".into());
    // Bea works on another desktop meanwhile; her session isn't at the screen.
    s.sessions(&[(HYPR, "alex", true), (GNOME, "bea", false)]);
    s.connected(HYPR, "alex");
    s.connected(GNOME, "bea");
    s.send(SourceEvent::Tamper {
        signal: unsupported(),
        account: Some("alex".into()),
        session: Some(HYPR.into()),
    });
    s.target(Some((HYPR, "alex")));
    s.dev.wait("told", |st| st.tamper_events == 1).await;
    let told = [off_of(unsupported(), "alex")];
    assert_eq!(off_and_on(&s.w, &s.dev).await, told);
    s.offline();
    const HOUR: u64 = 60 * MINUTE;
    let before = s.dev.status().capture_failures;
    let st = advance(&s.dev, HOUR, |st| st.capture_failures > before + 12).await;
    assert!(st.capture_failures > before + 12, "{st:?}");
    assert_eq!(st.tamper_events, 1, "one cause, one signal");

    // The other session's failures count as ever.
    s.sessions(&[(HYPR, "alex", false), (GNOME, "bea", true)]);
    s.target(Some((GNOME, "bea")));
    let st = advance(&s.dev, HOUR, |st| st.tamper_events > 1).await;
    assert_eq!(st.tamper_events, 2, "bea's failures: {st:?}");

    // Hers work again, which says nothing of alex's.
    *s.fails.lock().unwrap() = None;
    let n = s.dev.status().captures;
    advance(&s.dev, HOUR, |st| st.captures > n + 1).await;
    // Alex's desktop can be captured after all, and then it fails.
    s.sessions(&[(HYPR, "alex", true), (GNOME, "bea", false)]);
    s.target(Some((HYPR, "alex")));
    let n = s.dev.status().captures;
    advance(&s.dev, HOUR, |st| st.captures > n + 12).await;
    *s.fails.lock().unwrap() = Some("broken".into());
    let st = advance(&s.dev, HOUR, |st| st.tamper_events > 2).await;
    assert_eq!(st.tamper_events, 3, "alex's failures: {st:?}");
    s.dev.shutdown().await;
}

fn hyprland() -> TamperSignal {
    TamperSignal::UnsupportedDesktop {
        desktop: "Hyprland".into(),
    }
}

/// Why a capture fails on a desktop that offers no way, as the agent sends it.
fn no_way() -> String {
    let e = faro_platform::PlatformError::Unavailable(format!(
        "wayland/Hyprland: only the desktop's screen share is left: {}: \
         the desktop's portal has no screen cast: version: No such interface",
        faro_platform::screen_cast::NO_WAY_TO_SHARE
    ));
    format!("capture failed: {e}")
}

impl Setup {
    /// `n` captures fail for this reason, and are counted.
    async fn fail(&self, n: u64, reason: &str) {
        let before = self.dev.status().capture_failures;
        for _ in 0..n {
            self.send(SourceEvent::CaptureFailed {
                reason: reason.to_owned(),
            });
        }
        self.dev
            .wait("the failures", |st| st.capture_failures >= before + n)
            .await;
    }
}

/// The agent says that a desktop offers no way only once that has lasted a
/// minute. More captures than are ever reported can fail in that minute, and
/// allies are still told one thing.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn captures_that_fail_before_the_verdict_add_nothing_to_it() {
    let mut s = setup_screen_cast().await;
    // The first comes before the portal has said anything.
    s.fail(1, "capture failed: the screen has not been shared yet")
        .await;
    s.fail(7, &no_way()).await;
    s.says(hyprland(), true, "alex");
    s.dev.wait("told", |st| st.tamper_events > 0).await;
    s.fail(7, &no_way()).await;
    let told = off_and_on(&s.w, &s.dev).await;
    assert_eq!(told, [off_of(hyprland(), "alex")], "one cause, one signal");

    // They are in the status all the same, with the reason.
    let st = s.dev.status();
    assert_eq!(st.capture_failures, 15, "{st:?}");
    assert_eq!(st.capture.consecutive_failures, 1, "{st:?}");
    let last = st.capture.last_failure.expect("a failure").reason;
    assert!(last.contains("no way to share the screen"), "{last}");

    advance(&s.dev, 61_000, |_| false).await;
    s.capture().await;
    settle().await;
    assert_eq!(
        off_and_on(&s.w, &s.dev).await,
        [off_of(hyprland(), "alex"), on_of(hyprland(), "alex")]
    );
    s.dev.shutdown().await;
}

fn all_failing(consecutive_failures: u32) -> TamperSignal {
    TamperSignal::CaptureFailing {
        consecutive_failures,
        one_display: false,
    }
}

/// An agent that never says what it is about to say hides nothing for longer
/// than three minutes, and a capture that works, a lock or a new agent gives
/// it no more.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_verdict_that_never_comes_is_capture_failing_after_three_minutes() {
    let mut s = setup_screen_cast().await;
    s.offline();
    *s.fails.lock().unwrap() = Some(no_way());
    let before = s.dev.status().capture_failures;
    let st = advance(&s.dev, 30 * MINUTE, |st| st.capture_failures > before).await;
    assert_eq!(st.capture_failures, before + 1, "{st:?}");
    s.fail(9, &no_way()).await;
    // The time counts while the session is in use.
    let st = advance_counted(&s.dev, NO_WAY_MAX_MS / 2).await;
    assert_eq!(st.tamper_events, 0, "{st:?}");
    let locked = |locked, idle_secs| SourceEvent::Session {
        idle_secs,
        locked,
        display_asleep: false,
    };
    s.send(SourceEvent::SessionChanged(SessionChange::Locked));
    s.send(locked(true, 3_600));
    settle().await;
    let st = advance(&s.dev, 2 * NO_WAY_MAX_MS, |_| false).await;
    assert_eq!(st.tamper_events, 0, "{st:?}");
    s.send(SourceEvent::SessionChanged(SessionChange::Unlocked));
    s.send(locked(false, 0));
    settle().await;
    s.fail(1, &no_way()).await;
    s.new_agent().await;
    let st = advance_counted(&s.dev, NO_WAY_MAX_MS / 2 - 5_000).await;
    assert_eq!(st.tamper_events, 0, "{st:?}");
    assert_eq!(st.capture.consecutive_failures, 0, "{st:?}");

    // At the first capture that fails after that: those before it count too.
    advance_counted(&s.dev, 10_000).await;
    let before = s.dev.status().capture_failures;
    s.fail(1, &no_way()).await;
    s.dev.wait("told", |st| st.tamper_events == 1).await;
    let st = s.dev.status();
    assert!(st.capture.consecutive_failures >= 12, "{st:?}");
    assert!(st.capture_failures > before, "{st:?}");

    // Captures work for a while, and then it is the same again.
    *s.fails.lock().unwrap() = None;
    let enough = st.captures + 12;
    let st = advance(&s.dev, 60 * MINUTE, |st| st.captures >= enough).await;
    assert_eq!(st.tamper_events, 1, "{st:?}");
    s.fail(5, &no_way()).await;
    s.dev.wait("told at once", |st| st.tamper_events == 2).await;
    s.dev.shutdown().await;
}

/// `ms` go by, with a capture every ten seconds that fails because the
/// desktop offers no way.
async fn no_way_for(s: &Setup, ms: u64) {
    for _ in 0..ms / 10_000 {
        s.fail(1, &no_way()).await;
        advance_counted(&s.dev, 10_000).await;
    }
}

/// The three minutes are the account's too: someone who logs out before they
/// are over goes on with what is left of them, also when the computer was
/// restarted or somebody else logged in meanwhile.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_new_login_gives_a_desktop_without_a_way_no_more_time() {
    let mut s = setup_screen_cast().await;
    s.offline();
    *s.fails.lock().unwrap() = Some(no_way());
    let login = |n: u32| format!("uid:501#{n}");
    s.log_out(ALEX, "alex").await;
    for n in 0..6 {
        s.log_in(&login(n), "alex").await;
        no_way_for(&s, 150_000).await;
        settle().await;
        // Two and a half minutes went by in the first; from the second on
        // there is half a minute, then none.
        let st = s.dev.status();
        assert_eq!(st.tamper_events, u64::from(n), "login {n}: {st:?}");
        s.log_out(&login(n), "alex").await;
    }

    let before = s.dev.status().tamper_events;
    s.log_in(BEA, "bea").await;
    no_way_for(&s, 150_000).await;
    settle().await;
    let st = s.dev.status();
    assert_eq!(st.tamper_events, before, "bea's own: {st:?}");
    s.log_out(BEA, "bea").await;

    s.restart().await;
    let before = s.dev.status().tamper_events;
    s.log_in(&login(7), "alex").await;
    s.fail(5, &no_way()).await;
    s.dev
        .wait("told at once", |st| st.tamper_events == before + 1)
        .await;
    s.log_out(&login(7), "alex").await;
    s.log_in("uid:502#2", "bea").await;
    no_way_for(&s, 40_000).await;
    s.fail(5, &no_way()).await;
    s.dev
        .wait("bea's were kept too", |st| st.tamper_events == before + 2)
        .await;
    s.dev.shutdown().await;
}

/// Someone whose desktop offers no way logs in to it day after day. The
/// agent says so each time after a hundred seconds, and that is all allies
/// hear: the time it takes isn't added up, and what fails after it doesn't
/// count towards it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_agent_that_reports_its_desktop_has_the_time_for_it_at_every_login() {
    let mut s = setup_screen_cast().await;
    s.offline();
    *s.fails.lock().unwrap() = Some(no_way());
    s.log_out(ALEX, "alex").await;
    let mut before = s.dev.status().tamper_events;
    for n in 1..=5 {
        let session = format!("uid:501#{n}");
        s.log_in(&session, "alex").await;
        no_way_for(&s, 100_000).await;
        assert_eq!(s.dev.status().tamper_events, before, "login {n}");
        s.says(hyprland(), true, "alex");
        s.dev
            .wait("told", |st| st.tamper_events == before + 1)
            .await;
        no_way_for(&s, 200_000).await;
        settle().await;
        let st = s.dev.status();
        assert_eq!(st.tamper_events, before + 1, "login {n}: {st:?}");
        // The five of a `capture_failing` would be here.
        assert_eq!(st.capture.consecutive_failures, 0, "login {n}: {st:?}");
        s.log_out(&session, "alex").await;
        if n == 3 {
            s.restart().await;
        }
        before = s.dev.status().tamper_events;
    }
    s.dev.shutdown().await;
}

/// A compositor that dies or says nothing fails with other words, and is
/// reported at the fifth capture as ever: also when the desktop had no way
/// the moment before, whose failures are not among the five.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn other_failures_count_as_ever_beside_those_of_a_desktop_without_a_way() {
    let mut s = setup_screen_cast().await;
    let gone = "capture failed: wayland/Hyprland: no connection to the compositor: gone";
    s.fail(9, &no_way()).await;
    s.fail(4, gone).await;
    s.fail(9, &no_way()).await;
    settle().await;
    assert_eq!(s.dev.status().tamper_events, 0);
    s.fail(1, gone).await;
    s.dev.wait("told", |st| st.tamper_events == 1).await;
    assert_eq!(
        off_and_on(&s.w, &s.dev).await,
        [off_of(all_failing(5), "alex")]
    );
    s.dev.shutdown().await;
}

/// Captures failed for another reason first, and allies heard that. That the
/// desktop offers no way tells them nothing new, however many agents say it.
/// What ends it is what would have ended the other report: a capture that
/// works for the account, here at the next login and after a restart of the
/// service, and "back on" names what they were told.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_verdict_after_capture_failing_is_not_a_second_alert() {
    let mut s = setup_screen_cast().await;
    // Also those the service asks for itself.
    *s.fails.lock().unwrap() = Some(no_way());
    s.fail(5, "capture failed: the compositor hasn't answered yet")
        .await;
    s.dev.wait("told", |st| st.tamper_events == 1).await;
    s.says(hyprland(), true, "alex");
    settle().await;
    s.new_agent().await;
    s.says(hyprland(), true, "alex");
    s.fail(12, &no_way()).await;
    advance(&s.dev, 61_000, |_| false).await;
    s.says(hyprland(), true, "alex");
    s.fail(12, "capture failed: something else").await;
    settle().await;
    let mut told = vec![off_of(all_failing(5), "alex")];
    assert_eq!(off_and_on(&s.w, &s.dev).await, told);

    s.log_out(ALEX, "alex").await;
    *s.fails.lock().unwrap() = None;
    s.restart().await;
    // Bea's captures end nothing of alex's.
    s.log_in(BEA, "bea").await;
    s.capture().await;
    settle().await;
    assert_eq!(off_and_on(&s.w, &s.dev).await, told);
    s.log_out(BEA, "bea").await;
    s.log_in("uid:501#2", "alex").await;
    s.capture().await;
    settle().await;
    told.push(on_of(all_failing(5), "alex"));
    assert_eq!(off_and_on(&s.w, &s.dev).await, told, "once, and only that");

    // Said, so forgotten; and from here on all is as at the start.
    s.capture().await;
    s.fail(5, "capture failed: something else").await;
    s.dev.wait("told again", |st| st.tamper_events > 0).await;
    told.push(off_of(all_failing(5), "alex"));
    assert_eq!(off_and_on(&s.w, &s.dev).await, told);
    s.dev.shutdown().await;
}

/// A capture works for a moment and then they fail again, all within the
/// minute in which "back on" waits: it is not said, and what is off stays off.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_capture_that_works_for_a_moment_after_a_late_verdict_is_not_back_on() {
    let mut s = setup_screen_cast().await;
    let broken = "capture failed: broken";
    *s.fails.lock().unwrap() = Some(broken.to_owned());
    s.fail(5, broken).await;
    s.says(hyprland(), true, "alex");
    settle().await;
    *s.fails.lock().unwrap() = None;
    let at = s.dev.clock.mono_ms();
    s.capture_of("editor").await;
    let took = s.dev.clock.mono_ms() - at;
    assert!(took < 30_000, "the minute isn't over: {took}");
    *s.fails.lock().unwrap() = Some(broken.to_owned());
    s.fail(5, broken).await;
    settle().await;
    advance(&s.dev, 3 * MINUTE, |_| false).await;
    settle().await;
    // Within the first report's minute the same is left out as a repeat, and
    // told again after it, as captures still fail.
    let told = off_and_on_of(2, &s).await;
    assert_eq!(told.len(), 2, "{told:?}");
    assert_eq!(told[0], off_of(all_failing(5), "alex"));
    let EventBody::Tamper {
        signal: TamperSignal::CaptureFailing { .. },
        ..
    } = &told[1]
    else {
        panic!("{told:?}");
    };

    // It is over once, when it is.
    *s.fails.lock().unwrap() = None;
    let enough = s.dev.status().captures + 12;
    s.offline();
    let st = advance(&s.dev, 60 * MINUTE, |st| st.captures >= enough).await;
    assert!(st.captures >= enough, "{st:?}");
    let seen = std::fs::read_to_string(s.dev.state_dir.join("permissions.json")).unwrap();
    assert!(!seen.contains("told_as_capture_failing"), "{seen}");
    s.dev.shutdown().await;
}

/// The late verdict was one session's, and then captures fail in another of
/// the account's too: allies know of both by the same name, and "back on" is
/// said once.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn failing_captures_of_two_sessions_are_back_on_once() {
    let mut s = setup_screen_cast().await;
    let broken = "capture failed: broken";
    *s.fails.lock().unwrap() = Some(broken.to_owned());
    s.fail(5, broken).await;
    // The minute in which a repeat is left out begins when the report is
    // committed, which can be a while after its failures were counted.
    s.dev.wait("told", |st| st.tamper_events == 1).await;
    s.says(hyprland(), true, "alex");
    settle().await;
    advance(&s.dev, 61_000, |_| false).await;
    s.log_out(ALEX, "alex").await;
    s.log_in("uid:501#2", "alex").await;
    s.fail(5, broken).await;
    s.dev.wait("told again", |st| st.tamper_events == 2).await;
    advance(&s.dev, 61_000, |_| false).await;
    let failed = off_and_on(&s.w, &s.dev).await;
    assert_eq!(failed.len(), 2, "{failed:?}");

    *s.fails.lock().unwrap() = None;
    for n in 0..12 {
        s.capture_of(&format!("app{n}")).await;
    }
    settle().await;
    advance(&s.dev, 61_000, |_| false).await;
    settle().await;
    let told = off_and_on(&s.w, &s.dev).await;
    assert_eq!(told[2..], [on_of(all_failing(5), "alex")], "{told:?}");
    s.dev.shutdown().await;
}

/// The same within one session: "back on" at the first capture that works,
/// and captures that fail after it are news at the usual fifth.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn after_a_late_verdict_a_capture_that_works_starts_afresh() {
    let mut s = setup_screen_cast().await;
    s.fail(5, "capture failed: the compositor hasn't answered yet")
        .await;
    s.says(hyprland(), true, "alex");
    s.fail(3, &no_way()).await;
    *s.fails.lock().unwrap() = Some(no_way());
    advance(&s.dev, 61_000, |_| false).await;
    *s.fails.lock().unwrap() = None;
    s.capture().await;
    settle().await;
    let mut told = vec![
        off_of(all_failing(5), "alex"),
        on_of(all_failing(5), "alex"),
    ];
    assert_eq!(off_and_on(&s.w, &s.dev).await, told);
    s.fail(4, "capture failed: broken").await;
    settle().await;
    assert_eq!(off_and_on(&s.w, &s.dev).await, told);
    s.fail(1, "capture failed: broken").await;
    s.dev.wait("told again", |st| st.tamper_events == 2).await;
    told.push(off_of(all_failing(5), "alex"));
    assert_eq!(off_and_on(&s.w, &s.dev).await, told);
    s.dev.shutdown().await;
}

/// A login to a desktop that can be captured ends it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_capture_ends_an_unsupported_desktop() {
    let mut s = setup_screen_cast().await;
    let unsupported = || TamperSignal::UnsupportedDesktop {
        desktop: "Hyprland".into(),
    };
    s.says(unsupported(), true, "alex");
    s.dev.wait("told", |st| st.tamper_events == 1).await;
    advance(&s.dev, 61_000, |_| false).await;
    s.capture().await;
    settle().await;
    assert_eq!(
        off_and_on(&s.w, &s.dev).await,
        [off_of(unsupported(), "alex"), on_of(unsupported(), "alex")]
    );
    s.dev.shutdown().await;
}

/// The ally reads in the report which kind of session each stretch of the day
/// was in, as the service has it, and the status says it too.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_report_names_the_kind_of_each_session() {
    use faro_proto::report::DesktopSession;
    let mut s = setup().await;
    let gnome = || Some(DesktopSession::new("wayland", "gnome"));
    let hypr = || Some(DesktopSession::new("wayland", "Hypr\u{202e}land"));
    let x11 = || Some(DesktopSession::new("x11", "XFCE"));
    let session = |id: &str, account: &str, active, kind| SessionStatus {
        id: id.to_owned(),
        account: account.to_owned(),
        active,
        agent: true,
        kind,
    };
    // Each for a second at least. The kind can be known later than the
    // session, and change with a new login of the same account.
    let sessions = [
        (vec![session(ALEX, "alex", true, None)], None),
        (vec![session(ALEX, "alex", true, gnome())], Some(ALEX)),
        (vec![session(ALEX, "alex", true, gnome())], Some(ALEX)),
        (vec![session(ALEX, "alex", true, hypr())], Some(ALEX)),
        (
            vec![
                session(ALEX, "alex", false, hypr()),
                session(BEA, "bea", true, x11()),
            ],
            Some(BEA),
        ),
    ];
    for (list, target) in sessions {
        s.send(SourceEvent::Sessions(list));
        if target == Some(BEA) {
            s.connected(BEA, "bea");
            s.target(Some((BEA, "bea")));
        }
        settle().await;
        s.dev.clock.advance(1_000);
        settle().await;
    }
    let st = s.dev.status();
    let kinds: Vec<_> = st.session_list.iter().map(|s| s.kind.clone()).collect();
    assert_eq!(kinds, [hypr(), x11()]);

    assert!(s.dev.handle().close_report().await);
    let report = s.w.report(&s.dev, Duration::from_secs(20)).await;
    let mut told: Vec<_> = report
        .timeline
        .iter()
        .filter_map(|t| Some((t.account.clone()?, t.session.clone())))
        .collect();
    told.dedup();
    let of = |account: &str, kind| (account.to_owned(), kind);
    assert_eq!(
        told,
        [
            of("alex", None),
            of("alex", gnome()),
            of("alex", hypr()),
            of("bea", x11())
        ]
    );
    assert_eq!(
        told[2].1.as_ref().unwrap().to_string(),
        "Hyprland on Wayland"
    );
    s.dev.shutdown().await;
}

/// A lost share is made up for by a session that needs none and is captured.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_capture_that_needs_no_share_ends_a_lost_one() {
    let mut s = setup_screen_cast().await;
    let lost = || TamperSignal::WaylandTokenLost;
    s.says(lost(), true, "alex");
    s.dev.wait("lost", |st| st.tamper_events == 1).await;
    s.new_agent().await;
    s.permission(PermissionState::NotRequired).await;
    advance(&s.dev, 61_000, |_| false).await;
    s.capture().await;
    settle().await;
    assert_eq!(
        off_and_on(&s.w, &s.dev).await,
        [off_of(lost(), "alex"), on_of(lost(), "alex")]
    );
    s.dev.shutdown().await;
}

/// #255: an agent killed again and again (each time it comes back within
/// seconds, so no absence is long enough to report) is urgent
/// `agent_killed_repeatedly` once the kill-loop threshold is reached, once.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_agent_killed_again_and_again_is_reported_once() {
    let mut s = setup().await;
    let threshold = faro_service::config::CaptureConfig::default().agent_kill_threshold;
    for _ in 0..threshold + 2 {
        s.disconnected(ALEX, "alex", false);
        s.connected(ALEX, "alex");
        s.target(Some((ALEX, "alex")));
        settle().await;
    }
    let st = s
        .dev
        .wait("the kill loop reported", |st| st.tamper_events >= 1)
        .await;
    settle().await;
    assert_eq!(s.dev.status().tamper_events, 1, "once: {st:?}");
    let seq = s.dev.upload_all().await;
    let mut found = None;
    for e in s.w.feed_events(&s.w.ally.session).await {
        if e.seq <= seq && e.kind == EventKind::Tamper {
            found = Some(tamper_at(&s.w, &s.dev, e.seq).await);
        }
    }
    match found {
        Some(TamperSignal::AgentKilledRepeatedly { count, .. }) => assert!(count >= threshold),
        other => panic!("{other:?}"),
    }
    s.dev.shutdown().await;
}

/// #255: a pause asked for without an end still ends, after
/// `MAX_PAUSE`, and a session without an agent during it is still
/// reported.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn every_pause_ends_and_absence_is_counted_during_it() {
    use faro_ipc::status::CaptureState;
    let mut s = setup().await;
    s.offline();
    let started = s
        .dev
        .handle()
        .pause(PauseRequest {
            reason: None,
            duration: None,
        })
        .await;
    assert!(started, "the paused event committed");
    let st = s
        .dev
        .wait("paused", |st| st.capture.state == CaptureState::Paused)
        .await;
    assert!(st.capture.paused_until_ms.is_some(), "{st:?}");

    // alex's agent goes away during the pause: still reported.
    s.disconnected(ALEX, "alex", false);
    s.send(SourceEvent::Sessions(vec![SessionStatus {
        id: ALEX.into(),
        account: "alex".into(),
        active: true,
        agent: false,
        kind: None,
    }]));
    let st = advance(&s.dev, AGENT_ABSENT_MS * 2, |st| st.agent_missing).await;
    assert!(st.agent_missing, "{st:?}");

    // The pause ends by itself.
    s.dev
        .clock
        .advance(u64::try_from(MAX_PAUSE.as_millis()).expect("fits") + 60_000);
    s.dev
        .wait("the pause over", |st| {
            st.capture.state != CaptureState::Paused
        })
        .await;
    s.dev.shutdown().await;
}

/// The Linux screen share: an account that granted it once is not reported
/// as having turned it off by an agent that doesn't know yet (every new
/// portal agent, until its token has restored the share), nor by a session
/// that needs no permission (X11, KDE through KWin). Declining it is
/// reported, also by a new agent that first didn't know; and it is reported
/// back on once a capture works in a session that needs none, not before.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn only_a_declined_screen_share_is_a_revocation() {
    use PermissionState::{Denied, Granted, NotDetermined, NotRequired};
    let mut s = setup_screen_cast().await;
    s.permission(Granted).await;
    s.capture().await;

    // The next login: not known yet, then restored.
    s.new_agent().await;
    s.permission(NotDetermined).await;
    s.permission(Granted).await;
    // KWin takes over from the portal.
    s.permission(NotRequired).await;
    s.capture().await;
    // A login to an X11 session.
    s.new_agent().await;
    s.permission(NotRequired).await;
    s.capture().await;
    assert_eq!(off_and_on(&s.w, &s.dev).await, []);

    let account = Some("alex".to_owned());
    let revoked = EventBody::Tamper {
        signal: TamperSignal::PermissionRevoked {
            permission: "screen_cast".into(),
            never_granted: false,
        },
        account: account.clone(),
    };
    s.new_agent().await;
    s.permission(NotDetermined).await;
    s.permission(Denied).await;
    s.dev.wait("tamper event", |st| st.tamper_events >= 1).await;
    // KWin answers again, or so the agent hopes: nothing was captured yet.
    s.permission(NotRequired).await;
    assert_eq!(
        off_and_on(&s.w, &s.dev).await,
        std::slice::from_ref(&revoked)
    );
    s.capture().await;
    s.capture().await;
    let restored = EventBody::Restored {
        signal: "permission_revoked".into(),
        permission: Some("screen_cast".into()),
        one_display: false,
        account,
    };
    assert_eq!(off_and_on(&s.w, &s.dev).await, [revoked, restored]);
    s.dev.shutdown().await;
}
