//! The blocker against a fake instance and a fake core: the inbox key, a
//! list fetched and applied, an unblock waiting across a restart, events
//! handed over at least once, a removed state reported, and the list in
//! force asked for once more after a start.

use super::*;
use crate::client::{ClientOptions, DeviceCredentials};
use axum::http::{header, StatusCode};
use axum::routing::{get, put};
use axum::Router;
use faro_core::loosening::RequestKind;
use faro_core::ManualClock;
use faro_crypto::{seal_block_list, seal_block_list_with_screen, Recipient};
use faro_platform::synthetic::ManualBootClock;
use faro_proto::block::{device_recipient, BlockList, SealedBlockList};
use faro_proto::keys::Signed;
use faro_proto::screen::{BlockScreen, ART_ENGRAVINGS};
use faro_proto::{DeviceId, Hash32, InstanceId, SignPublicKey, UserId};
use std::sync::Mutex;

const T0: i64 = 1_800_000_000_000;
const HOUR: u64 = 3_600_000;
const WAIT: Duration = Duration::from_secs(10);

/// What the fake instance holds.
#[derive(Default)]
struct Instance {
    inbox_keys: Vec<DeviceInboxKeyUpload>,
    list: Option<SealedBlockList>,
    fetches: usize,
}

type Shared = Arc<Mutex<Instance>>;

async fn serve(shared: Shared) -> url::Url {
    let (a, b) = (shared.clone(), shared);
    let app = Router::new()
        .route(
            faro_proto::api::DEVICE_INBOX_KEY_PATH,
            put(move |body: axum::body::Bytes| {
                let a = a.clone();
                async move {
                    let k: DeviceInboxKeyUpload = serde_json::from_slice(&body).unwrap();
                    a.lock().unwrap().inbox_keys.push(k);
                    axum::response::Response::builder()
                        .status(204)
                        .header(
                            header::DATE,
                            httpdate::fmt_http_date(std::time::SystemTime::now()),
                        )
                        .body(axum::body::Body::empty())
                        .unwrap()
                }
            }),
        )
        .route(
            faro_proto::api::DEVICE_BLOCK_LIST_PATH,
            get(move || {
                let b = b.clone();
                async move {
                    let mut i = b.lock().unwrap();
                    i.fetches += 1;
                    match &i.list {
                        Some(l) => (StatusCode::OK, serde_json::to_string(l).unwrap()),
                        None => (StatusCode::NOT_FOUND, "{}".to_owned()),
                    }
                }
            }),
        );
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
    url::Url::parse(&format!("http://{addr}/")).unwrap()
}

/// A device, its member and its instance.
struct Fx {
    _tmp: tempfile::TempDir,
    dir: StateDir,
    enrollment: Arc<Enrollment>,
    device: Arc<SigningKey>,
    member: SigningKey,
    clock: ManualClock,
    boot: ManualBootClock,
    instance: Shared,
    base: url::Url,
    status: StatusTx,
}

impl Fx {
    async fn new() -> Fx {
        let tmp = tempfile::tempdir().unwrap();
        let dir = StateDir::open(tmp.path().join("state")).unwrap();
        let member = SigningKey::generate();
        let instance = Shared::default();
        let base = serve(instance.clone()).await;
        let enrollment = Arc::new(Enrollment {
            instance_url: base.to_string(),
            instance_id: InstanceId::new("inst_a"),
            instance_name: "A".into(),
            instance_identity_pubkey: SignPublicKey([1; 32]),
            device_id: DeviceId::new("dev_d"),
            device_token: "t".into(),
            member_id: UserId::new("usr_m"),
            member_sign_pubkey: member.public(),
            device_name: "Laptop".into(),
            enrolled_at_ms: 1,
            link_proof_sent: false,
        });
        Fx {
            _tmp: tmp,
            dir,
            enrollment,
            device: Arc::new(SigningKey::generate()),
            member,
            clock: ManualClock::new(T0, 0),
            boot: ManualBootClock::new(HOUR),
            instance,
            base,
            status: StatusTx::new().0,
        }
    }

    /// Load the blocker (a service start) and run it.
    fn start(&self) -> Running {
        let client = InstanceClient::new(
            self.base.clone(),
            Arc::new(self.clock.clone()),
            &ClientOptions::default(),
        )
        .unwrap()
        .with_device(DeviceCredentials::new(
            self.enrollment.device_id.clone(),
            "t",
            self.device.clone(),
        ));
        let (control, control_rx) = mpsc::channel(64);
        let (b, links) = Blocker::load(BlockerParts {
            dir: self.dir.clone(),
            enrollment: self.enrollment.clone(),
            device_key: self.device.clone(),
            client,
            clock: Arc::new(self.clock.clone()),
            boot: Arc::new(self.boot.clone()),
            status: self.status.clone(),
            gate: IdentityGate::new_open(),
            control,
            tick: Duration::from_millis(20),
        })
        .unwrap();
        let (stop, stop_rx) = watch::channel(false);
        let task = tokio::spawn(b.run(stop_rx));
        Running {
            links,
            control_rx,
            stop,
            task,
        }
    }

    fn inbox_key(&self) -> faro_proto::EncPublicKey {
        self.instance
            .lock()
            .unwrap()
            .inbox_keys
            .last()
            .unwrap()
            .body
            .inbox_pubkey
    }

    async fn wait_for_inbox_key(&self) {
        let deadline = Instant::now() + WAIT;
        while self.instance.lock().unwrap().inbox_keys.is_empty() {
            assert!(
                Instant::now() < deadline,
                "the inbox key was never published"
            );
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    }

    /// The member's browser saves the list after `prev`, sealed to the
    /// device's published inbox key.
    fn save_list(
        &self,
        prev: Option<&SealedBlockList>,
        sites: &[&str],
        delay_secs: u32,
    ) -> SealedBlockList {
        self.save_list_with_art(prev, sites, delay_secs, None)
    }

    /// [`Fx::save_list`], with the member's block screen of the art set
    /// `art` and no words, when there is one.
    fn save_list_with_art(
        &self,
        prev: Option<&SealedBlockList>,
        sites: &[&str],
        delay_secs: u32,
        art: Option<&str>,
    ) -> SealedBlockList {
        let (version, prev_hash) = prev.map_or((1, Hash32::ZERO), |p| (p.version + 1, p.hash));
        let list: Signed<BlockList> = self.member.endorse(BlockList {
            instance_id: self.enrollment.instance_id.clone(),
            member_id: self.enrollment.member_id.clone(),
            version,
            prev_hash,
            issued_at_ms: T0,
            delay_secs,
            categories: vec!["gambling".into()],
            sites: sites.iter().map(|s| s.to_string()).collect(),
            allowed: vec![],
        });
        let screen = art.map(|art| {
            self.member.endorse(BlockScreen {
                instance_id: list.body.instance_id.clone(),
                member_id: list.body.member_id.clone(),
                list_version: list.body.version,
                list_hash: list.body.hash(),
                passage: String::new(),
                reference: String::new(),
                source: String::new(),
                art: art.into(),
            })
        });
        let sealed = seal_block_list_with_screen(
            &list,
            screen.as_ref(),
            &[Recipient {
                user_id: device_recipient(&self.enrollment.device_id),
                pubkey: self.inbox_key(),
            }],
        )
        .unwrap();
        self.instance.lock().unwrap().list = Some(sealed.clone());
        sealed
    }
}

struct Running {
    links: BlockLinks,
    control_rx: mpsc::Receiver<Control>,
    stop: watch::Sender<bool>,
    task: tokio::task::JoinHandle<()>,
}

impl Running {
    /// The heartbeat answered, naming `version`.
    async fn heartbeat(&self, fx: &Fx, version: Option<u64>) {
        self.links
            .tx
            .send(BlockMsg::Heartbeat {
                sent_boot_ms: fx.boot.read().boot_ms,
                server_time_ms: fx.clock.wall_ms(),
                block_list_version: version,
            })
            .await
            .unwrap();
    }

    /// The next events the blocker hands the core, with the reply.
    async fn events(&mut self) -> (Vec<EventRequest>, oneshot::Sender<BTreeSet<String>>) {
        loop {
            match tokio::time::timeout(WAIT, self.control_rx.recv()).await {
                Ok(Some(Control::BlockEvents(e, done))) => return (e, done),
                Ok(Some(_)) => continue,
                other => panic!("no events: {}", other.is_ok()),
            }
        }
    }

    /// Commit everything handed over.
    async fn commit(&mut self) -> Vec<EventRequest> {
        let (e, done) = self.events().await;
        done.send(e.iter().map(|e| e.id.clone()).collect()).unwrap();
        e
    }

    async fn filter_until(
        &self,
        what: &str,
        f: impl Fn(&EffectiveFilter) -> bool,
    ) -> EffectiveFilter {
        let mut rx = self.links.filter.clone();
        let found = match tokio::time::timeout(WAIT, rx.wait_for(|x| f(x))).await {
            Ok(Ok(v)) => Some(v.clone()),
            _ => None,
        };
        found.unwrap_or_else(|| {
            panic!(
                "timed out waiting for {what}: {:?}",
                *self.links.filter.borrow()
            )
        })
    }

    /// Wait until the member's words and art are, or are not, there.
    async fn words_until(&self, what: &str, there: bool) -> Option<BlockWords> {
        let mut rx = self.links.words.clone();
        let found = match tokio::time::timeout(WAIT, rx.wait_for(|w| w.is_some() == there)).await {
            Ok(Ok(w)) => w.clone(),
            _ => panic!("timed out waiting for {what}"),
        };
        found
    }

    async fn stop(self) -> mpsc::Receiver<Control> {
        let _ = self.stop.send(true);
        tokio::time::timeout(WAIT, self.task)
            .await
            .unwrap()
            .unwrap();
        self.control_rx
    }
}

fn blocks(f: &EffectiveFilter, site: &str) -> bool {
    f.config.block.iter().any(|s| s == site)
}

#[tokio::test]
async fn the_inbox_key_is_made_once_and_published_at_every_start() {
    let fx = Fx::new().await;
    let r = fx.start();
    fx.wait_for_inbox_key().await;
    let first = fx.instance.lock().unwrap().inbox_keys[0].clone();
    assert_eq!(first.body.device_id, fx.enrollment.device_id);
    verify_signed(&fx.device.public(), &first).unwrap();
    assert!(fx.dir.exists(INBOX_KEY_FILE));
    r.stop().await;
    // The next start publishes the same key again.
    fx.instance.lock().unwrap().inbox_keys.clear();
    let r = fx.start();
    fx.wait_for_inbox_key().await;
    assert_eq!(fx.instance.lock().unwrap().inbox_keys[0], first);
    r.stop().await;
}

#[tokio::test]
async fn a_list_is_applied_and_an_unblock_waits_across_a_restart() {
    let fx = Fx::new().await;
    let mut r = fx.start();
    fx.wait_for_inbox_key().await;
    assert_eq!(
        *r.links.applied.borrow(),
        None,
        "no list, no block_list_applied"
    );
    let f = r.links.filter.borrow().clone();
    assert_eq!(f.list_version, None);
    assert!(f.config.block.is_empty());
    assert_eq!(f.config.instance_host.as_deref(), Some("127.0.0.1"));

    // Version 1: blocked at once, announced normal.
    let v1 = fx.save_list(None, &["a.example", "b.example"], 24 * 3600);
    r.heartbeat(&fx, Some(1)).await;
    let f = r
        .filter_until("list 1", |f| f.list_version == Some(1))
        .await;
    assert!(blocks(&f, "b.example"));
    assert!(f.config.categories.contains(&Category::Gambling));
    assert_eq!(*r.links.applied.borrow(), Some(1));
    let e = r.commit().await;
    assert_eq!(e.len(), 1);
    assert_eq!(e[0].kind, RequestKind::Tightened);
    assert_eq!(event_urgency(&e[0]), Urgency::Normal);

    // Version 2 unblocks b.example: urgent request, still blocked.
    fx.save_list(Some(&v1), &["a.example"], 24 * 3600);
    r.heartbeat(&fx, Some(2)).await;
    let e = r.commit().await;
    assert_eq!(e[0].kind, RequestKind::LoosenRequested);
    assert_eq!(event_urgency(&e[0]), Urgency::Urgent);
    assert_eq!(*r.links.applied.borrow(), Some(2));
    assert!(blocks(&r.links.filter.borrow(), "b.example"));
    let st = fx.status.read(|s| s.blocking.clone());
    assert_eq!(st.list_version, Some(2));
    assert_eq!(st.waiting.len(), 1);
    assert!(st.waiting[0].remaining_ms <= 24 * HOUR);

    // Half an hour on the boot clock; the wall clock set on two days.
    fx.boot.advance(HOUR / 2);
    fx.clock.jump_wall(48 * 3_600_000);
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(blocks(&r.links.filter.borrow(), "b.example"));
    let mut control_rx = r.stop().await;
    assert!(control_rx.try_recv().is_err(), "nothing else was sent");

    // The computer restarts. Until it reaches its instance the delay is
    // paused, whatever the clocks say.
    fx.boot.reboot(Some("boot-1".into()), 1000);
    fx.clock.jump_wall(-48 * 3_600_000);
    let mut r = fx.start();
    fx.wait_for_inbox_key().await;
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(blocks(&r.links.filter.borrow(), "b.example"));
    assert_eq!(
        *r.links.applied.borrow(),
        Some(2),
        "kept across the restart"
    );
    // (The inbox key's answer carried the instance's time, which ends the
    // pause; the time credited is only what both clocks agree on.) Wait for
    // the pause to end before moving the boot clock: time that passes on
    // it while paused is not credited, so the unblock would never come due.
    let deadline = Instant::now() + WAIT;
    while fx.status.read(|s| s.blocking.clock_paused) {
        assert!(Instant::now() < deadline, "the delay stayed paused");
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    let st = fx.status.read(|s| s.blocking.clone());
    assert_eq!(st.waiting.len(), 1);
    let left = st.waiting[0].remaining_ms;
    assert!(left > 0 && left <= 24 * HOUR - HOUR / 2, "{left}");

    // Once the boot clock has made up the rest, it applies, announced
    // normal, and the filter lets it through.
    fx.boot.advance(left);
    let f = r
        .filter_until("the unblock", |f| !blocks(f, "b.example"))
        .await;
    assert!(blocks(&f, "a.example"));
    let e = r.commit().await;
    assert_eq!(e[0].kind, RequestKind::LoosenApplied);
    assert_eq!(event_urgency(&e[0]), Urgency::Normal);
    assert!(fx.status.read(|s| s.blocking.waiting.is_empty()));
    r.stop().await;
}

/// Events stay in the saved state until the core says they are in the
/// outbox: none answered (the service stopped first), none lost.
#[tokio::test]
async fn events_the_core_did_not_commit_are_sent_again() {
    let fx = Fx::new().await;
    let mut r = fx.start();
    fx.wait_for_inbox_key().await;
    fx.save_list(None, &["a.example"], 0);
    r.heartbeat(&fx, Some(1)).await;
    let (first, done) = r.events().await;
    // The core couldn't commit any of them.
    done.send(BTreeSet::new()).unwrap();
    let (again, done) = r.events().await;
    assert_eq!(
        again.iter().map(|e| &e.id).collect::<Vec<_>>(),
        first.iter().map(|e| &e.id).collect::<Vec<_>>()
    );
    // A crash before the answer: the next start sends them once more.
    drop(done);
    drop(r.stop().await);
    let mut r = fx.start();
    let (third, done) = r.events().await;
    assert_eq!(third.len(), first.len());
    done.send(third.iter().map(|e| e.id.clone()).collect())
        .unwrap();
    tokio::time::sleep(Duration::from_millis(100)).await;
    let mut rx = r.stop().await;
    while let Ok(c) = rx.try_recv() {
        assert!(
            !matches!(c, Control::BlockEvents(..)),
            "sent after being committed"
        );
    }
    let saved: BlockState = fx.dir.read_json(BLOCK_STATE_FILE).unwrap().unwrap();
    assert!(!saved.has_events());
}

#[tokio::test]
async fn a_list_not_sealed_to_this_device_is_refused_and_the_key_published_again() {
    let fx = Fx::new().await;
    let r = fx.start();
    fx.wait_for_inbox_key().await;
    let sealed = seal_block_list(
        &fx.member.endorse(BlockList {
            instance_id: fx.enrollment.instance_id.clone(),
            member_id: fx.enrollment.member_id.clone(),
            version: 1,
            prev_hash: Hash32::ZERO,
            issued_at_ms: T0,
            delay_secs: 0,
            categories: vec![],
            sites: vec!["a.example".into()],
            allowed: vec![],
        }),
        &[Recipient {
            user_id: fx.enrollment.member_id.clone(),
            pubkey: EncryptionKeypair::generate().public(),
        }],
    )
    .unwrap();
    fx.instance.lock().unwrap().list = Some(sealed);
    r.heartbeat(&fx, Some(1)).await;
    let deadline = Instant::now() + WAIT;
    while fx.instance.lock().unwrap().inbox_keys.len() < 2 {
        assert!(Instant::now() < deadline, "the key was not published again");
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    assert_eq!(*r.links.applied.borrow(), None);
    // The status follows the instance's answer, so it can still say the
    // key is unpublished for a moment after the instance has it.
    let st = loop {
        let st = fx.status.read(|s| s.blocking.clone());
        if st.inbox_key_published {
            break st;
        }
        assert!(Instant::now() < deadline, "the status never said so");
        tokio::time::sleep(Duration::from_millis(5)).await;
    };
    assert!(st.list_warning.is_some());
    r.stop().await;
}

#[tokio::test]
async fn a_removed_state_is_reported() {
    let fx = Fx::new().await;
    let r = fx.start();
    fx.wait_for_inbox_key().await;
    drop(r.stop().await);
    fx.dir.remove(BLOCK_STATE_FILE).unwrap();
    let mut r = fx.start();
    match tokio::time::timeout(WAIT, r.control_rx.recv()).await {
        Ok(Some(Control::Tamper(TamperSignal::IntegrityFailure { component }))) => {
            assert!(component.contains("missing"), "{component}");
        }
        _ => panic!("no tamper"),
    }
    r.stop().await;
    // A fresh device (no inbox key yet) reports nothing.
    let fx = Fx::new().await;
    let mut r = fx.start();
    fx.wait_for_inbox_key().await;
    assert!(r.control_rx.try_recv().is_err());
    r.stop().await;
}

/// A build from before 0.8.0 kept no block screen: it took the list and
/// saved it without the picture that came with it. The build that starts
/// on that state holds the latest version, and still gets the picture:
/// once per start it asks for the list in force again.
#[tokio::test]
async fn a_state_saved_without_its_screen_gets_it_after_a_start() {
    let fx = Fx::new().await;
    let mut r = fx.start();
    fx.wait_for_inbox_key().await;
    fx.save_list_with_art(None, &["a.example"], 24 * 3600, Some(ART_ENGRAVINGS));
    r.heartbeat(&fx, Some(1)).await;
    let w = r.words_until("the picture", true).await.unwrap();
    assert_eq!(w.art, ART_ENGRAVINGS);
    assert_eq!(fx.instance.lock().unwrap().fetches, 1);
    assert_eq!(r.commit().await.len(), 1, "list 1 announced");
    // It was fetched since this start, so it isn't asked for again.
    r.heartbeat(&fx, Some(1)).await;
    tokio::time::sleep(Duration::from_millis(100)).await;
    drop(r.stop().await);
    assert_eq!(fx.instance.lock().unwrap().fetches, 1);

    // As the older build saved it: the list, and no screen.
    let mut saved: serde_json::Value = fx.dir.read_json(BLOCK_STATE_FILE).unwrap().unwrap();
    assert!(saved.as_object_mut().unwrap().remove("screen").is_some());
    fx.dir.write_json(BLOCK_STATE_FILE, &saved).unwrap();

    let r = fx.start();
    assert_eq!(*r.links.words.borrow(), None, "no screen in the state");
    assert_eq!(*r.links.applied.borrow(), Some(1));
    // Nothing is fetched before the instance names the version it holds.
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(fx.instance.lock().unwrap().fetches, 1);
    r.heartbeat(&fx, Some(1)).await;
    let w = r.words_until("the picture again", true).await.unwrap();
    assert_eq!(w.art, ART_ENGRAVINGS);
    assert_eq!(*r.links.applied.borrow(), Some(1));
    // Once per start: later heartbeats and ticks fetch nothing.
    r.heartbeat(&fx, Some(1)).await;
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(fx.instance.lock().unwrap().fetches, 2);
    // The same list announced nothing.
    let mut control = r.stop().await;
    while let Ok(c) = control.try_recv() {
        assert!(
            !matches!(c, Control::BlockEvents(..)),
            "the same list was announced"
        );
    }

    // The screen is saved with the list: there at the next start, before
    // any answer from the instance.
    let r = fx.start();
    assert!(r.links.words.borrow().is_some());
    r.stop().await;
}
