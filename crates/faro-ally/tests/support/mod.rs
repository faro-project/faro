//! The world Faro Ally's core is tested in: the real instance
//! (`faro-server`, built by its own integration-test harness and served on
//! 127.0.0.1) and the real push relay (`faro-push-relay`, with a recording
//! sender where Apple and Google would be). The core talks to both with its
//! real HTTP client.

#![allow(dead_code)] // Not every test binary uses every helper.

use faro_ally::{
    AppInfo, BioAvailability, BioDevice, BioError, BioMethod, Biometrics, Core, CoreError,
    CoreOptions, Event, Events, MemorySecrets, PushToken, PushTokens, TokenFuture,
};
use faro_proto::push::{PushEnvironment, PushPlatform};
use faro_proto::{EventKind, Urgency, UserId};
use faro_push_relay::handle::{HandleKey, HandleKeys};
use faro_push_relay::sender::{RecordingSender, Sender};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

#[path = "../../../../server/tests/common/mod.rs"]
pub mod server;

pub use server::{Ally, TestApp, TestDevice};

pub const ALLY_EMAIL: &str = "pat@elsewhere.net";
pub const LABEL: &str = "Faro Ally on Pat's Mac";
pub const APNS_TOKEN: &str = "00fc13adff785122b4ad28809a3420982341241421348097878e577c991de8f0";
/// What a device seals and uploads. Never to be seen in a notification.
pub const BODY: &[u8] = b"{\"url\":\"https://very-secret.example/page\"}";

/// The relay on 127.0.0.1.
pub struct Relay {
    pub url: String,
    pub apns: Arc<RecordingSender>,
}

pub async fn relay() -> Relay {
    let apns = Arc::new(RecordingSender::new());
    let state = faro_push_relay::AppState::new(faro_push_relay::RelayParts {
        handle_keys: HandleKeys::new(vec![HandleKey::new(1, [0x11; 32])]).expect("keys"),
        apns: Some(apns.clone() as Arc<dyn Sender>),
        fcm: None,
        limits: Default::default(),
        behind_proxy: false,
        clock: Arc::new(faro_push_relay::SystemClock),
    });
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let addr = listener.local_addr().expect("address");
    tokio::spawn(async move {
        axum::serve(
            listener,
            faro_push_relay::app(state).into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await
        .expect("relay");
    });
    Relay {
        url: format!("http://{addr}"),
        apns,
    }
}

/// What the instance was sent, as far as a test needs to know.
#[derive(Default)]
pub struct Seen {
    /// Requests that carried `Authorization`.
    pub with_bearer: AtomicUsize,
    pub requests: AtomicUsize,
}

/// An instance on 127.0.0.1 with a member (Sam), their device and their
/// ally (Pat), who has no app session yet.
pub struct Instance {
    pub t: TestApp,
    pub url: String,
    pub seen: Arc<Seen>,
    pub member: UserId,
    pub member_session: String,
    pub dev: TestDevice,
    pub pat: Ally,
}

pub async fn instance(relay_url: Option<&str>) -> Instance {
    let relay_url = relay_url.map(str::to_owned);
    let t = TestApp::with_config(move |c| c.push.relay_url = relay_url).await;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let addr = listener.local_addr().expect("address");
    let seen = Arc::new(Seen::default());
    let counter = seen.clone();
    let app = faro_server::router::build(t.state.clone()).layer(axum::middleware::from_fn(
        move |req: axum::extract::Request, next: axum::middleware::Next| {
            let counter = counter.clone();
            async move {
                counter.requests.fetch_add(1, Ordering::SeqCst);
                if req
                    .headers()
                    .contains_key(axum::http::header::AUTHORIZATION)
                {
                    counter.with_bearer.fetch_add(1, Ordering::SeqCst);
                }
                next.run(req).await
            }
        },
    ));
    tokio::spawn(async move {
        axum::serve(
            listener,
            app.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await
        .expect("server");
    });
    let (member, member_session, mkeys, dev) = t.active_device().await;
    let pat = t
        .link_ally(&member, &mkeys, &member_session, ALLY_EMAIL)
        .await;
    t.notify_now().await;
    t.mailer.clear();
    Instance {
        t,
        url: format!("http://{addr}"),
        seen,
        member,
        member_session,
        dev,
        pat,
    }
}

impl Instance {
    /// The newest sign-in token mailed to `email`.
    pub async fn mailed_token(&self, email: &str) -> String {
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(5);
        loop {
            if let Some(token) = self
                .t
                .mailer
                .sent()
                .iter()
                .rev()
                .filter(|m| m.to == email)
                .find_map(|m| server::token_from_email(&m.text))
            {
                return token;
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "no email for {email}"
            );
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
    }

    /// The emailed link, as the person would paste it.
    pub fn pasted(&self, token: &str) -> String {
        format!("{}/auth/verify#token={token}", self.url)
    }

    /// The link the **Open Faro Ally** button opens.
    pub fn deep_link(&self, token: &str) -> String {
        let i: String = url::form_urlencoded::byte_serialize(self.url.as_bytes()).collect();
        format!("faro-ally://signin?i={i}#t={token}")
    }

    /// Sam's device uploads an item sealed to Pat, and the notifier runs.
    pub async fn raise(&mut self, kind: EventKind, urgency: Urgency) {
        // The instance's clock is the test's: let a moment pass, so the
        // item is after whatever the app last saw.
        self.t.clock.advance_ms(1000);
        let to = [(self.pat.id.clone(), self.pat.keys.enc.public())];
        let ev = self.dev.next_event_to(kind, urgency, BODY, &to);
        let r = self.t.post_events(&self.dev, &[ev]).await;
        assert!(r.status.is_success(), "{:?}", r.body);
        self.t.notify_now().await;
    }

    pub async fn app_sessions(&self) -> i64 {
        server::count(
            &self.t.state,
            "SELECT COUNT(*) FROM sessions WHERE kind = 'app'",
        )
        .await
    }

    pub async fn registrations(&self) -> i64 {
        server::count(&self.t.state, "SELECT COUNT(*) FROM push_registrations").await
    }
}

/// Collects what the core emits.
#[derive(Default)]
pub struct Recorder(Mutex<Vec<Event>>);

impl Events for Recorder {
    fn emit(&self, event: Event) {
        self.0.lock().expect("lock").push(event);
    }
}

impl Recorder {
    pub fn all(&self) -> Vec<Event> {
        self.0.lock().expect("lock").clone()
    }

    pub fn clear(&self) {
        self.0.lock().expect("lock").clear();
    }

    pub fn notifications(&self) -> Vec<faro_ally::Notification> {
        self.all()
            .into_iter()
            .filter_map(|e| match e {
                Event::Notify(n) => Some(n),
                _ => None,
            })
            .collect()
    }
}

/// The phone's push plugin, faked.
pub struct FakeTokens {
    pub token: Mutex<String>,
    pub allow: AtomicBool,
    pub prompts: AtomicUsize,
    /// How often the phone handed its push address out, and how often it
    /// was told to give it up.
    pub handed_out: AtomicUsize,
    pub forgets: AtomicUsize,
    /// While set, the phone has made its address and not yet answered with
    /// it: `token` waits for `release`.
    pub hold: AtomicBool,
    pub release: tokio::sync::Notify,
}

impl FakeTokens {
    pub fn new() -> Arc<Self> {
        Arc::new(FakeTokens {
            token: Mutex::new(APNS_TOKEN.to_owned()),
            allow: AtomicBool::new(true),
            prompts: AtomicUsize::new(0),
            handed_out: AtomicUsize::new(0),
            forgets: AtomicUsize::new(0),
            hold: AtomicBool::new(false),
            release: tokio::sync::Notify::new(),
        })
    }
}

impl PushTokens for FakeTokens {
    fn token(&self, prompt: bool) -> TokenFuture<'_> {
        Box::pin(async move {
            if prompt {
                self.prompts.fetch_add(1, Ordering::SeqCst);
            }
            if !self.allow.load(Ordering::SeqCst) {
                return Err(CoreError::new(
                    "permission_denied",
                    "Notifications are off.",
                ));
            }
            self.handed_out.fetch_add(1, Ordering::SeqCst);
            if self.hold.load(Ordering::SeqCst) {
                self.release.notified().await;
            }
            Ok(PushToken {
                platform: PushPlatform::Apns,
                environment: PushEnvironment::Sandbox,
                token: self.token.lock().expect("lock").clone(),
            })
        })
    }

    fn forget(&self) -> faro_ally::ForgetFuture<'_> {
        Box::pin(async move {
            self.forgets.fetch_add(1, Ordering::SeqCst);
        })
    }
}

/// One installed app: a data directory, a keychain, a clock.
/// A stand-in for the device's sensor and secure hardware. What it seals
/// is unreadable without it (a key only it holds), opens only for the
/// context it was sealed for, and only when the "person" says yes.
pub struct FakeBiometrics {
    key: [u8; 32],
    pub device: Mutex<BioDevice>,
    /// How the next questions are answered.
    pub answer: Mutex<Result<(), BioError>>,
    /// How many times the person was asked.
    pub asked: AtomicUsize,
    /// What the questions said.
    pub reasons: Mutex<Vec<String>>,
    /// The accounts whose device key was discarded.
    pub discarded: Mutex<Vec<String>>,
}

impl FakeBiometrics {
    pub fn new() -> Arc<Self> {
        Arc::new(FakeBiometrics {
            key: [0x5a; 32],
            device: Mutex::new(BioDevice {
                available: BioAvailability::Ready,
                method: Some(BioMethod::TouchId),
            }),
            answer: Mutex::new(Ok(())),
            asked: AtomicUsize::new(0),
            reasons: Mutex::new(Vec::new()),
            discarded: Mutex::new(Vec::new()),
        })
    }

    fn stream(&self, context: &[u8], len: usize) -> Vec<u8> {
        let mut out = vec![0u8; len];
        blake3::Hasher::new_keyed(&self.key)
            .update(context)
            .finalize_xof()
            .fill(&mut out);
        out
    }

    fn tag(&self, context: &[u8], body: &[u8]) -> [u8; 32] {
        *blake3::Hasher::new_keyed(&self.key)
            .update(&(context.len() as u64).to_le_bytes())
            .update(context)
            .update(body)
            .finalize()
            .as_bytes()
    }
}

impl Biometrics for FakeBiometrics {
    fn device(&self) -> BioDevice {
        *self.device.lock().unwrap()
    }

    fn seal(&self, _account: &str, secret: &[u8], context: &[u8]) -> Result<Vec<u8>, BioError> {
        let mut body: Vec<u8> = secret.to_vec();
        for (b, k) in body.iter_mut().zip(self.stream(context, secret.len())) {
            *b ^= k;
        }
        let mut out = self.tag(context, &body).to_vec();
        out.extend(body);
        Ok(out)
    }

    fn open(
        &self,
        _account: &str,
        sealed: &[u8],
        context: &[u8],
        reason: &str,
    ) -> Result<zeroize::Zeroizing<Vec<u8>>, BioError> {
        self.asked.fetch_add(1, Ordering::SeqCst);
        self.reasons.lock().unwrap().push(reason.to_owned());
        self.answer.lock().unwrap().clone()?;
        if sealed.len() < 32 || self.tag(context, &sealed[32..])[..] != sealed[..32] {
            return Err(BioError::Invalidated);
        }
        let mut body = sealed[32..].to_vec();
        for (b, k) in body.iter_mut().zip(self.stream(context, sealed.len() - 32)) {
            *b ^= k;
        }
        Ok(zeroize::Zeroizing::new(body))
    }

    fn discard(&self, account: &str) {
        self.discarded.lock().unwrap().push(account.to_owned());
    }
}

pub struct App {
    _tmp: tempfile::TempDir,
    pub dir: PathBuf,
    pub secrets: Arc<MemorySecrets>,
    pub events: Arc<Recorder>,
    pub clock: Arc<AtomicI64>,
    pub tokens: Arc<FakeTokens>,
    /// The device's fingerprint sensor, if the app may use one.
    pub bio: Option<Arc<FakeBiometrics>>,
    /// Another device's sensor, used instead of `bio` when set.
    pub device_bio: Option<Arc<dyn Biometrics>>,
    /// A phone, built for this relay.
    pub phone: Option<String>,
    /// A development build (so `http://127.0.0.1` is allowed).
    pub dev: bool,
}

impl App {
    pub fn desktop() -> App {
        let tmp = tempfile::tempdir().expect("tempdir");
        App {
            dir: tmp.path().join("data"),
            _tmp: tmp,
            secrets: Arc::new(MemorySecrets::new()),
            events: Arc::new(Recorder::default()),
            clock: Arc::new(AtomicI64::new(now_ms())),
            tokens: FakeTokens::new(),
            bio: Some(FakeBiometrics::new()),
            device_bio: None,
            phone: None,
            dev: true,
        }
    }

    pub fn phone(relay_url: &str) -> App {
        App {
            phone: Some(relay_url.to_owned()),
            ..App::desktop()
        }
    }

    /// One run of the app.
    pub fn core(&self) -> Core {
        let clock = self.clock.clone();
        Core::open(CoreOptions {
            data_dir: self.dir.clone(),
            secrets: self.secrets.clone(),
            info: AppInfo {
                version: "0.0.0-test".into(),
                platform: if self.phone.is_some() { "ios" } else { "macos" }.into(),
                mobile: self.phone.is_some(),
                dev: self.dev,
            },
            label: LABEL.into(),
            relay_url: self.phone.clone(),
            push_tokens: self
                .phone
                .is_some()
                .then(|| self.tokens.clone() as Arc<dyn PushTokens>),
            biometrics: self
                .device_bio
                .clone()
                .or_else(|| self.bio.clone().map(|b| b as Arc<dyn Biometrics>)),
            events: self.events.clone(),
            clock: Arc::new(move || clock.load(Ordering::SeqCst)),
        })
        .expect("core opens")
    }

    pub fn advance(&self, ms: i64) {
        self.clock.fetch_add(ms, Ordering::SeqCst);
    }

    pub fn accounts_json(&self) -> String {
        std::fs::read_to_string(self.dir.join("accounts.json")).expect("accounts.json")
    }

    /// Every file under the data directory, as text.
    pub fn everything_on_disk(&self) -> String {
        fn walk(dir: &Path, out: &mut String) {
            let Ok(entries) = std::fs::read_dir(dir) else {
                return;
            };
            for e in entries.flatten() {
                let p = e.path();
                if p.is_dir() {
                    walk(&p, out);
                } else if let Ok(bytes) = std::fs::read(&p) {
                    out.push_str(&String::from_utf8_lossy(&bytes));
                    out.push('\n');
                }
            }
        }
        let mut out = String::new();
        walk(&self.dir, &mut out);
        out
    }
}

pub fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("clock")
        .as_millis() as i64
}

/// Add the instance to the app and sign Pat in, as a person would: type the
/// address, confirm, ask for a link, paste it. Returns the account id.
pub async fn signed_in(core: &Core, inst: &Instance) -> String {
    let probe = core.instance_probe(&inst.url).await.expect("probe");
    let account = core
        .account_add(&inst.url, &probe.instance_id)
        .await
        .expect("add");
    core.signin_start(&account.id, ALLY_EMAIL)
        .await
        .expect("start");
    let token = inst.mailed_token(ALLY_EMAIL).await;
    let a = core
        .signin_finish(&inst.pasted(&token))
        .await
        .expect("finish");
    assert!(a.signed_in);
    inst.t.mailer.clear();
    a.id
}
