//! The instance for faro-android's tests, as faro-mobile's and faro-service's
//! end-to-end tests run it: the real `faro-server` application, built by the
//! server's own integration-test harness (`server/tests/common/mod.rs`,
//! compiled in unchanged), served over TCP on 127.0.0.1 so the runtime's
//! real reqwest client, request signing and response caps are exercised.
//! The served [`World`] is that harness's (`server/tests/common/served.rs`),
//! shared with faro-mobile's tests. The phone is a [`FakePhone`] behind
//! [`FaroAndroid`].

#![allow(dead_code)] // Not every test binary uses every helper.

use faro_android::{
    AndroidOptions, AndroidPlatform, AndroidTamper, BootReading, BrowserTab, CaptureError,
    CapturedFrame, FaroAndroid, ForegroundApp, PermissionState, SecretOpened,
};
use faro_detect::{ImageScores, ScriptedClassifier};
use faro_proto::keys::ManifestRef;
use std::collections::VecDeque;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

#[path = "../../../../server/tests/common/mod.rs"]
pub mod server;

// Not every test binary uses every name.
#[allow(unused_imports)]
pub use server::served::{World, ADMIN_EMAIL, ALLY_EMAIL, MEMBER_EMAIL};
#[allow(unused_imports)]
pub use server::{Ally, MemberKeys, TestApp};

pub const DEVICE_NAME: &str = "Phone-Sam";
/// Real-time limit for any single wait.
pub const TIMEOUT: Duration = Duration::from_secs(60);

pub fn init_logging() {
    let _ = tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "warn".into()),
        )
        .with_test_writer()
        .try_init();
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

/// What the fake phone shows. Tests change it while the runtime runs.
pub struct PhoneState {
    /// Scripted capture results, used first; then `screen`.
    pub captures: VecDeque<Result<CapturedFrame, CaptureError>>,
    /// The screen when nothing is scripted: a small synthetic frame.
    pub screen: (u32, u32),
    pub permission: PermissionState,
    pub foreground: Option<ForegroundApp>,
    pub browser: Option<BrowserTab>,
    pub locked: bool,
    pub tamper: Vec<AndroidTamper>,
    /// Notices shown.
    pub notices: Vec<String>,
    /// Captures taken.
    pub captured: u32,
    /// The boot clock the delay runs on: the boot count and milliseconds
    /// since boot. Tests move it by hand.
    pub boot_id: Option<String>,
    pub boot_ms: u64,
    /// The Keystore key that wraps the phone's keys is gone (a reset, a
    /// restore), or the Keystore fails just now.
    pub keystore_gone: bool,
    pub keystore_failing: bool,
}

/// A phone for [`FaroAndroid`], scripted through [`PhoneState`].
pub struct FakePhone(pub Mutex<PhoneState>);

impl FakePhone {
    pub fn new() -> Arc<FakePhone> {
        Arc::new(FakePhone(Mutex::new(PhoneState {
            captures: VecDeque::new(),
            screen: (96, 64),
            permission: PermissionState::Granted,
            foreground: Some(ForegroundApp {
                package: "com.android.chrome".into(),
                label: Some("Chrome".into()),
            }),
            browser: Some(BrowserTab {
                browser_package: "com.android.chrome".into(),
                origin: "https://example.org/".into(),
                incognito: false,
            }),
            locked: false,
            tamper: Vec::new(),
            notices: Vec::new(),
            captured: 0,
            boot_id: Some("1".into()),
            boot_ms: 3_600_000,
            keystore_gone: false,
            keystore_failing: false,
        })))
    }

    pub fn with<T>(&self, f: impl FnOnce(&mut PhoneState) -> T) -> T {
        f(&mut lock(&self.0))
    }
}

impl AndroidPlatform for FakePhone {
    fn capture_screen(&self) -> Result<CapturedFrame, CaptureError> {
        let mut s = lock(&self.0);
        s.captured += 1;
        if let Some(r) = s.captures.pop_front() {
            return r;
        }
        if s.permission != PermissionState::Granted {
            return Err(CaptureError::PermissionDenied);
        }
        let (w, h) = s.screen;
        let n = s.captured;
        // A gradient that changes with every capture, so dHash never
        // dedupes two.
        let rgba = (0..w * h)
            .flat_map(|i| {
                let v = ((i * 7 + n * 31) % 251) as u8;
                [v, v.wrapping_mul(3), v.wrapping_add(n as u8), 255]
            })
            .collect();
        Ok(CapturedFrame {
            width: w,
            height: h,
            rgba,
        })
    }
    fn permission_state(&self) -> PermissionState {
        lock(&self.0).permission
    }
    fn foreground_app(&self) -> Option<ForegroundApp> {
        lock(&self.0).foreground.clone()
    }
    fn browser(&self) -> Option<BrowserTab> {
        lock(&self.0).browser.clone()
    }
    fn idle_secs(&self) -> u64 {
        0
    }
    fn is_locked(&self) -> bool {
        lock(&self.0).locked
    }
    fn display_asleep(&self) -> bool {
        false
    }
    fn poll_tamper(&self) -> Vec<AndroidTamper> {
        std::mem::take(&mut lock(&self.0).tamper)
    }
    fn show_notice(&self, text: String) {
        lock(&self.0).notices.push(text);
    }
    fn wrap_secret(&self, plain: Vec<u8>) -> Option<Vec<u8>> {
        if lock(&self.0).keystore_failing {
            return None;
        }
        // Not a cipher, but a transform the file can't be read through.
        Some(plain.iter().map(|b| b ^ 0xa5).collect())
    }
    fn unwrap_secret(&self, wrapped: Vec<u8>) -> SecretOpened {
        let s = lock(&self.0);
        if s.keystore_gone {
            SecretOpened::KeyGone
        } else if s.keystore_failing {
            SecretOpened::Failed
        } else {
            SecretOpened::Opened {
                plain: wrapped.iter().map(|b| b ^ 0xa5).collect(),
            }
        }
    }
    fn boot_clock(&self) -> BootReading {
        let s = lock(&self.0);
        BootReading {
            boot_id: s.boot_id.clone(),
            boot_ms: s.boot_ms,
        }
    }
}

/// Every capture rates `high` (an explicit-content score).
pub fn explicit() -> Box<dyn faro_detect::Classifier> {
    let scores = ImageScores::new([("explicit", 0.95f32)]).expect("valid scores");
    Box::new(ScriptedClassifier::new(scores))
}

/// A phone's [`FaroAndroid`] on a fresh data directory, uploading every
/// second, with `classifier` (none: no image model, as on Android today).
pub fn phone_core(
    dir: &std::path::Path,
    phone: Arc<FakePhone>,
    classifier: Option<fn() -> Box<dyn faro_detect::Classifier>>,
) -> Arc<FaroAndroid> {
    phone_core_with(dir, phone, classifier, false, false)
}

/// The real clock, `offset_ms` off: a phone whose clock was set wrong.
pub struct WrongClock {
    real: faro_core::clock::SystemClock,
    offset_ms: i64,
}

impl WrongClock {
    pub fn new(offset_ms: i64) -> Arc<WrongClock> {
        Arc::new(WrongClock {
            real: faro_core::clock::SystemClock::new(),
            offset_ms,
        })
    }
}

impl faro_core::clock::Clock for WrongClock {
    fn wall_ms(&self) -> i64 {
        self.real.wall_ms() + self.offset_ms
    }
    fn mono_ms(&self) -> u64 {
        self.real.mono_ms()
    }
    fn boot_id(&self) -> String {
        self.real.boot_id()
    }
}

/// [`phone_core`] on `clock` instead of the real one.
pub fn phone_core_clocked(
    dir: &std::path::Path,
    phone: Arc<FakePhone>,
    classifier: Option<fn() -> Box<dyn faro_detect::Classifier>>,
    clock: Arc<dyn faro_core::clock::Clock>,
) -> Arc<FaroAndroid> {
    let mut opts = AndroidOptions {
        poll_every: Duration::from_millis(50),
        tick: Duration::from_millis(50),
        configure: Some(Arc::new(|c: &mut faro_service::Config| {
            c.network.endorsement_poll_secs = 1;
            c.network.upload_interval_secs = 1;
        })),
        clock,
        ..AndroidOptions::default()
    };
    opts.client.product = "faro-android-test";
    if let Some(c) = classifier {
        opts.classifier = Some(Arc::new(c));
    }
    FaroAndroid::with_options(dir.to_owned(), phone, opts).expect("faro opens")
}

/// [`phone_core`], for an app that is (`model_packaged`,
/// `domains_packaged`) or isn't built with the image model and the domain
/// list.
pub fn phone_core_with(
    dir: &std::path::Path,
    phone: Arc<FakePhone>,
    classifier: Option<fn() -> Box<dyn faro_detect::Classifier>>,
    model_packaged: bool,
    domains_packaged: bool,
) -> Arc<FaroAndroid> {
    let mut opts = AndroidOptions {
        model_packaged,
        domains_packaged,
        poll_every: Duration::from_millis(50),
        tick: Duration::from_millis(50),
        configure: Some(Arc::new(|c: &mut faro_service::Config| {
            c.network.endorsement_poll_secs = 1;
            c.network.upload_interval_secs = 1;
        })),
        ..AndroidOptions::default()
    };
    opts.client.product = "faro-android-test";
    if let Some(c) = classifier {
        opts.classifier = Some(Arc::new(c));
    }
    FaroAndroid::with_options(dir.to_owned(), phone, opts).expect("faro opens")
}

impl World {
    /// The member's browser approves the pending phone `device_id`,
    /// checking the key fingerprint and the name it shows
    /// ([`World::endorse_as`]).
    pub async fn endorse(&self, device_id: &str, fingerprint: &str) -> ManifestRef {
        self.endorse_named(device_id, fingerprint, Some(DEVICE_NAME))
            .await
    }

    /// [`World::endorse`], checking the device's name only when `name` is
    /// set (a real phone names itself).
    pub async fn endorse_named(
        &self,
        device_id: &str,
        fingerprint: &str,
        name: Option<&str>,
    ) -> ManifestRef {
        self.endorse_as(device_id, fingerprint, "android", name)
            .await
    }
}

/// Run `f` (which blocks) on a blocking thread.
pub async fn blocking<T: Send + 'static>(f: impl FnOnce() -> T + Send + 'static) -> T {
    tokio::task::spawn_blocking(f).await.expect("blocking task")
}

/// Poll `check` until it returns `Some`, or panic after [`TIMEOUT`].
pub async fn eventually<T>(what: &str, mut check: impl AsyncFnMut() -> Option<T>) -> T {
    let start = Instant::now();
    loop {
        if let Some(v) = check().await {
            return v;
        }
        assert!(start.elapsed() < TIMEOUT, "timed out waiting for {what}");
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}
