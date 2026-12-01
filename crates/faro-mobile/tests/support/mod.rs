//! The instance for `faro-mobile`'s tests, as faro-service's end-to-end
//! tests run it: the real `faro-server` application, built by the server's
//! own integration-test harness (`server/tests/common/mod.rs`, compiled in
//! unchanged), served over TCP on 127.0.0.1 so the core's real reqwest
//! client, request signing and response caps are exercised. The served
//! [`World`] is that harness's (`server/tests/common/served.rs`), shared
//! with faro-android's tests.
//!
//! `FaroCore` blocks on its own runtime, so tests call it from a blocking
//! thread ([`blocking`]) while the server runs on the test's runtime.

#![allow(dead_code)] // Not every test binary uses every helper.

use faro_core::Clock;
use faro_mobile::{FaroCore, KeyStore, MemoryKeyStore};
use faro_proto::keys::ManifestRef;
use std::path::{Path, PathBuf};
use std::sync::Arc;

#[path = "../../../../server/tests/common/mod.rs"]
pub mod server;

// Not every test binary uses every name.
#[allow(unused_imports)]
pub use server::served::{World, ADMIN_EMAIL, ALLY_EMAIL, MEMBER_EMAIL};
#[allow(unused_imports)]
pub use server::{Ally, MemberKeys, TestApp};

pub const DEVICE_NAME: &str = "iPhone-Sam";

/// Run `f` (which calls `FaroCore`) on a blocking thread.
pub async fn blocking<T: Send + 'static>(f: impl FnOnce() -> T + Send + 'static) -> T {
    tokio::task::spawn_blocking(f).await.expect("blocking task")
}

impl World {
    /// The member's browser approves the pending iPhone `device_id`,
    /// checking the key fingerprint it shows ([`World::endorse_as`]).
    pub async fn endorse(&self, device_id: &str, fingerprint: &str) -> ManifestRef {
        self.endorse_as(device_id, fingerprint, "ios", Some(DEVICE_NAME))
            .await
    }
}

/// A phone: a data directory (the app group container) and a key store.
pub struct Phone {
    _tmp: tempfile::TempDir,
    pub dir: PathBuf,
    pub keys: Arc<dyn KeyStore>,
}

impl Phone {
    pub fn new() -> Phone {
        let tmp = tempfile::tempdir().expect("tempdir");
        let dir = tmp.path().join("group");
        Phone {
            _tmp: tmp,
            dir,
            keys: MemoryKeyStore::new(),
        }
    }

    /// A phone whose key store is `keys` (shared between "processes").
    pub fn with_keys(keys: Arc<dyn KeyStore>) -> Phone {
        let mut p = Phone::new();
        p.keys = keys;
        p
    }

    /// One process's core.
    pub fn core(&self) -> Arc<FaroCore> {
        core_at(&self.dir, self.keys.clone())
    }
}

pub fn core_at(dir: &Path, keys: Arc<dyn KeyStore>) -> Arc<FaroCore> {
    FaroCore::with_options(
        dir.to_owned(),
        keys,
        Arc::new(faro_core::SystemClock::new()) as Arc<dyn Clock>,
        faro_client::ClientOptions {
            product: "faro-ios-test",
            ..faro_client::ClientOptions::default()
        },
    )
    .expect("core opens")
}

/// Enroll `phone` with a link naming the member key, approve it, and
/// return its core and device id.
pub async fn approved_phone(w: &World, phone: &Phone) -> (Arc<FaroCore>, String) {
    approve(w, phone.core()).await
}

/// Enroll `core` with a link naming the member key, approve it, and
/// return it with its device id.
pub async fn approve(w: &World, core: Arc<FaroCore>) -> (Arc<FaroCore>, String) {
    let link = w.link(Some(&w.member_key_id())).await;
    let c = core.clone();
    let preview = blocking(move || c.preview_enrollment(link.clone()).map(|p| (p, link)))
        .await
        .expect("preview");
    let (preview, link) = preview;
    let c = core.clone();
    let enrolled =
        blocking(move || c.enroll(link, DEVICE_NAME.into(), preview.identity_fingerprint))
            .await
            .expect("enroll");
    w.endorse(&enrolled.device_id, &enrolled.device_fingerprint)
        .await;
    let c = core.clone();
    let approval = blocking(move || c.poll_approval()).await.expect("poll");
    assert_eq!(approval, faro_mobile::Approval::Approved);
    (core, enrolled.device_id)
}
