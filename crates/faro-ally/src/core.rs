//! [`Core`]: accounts, sign-in, the pages' requests and store, the poll and
//! push.

use crate::error::{CoreError, CoreResult};
use crate::link::{self, Link};
use crate::secrets::{write_private, SecretStore};
use crate::transport::{self, Http, Reply, DEFAULT_MAX_BYTES, HARD_MAX_BYTES, MAX_REQUEST_BYTES};
use crate::types::*;
use base64::Engine as _;
use faro_proto::api::{WellKnown, PROTOCOL_VERSION};
use faro_proto::push::{HandleRequest, HandleResponse, HANDLES_PATH, HANDLE_REFRESH_AFTER_MS};
use serde::Deserialize;
use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, MutexGuard};
use url::Url;
use zeroize::Zeroizing;

mod live;

/// A sign-in link works for this long after it was asked for (the
/// instance's `MAGIC_LINK_TTL_MS`).
const SIGN_IN_TTL_MS: i64 = 15 * 60 * 1000;
/// Largest `/.well-known/faro` read.
const WELL_KNOWN_MAX: usize = 64 * 1024;
/// Largest answer to one of the core's own small requests.
const SMALL_MAX: usize = 1024 * 1024;
/// Most accounts in one app.
const MAX_ACCOUNTS: usize = 32;
/// Limits of the pages' store.
const MAX_STORE_KEY: usize = 256;
const MAX_STORE_VALUE: usize = 1024 * 1024;
const MAX_STORE_TOTAL: usize = 32 * 1024 * 1024;
/// An invitation link waits this long for its instance to be added.
const HELD_LINK_TTL_MS: i64 = 30 * 60 * 1000;
/// A `since_ms` nothing has been received after.
const NOTHING_YET_MS: i64 = 8_000_000_000_000_000;
/// Longest name shown in a notification.
const MAX_NAME_CHARS: usize = 64;

/// How a [`Core`] is set up. The shell fills it in.
pub struct CoreOptions {
    /// Where `accounts.json` and the per-account stores live.
    pub data_dir: PathBuf,
    pub secrets: Arc<dyn SecretStore>,
    pub info: AppInfo,
    /// The app's name for itself on this device ("Faro Ally on Mac"),
    /// shown to the person where they see their sessions.
    pub label: String,
    /// The push relay this build was made for, if any.
    pub relay_url: Option<String>,
    /// How to get the phone's push address. `None` on a computer.
    pub push_tokens: Option<Arc<dyn PushTokens>>,
    /// The device's fingerprint or face sensor and the secure hardware
    /// behind it. `None` where there is none the app can use, and wherever
    /// `secrets` isn't the system's keychain: a sealed key is kept nowhere
    /// else.
    pub biometrics: Option<Arc<dyn Biometrics>>,
    pub events: Arc<dyn Events>,
    /// Unix milliseconds.
    pub clock: Arc<dyn Fn() -> i64 + Send + Sync>,
}

type Store = BTreeMap<String, String>;

struct Inner {
    file: AccountsFile,
    summaries: BTreeMap<String, AccountSummary>,
    /// The instance's clock at the last good poll, per account.
    server_now: BTreeMap<String, i64>,
    stores: BTreeMap<String, Store>,
    pending_link: Option<HeldLink>,
    /// Made once per run and put in the links of this run's notifications
    /// (`faro-ally://open`). A link without it, or with another run's,
    /// always asks the person.
    open_nonce: String,
}

/// A link waiting for the pages.
struct HeldLink {
    link: PendingLink,
    /// The pages were told once that its instance isn't in the app yet.
    offered: bool,
    at_ms: i64,
}

/// The app's core. Cheap to clone; every clone is the same core.
#[derive(Clone)]
pub struct Core {
    opts: Arc<CoreOptions>,
    relay: Option<Url>,
    http: Arc<Http>,
    inner: Arc<Mutex<Inner>>,
    /// Held while push is being turned on, from asking the phone for its
    /// address until the account is recorded as using it, and while the
    /// phone is told to give the address up. Without it a refresh in
    /// between sees no account using push and gives up the very address
    /// being registered (`push_forget_if_unused`).
    push_address: Arc<tokio::sync::Mutex<()>>,
}

#[derive(Deserialize)]
struct SummaryWire {
    now_ms: i64,
    members: Vec<MemberWire>,
}

#[derive(Deserialize)]
struct MemberWire {
    member_id: String,
    display_name: String,
    is_self: bool,
    urgent: u32,
    normal: u32,
    newest_ms: Option<i64>,
    newest_urgent: Option<NewestUrgentWire>,
}

#[derive(Deserialize)]
struct NewestUrgentWire {
    received_at_ms: i64,
    device_name: Option<String>,
}

#[derive(Deserialize)]
struct FinishWire {
    session_token: String,
    user: UserBrief,
}

#[derive(Deserialize)]
struct PushStatusWire {
    registered: bool,
}

fn random_hex<const N: usize>() -> CoreResult<String> {
    let mut b = [0u8; N];
    getrandom::getrandom(&mut b)
        .map_err(|e| CoreError::new("internal", format!("no randomness: {e}")))?;
    Ok(hex::encode(b))
}

fn display_url(url: &str) -> String {
    url.trim_end_matches('/').to_owned()
}

/// A name from an instance, made safe for a notification: no control
/// characters, and not long.
fn plain(name: &str) -> String {
    let s: String = name
        .chars()
        .filter(|c| !c.is_control())
        .take(MAX_NAME_CHARS)
        .collect();
    s.trim().to_owned()
}

fn token_key(account: &str) -> String {
    format!("token:{account}")
}

fn verifier_key(account: &str) -> String {
    format!("verifier:{account}")
}

fn bio_key(account: &str) -> String {
    format!("bio:{account}")
}

/// The names a copy was kept under when a person had a key for each role
/// (before protocol version 2): one per kind.
const OLD_BIO_KINDS: [&str; 2] = ["member", "ally"];

/// The seed an account's keys come from (PROTOCOL.md §4.3), in bytes: the
/// only secret the pages have sealed.
const BIO_SECRET_LEN: usize = 32;
/// What the system's question says the app is doing.
const BIO_REASON: &str = "unlock your keys";

fn secret_err(e: crate::secrets::SecretError) -> CoreError {
    if e.is_locked() {
        return CoreError::new(
            "keyring_locked",
            "Your computer's keyring is locked. Unlock it, then try again.",
        );
    }
    CoreError::storage(e)
}

/// The origin of a relay as an instance or the build names it, for
/// comparing the two.
fn relay_origin(s: &str) -> Option<String> {
    let url = Url::parse(s.trim()).ok()?;
    matches!(url.scheme(), "https" | "http").then(|| url.origin().ascii_serialization())
}

impl Core {
    /// Open the core on its data directory, reading `accounts.json`.
    pub fn open(opts: CoreOptions) -> CoreResult<Core> {
        let path = opts.data_dir.join("accounts.json");
        // Whether `accounts.json` must be written at once: the place the
        // secrets are kept was just chosen.
        let mut dirty = false;
        let mut file = match std::fs::read(&path) {
            Ok(bytes) => serde_json::from_slice::<AccountsFile>(&bytes)
                .map_err(|e| CoreError::storage(format!("accounts.json: {e}")))?,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                // A first start, or a reinstall that lost the app's data.
                // Whatever the secret store holds belongs to no account
                // this app knows: on Apple devices the keychain outlives
                // the app, so sessions and sealed keys of an earlier
                // install are still there. A failed sweep isn't fatal; the
                // items are only unreachable.
                let settled = opts.secrets.settle(None).map_err(secret_err)?;
                dirty = settled.is_some();
                if opts.secrets.clear().is_err() {
                    tracing::warn!("the secret store couldn't be cleared on a first start");
                }
                AccountsFile {
                    v: 1,
                    secrets: settled,
                    ..AccountsFile::default()
                }
            }
            Err(e) => return Err(CoreError::storage(e)),
        };
        // Where the secrets are kept is chosen once and recorded. A store
        // that chooses (Linux) is told what was recorded and answers with
        // it; one that doesn't answers with what it was given.
        if !dirty {
            let settled = opts.secrets.settle(file.secrets).map_err(secret_err)?;
            dirty = settled != file.secrets;
            file.secrets = settled;
        }
        // The relay this build was made for: https, or loopback in a
        // development build. A bad one means no push, not no app.
        let relay = opts.relay_url.as_deref().and_then(|r| {
            let url = link::instance_url(r, opts.info.dev).ok()?;
            (url.path() == "/").then_some(url)
        });
        let core = Core {
            opts: Arc::new(opts),
            relay,
            http: Arc::new(Http::new()),
            inner: Arc::new(Mutex::new(Inner {
                file,
                summaries: BTreeMap::new(),
                server_now: BTreeMap::new(),
                stores: BTreeMap::new(),
                pending_link: None,
                open_nonce: random_hex::<16>()?,
            })),
            push_address: Arc::default(),
        };
        core.forget_old_bio_copies();
        if dirty {
            // A failed save only means the choice is made again next time,
            // from what is there then.
            let _ = core.save(&core.lock());
        }
        Ok(core)
    }

    /// An older version kept a sealed copy of each of a person's two keys
    /// under a name per kind, and recorded them as `bio`. Those copies hold
    /// keys that no longer exist (an account has one key set now) and were
    /// sealed for another context, so they can never be opened: delete them
    /// rather than leave them in the keychain. Every account the file wrote
    /// the old way is cleaned, whether or not it recorded a copy, since a
    /// copy the record lost is in the keychain all the same. Once saved the
    /// file no longer has the old field, so this runs once.
    fn forget_old_bio_copies(&self) {
        let mut inner = self.lock();
        let mut found = false;
        for r in inner.file.accounts.iter_mut() {
            if r.bio_by_kind.take().is_some() {
                found = true;
                r.bio = false;
                for kind in OLD_BIO_KINDS {
                    let _ = self.opts.secrets.delete(&format!("bio:{}:{kind}", r.id));
                }
            }
        }
        if found {
            // A failed save only means this runs again next time.
            let _ = self.save(&inner);
        }
    }

    fn now(&self) -> i64 {
        (self.opts.clock)()
    }

    fn lock(&self) -> MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn save(&self, inner: &Inner) -> CoreResult<()> {
        let bytes = serde_json::to_vec_pretty(&inner.file).map_err(CoreError::storage)?;
        write_private(&self.opts.data_dir.join("accounts.json"), &bytes).map_err(CoreError::storage)
    }

    fn emit(&self, event: Event) {
        self.opts.events.emit(event);
    }

    fn emit_accounts(&self) {
        self.emit(Event::AccountsChanged(self.accounts_list()));
    }

    fn push_available(&self, r: &Record) -> bool {
        let ours = self
            .relay
            .as_ref()
            .map(|u| u.origin().ascii_serialization());
        self.opts.info.mobile
            && self.opts.push_tokens.is_some()
            && ours.is_some()
            && r.push_relay.as_deref().and_then(relay_origin) == ours
    }

    fn view(&self, r: &Record) -> AppAccount {
        let push = if !self.push_available(r) {
            PushState::Unavailable
        } else if r.push.is_some() && r.signed_in {
            PushState::On
        } else {
            PushState::Off
        };
        AppAccount {
            id: r.id.clone(),
            instance_url: display_url(&r.instance_url),
            instance_name: r.instance_name.clone(),
            instance_id: r.instance_id.clone(),
            identity_key_id: faro_proto::keys::key_id(r.identity_pubkey.as_bytes()),
            signed_in: r.signed_in,
            user: r.user.clone(),
            problem: r.problem,
            notifications: r.notifications,
            push,
        }
    }

    fn record(&self, account: &str) -> CoreResult<Record> {
        self.lock()
            .file
            .accounts
            .iter()
            .find(|r| r.id == account)
            .cloned()
            .ok_or_else(CoreError::no_account)
    }

    /// Change one account's record and save. Emits nothing.
    fn update<T>(&self, account: &str, f: impl FnOnce(&mut Record) -> T) -> CoreResult<T> {
        let mut inner = self.lock();
        let r = inner
            .file
            .accounts
            .iter_mut()
            .find(|r| r.id == account)
            .ok_or_else(CoreError::no_account)?;
        let out = f(r);
        self.save(&inner)?;
        Ok(out)
    }

    fn base(r: &Record) -> CoreResult<Url> {
        Url::parse(&r.instance_url).map_err(CoreError::storage)
    }

    /// A record the core may send requests for.
    fn usable(&self, account: &str) -> CoreResult<Record> {
        let r = self.record(account)?;
        if r.problem == Some(Problem::IdentityChanged) {
            return Err(CoreError::identity_changed());
        }
        Ok(r)
    }

    fn token(&self, r: &Record) -> CoreResult<Zeroizing<String>> {
        if !r.signed_in {
            return Err(CoreError::not_signed_in());
        }
        self.opts
            .secrets
            .get(&token_key(&r.id))
            .map_err(secret_err)?
            .ok_or_else(CoreError::not_signed_in)
    }

    // -- where the secrets are kept ------------------------------------------

    /// Where the session tokens are kept, and whether a keyring has appeared
    /// that they could be moved to.
    pub fn secrets_status(&self) -> SecretsStatus {
        SecretsStatus {
            place: self.opts.secrets.place(),
            keyring_offered: self.opts.secrets.keyring_offered(),
        }
    }

    /// Move the secrets from the file to the keyring that now runs, and
    /// delete the file. Errors: `keyring_locked`, `storage`.
    pub fn secrets_move_to_keyring(&self) -> CoreResult<SecretsStatus> {
        self.opts.secrets.move_to_keyring().map_err(secret_err)?;
        let place = self.opts.secrets.place();
        let mut inner = self.lock();
        inner.file.secrets = Some(place);
        self.save(&inner)?;
        drop(inner);
        Ok(self.secrets_status())
    }

    // -- the app and its accounts -------------------------------------------

    pub fn app_info(&self) -> AppInfo {
        self.opts.info.clone()
    }

    pub fn accounts_list(&self) -> AccountList {
        let inner = self.lock();
        AccountList {
            accounts: inner.file.accounts.iter().map(|r| self.view(r)).collect(),
            active: inner.file.active.clone(),
        }
    }

    /// An address a person typed: `https://` is assumed when no scheme is
    /// given.
    fn typed_url(&self, typed: &str) -> CoreResult<Url> {
        let typed = typed.trim();
        let with_scheme = if typed.contains("://") {
            typed.to_owned()
        } else {
            format!("https://{typed}")
        };
        if with_scheme.starts_with("http://") && !self.opts.info.dev {
            return Err(CoreError::new(
                "not_https",
                "Faro Ally only talks to instances over https.",
            ));
        }
        link::instance_url(&with_scheme, self.opts.info.dev)
            .map_err(|e| CoreError::new("invalid_url", e.to_string()))
    }

    async fn well_known(&self, base: &Url) -> CoreResult<WellKnown> {
        let url = transport::join(base, "/.well-known/faro")?;
        let reply = self
            .http
            .send("GET", url, None, None, WELL_KNOWN_MAX)
            .await
            .map_err(|e| CoreError::new("unreachable", e.message))?;
        let not_faro = || {
            CoreError::new(
                "not_faro",
                "That address answered, but not as a Faro instance.",
            )
        };
        if reply.status != 200 {
            return Err(not_faro());
        }
        serde_json::from_slice(&reply.body).map_err(|_| not_faro())
    }

    fn instance_too_old() -> CoreError {
        CoreError::new(
            "instance_too_old",
            "This instance is too old for Faro Ally. Its operator needs to update it.",
        )
    }

    fn app_too_old() -> CoreError {
        CoreError::new(
            "app_too_old",
            "This instance is newer than this version of Faro Ally. Update the app.",
        )
    }

    fn probe_of(&self, base: &Url, wk: &WellKnown) -> InstanceProbe {
        let ours = self
            .relay
            .as_ref()
            .map(|u| u.origin().ascii_serialization());
        let theirs = wk
            .ally_app
            .as_ref()
            .and_then(|a| a.push_relay.as_deref())
            .and_then(relay_origin);
        InstanceProbe {
            instance_url: display_url(base.as_str()),
            instance_name: plain(&wk.name),
            instance_id: wk.instance_id.as_str().to_owned(),
            identity_key_id: faro_proto::keys::key_id(wk.identity_pubkey.as_bytes()),
            server_version: wk.server_version.clone(),
            protocol: wk.protocol,
            supported: wk.ally_app.is_some(),
            push_relay: ours.is_some() && theirs == ours,
        }
    }

    /// Ask an address who it is. Changes nothing.
    pub async fn instance_probe(&self, url: &str) -> CoreResult<InstanceProbe> {
        let base = self.typed_url(url)?;
        let wk = self.well_known(&base).await?;
        Ok(self.probe_of(&base, &wk))
    }

    /// Add the instance at `url`, which the person confirmed as
    /// `instance_id`. The identity is fetched again and pinned.
    pub async fn account_add(&self, url: &str, instance_id: &str) -> CoreResult<AppAccount> {
        let base = self.typed_url(url)?;
        let wk = self.well_known(&base).await?;
        if wk.instance_id.as_str() != instance_id {
            return Err(CoreError::new(
                "instance_changed",
                "The instance at that address isn't the one you confirmed.",
            ));
        }
        if wk.ally_app.is_none() || wk.protocol < PROTOCOL_VERSION {
            return Err(Self::instance_too_old());
        }
        if wk.protocol > PROTOCOL_VERSION {
            return Err(Self::app_too_old());
        }
        let account = {
            let mut inner = self.lock();
            if let Some(existing) = inner
                .file
                .accounts
                .iter()
                .find(|r| r.instance_id == instance_id || r.instance_url == base.as_str())
            {
                return Ok(self.view(existing));
            }
            if inner.file.accounts.len() >= MAX_ACCOUNTS {
                return Err(CoreError::new(
                    "too_many_accounts",
                    "Remove an account before adding another.",
                ));
            }
            let record = Record {
                id: format!("acct_{}", random_hex::<8>()?),
                instance_url: base.as_str().to_owned(),
                instance_name: plain(&wk.name),
                instance_id: instance_id.to_owned(),
                identity_pubkey: wk.identity_pubkey,
                push_relay: wk.ally_app.and_then(|a| a.push_relay),
                user: None,
                signed_in: false,
                problem: None,
                notifications: true,
                push: None,
                pending: None,
                seen_at_ms: 0,
                notified: BTreeMap::new(),
                bio: false,
                bio_by_kind: None,
            };
            let view = self.view(&record);
            if inner.file.active.is_none() {
                inner.file.active = Some(record.id.clone());
            }
            inner.file.accounts.push(record);
            self.save(&inner)?;
            view
        };
        self.emit_accounts();
        Ok(account)
    }

    pub fn account_select(&self, account: &str) -> CoreResult<()> {
        {
            let mut inner = self.lock();
            if !inner.file.accounts.iter().any(|r| r.id == account) {
                return Err(CoreError::no_account());
            }
            inner.file.active = Some(account.to_owned());
            self.save(&inner)?;
        }
        self.emit_accounts();
        Ok(())
    }

    pub fn account_set_notifications(&self, account: &str, on: bool) -> CoreResult<AppAccount> {
        self.update(account, |r| r.notifications = on)?;
        self.emit_accounts();
        Ok(self.view(&self.record(account)?))
    }

    /// Forget the session here. The instance is told first, if it can be
    /// reached and is still the pinned one; a failure there doesn't keep
    /// the person signed in.
    async fn end_session(&self, r: &Record) -> CoreResult<()> {
        if r.problem != Some(Problem::IdentityChanged) {
            if let Ok(token) = self.token(r) {
                let url = transport::join(&Self::base(r)?, "/v1/auth/logout")?;
                if let Err(e) = self
                    .http
                    .send("POST", url, Some(&token), None, SMALL_MAX)
                    .await
                {
                    tracing::warn!(account = %r.id, error = %e.code, "sign-out didn't reach the instance");
                }
            }
        }
        self.opts
            .secrets
            .delete(&token_key(&r.id))
            .map_err(secret_err)?;
        self.opts
            .secrets
            .delete(&verifier_key(&r.id))
            .map_err(secret_err)
    }

    /// The local half of being signed out: no token, no push, no counts.
    fn forget_session(&self, account: &str) -> CoreResult<()> {
        let _ = self.opts.secrets.delete(&token_key(account));
        let mut inner = self.lock();
        inner.summaries.remove(account);
        inner.server_now.remove(account);
        if let Some(r) = inner.file.accounts.iter_mut().find(|r| r.id == account) {
            r.signed_in = false;
            r.push = None;
            r.notified.clear();
            // Signed out, here or from somewhere else: the sealed copies
            // of the keys go too.
            if std::mem::take(&mut r.bio) {
                self.drop_bio_copy(account);
            }
        }
        self.save(&inner)
    }

    pub async fn account_sign_out(&self, account: &str) -> CoreResult<()> {
        let r = self.record(account)?;
        self.end_session(&r).await?;
        self.forget_session(account)?;
        self.update(account, |r| r.pending = None)?;
        self.emit_accounts();
        self.emit(Event::SummaryChanged(self.summary()));
        Ok(())
    }

    pub async fn account_remove(&self, account: &str) -> CoreResult<()> {
        let r = self.record(account)?;
        self.end_session(&r).await?;
        if r.bio {
            self.drop_bio_copy(account);
        }
        {
            let mut inner = self.lock();
            inner.file.accounts.retain(|r| r.id != account);
            if inner.file.active.as_deref() == Some(account) {
                inner.file.active = inner.file.accounts.first().map(|r| r.id.clone());
            }
            inner.summaries.remove(account);
            inner.server_now.remove(account);
            inner.stores.remove(account);
            self.save(&inner)?;
        }
        match std::fs::remove_file(self.store_path(account)) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(CoreError::storage(e)),
        }
        self.emit_accounts();
        self.emit(Event::SummaryChanged(self.summary()));
        Ok(())
    }

    /// Fetch the instance's identity and compare it with the pinned one.
    /// A mismatch marks the account and is an error; so the caller sends
    /// nothing more.
    async fn check_identity(&self, r: &Record) -> CoreResult<()> {
        let wk = self.well_known(&Self::base(r)?).await?;
        if wk.instance_id.as_str() != r.instance_id || wk.identity_pubkey != r.identity_pubkey {
            tracing::warn!(account = %r.id, "the instance's identity changed");
            self.update(&r.id, |r| r.problem = Some(Problem::IdentityChanged))?;
            self.emit_accounts();
            return Err(CoreError::identity_changed());
        }
        let name = plain(&wk.name);
        let relay = wk.ally_app.as_ref().and_then(|a| a.push_relay.clone());
        let problem = (wk.ally_app.is_none() || wk.protocol < PROTOCOL_VERSION)
            .then_some(Problem::InstanceTooOld);
        if name != r.instance_name || relay != r.push_relay || problem != r.problem {
            self.update(&r.id, |r| {
                r.instance_name = name;
                r.push_relay = relay;
                r.problem = problem;
            })?;
            self.emit_accounts();
        }
        // Nothing is sent to an instance that speaks another protocol
        // (§15): the keys it would be sent are not the ones it expects.
        if problem.is_some() {
            return Err(Self::instance_too_old());
        }
        if wk.protocol > PROTOCOL_VERSION {
            return Err(Self::app_too_old());
        }
        Ok(())
    }

    // -- signing in ----------------------------------------------------------

    /// Ask the instance to email a sign-in link that only this app can use.
    pub async fn signin_start(&self, account: &str, email: &str) -> CoreResult<PendingSignIn> {
        let r = self.usable(account)?;
        self.check_identity(&r).await?;
        let email = email.trim();
        if email.is_empty() || email.len() > 254 || !email.contains('@') {
            return Err(CoreError::new(
                "invalid_email",
                "That isn't an email address.",
            ));
        }
        let mut bytes = Zeroizing::new([0u8; 32]);
        getrandom::getrandom(bytes.as_mut_slice())
            .map_err(|e| CoreError::new("internal", format!("no randomness: {e}")))?;
        let verifier = Zeroizing::new(faro_proto::encoding::b64_encode(bytes.as_slice()));
        let challenge = hex::encode(blake3::derive_key(
            "faro app-sign-in challenge v1",
            verifier.as_bytes(),
        ));
        let body = serde_json::json!({
            "email": email,
            "challenge": challenge,
            "label": self.opts.label,
        });
        let url = transport::join(&Self::base(&r)?, "/v1/auth/app/start")?;
        let reply = self
            .http
            .send(
                "POST",
                url,
                None,
                Some(body.to_string().into_bytes()),
                SMALL_MAX,
            )
            .await?;
        match reply.status {
            200..=299 => {}
            404 | 405 => {
                self.update(account, |r| r.problem = Some(Problem::InstanceTooOld))?;
                self.emit_accounts();
                return Err(CoreError::new(
                    "instance_too_old",
                    "This instance is too old for Faro Ally. Its operator needs to update it.",
                ));
            }
            429 => {
                return Err(CoreError::new(
                    "rate_limited",
                    "Too many tries. Wait a little and try again.",
                ))
            }
            _ => return Err(Self::refused(&reply)),
        }
        let pending = PendingRecord {
            email: email.to_owned(),
            expires_at_ms: self.now() + SIGN_IN_TTL_MS,
        };
        self.opts
            .secrets
            .set(&verifier_key(account), &verifier)
            .map_err(secret_err)?;
        self.update(account, |r| r.pending = Some(pending.clone()))?;
        Ok(PendingSignIn {
            account: account.to_owned(),
            email: pending.email,
            expires_at_ms: pending.expires_at_ms,
        })
    }

    /// The instance said no in a way the core has no better words for.
    fn refused(reply: &Reply) -> CoreError {
        let code = reply.error_code().unwrap_or_default();
        CoreError::new(
            "instance_refused",
            format!("The instance refused ({} {code}).", reply.status),
        )
    }

    pub fn signin_pending(&self) -> Vec<PendingSignIn> {
        let now = self.now();
        self.lock()
            .file
            .accounts
            .iter()
            .filter_map(|r| {
                let p = r.pending.as_ref().filter(|p| p.expires_at_ms > now)?;
                Some(PendingSignIn {
                    account: r.id.clone(),
                    email: p.email.clone(),
                    expires_at_ms: p.expires_at_ms,
                })
            })
            .collect()
    }

    pub fn signin_cancel(&self, account: &str) -> CoreResult<()> {
        self.update(account, |r| r.pending = None)?;
        self.opts
            .secrets
            .delete(&verifier_key(account))
            .map_err(secret_err)
    }

    /// Finish a sign-in with a link the person pasted.
    pub async fn signin_finish(&self, pasted: &str) -> CoreResult<AppAccount> {
        match link::parse(pasted, self.opts.info.dev) {
            Ok(Link::SignIn { instance, token }) => self.finish(&instance, &token).await,
            _ => Err(CoreError::new(
                "invalid_or_expired_link",
                "That isn't a sign-in link.",
            )),
        }
    }

    async fn finish(&self, instance: &Url, token: &str) -> CoreResult<AppAccount> {
        let now = self.now();
        // Only a sign-in this app started, to the same instance, still
        // pending. Anything else is ignored: the token is sent nowhere.
        let r = {
            let inner = self.lock();
            let live = |r: &&Record| r.pending.as_ref().is_some_and(|p| p.expires_at_ms > now);
            let found = inner
                .file
                .accounts
                .iter()
                .filter(live)
                .find(|r| r.instance_url == instance.as_str())
                .cloned();
            match found {
                Some(r) => r,
                None if inner.file.accounts.iter().any(|r| live(&r)) => {
                    return Err(CoreError::new(
                        "wrong_instance",
                        "That link is for a different instance than the one you're signing in to.",
                    ))
                }
                None => {
                    return Err(CoreError::new(
                        "no_pending_sign_in",
                        "Faro Ally isn't waiting for a sign-in link. Ask for a new one.",
                    ))
                }
            }
        };
        if r.problem == Some(Problem::IdentityChanged) {
            return Err(CoreError::identity_changed());
        }
        let verifier = self
            .opts
            .secrets
            .get(&verifier_key(&r.id))
            .map_err(secret_err)?
            .ok_or_else(|| {
                CoreError::new(
                    "no_pending_sign_in",
                    "Faro Ally isn't waiting for a sign-in link. Ask for a new one.",
                )
            })?;
        self.check_identity(&r).await?;
        let body = Zeroizing::new(
            serde_json::json!({ "token": token, "verifier": verifier.as_str() }).to_string(),
        );
        let url = transport::join(&Self::base(&r)?, "/v1/auth/app/finish")?;
        let reply = self
            .http
            .send("POST", url, None, Some(body.as_bytes().to_vec()), SMALL_MAX)
            .await?;
        match (reply.status, reply.error_code().as_deref()) {
            (200, _) => {}
            (401, _) => {
                return Err(CoreError::new(
                    "invalid_or_expired_link",
                    "That link didn't work. It may have expired, or been asked for somewhere else.",
                ))
            }
            (403, Some("registration_closed")) => {
                return Err(CoreError::new(
                    "registration_closed",
                    "This instance isn't taking new accounts. Ask for an invitation.",
                ))
            }
            (429, _) => {
                return Err(CoreError::new(
                    "rate_limited",
                    "Too many tries. Wait a little and try again.",
                ))
            }
            _ => return Err(Self::refused(&reply)),
        }
        let done: FinishWire = reply.json()?;
        let session = Zeroizing::new(done.session_token);
        // The account may be signed in already: the person signed in again
        // to confirm it's them (deleting an account needs a recent sign-in),
        // or as someone else. The session this one replaces is ended below.
        let replaced = self.token(&r).ok().filter(|old| **old != *session);
        let same_person = r.signed_in && r.user.as_ref().is_some_and(|u| u.id == done.user.id);
        self.opts
            .secrets
            .set(&token_key(&r.id), &session)
            .map_err(secret_err)?;
        let _ = self.opts.secrets.delete(&verifier_key(&r.id));
        let user = UserBrief {
            display_name: plain(&done.user.display_name),
            ..done.user
        };
        self.update(&r.id, |r| {
            r.signed_in = true;
            r.user = Some(user);
            r.pending = None;
            if !same_person {
                // Someone else's keys are not this person's to unlock.
                if std::mem::take(&mut r.bio) {
                    self.drop_bio_copy(&r.id);
                }
                r.push = None;
                r.notified.clear();
                // Counts start at the first poll: what was there before
                // isn't "new".
                r.seen_at_ms = 0;
            }
            // The same person again keeps their counts, and push stays on:
            // the registration went with the old session, and the next poll
            // makes it again for this one (`push_maintain`).
        })?;
        if let Some(old) = replaced {
            // Best effort, as signing out is: a session left behind would
            // sit in the person's list of sessions until it expired.
            let url = transport::join(&Self::base(&r)?, "/v1/auth/logout")?;
            if let Err(e) = self
                .http
                .send("POST", url, Some(&old), None, SMALL_MAX)
                .await
            {
                tracing::warn!(account = %r.id, error = %e.code, "the replaced session wasn't ended on the instance");
            }
        }
        self.emit_accounts();
        Ok(self.view(&self.record(&r.id)?))
    }

    // -- links ---------------------------------------------------------------

    /// A link the system opened the app with. Reports through events: the
    /// shell has nobody to answer.
    pub async fn handle_link(&self, url: &str) {
        match link::parse(url, self.opts.info.dev) {
            Ok(Link::SignIn { instance, token }) => match self.finish(&instance, &token).await {
                Ok(a) => self.emit(Event::SigninFinished { account: a.id }),
                Err(e) => self.emit(Event::SigninFailed(e)),
            },
            Ok(Link::Invite {
                instance,
                token,
                own,
            }) => {
                let account = self
                    .lock()
                    .file
                    .accounts
                    .iter()
                    .find(|r| r.instance_url == instance.as_str())
                    .map(|r| r.id.clone());
                self.lock().pending_link = Some(HeldLink {
                    link: PendingLink::Invite {
                        account,
                        instance_url: display_url(instance.as_str()),
                        token,
                        own,
                    },
                    offered: false,
                    at_ms: self.now(),
                });
                self.emit(Event::LinkReceived);
            }
            Ok(Link::Open {
                instance,
                member,
                nonce,
            }) => self.open_link(&instance, &member, nonce.as_deref()),
            Err(e) => {
                tracing::info!(error = %e, "ignored a link");
                // Never the link itself: it may carry a token.
                self.emit(Event::SigninFailed(CoreError::new(
                    "invalid_link",
                    "Faro Ally was opened with a link it doesn't understand.",
                )));
            }
        }
    }

    /// A click on a notification, or a link from anywhere pretending to be
    /// one. Nothing is added for it: the instance must be an account that is
    /// signed in, and the member one that account's last poll named. What
    /// doesn't match is dropped with a log line that says nothing about it.
    fn open_link(&self, instance: &Url, member: &str, nonce: Option<&str>) {
        let held = {
            let inner = self.lock();
            let known = inner
                .file
                .accounts
                .iter()
                .find(|r| r.instance_url == instance.as_str() && r.signed_in && r.problem.is_none())
                .and_then(|r| {
                    let m = inner
                        .summaries
                        .get(&r.id)?
                        .members
                        .iter()
                        .find(|m| m.member_id == member)?;
                    Some((r, m))
                });
            let Some((r, m)) = known else {
                tracing::info!("ignored a link to an instance or member the app doesn't know");
                return;
            };
            // This run's own notification, for the account that is open.
            let fresh = nonce == Some(inner.open_nonce.as_str())
                && inner.file.active.as_deref() == Some(r.id.as_str());
            HeldLink {
                link: PendingLink::Open {
                    account: r.id.clone(),
                    instance_url: display_url(&r.instance_url),
                    instance_name: r.instance_name.clone(),
                    member_id: m.member_id.clone(),
                    member_name: m.display_name.clone(),
                    confirm: !fresh,
                },
                offered: false,
                at_ms: self.now(),
            }
        };
        self.lock().pending_link = Some(held);
        self.emit(Event::LinkReceived);
    }

    /// The link a notification for `member` carries.
    fn open_link_for(&self, nonce: &str, r: &Record, member: &str) -> String {
        let mut url = Url::parse(&format!("{}://open", link::SCHEME)).expect("a fixed URL");
        url.query_pairs_mut()
            .append_pair("i", &display_url(&r.instance_url))
            .append_pair("member", member)
            .append_pair("n", nonce);
        url.into()
    }

    /// The link the app was opened with, once.
    ///
    /// An invitation to an instance that isn't in the app is offered once
    /// with `account: null`, so the pages can add the instance, and again
    /// (with the account) the first time it is asked for after that. It is
    /// kept in memory only, for at most [`HELD_LINK_TTL_MS`].
    pub fn take_pending_link(&self) -> Option<PendingLink> {
        let now = self.now();
        let mut inner = self.lock();
        let held = inner.pending_link.take()?;
        if now - held.at_ms > HELD_LINK_TTL_MS {
            return None;
        }
        let PendingLink::Invite {
            account: None,
            instance_url,
            token,
            own,
        } = held.link
        else {
            return Some(held.link);
        };
        let account = inner
            .file
            .accounts
            .iter()
            .find(|r| display_url(&r.instance_url) == instance_url)
            .map(|r| r.id.clone());
        let link = PendingLink::Invite {
            account: account.clone(),
            instance_url,
            token,
            own,
        };
        if account.is_some() {
            return Some(link);
        }
        let first = !held.offered;
        inner.pending_link = Some(HeldLink {
            link: link.clone(),
            offered: true,
            at_ms: held.at_ms,
        });
        first.then_some(link)
    }

    // -- the pages' requests -------------------------------------------------

    async fn page_request(
        &self,
        account: &str,
        method: &str,
        path: &str,
        body: Option<String>,
        max_bytes: Option<usize>,
    ) -> CoreResult<Reply> {
        if !transport::allowed(method, path) {
            return Err(CoreError::new(
                "path_not_allowed",
                "That request isn't one the app makes.",
            ));
        }
        let r = self.usable(account)?;
        let token = match self.token(&r) {
            Ok(t) => Some(t),
            Err(_) if transport::is_public(method, path) => None,
            Err(e) => return Err(e),
        };
        if body.as_ref().is_some_and(|b| b.len() > MAX_REQUEST_BYTES) {
            return Err(CoreError::new(
                "too_large",
                "That is too much to send at once.",
            ));
        }
        let url = transport::join(&Self::base(&r)?, path)?;
        let max = max_bytes.unwrap_or(DEFAULT_MAX_BYTES).min(HARD_MAX_BYTES);
        let reply = self
            .http
            .send(
                method,
                url,
                token.as_ref().map(|t| t.as_str()),
                body.map(String::into_bytes),
                max,
            )
            .await?;
        // The session is gone on the instance (ended elsewhere, or expired):
        // the app is signed out here too. The page still gets its 401.
        if token.is_some()
            && reply.status == 401
            && reply.error_code().as_deref() == Some("unauthorized")
        {
            self.forget_session(account)?;
            self.emit_accounts();
            self.emit(Event::SummaryChanged(self.summary()));
        }
        Ok(reply)
    }

    /// A request from the pages. `body` is JSON text.
    pub async fn api(
        &self,
        account: &str,
        method: &str,
        path: &str,
        body: Option<String>,
        max_bytes: Option<usize>,
    ) -> CoreResult<ApiResponse> {
        let reply = self
            .page_request(account, method, path, body, max_bytes)
            .await?;
        Ok(ApiResponse {
            status: reply.status,
            retry_after_secs: reply.retry_after_secs,
            body: String::from_utf8_lossy(&reply.body).into_owned(),
        })
    }

    /// A `GET` whose answer is bytes: a blob, the instance's logo.
    pub async fn api_bytes(
        &self,
        account: &str,
        path: &str,
        max_bytes: Option<usize>,
    ) -> CoreResult<ApiBytes> {
        let reply = self
            .page_request(account, "GET", path, None, max_bytes)
            .await?;
        Ok(ApiBytes {
            status: reply.status,
            content_type: reply.content_type,
            body_b64: base64::engine::general_purpose::STANDARD.encode(&reply.body),
        })
    }

    // -- the pages' store ----------------------------------------------------

    fn store_path(&self, account: &str) -> PathBuf {
        self.opts
            .data_dir
            .join("store")
            .join(format!("{account}.json"))
    }

    fn with_store<T>(
        &self,
        account: &str,
        f: impl FnOnce(&mut Store) -> CoreResult<(T, bool)>,
    ) -> CoreResult<T> {
        let mut inner = self.lock();
        // Only an account in the list names a file.
        if !inner.file.accounts.iter().any(|r| r.id == account) {
            return Err(CoreError::no_account());
        }
        let path = self.store_path(account);
        if !inner.stores.contains_key(account) {
            let store = match std::fs::read(&path) {
                Ok(bytes) => serde_json::from_slice(&bytes)
                    .map_err(|e| CoreError::storage(format!("store: {e}")))?,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => Store::new(),
                Err(e) => return Err(CoreError::storage(e)),
            };
            inner.stores.insert(account.to_owned(), store);
        }
        let store = inner.stores.get_mut(account).expect("just inserted");
        let (out, changed) = f(store)?;
        if changed {
            let bytes = serde_json::to_vec(store).map_err(CoreError::storage)?;
            write_private(&path, &bytes).map_err(CoreError::storage)?;
        }
        Ok(out)
    }

    /// Everything the pages keep for this account.
    pub fn store_load(&self, account: &str) -> CoreResult<BTreeMap<String, String>> {
        self.with_store(account, |s| Ok((s.clone(), false)))
    }

    /// Set a key, or remove it with `None`.
    pub fn store_set(&self, account: &str, key: &str, value: Option<&str>) -> CoreResult<()> {
        if key.is_empty() || key.len() > MAX_STORE_KEY {
            return Err(CoreError::new(
                "invalid_key",
                "That key is empty or too long.",
            ));
        }
        if value.is_some_and(|v| v.len() > MAX_STORE_VALUE) {
            return Err(CoreError::new(
                "too_large",
                "That value is too large to keep.",
            ));
        }
        self.with_store(account, |s| match value {
            None => Ok(((), s.remove(key).is_some())),
            Some(v) => {
                let others: usize = s
                    .iter()
                    .filter(|(k, _)| k.as_str() != key)
                    .map(|(k, v)| k.len() + v.len())
                    .sum();
                if others + key.len() + v.len() > MAX_STORE_TOTAL {
                    return Err(CoreError::new("store_full", "The app's store is full."));
                }
                let changed = s.get(key).map(String::as_str) != Some(v);
                if changed {
                    s.insert(key.to_owned(), v.to_owned());
                }
                Ok(((), changed))
            }
        })
    }

    // -- what's new ----------------------------------------------------------

    /// The last poll's answer for every signed-in account. No network.
    pub fn summary(&self) -> Vec<AccountSummary> {
        let inner = self.lock();
        inner
            .file
            .accounts
            .iter()
            .filter_map(|r| inner.summaries.get(&r.id).cloned())
            .collect()
    }

    /// Poll every signed-in account now, raise notifications for what is
    /// newly urgent, and (on a phone) keep push registrations fresh.
    pub async fn summary_refresh(&self) -> Vec<AccountSummary> {
        let records: Vec<Record> = self
            .lock()
            .file
            .accounts
            .iter()
            .filter(|r| r.signed_in && r.problem.is_none())
            .cloned()
            .collect();
        let many = self.lock().file.accounts.len() > 1;
        for r in &records {
            match self.poll_one(r, many).await {
                Ok(()) => {}
                Err(e) => {
                    tracing::debug!(account = %r.id, error = %e.code, "poll failed");
                    let now = self.now();
                    let mut inner = self.lock();
                    // Signed out or marked meanwhile: nothing to keep.
                    if inner
                        .file
                        .accounts
                        .iter()
                        .any(|a| a.id == r.id && a.signed_in && a.problem.is_none())
                    {
                        let s = inner
                            .summaries
                            .entry(r.id.clone())
                            .or_insert(AccountSummary {
                                account: r.id.clone(),
                                ok: false,
                                checked_at_ms: now,
                                members: Vec::new(),
                            });
                        s.ok = false;
                        s.checked_at_ms = now;
                    }
                }
            }
        }
        self.push_maintain().await;
        let all = self.summary();
        self.emit(Event::SummaryChanged(all.clone()));
        all
    }

    async fn poll_one(&self, r: &Record, many: bool) -> CoreResult<()> {
        self.check_identity(r).await?;
        // Counts are of what the instance received after the person last
        // looked, by the instance's clock. Just signed in, there is no such
        // moment yet: ask for nothing, and start from the instance's "now".
        let baseline = r.seen_at_ms <= 0;
        let since = if baseline {
            NOTHING_YET_MS
        } else {
            r.seen_at_ms
        };
        let path = format!("/v1/ally/summary?since_ms={since}");
        let reply = self
            .page_request(&r.id, "GET", &path, None, Some(SMALL_MAX))
            .await?;
        if reply.status != 200 {
            return Err(Self::refused(&reply));
        }
        let wire: SummaryWire = reply.json()?;
        let now = self.now();
        let mut notes = Vec::new();
        {
            let mut inner = self.lock();
            let nonce = inner.open_nonce.clone();
            let Some(rec) = inner
                .file
                .accounts
                .iter_mut()
                .find(|a| a.id == r.id && a.signed_in)
            else {
                return Ok(());
            };
            // The person looked while the request was out: these counts
            // are from before that, so they aren't shown.
            if rec.seen_at_ms != r.seen_at_ms {
                return Ok(());
            }
            let mut changed = baseline;
            if baseline {
                rec.seen_at_ms = wire.now_ms.max(1);
            }
            for m in wire.members.iter().filter(|m| !m.is_self) {
                let Some(u) = &m.newest_urgent else { continue };
                let last = rec.notified.get(&m.member_id).copied().unwrap_or(0);
                if u.received_at_ms <= last.max(rec.seen_at_ms) {
                    continue;
                }
                rec.notified.insert(m.member_id.clone(), u.received_at_ms);
                changed = true;
                if !rec.notifications {
                    continue;
                }
                let member = plain(&m.display_name);
                let body = match (m.urgent, u.device_name.as_deref().map(plain)) {
                    (n, _) if n > 1 => {
                        format!("Urgent: {n} new alerts for {member}. Open Faro Ally to view.")
                    }
                    (_, Some(device)) if !device.is_empty() => format!(
                        "Urgent: new alert for {member} on {device}. Open Faro Ally to view."
                    ),
                    _ => format!("Urgent: new alert for {member}. Open Faro Ally to view."),
                };
                notes.push(Notification {
                    account: rec.id.clone(),
                    member_id: m.member_id.clone(),
                    link: self.open_link_for(&nonce, rec, &m.member_id),
                    title: if many {
                        format!("Faro Ally: {}", rec.instance_name)
                    } else {
                        "Faro Ally".to_owned()
                    },
                    body,
                });
            }
            let before = rec.notified.len();
            rec.notified
                .retain(|id, _| wire.members.iter().any(|m| &m.member_id == id));
            changed |= rec.notified.len() != before;
            let id = rec.id.clone();
            inner.server_now.insert(id.clone(), wire.now_ms);
            inner.summaries.insert(
                id.clone(),
                AccountSummary {
                    account: id,
                    ok: true,
                    checked_at_ms: now,
                    members: wire
                        .members
                        .into_iter()
                        .map(|m| MemberCount {
                            member_id: m.member_id,
                            display_name: plain(&m.display_name),
                            is_self: m.is_self,
                            urgent: m.urgent,
                            normal: m.normal,
                            newest_ms: m.newest_ms,
                        })
                        .collect(),
                },
            );
            if changed {
                self.save(&inner)?;
            }
        }
        for n in notes {
            self.emit(Event::Notify(n));
        }
        Ok(())
    }

    /// The person looked at this account: counts start again from now.
    pub fn summary_seen(&self, account: &str) -> CoreResult<()> {
        {
            let mut inner = self.lock();
            // The instance's clock at the last poll. Without one there is
            // nothing counted to clear.
            let seen = inner.server_now.get(account).copied().unwrap_or(0);
            let r = inner
                .file
                .accounts
                .iter_mut()
                .find(|r| r.id == account)
                .ok_or_else(CoreError::no_account)?;
            r.seen_at_ms = r.seen_at_ms.max(seen);
            r.notified.clear();
            if let Some(s) = inner.summaries.get_mut(account) {
                for m in &mut s.members {
                    m.urgent = 0;
                    m.normal = 0;
                }
            }
            self.save(&inner)?;
        }
        self.emit(Event::SummaryChanged(self.summary()));
        Ok(())
    }

    // -- unlocking keys with a fingerprint or a face ---------------------------
    //
    // The pages hold a person's keys in memory, unlocked with a passphrase
    // (docs/ALLY-APP.md §9.1). When the person turns this on, the pages hand
    // the core a copy of the unlocked key and the core has the device seal
    // it (`Biometrics::seal`): encrypted to a key that lives in the device's
    // secure hardware and works only after a fingerprint or face. The sealed
    // copy goes in the secret store, which is the system's keychain. So a
    // key is no longer in memory only, and that is the person's choice, per
    // key and per device. What is on disk is useless without this device
    // and that check.

    fn bio_context(r: &Record, user: &UserBrief) -> Vec<u8> {
        // What the copy is for. Sealed in, so a copy can't be opened for
        // another person, account or instance.
        format!(
            "faro-ally biometric unlock v2\n{}\n{}\n{}",
            r.instance_id, r.id, user.id
        )
        .into_bytes()
    }

    fn invalid_key() -> CoreError {
        CoreError::new("invalid_key", "That isn't a key the app unlocks.")
    }

    fn bio_unavailable() -> CoreError {
        CoreError::new(
            "bio_unavailable",
            "This device can't unlock your keys with a fingerprint or face right now.",
        )
    }

    /// The signed-in person of a usable account.
    fn bio_account(&self, account: &str) -> CoreResult<(Record, UserBrief)> {
        let r = self.usable(account)?;
        let user = r
            .user
            .clone()
            .filter(|_| r.signed_in)
            .ok_or_else(CoreError::not_signed_in)?;
        Ok((r, user))
    }

    fn bio_view(&self, r: &Record) -> BioStatus {
        match self.opts.biometrics.as_ref().map(|b| b.device()) {
            Some(d) => BioStatus {
                available: d.available,
                method: d.method,
                enabled: r.signed_in && r.bio,
            },
            None => BioStatus {
                available: BioAvailability::Unavailable,
                method: None,
                enabled: false,
            },
        }
    }

    /// What the device offers and whether a copy of the account's keys is
    /// kept. Reads no secret and asks the person nothing.
    pub fn bio_status(&self, account: &str) -> CoreResult<BioStatus> {
        Ok(self.bio_view(&self.record(account)?))
    }

    /// Keep a sealed copy of the account's key seed (`secret`, the base64url
    /// of 32 bytes) that only the device's fingerprint or face check opens.
    /// Replaces any earlier copy.
    pub fn bio_enable(&self, account: &str, secret: &str) -> CoreResult<BioStatus> {
        let (r, user) = self.bio_account(account)?;
        let bio = self
            .opts
            .biometrics
            .as_ref()
            .filter(|b| b.device().available == BioAvailability::Ready)
            .ok_or_else(Self::bio_unavailable)?;
        let secret = Zeroizing::new(secret.to_owned());
        let bytes = Zeroizing::new(
            faro_proto::encoding::b64_decode(&secret)
                .ok()
                .filter(|b| b.len() == BIO_SECRET_LEN)
                .ok_or_else(Self::invalid_key)?,
        );
        let sealed = bio
            .seal(account, &bytes, &Self::bio_context(&r, &user))
            .map_err(|e| match e {
                BioError::Unavailable => Self::bio_unavailable(),
                // Sealing asks the person on Windows and Android, and they
                // may say no: nothing is kept, and nothing is wrong.
                BioError::Cancelled => CoreError::new("bio_cancelled", "Cancelled."),
                e => CoreError::new(
                    "bio_failed",
                    format!("The device couldn't keep the key ({e:?})."),
                ),
            })?;
        self.opts
            .secrets
            .set(
                &bio_key(account),
                &faro_proto::encoding::b64_encode(&sealed),
            )
            .map_err(secret_err)?;
        self.update(account, |r| r.bio = true)?;
        Ok(self.bio_view(&self.record(account)?))
    }

    /// Ask for the fingerprint or face and hand the pages the key seed.
    /// Waits for the person: the shell calls it off the window's thread.
    ///
    /// Errors: `bio_not_enabled`, `bio_unavailable`, `bio_cancelled`,
    /// `bio_invalidated` (the copy can no longer be opened and has been
    /// deleted: unlock with the passphrase), `bio_failed`.
    pub fn bio_unlock(&self, account: &str) -> CoreResult<BioSecret> {
        let (r, user) = self.bio_account(account)?;
        let not_enabled = || {
            CoreError::new(
                "bio_not_enabled",
                "No copy of your keys is kept on this device. Unlock with your passphrase.",
            )
        };
        if !r.bio {
            return Err(not_enabled());
        }
        let bio = self
            .opts
            .biometrics
            .as_ref()
            .ok_or_else(Self::bio_unavailable)?;
        let key = bio_key(account);
        let sealed = self
            .opts
            .secrets
            .get(&key)
            .map_err(secret_err)?
            .and_then(|s| faro_proto::encoding::b64_decode(&s).ok());
        let Some(sealed) = sealed else {
            // The record says there is a copy and the store has none (or
            // not one that reads): there isn't one.
            self.bio_forget(account)?;
            return Err(not_enabled());
        };
        match bio.open(account, &sealed, &Self::bio_context(&r, &user), BIO_REASON) {
            Ok(secret) => Ok(BioSecret {
                secret: faro_proto::encoding::b64_encode(&secret),
            }),
            Err(BioError::Cancelled) => Err(CoreError::new("bio_cancelled", "Cancelled.")),
            Err(BioError::Unavailable) => Err(Self::bio_unavailable()),
            Err(BioError::Invalidated) => {
                self.bio_forget(account)?;
                Err(CoreError::new(
                    "bio_invalidated",
                    "The copy of your keys on this device can no longer be opened, so it was deleted. Unlock with your passphrase.",
                ))
            }
            Err(BioError::Failed(why)) => Err(CoreError::new(
                "bio_failed",
                format!("The device couldn't open the key ({why})."),
            )),
        }
    }

    /// Delete the sealed copy. The keys themselves are untouched.
    pub fn bio_disable(&self, account: &str) -> CoreResult<BioStatus> {
        self.record(account)?;
        self.bio_forget(account)?;
        Ok(self.bio_view(&self.record(account)?))
    }

    fn bio_forget(&self, account: &str) -> CoreResult<()> {
        self.opts
            .secrets
            .delete(&bio_key(account))
            .map_err(secret_err)?;
        if let Some(bio) = &self.opts.biometrics {
            bio.discard(account);
        }
        self.update(account, |r| r.bio = false)?;
        Ok(())
    }

    /// Delete an account's sealed copy and the device key behind it, where
    /// the caller can't do anything about a failure.
    fn drop_bio_copy(&self, account: &str) {
        let _ = self.opts.secrets.delete(&bio_key(account));
        if let Some(bio) = &self.opts.biometrics {
            bio.discard(account);
        }
    }

    // -- push ----------------------------------------------------------------

    fn push_unavailable() -> CoreError {
        CoreError::new(
            "push_unavailable",
            "Push isn't available for this account on this device.",
        )
    }

    /// Get a handle from the relay for `token` and give it to the instance.
    async fn push_register(&self, r: &Record, token: &PushToken) -> CoreResult<()> {
        let relay = self.relay.as_ref().ok_or_else(Self::push_unavailable)?;
        let bearer = self.token(r)?;
        let req = HandleRequest {
            platform: token.platform,
            token: token.token.clone(),
            environment: token.environment,
            // The pinned key: only this instance can send with the handle.
            instance_key: r.identity_pubkey,
        };
        let body = Zeroizing::new(serde_json::to_vec(&req).map_err(CoreError::storage)?);
        let unreachable = |why: String| {
            CoreError::new(
                "relay_unreachable",
                format!("Couldn't reach the push relay ({why})."),
            )
        };
        let url = transport::join(relay, HANDLES_PATH)?;
        let reply = self
            .http
            .send("POST", url, None, Some(body.to_vec()), SMALL_MAX)
            .await
            .map_err(|e| unreachable(e.message))?;
        if reply.status != 200 {
            return Err(unreachable(format!("it answered {}", reply.status)));
        }
        let handle: HandleResponse = reply
            .json()
            .map_err(|_| unreachable("it answered with something unexpected".into()))?;
        let body = serde_json::json!({ "platform": token.platform, "handle": handle.handle });
        let url = transport::join(&Self::base(r)?, "/v1/me/push-registration")?;
        let reply = self
            .http
            .send(
                "PUT",
                url,
                Some(&bearer),
                Some(body.to_string().into_bytes()),
                SMALL_MAX,
            )
            .await?;
        match reply.status {
            200..=299 => {}
            409 => return Err(Self::push_unavailable()),
            _ => return Err(Self::refused(&reply)),
        }
        let record = PushRecord {
            platform: token.platform,
            registered_at_ms: self.now(),
            token_hash: blake3::hash(token.token.as_bytes()).to_hex().to_string(),
        };
        self.update(&r.id, |r| r.push = Some(record))
    }

    /// Turn push on for an account: ask the person, then the relay, then
    /// the instance.
    pub async fn push_enable(&self, account: &str) -> CoreResult<AppAccount> {
        let r = self.usable(account)?;
        self.token(&r)?;
        self.check_identity(&r).await?;
        // As the instance says now, not as it said when last asked.
        let r = self.usable(account)?;
        let tokens = self
            .opts
            .push_tokens
            .as_ref()
            .filter(|_| self.push_available(&r))
            .ok_or_else(Self::push_unavailable)?;
        {
            // Waits out an address being given up; nothing else holds this
            // for longer than that.
            let _registering = self.push_address.lock().await;
            let token = tokens.token(true).await?;
            self.push_register(&r, &token).await?;
        }
        self.emit_accounts();
        Ok(self.view(&self.record(account)?))
    }

    pub async fn push_disable(&self, account: &str) -> CoreResult<AppAccount> {
        let r = self.usable(account)?;
        if r.push.is_some() {
            let bearer = self.token(&r)?;
            let url = transport::join(&Self::base(&r)?, "/v1/me/push-registration")?;
            let reply = self
                .http
                .send("DELETE", url, Some(&bearer), None, SMALL_MAX)
                .await?;
            // Gone already (the session, or the registration) is as good.
            if !reply.is_success() && !matches!(reply.status, 401 | 403 | 404) {
                return Err(Self::refused(&reply));
            }
            self.update(account, |r| r.push = None)?;
            self.emit_accounts();
            self.push_forget_if_unused().await;
        }
        Ok(self.view(&self.record(account)?))
    }

    /// When no account has push on, tell the phone to give its push address
    /// up ([`PushTokens::forget`]). An account that is signed out for now
    /// still counts: its push comes back with the next sign-in.
    ///
    /// Not while push is being turned on: no account has it yet, and the
    /// address is the one about to be registered. Android wakes the app
    /// when it makes the address, so a refresh lands exactly there. The
    /// refresh after that one finds the account, or gives the address up
    /// if turning push on failed.
    async fn push_forget_if_unused(&self) {
        let Some(tokens) = self.opts.push_tokens.as_ref() else {
            return;
        };
        let Ok(_unused) = self.push_address.try_lock() else {
            return;
        };
        let used = self.lock().file.accounts.iter().any(|r| r.push.is_some());
        if !used {
            tokens.forget().await;
        }
    }

    /// Keep registrations working without asking the person anything: a
    /// new handle when the old one is a week old, when the system changed
    /// the push address, or when the instance no longer has one.
    async fn push_maintain(&self) {
        let Some(tokens) = self.opts.push_tokens.as_ref() else {
            return;
        };
        let records: Vec<Record> = self
            .lock()
            .file
            .accounts
            .iter()
            .filter(|r| r.signed_in && r.problem.is_none() && r.push.is_some())
            .cloned()
            .collect();
        if records.is_empty() {
            // Push went off some other way than `push_disable` (another
            // person signed in, the account was removed).
            self.push_forget_if_unused().await;
            return;
        }
        let token = match tokens.token(false).await {
            Ok(t) => t,
            Err(e) => {
                tracing::debug!(error = %e.code, "no push address");
                return;
            }
        };
        let hash = blake3::hash(token.token.as_bytes()).to_hex().to_string();
        for r in records {
            if !self.push_available(&r) {
                // The instance stopped using this relay.
                let _ = self.update(&r.id, |r| r.push = None);
                self.emit_accounts();
                continue;
            }
            let Some(p) = &r.push else { continue };
            let stale = self.now() - p.registered_at_ms > HANDLE_REFRESH_AFTER_MS
                || p.token_hash != hash
                || p.platform != token.platform;
            let registered = match self.push_status(&r).await {
                Ok(v) => v,
                Err(_) => continue,
            };
            if stale || !registered {
                if let Err(e) = self.push_register(&r, &token).await {
                    tracing::debug!(account = %r.id, error = %e.code, "push refresh failed");
                }
            }
        }
    }

    async fn push_status(&self, r: &Record) -> CoreResult<bool> {
        let bearer = self.token(r)?;
        let url = transport::join(&Self::base(r)?, "/v1/me/push-registration")?;
        let reply = self
            .http
            .send("GET", url, Some(&bearer), None, SMALL_MAX)
            .await?;
        if reply.status != 200 {
            return Err(Self::refused(&reply));
        }
        Ok(reply.json::<PushStatusWire>()?.registered)
    }
}
