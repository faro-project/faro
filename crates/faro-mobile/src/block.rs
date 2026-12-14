//! The member's web block list on the iPhone (docs/IOS.md §9, "The web
//! list joins the Choices"; IOS-2; docs/BLOCKING.md §6, §7).
//!
//! The list is the one the member edits in the web app for every device:
//! signed with the member key, sealed to each device's inbox key, stored
//! by the instance as ciphertext. This module is the iPhone's side of it,
//! on the code computers and Android use:
//!
//! * **The inbox key** (`faro_client::block::inbox_key`): an X25519 key in
//!   the key store ([`crate::keys::INBOX_KEY`]), signed with the device key
//!   and published with `PUT /v1/devices/self/inbox-key`. Published once,
//!   again at every [`FaroCore::sync_web_list`] with `force` (the app's
//!   launch, as the desktop service publishes at every start), and again
//!   when a list arrives that this phone can't open.
//! * **Fetching** (`faro_client::block`): `GET /v1/devices/self/block-list`
//!   when the heartbeat names a version newer than the one in force, or
//!   every time with `force`.
//! * **Checking and applying** (`faro_core::blocklist::BlockState`): opened
//!   with the inbox key, the signature verified under the member key pinned
//!   at enrollment, the version judged against the checkpoint (a rollback,
//!   an equivocation or a fork is refused, and the list in force kept),
//!   then applied through `faro_core::loosening` with the `block.*` rules:
//!   blocking more at once, blocking less after the list's delay. Nothing
//!   here checks a list itself: every check is `faro-core`'s and
//!   `faro-crypto`'s, as on a computer.
//! * **The delay clock** (`faro_core::loosening::DelayClock`): the time
//!   waited, on the boot clock ([`faro_platform::apple_boot_clock`] on the
//!   phone), so setting the date changes nothing. After a restart of the
//!   phone the wait pauses until the instance's time is seen again, and is
//!   then credited only as far as the wall clock and the instance agree.
//!   The phone's own choices keep their wall-clock delay (`crate::loosening`):
//!   the phone has two delays (docs/IOS.md §9, "Two delays").
//! * **Events**: each step's `settings_change` events stay in the saved
//!   state until they are in the chain ([`FaroCore::record_settings_change`],
//!   which makes an unblock asked for `urgent`), so a crash sends one again
//!   and never loses one.
//!
//! # Several processes
//!
//! The app and the packet tunnel both run these steps. The state is one
//! record in the shared database ([`crate::store::BLOCK_STATE`]), and every
//! step reads it, observes the clocks, changes it and writes it back inside
//! one `IMMEDIATE` transaction, so the steps of both processes form one
//! sequence of observations, as if one process made them: no time is
//! credited twice. Events are claimed with a lease (`faro_core::loosening`),
//! so a process that dies holding some doesn't strand them.
//!
//! # What the tunnel enforces
//!
//! [`FaroCore::web_filter`] is the web list's choices in force (never an
//! unblock still waiting), and [`union_filter_config`] joins them to the
//! phone's own choices: blocked sites and categories from both, allowed
//! sites from the web list only. A site on both lists stays blocked until
//! it has left both, so it waits for the longer delay.
//!
//! # The member's words on the shield
//!
//! A list can come with the words the member chose for their own block
//! screen (docs/BLOCKING.md §9.1). `faro_core::blocklist::BlockState` keeps
//! them with the list when they verify under the pinned member key and name
//! that very list, and drops them with it. The shield extension can't link
//! this core, so the app and the tunnel ask [`FaroCore::shield_words`] after
//! each step and leave [`ShieldWords::text`] in the app group, where the
//! shield reads it into its subtitle. On an iPhone the shield only covers
//! what the member picked in Apple's picker; a site on the web list is
//! stopped by the tunnel's DNS filter, whose "can't find the server" page
//! Faro can't draw on. No picture: a shield takes no image of Faro's choosing.
//!
//! # Deleting the state is reported
//!
//! The state is written before the inbox key is signed, so a signed inbox
//! key without a state means it was removed; a state that can't be read or
//! doesn't verify means it was edited. Either would drop every waiting
//! unblock's wait, so it starts over and an `integrity_failure` is recorded
//! (the desktop service's components, `block list state: …`).

use crate::core::{lock, FaroCore};
use crate::error::FaroError;
use crate::keys;
use crate::loosening::{random_id, LooseningEvent};
use crate::store::{self, BLOCK_META, BLOCK_STATE, INBOX_KEY_DOC};
use crate::types::{SettingChangeRecord, Tamper};
use faro_client::block::{inbox_key, is_stale_inbox_key};
use faro_client::enroll::Enrollment;
use faro_client::InstanceClient;
use faro_core::blocklist::{Accepted, BlockListRefusal, BlockState, Pins};
use faro_core::loosening::{InstanceTime, Observation};
use faro_crypto::{verify_signed, EncryptionKeypair, SigningKey};
use faro_detect::Category;
use faro_dnsfilter::filter::MAX_LIST_ENTRIES;
use faro_dnsfilter::FilterConfig;
use faro_proto::api::DeviceInboxKeyUpload;
use faro_proto::block::{setting, SealedBlockList};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeSet, HashSet};
use std::sync::Arc;

/// After a list was refused, the same version isn't fetched again for this
/// long, unless asked to (`force`); a newer one is fetched at once.
pub const REFUSED_RETRY_MS: i64 = 60 * 60 * 1000;
/// After the instance said it holds a newer inbox key for this phone, it
/// isn't asked again for this long, unless asked to (`force`).
pub const STALE_KEY_RETRY_MS: i64 = 60 * 60 * 1000;

/// The `integrity_failure` components (the desktop service's).
pub const STATE_MISSING: &str = "block list state: missing";
pub const STATE_UNREADABLE: &str = "block list state: unreadable";
pub const STATE_UNVERIFIED: &str = "block list state: the stored list doesn't verify";

/// A list the phone refused, and when (wall ms).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct Refused {
    version: u64,
    at_ms: i64,
    reason: String,
}

/// [`crate::store::BLOCK_META`]: what the steps keep besides the state.
/// Read leniently: a record that can't be read is an empty one, which only
/// makes the phone fetch and publish again.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
struct BlockMeta {
    /// The latest version the instance named in a heartbeat.
    #[serde(default)]
    latest: Option<u64>,
    /// The signed inbox key the instance accepted.
    #[serde(default)]
    published: Option<DeviceInboxKeyUpload>,
    /// When the instance last said it holds a newer inbox key (wall ms).
    #[serde(default)]
    stale_key_at_ms: Option<i64>,
    #[serde(default)]
    refused: Option<Refused>,
    /// `integrity_failure` components found and not recorded yet.
    #[serde(default)]
    integrity: Vec<String>,
}

fn read_meta(c: &rusqlite::Connection) -> Result<BlockMeta, FaroError> {
    Ok(store::get_raw_in(c, BLOCK_META)?
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default())
}

/// The pins a list is checked against: what the phone pinned at
/// enrollment, and its own id.
fn pins(e: &Enrollment) -> Pins {
    Pins {
        instance_id: e.instance_id.clone(),
        member_id: e.member_id.clone(),
        member_sign_pubkey: e.member_sign_pubkey,
        device_id: e.device_id.clone(),
    }
}

/// The saved state, or a new one and the integrity failure that made it
/// (module docs).
fn load_state(
    c: &rusqlite::Connection,
    pins: &Pins,
) -> Result<(BlockState, Option<&'static str>), FaroError> {
    let Some(raw) = store::get_raw_in(c, BLOCK_STATE)? else {
        let missing = store::get_raw_in(c, INBOX_KEY_DOC)?.is_some();
        return Ok((BlockState::new(), missing.then_some(STATE_MISSING)));
    };
    Ok(match serde_json::from_str::<BlockState>(&raw) {
        Ok(mut s) => match s.verify(pins) {
            Ok(()) => (s, None),
            Err(_) => (BlockState::new(), Some(STATE_UNVERIFIED)),
        },
        Err(_) => (BlockState::new(), Some(STATE_UNREADABLE)),
    })
}

/// The web list's choices in force, as `faro_dnsfilter` takes them, without
/// the instance's host (the tunnel's filter adds its own). A category this
/// build doesn't know is left out, as on a computer.
pub(crate) fn filter_config(state: &BlockState) -> FilterConfig {
    let c = state.choices();
    FilterConfig {
        categories: c
            .set(setting::CATEGORY_PREFIX)
            .iter()
            .filter_map(|n| n.parse::<Category>().ok())
            .collect(),
        block: c.set(setting::SITE).iter().cloned().collect(),
        allow: c.set(setting::ALLOWED).iter().cloned().collect(),
        instance_host: None,
    }
}

// MARK: What Swift sees

/// An unblock from the web list that waits, for the Choices screen.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct WebUnblock {
    pub id: String,
    /// When this phone received the list that asked for it (wall ms).
    pub requested_at_ms: i64,
    /// How much longer it waits, on the phone's delay clock, as of the
    /// last step. Paused while [`WebListStatus::clock_paused`].
    pub remaining_ms: u64,
    /// The delay it waits, in seconds.
    pub delay_secs: u64,
    /// What it changes (`block.site`, `block.category.<name>`,
    /// `block.allowed`, `block.delay_hours`), as allies see it.
    pub changes: Vec<SettingChangeRecord>,
}

/// The web list on this phone, for the status and Choices screens.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct WebListStatus {
    /// The version in force; `None` until the first list, when the web
    /// list blocks nothing on this phone.
    pub list_version: Option<u64>,
    /// The latest version the instance named in a heartbeat.
    pub latest_version: Option<u64>,
    /// How many sites, categories and allowed sites are in force.
    pub sites: u32,
    pub categories: Vec<String>,
    pub allowed: u32,
    /// The list's delay in hours (24 to 72; 0 before the first list).
    pub delay_hours: u32,
    /// Waiting unblocks, soonest first.
    pub waiting: Vec<WebUnblock>,
    /// The phone restarted and the wait is paused until it reaches its
    /// instance (`DelayClock::is_uncertain`).
    pub clock_paused: bool,
    /// The instance holds this phone's inbox key, so the member's browser
    /// can seal the list to it.
    pub inbox_key_published: bool,
    /// Why the last list was refused, or why the inbox key wasn't taken.
    /// Holds no site.
    pub warning: Option<String>,
    pub warning_at_ms: Option<i64>,
    /// The web app's Blocking page (`{instance}/blocking`), where the
    /// member changes the list.
    pub web_page_url: Option<String>,
}

/// The most characters of the member's words a shield subtitle carries
/// beside Faro's own line ([`shield_text`]). Apple doesn't document a limit,
/// but the shield lays its subtitle out in a fixed area under the title and
/// above the button and cuts off what doesn't fit; this keeps the passage
/// and its attribution to about five lines on the smallest iPhone.
pub const SHIELD_WORDS_MAX_CHARS: usize = 160;

/// The words the member chose for their own block screen, for the iPhone's
/// shield (module docs). Only from a screen that verified under the pinned
/// member key and was made for the list in force. Never log it. `Debug`
/// leaves the words out.
#[derive(Clone, PartialEq, Eq, uniffi::Record)]
pub struct ShieldWords {
    /// The words in full, one line (at most 600 characters).
    pub passage: String,
    /// `1 Corinthians 10:13`; may be empty.
    pub reference: String,
    /// `BSB`; may be empty.
    pub source: String,
    /// What the shield shows under its own subtitle ([`shield_text`]): the
    /// passage and, on a line of its own, the reference and source; or the
    /// reference alone when the passage is too long for a shield.
    pub text: String,
}

impl std::fmt::Debug for ShieldWords {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ShieldWords")
            .field("passage_chars", &self.passage.chars().count())
            .finish_non_exhaustive()
    }
}

/// What a shield shows of the member's words, under Faro's own line:
///
/// * the passage, then the reference and source joined by " · " (either
///   alone when the other is empty) on a line of their own, when the two
///   together are at most [`SHIELD_WORDS_MAX_CHARS`] characters;
/// * otherwise the reference alone (`1 Corinthians 10:13`), so the member
///   knows which words they chose, without cutting their words short;
/// * otherwise (words of their own, too long, or no words at all, only a
///   picture) nothing.
pub fn shield_text(passage: &str, reference: &str, source: &str) -> Option<String> {
    if passage.is_empty() {
        return None;
    }
    let attribution = match (reference.is_empty(), source.is_empty()) {
        (false, false) => format!("{reference} · {source}"),
        (false, true) => reference.to_owned(),
        (true, false) => source.to_owned(),
        (true, true) => String::new(),
    };
    if passage.chars().count() + attribution.chars().count() <= SHIELD_WORDS_MAX_CHARS {
        return Some(if attribution.is_empty() {
            passage.to_owned()
        } else {
            format!("{passage}\n{attribution}")
        });
    }
    (!reference.is_empty()).then(|| reference.to_owned())
}

/// The web list's part of the tunnel's filter.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct WebFilter {
    /// A `faro_dnsfilter::FilterConfig` as JSON: the web list's choices in
    /// force, never an unblock still waiting. Without a list, nothing.
    pub config_json: String,
    /// The version it comes from.
    pub list_version: Option<u64>,
}

fn record(c: &faro_proto::body::SettingChange) -> SettingChangeRecord {
    SettingChangeRecord {
        key: c.key.clone(),
        old_value: c.old.clone(),
        new_value: c.new.clone(),
    }
}

fn status_of(
    state: &BlockState,
    meta: &BlockMeta,
    doc: Option<&DeviceInboxKeyUpload>,
    wall_ms: i64,
) -> WebListStatus {
    let c = state.choices();
    let count = |key: &str| u32::try_from(c.set(key).len()).unwrap_or(u32::MAX);
    let mut waiting: Vec<WebUnblock> = state
        .pending()
        .items
        .iter()
        .map(|i| WebUnblock {
            id: i.id.clone(),
            requested_at_ms: i.requested_at_ms,
            remaining_ms: i.remaining_ms(wall_ms),
            delay_secs: i.delay_secs,
            changes: i
                .changes
                .iter()
                .map(|ch| record(&ch.setting_change()))
                .collect(),
        })
        .collect();
    waiting.sort_by(|a, b| {
        (a.remaining_ms, a.requested_at_ms, &a.id).cmp(&(b.remaining_ms, b.requested_at_ms, &b.id))
    });
    let (warning, warning_at_ms) = match (&meta.refused, meta.stale_key_at_ms) {
        (Some(r), _) => (Some(r.reason.clone()), Some(r.at_ms)),
        (None, Some(at)) => (
            Some("the instance holds a newer inbox key for this device".to_owned()),
            Some(at),
        ),
        (None, None) => (None, None),
    };
    WebListStatus {
        list_version: state.applied_version(),
        latest_version: meta.latest,
        sites: count(setting::SITE),
        categories: c.set(setting::CATEGORY_PREFIX).iter().cloned().collect(),
        allowed: count(setting::ALLOWED),
        delay_hours: c.delay_hours(),
        waiting,
        clock_paused: state.is_uncertain(),
        inbox_key_published: doc.is_some() && meta.published.as_ref() == doc,
        warning,
        warning_at_ms,
        web_page_url: None,
    }
}

/// The web app's Blocking page on the instance `instance_url`.
fn web_page_url(instance_url: &str) -> Option<String> {
    url::Url::parse(instance_url)
        .ok()?
        .join("blocking")
        .ok()
        .map(String::from)
}

/// The tunnel's filter: the phone's own choices (`phone_config_json`, the
/// `FilterConfig` the app writes to `filter.json`) joined to the web
/// list's ([`WebFilter::config_json`]), docs/IOS.md §9 "A union":
///
/// * **blocked sites** are both lists' (the web list's first, so a phone
///   list at the filter's limit can't push them out);
/// * **categories** are both lists';
/// * **allowed sites** are the web list's only: an allowed site there
///   waited the web list's delay, one on the phone waited for nothing
///   (`crate::loosening` doesn't compare them), so it could undo a web
///   list's category at once.
///
/// The filter's own order of checks then decides (docs/BLOCKING.md §5):
/// a site blocked by either list stays blocked even where the other allows
/// it. Either side may be missing (`None`); one that doesn't parse is an
/// error, and the caller keeps the filter it has.
#[uniffi::export]
pub fn union_filter_config(
    phone_config_json: Option<String>,
    web_config_json: Option<String>,
) -> Result<String, FaroError> {
    let parse = |json: Option<String>, which: &str| -> Result<FilterConfig, FaroError> {
        match json {
            None => Ok(FilterConfig::default()),
            Some(j) => serde_json::from_str(&j)
                .map_err(|e| FaroError::invalid(format!("the {which} filter config: {e}"))),
        }
    };
    let phone = parse(phone_config_json, "phone's")?;
    let web = parse(web_config_json, "web list's")?;
    let mut seen = HashSet::new();
    let block: Vec<String> = web
        .block
        .into_iter()
        .chain(phone.block)
        .filter(|s| seen.insert(s.clone()))
        .take(MAX_LIST_ENTRIES)
        .collect();
    let union = FilterConfig {
        categories: web.categories.union(&phone.categories).copied().collect(),
        block,
        allow: web.allow,
        instance_host: None,
    };
    serde_json::to_string(&union).map_err(FaroError::storage)
}

#[uniffi::export]
impl FaroCore {
    /// Bring the web list up to date with the instance (module docs):
    /// apply what is due, publish the inbox key if the instance doesn't
    /// have it (or every time with `force`), fetch the list if the last
    /// heartbeat named a newer one (or every time with `force`, as the app
    /// does at launch), check and apply it, and record the
    /// `settings_change` events in the chain. The caller uploads them.
    ///
    /// Works before approval (the inbox key is published; nothing is
    /// fetched). A list the phone refuses keeps the one in force, and
    /// [`WebListStatus::warning`] says why. A network failure is returned
    /// after the local steps are done. Refused with [`FaroError::Left`]
    /// once the member started Leave Faro.
    pub fn sync_web_list(&self, force: bool) -> Result<WebListStatus, FaroError> {
        if self.leaving()?.is_some() {
            return Err(FaroError::Left);
        }
        let e = self.enrollment()?;
        let pins = pins(&e);
        // The state exists before the inbox key is signed (module docs).
        self.web_step(&pins, None)?;
        let key = Arc::new(self.device_key()?);
        let inbox = keys::inbox_key(self.keys.as_ref())?;
        let doc = self.inbox_doc(&e, &key, &inbox)?;
        let network = self.sync_with_instance(&e, &pins, key, &inbox, &doc, force);
        self.after_web_step(&pins);
        network?;
        self.web_list_status()
    }

    /// The minute's step, with no network: credit the time waited, apply
    /// what is due, and record the events. Call it from the tunnel's
    /// minute round and when the app comes forward; the round uploads.
    pub fn web_list_tick(&self) -> Result<WebListStatus, FaroError> {
        if self.leaving()?.is_some() {
            return Err(FaroError::Left);
        }
        let e = self.enrollment_record()?;
        let pins = pins(&e);
        self.web_step(&pins, None)?;
        self.after_web_step(&pins);
        self.web_list_status()
    }

    /// Where the web list stands, as saved by the last step. Reads only.
    pub fn web_list_status(&self) -> Result<WebListStatus, FaroError> {
        let e = self.enrollment_record()?;
        let pins = pins(&e);
        let (state, meta, doc) = lock(&self.store).transaction(|c| {
            let (state, _) = load_state(c, &pins)?;
            let doc: Option<DeviceInboxKeyUpload> = store::get_in(c, INBOX_KEY_DOC).unwrap_or(None);
            Ok((state, read_meta(c)?, doc))
        })?;
        let mut status = status_of(&state, &meta, doc.as_ref(), self.clock.wall_ms());
        status.web_page_url = web_page_url(&e.instance_url);
        Ok(status)
    }

    /// The web list's part of the tunnel's filter (module docs), as saved.
    /// Reads only, needs no key, so the tunnel can call it whenever the
    /// database can be opened. Not enrolled is no list. A saved state that
    /// can't be read or doesn't verify is an [`FaroError::Integrity`]:
    /// the caller keeps the filter it has, and the next step starts over
    /// and reports it.
    pub fn web_filter(&self) -> Result<WebFilter, FaroError> {
        let none = || WebFilter {
            config_json: serde_json::to_string(&FilterConfig::default())
                .expect("a filter config serializes"),
            list_version: None,
        };
        let Some(e) = lock(&self.store).get::<Enrollment>(crate::store::ENROLLMENT)? else {
            return Ok(none());
        };
        let Some(raw) = lock(&self.store).get_raw(BLOCK_STATE)? else {
            return Ok(none());
        };
        let mut state: BlockState =
            serde_json::from_str(&raw).map_err(|_| FaroError::Integrity {
                message: "the saved web block list can't be read".into(),
            })?;
        state
            .verify(&pins(&e))
            .map_err(|err| FaroError::Integrity {
                message: format!("the saved web block list doesn't verify: {err}"),
            })?;
        Ok(WebFilter {
            config_json: serde_json::to_string(&filter_config(&state))
                .map_err(FaroError::storage)?,
            list_version: state.applied_version(),
        })
    }
}

#[uniffi::export]
impl FaroCore {
    /// The words the member chose for their own block screen, for the web
    /// list in force (module docs), or `None`: no list, a list without
    /// words, or words with nothing a shield can show ([`shield_text`]).
    /// Reads only and needs no key, like [`FaroCore::web_filter`]. A saved
    /// state that can't be read or doesn't verify is an
    /// [`FaroError::Integrity`]: the caller shows the plain shield. For the
    /// member's own shield only: never log it.
    pub fn shield_words(&self) -> Result<Option<ShieldWords>, FaroError> {
        let Some(e) = lock(&self.store).get::<Enrollment>(crate::store::ENROLLMENT)? else {
            return Ok(None);
        };
        let Some(raw) = lock(&self.store).get_raw(BLOCK_STATE)? else {
            return Ok(None);
        };
        let mut state: BlockState =
            serde_json::from_str(&raw).map_err(|_| FaroError::Integrity {
                message: "the saved web block list can't be read".into(),
            })?;
        state
            .verify(&pins(&e))
            .map_err(|err| FaroError::Integrity {
                message: format!("the saved web block list doesn't verify: {err}"),
            })?;
        Ok(state.screen().and_then(|s| {
            shield_text(&s.passage, &s.reference, &s.source).map(|text| ShieldWords {
                passage: s.passage.clone(),
                reference: s.reference.clone(),
                source: s.source.clone(),
                text,
            })
        }))
    }
}

/// Rust-only API, and the steps.
impl FaroCore {
    /// The clocks right now, with the instance's time if this follows an
    /// answer from it (`faro_core::loosening::DelayClock`).
    fn observe(&self, instance: Option<InstanceTime>) -> Observation {
        let r = self.boot.read();
        Observation {
            boot_id: r.boot_id,
            boot_ms: r.boot_ms,
            wall_ms: self.clock.wall_ms(),
            instance,
        }
    }

    /// One step on the saved state, in one transaction (module docs):
    /// load it (or start over, noting why), run `f`, save it.
    fn with_web_state<R>(
        &self,
        pins: &Pins,
        f: impl FnOnce(&mut BlockState) -> R,
    ) -> Result<R, FaroError> {
        lock(&self.store).transaction(|c| {
            let (mut state, lost) = load_state(c, pins)?;
            let out = f(&mut state);
            store::put_in(c, BLOCK_STATE, &state)?;
            if let Some(component) = lost {
                tracing::error!(
                    component,
                    "the web block list state was lost; starting over"
                );
                let mut meta = read_meta(c)?;
                if !meta.integrity.iter().any(|x| x == component) {
                    meta.integrity.push(component.to_owned());
                }
                store::put_in(c, BLOCK_META, &meta)?;
            }
            Ok(out)
        })
    }

    /// An observation with nothing else to do: credit the time waited and
    /// apply what is due. Returns whether the choices in force changed.
    fn web_step(&self, pins: &Pins, instance: Option<InstanceTime>) -> Result<bool, FaroError> {
        let changed =
            self.with_web_state(pins, |s| s.tick(&self.observe(instance), &mut random_id))?;
        if changed {
            tracing::info!("a waiting web list unblock took effect");
        }
        Ok(changed)
    }

    fn update_meta<R>(&self, f: impl FnOnce(&mut BlockMeta) -> R) -> Result<R, FaroError> {
        lock(&self.store).transaction(|c| {
            let mut meta = read_meta(c)?;
            let before = meta.clone();
            let out = f(&mut meta);
            if meta != before {
                store::put_in(c, BLOCK_META, &meta)?;
            }
            Ok(out)
        })
    }

    /// After a heartbeat was answered: the version the instance named, and
    /// the instance's time as an observation. Never fails the heartbeat.
    pub(crate) fn web_list_after_heartbeat(
        &self,
        e: &Enrollment,
        sent_boot_ms: u64,
        server_time_ms: i64,
        latest: Option<u64>,
    ) {
        let pins = pins(e);
        let stepped = self.update_meta(|m| m.latest = latest).and_then(|()| {
            self.web_step(
                &pins,
                Some(InstanceTime {
                    instance_ms: server_time_ms,
                    sent_boot_ms,
                }),
            )
        });
        if let Err(err) = stepped {
            tracing::warn!(%err, "the web block list step after the heartbeat failed");
            return;
        }
        self.after_web_step(&pins);
    }

    /// The version to put in heartbeats as `block_list_applied`: the
    /// checkpoint's, once the phone holds a list.
    pub(crate) fn web_list_applied(&self) -> Option<u64> {
        let raw = lock(&self.store).get_raw(BLOCK_STATE).ok()??;
        serde_json::from_str::<BlockState>(&raw)
            .ok()?
            .applied_version()
    }

    /// The signed inbox key for `inbox`: the stored one if it is this
    /// enrollment's and this key's, otherwise a new one, signed now (never
    /// older than the one it replaces, so the instance takes it).
    fn inbox_doc(
        &self,
        e: &Enrollment,
        device_key: &SigningKey,
        inbox: &EncryptionKeypair,
    ) -> Result<DeviceInboxKeyUpload, FaroError> {
        let store = lock(&self.store);
        let stored: Option<DeviceInboxKeyUpload> = store.get(INBOX_KEY_DOC).unwrap_or(None);
        if let Some(d) = &stored {
            let b = &d.body;
            if b.instance_id == e.instance_id
                && b.member_id == e.member_id
                && b.device_id == e.device_id
                && b.inbox_pubkey == inbox.public()
                && verify_signed(&device_key.public(), d).is_ok()
            {
                return Ok(d.clone());
            }
        }
        let created = stored
            .map(|d| d.body.created_at_ms.saturating_add(1))
            .unwrap_or(i64::MIN)
            .max(self.clock.wall_ms());
        let doc = inbox_key(e, device_key, inbox, created);
        store.put(INBOX_KEY_DOC, &doc)?;
        Ok(doc)
    }

    /// The network part of [`FaroCore::sync_web_list`].
    fn sync_with_instance(
        &self,
        e: &Enrollment,
        pins: &Pins,
        key: Arc<SigningKey>,
        inbox: &EncryptionKeypair,
        doc: &DeviceInboxKeyUpload,
        force: bool,
    ) -> Result<(), FaroError> {
        let client = self.device_client(e, key)?;
        self.check_identity(&client, e)?;
        let now = self.clock.wall_ms();
        let meta = self.update_meta(|m| m.clone())?;
        let published = meta.published.as_ref() == Some(doc);
        let stale_recently = meta
            .stale_key_at_ms
            .is_some_and(|at| now >= at && now - at < STALE_KEY_RETRY_MS);
        if force || (!published && !stale_recently) {
            self.publish_inbox_key(&client, pins, doc)?;
        }
        if !self.is_approved(e)? {
            // A pending device has no list sealed to it yet (§6.4).
            return Ok(());
        }
        let applied = self.with_web_state(pins, |s| s.applied_version())?;
        if force || wants_fetch(&meta, applied, now) {
            self.fetch_web_list(&client, pins, inbox)?;
        }
        Ok(())
    }

    fn publish_inbox_key(
        &self,
        client: &InstanceClient,
        pins: &Pins,
        doc: &DeviceInboxKeyUpload,
    ) -> Result<(), FaroError> {
        let sent_boot_ms = self.boot.read().boot_ms;
        match self.rt.block_on(client.put_inbox_key(doc)) {
            Ok(date) => {
                tracing::info!("inbox key published");
                self.update_meta(|m| {
                    m.published = Some(doc.clone());
                    m.stale_key_at_ms = None;
                })?;
                self.web_step(
                    pins,
                    date.map(|instance_ms| InstanceTime {
                        instance_ms,
                        sent_boot_ms,
                    }),
                )?;
                Ok(())
            }
            Err(err) if is_stale_inbox_key(&err) => {
                tracing::error!(
                    "the instance holds a newer inbox key for this device than this one"
                );
                let now = self.clock.wall_ms();
                self.update_meta(|m| {
                    m.published = None;
                    m.stale_key_at_ms = Some(now);
                })?;
                Ok(())
            }
            Err(err) => Err(err.into()),
        }
    }

    fn fetch_web_list(
        &self,
        client: &InstanceClient,
        pins: &Pins,
        inbox: &EncryptionKeypair,
    ) -> Result<(), FaroError> {
        let sent_boot_ms = self.boot.read().boot_ms;
        let dated = match self.rt.block_on(client.device_block_list()) {
            Ok(Some(d)) => d,
            Ok(None) => {
                tracing::info!("the instance has no web block list for this member");
                return Ok(());
            }
            Err(err) if err.is_pending_endorsement() => return Ok(()),
            Err(err) => return Err(err.into()),
        };
        let instance = dated.date_ms.map(|instance_ms| InstanceTime {
            instance_ms,
            sent_boot_ms,
        });
        // A refusal is kept in the meta for the status, and logged.
        let _judged = self.receive_web_list(pins, inbox, &dated.value, instance)?;
        Ok(())
    }

    /// A list the instance served, with the time of its answer: observed
    /// first, then checked (`BlockState::accept_sealed`: opened with the
    /// inbox key, the member signature under the pinned key, the version
    /// against the checkpoint) and applied, or refused with the list in
    /// force kept and the refusal noted for the member. Returns what the
    /// check said.
    pub(crate) fn receive_web_list(
        &self,
        pins: &Pins,
        inbox: &EncryptionKeypair,
        sealed: &SealedBlockList,
        instance: Option<InstanceTime>,
    ) -> Result<Result<Accepted, BlockListRefusal>, FaroError> {
        let judged = self.with_web_state(pins, |s| {
            // Observed after the answer, before acting on what it carries.
            let obs = self.observe(instance);
            s.accept_sealed(&obs, sealed, pins, inbox, &mut random_id)
        })?;
        let now = self.clock.wall_ms();
        match &judged {
            Ok(Accepted::Advanced { list, result }) => {
                tracing::info!(
                    version = list.version,
                    blocked_now = result.applied_now.len(),
                    waiting = result.waiting.len(),
                    unblocked_now = result.loosened_now.len(),
                    cancelled = result.superseded.len(),
                    "applied a new web block list"
                );
                self.update_meta(|m| m.refused = None)?;
            }
            Ok(Accepted::Unchanged) => {
                self.update_meta(|m| m.refused = None)?;
            }
            Err(refusal) => {
                tracing::warn!(error = %refusal, version = sealed.version,
                    "refused the instance's web block list; keeping the one in force");
                let unsealed = *refusal == BlockListRefusal::NotSealedToThisDevice;
                self.update_meta(|m| {
                    m.refused = Some(Refused {
                        version: sealed.version,
                        at_ms: now,
                        reason: refusal.to_string(),
                    });
                    if unsealed {
                        // The member's browser doesn't have this key (yet).
                        m.published = None;
                    }
                })?;
            }
        }
        Ok(judged)
    }

    /// After every step: record the events it left, and any integrity
    /// failure found. Failures here (keys locked, not approved) leave them
    /// for the next step.
    fn after_web_step(&self, pins: &Pins) {
        if let Err(err) = self.record_web_events(pins) {
            tracing::warn!(%err, "web block list events not recorded yet");
        }
        self.record_web_integrity();
    }

    /// Record the `settings_change` events waiting in the state, oldest
    /// first, each claimed first and dropped from the state only once it
    /// is in the chain. Returns how many were recorded.
    fn record_web_events(&self, pins: &Pins) -> Result<u32, FaroError> {
        let now = self.clock.wall_ms();
        let events = self.with_web_state(pins, |s| s.claim_events(now))?;
        if events.is_empty() {
            return Ok(0);
        }
        let mut done = BTreeSet::new();
        let mut left = BTreeSet::new();
        let mut first_error = None;
        for ev in &events {
            if first_error.is_some() {
                left.insert(ev.id.clone());
                continue;
            }
            let e = LooseningEvent::from_request(ev);
            match self.record_settings_change(e.changes, e.pending) {
                Ok(_) => {
                    done.insert(ev.id.clone());
                }
                Err(FaroError::InvalidArgument { message }) => {
                    // It can never be recorded, and would hold back the
                    // ones after it.
                    tracing::error!(error = %message, "a web block list event was refused; dropped");
                    done.insert(ev.id.clone());
                }
                Err(err) => {
                    left.insert(ev.id.clone());
                    first_error = Some(err);
                }
            }
        }
        self.with_web_state(pins, |s| {
            s.complete(&done);
            s.release(&left);
        })?;
        match first_error {
            Some(err) if done.is_empty() => Err(err),
            _ => Ok(u32::try_from(done.len()).unwrap_or(u32::MAX)),
        }
    }

    /// Record the integrity failures found while loading the state, each
    /// once: taken from the record first, put back if it can't be recorded.
    fn record_web_integrity(&self) {
        let taken = match self.update_meta(|m| std::mem::take(&mut m.integrity)) {
            Ok(t) => t,
            Err(err) => {
                tracing::warn!(%err, "the web block list's integrity record can't be read");
                return;
            }
        };
        for component in taken {
            let tamper = Tamper::IntegrityFailure {
                component: component.clone(),
            };
            if let Err(err) = self.record_tamper(tamper) {
                tracing::warn!(%err, component, "the web block list's integrity failure waits");
                let _ = self.update_meta(|m| {
                    if !m.integrity.contains(&component) {
                        m.integrity.push(component.clone());
                    }
                });
            }
        }
    }
}

/// The instance holds a newer list than the one in force, and it isn't one
/// just refused.
fn wants_fetch(meta: &BlockMeta, applied: Option<u64>, now_ms: i64) -> bool {
    let Some(latest) = meta.latest else {
        return false;
    };
    if applied.is_some_and(|v| v >= latest) {
        return false;
    }
    match &meta.refused {
        Some(r) => latest > r.version || now_ms < r.at_ms || now_ms - r.at_ms >= REFUSED_RETRY_MS,
        None => true,
    }
}

#[cfg(test)]
mod tests;
