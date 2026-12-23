//! [`FaroCore`]: enrollment, events, heartbeats and uploads.

use crate::error::FaroError;
use crate::keys::{self, KeyStore, DEVICE_KEY, DEVICE_TOKEN, INBOX_KEY};
use crate::reports::Fact;
use crate::store::{
    self, Store, BUSY_TIMEOUT, CLEARED_WITHOUT_KEYS, CLOCK_SKEW, ENDORSEMENT, ENROLLMENT, LEAVING,
    MANIFEST_REFUSED, TAMPER_REFUSED,
};
use crate::types::{
    AllyRecord, Approval, BlockedSummaryRecord, Context, CoreStatus, EnrolledDevice,
    GoodbyeOutcome, HeartbeatAnswer, HeartbeatState, InstancePreview, PendingLoosening,
    ReachOutResult, RecipientsInfo, SettingChangeRecord, ShieldSummaryRecord, Tamper,
    UploadOutcome, MAX_SETTING_CHANGES, PLATFORM,
};
use faro_client::enroll::{self as shared, EndorsementPoll, Enrollment, Registration};
use faro_client::link::parse_enroll_link;
use faro_client::reach_out::ReachOutOutcome;
use faro_client::uplink::{self, DeliveryPass, EventsDrained, OutboxAccess};
use faro_client::{ClientOptions, InstanceClient};
use faro_core::outbox::PendingReport;
use faro_core::urgency::{route_signal, SignalRoute};
use faro_core::{
    ChainSkip, Clock, ClockGuard, EventWriter, Outbox, OutboxError, PrunePolicy, SystemClock,
};
use faro_crypto::{ChainHead, SigningKey};
use faro_platform::BootClock;
use faro_proto::api::SignedRecipientManifest;
use faro_proto::body::{EventBody, GoodbyeReason, TamperSignal};
use faro_proto::keys::{key_id, safety_code, DeviceEndorsement, Signed};
use faro_proto::report::TamperRecord;
use faro_proto::{EventKind, SignedEvent, Urgency};
use std::future::Future;
use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicI64;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

/// How often one `tamper` event is written again after the instance
/// refused it because its history differs.
const TAMPER_REWRITES: u8 = 2;

/// How often, at most, one process re-checks the instance's pinned identity
/// before talking to it (monotonic time).
pub const IDENTITY_RECHECK_MS: u64 = 60 * 60 * 1000;

/// Leave Faro's progress, in `mobile_state` ([`LEAVING`]). Stored before
/// the goodbye is written, so no other process records anything after it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub(crate) struct Leaving {
    /// The goodbye event, once written.
    goodbye_seq: Option<u64>,
    /// The instance acknowledged it, or had retired the phone already.
    delivered: bool,
}

/// A recipient manifest the phone refused (rollback, equivocation, a bad
/// signature), in `mobile_state` ([`MANIFEST_REFUSED`]) until one is
/// accepted again: the member is shown it (PROTOCOL.md §5.1, "surfaces a
/// warning to the member").
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub(crate) struct ManifestRefusal {
    pub(crate) reason: String,
    pub(crate) at_ms: i64,
}

/// Faro's core for one data directory (the app group container). Each
/// process that records events or talks to the instance (the app, the
/// packet tunnel) makes its own; they share the database and the key store.
///
/// Every method blocks the calling thread (network calls run on the core's
/// own Tokio runtime): call them from a background queue, never the main
/// thread.
#[derive(uniffi::Object)]
pub struct FaroCore {
    pub(crate) dir: PathBuf,
    pub(crate) keys: Arc<dyn KeyStore>,
    pub(crate) clock: Arc<dyn Clock>,
    /// The clock the web block list's unblock delay runs on
    /// (`crate::block`): a clock the member can't set, which counts sleep.
    pub(crate) boot: Arc<dyn BootClock>,
    pub(crate) opts: ClientOptions,
    pub(crate) rt: Rt,
    pub(crate) store: Mutex<Store>,
    /// The outbox, with the device it was opened for: a process that
    /// outlives an enrollment (cleared after a restore, and enrolled again
    /// by another process) opens it again for the new one.
    outbox: Mutex<Option<(String, Outbox)>>,
    /// Held for a whole [`FaroCore::upload_pending`]: two uploads of one
    /// core (the tunnel's timers, the app's tasks) run one after the other,
    /// not interleaved on the outbox.
    upload: Mutex<()>,
    /// Monotonic time of the last identity check that passed.
    identity_checked: Mutex<Option<u64>>,
    /// The instance's clock minus this phone's, as the last answer's
    /// `Date` header showed it (`faro_client`), shared by every client this
    /// core makes: each call makes its own, and a phone whose clock is off
    /// would otherwise sign every call with the wrong time.
    clock_offset: Arc<AtomicI64>,
}

/// The core's own runtime. Dropped with `shutdown_background`, so a core
/// can be dropped anywhere, an async context included.
pub(crate) struct Rt(Option<tokio::runtime::Runtime>);

impl Rt {
    pub(crate) fn block_on<F: Future>(&self, f: F) -> F::Output {
        self.0
            .as_ref()
            .expect("the runtime lives as long as the core")
            .block_on(f)
    }
}

impl Drop for Rt {
    fn drop(&mut self) {
        if let Some(rt) = self.0.take() {
            rt.shutdown_background();
        }
    }
}

pub(crate) fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

#[uniffi::export]
impl FaroCore {
    /// Open the core on `data_dir` (created if missing), with the
    /// platform's key store.
    #[uniffi::constructor]
    pub fn new(data_dir: String, keys: Arc<dyn KeyStore>) -> Result<Arc<Self>, FaroError> {
        Self::with_options(
            PathBuf::from(data_dir),
            keys,
            Arc::new(SystemClock::new()),
            ClientOptions {
                product: "faro-ios",
                ..ClientOptions::default()
            },
        )
    }

    /// Parse an enrollment link and ask its instance who it is, for the
    /// member to confirm.
    pub fn preview_enrollment(&self, link: String) -> Result<InstancePreview, FaroError> {
        let link = parse_enroll_link(&link)?;
        let client = InstanceClient::new(link.instance.clone(), self.clock.clone(), &self.opts)?
            .with_shared_clock_offset(self.clock_offset.clone());
        let info = self.rt.block_on(shared::discover(&client))?;
        Ok(InstancePreview {
            url: info.url.to_string(),
            name: info.name,
            instance_id: info.well_known.instance_id.to_string(),
            identity_fingerprint: key_id(info.well_known.identity_pubkey.as_bytes()),
            link_names_member_key: link.member_key.is_some(),
        })
    }

    /// Enroll this device with the instance the member confirmed:
    /// `identity_fingerprint` is [`InstancePreview::identity_fingerprint`],
    /// and the instance must still answer with that key. Generates the
    /// device key, registers it (as [`crate::types::PLATFORM`]) and pins the
    /// member key, refusing one the link's `m` doesn't name. The device then
    /// waits for the member's approval ([`FaroCore::poll_approval`]).
    pub fn enroll(
        &self,
        link: String,
        device_name: String,
        identity_fingerprint: String,
    ) -> Result<EnrolledDevice, FaroError> {
        let link = parse_enroll_link(&link)?;
        let name = shared::clean_device_name(&device_name);
        if name.is_empty() || name != device_name {
            return Err(FaroError::invalid(
                "a device name is 1-64 printable characters without surrounding spaces",
            ));
        }
        self.clear_if_keys_lost()?;
        if let Some(e) = lock(&self.store).get::<Enrollment>(ENROLLMENT)? {
            return Err(FaroError::AlreadyEnrolled {
                instance: e.instance_url.clone(),
            });
        }
        let client = InstanceClient::new(link.instance.clone(), self.clock.clone(), &self.opts)?
            .with_shared_clock_offset(self.clock_offset.clone());
        let info = self.rt.block_on(shared::discover(&client))?;
        let shown = key_id(info.well_known.identity_pubkey.as_bytes());
        if !shown.eq_ignore_ascii_case(identity_fingerprint.trim()) {
            return Err(FaroError::Integrity {
                message: "the instance answered with another identity than the one shown; \
                          enroll again from the start"
                    .into(),
            });
        }
        // An inbox key left by an earlier enrollment is never reused: the
        // web block list makes a new one for this device (`crate::block`).
        self.keys.delete(INBOX_KEY.to_owned())?;
        let key = keys::create_device_key(self.keys.as_ref())?;
        let enrollment = self.rt.block_on(shared::register(
            &client,
            &info,
            &Registration {
                code: &link.code,
                device_pubkey: key.public(),
                platform: PLATFORM,
                device_name: &name,
                client_version: env!("CARGO_PKG_VERSION"),
                member_key: link.member_key.as_deref(),
                link_secret: link.link_secret.as_ref(),
                now_ms: self.clock.wall_ms(),
            },
        ))?;
        self.keys.store(
            DEVICE_TOKEN.to_owned(),
            enrollment.device_token.as_bytes().to_vec(),
        )?;
        // The record keeps everything but the token, which is a secret and
        // lives in the key store.
        let mut record = enrollment.clone();
        zeroize::Zeroize::zeroize(&mut record.device_token);
        if !lock(&self.store).put_new(ENROLLMENT, &record)? {
            return Err(FaroError::AlreadyEnrolled {
                instance: enrollment.instance_url.clone(),
            });
        }
        lock(&self.store).remove(CLEARED_WITHOUT_KEYS)?;
        tracing::info!(device = %enrollment.device_id, instance = %enrollment.instance_id,
            "enrolled; waiting for the member to approve this device");
        Ok(EnrolledDevice {
            device_id: enrollment.device_id.to_string(),
            device_fingerprint: shared::key_fingerprint(&key.public()),
            member_fingerprint: shared::key_fingerprint(&enrollment.member_sign_pubkey),
            instance_name: enrollment.instance_name.clone(),
            link_proof_sent: enrollment.link_proof_sent,
        })
    }

    /// Ask the instance once whether the member has approved this device.
    /// On approval the endorsement is verified against the pinned member
    /// key, and the recipient list is bootstrapped no lower than the anchor
    /// the member signed into it.
    pub fn poll_approval(&self) -> Result<Approval, FaroError> {
        let e = self.enrollment()?;
        if self.is_approved(&e)? {
            return Ok(Approval::Approved);
        }
        let key = Arc::new(self.device_key()?);
        let device_pubkey = key.public();
        let client = self.device_client(&e, key)?;
        let signed =
            match self
                .rt
                .block_on(shared::poll_endorsement(&client, &e, &device_pubkey))?
            {
                EndorsementPoll::Pending => return Ok(Approval::Pending),
                EndorsementPoll::Endorsed(signed) => signed,
            };
        let endorsement = shared::verify_endorsement(&signed, &e, &device_pubkey)
            .map_err(shared::EnrollError::from)?;
        lock(&self.store).put(ENDORSEMENT, &*signed)?;
        let mut guard = self.open_outbox(&e)?;
        let outbox = &mut guard.as_mut().expect("opened").1;
        self.rt.block_on(shared::bootstrap_if_needed(
            &client,
            outbox,
            &e,
            &endorsement,
        ))?;
        Ok(Approval::Approved)
    }

    /// Where this device stands. Needs no network, and no key but to see
    /// that an enrollment's device key is gone, which clears it
    /// ([`CoreStatus::cleared_without_keys`]): a key store that is locked
    /// is no answer, and the enrollment stands.
    pub fn status(&self) -> Result<CoreStatus, FaroError> {
        match self.clear_if_keys_lost() {
            Ok(_) | Err(FaroError::KeysLocked { .. }) => {}
            Err(e) => return Err(e),
        }
        let (cleared, refusal) = {
            let store = lock(&self.store);
            (
                store.get::<i64>(CLEARED_WITHOUT_KEYS)?.is_some(),
                store.get::<ManifestRefusal>(MANIFEST_REFUSED)?,
            )
        };
        let Some(e) = lock(&self.store).get::<Enrollment>(ENROLLMENT)? else {
            return Ok(CoreStatus {
                enrolled: false,
                approved: false,
                instance_name: None,
                instance_url: None,
                device_id: None,
                member_fingerprint: None,
                next_seq: 0,
                pending_events: 0,
                manifest_version: None,
                leaving: false,
                goodbye_delivered: false,
                reach_out_web_url: None,
                cleared_without_keys: cleared,
                manifest_warning: None,
                manifest_warning_at_ms: None,
            });
        };
        let leaving = self.leaving()?;
        let approved = self.is_approved(&e)?;
        let (head, stats, manifest) = self.with_outbox(&e, |o| {
            Ok((o.head()?, o.stats()?, o.manifest_checkpoint()?))
        })?;
        Ok(CoreStatus {
            enrolled: true,
            approved,
            instance_name: Some(e.instance_name.clone()),
            instance_url: Some(e.instance_url.clone()),
            device_id: Some(e.device_id.to_string()),
            member_fingerprint: Some(shared::key_fingerprint(&e.member_sign_pubkey)),
            next_seq: head.next_seq,
            pending_events: stats.events,
            manifest_version: manifest.map(|m| m.version),
            leaving: leaving.is_some(),
            goodbye_delivered: leaving.is_some_and(|l| l.delivered),
            reach_out_web_url: url::Url::parse(&e.instance_url)
                .ok()
                .map(|u| faro_client::reach_out::web_reach_out_url(&u).to_string()),
            cleared_without_keys: false,
            manifest_warning: refusal.as_ref().map(|r| r.reason.clone()),
            manifest_warning_at_ms: refusal.map(|r| r.at_ms),
        })
    }

    /// Who this phone reports to: the recipient manifest the member signed,
    /// as the device verified and stored it (no network). Each ally comes
    /// with the safety code of the member's signing key and theirs, which
    /// the member's web app shows next to each ally's name, and the name the
    /// member signed (sanitized again here), so the instance can't put a
    /// false name next to a real key. Call [`FaroCore::upload_pending`] first to
    /// pick up a newer manifest.
    pub fn allies(&self) -> Result<RecipientsInfo, FaroError> {
        let e = self.enrollment_record()?;
        let set = self
            .with_outbox(&e, |o| {
                Ok(o.current_recipients(&e.member_sign_pubkey, &e.member_id)?)
            })?
            .ok_or(FaroError::NotApproved)?;
        let member = &e.member_sign_pubkey;
        let refusal = lock(&self.store).get::<ManifestRefusal>(MANIFEST_REFUSED)?;
        Ok(RecipientsInfo {
            instance_name: e.instance_name.clone(),
            instance_url: e.instance_url.clone(),
            member_fingerprint: shared::key_fingerprint(&e.member_sign_pubkey),
            manifest_version: set.manifest_ref().version,
            signed_at_ms: set.issued_at_ms(),
            allies: set
                .allies()
                .iter()
                .map(|a| AllyRecord {
                    ally_id: a.ally_id.to_string(),
                    name: a.display_name(),
                    safety_code: safety_code(member, &a.sign_pubkey),
                })
                .collect(),
            manifest_warning: refusal.as_ref().map(|r| r.reason.clone()),
            manifest_warning_at_ms: refusal.map(|r| r.at_ms),
        })
    }

    /// Leave Faro (docs/IOS.md §12): tell the allies with an urgent
    /// `goodbye`, and wait up to `deliver_within_secs` for the instance to
    /// acknowledge it. The order keeps every failure visible:
    ///
    /// 1. Reach the instance (its pinned identity and the latest recipient
    ///    manifest, so the goodbye reaches the current allies). If it can't
    ///    be reached, **nothing changes**: the error is returned and the
    ///    phone stays protected, for the member to try again.
    /// 2. Mark the phone as leaving: from here on no other event and no
    ///    heartbeat is recorded or sent ([`FaroError::Left`]), because
    ///    anything after the goodbye would tell the instance the phone is
    ///    back.
    /// 3. Write the goodbye and upload it. Its `seq` is stored with it, in
    ///    the same transaction, so a crash can't leave a goodbye the next
    ///    call doesn't know about. Not acknowledged in time is
    ///    [`GoodbyeOutcome::Queued`]; calling this again retries the
    ///    delivery and never writes a second goodbye, unless the instance
    ///    refused this one: then it was never delivered, and the next call
    ///    writes another. One refused because this phone's state was put
    ///    back to an older copy (the chain then moves past the instance's,
    ///    #202) is written again at once.
    /// 4. Delivered: the device's keys are deleted from the key store.
    ///
    /// Only after [`GoodbyeOutcome::Delivered`] (or `AlreadyRetired`,
    /// `NotActivated`, `NotEnrolled`) should the app lift the protection.
    pub fn goodbye(&self, deliver_within_secs: u64) -> Result<GoodbyeOutcome, FaroError> {
        self.clear_if_keys_lost()?;
        let Some(e) = lock(&self.store).get::<Enrollment>(ENROLLMENT)? else {
            return Ok(GoodbyeOutcome::NotEnrolled);
        };
        let leaving = self.leaving()?;
        if let Some(Leaving {
            delivered: true,
            goodbye_seq,
        }) = leaving
        {
            return Ok(match goodbye_seq {
                Some(seq) => GoodbyeOutcome::Delivered { seq },
                None if self.is_approved(&e)? => GoodbyeOutcome::AlreadyRetired,
                None => GoodbyeOutcome::NotActivated,
            });
        }
        if !self.is_approved(&e)? {
            self.set_leaving(Leaving {
                goodbye_seq: None,
                delivered: true,
            })?;
            return Ok(GoodbyeOutcome::NotActivated);
        }
        let e = self.enrollment()?;
        let key = Arc::new(self.device_key()?);
        let client = self.device_client(&e, key)?;
        let seq = match leaving.and_then(|l| l.goodbye_seq) {
            Some(seq) => seq,
            None => {
                // 1. Reach the instance before anything is written.
                let reached = match self
                    .rt
                    .block_on(client.check_identity(&e.instance_id, &e.instance_identity_pubkey))
                {
                    Ok(_) => self.rt.block_on(client.recipient_manifest(&e.member_id)),
                    Err(err) => Err(err),
                };
                let manifest = match reached {
                    Ok(m) => m,
                    Err(err) if err.retired().is_some() => return self.retired_already(),
                    Err(err) => return Err(err.into()),
                };
                *lock(&self.identity_checked) = Some(self.clock.mono_ms());
                // A refused manifest: the goodbye goes to the current one.
                self.judge_manifest(&e, &manifest)?;
                // 2. Nothing else from here on.
                self.set_leaving(Leaving {
                    goodbye_seq: None,
                    delivered: false,
                })?;
                // 3. The goodbye.
                self.write_goodbye()?
            }
        };
        let within = Duration::from_secs(deliver_within_secs);
        let mut delivery = self.deliver(&client, &e, seq, within);
        let mut seq = seq;
        if let Delivery::Refused {
            diverged: true,
            ref why,
        } = delivery
        {
            tracing::warn!(seq, %why, "the goodbye was refused at a seq the instance holds; writing it again");
            self.set_leaving(Leaving {
                goodbye_seq: None,
                delivered: false,
            })?;
            seq = self.write_goodbye()?;
            delivery = self.deliver(&client, &e, seq, within);
        }
        match delivery {
            Delivery::Acked => {
                self.set_leaving(Leaving {
                    goodbye_seq: Some(seq),
                    delivered: true,
                })?;
                self.forget_keys();
                tracing::info!(seq, "goodbye delivered");
                Ok(GoodbyeOutcome::Delivered { seq })
            }
            Delivery::Retired => self.retired_already(),
            Delivery::Refused { why, .. } => {
                // Never delivered: the next call writes another.
                self.set_leaving(Leaving {
                    goodbye_seq: None,
                    delivered: false,
                })?;
                Ok(GoodbyeOutcome::Queued { seq, error: why })
            }
            Delivery::NotYet(error) => Ok(GoodbyeOutcome::Queued { seq, error }),
        }
    }

    /// Write the goodbye and mark it in the leaving record, in one
    /// transaction (`Outbox::append_exclusive_with`). If the record already
    /// names a goodbye (another process wrote it meanwhile), that one's
    /// `seq` is returned and nothing is written.
    fn write_goodbye(&self) -> Result<u64, FaroError> {
        let body = EventBody::Goodbye {
            reason: GoodbyeReason::Uninstalled,
        };
        let mut written = None;
        let appended = self.append_checked(
            &body,
            Urgency::Urgent,
            |c| match store::get_in::<Leaving>(c, LEAVING)? {
                Some(Leaving {
                    goodbye_seq: Some(seq),
                    ..
                }) => {
                    written = Some(seq);
                    Err(FaroError::Left)
                }
                _ => Ok(()),
            },
            |c, ev| {
                store::put_in(
                    c,
                    LEAVING,
                    &Leaving {
                        goodbye_seq: Some(ev.header.seq),
                        delivered: false,
                    },
                )
            },
        );
        let seq = match (appended, written) {
            (Ok(seq), _) => seq,
            (Err(FaroError::Left), Some(seq)) => return Ok(seq),
            (Err(err), _) => return Err(err),
        };
        tracing::info!(seq, "goodbye written");
        Ok(seq)
    }

    /// Record an active tamper signal as an urgent `tamper` event. Returns
    /// its `seq`.
    pub fn record_tamper(&self, signal: Tamper) -> Result<u64, FaroError> {
        let signal = TamperSignal::from(signal);
        if route_signal(&signal) != SignalRoute::TamperEvent {
            return Err(FaroError::invalid("a context signal is not tamper"));
        }
        let seq = self.append(&EventBody::tamper(signal.clone()), Urgency::Urgent)?;
        self.log_tamper(TamperRecord {
            seq: Some(seq),
            ts_ms: self.clock.wall_ms(),
            signal,
            account: None,
        });
        Ok(seq)
    }

    /// Record a settings change that allies are told about, with the
    /// pending loosening it announces, applies or cancels, if any. Returns
    /// its `seq`.
    pub fn record_settings_change(
        &self,
        changes: Vec<SettingChangeRecord>,
        pending: Option<PendingLoosening>,
    ) -> Result<u64, FaroError> {
        if changes.is_empty() || changes.len() > MAX_SETTING_CHANGES {
            return Err(FaroError::invalid(format!(
                "a settings change has 1-{MAX_SETTING_CHANGES} changes"
            )));
        }
        let changes = changes
            .into_iter()
            .map(SettingChangeRecord::into_proto)
            .collect::<Result<Vec<_>, _>>()
            .map_err(FaroError::invalid)?;
        let p = pending.unwrap_or(PendingLoosening {
            requested_at_ms: None,
            takes_effect_at_ms: None,
            cancelled_at_ms: None,
            delay_secs: None,
            announces_request: None,
        });
        let urgency = settings_change_urgency(&p);
        let logged = pending.map(|_| changes.clone());
        let body = EventBody::SettingsChange {
            changes,
            requested_at: p.requested_at_ms,
            takes_effect_at: p.takes_effect_at_ms,
            cancelled_at: p.cancelled_at_ms,
            delay_secs: p.delay_secs,
        };
        let seq = self.append(&body, urgency)?;
        if let Some(changes) = logged {
            self.log_loosening(&changes, &p);
        }
        Ok(seq)
    }

    /// Record the DNS filter's blocked lookups for one bucket
    /// (`blocked_summary`, a `capture`-class event: urgency `none`). Hosts
    /// travel only inside the sealed body. Returns its `seq`.
    pub fn record_blocked_summary(&self, summary: BlockedSummaryRecord) -> Result<u64, FaroError> {
        let body = summary.into_body().map_err(FaroError::invalid)?;
        let seq = self.append(&body, Urgency::None)?;
        self.log_summary(&body, seq);
        Ok(seq)
    }

    /// Record the shields' counts for one bucket (`shield_summary`, a
    /// `capture`-class event). Returns its `seq`.
    pub fn record_shield_summary(&self, summary: ShieldSummaryRecord) -> Result<u64, FaroError> {
        let body = summary.into_body().map_err(FaroError::invalid)?;
        let seq = self.append(&body, Urgency::None)?;
        self.log_summary(&body, seq);
        Ok(seq)
    }

    /// Record a context signal for the daily report. It is never an event
    /// and never an alert.
    pub fn record_context(&self, signal: Context) -> Result<(), FaroError> {
        let signal = TamperSignal::from(signal);
        if route_signal(&signal) != SignalRoute::ReportContext {
            return Err(FaroError::invalid("not a context signal"));
        }
        let mut store = lock(&self.store);
        if store.get::<Enrollment>(ENROLLMENT)?.is_none() {
            return Err(FaroError::NotEnrolled);
        }
        if store.get::<Leaving>(LEAVING)?.is_some() {
            return Err(FaroError::Left);
        }
        let ts_ms = self.clock.wall_ms();
        let rec = TamperRecord {
            seq: None,
            ts_ms,
            signal,
            account: None,
        };
        let json = serde_json::to_string(&rec).map_err(FaroError::storage)?;
        store.add_context(ts_ms, &json)
    }

    /// Send one signed heartbeat (PROTOCOL.md §7). Works while the device
    /// waits for approval too. The instance's acknowledgement deletes
    /// nothing (only an upload's per-event answers do); one at or past the
    /// chain head moves the chain past it, as an upload does, and records
    /// why (PROTOCOL.md §3.2).
    ///
    /// The instance's clock in the answer is checked against this phone's
    /// (ARCHITECTURE.md §3.6): a skew beyond `faro_core`'s threshold is
    /// recorded once as an urgent `clock_manipulation`, and again only
    /// after the clock was seen back in range. Refused with
    /// [`FaroError::Left`] once the member started Leave Faro.
    pub fn heartbeat(&self, state: HeartbeatState) -> Result<HeartbeatAnswer, FaroError> {
        if self.leaving()?.is_some() {
            return Err(FaroError::Left);
        }
        let e = self.enrollment()?;
        let key = Arc::new(self.device_key()?);
        let client = self.device_client(&e, key.clone())?;
        self.check_identity(&client, &e)?;
        let access = Access { core: self, e: &e };
        // The boot clock before sending, for the web list's delay clock
        // (`crate::block`), and the list version in force.
        let sent_boot_ms = self.boot.read().boot_ms;
        let sent = self.rt.block_on(uplink::send_heartbeat(
            &client,
            &access,
            &key,
            &e,
            self.clock.as_ref(),
            state.into(),
            self.web_list_applied(),
        ))?;
        if let Some(skip) = &sent.moved_past {
            self.declare_skip(skip);
        }
        let resp = sent.response;
        self.observe_server_clock(self.clock.wall_ms(), resp.server_time_ms, true);
        // The instance's time, and the web list version it names.
        self.web_list_after_heartbeat(
            &e,
            sent_boot_ms,
            resp.server_time_ms,
            resp.block_list_version,
        );
        Ok(HeartbeatAnswer {
            server_time_ms: resp.server_time_ms,
            next_in_secs: resp.next_in_secs,
            acked_through: resp.acked_through,
        })
    }

    /// Tell the member's allies they are reaching out (one tap, no message;
    /// PROTOCOL.md §11.5). Sent once and never retried: a lost answer must
    /// not alert everyone twice, so [`ReachOutResult::Unreachable`] means
    /// "may not have been sent" and the member decides whether to tap again.
    /// Refused with [`FaroError::Left`] once the member started Leave Faro,
    /// and [`FaroError::NotApproved`] before the endorsement is in.
    pub fn reach_out(&self) -> Result<ReachOutResult, FaroError> {
        if self.leaving()?.is_some() {
            return Err(FaroError::Left);
        }
        let e = self.enrollment()?;
        if !self.is_approved(&e)? {
            return Err(FaroError::NotApproved);
        }
        let key = Arc::new(self.device_key()?);
        let client = self.device_client(&e, key)?;
        match self.check_identity(&client, &e) {
            Ok(()) => {}
            // Nothing was sent.
            Err(FaroError::Network { .. } | FaroError::Certificate { .. }) => {
                return Ok(ReachOutResult::Unreachable)
            }
            Err(err) => return Err(err),
        }
        let answer = self.rt.block_on(client.reach_out());
        Ok(match ReachOutOutcome::from_result(&answer) {
            ReachOutOutcome::Sent { recipients } => ReachOutResult::Sent { recipients },
            ReachOutOutcome::NoAllies => ReachOutResult::NoAllies,
            ReachOutOutcome::TooMany => ReachOutResult::TooMany,
            ReachOutOutcome::NotApproved => ReachOutResult::NotApproved,
            ReachOutOutcome::NotAllowed => ReachOutResult::NotAllowed,
            ReachOutOutcome::Unreachable => ReachOutResult::Unreachable,
        })
    }

    /// Whether anything waits for [`FaroCore::upload_pending`]: an event or
    /// a report in the outbox. A local read, no key and no network; false
    /// when not enrolled or after Leave Faro, where there is nothing to send.
    pub fn has_pending(&self) -> Result<bool, FaroError> {
        let Some(e) = lock(&self.store).get::<Enrollment>(ENROLLMENT)? else {
            return Ok(false);
        };
        if self.leaving()?.is_some() {
            return Ok(false);
        }
        let stats = self.with_outbox(&e, |o| Ok(o.stats()?))?;
        Ok(stats.events > 0 || stats.reports > 0)
    }

    /// Upload everything pending: refresh the recipient manifest (a
    /// newer one the member signed is adopted, anything else is refused and
    /// the current one kept), then events in `seq` order, then reports.
    pub fn upload_pending(&self) -> Result<UploadOutcome, FaroError> {
        let _one_at_a_time = lock(&self.upload);
        let e = self.enrollment()?;
        if !self.is_approved(&e)? {
            return Err(FaroError::NotApproved);
        }
        let key = Arc::new(self.device_key()?);
        let client = self.device_client(&e, key)?;
        self.check_identity(&client, &e)?;
        let mut warnings = Vec::new();
        // A manifest that can't be fetched or read is no reason to hold
        // back the events and reports: they are sealed to the current one,
        // as when one is refused (PROTOCOL.md §5.1).
        match self.rt.block_on(client.recipient_manifest(&e.member_id)) {
            Ok(manifest) => {
                if let Some(w) = self.judge_manifest(&e, &manifest)? {
                    warnings.push(format!("recipient manifest refused: {w}"));
                }
            }
            Err(err) if err.retired().is_some() => return Err(err.into()),
            Err(err) => {
                tracing::warn!(error = %err, "could not fetch the recipient manifest; keeping the current one");
                warnings.push(format!("recipient manifest not fetched: {err}"));
            }
        }
        let access = Access { core: self, e: &e };
        let mut acked = None;
        // A second pass only after the chain moved past the instance's,
        // to send the event that says why.
        // A second pass also after a refused `tamper` event was written
        // again, to send it.
        for _ in 0..2 {
            let mut refused = Vec::new();
            let mut refused_tamper = Vec::new();
            let drained = self.rt.block_on(uplink::drain_events(
                &client,
                &access,
                |a| acked = Some(a),
                |r| {
                    if r.kind == EventKind::Tamper && r.chain_diverged() {
                        refused_tamper.push(r.seq);
                    }
                    refused.push(format!(
                        "the instance refused event {} ({}): {}",
                        r.seq, r.kind, r.reason
                    ))
                },
            ));
            // Kept before the pass's own error is looked at: the events are
            // gone from the outbox either way.
            self.note_refused_tamper(refused_tamper);
            let drained = drained?;
            warnings.extend(refused);
            let moved = if let EventsDrained::MovedPast(skip) = &drained {
                warnings.push(format!(
                    "the instance already held events up to {}; skipped to {}",
                    skip.instance_head,
                    skip.to_seq + 1
                ));
                self.declare_skip(skip);
                true
            } else {
                false
            };
            // After the pass, so after the chain moved past the instance's
            // head: written before that, they would be refused again.
            let rewritten = self.rewrite_refused_tamper();
            if !moved && rewritten == 0 {
                break;
            }
        }
        let mut reports = 0u32;
        self.rt.block_on(uplink::drain_reports(
            &client,
            &access,
            |_| reports += 1,
            |err| warnings.push(format!("report dropped: {err}")),
        ))?;
        let now = self.clock.wall_ms();
        // The `Date` header of the instance's answers: `faro_client` keeps
        // an offset only when it is over a minute, so only a skew is judged
        // here; the heartbeat's exact time is what clears one.
        let offset = client.clock_offset_ms();
        if offset != 0 && self.leaving()?.is_none() {
            self.observe_server_clock(now, now.saturating_add(offset), false);
        }
        let (stats, checkpoint) = self.with_outbox(&e, |o| {
            o.prune(now, PrunePolicy::default())?;
            Ok((o.stats()?, o.manifest_checkpoint()?))
        })?;
        Ok(UploadOutcome {
            acked_through: acked,
            pending_events: stats.events,
            reports_uploaded: reports,
            manifest_version: checkpoint.map(|c| c.version),
            warnings,
        })
    }
}

/// Rust-only API (tests, and the crates built on this one).
impl FaroCore {
    /// As [`FaroCore::new`], with the clock and client options chosen, and
    /// the platform's boot clock (`crate::boot`).
    pub fn with_options(
        dir: PathBuf,
        keys: Arc<dyn KeyStore>,
        clock: Arc<dyn Clock>,
        opts: ClientOptions,
    ) -> Result<Arc<Self>, FaroError> {
        Self::with_boot_clock(dir, keys, clock, opts, crate::boot::platform_boot_clock())
    }

    /// As [`FaroCore::with_options`], with the boot clock chosen too (tests
    /// move it by hand).
    pub fn with_boot_clock(
        dir: PathBuf,
        keys: Arc<dyn KeyStore>,
        clock: Arc<dyn Clock>,
        opts: ClientOptions,
        boot: Arc<dyn BootClock>,
    ) -> Result<Arc<Self>, FaroError> {
        let store = Store::open(&dir)?;
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(FaroError::storage)?;
        Ok(Arc::new(FaroCore {
            dir,
            keys,
            clock,
            boot,
            opts,
            rt: Rt(Some(rt)),
            store: Mutex::new(store),
            outbox: Mutex::new(None),
            upload: Mutex::new(()),
            identity_checked: Mutex::new(None),
            clock_offset: Arc::new(AtomicI64::new(0)),
        }))
    }

    pub fn data_dir(&self) -> &Path {
        &self.dir
    }

    /// The database file every process shares.
    pub fn database_path(&self) -> PathBuf {
        store::database_path(&self.dir)
    }

    /// Context signals recorded at or after `since_ms`, oldest first, for
    /// the daily report (`faro_core::ReportBuilder::record_context`).
    pub fn context_since(&self, since_ms: i64) -> Result<Vec<TamperRecord>, FaroError> {
        lock(&self.store)
            .context_since(since_ms)?
            .into_iter()
            .map(|(_, json)| serde_json::from_str(&json).map_err(FaroError::storage))
            .collect()
    }

    /// Pending events, oldest first, as the outbox holds them.
    pub fn pending_events(&self, limit: usize) -> Result<Vec<SignedEvent>, FaroError> {
        let e = self.enrollment_record()?;
        self.with_outbox(&e, |o| Ok(o.pending(limit)?))
    }

    /// Append `body` to the chain in one exclusive transaction
    /// (`Outbox::append_exclusive`), sealed to the current recipients.
    /// Returns its `seq`. Refused with [`FaroError::Left`] once the member
    /// started Leave Faro.
    pub fn append(&self, body: &EventBody, urgency: Urgency) -> Result<u64, FaroError> {
        // Checked first so a phone that left says so before its missing
        // keys are noticed, and again in the append's own transaction, so
        // nothing lands after a goodbye another process is writing.
        if self.leaving()?.is_some() {
            return Err(FaroError::Left);
        }
        self.append_checked(
            body,
            urgency,
            |c| match store::get_in::<Leaving>(c, LEAVING)? {
                Some(_) => Err(FaroError::Left),
                None => Ok(()),
            },
            |_, _| Ok(()),
        )
    }

    /// Append with `check` and `record` run in the append's exclusive
    /// transaction (`Outbox::append_exclusive_with`).
    fn append_checked(
        &self,
        body: &EventBody,
        urgency: Urgency,
        check: impl FnOnce(&rusqlite::Connection) -> Result<(), FaroError>,
        record: impl FnOnce(&rusqlite::Connection, &SignedEvent) -> Result<(), FaroError>,
    ) -> Result<u64, FaroError> {
        let e = self.enrollment_record()?;
        let key = self.device_key()?;
        // The head is read again inside the transaction; genesis is only a
        // placeholder. The key is wiped when the writer drops.
        let mut writer = EventWriter::new(
            key,
            e.instance_id.clone(),
            e.device_id.clone(),
            ChainHead::genesis(&e.instance_id, &e.device_id),
            self.clock.clone(),
        );
        let ev = self.with_outbox(&e, |o| {
            o.append_exclusive_with(
                &mut writer,
                body,
                urgency,
                &e.member_sign_pubkey,
                &e.member_id,
                check,
                record,
            )
        })?;
        Ok(ev.header.seq)
    }

    /// Tell allies why this phone's chain skipped past the instance's head
    /// (`faro_client::uplink::EventsDrained::MovedPast`): an urgent
    /// `integrity_failure`. Not recorded (keys locked, leaving) is logged:
    /// the instance alerts on the gap either way.
    fn declare_skip(&self, skip: &ChainSkip) {
        let signal = TamperSignal::IntegrityFailure {
            component: uplink::chain_skip_component(skip),
        };
        match self.append(&EventBody::tamper(signal.clone()), Urgency::Urgent) {
            Ok(seq) => self.log_tamper(TamperRecord {
                seq: Some(seq),
                ts_ms: self.clock.wall_ms(),
                signal,
                account: None,
            }),
            Err(err) => tracing::warn!(%err, "the skipped chain is not recorded"),
        }
    }

    /// Remember that the instance refused the `tamper` events at `seqs`
    /// because its history there differs. They are gone from the outbox;
    /// what they said is still in the report log, and
    /// [`Self::rewrite_refused_tamper`] writes it again.
    fn note_refused_tamper(&self, seqs: Vec<u64>) {
        if seqs.is_empty() {
            return;
        }
        let kept = lock(&self.store).update(TAMPER_REFUSED, |old: Option<Vec<u64>>| {
            let mut all = old.unwrap_or_default();
            all.extend(seqs);
            (Some(all), ())
        });
        if let Err(err) = kept {
            tracing::error!(%err, "the refused tamper events are not kept to be written again");
        }
    }

    /// Write again the signals of the `tamper` events the instance refused
    /// because it holds another history at their seqs. A phone put back to
    /// an older copy of its app group writes what it sees before its first
    /// contact at a seq the instance holds another event at; the instance
    /// refuses it as a rewrite and the uploader drops it. Without this,
    /// what it said would be gone, and allies would hear only what the
    /// instance says about the chain. Called once the chain has moved past
    /// the instance's head. The same report, not a new one: its line in the
    /// report log moves to the new seq. At most [`TAMPER_REWRITES`] times
    /// each. One that can't be written now (the keys are locked) waits for
    /// the next upload. Returns how many were written.
    fn rewrite_refused_tamper(&self) -> u32 {
        // Taken in one step, so two processes never both write them.
        let taken = lock(&self.store).update(TAMPER_REFUSED, |old: Option<Vec<u64>>| {
            let seqs = old.unwrap_or_default();
            ((!seqs.is_empty()).then(Vec::new), seqs)
        });
        let seqs = match taken {
            Ok(seqs) => seqs,
            Err(err) => {
                tracing::error!(%err, "cannot read the refused tamper events");
                return 0;
            }
        };
        let mut written = 0;
        let mut waiting = Vec::new();
        for seq in seqs {
            let found =
                lock(&self.store).newest_fact(|json| match serde_json::from_str::<Fact>(json) {
                    Ok(Fact::Tamper { record, rewrites }) if record.seq == Some(seq) => {
                        Some((record, rewrites))
                    }
                    _ => None,
                });
            let (id, (record, rewrites)) = match found {
                Ok(Some(found)) => found,
                Ok(None) => {
                    tracing::error!(seq, "a refused tamper event is not in the report log");
                    continue;
                }
                Err(err) => {
                    tracing::error!(%err, seq, "cannot read the report log");
                    waiting.push(seq);
                    continue;
                }
            };
            if rewrites >= TAMPER_REWRITES {
                tracing::error!(seq, "a tamper event was refused again; not written again");
                continue;
            }
            let body = EventBody::Tamper {
                signal: record.signal.clone(),
                account: record.account.clone(),
            };
            match self.append(&body, Urgency::Urgent) {
                Ok(new_seq) => {
                    tracing::warn!(
                        seq,
                        new_seq,
                        signal = record.signal.name(),
                        "the instance refused a tamper event its history differs at; written again"
                    );
                    written += 1;
                    let fact = Fact::Tamper {
                        record: TamperRecord {
                            seq: Some(new_seq),
                            ..record
                        },
                        rewrites: rewrites + 1,
                    };
                    let moved = serde_json::to_string(&fact)
                        .map_err(FaroError::storage)
                        .and_then(|json| lock(&self.store).set_fact(id, &json));
                    if let Err(err) = moved {
                        tracing::warn!(%err, "report log: the rewritten tamper event keeps its old seq");
                    }
                }
                // Leaving: nothing more is recorded but the goodbye.
                Err(FaroError::Left) => {}
                Err(err) => {
                    tracing::warn!(%err, seq, "a refused tamper event is not written again yet");
                    waiting.push(seq);
                }
            }
        }
        self.note_refused_tamper(waiting);
        written
    }

    pub(crate) fn leaving(&self) -> Result<Option<Leaving>, FaroError> {
        lock(&self.store).get::<Leaving>(LEAVING)
    }

    fn set_leaving(&self, l: Leaving) -> Result<(), FaroError> {
        lock(&self.store).put(LEAVING, &l)
    }

    /// Judge a manifest the instance served: a newer one the member signed
    /// is adopted, the current one again is fine, and anything else is
    /// refused and the current one kept. A refusal is stored for the
    /// member to see ([`CoreStatus::manifest_warning`]) and returned; one
    /// accepted clears it, as the desktop service does.
    fn judge_manifest(
        &self,
        e: &Enrollment,
        manifest: &SignedRecipientManifest,
    ) -> Result<Option<String>, FaroError> {
        let refused = self.with_outbox(e, |o| {
            match o.accept_manifest(manifest, &e.member_sign_pubkey, &e.member_id) {
                Ok(_) => Ok(None),
                Err(OutboxError::Manifest(err)) => Ok(Some(err.to_string())),
                Err(err) => Err(err.into()),
            }
        })?;
        let store = lock(&self.store);
        match &refused {
            Some(reason) => {
                tracing::warn!(error = %reason, "refused the instance's recipient manifest; keeping the current one");
                store.put(
                    MANIFEST_REFUSED,
                    &ManifestRefusal {
                        reason: reason.clone(),
                        at_ms: self.clock.wall_ms(),
                    },
                )?;
            }
            None => store.remove(MANIFEST_REFUSED)?,
        }
        Ok(refused)
    }

    /// An enrollment whose device key is gone from the key store can never
    /// sign or send again: a backup restored onto another phone brings the
    /// database back but not the keys, which are `ThisDeviceOnly`
    /// (docs/IOS.md §10.2). Everything that belongs to it is cleared
    /// (`Store::clear_enrollment`), so the phone can enroll as a new
    /// device, and [`CoreStatus::cleared_without_keys`] says so until it
    /// does. Not after Leave Faro, which deletes the keys on purpose.
    /// Returns whether it cleared one; a locked key store is
    /// [`FaroError::KeysLocked`], and nothing changes.
    fn clear_if_keys_lost(&self) -> Result<bool, FaroError> {
        let (raw, leaving) = {
            let store = lock(&self.store);
            (store.get_raw(ENROLLMENT)?, store.get::<Leaving>(LEAVING)?)
        };
        let Some(raw) = raw else {
            return Ok(false);
        };
        if leaving.is_some_and(|l| l.delivered) {
            return Ok(false);
        }
        if keys::device_key(self.keys.as_ref())?.is_some() {
            return Ok(false);
        }
        let cleared = lock(&self.store).clear_enrollment(
            &raw,
            CLEARED_WITHOUT_KEYS,
            &self.clock.wall_ms(),
        )?;
        if cleared {
            *lock(&self.outbox) = None;
            // The token, if it is somehow still there, is no use either.
            self.forget_keys();
            tracing::warn!(
                "this phone's enrollment has no device key (restored from another phone's backup?); \
                 it was cleared, and the phone can enroll as a new device"
            );
        }
        Ok(cleared)
    }

    /// The instance had retired this phone: its allies were told then.
    fn retired_already(&self) -> Result<GoodbyeOutcome, FaroError> {
        let seq = self.leaving()?.and_then(|l| l.goodbye_seq);
        self.set_leaving(Leaving {
            goodbye_seq: seq,
            delivered: true,
        })?;
        self.forget_keys();
        tracing::info!("the instance had already retired this phone; its allies know");
        Ok(GoodbyeOutcome::AlreadyRetired)
    }

    /// Delete the device key, token and inbox key once nothing is left to
    /// sign or open. A failure is logged: the phone is leaving either way.
    fn forget_keys(&self) {
        for name in [DEVICE_KEY, DEVICE_TOKEN, INBOX_KEY] {
            if let Err(err) = self.keys.delete(name.to_owned()) {
                tracing::warn!(%err, name, "could not delete a key after leaving");
            }
        }
    }

    /// Upload until the instance holds `seq` or `within` runs out
    /// (`faro_client::uplink::deliver_through`, shared with the desktop
    /// service's goodbye).
    fn deliver(
        &self,
        client: &InstanceClient,
        e: &Enrollment,
        seq: u64,
        within: Duration,
    ) -> Delivery {
        let access = Access { core: self, e };
        let access = &access;
        let pass = move || async move {
            let mut refused = Vec::new();
            // A chain that moved past the instance's (`MovedPast`) can't
            // say why while leaving; the instance alerts on the gap.
            let drained =
                uplink::drain_events(client, access, |_| {}, |r| refused.push(r.clone())).await;
            match drained {
                Ok(_) => DeliveryPass {
                    refused,
                    ..DeliveryPass::default()
                },
                Err(err) => DeliveryPass {
                    retired: match &err {
                        uplink::UplinkError::Client(c) => c.retired(),
                        uplink::UplinkError::Outbox(_) => None,
                    },
                    error: Some(FaroError::from(err).to_string()),
                    refused,
                },
            }
        };
        match self
            .rt
            .block_on(uplink::deliver_through(access, seq, within, pass))
        {
            uplink::Delivery::Acked => Delivery::Acked,
            uplink::Delivery::Retired(_) => Delivery::Retired,
            uplink::Delivery::Refused { reason, diverged } => Delivery::Refused {
                why: format!("the instance refused the goodbye: {reason}"),
                diverged,
            },
            uplink::Delivery::NotYet(e) => Delivery::NotYet(e),
        }
    }

    /// Compare this phone's wall clock with the instance's (ARCHITECTURE.md
    /// §3.6, `faro_core::ClockGuard`'s threshold). A skew is recorded once,
    /// whichever process sees it first, until a reading in range (`clears`,
    /// the heartbeat's exact time) re-arms it. Never fails the caller.
    fn observe_server_clock(&self, local_wall_ms: i64, server_wall_ms: i64, clears: bool) {
        let signal = ClockGuard::default().check_server_wall(local_wall_ms, server_wall_ms);
        let Some(signal) = signal else {
            if clears {
                if let Err(err) = lock(&self.store).swap_flag(CLOCK_SKEW, false) {
                    tracing::warn!(%err, "clock check not saved");
                }
            }
            return;
        };
        let claimed = match lock(&self.store).swap_flag(CLOCK_SKEW, true) {
            Ok(was) => !was,
            Err(err) => {
                tracing::warn!(%err, "clock check not saved");
                return;
            }
        };
        if !claimed {
            return;
        }
        tracing::warn!(
            local_wall_ms,
            server_wall_ms,
            "the phone's clock is off the instance's"
        );
        if let Err(err) = self.append(&EventBody::tamper(signal), Urgency::Urgent) {
            // Not recorded (not approved yet, keys locked): try next time.
            tracing::warn!(%err, "clock skew not recorded yet");
            let _ = lock(&self.store).swap_flag(CLOCK_SKEW, false);
        }
    }

    /// The stored enrollment, without its token.
    pub(crate) fn enrollment_record(&self) -> Result<Enrollment, FaroError> {
        lock(&self.store)
            .get::<Enrollment>(ENROLLMENT)?
            .ok_or(FaroError::NotEnrolled)
    }

    /// The stored enrollment with its token from the key store.
    pub(crate) fn enrollment(&self) -> Result<Enrollment, FaroError> {
        let mut e = self.enrollment_record()?;
        let token = keys::device_token(self.keys.as_ref())?.ok_or_else(|| FaroError::KeyStore {
            message: "the device token is missing from the key store".into(),
        })?;
        e.device_token = token.as_str().to_owned();
        Ok(e)
    }

    pub(crate) fn device_key(&self) -> Result<SigningKey, FaroError> {
        keys::device_key(self.keys.as_ref())?.ok_or_else(|| FaroError::KeyStore {
            message: "the device key is missing from the key store".into(),
        })
    }

    pub(crate) fn device_client(
        &self,
        e: &Enrollment,
        key: Arc<SigningKey>,
    ) -> Result<InstanceClient, FaroError> {
        Ok(
            shared::device_client(e, key, self.clock.clone(), &self.opts, None)?
                .with_shared_clock_offset(self.clock_offset.clone()),
        )
    }

    /// Approved: a verified endorsement is stored and the recipient
    /// checkpoint is bootstrapped.
    pub(crate) fn is_approved(&self, e: &Enrollment) -> Result<bool, FaroError> {
        if lock(&self.store)
            .get::<Signed<DeviceEndorsement>>(ENDORSEMENT)?
            .is_none()
        {
            return Ok(false);
        }
        Ok(self
            .with_outbox(e, |o| Ok(o.manifest_checkpoint()?))?
            .is_some())
    }

    /// Re-check the instance's identity against the pin, at most every
    /// [`IDENTITY_RECHECK_MS`] per process. A mismatch stops the call
    /// before any device request is made.
    pub(crate) fn check_identity(
        &self,
        client: &InstanceClient,
        e: &Enrollment,
    ) -> Result<(), FaroError> {
        let now = self.clock.mono_ms();
        if lock(&self.identity_checked).is_some_and(|t| now >= t && now - t < IDENTITY_RECHECK_MS) {
            return Ok(());
        }
        self.rt
            .block_on(client.check_identity(&e.instance_id, &e.instance_identity_pubkey))?;
        *lock(&self.identity_checked) = Some(now);
        Ok(())
    }

    fn open_outbox(
        &self,
        e: &Enrollment,
    ) -> Result<MutexGuard<'_, Option<(String, Outbox)>>, OutboxError> {
        let mut g = lock(&self.outbox);
        if g.as_ref().is_none_or(|(d, _)| d != e.device_id.as_str()) {
            *g = None;
            let o = Outbox::open(&self.dir, &e.instance_id, &e.device_id)?;
            o.set_busy_timeout(BUSY_TIMEOUT)?;
            *g = Some((e.device_id.to_string(), o));
        }
        Ok(g)
    }

    pub(crate) fn with_outbox_raw<T>(
        &self,
        e: &Enrollment,
        f: impl FnOnce(&mut Outbox) -> Result<T, OutboxError>,
    ) -> Result<T, OutboxError> {
        let mut g = self.open_outbox(e)?;
        f(&mut g.as_mut().expect("opened").1)
    }

    pub(crate) fn with_outbox<T>(
        &self,
        e: &Enrollment,
        f: impl FnOnce(&mut Outbox) -> Result<T, FaroError>,
    ) -> Result<T, FaroError> {
        let mut g = self.open_outbox(e)?;
        f(&mut g.as_mut().expect("opened").1)
    }
}

/// How a goodbye's delivery ended.
enum Delivery {
    Acked,
    Retired,
    /// The instance refused it for good; it was dropped from the outbox.
    /// `diverged`: because it holds another event at its seq
    /// (`RefusedEvent::chain_diverged`).
    Refused {
        why: String,
        diverged: bool,
    },
    NotYet(String),
}

/// The outbox for `faro_client::uplink`: each call takes the lock briefly
/// and runs synchronously (the database is local).
struct Access<'a> {
    core: &'a FaroCore,
    e: &'a Enrollment,
}

impl OutboxAccess for Access<'_> {
    fn head(&self) -> impl Future<Output = Result<ChainHead, OutboxError>> + Send {
        std::future::ready(self.core.with_outbox_raw(self.e, |o| o.head()))
    }
    fn pending(
        &self,
        limit: usize,
        max_bytes: usize,
    ) -> impl Future<Output = Result<Vec<SignedEvent>, OutboxError>> + Send {
        std::future::ready(
            self.core
                .with_outbox_raw(self.e, |o| o.pending_within(limit, max_bytes)),
        )
    }
    fn ack_through(&self, acked: u64) -> impl Future<Output = Result<u64, OutboxError>> + Send {
        std::future::ready(self.core.with_outbox_raw(self.e, |o| o.ack_through(acked)))
    }
    fn skip_past(
        &self,
        instance_head: u64,
        diverged: bool,
    ) -> impl Future<Output = Result<Option<ChainSkip>, OutboxError>> + Send {
        std::future::ready(
            self.core
                .with_outbox_raw(self.e, |o| o.skip_past(instance_head, diverged)),
        )
    }
    fn pending_reports(
        &self,
    ) -> impl Future<Output = Result<Vec<PendingReport>, OutboxError>> + Send {
        std::future::ready(self.core.with_outbox_raw(self.e, |o| o.pending_reports()))
    }
    fn ack_report(&self, id: i64) -> impl Future<Output = Result<bool, OutboxError>> + Send {
        std::future::ready(self.core.with_outbox_raw(self.e, |o| o.ack_report(id)))
    }
}

/// The urgency of a `settings_change` from the iPhone.
///
/// **BLOCKING.md §18 P1, a proposal awaiting the maintainer's sign-off:** an
/// unblock asked for is `urgent` on every platform, so allies hear about it
/// at the start of the delay rather than in the next digest. Taking effect,
/// cancelling and every tightening stay `normal`. To revert P1 on the
/// iPhone, return `Urgency::Normal` here.
fn settings_change_urgency(p: &PendingLoosening) -> Urgency {
    if p.announces_request == Some(true) && p.cancelled_at_ms.is_none() {
        Urgency::Urgent
    } else {
        Urgency::Normal
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_unblock_asked_for_is_urgent_and_nothing_else_is() {
        let p = |announces: Option<bool>, cancelled: Option<i64>| PendingLoosening {
            requested_at_ms: Some(1),
            takes_effect_at_ms: Some(2),
            cancelled_at_ms: cancelled,
            delay_secs: Some(1),
            announces_request: announces,
        };
        assert_eq!(
            settings_change_urgency(&p(Some(true), None)),
            Urgency::Urgent
        );
        assert_eq!(
            settings_change_urgency(&p(Some(false), None)),
            Urgency::Normal
        );
        assert_eq!(settings_change_urgency(&p(None, None)), Urgency::Normal);
        assert_eq!(
            settings_change_urgency(&p(Some(true), Some(3))),
            Urgency::Normal
        );
    }
}
