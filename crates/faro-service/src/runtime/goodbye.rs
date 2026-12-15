//! `faro-service goodbye`: tell allies that monitoring is ending on purpose
//! (ARCHITECTURE.md §3.7, PROTOCOL.md §3.3).
//!
//! The uninstaller stops the service, runs this, and only then removes the
//! files, so allies read "Faro was uninstalled from Laptop-X" (an urgent
//! `goodbye`) instead of a missed check-in hours later. Uninstalling is
//! always allowed (§12), but never silent.
//!
//! The order is chosen so the uninstaller can always either finish or back
//! out cleanly:
//!
//! 1. Take the state lock ([`StateDir::try_lock`]): the service must have
//!    stopped, since two writers would fork the chain.
//! 2. Confirm the instance identity and fetch the latest recipient manifest,
//!    so the goodbye reaches the member's current allies. If the instance
//!    can't be reached or refuses the device, **nothing has been written**
//!    ([`GoodbyeError::Unreachable`], [`GoodbyeError::Refused`]) and the
//!    uninstaller can restart the service as if nothing happened. If it
//!    refuses the device because it already retired it (the member removed
//!    it, or the account was deleted), allies were told back then and there
//!    is nothing left to say ([`GoodbyeOutcome::AlreadyRetired`]): the
//!    uninstaller goes ahead.
//! 3. Write the `goodbye` event (urgent; its kind floor makes it so anyway).
//! 4. Upload it, and anything still queued before it, until the deadline
//!    (`faro_client::uplink::deliver_through`, which the iPhone's goodbye
//!    uses too). A goodbye that was written but not delivered is
//!    [`GoodbyeOutcome::Queued`]: the uninstaller goes ahead (a service
//!    restarted after a goodbye would contradict it), and allies see the
//!    missed check-in instead. One the instance refused because it already
//!    holds another event at that seq (the state directory was put back to
//!    an older copy, so the chain moved past the instance's head, #202) is
//!    written again once, at the new head, and delivered.
//!
//! No heartbeat follows the goodbye: the instance treats any heartbeat as
//! the device being back (`goodbye_at` is cleared), which would re-arm the
//! liveness monitor for a device that is gone.

use super::net::{IdentityGate, ManifestRefresher, OutboxHandle, UploadStop, Uploader};
use super::status::StatusTx;
use crate::client::{ClientError, ClientOptions, Retired};
use crate::config::Config;
use crate::enroll::{self, EnrollError};
use crate::state::{self, StateDir, StateError, StateLock};
use faro_client::uplink::{self, Delivery, DeliveryPass};
use faro_core::clock::{Clock, SystemClock};
use faro_core::{EventWriter, Outbox, OutboxError, PrunePolicy, RecipientSet, WriterError};
use faro_proto::body::{EventBody, GoodbyeReason};
use faro_proto::Urgency;
use std::sync::Arc;
use std::time::Duration;
use tokio::time::Instant;
use url::Url;

/// How often a busy state lock is retried while waiting for the service to
/// exit.
const LOCK_POLL: Duration = Duration::from_millis(250);

/// What [`say_goodbye`] needs besides the config.
#[derive(Clone)]
pub struct GoodbyeOptions {
    pub reason: GoodbyeReason,
    /// How long to keep trying to deliver the goodbye once it is written.
    pub deliver_within: Duration,
    /// How long to wait for a stopping service to release the state lock.
    pub lock_wait: Duration,
    /// Default: [`SystemClock`].
    pub clock: Option<Arc<dyn Clock>>,
    /// Talk to this base URL instead of the enrolled one (tests; the pinned
    /// identity is still enforced).
    pub base_url: Option<Url>,
    /// Opens the keys the state folder wraps (Android's Keystore, AND-6);
    /// without it a wrapped key is refused.
    pub secret_wrap: Option<Arc<dyn crate::state::SecretWrap>>,
}

impl GoodbyeOptions {
    pub fn new(reason: GoodbyeReason) -> Self {
        GoodbyeOptions {
            reason,
            deliver_within: Duration::from_secs(60),
            lock_wait: Duration::from_secs(30),
            clock: None,
            base_url: None,
            secret_wrap: None,
        }
    }
}

/// How a goodbye ended. Every outcome lets the uninstaller go ahead.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GoodbyeOutcome {
    /// The instance acknowledged the goodbye (event `seq`).
    Delivered { seq: u64 },
    /// The goodbye is written but the instance did not acknowledge it in
    /// time. Allies will see a missed check-in instead.
    Queued { seq: u64, error: String },
    /// Never enrolled: no instance knows this device.
    NotEnrolled,
    /// Enrolled but never endorsed by the member: allies were never told
    /// about this device, and nothing can be sealed to them.
    NotActivated,
    /// The instance no longer accepts this device: its member removed it,
    /// or the account it reported to was deleted. Allies were told when
    /// that happened (`device_removed`, `account_deleted`); nothing was
    /// written.
    AlreadyRetired(Retired),
}

/// Why no goodbye was written. In every case the event chain is unchanged.
#[derive(Debug, thiserror::Error)]
pub enum GoodbyeError {
    #[error("the Faro service is still running (it holds {path}); stop it first")]
    ServiceRunning { path: std::path::PathBuf },
    #[error("cannot reach the instance, so allies can't be told: {0}")]
    Unreachable(#[source] ClientError),
    #[error("the instance refused this device ({0})")]
    Refused(#[source] ClientError),
    #[error(transparent)]
    State(#[from] StateError),
    #[error(transparent)]
    Outbox(#[from] OutboxError),
    #[error("cannot build the goodbye event: {0}")]
    Writer(#[from] WriterError),
    /// The enrollment record can't produce an instance client.
    #[error(transparent)]
    Enroll(#[from] EnrollError),
}

/// A client error before anything was written.
fn before_write(e: ClientError) -> GoodbyeError {
    if e.is_transient() {
        GoodbyeError::Unreachable(e)
    } else {
        GoodbyeError::Refused(e)
    }
}

/// Write and deliver a `goodbye` event for this device. See the module docs
/// for the order of steps and what each failure leaves behind.
pub async fn say_goodbye(
    config: &Config,
    opts: GoodbyeOptions,
) -> Result<GoodbyeOutcome, GoodbyeError> {
    let dir = StateDir::open_with(&config.state_dir, opts.secret_wrap.clone())?;
    let _lock = lock_within(&dir, opts.lock_wait).await?;
    let enrollment = match dir.enrollment() {
        Ok(e) => Arc::new(e),
        Err(StateError::NotEnrolled) => return Ok(GoodbyeOutcome::NotEnrolled),
        Err(e) => return Err(e.into()),
    };
    let outbox = Outbox::open(dir.path(), &enrollment.instance_id, &enrollment.device_id)?;
    if outbox.manifest_checkpoint()?.is_none() {
        return Ok(GoodbyeOutcome::NotActivated);
    }
    let outbox = OutboxHandle::new(outbox);
    let key = state::load_device_key(&dir)?;
    let clock = opts
        .clock
        .clone()
        .unwrap_or_else(|| Arc::new(SystemClock::new()));
    let client = enroll::device_client(
        &enrollment,
        Arc::new(faro_crypto::SigningKey::from_bytes(&key.to_bytes())),
        clock.clone(),
        &ClientOptions {
            timeout: config.network.request_timeout(),
            ca_file: config.network.ca_file.clone(),
            ..ClientOptions::default()
        },
        opts.base_url.clone(),
    )?;
    let (status, _status_rx) = StatusTx::new();
    let gate = IdentityGate::new_open();

    // ---- 2. reach the instance; nothing written yet ----------------------
    let refresher = ManifestRefresher {
        client: client.clone(),
        outbox: outbox.clone(),
        enrollment: enrollment.clone(),
        status: status.clone(),
        gate: gate.clone(),
    };
    let reached = async {
        refresher.check_identity().await?;
        refresher.refresh().await
    };
    if let Err(e) = reached.await {
        if let Some(why) = e.retired() {
            tracing::info!(
                ?why,
                "the instance already retired this device; allies know"
            );
            return Ok(GoodbyeOutcome::AlreadyRetired(why));
        }
        return Err(before_write(e));
    }
    let recipients = outbox
        .recipients(&enrollment)
        .await?
        .ok_or(OutboxError::NotBootstrapped)?;

    // ---- 3. write ---------------------------------------------------------
    let goodbye = Goodbye {
        key: key.to_bytes(),
        enrollment: enrollment.clone(),
        clock: clock.clone(),
        recipients,
        reason: opts.reason.clone(),
    };
    let seq = goodbye.write(&outbox).await?;

    // ---- 4. deliver; from here on every path is an outcome ---------------
    let uploader = Uploader {
        client,
        outbox: outbox.clone(),
        clock,
        status,
        gate,
        prune: PrunePolicy::default(),
        control: None,
        deferral: Default::default(),
        last_refused: Default::default(),
        refused_tamper: Default::default(),
    };
    let outcome = deliver(&uploader, &outbox, seq, opts.deliver_within).await;
    let Delivered::Refused {
        diverged: true,
        error,
    } = &outcome
    else {
        return Ok(outcome.into_outcome(seq));
    };
    // The instance holds another event at this seq, and the upload moved
    // the chain past its head: the goodbye written again lands after it.
    tracing::warn!(seq, %error, "the goodbye was refused at a seq the instance holds; writing it again");
    let seq = match goodbye.write(&outbox).await {
        Ok(seq) => seq,
        Err(e) => {
            return Ok(GoodbyeOutcome::Queued {
                seq,
                error: format!("{error}; writing it again failed: {e}"),
            })
        }
    };
    Ok(deliver(&uploader, &outbox, seq, opts.deliver_within)
        .await
        .into_outcome(seq))
}

/// What a goodbye is written from, so it can be written again.
struct Goodbye {
    key: faro_crypto::Zeroizing<[u8; 32]>,
    enrollment: Arc<state::Enrollment>,
    clock: Arc<dyn Clock>,
    recipients: RecipientSet,
    reason: GoodbyeReason,
}

impl Goodbye {
    /// Seal, sign and commit a goodbye at the outbox's head; its seq.
    async fn write(&self, outbox: &OutboxHandle) -> Result<u64, GoodbyeError> {
        let head = outbox.run(|o| o.head()).await?;
        let writer = EventWriter::new(
            faro_crypto::SigningKey::from_bytes(&self.key),
            self.enrollment.instance_id.clone(),
            self.enrollment.device_id.clone(),
            head,
            self.clock.clone(),
        );
        let body = EventBody::Goodbye {
            reason: self.reason.clone(),
        };
        let prepared = writer.prepare(&body, Urgency::Urgent, &self.recipients)?;
        let seq = prepared.event().header.seq;
        outbox.run(move |o| o.commit(&prepared)).await?;
        tracing::info!(seq, reason = ?self.reason, "goodbye written");
        Ok(seq)
    }
}

/// Retry the state lock until `wait` has passed: `launchctl bootout` can
/// return while the service is still finishing its shutdown upload.
async fn lock_within(dir: &StateDir, wait: Duration) -> Result<StateLock, GoodbyeError> {
    let deadline = Instant::now() + wait;
    loop {
        match dir.try_lock() {
            Ok(l) => return Ok(l),
            Err(StateError::Busy { path }) => {
                if Instant::now() >= deadline {
                    return Err(GoodbyeError::ServiceRunning { path });
                }
                tokio::time::sleep(LOCK_POLL).await;
            }
            Err(e) => return Err(e.into()),
        }
    }
}

/// How one delivery of a goodbye ended.
enum Delivered {
    Outcome(GoodbyeOutcome),
    /// Refused for good and dropped from the outbox: never delivered.
    Refused {
        diverged: bool,
        error: String,
    },
}

impl Delivered {
    fn into_outcome(self, seq: u64) -> GoodbyeOutcome {
        match self {
            Delivered::Outcome(o) => o,
            Delivered::Refused { error, .. } => GoodbyeOutcome::Queued { seq, error },
        }
    }
}

/// Upload until the instance has acknowledged `seq` or `within` runs out
/// (acknowledged even if a queued report then failed: the goodbye is what
/// matters here).
async fn deliver(
    uploader: &Uploader,
    outbox: &OutboxHandle,
    seq: u64,
    within: Duration,
) -> Delivered {
    let pass = || async {
        let (error, retired) = match uploader.drain().await {
            Ok(()) => (None, None),
            Err(UploadStop::Client(e)) => (Some(e.to_string()), e.retired()),
            Err(UploadStop::Outbox(e)) => (Some(e.to_string()), None),
            Err(UploadStop::Gated) => {
                (Some("the instance identity no longer matches".into()), None)
            }
            Err(UploadStop::Deferred(left)) => (
                Some(format!(
                    "the instance asked to wait {}s before uploading",
                    left.as_secs()
                )),
                None,
            ),
        };
        let refused = uploader
            .last_refused
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take();
        DeliveryPass {
            error,
            refused: refused.into_iter().collect(),
            retired,
        }
    };
    match uplink::deliver_through(outbox, seq, within, pass).await {
        Delivery::Acked => Delivered::Outcome(GoodbyeOutcome::Delivered { seq }),
        Delivery::Retired(why) => Delivered::Outcome(GoodbyeOutcome::AlreadyRetired(why)),
        Delivery::Refused { reason, diverged } => Delivered::Refused {
            diverged,
            error: format!("the instance refused the goodbye: {reason}"),
        },
        Delivery::NotYet(error) => Delivered::Outcome(GoodbyeOutcome::Queued { seq, error }),
    }
}
