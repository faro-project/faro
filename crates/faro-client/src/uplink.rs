//! Uploading the outbox and sending heartbeats (PROTOCOL.md §3, §7), the
//! parts every platform shares.
//!
//! How the outbox is reached is the platform's business: the desktop
//! service shares one connection between its tasks on Tokio's blocking
//! pool, the iOS core opens the app group's database from whichever process
//! runs. Both implement [`OutboxAccess`], and both upload and send
//! heartbeats through the functions here, so the batching, the
//! acknowledgement rules and the heartbeat's chain fields are the same
//! everywhere.

use crate::client::{ClientError, InstanceClient, ReportAccepted, Retired};
use crate::enroll::Enrollment;
use faro_core::outbox::PendingReport;
use faro_core::{ChainSkip, Clock, OutboxError};
use faro_crypto::{ChainHead, SigningKey};
use faro_proto::api::{DeviceState, EventResult, EventsBatchRequest, Heartbeat, HeartbeatResponse};
use faro_proto::{EventKind, Hash32, SignedEvent};
use reqwest::StatusCode;
use std::future::Future;

/// Events per upload batch (the instance accepts up to 500).
pub const UPLOAD_BATCH: usize = 200;
/// Stored event bytes per upload batch. The instance reads at most 8 MiB
/// per batch request; half leaves room for the request's own framing.
pub const UPLOAD_BATCH_BYTES: usize = 4 * 1024 * 1024;

/// The reason the instance gives for "try this event again later".
const RETRY_LATER: &str = "retry_later";
/// Longest refusal reason kept from the instance's answer.
const MAX_REASON: usize = 64;

/// The outbox operations uploads and heartbeats need.
pub trait OutboxAccess {
    /// The durable chain head.
    fn head(&self) -> impl Future<Output = Result<ChainHead, OutboxError>> + Send;
    /// Up to `limit` unacknowledged events, oldest first, adding up to at
    /// most `max_bytes` of stored JSON (but always at least the oldest
    /// one; `faro_core::Outbox::pending_within`).
    fn pending(
        &self,
        limit: usize,
        max_bytes: usize,
    ) -> impl Future<Output = Result<Vec<SignedEvent>, OutboxError>> + Send;
    /// Drop events the instance answered for (`seq <= acked`;
    /// `faro_core::Outbox::ack_through`).
    fn ack_through(&self, acked: u64) -> impl Future<Output = Result<u64, OutboxError>> + Send;
    /// Move the chain head past the instance's head
    /// (`faro_core::Outbox::skip_past`).
    fn skip_past(
        &self,
        instance_head: u64,
        diverged: bool,
    ) -> impl Future<Output = Result<Option<ChainSkip>, OutboxError>> + Send;
    /// Reports awaiting upload, oldest first.
    fn pending_reports(
        &self,
    ) -> impl Future<Output = Result<Vec<PendingReport>, OutboxError>> + Send;
    /// Remove an uploaded (or permanently refused) report.
    fn ack_report(&self, id: i64) -> impl Future<Output = Result<bool, OutboxError>> + Send;
}

/// Why an upload or a heartbeat stopped.
#[derive(Debug, thiserror::Error)]
pub enum UplinkError {
    #[error(transparent)]
    Client(ClientError),
    #[error(transparent)]
    Outbox(OutboxError),
}

/// How [`drain_events`] ended without an error.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EventsDrained {
    /// Nothing is left, or the instance made no progress this pass (it
    /// asked to retry the oldest pending event later); the next pass tries
    /// again.
    Done,
    /// The instance holds events at seqs this device's chain would sign
    /// again: the device's state was put back to an older copy, or its
    /// outbox was lost. The chain head was moved past the instance's
    /// ([`faro_core::Outbox::skip_past`]), so events from here on are
    /// taken, as a gap the instance alerts on. The caller should record
    /// why (an urgent `integrity_failure`, [`chain_skip_component`]) and
    /// upload again.
    MovedPast(ChainSkip),
}

/// The `integrity_failure` component that tells allies why this device's
/// chain skipped ([`EventsDrained::MovedPast`]).
pub fn chain_skip_component(skip: &ChainSkip) -> String {
    format!(
        "upload: this device's event log was put back to an older copy; \
         the instance already held events up to {}, so events {}-{} are skipped",
        skip.instance_head, skip.from_seq, skip.to_seq
    )
}

/// An event the instance refused for good: it answered `rejected` with a
/// reason other than `retry_later`, so the same bytes will never be
/// accepted. [`drain_events`] drops it from the outbox once the caller has
/// been told.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RefusedEvent {
    pub seq: u64,
    pub kind: EventKind,
    /// The instance's reason, cut to its first word (`body_too_large`,
    /// `malformed`, `fork`, ...), at most 64 characters, no control
    /// characters: it comes from the instance.
    pub reason: String,
}

impl RefusedEvent {
    fn new(seq: u64, kind: EventKind, reason: &str) -> Self {
        let word = reason.split(':').next().unwrap_or_default();
        let reason: String = word
            .chars()
            .filter(|c| !c.is_control())
            .take(MAX_REASON)
            .collect();
        RefusedEvent { seq, kind, reason }
    }

    /// Whether the instance raises its own alert for this refusal (a fork,
    /// a bad signature, or a rewrite of an event it already holds,
    /// PROTOCOL.md §3.2). Otherwise (an oversized or malformed event) the
    /// device is the only one that can tell anybody: the instance stores
    /// the next event as a gap, and allies get a bare `chain_gap`.
    pub fn instance_alerted(&self) -> bool {
        self.chain_diverged() || self.reason == "bad_signature"
    }

    /// Whether the refusal says the instance's history at this `seq`
    /// differs from the device's: it holds another event there (a rewrite),
    /// recorded a gap there, or its previous event isn't this one's (a
    /// fork). The device's state was put back to an older copy;
    /// [`drain_events`] moves the chain past the instance's head.
    pub fn chain_diverged(&self) -> bool {
        matches!(
            self.reason.as_str(),
            "fork" | "conflicting_rewrite" | "late_event_in_recorded_gap"
        )
    }
}

/// Upload pending events in `seq` order, in batches of at most
/// [`UPLOAD_BATCH`] events and [`UPLOAD_BATCH_BYTES`].
///
/// The instance answers each event of a batch in order. Events it
/// `accepted` or already holds (`duplicate`) are dropped from the outbox.
/// One it refused for good is handed to `on_refused` and then dropped too,
/// so it can't hold up every later one. Everything from the first
/// `retry_later` (or an answer that doesn't match the batch) on is kept
/// for the next pass. The instance's `acked_through` doesn't decide what
/// is deleted: after a refused event it counts the gap as held, and after
/// a restore it counts events this device never sent. `on_acked` is told
/// each `acked_through` (the instance's head, for the status).
///
/// If `acked_through` is at or past the device's chain head, or the
/// instance refused an event because its history differs
/// ([`RefusedEvent::chain_diverged`]), the device's state was put back to
/// an older copy. The chain head is moved past the instance's, and the
/// pass ends with [`EventsDrained::MovedPast`] (#202).
///
/// A `413` halves the batch and tries again. A `413` for one event alone,
/// and any other error (a `429` with its `Retry-After`, among them), ends
/// the pass with everything kept.
pub async fn drain_events<O: OutboxAccess>(
    client: &InstanceClient,
    outbox: &O,
    mut on_acked: impl FnMut(u64),
    mut on_refused: impl FnMut(&RefusedEvent),
) -> Result<EventsDrained, UplinkError> {
    let mut limit = UPLOAD_BATCH;
    loop {
        let pending = outbox
            .pending(limit, UPLOAD_BATCH_BYTES)
            .await
            .map_err(UplinkError::Outbox)?;
        let Some(first) = pending.first().map(|e| e.header.seq) else {
            return Ok(EventsDrained::Done);
        };
        let n = pending.len();
        let sent: Vec<(u64, EventKind)> = pending
            .iter()
            .map(|e| (e.header.seq, e.header.kind))
            .collect();
        let resp = match client
            .post_events(&EventsBatchRequest { events: pending })
            .await
        {
            Ok(r) => r,
            Err(e) if e.status() == Some(StatusCode::PAYLOAD_TOO_LARGE) && n > 1 => {
                limit = n / 2;
                tracing::warn!(
                    n,
                    limit,
                    "instance refused the batch as too large; halving it"
                );
                continue;
            }
            Err(e) => {
                if e.status() == Some(StatusCode::PAYLOAD_TOO_LARGE) {
                    tracing::error!(
                        seq = first,
                        kind = %sent[0].1,
                        "instance refuses this event alone as too large; it stays queued"
                    );
                }
                return Err(UplinkError::Client(e));
            }
        };
        // The leading run of events the instance settled, in batch order.
        let mut settled: Option<u64> = None;
        let mut diverged = false;
        for (i, &(seq, kind)) in sent.iter().enumerate() {
            match resp.results.get(i) {
                Some(EventResult::Accepted { seq: s } | EventResult::Duplicate { seq: s })
                    if *s == seq =>
                {
                    settled = Some(seq);
                }
                Some(EventResult::Rejected { seq: s, reason })
                    if *s == seq && reason != RETRY_LATER =>
                {
                    let refused = RefusedEvent::new(seq, kind, reason);
                    tracing::error!(
                        seq,
                        kind = %kind,
                        reason = %refused.reason,
                        "instance refused an event for good; dropping it from the outbox"
                    );
                    diverged |= refused.chain_diverged();
                    on_refused(&refused);
                    settled = Some(seq);
                }
                Some(EventResult::Rejected { seq: s, .. }) if *s == seq => break,
                _ => {
                    tracing::warn!(
                        seq,
                        "instance's answers do not match the batch; keeping the rest"
                    );
                    break;
                }
            }
        }
        if let Some(acked) = resp.acked_through {
            on_acked(acked);
        }
        // The batch starts at the oldest pending event, so this drops
        // exactly the settled run.
        if let Some(through) = settled {
            outbox
                .ack_through(through)
                .await
                .map_err(UplinkError::Outbox)?;
        }
        if let Some(acked) = resp.acked_through {
            let head = outbox.head().await.map_err(UplinkError::Outbox)?;
            if acked >= head.next_seq || diverged {
                tracing::error!(
                    acked,
                    next_seq = head.next_seq,
                    diverged,
                    "the instance's chain is ahead of this device's or differs from it"
                );
                if let Some(skip) = outbox
                    .skip_past(acked, diverged)
                    .await
                    .map_err(UplinkError::Outbox)?
                {
                    return Ok(EventsDrained::MovedPast(skip));
                }
            }
        }
        let Some(through) = settled else {
            tracing::info!(first, n, "instance settled nothing; will retry later");
            return Ok(EventsDrained::Done);
        };
        // Each round drops at least one event, so this ends.
        if sent.last().is_none_or(|&(last, _)| last != through) {
            return Ok(EventsDrained::Done);
        }
    }
}

/// Upload pending reports, oldest first. A report the instance will never
/// accept ([`is_permanent_report_error`]) is dropped, so it can't block
/// every later one, and `on_dropped` is told why.
pub async fn drain_reports<O: OutboxAccess>(
    client: &InstanceClient,
    outbox: &O,
    mut on_uploaded: impl FnMut(&ReportAccepted),
    mut on_dropped: impl FnMut(&ClientError),
) -> Result<(), UplinkError> {
    let reports = outbox
        .pending_reports()
        .await
        .map_err(UplinkError::Outbox)?;
    for r in reports {
        match client.post_report(&r.upload).await {
            Ok(acc) => {
                outbox.ack_report(r.id).await.map_err(UplinkError::Outbox)?;
                on_uploaded(&acc);
                tracing::info!(report = %acc.report_id, duplicate = acc.duplicate, "report uploaded");
            }
            Err(e) if is_permanent_report_error(&e) => {
                tracing::error!(error = %e, period_start = r.upload.header.period_start_ms,
                    "instance permanently rejected a report; dropping it");
                outbox.ack_report(r.id).await.map_err(UplinkError::Outbox)?;
                on_dropped(&e);
            }
            Err(e) => return Err(UplinkError::Client(e)),
        }
    }
    Ok(())
}

/// A heartbeat failure that means the instance can't be reached: no
/// answer at all, or a server error (a proxy in front of a stopped
/// instance answers 502).
pub fn unreachable(e: &ClientError) -> bool {
    match e {
        ClientError::Transport(_) => true,
        ClientError::Api { status, .. } => status.is_server_error(),
        _ => false,
    }
}

/// The instance will never accept this report.
pub fn is_permanent_report_error(e: &ClientError) -> bool {
    match e.status() {
        Some(s) => {
            s == StatusCode::BAD_REQUEST
                || s == StatusCode::CONFLICT
                || s == StatusCode::PAYLOAD_TOO_LARGE
                || s == StatusCode::UNPROCESSABLE_ENTITY
        }
        None => matches!(e, ClientError::Encode(_)),
    }
}

/// The heartbeat for `state` (PROTOCOL.md §7). `last_seq` and `last_hash`
/// name the newest committed event: the outbox head's `prev_hash` *is* the
/// chain hash of the event at `next_seq - 1`, which the instance compares
/// with what it holds to detect forks. `ts_ms` is the request clock
/// ([`InstanceClient::corrected_wall_ms`]).
///
/// `block_list_applied` is the version of the block list the device
/// enforces (docs/BLOCKING.md §6.3), `None` until it holds one. It must stay
/// `None` until then: an instance that predates the field would verify the
/// heartbeat without it and refuse the signature, and a device can only hold
/// a list fetched from an instance that knows the field.
pub fn heartbeat(
    enrollment: &Enrollment,
    head: ChainHead,
    ts_ms: i64,
    clock: &dyn Clock,
    state: DeviceState,
    block_list_applied: Option<u64>,
) -> Heartbeat {
    let (last_seq, last_hash): (Option<u64>, Option<Hash32>) = match head.next_seq {
        0 => (None, None),
        n => (Some(n - 1), Some(head.prev_hash)),
    };
    Heartbeat {
        instance_id: enrollment.instance_id.clone(),
        device_id: enrollment.device_id.clone(),
        ts_ms,
        mono_ms: clock.mono_ms(),
        boot_id: clock.boot_id(),
        state,
        last_seq,
        last_hash,
        block_list_applied,
    }
}

/// What [`send_heartbeat`] got back.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HeartbeatSent {
    pub response: HeartbeatResponse,
    /// The instance's `acked_through` was at or past this device's chain
    /// head, so the head was moved past it, as [`drain_events`] does
    /// ([`EventsDrained::MovedPast`]). Record why, as for an upload.
    pub moved_past: Option<ChainSkip>,
}

/// Build, sign and send one heartbeat. The caller sees the client error,
/// if any, to judge reachability ([`unreachable`]).
/// `block_list_applied` as in [`heartbeat`].
///
/// The answer's `acked_through` deletes nothing: it doesn't say that the
/// instance holds *these* events (after a restore it holds others at the
/// same seqs), so only [`drain_events`]' per-event answers do. If it is at
/// or past the chain head, the instance holds events this device would
/// sign again, and the head is moved past it.
pub async fn send_heartbeat<O: OutboxAccess>(
    client: &InstanceClient,
    outbox: &O,
    key: &SigningKey,
    enrollment: &Enrollment,
    clock: &dyn Clock,
    state: DeviceState,
    block_list_applied: Option<u64>,
) -> Result<HeartbeatSent, UplinkError> {
    let head = outbox.head().await.map_err(UplinkError::Outbox)?;
    let hb = heartbeat(
        enrollment,
        head,
        client.corrected_wall_ms(),
        clock,
        state,
        block_list_applied,
    );
    let signed = key.sign_heartbeat(hb);
    let resp = client
        .heartbeat(&signed)
        .await
        .map_err(UplinkError::Client)?;
    let moved_past = match resp.acked_through {
        // Behind the instance as of this heartbeat's head. `skip_past`
        // checks again against the stored head.
        Some(acked) if acked >= head.next_seq => match outbox.skip_past(acked, false).await {
            Ok(skip) => skip,
            Err(e) => {
                tracing::error!(error = %e, acked, "cannot move the chain past the instance's head");
                None
            }
        },
        _ => None,
    };
    Ok(HeartbeatSent {
        response: resp,
        moved_past,
    })
}

/// One upload pass of [`deliver_through`], as the caller made it.
#[derive(Debug, Default)]
pub struct DeliveryPass {
    /// Why the pass stopped early, if it did.
    pub error: Option<String>,
    /// Every event the instance refused for good in this pass (dropped
    /// from the outbox).
    pub refused: Vec<RefusedEvent>,
    /// The instance no longer accepts the device.
    pub retired: Option<Retired>,
}

/// How [`deliver_through`] ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Delivery {
    /// Nothing at or before the event is pending: the instance holds it.
    Acked,
    /// The instance refused the event for good, for `reason`
    /// ([`RefusedEvent::reason`]); it was dropped from the outbox, so it is
    /// never delivered. `diverged` when the instance holds
    /// another event at its seq ([`RefusedEvent::chain_diverged`]): written
    /// again, it gets a seq the instance doesn't hold.
    Refused { reason: String, diverged: bool },
    /// The instance no longer accepts the device.
    Retired(Retired),
    /// Not acknowledged within the time; the last error.
    NotYet(String),
}

/// Upload until nothing at or before `seq` is pending (the instance holds
/// the event, a device's goodbye), or `within` runs out. `pass` uploads
/// once (each platform has its own uploader); between passes the wait
/// doubles from half a second to 5 s. Shared by the desktop service's and
/// the iPhone core's goodbye, so the two can't drift apart.
pub async fn deliver_through<O, P, F>(
    outbox: &O,
    seq: u64,
    within: std::time::Duration,
    mut pass: P,
) -> Delivery
where
    O: OutboxAccess,
    P: FnMut() -> F,
    F: Future<Output = DeliveryPass>,
{
    use std::time::Duration;
    // Real time, not a device clock: this bounds how long someone waits.
    let deadline = tokio::time::Instant::now() + within;
    let mut wait = Duration::from_millis(500);
    loop {
        let p = pass().await;
        if let Some(r) = p.refused.iter().find(|r| r.seq == seq) {
            return Delivery::Refused {
                reason: r.reason.clone(),
                diverged: r.chain_diverged(),
            };
        }
        if let Some(why) = p.retired {
            return Delivery::Retired(why);
        }
        match outbox.pending(1, usize::MAX).await {
            Ok(first) if first.first().is_none_or(|e| e.header.seq > seq) => {
                return Delivery::Acked;
            }
            Ok(_) => {}
            Err(e) => return Delivery::NotYet(e.to_string()),
        }
        let error = p
            .error
            .unwrap_or_else(|| "the instance did not acknowledge it".into());
        let now = tokio::time::Instant::now();
        if now >= deadline {
            return Delivery::NotYet(error);
        }
        tracing::info!(%error, seq, "not delivered yet; retrying");
        tokio::time::sleep(wait.min(deadline - now)).await;
        wait = (wait * 2).min(Duration::from_secs(5));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn api(status: u16) -> ClientError {
        ClientError::Api {
            status: StatusCode::from_u16(status).unwrap(),
            code: "x".into(),
            message: "y".into(),
            retry_after: None,
        }
    }

    #[test]
    fn server_errors_are_unreachable_and_refusals_are_not() {
        assert!(unreachable(&api(502)));
        assert!(unreachable(&api(503)));
        assert!(!unreachable(&api(403)));
        assert!(!unreachable(&api(401)));
        assert!(!unreachable(&ClientError::NoCredentials));
    }

    /// `block_list_applied` is in the heartbeat, and in its signed bytes,
    /// only once the device holds a list: without one it signs exactly
    /// what an instance that predates the field verifies.
    #[test]
    fn block_list_applied_is_sent_only_once_a_list_is_held() {
        use faro_proto::{DeviceId, InstanceId, SignPublicKey, UserId};
        let e = Enrollment {
            instance_url: "https://a.example/".into(),
            instance_id: InstanceId::new("inst_a"),
            instance_name: "A".into(),
            instance_identity_pubkey: SignPublicKey([1; 32]),
            device_id: DeviceId::new("dev_d"),
            device_token: "t".into(),
            member_id: UserId::new("usr_m"),
            member_sign_pubkey: SignPublicKey([2; 32]),
            device_name: "Laptop".into(),
            enrolled_at_ms: 1,
        };
        let head = ChainHead {
            next_seq: 0,
            prev_hash: Hash32::ZERO,
        };
        let clock = faro_core::ManualClock::new(5, 6);
        let none = heartbeat(&e, head, 7, &clock, DeviceState::Active, None);
        assert_eq!(none.block_list_applied, None);
        let v = serde_json::to_value(&none).unwrap();
        assert!(v.get("block_list_applied").is_none(), "{v}");
        let mut old = none.clone();
        old.block_list_applied = None;
        assert_eq!(none.signing_bytes(), old.signing_bytes());

        let held = heartbeat(&e, head, 7, &clock, DeviceState::Active, Some(4));
        assert_eq!(held.block_list_applied, Some(4));
        assert_eq!(
            serde_json::to_value(&held).unwrap()["block_list_applied"],
            4
        );
        assert_ne!(held.signing_bytes(), none.signing_bytes());
    }

    #[test]
    fn permanent_report_errors() {
        assert!(is_permanent_report_error(&api(400)));
        assert!(is_permanent_report_error(&api(409)));
        assert!(is_permanent_report_error(&api(413)));
        assert!(is_permanent_report_error(&api(422)));
        assert!(!is_permanent_report_error(&api(503)));
        assert!(!is_permanent_report_error(&api(401)));
    }
}
