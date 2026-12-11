//! The liveness monitor (§3.7): heartbeats → missed-check-in alerts.
//!
//! **Instance downtime vs. device tamper.** A self-hosted instance goes down
//! (a power cut, a Pi reboot), and while it is down no device can reach it.
//! Two rules keep that from ever looking like device silence:
//!
//! 1. after the instance starts, nobody is judged until a full grace period
//!    of *its own* uptime has passed (devices need time to come back and
//!    flush their queues);
//! 2. silence is only counted from `max(last_seen_at, current_started_at)`,
//!    so any part of a gap that overlaps the instance's downtime (or any
//!    earlier run) never counts.
//!
//! "Started" means the start of the current stretch of *uninterrupted*
//! running ([`crate::workers::UptimeRun::observe`]): a host suspend, a
//! paused VM or a forward jump of the wall clock (a Pi without an RTC whose
//! clock NTP corrects after boot) is downtime just like a restart, although
//! the process never restarted. Silence before a device was endorsed never
//! counts either.
//!
//! The conservative consequence: a restart gives every device a fresh grace
//! period. A device that really is being tampered with is still caught one
//! grace period later, and the hash chain shows anything it failed to
//! upload; a false "Sam's laptop went silent" because the church Pi
//! rebooted would do real harm to trust.
//!
//! The decision is the pure function [`judge`]; [`run_once`] applies it to
//! every active device. A device's next heartbeat closes its episode
//! ([`check_in`]) and raises a normal-urgency "back online" alert.
//!
//! **Upload stalls.** A device can keep heartbeating while its event uploads
//! are blocked (a member filtering `/v1/events:batch` on their own machine,
//! §9 threat 1). Each signed heartbeat claims the device's chain position;
//! when that claim stays ahead of the verified head for longer than the
//! grace period ([`upload_stalled`]), the monitor raises one urgent,
//! tamper-class `upload_stalled` alert per stall. Once the instance holds
//! part of the device's chain, a heartbeat that leaves the position out or
//! names one below the head counts as behind as well: an honest device
//! always names its own head, so only a modified client sends those, and
//! they must not reset the stall clock
//! ([`crate::db::repo::devices::record_heartbeat`]).
//!
//! **Report cadence.** Every device seals a daily report at local midnight
//! (or when it next wakes) and uploads it at once. A device that keeps
//! checking in but sends no new report for a day plus the grace period
//! ([`reports_lapsed`]) raises one urgent `upload_stalled` alert
//! (`reports_lapsed` in its detail) per lapse: the reports carry the
//! low-rated flags, the context signals and the activity timeline, so
//! blocking only `/v1/reports` must not go unnoticed. A device that has just
//! come back online gets a grace period to upload what it sealed while it
//! was away.
//!
//! Stalls and lapses are judged only while the device is otherwise healthy,
//! so a device that went silent is reported once, as missed.
//!
//! **Retired devices.** A device whose chain ended in an accepted `goodbye`
//! (uninstall) or that its member removed is not judged: the goodbye or the
//! removal was already the urgent alert.

use crate::db::repo::alerts::{self, AlertSource, NewAlert};
use crate::db::repo::liveness::{self, DeviceLiveness};
use crate::error::AppError;
use crate::state::AppState;
use faro_proto::api::ServerAlertKind;
use faro_proto::{DeviceId, Urgency};

/// How often the monitor runs.
pub const MONITOR_INTERVAL_SECS: u64 = 60;

/// Inputs to one liveness decision. All times are server Unix ms.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LivenessInput {
    pub now_ms: i64,
    /// When the current instance run started.
    pub run_started_ms: i64,
    pub grace_ms: i64,
    /// Last heartbeat received, if ever.
    pub last_seen_ms: Option<i64>,
    /// When the device became active (silence before its first heartbeat
    /// counts from here).
    pub active_since_ms: i64,
    /// `silence_start_ms` of the open episode, if one is open.
    pub open_episode_start_ms: Option<i64>,
}

/// What to do about one device.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    /// The instance itself has not been up for a full grace period yet.
    NotJudged,
    /// Heard from recently enough.
    Healthy,
    /// Silent for longer than the grace period since `silence_start_ms`:
    /// open an episode and raise an urgent missed check-in.
    Missed { silence_start_ms: i64 },
    /// An episode is open and the device is still silent: nothing new.
    StillMissing,
    /// An episode is open but the device has checked in since: close it.
    Recovered,
}

/// The liveness decision. See the module docs for the rules.
pub fn judge(i: &LivenessInput) -> Verdict {
    if let Some(start) = i.open_episode_start_ms {
        return match i.last_seen_ms {
            Some(seen) if seen > start => Verdict::Recovered,
            _ => Verdict::StillMissing,
        };
    }
    if i.now_ms.saturating_sub(i.run_started_ms) < i.grace_ms {
        return Verdict::NotJudged;
    }
    // A heartbeat from before endorsement (pending devices may heartbeat)
    // is older than `active_since`: silence counts from activation.
    let silence_start = i
        .last_seen_ms
        .unwrap_or(i.active_since_ms)
        .max(i.active_since_ms)
        .max(i.run_started_ms);
    if i.now_ms.saturating_sub(silence_start) > i.grace_ms {
        Verdict::Missed {
            silence_start_ms: silence_start,
        }
    } else {
        Verdict::Healthy
    }
}

/// Inputs to one upload-stall decision. All times are server Unix ms.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StallInput {
    pub now_ms: i64,
    pub run_started_ms: i64,
    pub grace_ms: i64,
    /// Since when heartbeats have claimed a position ahead of the head.
    pub behind_since_ms: Option<i64>,
    /// The position last claimed.
    pub reported_last_seq: Option<i64>,
    /// The verified head.
    pub held_last_seq: Option<i64>,
}

/// Whether the device's uploads have stalled: its claims have not matched
/// the verified head (ahead of it, or missing or below it once the instance
/// holds part of the chain) for longer than the grace period, counting only
/// time the instance was up for (as for silence). `behind_since_ms` is kept
/// by the database ([`crate::db::repo::devices::record_heartbeat`]); a claim
/// naming the held head is caught up whatever it says. Returns when the
/// stall began, which identifies it.
pub fn upload_stalled(i: &StallInput) -> Option<i64> {
    let since = i.behind_since_ms?;
    if i.reported_last_seq == i.held_last_seq {
        return None;
    }
    if i.now_ms.saturating_sub(i.run_started_ms) < i.grace_ms {
        return None;
    }
    let counted = since.max(i.run_started_ms);
    (i.now_ms.saturating_sub(counted) > i.grace_ms).then_some(since)
}

/// A device's report period: it seals one report a day.
pub const REPORT_PERIOD_MS: i64 = 24 * 3600 * 1000;

/// Inputs to one report-cadence decision. All times are server Unix ms.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReportInput {
    pub now_ms: i64,
    pub run_started_ms: i64,
    pub grace_ms: i64,
    /// When the device became active.
    pub active_since_ms: i64,
    /// When the instance last stored a report from it, if ever.
    pub last_report_ms: Option<i64>,
    /// When its latest missed-check-in episode closed, if one did.
    pub back_online_ms: Option<i64>,
}

/// Whether a device that is checking in has stopped sending reports: none
/// for longer than a report period plus the grace period since its last
/// one (or since it became active), counting only time the instance was up
/// for. A device that came back online since then first gets a grace period
/// to upload what it sealed while it was away. Returns when the lapse
/// began (the last report, or activation), which identifies it.
pub fn reports_lapsed(i: &ReportInput) -> Option<i64> {
    if i.now_ms.saturating_sub(i.run_started_ms) < i.grace_ms {
        return None;
    }
    let since = i
        .last_report_ms
        .unwrap_or(i.active_since_ms)
        .max(i.active_since_ms);
    let counted = since.max(i.run_started_ms);
    if i.now_ms.saturating_sub(counted) <= REPORT_PERIOD_MS.saturating_add(i.grace_ms) {
        return None;
    }
    if i.back_online_ms
        .is_some_and(|back| back > counted && i.now_ms.saturating_sub(back) <= i.grace_ms)
    {
        return None;
    }
    Some(since)
}

/// The machine-readable detail of a missed check-in: the last known state
/// (so allies see "asleep" or "shut down" rather than only "silent") and
/// when the counted silence began. Never content.
pub fn missed_detail(last_state: Option<&str>, silence_start_ms: i64) -> String {
    // Only known state names are echoed; anything else is "unknown".
    const KNOWN: [&str; 6] = [
        "active",
        "idle",
        "locked",
        "paused",
        "sleeping",
        "shutting_down",
    ];
    let state = last_state
        .filter(|s| KNOWN.contains(s))
        .unwrap_or("unknown");
    format!("last_state={state};since_ms={silence_start_ms}")
}

/// Outcome counts of one monitor pass (for logs and tests).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PassSummary {
    pub judged: usize,
    pub missed: usize,
    pub recovered: usize,
    pub stalled: usize,
    /// Devices that check in but stopped sending reports.
    pub reports_lapsed: usize,
}

/// One monitor pass as the worker runs it: first notes the time with
/// `run` (so a suspend or clock jump since the last observation counts as
/// downtime), then judges from the start of the current stretch.
pub async fn pass(
    state: &AppState,
    run: &crate::workers::UptimeRun,
) -> Result<PassSummary, AppError> {
    let started = run.observe(state.now_ms());
    run_once(state, started).await
}

/// Times recorded before a backward step of the wall clock lie in the
/// future (#237). One less than [`crate::workers::BACKWARD_STEP_MS`] ahead
/// is judged as "now" (the step was too small to restart the stretch, so
/// this delays judging by less than a minute). One further ahead can only
/// come from a larger step, which restarted the stretch of running when it
/// was seen ([`crate::workers::UptimeRun::observe`]): it is judged as that
/// moment, so silence, stalls and lapses count from the step instead of
/// waiting for the clock to catch up.
fn clamp_to(now: i64, run_started: i64, d: &mut DeviceLiveness) {
    let fix = |t: i64| {
        if t <= now {
            t
        } else if t - now <= crate::workers::BACKWARD_STEP_MS {
            now
        } else {
            run_started.min(now)
        }
    };
    for t in [
        &mut d.last_seen_at_ms,
        &mut d.upload_behind_since_ms,
        &mut d.last_report_at_ms,
        &mut d.back_online_at_ms,
    ]
    .into_iter()
    .flatten()
    {
        *t = fix(*t);
    }
    d.active_since_ms = fix(d.active_since_ms);
    if let Some(e) = &mut d.open_episode {
        e.1 = fix(e.1);
    }
}

/// One monitor pass over every active device. A device that can't be
/// judged (a database error about it) is logged and skipped, the others are
/// judged, and the pass then fails (#237).
pub async fn run_once(state: &AppState, run_started_ms: i64) -> Result<PassSummary, AppError> {
    let now = state.now_ms();
    let grace_ms = i64::try_from(state.settings().liveness.grace_secs)
        .unwrap_or(i64::MAX / 1000)
        .saturating_mul(1000);
    let run_started_ms = run_started_ms.min(now);
    let mut summary = PassSummary::default();
    let mut failed = 0usize;
    for mut d in liveness::active_devices(state.db().pool()).await? {
        clamp_to(now, run_started_ms, &mut d);
        if let Err(e) = judge_device(state, &d, now, run_started_ms, grace_ms, &mut summary).await {
            failed += 1;
            tracing::error!(device = %d.device_id, error = %e, "cannot judge a device; will retry");
        }
    }
    if failed > 0 {
        return Err(AppError::internal(format!(
            "{failed} device(s) could not be judged"
        )));
    }
    Ok(summary)
}

async fn judge_device(
    state: &AppState,
    d: &DeviceLiveness,
    now: i64,
    run_started_ms: i64,
    grace_ms: i64,
    summary: &mut PassSummary,
) -> Result<(), AppError> {
    let input = LivenessInput {
        now_ms: now,
        run_started_ms,
        grace_ms,
        last_seen_ms: d.last_seen_at_ms,
        active_since_ms: d.active_since_ms,
        open_episode_start_ms: d.open_episode.as_ref().map(|e| e.1),
    };
    match judge(&input) {
        // Keep going: devices with open episodes can still recover.
        Verdict::NotJudged => {}
        Verdict::Healthy => {
            summary.judged += 1;
            let stall = StallInput {
                now_ms: now,
                run_started_ms,
                grace_ms,
                behind_since_ms: d.upload_behind_since_ms,
                reported_last_seq: d.reported_last_seq,
                held_last_seq: d.last_seq,
            };
            if let Some(since) = upload_stalled(&stall) {
                if raise_stalled(state, d, since, now).await? {
                    summary.stalled += 1;
                }
            }
            let reports = ReportInput {
                now_ms: now,
                run_started_ms,
                grace_ms,
                active_since_ms: d.active_since_ms,
                last_report_ms: d.last_report_at_ms,
                back_online_ms: d.back_online_at_ms,
            };
            if let Some(since) = reports_lapsed(&reports) {
                if raise_reports_lapsed(state, d, since, now).await? {
                    summary.reports_lapsed += 1;
                }
            }
        }
        Verdict::StillMissing => summary.judged += 1,
        Verdict::Missed { silence_start_ms } => {
            summary.judged += 1;
            if raise_missed(state, d, silence_start_ms, now).await? {
                summary.missed += 1;
            }
        }
        Verdict::Recovered => {
            summary.judged += 1;
            if check_in(state, &d.device_id).await? {
                summary.recovered += 1;
            }
        }
    }
    Ok(())
}

async fn raise_missed(
    state: &AppState,
    d: &DeviceLiveness,
    silence_start_ms: i64,
    now: i64,
) -> Result<bool, AppError> {
    let mut tx = state.db().begin_write().await?;
    if !liveness::open_episode(&mut *tx, &d.device_id, &d.member_id, silence_start_ms, now).await? {
        return Ok(false);
    }
    let kind = ServerAlertKind::MissedCheckin;
    alerts::insert(
        &mut *tx,
        &NewAlert {
            member_id: &d.member_id,
            device_id: Some(&d.device_id),
            source: AlertSource::Server,
            kind: kind.as_str(),
            urgency: Urgency::Urgent,
            event_seq: None,
            detail: Some(missed_detail(d.last_state.as_deref(), silence_start_ms)),
            dedupe_key: Some(format!("missed:{}:{silence_start_ms}", d.device_id)),
            now_ms: now,
        },
    )
    .await?;
    tx.commit().await?;
    state.live().feed(&d.member_id);
    tracing::warn!(device = %d.device_id, "device missed its check-in");
    Ok(true)
}

/// Raise the one alert for an upload stall that began at `since_ms`
/// (deduplicated on it). False if it was already raised.
async fn raise_stalled(
    state: &AppState,
    d: &DeviceLiveness,
    since_ms: i64,
    now: i64,
) -> Result<bool, AppError> {
    let kind = ServerAlertKind::UploadStalled;
    let held = d
        .last_seq
        .map_or_else(|| "none".to_owned(), |s| s.to_string());
    let created = alerts::insert(
        state.db().pool(),
        &NewAlert {
            member_id: &d.member_id,
            device_id: Some(&d.device_id),
            source: AlertSource::Server,
            kind: kind.as_str(),
            urgency: Urgency::Urgent,
            event_seq: d.reported_last_seq,
            detail: Some(format!(
                "upload_stalled;reported_seq={};held_seq={held};since_ms={since_ms}",
                d.reported_last_seq
                    .map_or_else(|| "none".to_owned(), |s| s.to_string())
            )),
            dedupe_key: Some(format!("stall:{}:{since_ms}", d.device_id)),
            now_ms: now,
        },
    )
    .await?;
    if created {
        tracing::warn!(device = %d.device_id, "device is not uploading the events it reports");
    }
    Ok(created)
}

/// Raise the one alert for a report lapse that began at `since_ms`
/// (deduplicated on it): `upload_stalled` with `reports_lapsed` in the
/// detail, so it is tamper-class like any other stall. False if it was
/// already raised.
async fn raise_reports_lapsed(
    state: &AppState,
    d: &DeviceLiveness,
    since_ms: i64,
    now: i64,
) -> Result<bool, AppError> {
    let kind = ServerAlertKind::UploadStalled;
    let last = d
        .last_report_at_ms
        .map_or_else(|| "none".to_owned(), |t| t.to_string());
    let created = alerts::insert(
        state.db().pool(),
        &NewAlert {
            member_id: &d.member_id,
            device_id: Some(&d.device_id),
            source: AlertSource::Server,
            kind: kind.as_str(),
            urgency: Urgency::Urgent,
            event_seq: None,
            detail: Some(format!(
                "reports_lapsed;last_report_ms={last};since_ms={since_ms}"
            )),
            dedupe_key: Some(format!("reports:{}:{since_ms}", d.device_id)),
            now_ms: now,
        },
    )
    .await?;
    if created {
        tracing::warn!(device = %d.device_id, "device checks in but sends no reports");
    }
    Ok(created)
}

/// A device checked in: close its open missed-check-in episode, if any, and
/// tell the same people with a normal-urgency "back online" alert. Returns
/// whether an episode was closed. Cheap when there is none (one indexed
/// lookup), so the heartbeat handler calls it on every heartbeat.
pub async fn check_in(state: &AppState, device: &DeviceId) -> Result<bool, AppError> {
    // The common case (nothing open) must not take the SQLite write lock.
    if !liveness::has_open_episode(state.db().pool(), device).await? {
        return Ok(false);
    }
    let now = state.now_ms();
    let mut tx = state.db().begin_write().await?;
    let Some(ep) = liveness::close_open_episode(&mut tx, device, now).await? else {
        return Ok(false);
    };
    let kind = ServerAlertKind::MissedCheckin;
    alerts::insert(
        &mut *tx,
        &NewAlert {
            member_id: &ep.member_id,
            device_id: Some(device),
            source: AlertSource::Server,
            kind: kind.as_str(),
            urgency: Urgency::Normal,
            event_seq: None,
            detail: Some(format!(
                "back_online;silent_ms={}",
                now.saturating_sub(ep.silence_start_ms)
            )),
            dedupe_key: Some(format!("back:{}", ep.id)),
            now_ms: now,
        },
    )
    .await?;
    tx.commit().await?;
    state.live().feed(&ep.member_id);
    tracing::info!(device = %device, "device back online");
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    const H: i64 = 3600 * 1000;

    fn input(now: i64, started: i64, last_seen: Option<i64>) -> LivenessInput {
        LivenessInput {
            now_ms: now,
            run_started_ms: started,
            grace_ms: 3 * H,
            last_seen_ms: last_seen,
            active_since_ms: 0,
            open_episode_start_ms: None,
        }
    }

    #[test]
    fn silent_past_grace_is_missed() {
        let v = judge(&input(10 * H, 0, Some(H)));
        assert_eq!(
            v,
            Verdict::Missed {
                silence_start_ms: H
            }
        );
        assert_eq!(
            judge(&input(4 * H, 0, Some(H))),
            Verdict::Healthy,
            "exactly grace"
        );
        assert!(judge(&input(4 * H + 1, 0, Some(H))).is_missed());
    }

    #[test]
    fn restart_waits_a_full_grace_period() {
        // Device last seen long ago, instance restarted one hour ago.
        assert_eq!(judge(&input(101 * H, 100 * H, Some(H))), Verdict::NotJudged);
        // After a full grace of uptime the silence counts from the restart.
        assert_eq!(
            judge(&input(103 * H + 1, 100 * H, Some(H))),
            Verdict::Missed {
                silence_start_ms: 100 * H
            }
        );
    }

    #[test]
    fn never_seen_device_counts_from_activation() {
        let mut i = input(10 * H, 0, None);
        i.active_since_ms = 8 * H;
        assert_eq!(judge(&i), Verdict::Healthy);
        i.active_since_ms = 6 * H;
        assert_eq!(
            judge(&i),
            Verdict::Missed {
                silence_start_ms: 6 * H
            }
        );
    }

    #[test]
    fn open_episode_recovers_only_after_check_in() {
        let mut i = input(10 * H, 0, Some(H));
        i.open_episode_start_ms = Some(H);
        assert_eq!(judge(&i), Verdict::StillMissing);
        i.last_seen_ms = Some(9 * H);
        assert_eq!(judge(&i), Verdict::Recovered);
        // Recovery is noticed even during a post-restart grace period.
        i.run_started_ms = 9 * H + 1;
        assert_eq!(judge(&i), Verdict::Recovered);
    }

    #[test]
    fn silence_before_endorsement_never_counts() {
        // Last heard while pending, five hours before it was endorsed.
        let mut i = input(10 * H + 60_000, 0, Some(5 * H));
        i.active_since_ms = 10 * H;
        assert_eq!(judge(&i), Verdict::Healthy);
        i.now_ms = 13 * H + 1;
        assert_eq!(
            judge(&i),
            Verdict::Missed {
                silence_start_ms: 10 * H
            }
        );
    }

    fn stall(now: i64, since: Option<i64>, reported: Option<i64>, held: Option<i64>) -> StallInput {
        StallInput {
            now_ms: now,
            run_started_ms: 0,
            grace_ms: 3 * H,
            behind_since_ms: since,
            reported_last_seq: reported,
            held_last_seq: held,
        }
    }

    #[test]
    fn upload_stall_needs_a_full_grace_of_being_behind() {
        assert_eq!(
            upload_stalled(&stall(10 * H, Some(H), Some(9), Some(3))),
            Some(H)
        );
        assert_eq!(
            upload_stalled(&stall(10 * H, Some(H), Some(9), None)),
            Some(H)
        );
        // Exactly grace, caught up, or never behind: nothing.
        assert_eq!(
            upload_stalled(&stall(4 * H, Some(H), Some(9), Some(3))),
            None
        );
        assert_eq!(
            upload_stalled(&stall(10 * H, Some(H), Some(9), Some(9))),
            None
        );
        assert_eq!(upload_stalled(&stall(10 * H, None, Some(9), Some(3))), None);
        assert_eq!(upload_stalled(&stall(10 * H, Some(H), None, None)), None);
        // The instance's own downtime does not count.
        let mut i = stall(10 * H, Some(H), Some(9), Some(3));
        i.run_started_ms = 8 * H;
        assert_eq!(upload_stalled(&i), None);
        i.now_ms = 11 * H + 1;
        assert_eq!(upload_stalled(&i), Some(H), "identified by when it began");
    }

    #[test]
    fn a_missing_or_regressing_claim_is_behind_once_the_chain_is_held() {
        // #235: leaving `last_seq` out, or naming a position below the
        // head, must not count as caught up.
        assert_eq!(
            upload_stalled(&stall(10 * H, Some(H), None, Some(3))),
            Some(H)
        );
        assert_eq!(
            upload_stalled(&stall(10 * H, Some(H), Some(2), Some(3))),
            Some(H)
        );
        assert_eq!(
            upload_stalled(&stall(4 * H, Some(H), None, Some(3))),
            None,
            "still within the grace period"
        );
    }

    fn reports(now: i64, last: Option<i64>, back: Option<i64>) -> ReportInput {
        ReportInput {
            now_ms: now,
            run_started_ms: 0,
            grace_ms: 3 * H,
            active_since_ms: 0,
            last_report_ms: last,
            back_online_ms: back,
        }
    }

    #[test]
    fn reports_lapse_after_a_day_and_the_grace_period() {
        let day = REPORT_PERIOD_MS;
        assert_eq!(
            reports_lapsed(&reports(H + day + 3 * H, Some(H), None)),
            None
        );
        assert_eq!(
            reports_lapsed(&reports(H + day + 3 * H + 1, Some(H), None)),
            Some(H)
        );
        // Never reported: counted from activation.
        assert_eq!(
            reports_lapsed(&reports(day + 3 * H + 1, None, None)),
            Some(0)
        );
        let mut i = reports(day + 3 * H + 1, None, None);
        i.active_since_ms = 2 * H;
        assert_eq!(reports_lapsed(&i), None);
    }

    #[test]
    fn a_device_back_online_gets_time_to_upload() {
        let day = REPORT_PERIOD_MS;
        // Off for three days, back an hour ago: not yet.
        let now = 4 * day;
        assert_eq!(reports_lapsed(&reports(now, Some(0), Some(now - H))), None);
        // Back for longer than the grace period with nothing sent: lapsed.
        assert_eq!(
            reports_lapsed(&reports(now, Some(0), Some(now - 3 * H - 1))),
            Some(0)
        );
        // A return before the last report doesn't matter.
        assert_eq!(
            reports_lapsed(&reports(3 * day, Some(2 * day), Some(day))),
            None
        );
        assert_eq!(
            reports_lapsed(&reports(3 * day + 3 * H + 1, Some(2 * day), Some(day))),
            Some(2 * day)
        );
    }

    #[test]
    fn instance_downtime_never_makes_reports_late() {
        let day = REPORT_PERIOD_MS;
        let mut i = reports(10 * day, Some(0), None);
        i.run_started_ms = 10 * day - H;
        assert_eq!(reports_lapsed(&i), None, "within the restart grace");
        i.now_ms = 11 * day;
        assert_eq!(reports_lapsed(&i), None, "a day since the restart");
        i.now_ms = 11 * day + 2 * H + 1;
        assert_eq!(reports_lapsed(&i), Some(0));
    }

    #[test]
    fn detail_names_state_and_never_echoes_unknown_text() {
        assert_eq!(
            missed_detail(Some("sleeping"), 5),
            "last_state=sleeping;since_ms=5"
        );
        assert_eq!(
            missed_detail(Some("evil;inject"), 5),
            "last_state=unknown;since_ms=5"
        );
        assert_eq!(missed_detail(None, 0), "last_state=unknown;since_ms=0");
    }

    impl Verdict {
        fn is_missed(self) -> bool {
            matches!(self, Verdict::Missed { .. })
        }
    }

    proptest! {
        /// The core §3.7 property: silence that lies within the instance's
        /// downtime plus one grace period never raises an alert.
        #[test]
        fn downtime_plus_grace_never_alerts(
            last_seen in 0i64..1_000 * H,
            downtime in 0i64..200 * H,
            grace in (10 * 60 * 1000i64)..(48 * H),
            into_run_frac in 0.0f64..=1.0,
            active_since in 0i64..1_000 * H,
        ) {
            // The instance went down right after the device's last
            // heartbeat, stayed down for `downtime`, and has now been back
            // for at most one grace period.
            let started = last_seen + downtime;
            let now = started + (grace as f64 * into_run_frac) as i64;
            let i = LivenessInput {
                now_ms: now,
                run_started_ms: started,
                grace_ms: grace,
                last_seen_ms: Some(last_seen),
                active_since_ms: active_since.min(last_seen),
                open_episode_start_ms: None,
            };
            prop_assert!(!judge(&i).is_missed(), "{i:?} -> {:?}", judge(&i));
        }

        /// The decision matches the specification formula exactly.
        #[test]
        fn matches_specification(
            now in 0i64..2_000 * H,
            started in 0i64..2_000 * H,
            last_seen in proptest::option::of(0i64..2_000 * H),
            active_since in 0i64..2_000 * H,
            grace in (10 * 60 * 1000i64)..(48 * H),
        ) {
            prop_assume!(started <= now);
            let i = LivenessInput {
                now_ms: now,
                run_started_ms: started,
                grace_ms: grace,
                last_seen_ms: last_seen,
                active_since_ms: active_since,
                open_episode_start_ms: None,
            };
            let silence_start = last_seen.unwrap_or(active_since).max(active_since).max(started);
            let expect_missed = now - started >= grace && now - silence_start > grace;
            prop_assert_eq!(judge(&i).is_missed(), expect_missed);
            if let Verdict::Missed { silence_start_ms } = judge(&i) {
                // Counted silence never starts before this run did.
                prop_assert!(silence_start_ms >= started);
                prop_assert_eq!(silence_start_ms, silence_start);
            }
        }

        /// Hearing from a device can only make things better.
        #[test]
        fn later_heartbeat_never_worsens(
            now in 0i64..2_000 * H,
            started in 0i64..1_000 * H,
            seen in 0i64..2_000 * H,
            later in 0i64..100 * H,
        ) {
            prop_assume!(started <= now && seen + later <= now);
            let a = judge(&input(now, started, Some(seen)));
            let b = judge(&input(now, started, Some(seen + later)));
            prop_assert!(!(b.is_missed() && !a.is_missed()));
        }
    }
}
