//! The notifier (§4.1 item 5, §5.4): tells people *that* something happened,
//! never *what*.
//!
//! Three steps, each a function the worker loop calls (and tests call
//! directly with a [`crate::clock::ManualClock`]):
//!
//! 1. [`dispatch`]: fan every new alert (and report) out to its recipients
//!    (the member, the member's **active** allies, and an alert's extra
//!    recipient: the ally who was just removed; minus an alert's skip
//!    recipient: the ally who was just added and is told by a notice).
//!    What applies to a recipient about that member is their exception for
//!    the member if they made one, else their default
//!    ([`notif::choices_for`]): per urgency an email mode (`immediate`,
//!    `digest` or `off`) and a push switch. Built in: urgent → immediate
//!    and push, normal → digest, none → never, no push for either.
//!    Tamper-class alerts cannot be `off` and fall back to `digest`
//!    ([`policy::delivery`]), whatever push does. Quiet hours (one set per
//!    person, [`notif::get_quiet`]) push the due time out, a
//!    tamper-class notification's by at most
//!    [`policy::MAX_TAMPER_QUIET_HOLD_MS`] in all. A tamper-class alert also
//!    goes to an ally whose link ended after it was raised, and one queued
//!    for an ally is still sent when their link ends before delivery
//!    ([`link_ended`]): removing an ally can't keep a tamper alert from
//!    them (§5.4, invariant 4). Its email says they can no longer view it.
//! 2. [`send_immediate`]: email each due immediate notification.
//! 3. [`send_digests`]: bundle each recipient's due digest items into a
//!    single email once their oldest pending item is an hour old. Checked
//!    every minute, so the hourly cadence survives restarts (a fixed hourly
//!    timer would never fire on an instance restarted more often than that).
//!//! 4. [`send_pushes`]: wake the phones of people who want a push for an
//!    alert whose email is in the digest or off.
//!
//! **Push** ([`crate::push`]) is a choice of its own. A notification owes a
//! push (`push_due_at`) when the recipient's switch for that urgency is on
//! and the instance has a relay. With an immediate email the push goes out
//! with it, so the email's merging and interval limit it, as they always
//! have. Otherwise [`send_pushes`] sends it after quiet hours, at most one
//! wake per person per [`policy::PUSH_MIN_INTERVAL_MS`]. A push never
//! replaces an email, never delays one and never fails one. Notices that
//! are not alerts (reach outs and other group notices, admin log entries)
//! owe a push exactly when they are emailed right away, as before.
//!

//! **Merged urgent alerts.** The first urgent alert about a member is sent at
//! once. Further urgent, non-tamper alerts within [`URGENT_MERGE_WINDOW_MS`] of
//! that email wait and go out together when the window ends (a block list
//! change reaches every device, and each announces it). The merged email
//! names each device and counts the alerts, and adds nothing else.
//! Tamper-class alerts are never held.
//!
//! **Content-free text.** Messages name only the member, the device and an
//! urgency word, e.g. *"Urgent: new alert for Sam on Laptop-X. Open Faro to
//! view."* Nothing derived from an event body exists on the server to leak,
//! and nothing from headers beyond urgency is used either (not even the
//! event kind), so a mailbox compromise reveals no more than "something
//! happened".
//!
//! **Account status is the exception.** When an admin disables or
//! re-enables an account (`account_disabled` / `account_enabled` on that
//! person, `ally_disabled` / `ally_enabled` on each member they are an ally
//! for), the email says so in words: it reports a decision made on the
//! server about an account, nothing a device recorded, and the people
//! affected must understand it from the email alone (the disabled person
//! cannot sign in to read the feed). The disabled person is the one
//! recipient told although their account is disabled. Deletion notices
//! (`account_deleted` on the person, `ally_deleted` on each member they are
//! an ally for, and `account_deletion_cancelled` on both) are worded the
//! same way, with the dates taken from the alert's detail (§12). When an
//! admin asked for the deletion (`requested_by=admin`), they say the
//! account is "being deleted by the instance administrator", and a
//! disabled person is told too: it is their data.
//!
//! **Admin log entries** are told the same way, in words: role changes to
//! the person and every other admin ([`crate::roles`]), deletions an admin
//! asked for and their cancellation to every admin, and disabling or
//! re-enabling an account to every admin but the one who did it. They are
//! not alerts: no member's feed shows them and no ally hears of them.
//! [`crate::roles::tell`] writes their notification rows itself, always
//! immediate, so there is nothing to fan out.
//!
//! **Delivery.** A failure about one recipient (an unknown mailbox, a full
//! one) is charged to that notification: retried with exponential backoff
//! ([`policy::backoff_ms`]) up to [`policy::MAX_ATTEMPTS`], then marked
//! `failed`; a permanent recipient rejection fails at once. When one email
//! carries several notifications (a digest, a combined email), each is
//! charged its own attempt and judged on its own count, so an item that
//! just joined a bundle that kept failing isn't given up with it. A failure about
//! the instance's own mail setup (no connection, TLS, 535 bad credentials,
//! relaying denied: [`crate::mailer::MailError::is_instance_wide`]) is not
//! about any one message, so the pass stops and every row it would have
//! sent is postponed by [`policy::OUTAGE_RETRY_MS`] **without** being
//! charged an attempt. An SMTP outage therefore never makes alerts raised
//! during it (tamper-class ones included) fail for good; they go out once
//! the admin fixes the configuration. Only a short error code is stored;
//! admins see counts only.
//!
//! **One bad row never stops the rest.** An alert or report that can't be
//! fanned out is logged and left for the next pass while the others go
//! ahead, and a due notification that can't be read (an admin log action
//! this binary doesn't know, after a downgrade) is postponed by
//! [`UNREADABLE_RETRY_MS`] without an attempt being charged. Either way the
//! pass then reports an error, which the worker's status shows
//! ([`crate::workers`]).
//!
//! **Single sender.** Sends are not claimed with row locks, so exactly one
//! process may run the notifier: `serve` takes a lock on the data
//! directory ([`crate::server`]) and a second one refuses to start.

pub mod policy;

use crate::db::repo::admin_log::{Action, Via};
use crate::db::repo::notifications::{
    self as notif, AdminLogNotice, DueNotification, NewNotification, Target,
};
use crate::db::repo::{alerts, allies, reports, users};
use crate::error::AppError;
use crate::mailer::Email;
use crate::state::AppState;
use faro_proto::api::ServerAlertKind;
use faro_proto::{Urgency, UserId};
use policy::Mode;
use std::collections::{BTreeMap, HashMap};

/// Alerts / reports fanned out per pass.
const DISPATCH_BATCH: i64 = 200;
/// Immediate notifications sent per pass.
const SEND_BATCH: i64 = 100;
/// Digest items considered per pass (all recipients together).
const DIGEST_BATCH: i64 = 5000;

/// After an urgent alert about a member is emailed, further urgent alerts
/// about that member (for the same recipient) wait up to this long and then go
/// out as one email naming each device (docs/BLOCKING.md §12, "One email for
/// several devices"). A block list change reaches every device and each
/// announces it, so the alerts arrive within a few minutes of one another.
/// The first alert is never held.
///
/// Tamper-class alerts ([`policy::is_tamper_class`]) are never held or merged,
/// and one does not start a window: they go out as soon as they are due, as
/// before. Like all combining, merging is off when
/// `device_limits.email_interval_secs` is 0.
pub const URGENT_MERGE_WINDOW_MS: i64 = 2 * 60 * 1000;

/// A due notification this binary can't read is tried again this much
/// later (see the module docs).
pub const UNREADABLE_RETRY_MS: i64 = 3600 * 1000;

/// How often the dispatcher and immediate sender run.
pub const NOTIFY_INTERVAL_SECS: u64 = 10;
/// A recipient's digest goes out once their oldest pending item is this old.
pub const DIGEST_INTERVAL_SECS: u64 = 3600;
/// How often the digest worker checks.
pub const DIGEST_CHECK_SECS: u64 = 60;

/// Fan out undispatched alerts and reports. Returns notifications created.
/// One that fails is logged and left for the next pass; the others go
/// ahead, and the pass then fails (module docs).
pub async fn dispatch(state: &AppState) -> Result<usize, AppError> {
    let mut created = 0;
    let mut failed = 0usize;
    for a in alerts::undispatched(state.db().pool(), DISPATCH_BATCH).await? {
        let tamper = policy::is_tamper_class(&a.source, &a.kind, a.urgency);
        match fan_out(
            state,
            &Target::Alert(a.id.clone()),
            &a.member_id,
            a.urgency,
            tamper.then_some(a.created_at_ms),
            Routing {
                extra: a.extra_recipient.as_ref(),
                skip: a.skip_recipient.as_ref(),
                extra_only: a.extra_only,
            },
        )
        .await
        {
            Ok(n) => created += n,
            Err(e) => {
                failed += 1;
                tracing::error!(alert = %a.id, error = %e, "cannot fan out an alert; will retry");
            }
        }
    }
    // Reports are routine: they notify at urgency `none`, i.e. not at all
    // unless a recipient opts in (to a digest line, typically).
    for r in reports::undispatched(state.db().pool(), DISPATCH_BATCH).await? {
        match fan_out(
            state,
            &Target::Report(r.id.clone()),
            &r.member_id,
            Urgency::None,
            None,
            Routing::default(),
        )
        .await
        {
            Ok(n) => created += n,
            Err(e) => {
                failed += 1;
                tracing::error!(report = %r.id, error = %e, "cannot fan out a report; will retry");
            }
        }
    }
    if failed > 0 {
        return Err(AppError::internal(format!(
            "{failed} alert(s) or report(s) could not be fanned out"
        )));
    }
    Ok(created)
}

/// Due notifications of one mode. Rows that can't be read are postponed
/// (module docs) and counted in the second value.
async fn due_rows(
    state: &AppState,
    mode: Mode,
    now: i64,
    limit: i64,
) -> Result<(Vec<DueNotification>, usize), AppError> {
    let batch = notif::due(state.db().pool(), mode, now, limit).await?;
    for id in &batch.unreadable {
        tracing::error!(notification = %id, "cannot read a due notification; postponed");
        notif::postpone(
            state.db().pool(),
            id,
            "unreadable",
            now.saturating_add(UNREADABLE_RETRY_MS),
        )
        .await?;
    }
    Ok((batch.rows, batch.unreadable.len()))
}

/// The error a send pass reports after finishing, if it skipped rows.
fn unreadable_error(n: usize) -> Result<(), AppError> {
    if n == 0 {
        Ok(())
    } else {
        Err(AppError::internal(format!(
            "{n} due notification(s) could not be read"
        )))
    }
}

/// Who an alert goes to beyond, or instead of, the member and their allies
/// (`alerts::insert_routed`, `alerts::insert_for_recipient_only`).
#[derive(Debug, Clone, Copy, Default)]
struct Routing<'a> {
    /// Told as well: the ally who was just removed.
    extra: Option<&'a UserId>,
    /// An ally who is not told through this alert.
    skip: Option<&'a UserId>,
    /// Nobody but `extra` is told.
    extra_only: bool,
}

/// Fan one alert or report out. `tamper_raised_at` is when a tamper-class
/// alert was raised (`None` for anything else): it also goes to the allies
/// whose link ended since.
async fn fan_out(
    state: &AppState,
    target: &Target,
    member: &UserId,
    urgency: Urgency,
    tamper_raised_at: Option<i64>,
    routing: Routing<'_>,
) -> Result<usize, AppError> {
    let Routing {
        extra,
        skip,
        extra_only,
    } = routing;
    let now = state.now_ms();
    let tamper = tamper_raised_at.is_some();
    let mut tx = state.db().begin_write().await?;
    let mut recipients = Vec::new();
    // An alert that only tells its extra recipient
    // (`alerts::insert_for_recipient_only`) goes to nobody else: the member
    // and their allies have one alert of their own for the same thing.
    if !extra_only {
        // The member is always told; `skip` only ever removes an ally.
        recipients.push(member.clone());
        let allies = match tamper_raised_at {
            Some(at) => allies::ally_ids_at(&mut *tx, member, at).await?,
            None => allies::active_ally_ids(&mut *tx, member).await?,
        };
        for a in allies {
            if Some(&a) != skip && !recipients.contains(&a) {
                recipients.push(a);
            }
        }
    }
    if let Some(x) = extra {
        if !recipients.contains(x) {
            recipients.push(x.clone());
        }
    }
    let mut created = 0;
    let can_push = state.push_sender().is_some();
    for r in &recipients {
        let choices = notif::choices_for(&mut *tx, r, member).await?;
        let quiet = notif::get_quiet(&mut *tx, r).await?;
        // Telling a removed ally about their removal cannot be switched off
        // either: that notice is the whole point (§3.7).
        let floor = tamper || extra == Some(r);
        let d = policy::delivery(choices.get(urgency), urgency, floor);
        let quiet = policy::quiet_until(now, quiet.as_ref());
        let due = policy::hold_until(now, now, quiet, floor).unwrap_or(now);
        // An instance without a relay owes nobody a push.
        let push_due_at_ms = (d.push && can_push).then_some(due);
        if notif::insert(
            &mut *tx,
            &NewNotification {
                target,
                recipient: r,
                urgency,
                mode: (d.email != Mode::Off).then_some(d.email),
                due_at_ms: due,
                now_ms: now,
                push_due_at_ms,
            },
        )
        .await?
        {
            created += 1;
        }
    }
    match target {
        Target::Alert(id) => alerts::mark_dispatched(&mut *tx, id, now).await?,
        Target::Report(id) => reports::mark_dispatched(&mut *tx, id, now).await?,
        // Written with their recipients by `crate::roles` and
        // `crate::groups`; never fanned out.
        Target::AdminLog(_) | Target::GroupNotice(_) => {}
    }
    tx.commit().await?;
    Ok(created)
}

/// Whether a notification is tamper-class for its recipient: a tamper-class
/// alert, or the notice telling a removed ally about their removal. These
/// can't be switched off, and quiet hours hold them for a bounded time.
fn tamper_floor(n: &DueNotification) -> bool {
    n.to_extra_recipient
        || n.alert
            .as_ref()
            .is_some_and(|(source, kind)| policy::is_tamper_class(source, kind, n.urgency))
}

/// A tamper-class alert raised while the recipient was an ally, whose link
/// has ended since: it is still delivered (#236), worded for someone who
/// can no longer open the feed.
fn to_former_ally(n: &DueNotification) -> bool {
    !n.entitled && n.raised_while_ally && n.admin_log.is_none() && tamper_floor(n)
}

/// Whether a due row must be dropped rather than sent. A disabled account
/// hears nothing, except that it was disabled, and that an admin is
/// deleting it (or cancelled that): it is their data. Someone no longer
/// entitled to hear about the member (an ally removed after the row was
/// queued) hears nothing more, except tamper-class alerts raised while
/// they were an ally.
fn undeliverable(n: &DueNotification) -> bool {
    let told_while_disabled = n.recipient_id == n.member_id
        && matches!(
            account_status(n),
            Some(
                ServerAlertKind::AccountDisabled
                    | ServerAlertKind::AccountDeleted
                    | ServerAlertKind::AccountDeletionCancelled
            )
        );
    (n.recipient_disabled && !told_while_disabled) || (!n.entitled && !to_former_ally(n))
}

/// When an ally's link with `member` ends, inside its transaction: drop the
/// ally's queued notifications about the member, except tamper-class
/// alerts (raised while they were an ally, so they are owed them) and the
/// notice about the removal itself.
pub async fn link_ended(
    conn: &mut sqlx::AnyConnection,
    ally: &UserId,
    member: &UserId,
) -> Result<u64, AppError> {
    let mut dropped = 0;
    for p in notif::pending_about_member(&mut *conn, ally, member).await? {
        let tamper = p
            .alert
            .as_ref()
            .is_some_and(|(source, kind)| policy::is_tamper_class(source, kind, p.urgency));
        if !tamper {
            notif::suppress(&mut *conn, &p.id).await?;
            dropped += 1;
        }
    }
    Ok(dropped)
}

/// Whether an alert's `key=value;…` detail has `key=value`.
fn detail_is(n: &DueNotification, key: &str, value: &str) -> bool {
    n.alert_detail.as_deref().is_some_and(|d| {
        d.split(';')
            .any(|part| part.strip_prefix(key).and_then(|r| r.strip_prefix('=')) == Some(value))
    })
}

/// The account-status kind of an alert notification, if it is one.
fn account_status(n: &DueNotification) -> Option<ServerAlertKind> {
    let (source, kind) = n.alert.as_ref()?;
    if source != "server" {
        return None;
    }
    ServerAlertKind::parse(kind).filter(|k| {
        matches!(
            k,
            ServerAlertKind::AccountDisabled
                | ServerAlertKind::AccountEnabled
                | ServerAlertKind::AllyDisabled
                | ServerAlertKind::AllyEnabled
                | ServerAlertKind::AccountDeleted
                | ServerAlertKind::AllyDeleted
                | ServerAlertKind::AccountDeletionCancelled
        )
    })
}

/// A millisecond value from an alert's `key=value;…` detail code.
fn detail_ms(n: &DueNotification, key: &str) -> Option<i64> {
    n.alert_detail
        .as_deref()?
        .split(';')
        .find_map(|part| part.strip_prefix(key)?.strip_prefix('='))
        .and_then(|v| v.parse().ok())
}

fn utc(ms: i64) -> Option<time::OffsetDateTime> {
    time::OffsetDateTime::from_unix_timestamp(ms.div_euclid(1000)).ok()
}

/// `2 December 2026` (UTC).
pub fn utc_date(ms: i64) -> String {
    utc(ms).map_or_else(
        || "an unknown date".to_owned(),
        |t| format!("{} {} {}", t.day(), t.month(), t.year()),
    )
}

/// `25 November 2026 at 14:03 UTC`.
pub fn utc_time(ms: i64) -> String {
    utc(ms).map_or_else(
        || "an unknown time".to_owned(),
        |t| {
            format!(
                "{} {} {} at {:02}:{:02} UTC",
                t.day(),
                t.month(),
                t.year(),
                t.hour(),
                t.minute()
            )
        },
    )
}

/// Subject and text of a deletion notice: `account_deleted`,
/// `ally_deleted` or `account_deletion_cancelled` (§12). The dates come
/// from the alert itself, so a notice still says what was decided when it
/// was raised, whatever happened since.
fn deletion_text(instance: &str, n: &DueNotification, k: ServerAlertKind) -> (String, String) {
    let member = &n.member_name;
    let to_member = n.recipient_id == n.member_id;
    let ally = n.about_name.as_deref().unwrap_or("an ally");
    let date = detail_ms(n, "purge_after").map_or_else(|| "in 7 days".to_owned(), utc_date);
    let requested = detail_ms(n, "requested").map_or_else(|| "earlier".to_owned(), utc_time);
    let cancelled = n
        .alert_created_at_ms
        .map_or_else(|| "later".to_owned(), utc_time);
    let about_ally = n.about_name.is_some();
    if detail_is(n, "requested_by", "admin") {
        return admin_deletion_text(instance, n, k);
    }
    match (k, about_ally, to_member) {
        (ServerAlertKind::AccountDeleted, _, true) => (
            format!("Your Faro account on {instance} will be deleted on {date}"),
            format!(
                "You asked for your Faro account on {instance} to be deleted. On {date}, \
                 everything this server stores about you is permanently deleted: your \
                 computers, activity, alerts, reports, keys, allies and settings. Until then \
                 nothing changes: your computers are still monitored and your allies still \
                 receive alerts. Everyone allied with you has been \
                 told. You can cancel until then: sign in and choose Cancel deletion. After \
                 {date}, {instance} no longer accepts anything from your computers, so \
                 uninstall Faro from them. Copies in the operator's backups last until those \
                 backups are rotated out. If you didn't ask for this, sign in, cancel the \
                 deletion and contact the people who run {instance}."
            ),
        ),
        (ServerAlertKind::AccountDeleted, _, false) => (
            format!("{member} is deleting their Faro account on {instance}"),
            format!(
                "{member} asked for their Faro account on {instance} to be deleted. Until \
                 {date} nothing changes: their computers are still monitored, you still \
                 receive alerts about them, and {member} can still cancel. On {date}, \
                 everything about {member} is permanently deleted from this server, and their \
                 computers are no longer monitored through {instance}, even if Faro is still \
                 installed on them."
            ),
        ),
        (ServerAlertKind::AllyDeleted, _, true) => (
            format!("Your ally {ally} is deleting their Faro account"),
            format!(
                "{ally}, one of your allies on {instance}, asked for their Faro account to be \
                 deleted. Until {date} they are still your ally, and they can still cancel. On \
                 {date} they stop being your ally and can no longer see anything about you. \
                 Then open Faro and confirm your updated ally list: until you do, your \
                 computers keep encrypting new items to a key that no longer exists."
            ),
        ),
        (ServerAlertKind::AllyDeleted, _, false) => (
            format!("{ally}, also an ally for {member}, is deleting their Faro account"),
            format!(
                "{ally}, who is also an ally for {member} on {instance}, asked for their Faro \
                 account to be deleted. On {date} they stop being an ally for {member}. You \
                 still receive {member}'s alerts."
            ),
        ),
        (_, false, true) => (
            format!("You cancelled the deletion of your Faro account on {instance}"),
            format!(
                "You asked for your Faro account on {instance} to be deleted on {requested} \
                 and cancelled it on {cancelled}. Nothing will be deleted. Everyone \
                 allied with you has been told. If you didn't do this, \
                 contact the people who run {instance}."
            ),
        ),
        (_, false, false) => (
            format!("{member} cancelled the deletion of their Faro account"),
            format!(
                "{member} asked for their Faro account on {instance} to be deleted on \
                 {requested} and cancelled it on {cancelled}. Nothing will be deleted, and you \
                 still receive alerts about them."
            ),
        ),
        (_, true, true) => (
            format!("Your ally {ally} cancelled the deletion of their Faro account"),
            format!(
                "{ally}, one of your allies, asked for their Faro account on {instance} to be \
                 deleted on {requested} and cancelled it on {cancelled}. They stay your ally."
            ),
        ),
        (_, true, false) => (
            format!("{ally}, also an ally for {member}, cancelled the deletion of their account"),
            format!(
                "{ally}, who is also an ally for {member}, asked for their Faro account on \
                 {instance} to be deleted on {requested} and cancelled it on {cancelled}. They \
                 stay an ally for {member}."
            ),
        ),
    }
}

/// [`deletion_text`] for a deletion an admin asked for
/// (`requested_by=admin`): "deleted by the instance administrator". The
/// admin is not named: the admin log says who.
fn admin_deletion_text(
    instance: &str,
    n: &DueNotification,
    k: ServerAlertKind,
) -> (String, String) {
    const ADMIN: &str = "the instance administrator";
    let member = &n.member_name;
    let to_member = n.recipient_id == n.member_id;
    let ally = n.about_name.as_deref().unwrap_or("an ally");
    let about_ally = n.about_name.is_some();
    let date = detail_ms(n, "purge_after").map_or_else(|| "in 7 days".to_owned(), utc_date);
    let requested = detail_ms(n, "requested").map_or_else(|| "earlier".to_owned(), utc_time);
    let cancelled = n
        .alert_created_at_ms
        .map_or_else(|| "later".to_owned(), utc_time);
    // Who cancelled, as the start of a sentence.
    let by_admin = detail_is(n, "cancelled_by", "admin");
    let canceller = match (by_admin, about_ally, to_member) {
        (true, _, _) => "The instance administrator".to_owned(),
        (false, true, _) => ally.to_owned(),
        (false, false, true) => "You".to_owned(),
        (false, false, false) => member.clone(),
    };
    match (k, about_ally, to_member) {
        (ServerAlertKind::AccountDeleted, _, true) => {
            // A disabled person can't sign in to cancel.
            let keep = if n.recipient_disabled {
                format!(
                    "Your account is disabled, so you can't sign in. To keep your account, \
                     contact the people who run {instance} before {date}."
                )
            } else {
                format!(
                    "To keep your account, sign in before {date} and choose Cancel deletion, or \
                     ask the people who run {instance}."
                )
            };
            (
                format!("Your Faro account on {instance} is being deleted by {ADMIN}"),
                format!(
                    "Your Faro account on {instance} is being deleted by {ADMIN}. On {date}, \
                     everything this server stores about you is permanently deleted: your \
                     computers, activity, alerts, reports, keys, allies and settings. Until then \
                     nothing changes: your computers are still monitored and your allies still \
                     receive alerts. Everyone allied with you has been \
                     told. {keep} After {date}, {instance} no longer accepts anything from your \
                     computers, so uninstall Faro from them. Copies in the operator's backups \
                     last until those backups are rotated out."
                ),
            )
        }
        (ServerAlertKind::AccountDeleted, _, false) => (
            format!("{member}'s Faro account on {instance} is being deleted by {ADMIN}"),
            format!(
                "{member}'s Faro account on {instance} is being deleted by {ADMIN}. Until \
                 {date} nothing changes: their computers are still monitored, you still receive \
                 alerts about them, and the deletion can still be cancelled. On {date}, \
                 everything about {member} is permanently deleted from this server, and their \
                 computers are no longer monitored through {instance}, even if Faro is still \
                 installed on them."
            ),
        ),
        (ServerAlertKind::AllyDeleted, _, true) => (
            format!("Your ally {ally}'s Faro account is being deleted by {ADMIN}"),
            format!(
                "The Faro account of {ally}, one of your allies on {instance}, is being deleted \
                 by {ADMIN}. Until {date} they are still your ally, and the deletion can still \
                 be cancelled. On {date} they stop being your ally and can no longer see \
                 anything about you. Then open Faro and confirm your updated ally list: until \
                 you do, your computers keep encrypting new items to a key that no longer \
                 exists."
            ),
        ),
        (ServerAlertKind::AllyDeleted, _, false) => (
            format!(
                "The Faro account of {ally}, also an ally for {member}, is being deleted by \
                 {ADMIN}"
            ),
            format!(
                "The Faro account of {ally}, who is also an ally for {member} on {instance}, is \
                 being deleted by {ADMIN}. On {date} they stop being an ally for {member}. You \
                 still receive {member}'s alerts."
            ),
        ),
        (_, false, true) => {
            let subject = if by_admin {
                format!("The deletion of your Faro account on {instance} was cancelled")
            } else {
                format!("You cancelled the deletion of your Faro account on {instance}")
            };
            let unexpected = if by_admin {
                String::new()
            } else {
                format!(" If you didn't do this, contact the people who run {instance}.")
            };
            (
                subject,
                format!(
                    "On {requested}, {ADMIN} asked for your Faro account on {instance} to be \
                     deleted. {canceller} cancelled it on {cancelled}. Nothing will be deleted. \
                     Everyone allied with you has been told.\
                     {unexpected}"
                ),
            )
        }
        (_, false, false) => (
            format!("The deletion of {member}'s Faro account was cancelled"),
            format!(
                "On {requested}, {ADMIN} asked for {member}'s Faro account on {instance} to be \
                 deleted. {canceller} cancelled it on {cancelled}. Nothing will be deleted, and \
                 you still receive alerts about them."
            ),
        ),
        (_, true, true) => (
            format!("The deletion of your ally {ally}'s Faro account was cancelled"),
            format!(
                "On {requested}, {ADMIN} asked for the Faro account of {ally}, one of your \
                 allies on {instance}, to be deleted. {canceller} cancelled it on {cancelled}. \
                 They stay your ally."
            ),
        ),
        (_, true, false) => (
            format!(
                "The deletion of the account of {ally}, also an ally for {member}, was cancelled"
            ),
            format!(
                "On {requested}, {ADMIN} asked for the Faro account of {ally}, who is also an \
                 ally for {member} on {instance}, to be deleted. {canceller} cancelled it on \
                 {cancelled}. They stay an ally for {member}."
            ),
        ),
    }
}

fn is_deletion_notice(k: ServerAlertKind) -> bool {
    matches!(
        k,
        ServerAlertKind::AccountDeleted
            | ServerAlertKind::AllyDeleted
            | ServerAlertKind::AccountDeletionCancelled
    )
}

/// Subject and text of an account-status notification (see the module docs).
fn account_status_text(
    instance: &str,
    n: &DueNotification,
    k: ServerAlertKind,
) -> (String, String) {
    if is_deletion_notice(k) {
        return deletion_text(instance, n, k);
    }
    let member = &n.member_name;
    let to_member = n.recipient_id == n.member_id;
    let ally = n.about_name.as_deref().unwrap_or("an ally");
    match (k, to_member) {
        (ServerAlertKind::AccountDisabled, true) => (
            format!("Your account on {instance} was disabled"),
            format!(
                "An administrator of {instance} disabled your Faro account, so you can no \
                 longer sign in. Everyone allied with you has been \
                 told. Your computers are still monitored, and your allies still receive alerts \
                 about them. If you think this is a mistake, contact the people who run \
                 {instance}."
            ),
        ),
        (ServerAlertKind::AccountDisabled, false) => (
            format!("{member}'s account on {instance} was disabled"),
            format!(
                "An administrator of {instance} disabled {member}'s Faro account, so {member} \
                 can no longer sign in. {member}'s computers are still monitored, and you will \
                 still receive alerts about them."
            ),
        ),
        (ServerAlertKind::AccountEnabled, true) => (
            format!("Your account on {instance} was re-enabled"),
            format!("An administrator of {instance} re-enabled your Faro account. You can sign in again."),
        ),
        (ServerAlertKind::AccountEnabled, false) => (
            format!("{member}'s account on {instance} was re-enabled"),
            format!(
                "An administrator of {instance} re-enabled {member}'s Faro account. {member} can \
                 sign in again."
            ),
        ),
        (ServerAlertKind::AllyDisabled, true) => (
            format!("Your ally {ally}'s account on {instance} was disabled"),
            format!(
                "An administrator of {instance} disabled the Faro account of {ally}, one of your \
                 allies, so {ally} can no longer sign in to see your alerts and reports. Your \
                 other allies still receive them."
            ),
        ),
        (ServerAlertKind::AllyDisabled, false) => (
            format!("{ally}'s account on {instance} was disabled"),
            format!(
                "An administrator of {instance} disabled the Faro account of {ally}, who is \
                 also an ally for {member}. {ally} can no longer sign in. You still receive \
                 {member}'s alerts."
            ),
        ),
        (ServerAlertKind::AllyEnabled, true) => (
            format!("Your ally {ally}'s account on {instance} was re-enabled"),
            format!(
                "An administrator of {instance} re-enabled the Faro account of {ally}, one of \
                 your allies. {ally} can sign in again and see your alerts and reports."
            ),
        ),
        (_, _) => (
            format!("{ally}'s account on {instance} was re-enabled"),
            format!(
                "An administrator of {instance} re-enabled the Faro account of {ally}, who is \
                 also an ally for {member}."
            ),
        ),
    }
}

/// Subject, text and link of an admin role notice (see the module docs).
fn admin_log_text(
    instance: &str,
    url: &str,
    n: &DueNotification,
    a: &AdminLogNotice,
) -> (String, String, String) {
    let person = &n.member_name;
    let email = &a.user_email;
    let by_you = a.actor_id.as_ref() == Some(&n.recipient_id);
    let who = match (a.via, by_you, a.actor_name.as_deref()) {
        (Via::CommandLine, _, _) => "Someone with access to the server".to_owned(),
        (Via::Console, true, _) => "You".to_owned(),
        (Via::Console, false, Some(name)) => name.to_owned(),
        (Via::Console, false, None) => "An admin".to_owned(),
    };
    let how = match a.via {
        Via::CommandLine => " from the server's command line",
        Via::Console => "",
    };
    let people = format!("{url}/admin/people");
    let no_content = "Being an admin gives no access to anyone's reports, alerts or screenshots.";
    // Deletions (§12): only admins get these; the person and their
    // allies have their own notices.
    match a.action {
        Action::DeletionRequested => {
            let date = utc_date(n.created_at_ms.saturating_add(crate::api::account::HOLD_MS));
            return (
                format!("{person}'s account on {instance} is being deleted"),
                format!(
                    "{who} asked for the Faro account of {person} ({email}) on {instance} to be \
                     deleted. {person} and everyone allied with them \
                     have been told. It is deleted on {date}. Until then, {person} or any admin \
                     can cancel it. Every admin is told about deletions an admin asks for. If you \
                     didn't expect this, check the People page:"
                ),
                people,
            );
        }
        Action::DeletionCancelled => {
            let line = if a.actor_id.as_ref() == Some(&n.member_id) {
                format!(
                    "{person} ({email}) cancelled the deletion of their Faro account on {instance}"
                )
            } else {
                format!(
                    "{who} cancelled the deletion of the Faro account of {person} ({email}) on \
                     {instance}"
                )
            };
            return (
                format!("The deletion of {person}'s account on {instance} was cancelled"),
                format!(
                    "{line}. An admin had asked for it. Nothing will be deleted. {person} and \
                     everyone allied with them have been told. The \
                     admin log on the People page shows who asked:"
                ),
                people,
            );
        }
        // `faro-server admin grant --create`: the person's welcome. The
        // role notice follows separately.
        Action::AccountCreated if n.recipient_id == n.member_id => {
            return (
                format!("A Faro account was created for you on {instance}"),
                format!(
                    "{who} created a Faro account for you on {instance}{how}, with this email \
                     address. To sign in, open the link below and enter this address: Faro \
                     emails you a sign-in link. No password is needed. If you didn't expect \
                     this, contact the people who run {instance}."
                ),
                format!("{url}/signin"),
            );
        }
        Action::AccountCreated => {
            return (
                format!("An account was created for {person} on {instance}"),
                format!("{who} created a Faro account for {person} ({email}) on {instance}{how}."),
                people,
            );
        }
        // Disabling and re-enabling: only the other admins get these; the
        // person and their allies have their own notices (invariant 6).
        Action::AccountDisabled => {
            return (
                format!("{person}'s account on {instance} was disabled"),
                format!(
                    "{who} disabled the Faro account of {person} ({email}) on {instance}. \
                     {person} can't sign in, but their computers keep reporting. {person} and \
                     everyone allied with them have been told. Every \
                     admin is told when an account is disabled or re-enabled. If you didn't \
                     expect this, check the People page:"
                ),
                people,
            );
        }
        Action::AccountEnabled => {
            return (
                format!("{person}'s account on {instance} was re-enabled"),
                format!(
                    "{who} re-enabled the Faro account of {person} ({email}) on {instance}. \
                     {person} can sign in again. {person} and everyone allied with them have been told. Every admin is told when an account \
                     is disabled or re-enabled. If you didn't expect this, check the People \
                     page:"
                ),
                people,
            );
        }
        // Never queued as a notification (participants have their own
        // content-free notice); worded in case it ever is.
        Action::GroupArchived => {
            return (
                format!("A group on {instance} was archived"),
                format!("{who} archived a group on {instance}."),
                people,
            );
        }
        // Only the other admins get these. The detail is setting names and
        // values (`retention.blob_days:30>7`), never content.
        Action::SettingsChanged => {
            let changes = a
                .detail
                .as_deref()
                .unwrap_or("")
                .split(';')
                .filter(|c| !c.is_empty())
                .map(|c| format!("\n  {}", c.replace('>', " -> ")))
                .collect::<String>();
            return (
                format!("Settings on {instance} were changed"),
                format!(
                    "{who} changed the settings of {instance}:{changes}\n\nEvery admin is told \
                     when settings change. Shorter retention or a longer liveness grace period \
                     also raises an alert to each member's allies. If you didn't expect this, \
                     check the settings:"
                ),
                format!("{url}/admin/settings"),
            );
        }
        Action::GroupListed | Action::GroupUnlisted => {
            return (
                format!("A group on {instance} was listed or unlisted"),
                format!("{who} changed whether a group is listed on {instance}."),
                people,
            );
        }
        Action::AdminGranted | Action::AdminRevoked => {}
    }
    if n.recipient_id == n.member_id {
        let (subject, line) = match a.action {
            Action::AdminGranted => (
                format!("You are now an admin of {instance}"),
                format!(
                    "{who} made you an admin of {instance}{how}. You can now change its \
                     settings, invite people and disable accounts. {no_content} Every other admin \
                     has been told. If you didn't expect this, contact the other admins of \
                     {instance}."
                ),
            ),
            // Deletions, new accounts and account status were worded above.
            Action::AdminRevoked
            | Action::DeletionRequested
            | Action::DeletionCancelled
            | Action::AccountCreated
            | Action::AccountDisabled
            | Action::AccountEnabled
            | Action::GroupArchived
            | Action::GroupListed
            | Action::GroupUnlisted
            | Action::SettingsChanged => (
                format!("You are no longer an admin of {instance}"),
                format!(
                    "{who} removed your admin role on {instance}{how}. You can still sign in, and \
                     nothing else about your account changed. Every other admin has been told. If \
                     you think this is a mistake, contact the other admins of {instance}."
                ),
            ),
        };
        return (subject, line, url.to_owned());
    }
    let (subject, line) = match a.action {
        Action::AdminGranted => (
            format!("{person} is now an admin of {instance}"),
            format!(
                "{who} made {person} ({email}) an admin of {instance}{how}. {no_content} Every \
                 admin is told when someone becomes an admin or stops being one. If you didn't \
                 expect this, check who is an admin on the People page:"
            ),
        ),
        // Deletions, new accounts and account status were worded above.
        Action::AdminRevoked
        | Action::DeletionRequested
        | Action::DeletionCancelled
        | Action::AccountCreated
        | Action::AccountDisabled
        | Action::AccountEnabled
        | Action::GroupArchived
        | Action::GroupListed
        | Action::GroupUnlisted
        | Action::SettingsChanged => (
            format!("{person} is no longer an admin of {instance}"),
            format!(
                "{who} removed the admin role from {person} ({email}) on {instance}{how}. Every \
                 admin is told when someone becomes an admin or stops being one. If you didn't \
                 expect this, check who is an admin on the People page:"
            ),
        ),
    };
    (subject, line, people)
}

/// Re-check quiet hours at send time (a retry or a digest may fall inside
/// them). Returns the deferral instant, if any. A reach out its recipient
/// lets through quiet hours is never held back
/// ([`crate::groups::QUIET_BYPASS_DETAIL`]).
async fn quiet_deferral(
    state: &AppState,
    cache: &mut HashMap<UserId, Option<i64>>,
    n: &DueNotification,
    now: i64,
) -> Result<Option<i64>, AppError> {
    if n.group_notice.as_ref().is_some_and(|g| {
        g.kind == crate::db::repo::group_notices::NoticeKind::ReachOut.as_str()
            && g.detail.as_deref() == Some(crate::groups::QUIET_BYPASS_DETAIL)
    }) {
        return Ok(None);
    }
    let recipient = &n.recipient_id;
    let quiet = match cache.get(recipient) {
        Some(v) => *v,
        None => {
            let q = notif::get_quiet(state.db().pool(), recipient).await?;
            let v = policy::quiet_until(now, q.as_ref());
            cache.insert(recipient.clone(), v);
            v
        }
    };
    Ok(policy::hold_until(
        now,
        n.created_at_ms,
        quiet,
        tamper_floor(n),
    ))
}

/// Outcome counts of a send pass.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SendSummary {
    pub sent: usize,
    pub failed_attempts: usize,
    pub deferred: usize,
    pub dropped: usize,
    /// Rows postponed, uncharged, because the mail setup itself failed.
    pub paused: usize,
    /// Urgent follow-up alerts left pending until the end of the window that
    /// the last urgent email opened ([`URGENT_MERGE_WINDOW_MS`]).
    pub held: usize,
}

/// The mail setup failed (see the module docs): postpone `ids` without
/// charging them an attempt.
async fn pause_for_outage(
    state: &AppState,
    ids: &[String],
    err: &crate::mailer::MailError,
    now: i64,
) -> Result<(), AppError> {
    let next = now.saturating_add(policy::OUTAGE_RETRY_MS);
    for id in ids {
        notif::postpone(state.db().pool(), id, err.code(), next).await?;
    }
    tracing::warn!(
        code = err.code(),
        postponed = ids.len(),
        "email delivery is failing for every message; check the SMTP settings"
    );
    Ok(())
}

/// A failure about one recipient: charge each notification the email
/// carried an attempt, and give up on each one that can never succeed or
/// has had [`policy::MAX_ATTEMPTS`], counting its own attempts.
async fn record_failure(
    state: &AppState,
    rows: &[&DueNotification],
    err: &crate::mailer::MailError,
    now: i64,
) -> Result<(), AppError> {
    debug_assert!(!err.is_instance_wide());
    let mut given_up = 0;
    for n in rows {
        let attempts = n.attempts + 1;
        let give_up = err.is_permanent() || attempts >= policy::MAX_ATTEMPTS;
        let next = now.saturating_add(policy::backoff_ms(attempts));
        notif::mark_attempt_failed(state.db().pool(), &n.id, err.code(), next, give_up).await?;
        given_up += usize::from(give_up);
    }
    tracing::warn!(
        code = err.code(),
        given_up,
        count = rows.len(),
        "notification delivery failed"
    );
    Ok(())
}

/// Whether this tells an ally that the member replaced their keys
/// (`ally_removed`, detail `rekeyed:`, PROTOCOL.md §4.3). The link ended as
/// it does for a removed ally, but the member did not remove them and a
/// pending link waits in its place, so it has its own wording.
fn rekeyed_by_member(n: &DueNotification) -> bool {
    n.to_extra_recipient
        && n.alert_detail
            .as_deref()
            .is_some_and(|d| d.starts_with("rekeyed:"))
}

/// Whether an immediate notification may be combined with others for the same
/// recipient and member: routine alerts and reports, not notices that carry
/// their own wording (account status, removal, admin log, groups).
fn coalescible(n: &DueNotification) -> bool {
    n.admin_log.is_none()
        && n.group_notice.is_none()
        && !n.to_extra_recipient
        && !to_former_ally(n)
        && account_status(n).is_none()
}

/// Whether an immediate notification may be held for merging
/// ([`URGENT_MERGE_WINDOW_MS`]): an urgent alert that is not tamper-class.
fn mergeable(n: &DueNotification) -> bool {
    n.urgency == Urgency::Urgent
        && n.alert
            .as_ref()
            .is_some_and(|(source, kind)| !policy::is_tamper_class(source, kind, n.urgency))
}

/// Apply the merge window to one (recipient, member) group. The first urgent
/// non-tamper alert goes out at once, as it always has. While the last such
/// email sent to this recipient about this member is less than
/// [`URGENT_MERGE_WINDOW_MS`] old, further ones are held, and when the window
/// ends they go out together as one email. Everything else in the group
/// (tamper-class alerts, normal ones, reports) is untouched, so nothing is
/// ever later than it was before merging existed, apart from those
/// follow-ups. Returns the notifications to send now; held ones stay pending.
async fn apply_merge_window(
    state: &AppState,
    group: Vec<DueNotification>,
    now: i64,
    held: &mut usize,
) -> Result<Vec<DueNotification>, AppError> {
    if !group.iter().any(mergeable) {
        return Ok(group);
    }
    let (recipient, member) = (&group[0].recipient_id, &group[0].member_id);
    let since = now.saturating_sub(URGENT_MERGE_WINDOW_MS);
    let last = notif::urgent_sent_since(state.db().pool(), recipient, member, since)
        .await?
        .into_iter()
        .filter(|(source, kind, _)| !policy::is_tamper_class(source, kind, Urgency::Urgent))
        .map(|(_, _, sent_at)| sent_at)
        .max();
    if last.is_none_or(|t| t.saturating_add(URGENT_MERGE_WINDOW_MS) <= now) {
        return Ok(group);
    }
    Ok(group
        .into_iter()
        .filter(|n| {
            let keep = !mergeable(n);
            if !keep {
                *held += 1;
            }
            keep
        })
        .collect())
}

/// One unit of immediate sending: a single notification, or everything due
/// for one (recipient, member) combined into one email.
#[allow(clippy::large_enum_variant)]
enum SendItem {
    Single(DueNotification),
    Group(Vec<DueNotification>),
}

impl SendItem {
    fn ids(&self) -> Vec<String> {
        self.rows().iter().map(|n| n.id.clone()).collect()
    }

    fn rows(&self) -> Vec<&DueNotification> {
        match self {
            SendItem::Single(n) => vec![n],
            SendItem::Group(g) => g.iter().collect(),
        }
    }
}

/// Send every due immediate notification. At most one email per recipient and
/// member goes out per `device_limits.email_interval_secs`; rows that arrive
/// meanwhile wait and are sent together as one coalesced email.
pub async fn send_immediate(state: &AppState) -> Result<SendSummary, AppError> {
    let now = state.now_ms();
    let interval_ms = i64::try_from(state.config().device_limits.email_interval_secs)
        .unwrap_or(i64::MAX)
        .saturating_mul(1000);
    let mut s = SendSummary::default();
    let mut quiet = HashMap::new();
    let (due, unreadable) = due_rows(state, Mode::Immediate, now, SEND_BATCH).await?;
    let mut items: Vec<SendItem> = Vec::new();
    let mut groups: BTreeMap<(String, String), Vec<DueNotification>> = BTreeMap::new();
    for n in due {
        if undeliverable(&n) {
            notif::suppress(state.db().pool(), &n.id).await?;
            s.dropped += 1;
            continue;
        }
        if let Some(until) = quiet_deferral(state, &mut quiet, &n, now).await? {
            notif::defer(state.db().pool(), &n.id, until).await?;
            s.deferred += 1;
            continue;
        }
        if interval_ms > 0 && coalescible(&n) {
            let key = (
                n.recipient_id.as_str().to_owned(),
                n.member_id.as_str().to_owned(),
            );
            groups.entry(key).or_default().push(n);
        } else {
            items.push(SendItem::Single(n));
        }
    }
    for g in groups.into_values() {
        let g = apply_merge_window(state, g, now, &mut s.held).await?;
        if g.is_empty() {
            continue;
        }
        let (recipient, member) = (g[0].recipient_id.clone(), g[0].member_id.clone());
        if let Some(last) =
            notif::last_immediate_sent(state.db().pool(), &recipient, &member).await?
        {
            let until = last.saturating_add(interval_ms);
            if until > now {
                for n in &g {
                    notif::defer(state.db().pool(), &n.id, until).await?;
                }
                s.deferred += g.len();
                continue;
            }
        }
        items.push(if g.len() == 1 {
            SendItem::Single(g.into_iter().next().expect("one"))
        } else {
            SendItem::Group(g)
        });
    }
    push_for(state, &items, now).await;
    let mut items = items.into_iter();
    while let Some(item) = items.next() {
        let email = match &item {
            SendItem::Single(n) => compose_immediate(state, n),
            SendItem::Group(g) => compose_coalesced(state, g),
        };
        let ids = item.ids();
        match state.mailer().send(email).await {
            Ok(()) => {
                for id in &ids {
                    notif::mark_sent(state.db().pool(), id, now).await?;
                }
                s.sent += ids.len();
            }
            Err(e) if e.is_instance_wide() => {
                // Nothing else would get through either: stop the pass.
                let mut all = ids;
                for rest in items.by_ref() {
                    all.extend(rest.ids());
                }
                pause_for_outage(state, &all, &e, now).await?;
                s.failed_attempts += 1;
                s.paused += all.len();
                break;
            }
            Err(e) => {
                record_failure(state, &item.rows(), &e, now).await?;
                s.failed_attempts += 1;
            }
        }
    }
    unreadable_error(unreadable)?;
    Ok(s)
}

/// Wake the phones of everyone about to be emailed whose notification owes
/// a push ([`crate::push`]), once per notification. A notification whose
/// push is switched off owes none. It runs before the emails so a phone
/// isn't kept waiting on the mail server, and it never fails the pass: a
/// push is an extra, and the email is how people are told.
async fn push_for(state: &AppState, items: &[SendItem], now: i64) {
    if state.push_sender().is_none() {
        return;
    }
    let mut wakes = Vec::new();
    let mut ids = Vec::new();
    for item in items {
        let fresh: Vec<&DueNotification> = item
            .rows()
            .into_iter()
            .filter(|n| n.push_owed && !n.pushed)
            .collect();
        let Some(first) = fresh.first() else { continue };
        wakes.push(crate::push::Wake {
            recipient: first.recipient_id.clone(),
            urgent: fresh.iter().any(|n| n.urgency == Urgency::Urgent),
        });
        ids.extend(fresh.iter().map(|n| n.id.clone()));
    }
    if wakes.is_empty() {
        return;
    }
    if let Err(e) = crate::push::wake_all(state, wakes).await {
        tracing::error!(error = %e, "push pass failed");
    }
    for id in &ids {
        if let Err(e) =
            crate::db::repo::push::mark_notification_pushed(state.db().pool(), id, now).await
        {
            tracing::error!(error = %e, "cannot record a push");
        }
    }
}

/// Notifications whose pushes are considered per pass.
const PUSH_BATCH: i64 = 500;

/// Send the pushes that ride no email: for notifications whose email is in
/// the digest or off, and whose recipient wants a phone woken for them.
/// Runs with the immediate sender. Each recipient's quiet hours hold these
/// as they hold an immediate email (a tamper-class one for at most
/// [`policy::MAX_TAMPER_QUIET_HOLD_MS`]), and someone who may no longer
/// hear about the member is not woken ([`undeliverable`]).
///
/// **The limit.** One person gets at most one such wake per
/// [`policy::PUSH_MIN_INTERVAL_MS`], counting every push they were sent
/// (those that rode an email too). What comes due meanwhile waits until
/// the interval ends and then goes as one wake, urgent if any of it is.
/// So a burst of alerts is one push, and then at most one more every two
/// minutes while it lasts.
///
/// Best effort, like every push: a failure is logged, the notification is
/// marked pushed anyway, and nothing here touches an email (a row that
/// must not be sent loses its push only; the email passes judge it).
pub async fn send_pushes(state: &AppState) -> Result<usize, AppError> {
    if state.push_sender().is_none() {
        return Ok(0);
    }
    let now = state.now_ms();
    let batch = notif::push_due(state.db().pool(), now, PUSH_BATCH).await?;
    for id in &batch.unreadable {
        tracing::error!(notification = %id, "cannot read a due push; postponed");
        notif::defer_push(
            state.db().pool(),
            id,
            now.saturating_add(UNREADABLE_RETRY_MS),
        )
        .await?;
    }
    let mut quiet = HashMap::new();
    let mut by_recipient: BTreeMap<String, Vec<DueNotification>> = BTreeMap::new();
    for n in batch.rows {
        if undeliverable(&n) {
            // Only the push: the email has its own pass, which judges it
            // by the same rule.
            notif::drop_push(state.db().pool(), &n.id).await?;
            continue;
        }
        if let Some(until) = quiet_deferral(state, &mut quiet, &n, now).await? {
            notif::defer_push(state.db().pool(), &n.id, until).await?;
            continue;
        }
        by_recipient
            .entry(n.recipient_id.as_str().to_owned())
            .or_default()
            .push(n);
    }
    let mut wakes = Vec::new();
    let mut ids = Vec::new();
    for rows in by_recipient.into_values() {
        let recipient = rows[0].recipient_id.clone();
        let since = now.saturating_sub(policy::PUSH_MIN_INTERVAL_MS);
        let last = notif::last_pushed(state.db().pool(), &recipient, since).await?;
        if let Some(until) = policy::push_hold_until(now, last) {
            for n in &rows {
                notif::defer_push(state.db().pool(), &n.id, until).await?;
            }
            continue;
        }
        wakes.push(crate::push::Wake {
            recipient,
            urgent: rows.iter().any(|n| n.urgency == Urgency::Urgent),
        });
        ids.extend(rows.into_iter().map(|n| n.id));
    }
    let woken = wakes.len();
    if woken > 0 {
        if let Err(e) = crate::push::wake_all(state, wakes).await {
            tracing::error!(error = %e, "push pass failed");
        }
        for id in &ids {
            crate::db::repo::push::mark_notification_pushed(state.db().pool(), id, now).await?;
        }
    }
    unreadable_error(batch.unreadable.len())?;
    Ok(woken)
}

/// One email for several notifications about the same member.
fn compose_coalesced(state: &AppState, group: &[DueNotification]) -> Email {
    let cfg = state.config();
    let n0 = &group[0];
    let member = &n0.member_name;
    // Alerts that were themselves folded count for the alerts folded in.
    let total: i64 = group
        .iter()
        .map(|n| 1 + detail_ms(n, "folded").unwrap_or(0))
        .sum();
    let urgent = group
        .iter()
        .filter(|n| n.urgency == Urgency::Urgent)
        .count();
    // Each device named once, in the order its first alert was queued.
    let mut devices: Vec<&str> = Vec::new();
    for name in group.iter().filter_map(|n| n.device_name.as_deref()) {
        if !devices.contains(&name) {
            devices.push(name);
        }
    }
    let on_devices = match devices.as_slice() {
        [] => String::new(),
        [one] => format!(" on {one}"),
        [rest @ .., last] => format!(" on {} and {last}", rest.join(", ")),
    };
    let subject = if urgent > 0 {
        format!("Urgent: {total} new alerts for {member}")
    } else {
        format!("{total} new alerts for {member}")
    };
    let urgent_line = if urgent > 0 {
        format!(" {urgent} of them urgent.")
    } else {
        String::new()
    };
    Email {
        to: n0.recipient_email.clone(),
        subject,
        text: format!(
            "{total} new alerts and reports for {member}{on_devices} on {}.{urgent_line} \
             They are combined into one message. Open Faro to view.\n\n{}\n",
            cfg.instance.name, cfg.public_url
        ),
    }
}

/// Send one digest per recipient with due digest items.
pub async fn send_digests(state: &AppState) -> Result<SendSummary, AppError> {
    let now = state.now_ms();
    let mut s = SendSummary::default();
    let mut quiet = HashMap::new();
    let (due, unreadable) = due_rows(state, Mode::Digest, now, DIGEST_BATCH).await?;
    let mut by_recipient: BTreeMap<String, Vec<DueNotification>> = BTreeMap::new();
    for n in due {
        if undeliverable(&n) {
            notif::suppress(state.db().pool(), &n.id).await?;
            s.dropped += 1;
            continue;
        }
        if let Some(until) = quiet_deferral(state, &mut quiet, &n, now).await? {
            notif::defer(state.db().pool(), &n.id, until).await?;
            s.deferred += 1;
            continue;
        }
        by_recipient
            .entry(n.recipient_id.as_str().to_owned())
            .or_default()
            .push(n);
    }
    let ripe_before = now.saturating_sub(DIGEST_INTERVAL_SECS as i64 * 1000);
    // Wait until the oldest item has waited a full interval; everything
    // queued since rides along.
    let ripe: Vec<&Vec<DueNotification>> = by_recipient
        .values()
        .filter(|items| items.iter().map(|n| n.created_at_ms).min().unwrap_or(now) <= ripe_before)
        .collect();
    for (i, items) in ripe.iter().enumerate() {
        let Some(first) = items.first() else { continue };
        let email = compose_digest(state, &first.recipient_email, items);
        let ids: Vec<String> = items.iter().map(|n| n.id.clone()).collect();
        match state.mailer().send(email).await {
            Ok(()) => {
                for id in &ids {
                    notif::mark_sent(state.db().pool(), id, now).await?;
                }
                s.sent += 1;
            }
            Err(e) if e.is_instance_wide() => {
                // Nothing else would get through either: stop the pass.
                let ids: Vec<String> = ripe[i..]
                    .iter()
                    .flat_map(|items| items.iter().map(|n| n.id.clone()))
                    .collect();
                pause_for_outage(state, &ids, &e, now).await?;
                s.failed_attempts += 1;
                s.paused += ids.len();
                break;
            }
            Err(e) => {
                let rows: Vec<&DueNotification> = items.iter().collect();
                record_failure(state, &rows, &e, now).await?;
                s.failed_attempts += 1;
            }
        }
    }
    unreadable_error(unreadable)?;
    Ok(s)
}

/// Subject and text of a group notice. **Never names the group or anything
/// about it** (GROUPS.md principle 7): email passes through third parties,
/// and a group's name is often sensitive. The name is shown only inside
/// Faro, after sign-in.
pub(crate) fn group_notice_text(
    instance: &str,
    g: &crate::db::repo::notifications::GroupNoticeInfo,
) -> (String, String) {
    use crate::db::repo::group_notices::NoticeKind;
    let who = g.actor_name.as_deref().unwrap_or("Someone");
    let (subject, line) = match (NoticeKind::parse(&g.kind), g.summary) {
        (Some(NoticeKind::GroupJoined | NoticeKind::GroupLeft), true) => (
            format!("People joined or left a group you facilitate on {instance}"),
            "People joined or left a group you facilitate today. Open Faro to see who.".to_owned(),
        ),
        (Some(NoticeKind::GroupJoined), false) => (
            format!("Someone joined a group you facilitate on {instance}"),
            "Someone joined your group. Open Faro to see who.".to_owned(),
        ),
        (Some(NoticeKind::GroupLeft), false) => (
            format!("Someone left a group you facilitate on {instance}"),
            "Someone left your group. Open Faro to see who.".to_owned(),
        ),
        (Some(NoticeKind::GroupRemoved), _) => (
            format!("You were removed from a group on {instance}"),
            "You were removed from a group. Your alliances are not affected.".to_owned(),
        ),
        (Some(NoticeKind::GroupArchived), _) => (
            format!("A group you are in on {instance} was closed"),
            "A group you're in was closed. It stays readable for 30 days. Your alliances are \
             not affected."
                .to_owned(),
        ),
        (Some(NoticeKind::GroupFacilitatorOffered), _)
            if g.detail.as_deref() == Some(crate::groups::OFFER_ASKED_DETAIL) =>
        {
            let who = g.actor_name.as_deref().unwrap_or("A facilitator");
            (
                format!("{who} asked you to facilitate a group on {instance}"),
                format!(
                    "{who} asked you to become a facilitator of a group you're in. Open Faro to \
                     accept or decline, within 14 days."
                ),
            )
        }
        (Some(NoticeKind::GroupFacilitatorOffered), _) => (
            format!("You were offered to facilitate a group on {instance}"),
            "A group you're in has no facilitator. Open Faro to take it on, within 14 days."
                .to_owned(),
        ),
        // Proposals name the person (never the group): "Sam asked you to
        // be their ally."
        (Some(NoticeKind::AllianceRequested), _) => (
            format!("{who} asked you to be their ally on {instance}"),
            format!("{who} asked you to be their ally. Open Faro to answer."),
        ),
        (Some(NoticeKind::AllianceOffered), _) => (
            format!("{who} offered to be your ally on {instance}"),
            format!("{who} offered to be your ally. Open Faro to answer."),
        ),
        (Some(NoticeKind::AlliancePartnership), _) => (
            format!("{who} asked to partner up on {instance}"),
            format!("{who} asked to partner up: to be each other's allies. Open Faro to answer."),
        ),
        (Some(NoticeKind::AllianceAccepted), _) => (
            format!("{who} accepted on {instance}"),
            format!("{who} accepted. Compare safety codes with them in Faro to finish."),
        ),
        // Content-free, and never the group: "Sam is reaching out."
        (Some(NoticeKind::ReachOut), _) => (
            format!("{who} is reaching out on {instance}"),
            format!("{who} is reaching out. Open Faro to see."),
        ),
        (Some(NoticeKind::ReachOutAnswered), _) => (
            format!("{who} answered on {instance}"),
            format!("{who} answered your reach out. Open Faro to see."),
        ),
        (Some(NoticeKind::GroupJoinRequested), _) => (
            format!("Someone asked to join a group you facilitate on {instance}"),
            "Someone asked to join your group. Open Faro to answer.".to_owned(),
        ),
        (Some(NoticeKind::GroupJoinAccepted), _) => (
            format!("You were added to a group on {instance}"),
            "You've been added to a group you asked to join.".to_owned(),
        ),
        (Some(NoticeKind::GroupUnlisted), _) => (
            format!("An admin removed a group you facilitate from the directory on {instance}"),
            "An admin removed your group from the directory.".to_owned(),
        ),
        (Some(NoticeKind::MeetingReminder), _) => {
            let when = crate::meetings::reminder_words(g.detail.as_deref());
            (
                format!("Your group on {instance} meets {when}"),
                format!("Your group on {instance} meets {when}."),
            )
        }
        (None, _) => (
            format!("News about a group on {instance}"),
            "There is news about a group you're in. Open Faro to see.".to_owned(),
        ),
    };
    (subject, line)
}

fn on_device(n: &DueNotification) -> String {
    match &n.device_name {
        Some(d) => format!(" on {d}"),
        None => String::new(),
    }
}

/// Word one immediate notification. Content-free by construction: the only
/// inputs are names, the urgency and whether it is a report.
pub fn compose_immediate(state: &AppState, n: &DueNotification) -> Email {
    let cfg = state.config();
    let instance = &cfg.instance.name;
    let url = &cfg.public_url;
    let member = &n.member_name;
    if let Some(a) = &n.admin_log {
        let (subject, line, link) = admin_log_text(instance, url, n, a);
        return Email {
            to: n.recipient_email.clone(),
            subject,
            text: format!("{line}\n\n{link}\n"),
        };
    }
    if let Some(g) = &n.group_notice {
        let (subject, line) = group_notice_text(instance, g);
        return Email {
            to: n.recipient_email.clone(),
            subject,
            text: format!("{line}\n\n{url}\n"),
        };
    }
    if let Some(k) = account_status(n) {
        let (subject, line) = account_status_text(instance, n, k);
        return Email {
            to: n.recipient_email.clone(),
            subject,
            text: format!("{line}\n\n{url}\n"),
        };
    }
    let (subject, line) = if rekeyed_by_member(n) {
        (
            format!("{member} replaced their keys on {instance}"),
            format!(
                "{member} replaced their keys on {instance}, which people do when they have \
                 lost the old ones. You are not their ally again until the two of you compare \
                 the new safety code, in person or on a call, and {member} approves you. Until \
                 then you receive no alerts about them. Any device {member} had enrolled was \
                 removed and stopped reporting until they enroll it again. If {member} didn't \
                 tell you about this, ask them before you compare codes: someone who got into \
                 their account could have done it."
            ),
        )
    } else if n.to_extra_recipient {
        (
            format!("You are no longer {member}'s ally on {instance}"),
            format!(
                "{member} removed you as an ally on {instance}. \
                 You will not receive further alerts about them."
            ),
        )
    } else if to_former_ally(n) {
        let urgent = if n.urgency == Urgency::Urgent {
            "Urgent: "
        } else {
            ""
        };
        let an = if urgent.is_empty() { "An" } else { "an" };
        (
            format!("{urgent}alert for {member} from while you were their ally"),
            format!(
                "{urgent}{an} alert for {member}{} was raised on {instance} while you were \
                 their ally, and had not reached you when that ended. Faro alerts like this \
                 one can't be held back by ending an alliance. You can no longer view it in \
                 Faro.",
                on_device(n)
            ),
        )
    } else if n.alert.is_none() {
        (
            format!("New report for {member}"),
            format!(
                "New report for {member}{}. Open Faro to view.",
                on_device(n)
            ),
        )
    } else if n.urgency == Urgency::Urgent {
        (
            format!("Urgent: new alert for {member}"),
            format!(
                "Urgent: new alert for {member}{}. Open Faro to view.",
                on_device(n)
            ),
        )
    } else {
        (
            format!("New alert for {member}"),
            format!("New alert for {member}{}. Open Faro to view.", on_device(n)),
        )
    };
    Email {
        to: n.recipient_email.clone(),
        subject,
        text: format!("{line}\n\n{url}\n\n{FOOTER}"),
    }
}

const FOOTER: &str = "Faro notifications never contain details. \
                      Details are only visible after you unlock Faro.";

/// Word one digest: per member, counts only.
pub fn compose_digest(state: &AppState, to: &str, items: &[DueNotification]) -> Email {
    #[derive(Default)]
    struct Counts {
        name: String,
        urgent: usize,
        alerts: usize,
        reports: usize,
        removed: bool,
        /// The member replaced their keys, which ended the link until they
        /// approve again.
        rekeyed: bool,
        /// Tamper-class alerts raised while the recipient was an ally,
        /// whose link has ended since.
        former: usize,
        /// Account-status sentences (see the module docs).
        status: Vec<String>,
    }
    let cfg = state.config();
    let mut per: BTreeMap<&str, Counts> = BTreeMap::new();
    // Group notices (content-free, one line each).
    let mut group_lines: Vec<String> = Vec::new();
    for n in items {
        if let Some(g) = &n.group_notice {
            let (subject, _) = group_notice_text(&cfg.instance.name, g);
            group_lines.push(format!("- {subject}."));
            continue;
        }
        let c = per.entry(n.member_id.as_str()).or_default();
        c.name.clone_from(&n.member_name);
        if let Some(a) = &n.admin_log {
            // Always sent immediately (`crate::roles`); worded in full if a
            // digest ever carries one.
            let (subject, line, _) = admin_log_text(&cfg.instance.name, &cfg.public_url, n, a);
            c.status.push(format!("{subject}. {line}"));
        } else if let Some(k) = account_status(n) {
            let (subject, line) = account_status_text(&cfg.instance.name, n, k);
            // A deletion notice's dates and what to do are the point of
            // it, so the digest carries its whole text.
            c.status.push(if is_deletion_notice(k) {
                format!("{subject}. {line}")
            } else {
                format!("{subject}.")
            });
        } else if rekeyed_by_member(n) {
            c.rekeyed = true;
        } else if n.to_extra_recipient {
            c.removed = true;
        } else if to_former_ally(n) {
            c.former += 1;
        } else if n.alert.is_none() {
            c.reports += 1;
        } else if n.urgency == Urgency::Urgent {
            c.urgent += 1;
        } else {
            c.alerts += 1;
        }
    }
    let plural = |n: usize, one: &str, many: &str| {
        if n == 1 {
            format!("1 {one}")
        } else {
            format!("{n} {many}")
        }
    };
    let mut lines = group_lines;
    for c in per.values() {
        if c.rekeyed {
            lines.push(format!(
                "- {0} replaced their keys. You are not their ally again until {0} approves \
                 you, and their devices stopped reporting until they are enrolled again.",
                c.name
            ));
        }
        if c.removed {
            lines.push(format!("- You are no longer an ally for {}.", c.name));
        }
        if c.former > 0 {
            lines.push(format!(
                "- {}: {} from while you were their ally (you can no longer view {}).",
                c.name,
                plural(c.former, "alert", "alerts"),
                if c.former == 1 { "it" } else { "them" }
            ));
        }
        for s in &c.status {
            lines.push(format!("- {s}"));
        }
        let mut parts = Vec::new();
        if c.urgent > 0 {
            parts.push(plural(c.urgent, "urgent alert", "urgent alerts"));
        }
        if c.alerts > 0 {
            parts.push(plural(c.alerts, "alert", "alerts"));
        }
        if c.reports > 0 {
            parts.push(plural(c.reports, "new report", "new reports"));
        }
        if !parts.is_empty() {
            lines.push(format!("- {}: {}", c.name, parts.join(", ")));
        }
    }
    let total = items.len();
    Email {
        to: to.to_owned(),
        subject: format!(
            "{} digest: {}",
            cfg.instance.name,
            plural(total, "new item", "new items")
        ),
        text: format!(
            "Since your last digest on {}:\n\n{}\n\nOpen Faro to view: {}\n\n{FOOTER}",
            cfg.instance.name,
            lines.join("\n"),
            cfg.public_url
        ),
    }
}

/// Send a one-off, content-free notice straight away (outside the alert
/// pipeline), e.g. "someone accepted your invite". Best effort: failures are
/// logged by code only.
pub fn send_notice(state: &AppState, to_user: &UserId, subject: String, line: String) {
    let state = state.clone();
    let to_user = to_user.clone();
    tokio::spawn(async move {
        let user = match users::by_id(state.db().pool(), &to_user).await {
            Ok(Some(u)) if !u.disabled => u,
            Ok(_) => return,
            Err(e) => {
                tracing::warn!(error = %e, "could not load notice recipient");
                return;
            }
        };
        let email = Email {
            to: user.email,
            subject,
            text: format!("{line}\n\n{}\n", state.config().public_url),
        };
        if let Err(e) = state.mailer().send(email).await {
            tracing::warn!(code = e.code(), "could not send notice");
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    // 2026-11-25T14:03:00Z and seven days later.
    const REQUESTED: i64 = 1_795_615_380_000;
    const PURGE: i64 = REQUESTED + 7 * 24 * 3600 * 1000;

    fn due(
        kind: ServerAlertKind,
        to_member: bool,
        about: Option<&str>,
        detail: &str,
    ) -> DueNotification {
        DueNotification {
            id: "n".into(),
            recipient_id: UserId::new(if to_member { "usr_m" } else { "usr_r" }),
            recipient_email: "r@example.org".into(),
            recipient_disabled: false,
            entitled: true,
            raised_while_ally: false,
            member_id: UserId::new("usr_m"),
            member_name: "Sam".into(),
            device_id: None,
            device_name: None,
            urgency: kind.urgency(),
            attempts: 0,
            created_at_ms: REQUESTED,
            alert: Some(("server".into(), kind.as_str().into())),
            to_extra_recipient: false,
            about_name: about.map(str::to_owned),
            alert_detail: Some(detail.to_owned()),
            alert_created_at_ms: Some(REQUESTED + 3600 * 1000),
            admin_log: None,
            group_notice: None,
            pushed: false,
            push_owed: false,
        }
    }

    fn text(n: &DueNotification) -> (String, String) {
        let k = account_status(n).expect("an account-status kind");
        account_status_text("Faro Test", n, k)
    }

    #[test]
    fn a_member_who_replaced_their_keys_did_not_remove_the_ally() {
        let mut n = due(ServerAlertKind::AllyRemoved, false, None, "rekeyed:usr_m");
        // The member and their remaining allies read it as any alert.
        assert!(!rekeyed_by_member(&n));
        n.to_extra_recipient = true;
        assert!(rekeyed_by_member(&n));
        assert!(!coalescible(&n));
        n.alert_detail = Some("removed:usr_r".into());
        assert!(!rekeyed_by_member(&n));
    }

    #[test]
    fn dates_are_utc_words() {
        assert_eq!(utc_date(REQUESTED), "25 November 2026");
        assert_eq!(utc_time(REQUESTED), "25 November 2026 at 14:03 UTC");
        assert_eq!(utc_date(PURGE), "2 December 2026");
    }

    #[test]
    fn deletion_notices_name_the_date_and_who() {
        let d = format!("purge_after={PURGE}");
        let (s, t) = text(&due(ServerAlertKind::AccountDeleted, true, None, &d));
        assert_eq!(
            s,
            "Your Faro account on Faro Test will be deleted on 2 December 2026"
        );
        assert!(t.contains("Cancel deletion"), "{t}");
        assert!(t.contains("still monitored"), "{t}");
        assert!(t.contains("backups"), "{t}");

        let (s, t) = text(&due(ServerAlertKind::AccountDeleted, false, None, &d));
        assert_eq!(s, "Sam is deleting their Faro account on Faro Test");
        assert!(t.contains("Until 2 December 2026 nothing changes"), "{t}");

        let d = format!("ally=usr_a;purge_after={PURGE}");
        let (s, t) = text(&due(ServerAlertKind::AllyDeleted, true, Some("Pat"), &d));
        assert_eq!(s, "Your ally Pat is deleting their Faro account");
        assert!(t.contains("confirm your updated ally list"), "{t}");
        let (s, t) = text(&due(ServerAlertKind::AllyDeleted, false, Some("Pat"), &d));
        assert_eq!(
            s,
            "Pat, also an ally for Sam, is deleting their Faro account"
        );
        assert!(t.contains("You still receive Sam's alerts"), "{t}");
    }

    #[test]
    fn admin_deletion_notices_say_the_instance_administrator() {
        let by = "deleted by the instance administrator";
        let d = format!("purge_after={PURGE};requested_by=admin");
        let mut n = due(ServerAlertKind::AccountDeleted, true, None, &d);
        let (s, t) = text(&n);
        assert_eq!(
            s,
            "Your Faro account on Faro Test is being deleted by the instance administrator"
        );
        assert!(t.contains("On 2 December 2026"), "{t}");
        assert!(t.contains("sign in before 2 December 2026"), "{t}");
        assert!(!t.contains("You asked"), "{t}");
        // A disabled person can't sign in to cancel.
        n.recipient_disabled = true;
        let (_, t) = text(&n);
        assert!(t.contains("Your account is disabled"), "{t}");
        assert!(!t.contains("sign in before"), "{t}");
        assert!(!undeliverable(&n), "a disabled person is told");

        let (s, t) = text(&due(ServerAlertKind::AccountDeleted, false, None, &d));
        assert!(s.contains(by) && s.starts_with("Sam's"), "{s}");
        assert!(t.contains("Until 2 December 2026 nothing changes"), "{t}");
        let d = format!("ally=usr_a;purge_after={PURGE};requested_by=admin");
        for to_member in [true, false] {
            let (s, t) = text(&due(
                ServerAlertKind::AllyDeleted,
                to_member,
                Some("Pat"),
                &d,
            ));
            assert!(s.contains(by) && s.contains("Pat"), "{s}");
            assert!(!t.contains("asked for their"), "{t}");
        }

        let k = ServerAlertKind::AccountDeletionCancelled;
        let d = format!("requested={REQUESTED};requested_by=admin");
        let (s, t) = text(&due(k, true, None, &d));
        assert_eq!(
            s,
            "You cancelled the deletion of your Faro account on Faro Test"
        );
        assert!(
            t.contains("On 25 November 2026 at 14:03 UTC, the instance administrator asked"),
            "{t}"
        );
        let mut n = due(k, true, None, &format!("{d};cancelled_by=admin"));
        let (s, t) = text(&n);
        assert_eq!(
            s,
            "The deletion of your Faro account on Faro Test was cancelled"
        );
        assert!(
            t.contains("The instance administrator cancelled it on 25 November 2026 at 15:03"),
            "{t}"
        );
        n.recipient_disabled = true;
        assert!(!undeliverable(&n), "a disabled person is told");
        let (s, t) = text(&due(k, false, None, &d));
        assert_eq!(s, "The deletion of Sam's Faro account was cancelled");
        assert!(t.contains("Sam cancelled it on"), "{t}");
        let d = format!("ally=usr_a;{d}");
        let (s, t) = text(&due(k, true, Some("Pat"), &d));
        assert_eq!(
            s,
            "The deletion of your ally Pat's Faro account was cancelled"
        );
        assert!(t.contains("Pat cancelled it on"), "{t}");

        // Other notices still drop for a disabled recipient.
        let mut n = due(ServerAlertKind::AllyDeleted, true, Some("Pat"), &d);
        n.recipient_disabled = true;
        assert!(undeliverable(&n));
    }

    #[test]
    fn cancellation_notices_give_both_times() {
        let k = ServerAlertKind::AccountDeletionCancelled;
        let d = format!("requested={REQUESTED}");
        let (s, t) = text(&due(k, true, None, &d));
        assert_eq!(
            s,
            "You cancelled the deletion of your Faro account on Faro Test"
        );
        assert!(
            t.contains("deleted on 25 November 2026 at 14:03 UTC"),
            "{t}"
        );
        assert!(
            t.contains("cancelled it on 25 November 2026 at 15:03 UTC"),
            "{t}"
        );
        let (s, _) = text(&due(k, false, None, &d));
        assert_eq!(s, "Sam cancelled the deletion of their Faro account");
        let d = format!("ally=usr_a;requested={REQUESTED}");
        let (s, t) = text(&due(k, true, Some("Pat"), &d));
        assert_eq!(
            s,
            "Your ally Pat cancelled the deletion of their Faro account"
        );
        assert!(t.contains("They stay your ally"), "{t}");
        let (s, _) = text(&due(k, false, Some("Pat"), &d));
        assert_eq!(
            s,
            "Pat, also an ally for Sam, cancelled the deletion of their account"
        );
    }
}
