//! Pure notification policy (§5.4): delivery modes, the tamper floor, quiet
//! hours and retry backoff. No I/O, so every rule is unit- and
//! property-tested in isolation.

use faro_proto::api::ServerAlertKind;
use faro_proto::{EventKind, Urgency};
use serde::{Deserialize, Serialize};

/// How a recipient wants one urgency level delivered.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Mode {
    /// An email as soon as possible (after quiet hours).
    Immediate,
    /// Bundled into the next hourly digest.
    Digest,
    /// Not notified (the item is still in the feed).
    Off,
}

impl Mode {
    pub fn as_str(self) -> &'static str {
        match self {
            Mode::Immediate => "immediate",
            Mode::Digest => "digest",
            Mode::Off => "off",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "immediate" => Some(Self::Immediate),
            "digest" => Some(Self::Digest),
            "off" => Some(Self::Off),
            _ => None,
        }
    }
}

/// Defaults (§5.4): urgent → immediate, normal → next hourly digest, none →
/// only in the daily report (never notified).
pub fn default_mode(u: Urgency) -> Mode {
    match u {
        Urgency::Urgent => Mode::Immediate,
        Urgency::Normal => Mode::Digest,
        Urgency::None => Mode::Off,
    }
}

/// Whether an alert belongs to the class that **cannot be turned off**, only
/// moved to the digest, "so tamper can't be silenced quietly" (§5.4):
///
/// * device events of kind `tamper` and `goodbye` (uninstall / move);
/// * server alerts `chain_gap`, `invalid_signature`, `missed_checkin` (when
///   urgent; the normal-urgency "back online" follow-up is not tamper),
///   `upload_stalled` (the device is alive but not uploading what it
///   records), `ally_removed` (removing an ally is the most direct way to
///   stop being watched, so the people affected are always told),
///   `device_removed` (retiring a monitored device stops its monitoring
///   just as directly), and `account_disabled` / `ally_disabled` (an admin
///   disabling an account is always told to that person and every
///   ally), and `account_deleted` / `ally_deleted` /
///   `account_deletion_cancelled` (deleting an account, or cancelling the
///   deletion, is told to the same people).
///
/// ARCHITECTURE.md §5.4 lists the same kinds; keep the two in step.
///
/// `source` is the alert row's source column (`device` / `server`).
pub fn is_tamper_class(source: &str, kind: &str, urgency: Urgency) -> bool {
    match source {
        "device" => matches!(
            EventKind::parse(kind),
            Some(EventKind::Tamper | EventKind::Goodbye)
        ),
        "server" => match ServerAlertKind::parse(kind) {
            Some(ServerAlertKind::ChainGap | ServerAlertKind::InvalidSignature) => true,
            Some(ServerAlertKind::MissedCheckin) => urgency == Urgency::Urgent,
            Some(
                ServerAlertKind::AllyRemoved
                | ServerAlertKind::DeviceRemoved
                | ServerAlertKind::UploadStalled
                | ServerAlertKind::AlertsCoalesced
                | ServerAlertKind::StorageQuota
                | ServerAlertKind::AccountDisabled
                | ServerAlertKind::AllyDisabled
                | ServerAlertKind::AccountDeleted
                | ServerAlertKind::AllyDeleted
                | ServerAlertKind::AccountDeletionCancelled,
            ) => true,
            _ => false,
        },
        _ => false,
    }
}

/// The mode actually used: the stored preference (or the default), with
/// tamper-class `off` coerced to `digest`.
pub fn effective_mode(stored: Option<Mode>, urgency: Urgency, tamper: bool) -> Mode {
    let m = stored.unwrap_or_else(|| default_mode(urgency));
    if tamper && m == Mode::Off {
        Mode::Digest
    } else {
        m
    }
}

/// Built-in push defaults (§5.4): a phone is woken for urgent alerts only.
pub fn default_push(u: Urgency) -> bool {
    u == Urgency::Urgent
}

/// What a person chose for one urgency: how the email goes, and whether a
/// phone with Faro Ally is woken. The two are independent.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Choice {
    pub email: Mode,
    pub push: bool,
}

impl Choice {
    /// The built-in choice for an urgency.
    pub fn builtin(u: Urgency) -> Self {
        Choice {
            email: default_mode(u),
            push: default_push(u),
        }
    }
}

/// A choice for each urgency: a person's default, or an exception for one
/// person they hear about.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Choices {
    pub urgent: Choice,
    pub normal: Choice,
    pub none: Choice,
}

impl Choices {
    /// What applies when nothing is stored.
    pub fn builtin() -> Self {
        Choices {
            urgent: Choice::builtin(Urgency::Urgent),
            normal: Choice::builtin(Urgency::Normal),
            none: Choice::builtin(Urgency::None),
        }
    }

    pub fn get(&self, u: Urgency) -> Choice {
        match u {
            Urgency::Urgent => self.urgent,
            Urgency::Normal => self.normal,
            Urgency::None => self.none,
        }
    }

    pub fn set(&mut self, u: Urgency, c: Choice) {
        match u {
            Urgency::Urgent => self.urgent = c,
            Urgency::Normal => self.normal = c,
            Urgency::None => self.none = c,
        }
    }
}

/// What applies to alerts about one person: their exception if there is
/// one, else the default. An exception replaces the default whole.
pub fn resolve(default: Choices, exception: Option<Choices>) -> Choices {
    exception.unwrap_or(default)
}

/// How one notification goes out.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Delivery {
    /// The email mode actually used ([`effective_mode`]).
    pub email: Mode,
    /// A phone is woken for it.
    pub push: bool,
}

impl Delivery {
    /// The push goes out with the immediate email, as it always has.
    pub fn push_rides_email(&self) -> bool {
        self.push && self.email == Mode::Immediate
    }

    /// The push goes out on its own: the email is in the digest or off.
    pub fn push_only(&self) -> bool {
        self.push && self.email != Mode::Immediate
    }
}

/// The delivery for an alert or report at `urgency`, given what applies.
/// `floor` (tamper-class, or the notice to a removed ally): the email can't
/// be `off` and goes to the digest instead, whatever push does. Push never
/// takes the place of that email.
pub fn delivery(choice: Choice, urgency: Urgency, floor: bool) -> Delivery {
    Delivery {
        email: effective_mode(Some(choice.email), urgency, floor),
        push: choice.push,
    }
}

/// Pushes that ride no email reach one person at most once per this long.
/// Emails limit the pushes that ride them (the merge window and
/// `device_limits.email_interval_secs`); this limits the rest. Every push
/// the person was sent counts, whether it rode an email or not.
pub const PUSH_MIN_INTERVAL_MS: i64 = 2 * 60 * 1000;

/// When a push that rides no email may go out, given when the person was
/// last pushed: `None` to send now, else held until then, when everything
/// held for them goes out as one wake.
pub fn push_hold_until(now_ms: i64, last_push_ms: Option<i64>) -> Option<i64> {
    let at = last_push_ms?.saturating_add(PUSH_MIN_INTERVAL_MS);
    (at > now_ms).then_some(at)
}

/// Minutes in a day.
pub const DAY_MIN: i64 = 24 * 60;
/// UTC offsets in use range from -12:00 to +14:00.
pub const MAX_TZ_OFFSET_MIN: i64 = 14 * 60;

/// A daily quiet window in the recipient's local time.
///
/// `start_min` / `end_min` are minutes after local midnight in `0..1440`.
/// `start > end` wraps midnight (22:00–07:00); `start == end` is an empty
/// window (no quiet hours).
///
/// `time_zone` is an IANA name (`America/Chicago`) from the browser. The
/// server applies it with a time-zone database (bundled with the server), so
/// the window stays at the same wall-clock hours across a daylight-saving
/// change. `tz_offset_min`, a fixed offset east of UTC, is what rows saved
/// before zones were stored have, and what applies if the name is missing or
/// is one this server's database does not know.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuietHours {
    pub start_min: u16,
    pub end_min: u16,
    pub tz_offset_min: i16,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub time_zone: Option<String>,
}

/// Longest IANA zone name accepted.
const MAX_ZONE_NAME_LEN: usize = 64;

/// The zone for `name`, if the bundled database knows it.
fn zone(name: &str) -> Option<jiff::tz::TimeZone> {
    if name.len() > MAX_ZONE_NAME_LEN {
        return None;
    }
    jiff::tz::TimeZone::get(name).ok()
}

impl QuietHours {
    pub fn is_valid(&self) -> bool {
        i64::from(self.start_min) < DAY_MIN
            && i64::from(self.end_min) < DAY_MIN
            && i64::from(self.tz_offset_min).abs() <= MAX_TZ_OFFSET_MIN
            && self.time_zone.as_deref().is_none_or(|n| zone(n).is_some())
    }

    /// The zone to apply: the named one if this server knows it.
    fn zone(&self) -> Option<jiff::tz::TimeZone> {
        self.time_zone.as_deref().and_then(zone)
    }

    /// Local minute-of-day at `now_ms`.
    fn local_minute(&self, now_ms: i64) -> i64 {
        let offset_min = match self.zone() {
            Some(tz) => jiff::Timestamp::from_millisecond(now_ms)
                .map(|ts| i64::from(tz.to_offset(ts).seconds()).div_euclid(60))
                .unwrap_or(i64::from(self.tz_offset_min)),
            None => i64::from(self.tz_offset_min),
        };
        (now_ms.div_euclid(60_000) + offset_min).rem_euclid(DAY_MIN)
    }

    /// The instant of the next local `end_min` after `now_ms` (which is in
    /// the window, so it is less than a day away). With a zone this follows
    /// the clock: a daylight-saving change inside the window moves it.
    fn next_end(&self, now_ms: i64) -> i64 {
        if let Some(tz) = self.zone() {
            let end = jiff::civil::time(
                i8::try_from(self.end_min / 60).unwrap_or(0),
                i8::try_from(self.end_min % 60).unwrap_or(0),
                0,
                0,
            );
            if let Ok(ts) = jiff::Timestamp::from_millisecond(now_ms) {
                let now_local = ts.to_zoned(tz.clone());
                let today = now_local.date();
                for date in [Some(today), today.tomorrow().ok()].into_iter().flatten() {
                    if let Ok(z) = date.to_datetime(end).to_zoned(tz.clone()) {
                        let at = z.timestamp().as_millisecond();
                        if at > now_ms {
                            return at;
                        }
                    }
                }
            }
        }
        let m = self.local_minute(now_ms);
        let delta_min = (i64::from(self.end_min) - m).rem_euclid(DAY_MIN);
        now_ms - now_ms.rem_euclid(60_000) + delta_min * 60_000
    }

    /// Whether `now_ms` falls inside the quiet window.
    pub fn contains(&self, now_ms: i64) -> bool {
        let (s, e) = (i64::from(self.start_min), i64::from(self.end_min));
        let m = self.local_minute(now_ms);
        match s.cmp(&e) {
            std::cmp::Ordering::Equal => false,
            std::cmp::Ordering::Less => s <= m && m < e,
            std::cmp::Ordering::Greater => m >= s || m < e,
        }
    }
}

/// If `now_ms` is inside quiet hours, the instant they end (the start of
/// the local minute `end_min`); otherwise `None`.
///
/// Quiet hours defer **every** notification, tamper-class included: an
/// urgent tamper alert at 02:00 is delivered at the end of quiet hours
/// rather than waking the ally. Tamper alerts still cannot be dropped, the
/// feed shows them immediately, and [`hold_until`] bounds how long quiet
/// hours may hold one.
pub fn quiet_until(now_ms: i64, q: Option<&QuietHours>) -> Option<i64> {
    let q = q?;
    if !q.contains(now_ms) {
        return None;
    }
    Some(q.next_end(now_ms))
}

/// The longest quiet hours may hold back a tamper-class notification, from
/// when it was queued (#236). Quiet hours can be up to 23 h 59 min long,
/// and a retry can land back inside them; neither may keep a tamper alert
/// from an ally for more than this.
pub const MAX_TAMPER_QUIET_HOLD_MS: i64 = 12 * 3600 * 1000;

/// When a notification queued at `created_at_ms` may go out, given
/// `quiet_until` (the end of the quiet hours `now_ms` falls in, if any):
/// `None` to send now. A tamper-class one is held at most
/// [`MAX_TAMPER_QUIET_HOLD_MS`] in all.
pub fn hold_until(
    now_ms: i64,
    created_at_ms: i64,
    quiet_until: Option<i64>,
    tamper: bool,
) -> Option<i64> {
    let until = quiet_until?;
    if !tamper {
        return Some(until);
    }
    let cap = created_at_ms.saturating_add(MAX_TAMPER_QUIET_HOLD_MS);
    (cap > now_ms).then_some(until.min(cap))
}

/// Delivery attempts before a notification is marked `failed`.
pub const MAX_ATTEMPTS: i64 = 8;
/// While the mail setup itself fails (no connection, bad credentials), the
/// notifier tries again this often. Such failures are never charged to a
/// notification, so they can't make one fail for good.
pub const OUTAGE_RETRY_MS: i64 = 60_000;
const BACKOFF_BASE_MS: i64 = 60_000;
const BACKOFF_CAP_MS: i64 = 6 * 3600 * 1000;

/// Delay before retry number `attempts` (1-based: the delay after the first
/// failure is one minute), doubling each time, capped at six hours. Eight
/// attempts span roughly two hours before giving up.
pub fn backoff_ms(attempts: i64) -> i64 {
    let exp = attempts.clamp(1, 32) - 1;
    BACKOFF_BASE_MS
        .saturating_mul(1i64 << exp)
        .min(BACKOFF_CAP_MS)
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    #[test]
    fn defaults_follow_the_architecture() {
        assert_eq!(default_mode(Urgency::Urgent), Mode::Immediate);
        assert_eq!(default_mode(Urgency::Normal), Mode::Digest);
        assert_eq!(default_mode(Urgency::None), Mode::Off);
        assert_eq!(
            effective_mode(None, Urgency::Urgent, false),
            Mode::Immediate
        );
        assert_eq!(
            effective_mode(Some(Mode::Off), Urgency::Urgent, false),
            Mode::Off
        );
    }

    #[test]
    fn tamper_cannot_be_turned_off() {
        for stored in [
            None,
            Some(Mode::Off),
            Some(Mode::Digest),
            Some(Mode::Immediate),
        ] {
            for u in [Urgency::None, Urgency::Normal, Urgency::Urgent] {
                assert_ne!(effective_mode(stored, u, true), Mode::Off, "{stored:?} {u}");
            }
        }
        assert_eq!(
            effective_mode(Some(Mode::Off), Urgency::Urgent, true),
            Mode::Digest
        );
        assert_eq!(
            effective_mode(Some(Mode::Immediate), Urgency::Urgent, true),
            Mode::Immediate,
            "an explicit choice other than off is kept"
        );
    }

    #[test]
    fn builtin_choices_wake_a_phone_for_urgent_only() {
        let b = Choices::builtin();
        assert_eq!(
            b.urgent,
            Choice {
                email: Mode::Immediate,
                push: true
            }
        );
        assert_eq!(
            b.normal,
            Choice {
                email: Mode::Digest,
                push: false
            }
        );
        assert_eq!(
            b.none,
            Choice {
                email: Mode::Off,
                push: false
            }
        );
        // The same pushes as before push was a choice: wherever the email
        // goes right away.
        for u in [Urgency::Urgent, Urgency::Normal, Urgency::None] {
            assert_eq!(b.get(u).push, b.get(u).email == Mode::Immediate, "{u}");
        }
    }

    #[test]
    fn an_exception_replaces_the_default_whole() {
        let mut d = Choices::builtin();
        d.set(
            Urgency::Normal,
            Choice {
                email: Mode::Off,
                push: true,
            },
        );
        assert_eq!(resolve(d, None), d);
        let e = Choices::builtin();
        assert_eq!(resolve(d, Some(e)), e);
        assert_eq!(resolve(d, Some(e)).get(Urgency::Normal).email, Mode::Digest);
    }

    #[test]
    fn push_is_its_own_choice() {
        let c = |email, push| Choice { email, push };
        // Push on with an immediate email: it rides the email.
        let d = delivery(c(Mode::Immediate, true), Urgency::Urgent, false);
        assert!(d.push_rides_email() && !d.push_only());
        // Push on with the digest or no email: it goes on its own.
        for email in [Mode::Digest, Mode::Off] {
            let d = delivery(c(email, true), Urgency::Normal, false);
            assert_eq!(d.email, email);
            assert!(d.push_only() && !d.push_rides_email());
        }
        // Push off: no wake, whatever the email does.
        for email in [Mode::Immediate, Mode::Digest, Mode::Off] {
            let d = delivery(c(email, false), Urgency::Urgent, false);
            assert!(!d.push && !d.push_only() && !d.push_rides_email());
        }
    }

    #[test]
    fn push_never_replaces_the_tamper_email() {
        for push in [false, true] {
            for email in [Mode::Immediate, Mode::Digest, Mode::Off] {
                for u in [Urgency::None, Urgency::Normal, Urgency::Urgent] {
                    let d = delivery(Choice { email, push }, u, true);
                    assert_ne!(d.email, Mode::Off, "{email:?} push={push} {u}");
                    assert_eq!(d.push, push);
                }
            }
        }
    }

    #[test]
    fn pushes_that_ride_no_email_are_spaced() {
        let now = 1_000_000;
        assert_eq!(push_hold_until(now, None), None);
        assert_eq!(push_hold_until(now, Some(now - PUSH_MIN_INTERVAL_MS)), None);
        assert_eq!(
            push_hold_until(now, Some(now - 1000)),
            Some(now - 1000 + PUSH_MIN_INTERVAL_MS)
        );
        assert_eq!(
            push_hold_until(now, Some(now)),
            Some(now + PUSH_MIN_INTERVAL_MS)
        );
    }

    #[test]
    fn tamper_class_membership() {
        assert!(is_tamper_class("device", "tamper", Urgency::Urgent));
        assert!(is_tamper_class("device", "goodbye", Urgency::Urgent));
        // iPhone signals (screen_time_revoked, filter_off, settings_cleared)
        // are `tamper` events, so they are tamper-class by kind.
        assert!(is_tamper_class("device", "tamper", Urgency::None));
        assert!(!is_tamper_class("device", "flag", Urgency::Urgent));
        assert!(!is_tamper_class(
            "device",
            "settings_change",
            Urgency::Normal
        ));
        assert!(is_tamper_class("server", "chain_gap", Urgency::Urgent));
        assert!(is_tamper_class("server", "upload_stalled", Urgency::Urgent));
        assert!(is_tamper_class(
            "server",
            "invalid_signature",
            Urgency::Urgent
        ));
        assert!(is_tamper_class("server", "missed_checkin", Urgency::Urgent));
        assert!(!is_tamper_class(
            "server",
            "missed_checkin",
            Urgency::Normal
        ));
        assert!(is_tamper_class("server", "ally_removed", Urgency::Normal));
        assert!(is_tamper_class("server", "device_removed", Urgency::Urgent));
        // Disabling an account is never silent; re-enabling may be.
        assert!(is_tamper_class(
            "server",
            "account_disabled",
            Urgency::Urgent
        ));
        assert!(is_tamper_class("server", "ally_disabled", Urgency::Urgent));
        assert!(!is_tamper_class(
            "server",
            "account_enabled",
            Urgency::Normal
        ));
        assert!(!is_tamper_class("server", "ally_enabled", Urgency::Normal));
        // Deleting an account is never silent, and neither is cancelling it.
        assert!(is_tamper_class(
            "server",
            "account_deleted",
            Urgency::Urgent
        ));
        assert!(is_tamper_class("server", "ally_deleted", Urgency::Normal));
        assert!(is_tamper_class(
            "server",
            "account_deletion_cancelled",
            Urgency::Normal
        ));
        assert!(!is_tamper_class(
            "device",
            "account_deleted",
            Urgency::Urgent
        ));
        // A device cannot smuggle a server kind (or vice versa).
        assert!(!is_tamper_class("device", "chain_gap", Urgency::Urgent));
        assert!(!is_tamper_class("server", "tamper", Urgency::Urgent));
        assert!(!is_tamper_class("other", "tamper", Urgency::Urgent));
    }

    #[test]
    fn new_server_kinds_are_not_tamper_class() {
        // Adding an ally and shortening retention are announced (normal
        // urgency) but, unlike removal, may be moved to `off`.
        assert!(!is_tamper_class("server", "ally_added", Urgency::Normal));
        assert!(!is_tamper_class(
            "server",
            "member_settings_changed",
            Urgency::Normal
        ));
        assert!(!is_tamper_class("server", "no_such_kind", Urgency::Urgent));
    }

    const MIN: i64 = 60_000;
    // 2026-01-01T00:00:00Z
    const MIDNIGHT: i64 = 1_767_225_600_000;

    #[test]
    fn quiet_hours_wrapping_midnight() {
        let q = QuietHours {
            start_min: 22 * 60,
            end_min: 7 * 60,
            tz_offset_min: 0,
            time_zone: None,
        };
        assert_eq!(quiet_until(MIDNIGHT + 21 * 60 * MIN, Some(&q)), None);
        assert_eq!(
            quiet_until(MIDNIGHT + 23 * 60 * MIN + 30_123, Some(&q)),
            Some(MIDNIGHT + 31 * 60 * MIN)
        );
        assert_eq!(
            quiet_until(MIDNIGHT + 2 * 60 * MIN, Some(&q)),
            Some(MIDNIGHT + 7 * 60 * MIN)
        );
        assert_eq!(
            quiet_until(MIDNIGHT + 7 * 60 * MIN, Some(&q)),
            None,
            "end is exclusive"
        );
        assert_eq!(quiet_until(MIDNIGHT, None), None);
    }

    #[test]
    fn quiet_hours_respect_offset() {
        // 22:00-07:00 in UTC-5 is 03:00-12:00 UTC.
        let q = QuietHours {
            start_min: 22 * 60,
            end_min: 7 * 60,
            tz_offset_min: -300,
            time_zone: None,
        };
        assert_eq!(quiet_until(MIDNIGHT + 2 * 60 * MIN, Some(&q)), None);
        assert_eq!(
            quiet_until(MIDNIGHT + 4 * 60 * MIN, Some(&q)),
            Some(MIDNIGHT + 12 * 60 * MIN)
        );
        let empty = QuietHours {
            start_min: 600,
            end_min: 600,
            tz_offset_min: 0,
            time_zone: None,
        };
        assert!(!empty.contains(MIDNIGHT + 600 * MIN));
    }

    fn ms(t: &str) -> i64 {
        t.parse::<jiff::Timestamp>().unwrap().as_millisecond()
    }

    fn chicago() -> QuietHours {
        QuietHours {
            start_min: 22 * 60,
            end_min: 7 * 60,
            tz_offset_min: -360,
            time_zone: Some("America/Chicago".into()),
        }
    }

    #[test]
    fn a_named_zone_follows_daylight_saving() {
        let q = chicago();
        // Summer (CDT, UTC-5): 02:00Z is 21:00 local, 03:00Z is 22:00.
        assert!(!q.contains(ms("2026-07-01T02:00:00Z")));
        assert!(q.contains(ms("2026-07-01T03:00:00Z")));
        assert_eq!(
            quiet_until(ms("2026-07-01T05:00:00Z"), Some(&q)),
            Some(ms("2026-07-01T12:00:00Z"))
        );
        // Winter (CST, UTC-6): the same wall-clock hours, an hour later in UTC.
        assert!(!q.contains(ms("2026-12-01T03:00:00Z")));
        assert!(q.contains(ms("2026-12-01T04:00:00Z")));
        // The fixed offset the old rows carry is wrong in summer.
        let fixed = QuietHours {
            time_zone: None,
            ..q.clone()
        };
        assert!(!fixed.contains(ms("2026-07-01T03:00:00Z")));
    }

    #[test]
    fn the_end_follows_a_change_inside_the_window() {
        // Clocks go forward at 02:00 on 2026-03-08 in Chicago, so the night
        // is an hour shorter: 07:00 local is 12:00Z, not 13:00Z.
        let q = chicago();
        assert_eq!(
            quiet_until(ms("2026-03-08T04:00:00Z"), Some(&q)),
            Some(ms("2026-03-08T12:00:00Z"))
        );
        // Clocks go back on 2026-11-01: the night is an hour longer.
        assert_eq!(
            quiet_until(ms("2026-11-01T04:00:00Z"), Some(&q)),
            Some(ms("2026-11-01T13:00:00Z"))
        );
    }

    #[test]
    fn an_unknown_zone_is_invalid_and_falls_back_to_the_offset() {
        let bad = QuietHours {
            time_zone: Some("Mars/Olympus_Mons".into()),
            ..chicago()
        };
        assert!(!bad.is_valid());
        assert!(chicago().is_valid());
        // If it is stored anyway, the fixed offset applies.
        assert!(bad.contains(ms("2026-07-01T04:00:00Z")));
        assert!(!bad.contains(ms("2026-07-01T03:00:00Z")));
        assert!(!QuietHours {
            time_zone: Some("x".repeat(100)),
            ..chicago()
        }
        .is_valid());
    }

    #[test]
    fn validity() {
        let ok = QuietHours {
            start_min: 0,
            end_min: 1439,
            tz_offset_min: 840,
            time_zone: None,
        };
        assert!(ok.is_valid());
        assert!(!QuietHours {
            start_min: 1440,
            ..ok.clone()
        }
        .is_valid());
        assert!(!QuietHours {
            tz_offset_min: -841,
            ..ok.clone()
        }
        .is_valid());
    }

    #[test]
    fn backoff_doubles_and_caps() {
        assert_eq!(backoff_ms(1), MIN);
        assert_eq!(backoff_ms(2), 2 * MIN);
        assert_eq!(backoff_ms(5), 16 * MIN);
        assert_eq!(backoff_ms(100), 6 * 3600 * 1000);
        assert_eq!(backoff_ms(0), MIN);
        assert_eq!(backoff_ms(-3), MIN);
    }

    proptest! {
        #[test]
        fn quiet_until_lands_outside_quiet_hours(
            now in 0i64..4_000_000_000_000,
            start in 0u16..1440,
            end in 0u16..1440,
            tz in -840i16..=840,
        ) {
            let q = QuietHours { start_min: start, end_min: end, tz_offset_min: tz, time_zone: None };
            match quiet_until(now, Some(&q)) {
                None => prop_assert!(!q.contains(now)),
                Some(t) => {
                    prop_assert!(q.contains(now));
                    prop_assert!(t > now);
                    prop_assert!(t - now <= 24 * 3600 * 1000);
                    prop_assert!(!q.contains(t), "deferred into quiet hours");
                    // And it is the *first* such minute: one minute earlier
                    // was still quiet.
                    prop_assert!(t - MIN < now || q.contains(t - MIN));
                }
            }
        }

        /// #236: however long the quiet hours and however often a retry
        /// lands back in them, a tamper-class notification is held at most
        /// [`MAX_TAMPER_QUIET_HOLD_MS`] after it was queued.
        #[test]
        fn quiet_hours_hold_tamper_alerts_at_most_twelve_hours(
            created in 0i64..4_000_000_000_000,
            waited in 0i64..(48 * 3600 * 1000),
            start in 0u16..1440,
            end in 0u16..1440,
            tz in -840i16..=840,
        ) {
            let q = QuietHours { start_min: start, end_min: end, tz_offset_min: tz, time_zone: None };
            let now = created + waited;
            let quiet = quiet_until(now, Some(&q));
            match hold_until(now, created, quiet, true) {
                None => {}
                Some(t) => {
                    prop_assert!(t > now);
                    prop_assert!(t <= created + MAX_TAMPER_QUIET_HOLD_MS);
                }
            }
            // Other notifications keep the whole window.
            prop_assert_eq!(hold_until(now, created, quiet, false), quiet);
        }

        #[test]
        fn backoff_is_monotonic(a in 1i64..40) {
            prop_assert!(backoff_ms(a + 1) >= backoff_ms(a));
            prop_assert!(backoff_ms(a) > 0);
        }
    }
}
