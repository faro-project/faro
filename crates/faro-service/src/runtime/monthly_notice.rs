//! The monthly on-device notice (ARCHITECTURE.md §12, PARITY.md §7.2).
//!
//! Every account that uses the computer is told, once a month, that Faro
//! is running, for which instance, and how many allies the member has.
//! Like the sign-in notice it names no ally: everyone who uses the
//! computer sees it. The web app lists the allies with their safety codes.
//!
//! The service decides when. A session gets the notice when 30 days have
//! passed since its account last got one (the first, 30 days after
//! enrollment: the sign-in notice covers day 0), and only while someone is
//! at the screen. It uses the wall clock, because a missed or early notice
//! costs nothing. The time of each account's last notice is kept in the
//! protected state directory, not in the member's home.

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// The file in the state directory that holds [`Notices`].
pub const NOTICES_FILE: &str = "notices.json";

/// How long after one notice the next is due.
pub const NOTICE_INTERVAL_MS: i64 = 30 * 24 * 3_600_000;

/// How often the service looks for a due notice.
pub const NOTICE_CHECK_MS: u64 = 60_000;

/// Input within this long counts as someone being at the screen.
pub const AT_SCREEN_IDLE_SECS: u64 = 120;

/// The accounts this many entries past which the oldest are dropped, so
/// the file can't grow without bound on a computer with many accounts.
const MAX_ACCOUNTS: usize = 256;

/// When each account was last shown the monthly notice (wall clock, ms).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Notices {
    #[serde(default)]
    accounts: BTreeMap<String, i64>,
}

impl Notices {
    /// Whether `account` is due a notice at `now_ms`. An account with no
    /// record counts from `enrolled_at_ms`. A record in the future (the
    /// clock was set back) is not due: it waits for the clock to pass it.
    pub fn due(&self, account: &str, enrolled_at_ms: i64, now_ms: i64) -> bool {
        let last = self
            .accounts
            .get(account)
            .copied()
            .unwrap_or(enrolled_at_ms);
        now_ms.saturating_sub(last) >= NOTICE_INTERVAL_MS
    }

    /// Record that `account` was shown the notice at `now_ms`.
    pub fn shown(&mut self, account: &str, now_ms: i64) {
        self.accounts.insert(account.to_owned(), now_ms);
        while self.accounts.len() > MAX_ACCOUNTS {
            let oldest = self
                .accounts
                .iter()
                .min_by_key(|(_, at)| **at)
                .map(|(a, _)| a.clone());
            match oldest {
                Some(a) => self.accounts.remove(&a),
                None => break,
            };
        }
    }
}

/// What the device knows about the member's allies.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Allies {
    /// The manifest the device accepted lists this many.
    Count(usize),
    /// The device refused the manifest it was given, or has none.
    Unknown,
}

/// The title and text of the monthly notice.
pub fn monthly_notice(
    instance_name: &str,
    instance_url: &str,
    device_name: &str,
    allies: Allies,
) -> (String, String) {
    let phone = cfg!(target_os = "android");
    let (thing, title) = if phone {
        ("phone", "This phone is still monitored by Faro")
    } else {
        ("computer", "This computer is still monitored by Faro")
    };
    let who = if phone {
        format!("This phone (\"{device_name}\") is")
    } else {
        format!("Every account on this computer (\"{device_name}\") is")
    };
    let shared = match allies {
        Allies::Count(0) => {
            "The member has no allies yet, so nobody else can open them.".to_owned()
        }
        Allies::Count(1) => {
            "They are shared, encrypted, only with the member and their 1 ally.".to_owned()
        }
        Allies::Count(n) => {
            format!("They are shared, encrypted, only with the member and their {n} allies.")
        }
        Allies::Unknown => format!(
            "This {thing} could not check the member's list of allies, so it can't say how \
             many there are. The member should check their allies in the web app."
        ),
    };
    let body = format!(
        "{who} monitored by Faro for a member of {instance_name} ({instance_url}). \
         Screenshots are blurred on this {thing}. {shared} The member can see who their \
         allies are, with each one's safety code, in the web app. This reminder is shown \
         once a month."
    );
    (title.to_owned(), body)
}

#[cfg(test)]
mod tests {
    use super::*;

    const DAY: i64 = 24 * 3_600_000;

    #[test]
    fn the_first_notice_is_thirty_days_after_enrollment() {
        let n = Notices::default();
        assert!(!n.due("sam", 1_000, 1_000));
        assert!(!n.due("sam", 1_000, 1_000 + 30 * DAY - 1));
        assert!(n.due("sam", 1_000, 1_000 + 30 * DAY));
    }

    #[test]
    fn each_account_has_its_own_month() {
        let mut n = Notices::default();
        let t = 100 * DAY;
        n.shown("sam", t);
        assert!(!n.due("sam", 0, t + 29 * DAY));
        assert!(
            n.due("jo", 0, t + 29 * DAY),
            "jo has had none since enrollment"
        );
        assert!(n.due("sam", 0, t + 30 * DAY));
    }

    #[test]
    fn a_clock_set_back_does_not_make_a_notice_due() {
        let mut n = Notices::default();
        n.shown("sam", 100 * DAY);
        assert!(!n.due("sam", 0, 10 * DAY));
    }

    #[test]
    fn the_file_round_trips_and_stays_bounded() {
        let mut n = Notices::default();
        for i in 0..(MAX_ACCOUNTS as i64 + 10) {
            n.shown(&format!("u{i}"), i);
        }
        assert_eq!(n.accounts.len(), MAX_ACCOUNTS);
        assert!(!n.accounts.contains_key("u0"), "the oldest went first");
        let json = serde_json::to_string(&n).unwrap();
        assert_eq!(serde_json::from_str::<Notices>(&json).unwrap(), n);
        assert_eq!(
            serde_json::from_str::<Notices>("{}").unwrap(),
            Notices::default()
        );
    }

    #[test]
    fn the_text_gives_a_count_and_never_a_name() {
        let (title, body) = monthly_notice(
            "Example Church",
            "https://faro.example/",
            "Sam's PC",
            Allies::Count(2),
        );
        assert!(title.contains("still monitored"));
        assert!(body.contains("Example Church (https://faro.example/)"));
        assert!(body.contains("their 2 allies"));
        assert!(body.contains("safety code"));
        let (_, one) = monthly_notice("I", "u", "d", Allies::Count(1));
        assert!(one.contains("their 1 ally."));
        let (_, none) = monthly_notice("I", "u", "d", Allies::Count(0));
        assert!(none.contains("no allies yet"));
    }

    #[test]
    fn a_refused_manifest_is_said_plainly() {
        let (_, body) = monthly_notice("I", "u", "d", Allies::Unknown);
        assert!(body.contains("could not check the member's list of allies"));
        assert!(body.contains("check their allies in the web app"));
    }
}
