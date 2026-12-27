//! Two small rules with time in them: when the session's accessibility is
//! switched on and when it counts as switched off, and when a browser counts
//! as one that Faro can't read.

use std::collections::HashMap;
use std::time::{Duration, Instant};

use faro_platform::TamperSignal;

/// Accessibility (`org.a11y.Status` `IsEnabled`), as this agent handles it:
/// **switched on once**, when the agent starts and finds it off. From there it
/// is the member's choice: switched off, it stays off, and allies are told.
///
/// The service that holds the switch (`at-spi-bus-launcher`) keeps it in
/// GNOME's settings where those are installed, and else only while it runs.
/// So one that has started anew and says "off", where the last word was "on",
/// has forgotten it: that is nobody's choice, and it is switched on again.
#[derive(Debug, Default)]
pub struct Switch {
    /// The connection of the service that was asked last.
    asked: Option<String>,
    /// It was on, or this agent has switched it on.
    was_set: bool,
    last: Option<bool>,
    off_in_a_row: u32,
    told: Option<bool>,
}

impl Switch {
    /// How often it must be seen off to count: once can be a service on its
    /// way out, at a logout.
    const OFF_AFTER: u32 = 2;

    /// `service` says that accessibility is `on`. The answer: switch it on.
    pub fn saw(&mut self, service: &str, on: bool) -> bool {
        let is_new = self.asked.as_deref() != Some(service);
        self.asked = Some(service.to_owned());
        if on {
            self.was_set = true;
            self.off_in_a_row = 0;
            self.last = Some(true);
            self.told = Some(true);
            return false;
        }
        let forgot = is_new && self.last == Some(true);
        if !self.was_set || forgot {
            self.was_set = true;
            return true;
        }
        self.last = Some(false);
        self.off_in_a_row += 1;
        if self.off_in_a_row >= Self::OFF_AFTER {
            self.told = Some(false);
        }
        false
    }

    /// Whether it is on; `None` until that is known.
    pub fn is_on(&self) -> Option<bool> {
        self.told
    }
}

/// Browsers whose address can't be read: how long each has been in use so,
/// and whether that was said.
#[derive(Debug, Default)]
pub struct Unread {
    browsers: HashMap<&'static str, InUse>,
    /// The browser in front at the last look, and when that was.
    last: Option<(&'static str, Instant)>,
    to_say: Vec<TamperSignal>,
}

#[derive(Debug, Default)]
struct InUse {
    unread: Duration,
    said: bool,
}

impl Unread {
    /// The use without an address after which it is said. Long enough for a
    /// browser to start, and for one that is busy.
    pub const AFTER: Duration = Duration::from_secs(5 * 60);

    /// The longest time between two looks that counts as use. The agent
    /// looks every few seconds while a browser is in front.
    const GAP: Duration = Duration::from_secs(15);

    /// The browser `key` is in front and in use. `readable`: whether Faro can
    /// read it, `None` when there is no telling. `name` is what allies read.
    pub fn saw(&mut self, key: &'static str, name: &str, readable: Option<bool>, now: Instant) {
        let since = self
            .last
            .replace((key, now))
            .filter(|(before, _)| *before == key)
            .map_or(Duration::ZERO, |(_, at)| now.saturating_duration_since(at));
        let b = self.browsers.entry(key).or_default();
        match readable {
            Some(true) => b.unread = Duration::ZERO,
            Some(false) if since <= Self::GAP => b.unread += since,
            _ => {}
        }
        if b.unread >= Self::AFTER && !b.said {
            b.said = true;
            self.to_say.push(TamperSignal::BrowserWithoutExtension {
                browser: name.to_owned(),
            });
        }
    }

    /// What is to be said since the last call: once for each browser.
    pub fn take(&mut self) -> Vec<TamperSignal> {
        std::mem::take(&mut self.to_say)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accessibility_is_switched_on_once() {
        let mut s = Switch::default();
        assert_eq!(s.is_on(), None);
        assert!(s.saw(":1.1", false), "off when the agent starts");
        assert_eq!(s.is_on(), None);
        assert!(!s.saw(":1.1", true));
        assert_eq!(s.is_on(), Some(true));
        // The member switches it off.
        assert!(!s.saw(":1.1", false));
        assert_eq!(s.is_on(), Some(true), "one look is not enough");
        assert!(!s.saw(":1.1", false));
        assert_eq!(s.is_on(), Some(false));
        // Off for good, in a service that started anew as well.
        assert!(!s.saw(":1.2", false));
        assert_eq!(s.is_on(), Some(false));
        assert!(!s.saw(":1.2", true));
        assert_eq!(s.is_on(), Some(true));
    }

    #[test]
    fn what_was_on_already_is_not_switched_on_later() {
        let mut s = Switch::default();
        assert!(!s.saw(":1.1", true));
        assert!(!s.saw(":1.1", false));
        assert!(!s.saw(":1.1", false));
        assert_eq!(s.is_on(), Some(false));
    }

    #[test]
    fn a_service_that_forgot_is_told_again() {
        let mut s = Switch::default();
        s.saw(":1.1", true);
        assert!(s.saw(":1.2", false));
        // It doesn't take it: then it is off.
        assert!(!s.saw(":1.2", false));
        assert!(!s.saw(":1.2", false));
        assert_eq!(s.is_on(), Some(false));
    }

    #[test]
    fn one_that_can_not_be_switched_on_counts_as_off() {
        let mut s = Switch::default();
        assert!(s.saw(":1.1", false));
        assert!(!s.saw(":1.1", false));
        assert!(!s.saw(":1.1", false));
        assert_eq!(s.is_on(), Some(false));
    }

    /// Looks every five seconds for `secs`, from `at`.
    fn look(
        u: &mut Unread,
        key: &'static str,
        readable: Option<bool>,
        at: &mut Instant,
        secs: u64,
    ) {
        for _ in 0..=secs / 5 {
            u.saw(key, "Shown", readable, *at);
            *at += Duration::from_secs(5);
        }
    }

    #[test]
    fn a_browser_that_stays_unread_is_named_once() {
        let (mut u, mut t) = (Unread::default(), Instant::now());
        look(&mut u, "A", Some(false), &mut t, 295);
        assert_eq!(u.take(), []);
        look(&mut u, "A", Some(false), &mut t, 5);
        let said = TamperSignal::BrowserWithoutExtension {
            browser: "Shown".into(),
        };
        assert_eq!(u.take(), std::slice::from_ref(&said));
        look(&mut u, "A", Some(false), &mut t, 900);
        assert_eq!(u.take(), []);
        // Another one has its own time.
        look(&mut u, "B", Some(false), &mut t, 295);
        assert_eq!(u.take(), []);
        look(&mut u, "B", Some(false), &mut t, 10);
        assert_eq!(u.take(), [said]);
    }

    /// Hung, or started so that it answers nobody.
    #[test]
    fn a_browser_that_never_answers_is_named_too() {
        let silent = super::super::rules::Read::SILENT.readable;
        let (mut u, mut t) = (Unread::default(), Instant::now());
        look(&mut u, "A", silent, &mut t, 200);
        // It was only busy.
        look(&mut u, "A", Some(true), &mut t, 0);
        look(&mut u, "A", silent, &mut t, 280);
        assert_eq!(u.take(), []);
        look(&mut u, "A", silent, &mut t, 20);
        assert_eq!(u.take().len(), 1);
    }

    #[test]
    fn only_use_without_an_address_counts() {
        let (mut u, mut t) = (Unread::default(), Instant::now());
        // Read now and then.
        for _ in 0..5 {
            look(&mut u, "A", Some(false), &mut t, 200);
            look(&mut u, "A", Some(true), &mut t, 0);
        }
        assert_eq!(u.take(), []);
        // No telling: neither more nor less.
        look(&mut u, "A", Some(false), &mut t, 200);
        look(&mut u, "A", None, &mut t, 600);
        assert_eq!(u.take(), []);
        // Behind another window, or the screen locked, for an hour.
        t += Duration::from_secs(3600);
        look(&mut u, "A", Some(false), &mut t, 80);
        assert_eq!(u.take(), []);
        look(&mut u, "A", Some(false), &mut t, 20);
        assert_eq!(u.take().len(), 1);
    }
}
