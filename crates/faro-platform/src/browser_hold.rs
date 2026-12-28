//! What to say of the tab in front when the browser didn't answer in time:
//! the last address read stands in for a short while. Used by the browser
//! readers of the macOS and Linux agents, whose module docs say how they
//! come to a [`Reading`].
//!
//! Without this the tab would come and go with a busy page's load. A read
//! that did get an answer is never overridden: a new tab, a settings page or
//! an address being typed gives no address at once, and clears what was
//! remembered.
//!
//! Addresses are sensitive: nothing here prints one, in `Debug` either.

use std::time::{Duration, Instant};

/// How long the last address read from a browser stands in for a read that
/// got no answer. Long enough for a busy page; short enough that a browser
/// that has stopped answering is soon reported as unreadable.
pub const HOLD: Duration = Duration::from_secs(3);

/// What one read of a browser found.
#[derive(Clone, PartialEq, Eq)]
pub enum Reading {
    /// The page's own address, reduced.
    Page(String),
    /// The address field's text, reduced: the page gave no address.
    Address(String),
    /// The browser answered, and no web page is showing (a new tab, a
    /// settings page) or its address is being typed.
    Nothing,
    /// Something didn't answer in time, and what did names no page; or the
    /// browser shows no page: between two tabs, or while a page opened in a
    /// new one hasn't begun to arrive (Firefox on Linux).
    NoAnswer,
}

/// Where a settled address came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Source {
    /// The page's own address.
    Page,
    /// The address field.
    Address,
    /// The address field, which names the site of the page read before: the
    /// page's own spelling was kept.
    AddressOfLastPage,
    /// The read got no answer in time: the last address was repeated.
    Held,
    /// The read got no answer in time, and nothing recent to repeat.
    NoAnswer,
    /// No web page is showing.
    Nothing,
}

/// The last address read.
#[derive(Clone, PartialEq, Eq)]
struct Last {
    pid: u32,
    url: String,
    /// It was the page's own address, not the address field's text.
    from_page: bool,
    at: Instant,
}

/// Never the address.
impl std::fmt::Debug for Reading {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Reading::Page(_) => "Page(<redacted>)",
            Reading::Address(_) => "Address(<redacted>)",
            Reading::Nothing => "Nothing",
            Reading::NoAnswer => "NoAnswer",
        })
    }
}

/// The last address read from the browser in front. Remembered in memory
/// only.
#[derive(Default)]
pub struct LastAddress(Option<Last>);

impl LastAddress {
    pub const fn new() -> LastAddress {
        LastAddress(None)
    }

    /// The address to report for what the browser with process `pid` was
    /// just read to say, given the last one.
    pub fn settle(&mut self, reading: Reading, pid: u32, now: Instant) -> (Option<String>, Source) {
        settle(reading, pid, now, &mut self.0)
    }
}

/// [`LastAddress::settle`].
fn settle(
    reading: Reading,
    pid: u32,
    now: Instant,
    last: &mut Option<Last>,
) -> (Option<String>, Source) {
    let same_browser = last.as_ref().is_some_and(|l| l.pid == pid);
    match reading {
        Reading::Page(url) => {
            *last = Some(Last {
                pid,
                url: url.clone(),
                from_page: true,
                at: now,
            });
            (Some(url), Source::Page)
        }
        Reading::Address(url) => {
            if let Some(l) = last.as_mut().filter(|l| same_browser && l.from_page) {
                if same_site(&l.url, &url) {
                    l.at = now;
                    return (Some(l.url.clone()), Source::AddressOfLastPage);
                }
            }
            *last = Some(Last {
                pid,
                url: url.clone(),
                from_page: false,
                at: now,
            });
            (Some(url), Source::Address)
        }
        Reading::NoAnswer => {
            // `at` isn't moved: the hold is counted from the last real read.
            match last.as_ref() {
                Some(l) if same_browser && now.saturating_duration_since(l.at) <= HOLD => {
                    (Some(l.url.clone()), Source::Held)
                }
                _ => {
                    *last = None;
                    (None, Source::NoAnswer)
                }
            }
        }
        Reading::Nothing => {
            *last = None;
            (None, Source::Nothing)
        }
    }
}

/// Whether two reduced URLs name the same site but for a leading `www.`,
/// which Safari's address field leaves out.
pub fn same_site(a: &str, b: &str) -> bool {
    fn site(url: &str) -> Option<&str> {
        let host = url.split_once("://")?.1.trim_end_matches('/');
        Some(host.strip_prefix("www.").unwrap_or(host))
    }
    site(a).is_some_and(|s| Some(s) == site(b))
}

#[cfg(test)]
mod tests {
    use super::*;

    const WWW: &str = "https://www.example.com/";
    const BARE: &str = "https://example.com/";
    const OTHER: &str = "https://other.example/";

    fn page(url: &str) -> Reading {
        Reading::Page(url.to_owned())
    }

    fn address(url: &str) -> Reading {
        Reading::Address(url.to_owned())
    }

    #[test]
    fn a_read_with_no_answer_repeats_the_last_address_for_a_while() {
        let t0 = Instant::now();
        let mut last = None;
        assert_eq!(
            settle(page(WWW), 7, t0, &mut last),
            (Some(WWW.to_owned()), Source::Page)
        );
        // The page is busy: the same tab, on and off, for as long as reads
        // keep getting through.
        let t1 = t0 + Duration::from_millis(500);
        assert_eq!(
            settle(Reading::NoAnswer, 7, t1, &mut last),
            (Some(WWW.to_owned()), Source::Held)
        );
        assert_eq!(
            settle(Reading::NoAnswer, 7, t0 + HOLD, &mut last),
            (Some(WWW.to_owned()), Source::Held)
        );
        // Counted from the last real read, not from the last repeat.
        let late = t0 + HOLD + Duration::from_millis(1);
        assert_eq!(
            settle(Reading::NoAnswer, 7, late, &mut last),
            (None, Source::NoAnswer)
        );
        assert!(last.is_none());
        // A real read starts the hold again.
        settle(page(WWW), 7, late, &mut last);
        assert_eq!(
            settle(Reading::NoAnswer, 7, late + HOLD, &mut last).1,
            Source::Held
        );
    }

    #[test]
    fn nothing_is_repeated_for_another_browser_or_with_nothing_read() {
        let t0 = Instant::now();
        let mut last = None;
        assert_eq!(
            settle(Reading::NoAnswer, 7, t0, &mut last),
            (None, Source::NoAnswer)
        );
        settle(page(WWW), 7, t0, &mut last);
        // Another process in front: not its tab.
        assert_eq!(
            settle(Reading::NoAnswer, 8, t0, &mut last),
            (None, Source::NoAnswer)
        );
        assert!(last.is_none());
    }

    #[test]
    fn a_read_that_answered_is_never_overridden() {
        let t0 = Instant::now();
        let mut last = None;
        settle(page(WWW), 7, t0, &mut last);
        // A new tab, a settings page, an address being typed: no URL at
        // once, and nothing left to repeat.
        assert_eq!(
            settle(Reading::Nothing, 7, t0, &mut last),
            (None, Source::Nothing)
        );
        assert_eq!(
            settle(Reading::NoAnswer, 7, t0, &mut last),
            (None, Source::NoAnswer)
        );
        // Another page, or another address, replaces the last one.
        settle(page(WWW), 7, t0, &mut last);
        assert_eq!(
            settle(page(OTHER), 7, t0, &mut last),
            (Some(OTHER.to_owned()), Source::Page)
        );
        settle(page(WWW), 7, t0, &mut last);
        assert_eq!(
            settle(address(OTHER), 7, t0, &mut last),
            (Some(OTHER.to_owned()), Source::Address)
        );
        assert_eq!(
            settle(Reading::NoAnswer, 7, t0, &mut last),
            (Some(OTHER.to_owned()), Source::Held)
        );
    }

    #[test]
    fn the_address_field_keeps_the_pages_spelling_of_the_same_site() {
        let t0 = Instant::now();
        let mut last = None;
        settle(page(WWW), 7, t0, &mut last);
        // Safari's field leaves `www.` out: the same tab, not a new host.
        let later = t0 + HOLD * 2;
        assert_eq!(
            settle(address(BARE), 7, later, &mut last),
            (Some(WWW.to_owned()), Source::AddressOfLastPage)
        );
        // It counts as a read: the hold starts again from it.
        assert_eq!(
            settle(Reading::NoAnswer, 7, later + HOLD, &mut last),
            (Some(WWW.to_owned()), Source::Held)
        );
        // Not across browsers, and not between two address-field reads
        // (Chromium has no other source, so a change there is a change).
        assert_eq!(
            settle(address(BARE), 8, later, &mut last),
            (Some(BARE.to_owned()), Source::Address)
        );
        assert_eq!(
            settle(address(WWW), 8, later, &mut last),
            (Some(WWW.to_owned()), Source::Address)
        );
    }

    #[test]
    fn same_site_ignores_only_a_leading_www() {
        assert!(same_site(WWW, BARE));
        assert!(same_site(BARE, WWW));
        assert!(same_site(WWW, WWW));
        assert!(same_site("http://www.example.com/", BARE));
        assert!(!same_site(WWW, OTHER));
        assert!(!same_site(WWW, "https://m.example.com/"));
        assert!(!same_site(WWW, "https://www.example.com.evil.example/"));
        assert!(!same_site("https://wwwexample.com/", BARE));
        assert!(!same_site("", ""));
        assert!(!same_site("example.com", "example.com"));
    }

    #[test]
    fn an_address_is_never_in_the_debug_text() {
        let text = format!("{:?} {:?}", page(WWW), address(OTHER));
        assert!(!text.contains("example"), "{text}");
    }
}
