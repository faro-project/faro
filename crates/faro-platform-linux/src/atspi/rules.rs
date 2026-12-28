//! What a node of a browser's window is, and which window is in front. Pure:
//! `reader.rs` asks the bus.

use std::collections::VecDeque;

use faro_platform::browser_hold::{same_site, Reading};
use faro_platform::browser_url::reduce_url;

use super::browsers::Engine;

/// Numbers of `AtspiRole` (at-spi2-core's `atspi-constants.h`), which only
/// ever grow.
pub mod role {
    pub const COMBO_BOX: u32 = 11;
    pub const FILLER: u32 = 20;
    pub const FRAME: u32 = 23;
    pub const SCROLL_PANE: u32 = 49;
    pub const TEXT: u32 = 61;
    pub const AUTOCOMPLETE: u32 = 76;
    pub const EDITBAR: u32 = 77;
    pub const ENTRY: u32 = 79;
    pub const DOCUMENT_FRAME: u32 = 82;
    pub const DOCUMENT_WEB: u32 = 95;
    /// The other kinds of document, `DOCUMENT_SPREADSHEET` to
    /// `DOCUMENT_EMAIL`, around the web one.
    pub const DOCUMENTS: std::ops::RangeInclusive<u32> = 92..=96;

    /// Those whose children can be neither the page nor the address field:
    /// buttons, menus, lists of tabs, texts, pictures.
    pub const LEAVES: [u32; 22] = [
        7,   // check box
        8,   // check menu item
        26,  // icon
        27,  // image
        29,  // label
        33,  // menu
        34,  // menu bar
        35,  // menu item
        37,  // page tab
        38,  // page tab list
        40,  // password text
        42,  // progress bar
        43,  // push button
        44,  // radio button
        48,  // scroll bar
        50,  // separator
        51,  // slider
        54,  // status bar
        62,  // toggle button
        64,  // tool tip
        88,  // link
        116, // static
    ];
}

/// Bits of `AtspiStateType`.
pub mod state {
    pub const ACTIVE: u32 = 1;
    pub const FOCUSED: u32 = 12;
    pub const SHOWING: u32 = 25;
    pub const VISIBLE: u32 = 30;
}

/// A node's states.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct States(pub u64);

impl States {
    /// From `GetState`'s two halves, the low one first.
    pub fn from_halves(halves: &[u32]) -> States {
        let half = |i: usize| u64::from(halves.get(i).copied().unwrap_or(0));
        States(half(0) | half(1) << 32)
    }

    pub fn has(self, state: u32) -> bool {
        self.0 >> state & 1 == 1
    }
}

/// What the walk does with a node.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Node {
    /// A page (or the browser's own page): asked for its address, and never
    /// entered.
    Page,
    /// Perhaps the address field: asked for what it is. `enter`: its
    /// children are looked at when it is not.
    Field { enter: bool },
    /// Its children are looked at.
    Inside,
    /// Nothing of interest is in it, or it isn't on the screen: a tab that
    /// isn't in front, a closed menu.
    Skip,
}

pub fn classify(role: u32, states: States) -> Node {
    let showing = states.has(state::SHOWING);
    match role {
        role::DOCUMENT_WEB | role::DOCUMENT_FRAME if showing => Node::Page,
        // Never entered either, whatever it is and wherever it shows.
        role::DOCUMENT_WEB | role::DOCUMENT_FRAME => Node::Skip,
        r if role::DOCUMENTS.contains(&r) => Node::Skip,
        // WebKitGTK puts two nodes between the window and the page that say
        // nothing of whether they can be seen.
        role::FILLER | role::SCROLL_PANE if !states.has(state::VISIBLE) => Node::Inside,
        _ if !showing => Node::Skip,
        role::ENTRY | role::TEXT | role::EDITBAR | role::AUTOCOMPLETE => {
            Node::Field { enter: false }
        }
        role::COMBO_BOX => Node::Field { enter: true },
        r if role::LEAVES.contains(&r) => Node::Skip,
        _ => Node::Inside,
    }
}

/// Whether a text field is the address field, by its attributes `id` (the id
/// in Firefox's own interface) and `class` (the name of Chromium's view).
/// Only fields of the browser's own interface are ever asked: a page is not
/// entered.
pub fn is_address_field(engine: Engine, id: Option<&str>, class: Option<&str>) -> bool {
    match engine {
        Engine::Firefox => id == Some("urlbar-input"),
        // `OmniboxViewViews`. A version that doesn't say (none was seen) is
        // treated as on a Mac and Windows: any field whose text is an
        // address stands in for it.
        Engine::Chromium => class.is_none_or(|c| c.contains("Omnibox")),
        // GNOME Web's shows the address and hands out an empty text.
        Engine::WebKitGtk => false,
    }
}

/// Whether a page's address is one that the browser gives its own pages, so
/// that the browser is known to be readable although no web page shows. An
/// extension's isn't: the whole interface of a browser can be one (Vivaldi's
/// is, as far as is known), and then nothing of the tabs is seen.
pub fn is_browsers_own(url: &str) -> bool {
    let scheme = url.split(':').next().unwrap_or_default();
    !scheme.is_empty() && !scheme.eq_ignore_ascii_case("chrome-extension")
}

/// The web page that a page's own address names, reduced. Firefox's reader
/// view is a page of the browser's own, with the address of the page it shows
/// in its own.
pub fn web_address(url: &str) -> Option<String> {
    let reader = || {
        let query = url.strip_prefix("about:reader?")?;
        let (_, shown) = url::form_urlencoded::parse(query.as_bytes()).find(|(k, _)| k == "url")?;
        reduce_url(&shown)
    };
    reduce_url(url).or_else(reader)
}

/// A window of the browser's, as it describes itself.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct Window {
    pub role: u32,
    pub states: States,
    /// Its title. Sensitive.
    pub title: String,
}

/// Which of the browser's `windows` is the one in front, whose title the
/// desktop says is `title`.
///
/// The one that says it is active. Where none does (GTK 4 never says so),
/// the one with that title, and else the only one that shows. While a dialog
/// of the browser's is active, the window behind it is meant. `None`: it
/// can't be told, and nothing is guessed.
pub fn front_window(windows: &[Window], title: &str) -> Option<usize> {
    let shows = |w: &Window| w.role == role::FRAME && w.states.has(state::SHOWING);
    let among = |is: &dyn Fn(&Window) -> bool| {
        let mut found = (0..windows.len()).filter(|i| shows(&windows[*i]) && is(&windows[*i]));
        (found.next(), found.next())
    };
    let titled = |w: &Window| !title.is_empty() && w.title == title;
    let active = |w: &Window| w.states.has(state::ACTIVE);
    // Two that say they are active: the desktop's word decides.
    for is in [
        &(|w: &Window| active(w) && titled(w)) as &dyn Fn(&Window) -> bool,
        &active,
        &titled,
        &|_: &Window| true,
    ] {
        match among(is) {
            (Some(one), None) => return Some(one),
            (None, _) => {}
            // Two of the same title: the same question, one step looser,
            // can't have a better answer.
            (Some(_), Some(_)) => return None,
        }
    }
    None
}

/// What the walk of a window found.
#[derive(Default)]
pub struct Found {
    /// The first web page's address, reduced.
    pub page: Option<String>,
    /// A page that shows was seen, whether or not it gave an address.
    pub shows_page: bool,
    /// A page that shows gave an address, and it is no web page's: a new
    /// tab, a settings page, an extension's.
    pub other_page: bool,
    /// The address field's text, reduced, unless it has the focus.
    pub address: Option<String>,
    /// The address field was seen, with or without the focus, or a page of
    /// the browser's own: this browser can be read.
    pub readable: bool,
    /// Something didn't answer in time.
    pub stalled: bool,
}

impl Found {
    /// Firefox shows no page at all for some milliseconds when another tab is
    /// chosen, and in a tab that a page is opened in for as long as nothing of
    /// that page has arrived, which can be for good. Its address field already
    /// has that tab's text, which may be one that was typed there and left.
    /// No page to stand in for: that read got no answer.
    ///
    /// So the last address stands in for three seconds, that of the tab
    /// before, and then there is none. A site that hasn't begun to arrive
    /// hasn't been shown, so nothing is missed. The hold isn't ended sooner
    /// when the text names another site: one look can't tell an empty tab
    /// from a change between two tabs, where that is so each time and the
    /// address would come and go.
    pub fn sort_out_gap(&mut self, engine: Engine) {
        if engine == Engine::Firefox && self.readable && !self.shows_page && !self.stalled {
            self.address = None;
            self.stalled = true;
        }
    }
}

/// How many texts [`LeftText`] remembers.
const MAX_LEFT: usize = 64;

/// The texts that stood in the address field beside a page that gave another
/// address, and whose process it was: typed there and never opened, in any of
/// the browser's tabs. The page may not answer the next time, and the text
/// must not stand in for it then. The oldest first. Sensitive.
#[derive(Default)]
pub struct LeftText(VecDeque<(u32, String)>);

impl LeftText {
    /// Takes the field's text out of what was `found` in the browser with
    /// process `pid`, unless it can be the page's address: only where no page
    /// gave one, and not when it was left there before.
    pub fn sort_out(&mut self, pid: u32, found: &mut Found) {
        if found.page.is_some() || found.other_page {
            let Some(text) = found.address.take() else {
                return;
            };
            let is_pages = found.page.as_ref().is_some_and(|p| same_site(p, &text));
            self.0.retain(|(of, left)| *of != pid || *left != text);
            if !is_pages {
                self.0.push_back((pid, text));
                if self.0.len() > MAX_LEFT {
                    self.0.pop_front();
                }
            }
        } else {
            let was_left = |text: &str| self.0.iter().any(|(of, l)| *of == pid && l == text);
            found.address.take_if(|text| was_left(text));
        }
    }
}

/// What one read says of the browser in front.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Read {
    pub reading: Reading,
    /// Whether Faro can read this browser: `Some(false)` when nothing that
    /// shows addresses was found, also because the browser didn't answer (one
    /// that never does can't be read either, and one good read starts the
    /// count of `switch::Unread` anew); `None` when there was no telling
    /// which window is in front.
    pub readable: Option<bool>,
}

impl Read {
    /// The browser isn't on the bus, or shows nothing of itself there.
    pub const UNREADABLE: Read = Read {
        reading: Reading::Nothing,
        readable: Some(false),
    };

    /// It didn't answer.
    pub const SILENT: Read = Read {
        reading: Reading::NoAnswer,
        readable: Some(false),
    };
}

impl From<Found> for Read {
    fn from(found: Found) -> Read {
        match (found.page, found.address) {
            (Some(url), _) => Read {
                reading: Reading::Page(url),
                readable: Some(true),
            },
            (None, Some(url)) => Read {
                reading: Reading::Address(url),
                readable: Some(true),
            },
            (None, None) if found.stalled => Read {
                readable: Some(found.readable),
                ..Read::SILENT
            },
            (None, None) => Read {
                reading: Reading::Nothing,
                readable: Some(found.readable),
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn states(bits: &[u32]) -> States {
        States(bits.iter().fold(0, |s, b| s | 1 << b))
    }

    #[test]
    fn states_come_in_two_halves() {
        let s = States::from_halves(&[1 << state::ACTIVE | 1 << state::SHOWING, 1]);
        assert!(s.has(state::ACTIVE) && s.has(state::SHOWING) && s.has(32));
        assert!(!s.has(state::FOCUSED));
        assert_eq!(States::from_halves(&[]), States(0));
    }

    #[test]
    fn a_page_is_never_entered() {
        let shown = states(&[state::SHOWING, state::VISIBLE]);
        for r in [role::DOCUMENT_WEB, role::DOCUMENT_FRAME] {
            assert_eq!(classify(r, shown), Node::Page);
            // Another tab's.
            assert_eq!(classify(r, states(&[state::VISIBLE])), Node::Skip);
            assert_eq!(classify(r, States(0)), Node::Skip);
        }
        for r in role::DOCUMENTS.filter(|r| *r != role::DOCUMENT_WEB) {
            assert_eq!(classify(r, shown), Node::Skip, "{r}");
        }
    }

    #[test]
    fn the_interface_is_walked_where_it_shows() {
        let shown = states(&[state::SHOWING, state::VISIBLE]);
        let behind = states(&[state::VISIBLE]);
        assert_eq!(classify(role::FRAME, shown), Node::Inside);
        assert_eq!(classify(39, shown), Node::Inside);
        assert_eq!(classify(39, behind), Node::Skip);
        assert_eq!(classify(role::ENTRY, shown), Node::Field { enter: false });
        assert_eq!(classify(role::ENTRY, behind), Node::Skip);
        assert_eq!(
            classify(role::COMBO_BOX, shown),
            Node::Field { enter: true }
        );
        // WebKitGTK's two that don't say, and the same hidden for good.
        for r in [role::FILLER, role::SCROLL_PANE] {
            assert_eq!(classify(r, States(0)), Node::Inside);
            assert_eq!(classify(r, shown), Node::Inside);
            assert_eq!(classify(r, behind), Node::Skip);
        }
        for r in role::LEAVES {
            assert_eq!(classify(r, shown), Node::Skip, "{r}");
        }
    }

    #[test]
    fn address_fields_by_engine() {
        let firefox = |id| is_address_field(Engine::Firefox, id, None);
        assert!(firefox(Some("urlbar-input")));
        assert!(!firefox(Some("searchbar")) && !firefox(None));
        let chromium = |class| is_address_field(Engine::Chromium, None, class);
        assert!(chromium(Some("OmniboxViewViews")));
        assert!(chromium(None));
        assert!(!chromium(Some("Textfield")));
        assert!(!is_address_field(Engine::WebKitGtk, None, None));
    }

    #[test]
    fn a_browsers_own_page_shows_that_it_can_be_read() {
        for own in ["about:newtab", "chrome://newtab/", "edge://x", "file:///a"] {
            assert!(is_browsers_own(own), "{own}");
        }
        assert!(!is_browsers_own("chrome-extension://abc/window.html"));
        assert!(!is_browsers_own(""));
    }

    #[test]
    fn firefoxs_reader_view_names_its_page() {
        let web = |url| web_address(url);
        let example = Some("https://example.com/".to_owned());
        assert_eq!(web("https://example.com/a?b#c"), example);
        assert_eq!(
            web("about:reader?url=https%3A%2F%2Fexample.com%2Fa"),
            example
        );
        assert_eq!(
            web("about:reader?x=1&url=https%3A%2F%2Fexample.com%2Fa"),
            example
        );
        for none in [
            "about:reader",
            "about:reader?url=about%3Aconfig",
            "about:newtab?url=https%3A%2F%2Fexample.com%2F",
            "chrome://newtab/",
            "",
        ] {
            assert_eq!(web(none), None, "{none}");
        }
    }

    #[test]
    fn a_text_left_in_the_field_is_no_address() {
        const TYPED: &str = "https://typed.example/";
        let mut left = LeftText::default();
        let mut sorted = |pid, page: Option<&str>, other_page, address: &str| {
            let mut found = Found {
                page: page.map(str::to_owned),
                other_page,
                address: Some(address.to_owned()),
                ..Found::default()
            };
            left.sort_out(pid, &mut found);
            found.address.is_some()
        };
        // Nothing says otherwise.
        assert!(sorted(7, None, false, TYPED));
        // Left beside a new tab, and then the page doesn't answer.
        assert!(!sorted(7, None, true, TYPED));
        assert!(!sorted(7, None, false, TYPED));
        assert!(!sorted(7, None, false, TYPED), "still");
        assert!(sorted(7, None, false, "https://other.example/"));
        assert!(sorted(8, None, false, TYPED), "another browser");
        // Beside a web page.
        sorted(7, Some("http://www.example.com/"), false, TYPED);
        assert!(!sorted(7, None, false, TYPED));
        // It is the page's: the field may hide the scheme.
        sorted(7, Some("http://typed.example/"), false, TYPED);
        assert!(sorted(7, None, false, TYPED));
        // Left in one tab, and then another tab was looked at, with its own
        // address in the field and with another text left there.
        const PAGE: &str = "https://page.example/";
        sorted(7, None, true, TYPED);
        sorted(7, Some(PAGE), false, PAGE);
        assert!(!sorted(7, None, false, TYPED));
        sorted(7, Some(PAGE), false, "https://second.example/");
        assert!(!sorted(7, None, false, TYPED));
        assert!(!sorted(7, None, false, "https://second.example/"));
        // Not without end.
        for i in 0..MAX_LEFT {
            sorted(7, None, true, &format!("https://{i}.example/"));
        }
        assert_eq!(left.0.len(), MAX_LEFT);
    }

    #[test]
    fn a_text_without_a_page_is_no_address_in_firefox() {
        let read = |engine, shows_page, readable, stalled| {
            let mut found = Found {
                shows_page,
                readable,
                stalled,
                address: readable.then(|| "a".to_owned()),
                ..Found::default()
            };
            found.sort_out_gap(engine);
            Read::from(found)
        };
        let gap = read(Engine::Firefox, false, true, false);
        assert_eq!((gap.reading, gap.readable), (Reading::NoAnswer, Some(true)));
        let address = Reading::Address("a".into());
        // A page that doesn't say its address, or something that didn't
        // answer and can be the page.
        assert_eq!(read(Engine::Firefox, true, true, false).reading, address);
        assert_eq!(read(Engine::Firefox, false, true, true).reading, address);
        // Not seen in Chromium.
        assert_eq!(read(Engine::Chromium, false, true, false).reading, address);
        // A window of Firefox's that has no pages.
        assert_eq!(read(Engine::Firefox, false, false, false), Read::UNREADABLE);
    }

    fn window(title: &str, more: &[u32]) -> Window {
        Window {
            role: role::FRAME,
            states: States(states(more).0 | states(&[state::SHOWING]).0),
            title: title.into(),
        }
    }

    #[test]
    fn the_window_in_front_is_the_active_one() {
        let (a, b) = (window("A", &[]), window("B", &[state::ACTIVE]));
        assert_eq!(front_window(&[a.clone(), b.clone()], "A"), Some(1));
        // Both say so.
        let also = window("A", &[state::ACTIVE]);
        assert_eq!(front_window(&[also.clone(), b.clone()], "B"), Some(1));
        assert_eq!(front_window(&[also, b], "C"), None);
    }

    #[test]
    fn without_an_active_window_the_title_or_the_only_one_counts() {
        let (a, b) = (window("A", &[]), window("B", &[]));
        assert_eq!(front_window(&[a.clone(), b.clone()], "B"), Some(1));
        assert_eq!(front_window(&[a.clone(), b.clone()], "C"), None);
        assert_eq!(front_window(&[a.clone(), b], ""), None);
        assert_eq!(front_window(std::slice::from_ref(&a), "C"), Some(0));
        assert_eq!(front_window(&[a.clone(), a.clone()], "A"), None);
        // One that isn't on the screen, and a dialog in front.
        let hidden = Window {
            states: States(0),
            ..window("B", &[])
        };
        let dialog = Window {
            role: 16,
            ..window("Print", &[state::ACTIVE])
        };
        assert_eq!(front_window(&[hidden, dialog, a], "Print"), Some(2));
        assert_eq!(front_window(&[], "A"), None);
    }

    #[test]
    fn what_was_found_is_put_in_words() {
        let read = |page: Option<&str>, address: Option<&str>, readable, stalled| {
            Read::from(Found {
                page: page.map(str::to_owned),
                address: address.map(str::to_owned),
                readable,
                stalled,
                ..Found::default()
            })
        };
        let both = read(Some("p"), Some("a"), true, true);
        assert_eq!(both.reading, Reading::Page("p".into()));
        let field = read(None, Some("a"), true, true);
        assert_eq!(field.reading, Reading::Address("a".into()));
        assert_eq!((both.readable, field.readable), (Some(true), Some(true)));
        assert_eq!(read(None, None, false, false), Read::UNREADABLE);
        assert_eq!(read(None, None, false, true), Read::SILENT);
        let typing = read(None, None, true, false);
        assert_eq!(typing.reading, Reading::Nothing);
        assert_eq!(typing.readable, Some(true));
    }
}
