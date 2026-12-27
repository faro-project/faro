//! What a node of a browser's window is, and which window is in front. Pure:
//! `reader.rs` asks the bus.

use faro_platform::browser_hold::Reading;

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
    /// The address field's text, reduced, unless it has the focus.
    pub address: Option<String>,
    /// The address field was seen, with or without the focus, or a page of
    /// the browser's own: this browser can be read.
    pub readable: bool,
    /// The address field was seen.
    pub field: bool,
    /// Something didn't answer in time.
    pub stalled: bool,
}

/// What one read says of the browser in front.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Read {
    pub reading: Reading,
    /// Whether Faro can read this browser: `Some(false)` when nothing that
    /// shows addresses was found, `None` when it didn't answer or there was
    /// no telling.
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
                field: false,
                stalled,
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
