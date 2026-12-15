//! The block screen (docs/BLOCKING.md §9): a window the agent draws over the
//! browser window when the front tab is on a blocked site, in the person's
//! own session. `faro-platform-macos` (AppKit) and `faro-platform-windows`
//! (Win32) implement [`BlockScreen`]; the agent drives it from what the
//! service tells it (`ServiceMsg::Blocked`), so the agent never holds the
//! block list.

use crate::Result;

/// A rectangle in screen coordinates: points on a Mac, pixels on Windows.
/// The origin is the top-left corner of the primary display and `y` grows
/// downwards (what Accessibility and Win32 both use).
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct ScreenRect {
    pub x: f64,
    pub y: f64,
    pub width: f64,
    pub height: f64,
}

impl ScreenRect {
    pub fn new(x: f64, y: f64, width: f64, height: f64) -> Self {
        ScreenRect {
            x,
            y,
            width,
            height,
        }
    }

    /// Whether it can be drawn over: finite, and not a sliver.
    pub fn is_usable(&self) -> bool {
        [self.x, self.y, self.width, self.height]
            .iter()
            .all(|v| v.is_finite())
            && self.width >= 1.0
            && self.height >= 1.0
    }
}

/// The front browser's window: what the block screen covers and whom its
/// **Go back** button sends the Back shortcut to.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct BrowserWindow {
    /// The browser's process id.
    pub pid: u32,
    /// Windows: the window handle (`HWND`). macOS: 0 (the shortcut goes to
    /// the process).
    pub handle: u64,
    /// Where the window is, without its shadow.
    pub frame: ScreenRect,
}

/// How the block screen is placed (spike K6, docs/BLOCKING.md §16).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum Placement {
    /// Over the browser window's frame, moving and resizing with it.
    #[default]
    FollowWindow,
    /// The fallback if following the window proves unreliable: the whole
    /// display the window is on.
    WholeScreen,
}

// What the block screen says, in one place so both platforms agree. It is
// laid out as a card, in Faro's look (the web app's `app.css`): the
// lighthouse and [`EYEBROW`] in the monospaced face, the [`headline`], the
// [`BODY`] in the reading face, then [`GO_BACK`] (the primary button) and
// [`REACH_OUT`].

/// The small line over the headline.
pub const EYEBROW: &str = "Blocked by Faro";

/// The headline.
pub fn headline(host: &str) -> String {
    format!("You chose to block {host}.")
}

/// Under the headline. A blocked site can be habit, or a sign of something
/// heavier: the second button is there for that.
pub const BODY: &str = "If this was habit, going back is all it takes. If something \
                        heavier is going on, you don't have to carry it alone.";

/// The primary button: the browser's own Back.
pub const GO_BACK: &str = "Go back";

/// The second button: the same "Reach out to my allies…" as the status
/// menu, with its question before anything is sent.
pub const REACH_OUT: &str = "Reach out to my allies\u{2026}";

// ---- Words and art the member chose (docs/BLOCKING.md §9.1) ----------------
//
// Under [`BODY`] and above the buttons: [`WORDS_LABEL`], then the passage in
// the system's serif face, then the [`attribution`] in the interface face,
// muted. The day's picture stands on a graphite [`PLATE`] beside the card
// when [`show_art`] says both fit, with its caption under it; the words are
// never left out. Nothing here is drawn unless the member chose it, and a
// block screen without it looks exactly as before.

/// The quiet line over the member's words. They are the member's voice,
/// not Faro's, and this says so.
pub const WORDS_LABEL: &str = "Words you chose for this moment";

/// The passage the member chose, with what to show under it. Only ever
/// drawn on the block screen: its `Debug` doesn't print the passage, so a
/// log line can't carry it by mistake.
#[derive(Clone, PartialEq, Eq)]
pub struct Words {
    /// One line of plain text, never empty.
    pub passage: String,
    /// `1 Corinthians 10:13`; may be empty.
    pub reference: String,
    /// `BSB`; may be empty.
    pub source: String,
}

impl Words {
    /// The words to show, or `None` when there is no passage (a reference
    /// alone says nothing).
    pub fn new(passage: &str, reference: &str, source: &str) -> Option<Words> {
        (!passage.is_empty()).then(|| Words {
            passage: passage.to_owned(),
            reference: reference.to_owned(),
            source: source.to_owned(),
        })
    }

    /// The line under the passage, if there is one ([`attribution`]).
    pub fn attribution(&self) -> Option<String> {
        attribution(&self.reference, &self.source)
    }
}

impl std::fmt::Debug for Words {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Words")
            .field("passage_chars", &self.passage.chars().count())
            .finish_non_exhaustive()
    }
}

/// The reference and the source joined for the line under the passage:
/// `1 Corinthians 10:13 · BSB`, either alone when the other is empty, and
/// `None` when both are.
pub fn attribution(reference: &str, source: &str) -> Option<String> {
    match (reference.is_empty(), source.is_empty()) {
        (true, true) => None,
        (false, true) => Some(reference.to_owned()),
        (true, false) => Some(source.to_owned()),
        (false, false) => Some(format!("{reference} \u{b7} {source}")),
    }
}

/// The day's picture (`faro_art::work_for_day`), as the block screen needs
/// it: an opaque JPEG, 3:4 portrait, bundled with Faro.
#[derive(Clone, PartialEq, Eq)]
pub struct Art {
    pub jpeg: &'static [u8],
    /// Under the picture, as a museum label: `Title · Artist, 1513`.
    pub caption: String,
    /// What a screen reader says for the picture.
    pub alt: String,
}

impl std::fmt::Debug for Art {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Art")
            .field("jpeg_bytes", &self.jpeg.len())
            .field("caption", &self.caption)
            .finish_non_exhaustive()
    }
}

/// What the member chose to see on the block screen. Empty (the default)
/// is the plain block screen, exactly as it was before there was a choice.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Chosen {
    pub words: Option<Words>,
    pub art: Option<Art>,
}

impl Chosen {
    pub fn is_empty(&self) -> bool {
        self.words.is_none() && self.art.is_none()
    }
}

// The layout of the words and the picture, in points on a Mac and in
// pixels at 96 DPI on Windows (scaled for the monitor), the same on both.

/// The card's width when the window has room, and the least space kept
/// around it. Both platforms lay the card out with these.
pub const CARD_MAX_WIDTH: f64 = 520.0;
pub const OUTER_MARGIN: f64 = 24.0;

/// From the body text to [`WORDS_LABEL`].
pub const BEFORE_WORDS: f64 = 24.0;
/// From the label to the passage, and from the passage to the attribution.
pub const WORDS_GAP: f64 = 8.0;
/// The label and the attribution, in the interface face.
pub const SIZE_WORDS_LABEL: f64 = 13.0;
pub const SIZE_ATTRIBUTION: f64 = 13.0;
/// The passage's sizes in the serif face, largest first. The largest that
/// lets the whole card fit the window is used ([`passage_size`]), so a long
/// passage in a short window steps down rather than being cut off.
pub const PASSAGE_SIZES: [f64; 7] = [20.0, 18.0, 17.0, 16.0, 15.0, 14.0, 13.0];

/// The picture, 3:4 portrait as every bundled one is.
pub const ART_WIDTH: f64 = 240.0;
pub const ART_HEIGHT: f64 = 320.0;
/// Around the picture and its caption, on the plate.
pub const PLATE_PADDING: f64 = 16.0;
/// From the picture to its caption.
pub const AFTER_ART: f64 = 10.0;
/// The caption's size, in the interface face.
pub const SIZE_CAPTION: f64 = 12.0;
/// Room kept for the caption: three lines at [`SIZE_CAPTION`].
pub const CAPTION_MAX_HEIGHT: f64 = 48.0;
/// Between the card and the plate.
pub const ART_GAP: f64 = 32.0;
/// The plate's corner radius, as the card's.
pub const PLATE_RADIUS: f64 = 6.0;
/// The plate, with room for the picture and a caption of up to three lines.
pub const PLATE_WIDTH: f64 = ART_WIDTH + 2.0 * PLATE_PADDING;
pub const PLATE_HEIGHT: f64 =
    PLATE_PADDING + ART_HEIGHT + AFTER_ART + CAPTION_MAX_HEIGHT + PLATE_PADDING;

/// The plate behind the picture: graphite, in a light theme too, because
/// the pictures are amber on graphite.
pub const PLATE: Rgb = Rgb(0x18, 0x18, 0x18);
/// The caption on the plate.
pub const CAPTION: Rgb = Palette::DARK.muted;

/// Whether the picture is shown in a window (or display) `window_width` by
/// `window_height`: only when the card at its full width and the plate fit
/// side by side with the margins, and the plate fits top to bottom. When
/// it isn't, the card is laid out as without a picture; the words stay.
pub fn show_art(window_width: f64, window_height: f64) -> bool {
    window_width >= 2.0 * OUTER_MARGIN + CARD_MAX_WIDTH + ART_GAP + PLATE_WIDTH
        && window_height >= 2.0 * OUTER_MARGIN + PLATE_HEIGHT
}

/// The size to set the passage in: the first of [`PASSAGE_SIZES`] at which
/// `fits` says the card fits the window, or the smallest when none does.
pub fn passage_size(mut fits: impl FnMut(f64) -> bool) -> f64 {
    PASSAGE_SIZES
        .iter()
        .copied()
        .find(|&size| fits(size))
        .unwrap_or(PASSAGE_SIZES[PASSAGE_SIZES.len() - 1])
}

/// Faro's colours for the block screen, from the web app's tokens
/// (`web/src/app.css`): light, and graphite for a dark system theme. A
/// high-contrast theme uses the system's colours instead.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Palette {
    /// Behind the card.
    pub bg: Rgb,
    /// The card.
    pub surface: Rgb,
    pub border: Rgb,
    /// The secondary button's border.
    pub border_strong: Rgb,
    pub text: Rgb,
    pub muted: Rgb,
    /// The primary button.
    pub accent: Rgb,
    pub accent_hover: Rgb,
    /// Text on the primary button.
    pub accent_text: Rgb,
    /// The secondary button when the pointer is over it.
    pub surface_hover: Rgb,
    /// The beam along the card's top edge: Faro amber.
    pub brand: Rgb,
}

/// An sRGB colour.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Rgb(pub u8, pub u8, pub u8);

impl Palette {
    pub const LIGHT: Palette = Palette {
        bg: Rgb(0xf7, 0xf7, 0xf5),
        surface: Rgb(0xff, 0xff, 0xff),
        border: Rgb(0xe5, 0xe3, 0xde),
        border_strong: Rgb(0xcf, 0xcc, 0xc4),
        text: Rgb(0x1b, 0x1a, 0x18),
        muted: Rgb(0x5f, 0x5c, 0x56),
        accent: Rgb(0xa1, 0x4a, 0x0c),
        accent_hover: Rgb(0x84, 0x3b, 0x07),
        accent_text: Rgb(0xff, 0xff, 0xff),
        surface_hover: Rgb(0xf2, 0xf1, 0xee),
        brand: Rgb(0xf1, 0x9e, 0x4b),
    };

    pub const DARK: Palette = Palette {
        bg: Rgb(0x18, 0x18, 0x18),
        surface: Rgb(0x20, 0x20, 0x20),
        border: Rgb(0x2f, 0x2f, 0x2f),
        border_strong: Rgb(0x44, 0x44, 0x44),
        text: Rgb(0xec, 0xec, 0xec),
        muted: Rgb(0xa3, 0xa3, 0xa3),
        accent: Rgb(0xf1, 0x9e, 0x4b),
        accent_hover: Rgb(0xf6, 0xb7, 0x79),
        accent_text: Rgb(0x1a, 0x10, 0x06),
        surface_hover: Rgb(0x2a, 0x2a, 0x2a),
        brand: Rgb(0xf1, 0x9e, 0x4b),
    };

    pub fn for_dark(dark: bool) -> Palette {
        if dark {
            Palette::DARK
        } else {
            Palette::LIGHT
        }
    }
}

/// Draws the block screen. Every method is cheap and never blocks on the
/// UI: the platform queues the work for its UI thread.
///
/// Requirements for implementations:
/// * An ordinary, **shareable** window: never `NSWindowSharingNone` or
///   `WDA_EXCLUDEFROMCAPTURE`, so the hidden-window check
///   (ARCHITECTURE.md §3.7) doesn't report it, and captures see it.
/// * Opaque, above the browser window, and it must not take focus from the
///   browser (the browser has to stay in front for the agent to read it).
pub trait BlockScreen: Send {
    /// Cover `over` for `host`, with what the member `chosen` to see there
    /// (§9.1; empty for the plain block screen). Called again on every poll
    /// while the site stays blocked, so it also moves and resizes the
    /// window, and takes a new choice or a new day's picture.
    fn show(&mut self, host: &str, over: &BrowserWindow, chosen: &Chosen) -> Result<()>;

    /// Take the block screen away. Harmless when it isn't shown.
    fn hide(&mut self);

    /// How many times **Go back** was used since the last call. The
    /// implementation has already sent the browser its Back shortcut.
    fn take_went_back(&mut self) -> u32;

    /// Close the front tab of `over`, with the browser's own Close Tab
    /// shortcut. The agent asks for this when **Go back** was pressed and
    /// the tab stayed where it was: a tab another app opened on the blocked
    /// site has nothing to go back to, and the block screen covers the tab
    /// strip, so the member could not close it themselves. Never called
    /// unless the blocked tab was in front at the last sample.
    fn close_tab(&mut self, over: &BrowserWindow) {
        let _ = over;
    }

    /// How many times **Reach out to my allies…** was pressed since the
    /// last call. The agent then asks, as the status menu's item does;
    /// nothing is sent from the block screen itself.
    fn take_reach_out(&mut self) -> u32 {
        0
    }
}

impl<T: BlockScreen + ?Sized> BlockScreen for Box<T> {
    fn show(&mut self, host: &str, over: &BrowserWindow, chosen: &Chosen) -> Result<()> {
        (**self).show(host, over, chosen)
    }
    fn hide(&mut self) {
        (**self).hide();
    }
    fn take_went_back(&mut self) -> u32 {
        (**self).take_went_back()
    }
    fn close_tab(&mut self, over: &BrowserWindow) {
        (**self).close_tab(over);
    }
    fn take_reach_out(&mut self) -> u32 {
        (**self).take_reach_out()
    }
}

/// For a platform with no block screen yet (and tests): shows nothing.
#[derive(Debug, Default, Clone, Copy)]
pub struct NoBlockScreen;

impl BlockScreen for NoBlockScreen {
    fn show(&mut self, _host: &str, _over: &BrowserWindow, _chosen: &Chosen) -> Result<()> {
        Ok(())
    }
    fn hide(&mut self) {}
    fn take_went_back(&mut self) -> u32 {
        0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn words() {
        assert_eq!(headline("example.com"), "You chose to block example.com.");
        assert!(!BODY.contains("  "), "{BODY}");
        assert_eq!(REACH_OUT, "Reach out to my allies\u{2026}");
    }

    /// Every text colour is readable on what it sits on (WCAG AA, 4.5:1),
    /// as in the web app.
    #[test]
    fn the_palettes_are_readable() {
        fn lum(c: Rgb) -> f64 {
            let ch = |v: u8| {
                let s = f64::from(v) / 255.0;
                if s <= 0.04045 {
                    s / 12.92
                } else {
                    ((s + 0.055) / 1.055).powf(2.4)
                }
            };
            0.2126 * ch(c.0) + 0.7152 * ch(c.1) + 0.0722 * ch(c.2)
        }
        fn contrast(a: Rgb, b: Rgb) -> f64 {
            let (x, y) = (lum(a), lum(b));
            (x.max(y) + 0.05) / (x.min(y) + 0.05)
        }
        for p in [Palette::LIGHT, Palette::DARK] {
            for on in [p.bg, p.surface, p.surface_hover] {
                assert!(contrast(p.text, on) >= 4.5, "{p:?}");
                assert!(contrast(p.muted, on) >= 4.5, "{p:?}");
            }
            assert!(contrast(p.accent_text, p.accent) >= 4.5, "{p:?}");
            assert!(contrast(p.accent_text, p.accent_hover) >= 4.5, "{p:?}");
        }
    }

    #[test]
    fn the_words_label_and_attribution() {
        assert_eq!(WORDS_LABEL, "Words you chose for this moment");
        assert_eq!(
            attribution("1 Corinthians 10:13", "BSB").as_deref(),
            Some("1 Corinthians 10:13 \u{b7} BSB")
        );
        assert_eq!(
            attribution("Psalm 46:10", "").as_deref(),
            Some("Psalm 46:10")
        );
        assert_eq!(attribution("", "KJV").as_deref(), Some("KJV"));
        assert_eq!(attribution("", ""), None);
    }

    #[test]
    fn no_passage_is_no_words() {
        assert_eq!(Words::new("", "Psalm 46:10", "BSB"), None);
        let w = Words::new("Be still, and know.", "", "").unwrap();
        assert_eq!(w.attribution(), None);
        assert!(Chosen::default().is_empty());
        assert!(!Chosen {
            words: Some(w),
            art: None
        }
        .is_empty());
    }

    /// Nothing that might go to a log prints the member's words.
    #[test]
    fn debug_never_prints_the_passage() {
        let chosen = Chosen {
            words: Words::new("Secret words of mine", "Ref 1:1", "SRC"),
            art: Some(Art {
                jpeg: &[0xff, 0xd8],
                caption: "Title \u{b7} Artist, 1513".into(),
                alt: "A knight on a horse.".into(),
            }),
        };
        let printed = format!("{chosen:?}");
        assert!(!printed.contains("Secret"), "{printed}");
        assert!(!printed.contains("Ref 1:1"), "{printed}");
        assert!(printed.contains("passage_chars: 20"), "{printed}");
    }

    /// The picture is shown beside the card only when both fit: 872 by 458
    /// with the margins.
    #[test]
    fn the_picture_needs_room_for_card_and_plate() {
        assert_eq!(PLATE_WIDTH, 272.0);
        assert_eq!(PLATE_HEIGHT, 410.0);
        assert_eq!(ART_WIDTH * 4.0, ART_HEIGHT * 3.0, "3:4 portrait");
        assert!(show_art(872.0, 458.0));
        assert!(show_art(1440.0, 900.0));
        assert!(!show_art(871.0, 900.0), "too narrow");
        assert!(!show_art(1440.0, 457.0), "too short");
        // The fallback window of the probes and the tests' 800 by 600.
        assert!(!show_art(800.0, 600.0));
    }

    #[test]
    fn the_passage_steps_down_until_the_card_fits() {
        assert_eq!(passage_size(|_| true), PASSAGE_SIZES[0]);
        assert_eq!(passage_size(|s| s <= 16.0), 16.0);
        assert_eq!(passage_size(|_| false), 13.0, "the smallest, at worst");
        assert!(PASSAGE_SIZES.windows(2).all(|w| w[0] > w[1]));
    }

    /// The caption is readable on the plate, in both themes alike.
    #[test]
    fn the_caption_is_readable_on_the_plate() {
        fn lum(c: Rgb) -> f64 {
            let ch = |v: u8| {
                let s = f64::from(v) / 255.0;
                if s <= 0.04045 {
                    s / 12.92
                } else {
                    ((s + 0.055) / 1.055).powf(2.4)
                }
            };
            0.2126 * ch(c.0) + 0.7152 * ch(c.1) + 0.0722 * ch(c.2)
        }
        let (a, b) = (lum(CAPTION), lum(PLATE));
        assert!((a.max(b) + 0.05) / (a.min(b) + 0.05) >= 4.5);
    }

    #[test]
    fn usable_rects() {
        assert!(ScreenRect::new(-1200.0, 30.0, 800.0, 600.0).is_usable());
        assert!(!ScreenRect::new(0.0, 0.0, 0.0, 600.0).is_usable());
        assert!(!ScreenRect::new(f64::NAN, 0.0, 10.0, 10.0).is_usable());
    }
}
