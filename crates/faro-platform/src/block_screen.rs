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
    /// Cover `over` for `host`. Called again on every poll while the site
    /// stays blocked, so it also moves and resizes the window.
    fn show(&mut self, host: &str, over: &BrowserWindow) -> Result<()>;

    /// Take the block screen away. Harmless when it isn't shown.
    fn hide(&mut self);

    /// How many times **Go back** was used since the last call. The
    /// implementation has already sent the browser its Back shortcut.
    fn take_went_back(&mut self) -> u32;

    /// How many times **Reach out to my allies…** was pressed since the
    /// last call. The agent then asks, as the status menu's item does;
    /// nothing is sent from the block screen itself.
    fn take_reach_out(&mut self) -> u32 {
        0
    }
}

impl<T: BlockScreen + ?Sized> BlockScreen for Box<T> {
    fn show(&mut self, host: &str, over: &BrowserWindow) -> Result<()> {
        (**self).show(host, over)
    }
    fn hide(&mut self) {
        (**self).hide();
    }
    fn take_went_back(&mut self) -> u32 {
        (**self).take_went_back()
    }
    fn take_reach_out(&mut self) -> u32 {
        (**self).take_reach_out()
    }
}

/// For a platform with no block screen yet (and tests): shows nothing.
#[derive(Debug, Default, Clone, Copy)]
pub struct NoBlockScreen;

impl BlockScreen for NoBlockScreen {
    fn show(&mut self, _host: &str, _over: &BrowserWindow) -> Result<()> {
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
    fn usable_rects() {
        assert!(ScreenRect::new(-1200.0, 30.0, 800.0, 600.0).is_usable());
        assert!(!ScreenRect::new(0.0, 0.0, 0.0, 600.0).is_usable());
        assert!(!ScreenRect::new(f64::NAN, 0.0, 10.0, 10.0).is_usable());
    }
}
