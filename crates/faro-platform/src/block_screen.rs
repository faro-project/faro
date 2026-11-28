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

/// What the block screen says, in one place so both platforms agree.
pub fn headline(host: &str) -> String {
    format!("Blocked by Faro. You chose to block {host}.")
}

/// The button's label.
pub const GO_BACK: &str = "Go back";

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
        assert_eq!(
            headline("example.com"),
            "Blocked by Faro. You chose to block example.com."
        );
    }

    #[test]
    fn usable_rects() {
        assert!(ScreenRect::new(-1200.0, 30.0, 800.0, 600.0).is_usable());
        assert!(!ScreenRect::new(0.0, 0.0, 0.0, 600.0).is_usable());
        assert!(!ScreenRect::new(f64::NAN, 0.0, 10.0, 10.0).is_usable());
    }
}
