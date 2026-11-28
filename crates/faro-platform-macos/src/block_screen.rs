//! The block screen on a Mac (docs/BLOCKING.md §9): a borderless, opaque
//! AppKit window over the browser window's frame, one level above it, with
//! "Blocked by Faro. You chose to block example.com." and one button, **Go
//! back**, which sends the browser its own Back shortcut (⌘[).
//!
//! # Threads
//!
//! AppKit runs on the main thread, where the agent's [`crate::ui::SessionUi`]
//! runs its loop. [`MacBlockScreen`] is `Send`: each call queues its work on
//! the main dispatch queue, in order, and returns. The window and its
//! button's target live in a thread-local on the main thread.
//!
//! # The window
//!
//! * An `NSPanel` with the non-activating style: clicking **Go back** must
//!   not make the agent the active app, because the agent finds the front
//!   browser by asking which app is active, and the block screen would
//!   otherwise hide itself.
//! * Opaque, with the system's window background, so it reads in light and
//!   dark mode and hides what is under it. Borderless and shadowless.
//! * At `NSFloatingWindowLevel`, one above normal windows (level 0), where
//!   browsers are. It exists only while a browser is in front on a blocked
//!   host, so a floating level never covers another app's window for long.
//!   It joins whichever space is active and may sit over a full-screen
//!   browser.
//! * **Shareable.** It never sets `NSWindowSharingNone`, so the
//!   hidden-window check ([`crate::hidden_windows`], ARCHITECTURE.md §3.7)
//!   doesn't report it and captures show the block screen, not the page.
//!
//! # Placement
//!
//! The browser window's frame comes from Accessibility (`AXPosition` and
//! `AXSize`, top-left origin on the primary display). AppKit's origin is
//! bottom-left, so the window's `y` is flipped against the primary display's
//! height. [`Placement::WholeScreen`] (spike K6's fallback) covers the whole
//! display the window is mostly on instead.
//!
//! # Go back
//!
//! ⌘[ goes to the browser's process with `CGEventPostToPid`, which needs the
//! Accessibility permission the agent already has for reading the address
//! bar. The key is the ANSI `[` key by position, which is where Safari,
//! Chrome, Edge, Brave and Arc have Back on a US layout; other layouts need
//! a real check (BLOCKING.md §16 K8's list of what to try on devices).

use std::cell::RefCell;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::Arc;

use dispatch2::DispatchQueue;
use objc2::rc::Retained;
use objc2::runtime::AnyObject;
use objc2::{define_class, msg_send, sel, DefinedClass, MainThreadMarker, MainThreadOnly};
use objc2_app_kit::{
    NSBackingStoreType, NSButton, NSColor, NSFloatingWindowLevel, NSFont, NSPanel, NSScreen,
    NSTextAlignment, NSTextField, NSView, NSWindowCollectionBehavior, NSWindowStyleMask,
};
use objc2_core_graphics::{CGEvent, CGEventFlags};
use objc2_foundation::{NSObject, NSObjectProtocol, NSPoint, NSRect, NSSize, NSString};

use faro_platform::{
    block_screen::{headline, GO_BACK},
    BlockScreen, BrowserWindow, Placement, PlatformError, Result, ScreenRect,
};

/// `kVK_ANSI_LeftBracket`.
const KEY_LEFT_BRACKET: u16 = 33;

/// Longest the headline's host may be, so a hostile name can't fill the
/// screen. (A DNS name is at most 253 bytes.)
const MAX_HOST_CHARS: usize = 253;

const LABEL_WIDTH: f64 = 640.0;
const LABEL_HEIGHT: f64 = 96.0;
const BUTTON_WIDTH: f64 = 120.0;
const BUTTON_HEIGHT: f64 = 32.0;
const GAP: f64 = 20.0;
const MARGIN: f64 = 24.0;

/// What the main-thread button action and the agent thread share.
#[derive(Debug, Default)]
struct Shared {
    went_back: AtomicU32,
}

/// The block screen. See the module docs.
#[derive(Debug)]
pub struct MacBlockScreen {
    shared: Arc<Shared>,
    placement: Placement,
}

impl MacBlockScreen {
    pub fn new(placement: Placement) -> Self {
        MacBlockScreen {
            shared: Arc::new(Shared::default()),
            placement,
        }
    }
}

impl BlockScreen for MacBlockScreen {
    fn show(&mut self, host: &str, over: &BrowserWindow) -> Result<()> {
        if !over.frame.is_usable() {
            return Err(PlatformError::Unavailable(
                "the browser window has no usable frame".into(),
            ));
        }
        let host: String = host.chars().take(MAX_HOST_CHARS).collect();
        let (window, placement, shared) = (*over, self.placement, self.shared.clone());
        DispatchQueue::main().exec_async(move || {
            let Some(mtm) = MainThreadMarker::new() else {
                return;
            };
            WINDOW.with(|w| {
                w.borrow_mut()
                    .get_or_insert_with(|| BlockWindow::new(mtm, shared))
                    .show(mtm, &host, &window, placement);
            });
        });
        Ok(())
    }

    fn hide(&mut self) {
        DispatchQueue::main().exec_async(|| {
            WINDOW.with(|w| {
                if let Some(w) = w.borrow().as_ref() {
                    w.panel.orderOut(None);
                }
            });
        });
    }

    fn take_went_back(&mut self) -> u32 {
        self.shared.went_back.swap(0, Ordering::SeqCst)
    }
}

thread_local! {
    /// The window, on the main thread, made the first time it is needed.
    static WINDOW: RefCell<Option<BlockWindow>> = const { RefCell::new(None) };
}

struct TargetIvars {
    /// The browser to send Back to.
    pid: std::cell::Cell<i32>,
    shared: Arc<Shared>,
}

define_class!(
    // SAFETY:
    // - NSObject has no subclassing requirements.
    // - `Target` does not implement `Drop`.
    #[unsafe(super = NSObject)]
    #[thread_kind = MainThreadOnly]
    #[name = "FaroBlockScreenTarget"]
    #[ivars = TargetIvars]
    struct Target;

    // SAFETY: NSObjectProtocol has no safety requirements.
    unsafe impl NSObjectProtocol for Target {}

    impl Target {
        // SAFETY: an action method: one object argument, no return value.
        #[unsafe(method(goBack:))]
        fn go_back(&self, _sender: Option<&AnyObject>) {
            send_back(self.ivars().pid.get());
            self.ivars().shared.went_back.fetch_add(1, Ordering::SeqCst);
        }
    }
);

impl Target {
    fn new(mtm: MainThreadMarker, shared: Arc<Shared>) -> Retained<Self> {
        let this = Self::alloc(mtm).set_ivars(TargetIvars {
            pid: std::cell::Cell::new(0),
            shared,
        });
        // SAFETY: NSObject's `init` has this signature.
        unsafe { msg_send![super(this), init] }
    }
}

/// ⌘[ to the browser's process.
fn send_back(pid: i32) {
    if pid <= 0 {
        return;
    }
    for down in [true, false] {
        if let Some(event) = CGEvent::new_keyboard_event(None, KEY_LEFT_BRACKET, down) {
            CGEvent::set_flags(Some(&event), CGEventFlags::MaskCommand);
            CGEvent::post_to_pid(pid, Some(&event));
        }
    }
}

struct BlockWindow {
    panel: Retained<NSPanel>,
    label: Retained<NSTextField>,
    button: Retained<NSButton>,
    target: Retained<Target>,
}

impl BlockWindow {
    fn new(mtm: MainThreadMarker, shared: Arc<Shared>) -> Self {
        let rect = NSRect::new(NSPoint::new(0.0, 0.0), NSSize::new(400.0, 300.0));
        let style = NSWindowStyleMask::Borderless | NSWindowStyleMask::NonactivatingPanel;
        let panel = NSPanel::initWithContentRect_styleMask_backing_defer(
            mtm.alloc(),
            rect,
            style,
            NSBackingStoreType::Buffered,
            false,
        );
        // The panel is ours to keep and close: AppKit must not release it.
        // SAFETY: a plain setter; the Retained keeps the one reference.
        unsafe { panel.setReleasedWhenClosed(false) };
        panel.setOpaque(true);
        panel.setHasShadow(false);
        panel.setBackgroundColor(Some(&NSColor::windowBackgroundColor()));
        panel.setLevel(NSFloatingWindowLevel);
        // The agent is never the active app: a panel hides when its app
        // isn't, unless told not to.
        panel.setHidesOnDeactivate(false);
        panel.setFloatingPanel(true);
        panel.setCollectionBehavior(
            NSWindowCollectionBehavior::MoveToActiveSpace
                | NSWindowCollectionBehavior::FullScreenAuxiliary,
        );
        // Deliberately no `setSharingType`: the default is shareable.

        let target = Target::new(mtm, shared);
        let label = NSTextField::wrappingLabelWithString(&NSString::from_str(""), mtm);
        label.setAlignment(NSTextAlignment::Center);
        label.setFont(Some(&NSFont::boldSystemFontOfSize(22.0)));
        // SAFETY: `goBack:` is implemented by `Target`, which the window
        // keeps alive for as long as the button.
        let button = unsafe {
            NSButton::buttonWithTitle_target_action(
                &NSString::from_str(GO_BACK),
                Some(&*target),
                Some(sel!(goBack:)),
                mtm,
            )
        };
        if let Some(content) = panel.contentView() {
            let content: &NSView = &content;
            content.addSubview(&label);
            content.addSubview(&button);
        }
        BlockWindow {
            panel,
            label,
            button,
            target,
        }
    }

    fn show(&self, mtm: MainThreadMarker, host: &str, over: &BrowserWindow, p: Placement) {
        let screens = NSScreen::screens(mtm);
        let primary_height = screens.iter().next().map_or(0.0, |s| s.frame().size.height);
        let mut rect = cocoa_rect(over.frame, primary_height);
        if p == Placement::WholeScreen {
            if let Some(s) = screens
                .iter()
                .max_by(|a, b| overlap(a.frame(), rect).total_cmp(&overlap(b.frame(), rect)))
            {
                rect = s.frame();
            }
        }
        self.target.ivars().pid.set(over.pid as i32);
        let text = NSString::from_str(&headline(host));
        if self.label.stringValue() != text {
            self.label.setStringValue(&text);
        }
        if self.panel.frame() != rect {
            self.panel.setFrame_display(rect, true);
        }
        self.layout(rect.size);
        // Never `makeKeyAndOrderFront`: the browser stays the active app.
        self.panel.orderFrontRegardless();
    }

    /// The headline and the button, centered.
    fn layout(&self, size: NSSize) {
        let lw = LABEL_WIDTH.min((size.width - 2.0 * MARGIN).max(1.0));
        let total = LABEL_HEIGHT + GAP + BUTTON_HEIGHT;
        let top = (size.height + total) / 2.0;
        let label = NSRect::new(
            NSPoint::new((size.width - lw) / 2.0, top - LABEL_HEIGHT),
            NSSize::new(lw, LABEL_HEIGHT),
        );
        let button = NSRect::new(
            NSPoint::new(
                (size.width - BUTTON_WIDTH) / 2.0,
                top - LABEL_HEIGHT - GAP - BUTTON_HEIGHT,
            ),
            NSSize::new(BUTTON_WIDTH, BUTTON_HEIGHT),
        );
        self.label.setFrame(label);
        self.button.setFrame(button);
    }
}

/// An Accessibility frame (origin top-left of the primary display, `y`
/// down) as an AppKit one (origin bottom-left).
pub fn cocoa_rect(r: ScreenRect, primary_height: f64) -> NSRect {
    NSRect::new(
        NSPoint::new(r.x, primary_height - (r.y + r.height)),
        NSSize::new(r.width, r.height),
    )
}

/// The area `a` and `b` share.
fn overlap(a: NSRect, b: NSRect) -> f64 {
    let w = (a.origin.x + a.size.width).min(b.origin.x + b.size.width) - a.origin.x.max(b.origin.x);
    let h =
        (a.origin.y + a.size.height).min(b.origin.y + b.size.height) - a.origin.y.max(b.origin.y);
    if w > 0.0 && h > 0.0 {
        w * h
    } else {
        0.0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accessibility_frames_are_flipped_for_appkit() {
        // A 800x600 window whose top edge is 30 below the top of a
        // 1000-point-high primary display sits 370 above its bottom.
        let r = cocoa_rect(ScreenRect::new(100.0, 30.0, 800.0, 600.0), 1000.0);
        assert_eq!(r.origin.x, 100.0);
        assert_eq!(r.origin.y, 370.0);
        assert_eq!((r.size.width, r.size.height), (800.0, 600.0));
        // A window on a display above the primary one has a negative `y`
        // in Accessibility coordinates and lands above the primary's top.
        let r = cocoa_rect(ScreenRect::new(0.0, -700.0, 500.0, 600.0), 1000.0);
        assert_eq!(r.origin.y, 1100.0);
    }

    #[test]
    fn overlap_is_the_shared_area() {
        let a = NSRect::new(NSPoint::new(0.0, 0.0), NSSize::new(100.0, 100.0));
        let b = NSRect::new(NSPoint::new(50.0, 50.0), NSSize::new(100.0, 100.0));
        assert_eq!(overlap(a, b), 2500.0);
        let c = NSRect::new(NSPoint::new(200.0, 0.0), NSSize::new(10.0, 10.0));
        assert_eq!(overlap(a, c), 0.0);
    }

    #[test]
    fn a_frame_nobody_can_draw_over_is_refused_without_touching_appkit() {
        let mut s = MacBlockScreen::new(Placement::FollowWindow);
        let w = BrowserWindow {
            pid: 1,
            handle: 0,
            frame: ScreenRect::new(0.0, 0.0, 0.0, 0.0),
        };
        assert!(s.show("example.com", &w).is_err());
        assert_eq!(s.take_went_back(), 0);
    }
}
