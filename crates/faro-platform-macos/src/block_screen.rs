//! The block screen on a Mac (docs/BLOCKING.md §9): a borderless, opaque
//! AppKit window over the browser window's frame, one level above it, in
//! Faro's look (the web app's `app.css`, the same card as on Windows): the
//! lighthouse and "Blocked by Faro", "You chose to block example.com.", a
//! line saying a heavier day doesn't have to be carried alone, and two
//! buttons. **Go back** sends the browser its own Back shortcut (⌘[).
//! **Reach out to my allies…** is counted for the agent, which opens the
//! status menu's reach-out question ([`BlockScreen::take_reach_out`]).
//!
//! # Threads
//!
//! AppKit runs on the main thread, where the agent's [`crate::ui::SessionUi`]
//! runs its loop. [`MacBlockScreen`] is `Send`: each call queues its work on
//! the main dispatch queue, in order, and returns. The window and its
//! buttons' target live in a thread-local on the main thread.
//!
//! # The window
//!
//! * An `NSPanel` with the non-activating style: clicking a button must not
//!   make the agent the active app, because the agent finds the front
//!   browser by asking which app is active, and the block screen would
//!   otherwise hide itself.
//! * Opaque, in Faro's colours ([`Palette`]): light, or graphite when the
//!   system appearance is dark, checked again on every `show`. The card is
//!   drawn with custom `NSBox`es (fill, hairline border, small radius) and a
//!   beam of Faro amber along its top edge; each button is a box with a
//!   borderless `NSButton` over it, so the colours are Faro's and not the
//!   system accent's.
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
//! display the window is mostly on instead. Inside the window the card is
//! laid out top-down by [`Layout::new`] and flipped the same way.
//!
//! # Go back
//!
//! ⌘[ goes to the browser's process with `CGEventPostToPid`, which needs the
//! Accessibility permission the agent already has for reading the address
//! bar. The key is the ANSI `[` key by position, which is where Safari,
//! Chrome, Edge, Brave, Arc and Firefox have Back on a US layout; other
//! layouts need a real check (BLOCKING.md §16 K8's list of what to try on
//! devices). Sent to a LibreWolf window that was not in front, it went back
//! four times out of six: with the browser in front, as it is under the
//! block screen, it has not been tried.

use std::cell::{Cell, RefCell};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::Arc;

use dispatch2::DispatchQueue;
use objc2::rc::Retained;
use objc2::runtime::AnyObject;
use objc2::{define_class, msg_send, sel, DefinedClass, MainThreadMarker, MainThreadOnly};
use objc2_app_kit::{
    NSAppearanceNameAqua, NSAppearanceNameDarkAqua, NSApplication, NSBackingStoreType, NSBox,
    NSBoxType, NSButton, NSColor, NSFloatingWindowLevel, NSFont, NSFontWeightMedium,
    NSFontWeightRegular, NSFontWeightSemibold, NSImageView, NSPanel, NSScreen, NSTextField,
    NSTitlePosition, NSView, NSWindowCollectionBehavior, NSWindowStyleMask,
};
use objc2_core_graphics::{CGEvent, CGEventFlags};
use objc2_foundation::{NSArray, NSObject, NSObjectProtocol, NSPoint, NSRect, NSSize, NSString};

use faro_platform::{
    block_screen::{headline, Palette, Rgb, BODY, EYEBROW, GO_BACK, REACH_OUT},
    BlockScreen, BrowserWindow, Chosen, Placement, PlatformError, Result, ScreenRect,
};

/// `kVK_ANSI_LeftBracket`.
const KEY_LEFT_BRACKET: u16 = 33;

/// Longest the headline's host may be, so a hostile name can't fill the
/// screen. (A DNS name is at most 253 bytes.)
const MAX_HOST_CHARS: usize = 253;

// The layout, in points, the same as the Windows block screen's at 96 DPI.
// The card follows the web app's: small radii, hairline borders, and a beam
// of Faro amber along its top edge.
const CARD_MAX_WIDTH: f64 = 520.0;
const OUTER_MARGIN: f64 = 24.0;
const PADDING: f64 = 32.0;
const RADIUS: f64 = 6.0;
const BUTTON_RADIUS: f64 = 4.0;
const BEAM: f64 = 3.0;
const ICON: f64 = 28.0;
const ICON_GAP: f64 = 10.0;
const AFTER_EYEBROW: f64 = 20.0;
const AFTER_HEADLINE: f64 = 10.0;
const AFTER_BODY: f64 = 28.0;
const BUTTON_HEIGHT: f64 = 38.0;
const BUTTON_PAD_X: f64 = 18.0;
const BUTTON_GAP: f64 = 10.0;
const SIZE_EYEBROW: f64 = 13.0;
const SIZE_HEADLINE: f64 = 24.0;
const SIZE_BODY: f64 = 15.0;
const SIZE_BUTTON: f64 = 14.0;

/// What the main-thread button actions and the agent thread share.
#[derive(Debug, Default)]
struct Shared {
    went_back: AtomicU32,
    reach_out: AtomicU32,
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
    fn show(&mut self, host: &str, over: &BrowserWindow, _chosen: &Chosen) -> Result<()> {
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

    fn take_reach_out(&mut self) -> u32 {
        self.shared.reach_out.swap(0, Ordering::SeqCst)
    }
}

thread_local! {
    /// The window, on the main thread, made the first time it is needed.
    static WINDOW: RefCell<Option<BlockWindow>> = const { RefCell::new(None) };
}

struct TargetIvars {
    /// The browser to send Back to.
    pid: Cell<i32>,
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

        // SAFETY: an action method: one object argument, no return value.
        #[unsafe(method(reachOut:))]
        fn reach_out(&self, _sender: Option<&AnyObject>) {
            self.ivars().shared.reach_out.fetch_add(1, Ordering::SeqCst);
        }
    }
);

impl Target {
    fn new(mtm: MainThreadMarker, shared: Arc<Shared>) -> Retained<Self> {
        let this = Self::alloc(mtm).set_ivars(TargetIvars {
            pid: Cell::new(0),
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

/// An sRGB colour for AppKit.
fn ns(c: Rgb) -> Retained<NSColor> {
    let f = |v: u8| f64::from(v) / 255.0;
    NSColor::colorWithSRGBRed_green_blue_alpha(f(c.0), f(c.1), f(c.2), 1.0)
}

/// Whether the system appearance is dark now.
fn is_dark(mtm: MainThreadMarker) -> bool {
    let appearance = NSApplication::sharedApplication(mtm).effectiveAppearance();
    // SAFETY: AppKit's constant appearance names, read-only.
    let (aqua, dark) = unsafe { (NSAppearanceNameAqua, NSAppearanceNameDarkAqua) };
    let names = NSArray::from_slice(&[aqua, dark]);
    appearance
        .bestMatchFromAppearancesWithNames(&names)
        .is_some_and(|n| n.isEqualToString(dark))
}

/// A box drawn by its own fill, border and radius, with no title.
fn shape(mtm: MainThreadMarker, radius: f64) -> Retained<NSBox> {
    let b = NSBox::new(mtm);
    b.setBoxType(NSBoxType::Custom);
    b.setTitlePosition(NSTitlePosition::NoTitle);
    b.setCornerRadius(radius);
    b.setBorderWidth(0.0);
    b
}

/// A button: a shape, and a borderless button over it for the label and
/// the click.
struct Button {
    shape: Retained<NSBox>,
    control: Retained<NSButton>,
}

impl Button {
    fn new(
        mtm: MainThreadMarker,
        label: &str,
        target: &Target,
        action: objc2::runtime::Sel,
    ) -> Self {
        // SAFETY: the action is implemented by `Target`, which the window
        // keeps alive for as long as the button.
        let control = unsafe {
            NSButton::buttonWithTitle_target_action(
                &NSString::from_str(label),
                Some(target),
                Some(action),
                mtm,
            )
        };
        control.setBordered(false);
        // SAFETY: reads AppKit's constant font weight.
        let weight = unsafe { NSFontWeightMedium };
        control.setFont(Some(&NSFont::monospacedSystemFontOfSize_weight(
            SIZE_BUTTON,
            weight,
        )));
        Button {
            shape: shape(mtm, BUTTON_RADIUS),
            control,
        }
    }

    fn add_to(&self, view: &NSView) {
        view.addSubview(&self.shape);
        view.addSubview(&self.control);
    }

    fn set_frame(&self, r: NSRect) {
        self.shape.setFrame(r);
        self.control.setFrame(r);
    }

    /// Filled with `fill`, outlined with `border` if any, labelled in `text`.
    fn colour(&self, fill: Rgb, border: Option<Rgb>, text: Rgb) {
        self.shape.setFillColor(&ns(fill));
        match border {
            Some(b) => {
                self.shape.setBorderColor(&ns(b));
                self.shape.setBorderWidth(1.0);
            }
            None => self.shape.setBorderWidth(0.0),
        }
        self.control.setContentTintColor(Some(&ns(text)));
    }

    /// The label's width.
    fn label_width(&self) -> f64 {
        self.control.fittingSize().width
    }
}

struct BlockWindow {
    panel: Retained<NSPanel>,
    beam: Retained<NSBox>,
    card: Retained<NSBox>,
    icon: Retained<NSImageView>,
    eyebrow: Retained<NSTextField>,
    headline: Retained<NSTextField>,
    body: Retained<NSTextField>,
    go_back: Button,
    reach_out: Button,
    target: Retained<Target>,
    /// The appearance the colours were last set for.
    dark: Cell<Option<bool>>,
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
        // SAFETY: reads AppKit's constant font weights.
        let (regular, semibold) = unsafe { (NSFontWeightRegular, NSFontWeightSemibold) };

        let beam = shape(mtm, RADIUS);
        let card = shape(mtm, RADIUS);
        card.setBorderWidth(1.0);
        // The agent's bundle carries Faro's icon (installers/macos).
        let icon = match NSApplication::sharedApplication(mtm).applicationIconImage() {
            Some(image) => NSImageView::imageViewWithImage(&image, mtm),
            None => NSImageView::new(mtm),
        };
        let eyebrow = NSTextField::labelWithString(&NSString::from_str(EYEBROW), mtm);
        eyebrow.setFont(Some(&NSFont::monospacedSystemFontOfSize_weight(
            SIZE_EYEBROW,
            regular,
        )));
        let headline = NSTextField::wrappingLabelWithString(&NSString::from_str(""), mtm);
        headline.setFont(Some(&NSFont::systemFontOfSize_weight(
            SIZE_HEADLINE,
            semibold,
        )));
        headline.setSelectable(false);
        let body = NSTextField::wrappingLabelWithString(&NSString::from_str(BODY), mtm);
        body.setFont(Some(&NSFont::systemFontOfSize_weight(SIZE_BODY, regular)));
        body.setSelectable(false);
        let go_back = Button::new(mtm, GO_BACK, &target, sel!(goBack:));
        let reach_out = Button::new(mtm, REACH_OUT, &target, sel!(reachOut:));

        if let Some(content) = panel.contentView() {
            let content: &NSView = &content;
            // In drawing order: the card over its beam, then what is on it.
            content.addSubview(&beam);
            content.addSubview(&card);
            content.addSubview(&icon);
            content.addSubview(&eyebrow);
            content.addSubview(&headline);
            content.addSubview(&body);
            go_back.add_to(content);
            reach_out.add_to(content);
        }
        BlockWindow {
            panel,
            beam,
            card,
            icon,
            eyebrow,
            headline,
            body,
            go_back,
            reach_out,
            target,
            dark: Cell::new(None),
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
        let dark = is_dark(mtm);
        if self.dark.get() != Some(dark) {
            self.colour(Palette::for_dark(dark));
            self.dark.set(Some(dark));
        }
        let text = NSString::from_str(&headline(host));
        if self.headline.stringValue() != text {
            self.headline.setStringValue(&text);
        }
        if self.panel.frame() != rect {
            self.panel.setFrame_display(rect, true);
        }
        self.place(rect.size);
        // Never `makeKeyAndOrderFront`: the browser stays the active app.
        self.panel.orderFrontRegardless();
    }

    fn colour(&self, p: Palette) {
        self.panel.setBackgroundColor(Some(&ns(p.bg)));
        self.beam.setFillColor(&ns(p.brand));
        self.card.setFillColor(&ns(p.surface));
        self.card.setBorderColor(&ns(p.border));
        self.eyebrow.setTextColor(Some(&ns(p.muted)));
        self.headline.setTextColor(Some(&ns(p.text)));
        self.body.setTextColor(Some(&ns(p.muted)));
        self.go_back.colour(p.accent, None, p.accent_text);
        self.reach_out
            .colour(p.surface, Some(p.border_strong), p.text);
    }

    /// Lay the card out in a content view of `size`.
    fn place(&self, size: NSSize) {
        let l = Layout::new(size.width, size.height, self);
        let flip = |r: NSRect| flipped(r, size.height);
        self.beam.setFrame(flip(l.card));
        // The card covers its beam but for the beam's height at the top.
        let card = NSRect::new(
            NSPoint::new(l.card.origin.x, l.card.origin.y + BEAM),
            NSSize::new(l.card.size.width, l.card.size.height - BEAM),
        );
        self.card.setFrame(flip(card));
        self.icon.setFrame(flip(l.icon));
        self.eyebrow.setFrame(flip(l.eyebrow));
        self.headline.setFrame(flip(l.headline));
        self.body.setFrame(flip(l.body));
        self.go_back.set_frame(flip(l.go_back));
        self.reach_out.set_frame(flip(l.reach_out));
    }
}

/// What [`Layout::new`] needs measured: the height of the headline and the
/// body at a width, and the width of a button's label.
trait Measure {
    fn headline_height(&self, width: f64) -> f64;
    fn body_height(&self, width: f64) -> f64;
    fn go_back_width(&self) -> f64;
    fn reach_out_width(&self) -> f64;
    fn eyebrow_height(&self) -> f64;
}

/// The height of a wrapping label at `width`.
fn wrapped_height(label: &NSTextField, width: f64) -> f64 {
    label.setPreferredMaxLayoutWidth(width);
    label.fittingSize().height.ceil()
}

impl Measure for BlockWindow {
    fn headline_height(&self, width: f64) -> f64 {
        wrapped_height(&self.headline, width)
    }
    fn body_height(&self, width: f64) -> f64 {
        wrapped_height(&self.body, width)
    }
    fn go_back_width(&self) -> f64 {
        self.go_back.label_width()
    }
    fn reach_out_width(&self) -> f64 {
        self.reach_out.label_width()
    }
    fn eyebrow_height(&self) -> f64 {
        self.eyebrow.fittingSize().height.ceil()
    }
}

/// Where everything goes in a content view, top-down: `origin.y` is the
/// distance from the top. [`flipped`] turns a rect into AppKit's.
#[derive(Debug, Clone, Copy, PartialEq)]
struct Layout {
    card: NSRect,
    icon: NSRect,
    eyebrow: NSRect,
    headline: NSRect,
    body: NSRect,
    go_back: NSRect,
    reach_out: NSRect,
}

fn rect(x: f64, y: f64, w: f64, h: f64) -> NSRect {
    NSRect::new(NSPoint::new(x, y), NSSize::new(w, h))
}

impl Layout {
    /// The card centred in a `w` by `h` view. The buttons sit side by side,
    /// or stacked at full width when they don't fit.
    fn new(w: f64, h: f64, measure: &impl Measure) -> Layout {
        let card_w = CARD_MAX_WIDTH.min(w - 2.0 * OUTER_MARGIN).max(1.0);
        let inner = (card_w - 2.0 * PADDING).max(1.0);
        let headline_h = measure.headline_height(inner);
        let body_h = measure.body_height(inner);
        let back_w = measure.go_back_width() + 2.0 * BUTTON_PAD_X;
        let reach_w = measure.reach_out_width() + 2.0 * BUTTON_PAD_X;
        let side_by_side = back_w + BUTTON_GAP + reach_w <= inner;
        let buttons_h = if side_by_side {
            BUTTON_HEIGHT
        } else {
            2.0 * BUTTON_HEIGHT + BUTTON_GAP
        };
        let card_h = BEAM
            + 2.0 * PADDING
            + ICON
            + AFTER_EYEBROW
            + headline_h
            + AFTER_HEADLINE
            + body_h
            + AFTER_BODY
            + buttons_h;
        let left = ((w - card_w) / 2.0).floor();
        let top = ((h - card_h) / 2.0).max(0.0).floor();
        let card = rect(left, top, card_w, card_h);
        let x = left + PADDING;
        let mut y = top + BEAM + PADDING;
        let icon = rect(x, y, ICON, ICON);
        let eyebrow_x = x + ICON + ICON_GAP;
        let eyebrow_h = measure.eyebrow_height().min(ICON);
        let eyebrow = rect(
            eyebrow_x,
            y + ((ICON - eyebrow_h) / 2.0).floor(),
            (x + inner - eyebrow_x).max(1.0),
            eyebrow_h,
        );
        y += ICON + AFTER_EYEBROW;
        let headline = rect(x, y, inner, headline_h);
        y += headline_h + AFTER_HEADLINE;
        let body = rect(x, y, inner, body_h);
        y += body_h + AFTER_BODY;
        let (go_back, reach_out) = if side_by_side {
            let a = rect(x, y, back_w, BUTTON_HEIGHT);
            (a, rect(x + back_w + BUTTON_GAP, y, reach_w, BUTTON_HEIGHT))
        } else {
            (
                rect(x, y, inner, BUTTON_HEIGHT),
                rect(x, y + BUTTON_HEIGHT + BUTTON_GAP, inner, BUTTON_HEIGHT),
            )
        };
        Layout {
            card,
            icon,
            eyebrow,
            headline,
            body,
            go_back,
            reach_out,
        }
    }
}

/// A top-down rect in a view `height` high as AppKit's (origin bottom-left).
fn flipped(r: NSRect, height: f64) -> NSRect {
    NSRect::new(
        NSPoint::new(r.origin.x, height - r.origin.y - r.size.height),
        r.size,
    )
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
        assert!(s.show("example.com", &w, &Chosen::default()).is_err());
        assert_eq!(s.take_went_back(), 0);
        assert_eq!(s.take_reach_out(), 0);
    }

    /// Text of fixed sizes: a headline line is 30 high, a body line 20, and
    /// each wraps at 300 points.
    struct Fixed;

    impl Measure for Fixed {
        fn headline_height(&self, width: f64) -> f64 {
            if width < 300.0 {
                60.0
            } else {
                30.0
            }
        }
        fn body_height(&self, width: f64) -> f64 {
            if width < 300.0 {
                60.0
            } else {
                40.0
            }
        }
        fn go_back_width(&self) -> f64 {
            60.0
        }
        fn reach_out_width(&self) -> f64 {
            190.0
        }
        fn eyebrow_height(&self) -> f64 {
            16.0
        }
    }

    fn inside(inner: NSRect, outer: NSRect) -> bool {
        inner.origin.x >= outer.origin.x
            && inner.origin.y >= outer.origin.y
            && inner.origin.x + inner.size.width <= outer.origin.x + outer.size.width
            && inner.origin.y + inner.size.height <= outer.origin.y + outer.size.height
    }

    #[test]
    fn a_wide_window_centres_the_card_with_the_buttons_side_by_side() {
        let l = Layout::new(1000.0, 700.0, &Fixed);
        assert_eq!(l.card.size.width, CARD_MAX_WIDTH);
        assert_eq!(l.card.origin.x, 240.0);
        // Centred top to bottom too.
        let below = 700.0 - (l.card.origin.y + l.card.size.height);
        assert!((l.card.origin.y - below).abs() <= 1.0);
        // Side by side, Go back first.
        assert_eq!(l.go_back.origin.y, l.reach_out.origin.y);
        assert!(l.go_back.origin.x + l.go_back.size.width < l.reach_out.origin.x);
        for r in [
            l.icon,
            l.eyebrow,
            l.headline,
            l.body,
            l.go_back,
            l.reach_out,
        ] {
            assert!(inside(r, l.card), "{r:?} is outside the card {:?}", l.card);
        }
        // Top to bottom: icon, headline, body, buttons.
        assert!(l.icon.origin.y < l.headline.origin.y);
        assert!(l.headline.origin.y + l.headline.size.height <= l.body.origin.y);
        assert!(l.body.origin.y + l.body.size.height <= l.go_back.origin.y);
    }

    #[test]
    fn a_narrow_window_stacks_the_buttons_at_full_width() {
        let l = Layout::new(360.0, 700.0, &Fixed);
        assert_eq!(l.card.size.width, 360.0 - 2.0 * OUTER_MARGIN);
        assert_eq!(l.go_back.origin.x, l.reach_out.origin.x);
        assert_eq!(l.go_back.size.width, l.card.size.width - 2.0 * PADDING);
        assert!(l.go_back.origin.y + l.go_back.size.height < l.reach_out.origin.y);
        for r in [l.headline, l.body, l.go_back, l.reach_out] {
            assert!(inside(r, l.card));
        }
    }

    #[test]
    fn a_short_window_puts_the_card_at_the_top_rather_than_above_it() {
        let l = Layout::new(1000.0, 100.0, &Fixed);
        assert_eq!(l.card.origin.y, 0.0);
    }

    #[test]
    fn top_down_rects_flip_for_appkit() {
        let r = flipped(rect(10.0, 20.0, 100.0, 30.0), 200.0);
        assert_eq!(r.origin, NSPoint::new(10.0, 150.0));
        assert_eq!(r.size, NSSize::new(100.0, 30.0));
    }
}
