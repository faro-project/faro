//! The block screen on a Mac (docs/BLOCKING.md §9): a borderless, opaque
//! AppKit window over the browser window's frame, one level above it, in
//! Faro's look (the web app's `app.css`, the same card as on Windows): the
//! lighthouse and "Blocked by Faro", "You chose to block example.com.", a
//! line saying a heavier day doesn't have to be carried alone, and two
//! buttons. **Go back** sends the browser its own Back shortcut (⌘[).
//! **Reach out to my allies…** is counted for the agent, which opens the
//! status menu's reach-out question ([`BlockScreen::take_reach_out`]).
//!
//! # The member's words and picture
//!
//! When the member chose them (docs/BLOCKING.md §9.1, [`Chosen`]): under
//! the body, "Words you chose for this moment", the passage in the system's
//! serif design (New York, through `NSFontDescriptorSystemDesignSerif`; the
//! system font if there is none) wrapping to the card's width, and the
//! reference and source under it. Plain text only: each is a label's
//! string value, never an attributed string. The card grows to hold them;
//! when the passage would push the card past the window, the passage steps
//! down through [`PASSAGE_SIZES`] to the largest size that fits (13 points
//! at the least). The day's picture, decoded from its JPEG by `NSImage`,
//! stands beside the card on a graphite plate with its caption under it,
//! when [`show_art`] says the window is wide and tall enough for both; its
//! accessibility description is the picture's `alt`. Without a choice the
//! block screen is as it always was.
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
//! bar. The key is the one that types `[` on the keyboard layout in use
//! ([`crate::keyboard`]), or the ANSI `[` key by position on a layout that
//! has no key for it: that is where Safari, Chrome, Edge, Brave, Arc and
//! Firefox have Back on a US layout, and other layouts need a real check
//! (BLOCKING.md §16 K8's list of what to try on devices). Sent to a
//! LibreWolf window that was not in front, it went back four times out of
//! six: with the browser in front, as it is under the block screen, it has
//! not been tried.
//!
//! A tab another app opened has nothing to go back to. The agent sees that
//! the tab stayed where it was and asks for [`BlockScreen::close_tab`]: ⌘W,
//! sent the same way, on the key that types `W` on the layout in use
//! (AZERTY has it where a US keyboard has Z, Dvorak where it has the
//! comma).

use std::cell::{Cell, RefCell};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::Arc;

use dispatch2::DispatchQueue;
use objc2::rc::Retained;
use objc2::runtime::AnyObject;
use objc2::{
    define_class, msg_send, sel, AnyThread, DefinedClass, MainThreadMarker, MainThreadOnly,
};
use objc2_app_kit::{
    NSAppearanceNameAqua, NSAppearanceNameDarkAqua, NSApplication, NSBackingStoreType, NSBox,
    NSBoxType, NSButton, NSColor, NSFloatingWindowLevel, NSFont, NSFontDescriptorSystemDesignSerif,
    NSFontWeightMedium, NSFontWeightRegular, NSFontWeightSemibold, NSImage, NSImageView, NSPanel,
    NSScreen, NSTextField, NSTitlePosition, NSView, NSWindowCollectionBehavior, NSWindowStyleMask,
};
use objc2_core_graphics::{CGEvent, CGEventFlags};
use objc2_foundation::{
    NSArray, NSData, NSObject, NSObjectProtocol, NSPoint, NSRect, NSSize, NSString,
};

use faro_platform::{
    block_screen::{
        self, headline, passage_size, show_art, Palette, Rgb, AFTER_ART, ART_GAP, ART_HEIGHT,
        ART_WIDTH, BEFORE_WORDS, BODY, CAPTION, EYEBROW, GO_BACK, PASSAGE_SIZES, PLATE,
        PLATE_PADDING, PLATE_RADIUS, PLATE_WIDTH, REACH_OUT, SIZE_ATTRIBUTION, SIZE_CAPTION,
        SIZE_WORDS_LABEL, WORDS_GAP, WORDS_LABEL,
    },
    Art, BlockScreen, BrowserWindow, Chosen, Placement, PlatformError, Result, ScreenRect,
};

use crate::keyboard;

/// `kVK_ANSI_LeftBracket`: where `[` is on a US layout, for a layout with
/// no key for it ([`keyboard::key_for`]).
const KEY_LEFT_BRACKET: u16 = 33;

/// `kVK_ANSI_W`: where `W` is on a US layout, likewise.
const KEY_W: u16 = 13;

/// Longest the headline's host may be, so a hostile name can't fill the
/// screen. (A DNS name is at most 253 bytes.)
const MAX_HOST_CHARS: usize = 253;

// The layout, in points, the same as the Windows block screen's at 96 DPI.
// The card follows the web app's: small radii, hairline borders, and a beam
// of Faro amber along its top edge.
const CARD_MAX_WIDTH: f64 = block_screen::CARD_MAX_WIDTH;
const OUTER_MARGIN: f64 = block_screen::OUTER_MARGIN;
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
    fn show(&mut self, host: &str, over: &BrowserWindow, chosen: &Chosen) -> Result<()> {
        if !over.frame.is_usable() {
            return Err(PlatformError::Unavailable(
                "the browser window has no usable frame".into(),
            ));
        }
        let host: String = host.chars().take(MAX_HOST_CHARS).collect();
        let (window, placement, shared) = (*over, self.placement, self.shared.clone());
        let chosen = chosen.clone();
        DispatchQueue::main().exec_async(move || {
            let Some(mtm) = MainThreadMarker::new() else {
                return;
            };
            WINDOW.with(|w| {
                w.borrow_mut()
                    .get_or_insert_with(|| BlockWindow::new(mtm, shared))
                    .show(mtm, &host, &window, placement, &chosen);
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

    fn close_tab(&mut self, over: &BrowserWindow) {
        let pid = i32::try_from(over.pid).unwrap_or(0);
        // The keyboard layout is read on the main thread.
        DispatchQueue::main().exec_async(move || {
            if let Some(mtm) = MainThreadMarker::new() {
                send_command_key(pid, keyboard::key_for(mtm, 'w').unwrap_or(KEY_W));
            }
        });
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
            // An action method runs on the main thread.
            let key = MainThreadMarker::new()
                .and_then(|mtm| keyboard::key_for(mtm, '['))
                .unwrap_or(KEY_LEFT_BRACKET);
            send_command_key(self.ivars().pid.get(), key);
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

/// ⌘ and `key` to the browser's process: ⌘[ for Back, ⌘W to close its
/// front tab.
fn send_command_key(pid: i32, key: u16) {
    if pid <= 0 {
        return;
    }
    for down in [true, false] {
        if let Some(event) = CGEvent::new_keyboard_event(None, key, down) {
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

/// The system font of `size` in its serif design (New York), or the system
/// font itself where there is no serif design.
fn serif(size: f64) -> Retained<NSFont> {
    let base = NSFont::systemFontOfSize(size);
    // SAFETY: reads AppKit's constant design name.
    let design = unsafe { NSFontDescriptorSystemDesignSerif };
    base.fontDescriptor()
        .fontDescriptorWithDesign(design)
        .and_then(|d| NSFont::fontWithDescriptor_size(&d, size))
        .unwrap_or(base)
}

/// A label that wraps, in the system font of `size`, never selectable.
fn wrapping_label(mtm: MainThreadMarker, size: f64) -> Retained<NSTextField> {
    let label = NSTextField::wrappingLabelWithString(&NSString::from_str(""), mtm);
    // SAFETY: reads AppKit's constant font weight.
    let regular = unsafe { NSFontWeightRegular };
    label.setFont(Some(&NSFont::systemFontOfSize_weight(size, regular)));
    label.setSelectable(false);
    label
}

/// Set `label`'s text, plain, if it changed.
fn set_text(label: &NSTextField, text: &str) {
    let text = NSString::from_str(text);
    if label.stringValue() != text {
        label.setStringValue(&text);
    }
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
    /// The member's words: [`WORDS_LABEL`], the passage in the serif face,
    /// and the reference and source. Hidden without words.
    words_label: Retained<NSTextField>,
    passage: Retained<NSTextField>,
    attribution: Retained<NSTextField>,
    /// The serif fonts made so far, by size, so stepping down doesn't make
    /// them again on every show.
    serif: RefCell<Vec<(f64, Retained<NSFont>)>>,
    /// The day's picture on its plate, with the caption. Hidden without a
    /// picture, or when the window has no room for it.
    plate: Retained<NSBox>,
    picture: Retained<NSImageView>,
    caption: Retained<NSTextField>,
    /// What the member chose, as last applied to the views.
    chosen: RefCell<Chosen>,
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
        let words_label = wrapping_label(mtm, SIZE_WORDS_LABEL);
        words_label.setStringValue(&NSString::from_str(WORDS_LABEL));
        let passage = NSTextField::wrappingLabelWithString(&NSString::from_str(""), mtm);
        passage.setFont(Some(&serif(PASSAGE_SIZES[0])));
        passage.setSelectable(false);
        let attribution = wrapping_label(mtm, SIZE_ATTRIBUTION);
        let plate = shape(mtm, PLATE_RADIUS);
        plate.setFillColor(&ns(PLATE));
        let picture = NSImageView::new(mtm);
        let caption = wrapping_label(mtm, SIZE_CAPTION);
        // On the graphite plate in either appearance.
        caption.setTextColor(Some(&ns(CAPTION)));
        for v in [&*words_label, &*passage, &*attribution, &*caption] {
            v.setHidden(true);
        }
        plate.setHidden(true);
        picture.setHidden(true);

        if let Some(content) = panel.contentView() {
            let content: &NSView = &content;
            // In drawing order: the card over its beam, then what is on it.
            content.addSubview(&beam);
            content.addSubview(&card);
            content.addSubview(&icon);
            content.addSubview(&eyebrow);
            content.addSubview(&headline);
            content.addSubview(&body);
            content.addSubview(&words_label);
            content.addSubview(&passage);
            content.addSubview(&attribution);
            content.addSubview(&plate);
            content.addSubview(&picture);
            content.addSubview(&caption);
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
            words_label,
            passage,
            attribution,
            serif: RefCell::new(Vec::new()),
            plate,
            picture,
            caption,
            chosen: RefCell::new(Chosen::default()),
            target,
            dark: Cell::new(None),
        }
    }

    /// The serif font of `size`, made once.
    fn serif(&self, size: f64) -> Retained<NSFont> {
        let mut fonts = self.serif.borrow_mut();
        if let Some((_, f)) = fonts.iter().find(|(s, _)| *s == size) {
            return f.clone();
        }
        let f = serif(size);
        fonts.push((size, f.clone()));
        f
    }

    /// Put what the member chose into the views, if it changed. Whether
    /// each is shown is decided by [`Self::place`].
    fn choose(&self, chosen: &Chosen) {
        if *self.chosen.borrow() == *chosen {
            return;
        }
        let old_art = self.chosen.borrow().art.clone();
        if let Some(words) = &chosen.words {
            set_text(&self.passage, &words.passage);
            set_text(&self.attribution, &words.attribution().unwrap_or_default());
        } else {
            set_text(&self.passage, "");
            set_text(&self.attribution, "");
        }
        if chosen.art != old_art {
            self.set_art(chosen.art.as_ref());
        }
        *self.chosen.borrow_mut() = chosen.clone();
    }

    fn set_art(&self, art: Option<&Art>) {
        let image = art.and_then(|a| {
            let image = NSImage::initWithData(NSImage::alloc(), &NSData::with_bytes(a.jpeg))?;
            image.setAccessibilityDescription(Some(&NSString::from_str(&a.alt)));
            Some(image)
        });
        self.picture.setImage(image.as_deref());
        set_text(&self.caption, art.map_or("", |a| a.caption.as_str()));
    }

    fn show(
        &self,
        mtm: MainThreadMarker,
        host: &str,
        over: &BrowserWindow,
        p: Placement,
        chosen: &Chosen,
    ) {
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
        self.choose(chosen);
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
        self.words_label.setTextColor(Some(&ns(p.muted)));
        self.passage.setTextColor(Some(&ns(p.text)));
        self.attribution.setTextColor(Some(&ns(p.muted)));
        self.go_back.colour(p.accent, None, p.accent_text);
        self.reach_out
            .colour(p.surface, Some(p.border_strong), p.text);
    }

    /// What there is to lay out besides the card's own parts.
    fn parts(&self, size: NSSize) -> Parts {
        let chosen = self.chosen.borrow();
        let has_picture = chosen.art.is_some() && self.picture.image().is_some();
        Parts {
            words: chosen.words.is_some(),
            attribution: chosen
                .words
                .as_ref()
                .is_some_and(|w| w.attribution().is_some()),
            art: has_picture && show_art(size.width, size.height),
        }
    }

    /// Lay the card out in a content view of `size`.
    fn place(&self, size: NSSize) {
        let parts = self.parts(size);
        let l = Layout::new(size.width, size.height, parts, self);
        let flip = |r: NSRect| flipped(r, size.height);
        if let Some(w) = &l.words {
            self.passage.setFont(Some(&self.serif(w.size)));
            self.words_label.setFrame(flip(w.label));
            self.passage.setFrame(flip(w.passage));
            if let Some(a) = w.attribution {
                self.attribution.setFrame(flip(a));
            }
        }
        self.words_label.setHidden(l.words.is_none());
        self.passage.setHidden(l.words.is_none());
        self.attribution
            .setHidden(l.words.as_ref().is_none_or(|w| w.attribution.is_none()));
        if let Some(a) = &l.art {
            self.plate.setFrame(flip(a.plate));
            self.picture.setFrame(flip(a.picture));
            if let Some(image) = self.picture.image() {
                // Drawn at the picture's frame, whatever size the JPEG says
                // it is.
                image.setSize(a.picture.size);
            }
            self.caption.setFrame(flip(a.caption));
        }
        let art_views: [&NSView; 3] = [&self.plate, &self.picture, &self.caption];
        for v in art_views {
            v.setHidden(l.art.is_none());
        }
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
    /// The member's words: the label's height, the passage's at a width in
    /// the serif face of `size`, and the attribution's at a width.
    fn words_label_height(&self, width: f64) -> f64;
    fn passage_height(&self, width: f64, size: f64) -> f64;
    fn attribution_height(&self, width: f64) -> f64;
    /// The picture's caption at a width.
    fn caption_height(&self, width: f64) -> f64;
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
    fn words_label_height(&self, width: f64) -> f64 {
        wrapped_height(&self.words_label, width)
    }
    fn passage_height(&self, width: f64, size: f64) -> f64 {
        self.passage.setFont(Some(&self.serif(size)));
        wrapped_height(&self.passage, width)
    }
    fn attribution_height(&self, width: f64) -> f64 {
        wrapped_height(&self.attribution, width)
    }
    fn caption_height(&self, width: f64) -> f64 {
        wrapped_height(&self.caption, width)
    }
}

/// What a layout holds besides the card's own parts.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct Parts {
    /// The member's words, and the line under them.
    words: bool,
    attribution: bool,
    /// The picture, beside the card (only when [`show_art`] says so).
    art: bool,
}

/// Where the member's words go on the card, and the passage's size.
#[derive(Debug, Clone, Copy, PartialEq)]
struct WordsLayout {
    label: NSRect,
    passage: NSRect,
    attribution: Option<NSRect>,
    size: f64,
}

/// Where the picture's plate, the picture and its caption go.
#[derive(Debug, Clone, Copy, PartialEq)]
struct ArtLayout {
    plate: NSRect,
    picture: NSRect,
    caption: NSRect,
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
    words: Option<WordsLayout>,
    art: Option<ArtLayout>,
    go_back: NSRect,
    reach_out: NSRect,
}

fn rect(x: f64, y: f64, w: f64, h: f64) -> NSRect {
    NSRect::new(NSPoint::new(x, y), NSSize::new(w, h))
}

impl Layout {
    /// The card centred in a `w` by `h` view. The buttons sit side by side,
    /// or stacked at full width when they don't fit. With the member's
    /// words, they go between the body and the buttons and the card grows
    /// to hold them, the passage stepping down in size until the card fits
    /// the view (or is at the smallest). With the picture, the card and the
    /// plate are centred side by side, each centred top to bottom.
    fn new(w: f64, h: f64, parts: Parts, measure: &impl Measure) -> Layout {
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
        let plain_h = BEAM
            + 2.0 * PADDING
            + ICON
            + AFTER_EYEBROW
            + headline_h
            + AFTER_HEADLINE
            + body_h
            + AFTER_BODY
            + buttons_h;
        // The member's words: (label, passage size, passage, attribution)
        // heights, and all they add to the card.
        let words = parts.words.then(|| {
            let label_h = measure.words_label_height(inner);
            let attribution_h = if parts.attribution {
                WORDS_GAP + measure.attribution_height(inner)
            } else {
                0.0
            };
            let around = BEFORE_WORDS + label_h + WORDS_GAP + attribution_h;
            let room = h - 2.0 * OUTER_MARGIN;
            let size =
                passage_size(|size| plain_h + around + measure.passage_height(inner, size) <= room);
            // Measured last at the size chosen.
            let passage_h = measure.passage_height(inner, size);
            (label_h, size, passage_h, attribution_h, around + passage_h)
        });
        let card_h = plain_h + words.map_or(0.0, |w| w.4);
        let group_w = if parts.art {
            card_w + ART_GAP + PLATE_WIDTH
        } else {
            card_w
        };
        let left = ((w - group_w) / 2.0).floor();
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
        y += body_h;
        let words = words.map(|(label_h, size, passage_h, attribution_h, _)| {
            y += BEFORE_WORDS;
            let label = rect(x, y, inner, label_h);
            y += label_h + WORDS_GAP;
            let passage = rect(x, y, inner, passage_h);
            y += passage_h;
            let attribution = parts.attribution.then(|| {
                let r = rect(x, y + WORDS_GAP, inner, attribution_h - WORDS_GAP);
                y += attribution_h;
                r
            });
            WordsLayout {
                label,
                passage,
                attribution,
                size,
            }
        });
        y += AFTER_BODY;
        let (go_back, reach_out) = if side_by_side {
            let a = rect(x, y, back_w, BUTTON_HEIGHT);
            (a, rect(x + back_w + BUTTON_GAP, y, reach_w, BUTTON_HEIGHT))
        } else {
            (
                rect(x, y, inner, BUTTON_HEIGHT),
                rect(x, y + BUTTON_HEIGHT + BUTTON_GAP, inner, BUTTON_HEIGHT),
            )
        };
        let art = parts.art.then(|| {
            let caption_h = measure.caption_height(ART_WIDTH);
            let plate_h = PLATE_PADDING + ART_HEIGHT + AFTER_ART + caption_h + PLATE_PADDING;
            let plate = rect(
                left + card_w + ART_GAP,
                ((h - plate_h) / 2.0).max(0.0).floor(),
                PLATE_WIDTH,
                plate_h,
            );
            let picture = rect(
                plate.origin.x + PLATE_PADDING,
                plate.origin.y + PLATE_PADDING,
                ART_WIDTH,
                ART_HEIGHT,
            );
            let caption = rect(
                picture.origin.x,
                picture.origin.y + ART_HEIGHT + AFTER_ART,
                ART_WIDTH,
                caption_h,
            );
            ArtLayout {
                plate,
                picture,
                caption,
            }
        });
        Layout {
            card,
            icon,
            eyebrow,
            headline,
            body,
            words,
            art,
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
        fn words_label_height(&self, _width: f64) -> f64 {
            16.0
        }
        /// 60 characters a line at 20 points, more at smaller sizes, and
        /// a line as high as the size and a half: a 600-character passage
        /// is 10 lines of 30 at the largest size.
        fn passage_height(&self, width: f64, size: f64) -> f64 {
            let per_line = (width / (size * 0.38)).floor().max(1.0);
            (600.0 / per_line).ceil() * (size * 1.5).ceil()
        }
        fn attribution_height(&self, _width: f64) -> f64 {
            16.0
        }
        fn caption_height(&self, _width: f64) -> f64 {
            32.0
        }
    }

    const PLAIN: Parts = Parts {
        words: false,
        attribution: false,
        art: false,
    };
    const WORDS: Parts = Parts {
        words: true,
        attribution: true,
        art: false,
    };

    fn inside(inner: NSRect, outer: NSRect) -> bool {
        inner.origin.x >= outer.origin.x
            && inner.origin.y >= outer.origin.y
            && inner.origin.x + inner.size.width <= outer.origin.x + outer.size.width
            && inner.origin.y + inner.size.height <= outer.origin.y + outer.size.height
    }

    #[test]
    fn a_wide_window_centres_the_card_with_the_buttons_side_by_side() {
        let l = Layout::new(1000.0, 700.0, PLAIN, &Fixed);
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
        let l = Layout::new(360.0, 700.0, PLAIN, &Fixed);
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
        let l = Layout::new(1000.0, 100.0, PLAIN, &Fixed);
        assert_eq!(l.card.origin.y, 0.0);
    }

    /// The member's words go between the body and the buttons, inside the
    /// card, and the card grows to hold them.
    #[test]
    fn the_words_grow_the_card_between_the_body_and_the_buttons() {
        let plain = Layout::new(1000.0, 1200.0, PLAIN, &Fixed);
        let l = Layout::new(1000.0, 1200.0, WORDS, &Fixed);
        assert!(plain.words.is_none() && plain.art.is_none());
        let w = l.words.expect("the words");
        assert_eq!(w.size, PASSAGE_SIZES[0], "room for the largest size");
        let attribution = w.attribution.expect("the attribution");
        for r in [w.label, w.passage, attribution, l.go_back, l.reach_out] {
            assert!(inside(r, l.card), "{r:?} is outside the card {:?}", l.card);
        }
        assert!(l.body.origin.y + l.body.size.height + BEFORE_WORDS <= w.label.origin.y);
        assert!(w.label.origin.y + w.label.size.height <= w.passage.origin.y);
        assert!(w.passage.origin.y + w.passage.size.height <= attribution.origin.y);
        assert!(attribution.origin.y + attribution.size.height + AFTER_BODY <= l.go_back.origin.y);
        assert_eq!(
            l.card.size.height - plain.card.size.height,
            BEFORE_WORDS + 16.0 + WORDS_GAP + w.passage.size.height + WORDS_GAP + 16.0
        );
        // Without a reference or source, no line for them.
        let l = Layout::new(
            1000.0,
            1200.0,
            Parts {
                attribution: false,
                ..WORDS
            },
            &Fixed,
        );
        assert_eq!(l.words.unwrap().attribution, None);
    }

    /// A long passage in a short window steps down until the card fits,
    /// and is never cut off: at worst the smallest size, from the top.
    #[test]
    fn a_long_passage_steps_down_to_fit_the_window() {
        let roomy = Layout::new(1000.0, 1200.0, WORDS, &Fixed);
        let short = Layout::new(1000.0, 600.0, WORDS, &Fixed);
        let (roomy_w, short_w) = (roomy.words.unwrap(), short.words.unwrap());
        assert_eq!(roomy_w.size, 20.0);
        assert_eq!(short_w.size, 16.0);
        assert!(short.card.size.height <= 600.0 - 2.0 * OUTER_MARGIN);
        assert!(inside(short_w.passage, short.card));
        let tiny = Layout::new(1000.0, 300.0, WORDS, &Fixed);
        assert_eq!(tiny.words.unwrap().size, 13.0);
        assert_eq!(tiny.card.origin.y, 0.0);
    }

    /// The picture's plate stands beside the card, and the two are centred
    /// together.
    #[test]
    fn the_picture_stands_beside_the_card() {
        let l = Layout::new(1200.0, 800.0, Parts { art: true, ..WORDS }, &Fixed);
        let a = l.art.expect("the picture");
        assert_eq!(l.card.size.width, CARD_MAX_WIDTH);
        assert_eq!(a.plate.origin.x, l.card.origin.x + CARD_MAX_WIDTH + ART_GAP);
        let right = 1200.0 - (a.plate.origin.x + a.plate.size.width);
        assert!((l.card.origin.x - right).abs() <= 1.0, "centred together");
        assert!(inside(a.picture, a.plate) && inside(a.caption, a.plate));
        assert_eq!(a.picture.size, NSSize::new(ART_WIDTH, ART_HEIGHT));
        assert!(a.picture.origin.y + a.picture.size.height <= a.caption.origin.y);
        assert!(show_art(1200.0, 800.0));
    }

    #[test]
    fn top_down_rects_flip_for_appkit() {
        let r = flipped(rect(10.0, 20.0, 100.0, 30.0), 200.0);
        assert_eq!(r.origin, NSPoint::new(10.0, 150.0));
        assert_eq!(r.size, NSSize::new(100.0, 30.0));
    }
}
