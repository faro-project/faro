//! The active browser tab's URL, read through Accessibility
//! (ARCHITECTURE.md §3.3, the fallback until the browser extension exists).
//!
//! # Which browsers
//!
//! Safari, Chrome, Edge, Brave, Arc and the Firefox family (Firefox,
//! LibreWolf, Waterfox and Zen), identified by bundle id
//! ([`Browser::from_bundle_id`]), including their beta and preview builds.
//! Any other browser, or a missing Accessibility permission, gives no
//! browser context, as before.
//!
//! # How
//!
//! Only the Accessibility API, never AppleScript or Apple Events: those need
//! a separate Automation permission for each browser. Every request carries
//! the same short messaging timeout as window titles, and the whole read has
//! a time and size budget, so a hung browser can't stall the agent.
//!
//! 1. From the focused element up to its window: the outermost `AXWebArea`
//!    above it is the page the member is using. Its `AXURL` is the page URL.
//!    This is a handful of requests.
//! 2. Otherwise, a bounded breadth-first walk of the focused window. It
//!    never enters a web area, so it never reads page content. The first
//!    web area with a web URL wins.
//! 3. Failing that, the address field's text. In Safari that is the field
//!    with the identifier `WEB_BROWSER_ADDRESS_AND_SEARCH_FIELD`. In the
//!    Chromium browsers it is the first text field whose text looks like an
//!    address. A focused address field is skipped: it holds what the member
//!    is typing, not the page they are on.
//!
//!    Two limits, both of a context signal only (the frame is still
//!    classified): an unfocused Chromium address field can still hold text
//!    the member typed and left there, which is then taken for the page;
//!    and while the address field has the focus, no URL is read at all, so
//!    a member who leaves it focused gives no browser context. Telling the
//!    two apart needs the page's own `AXURL`, which Chromium only exposes
//!    once its web accessibility tree is on (see below), or the extension.
//!
//! # A page that is slow to answer
//!
//! The page's web area is answered by the page's own process, which is busy
//! while a heavy page loads or runs: in Safari its requests then take longer
//! than the timeout, on and off, for as long as the page is busy. The
//! browser's own interface (the window, the toolbar, the address field)
//! still answers. So a request that times out doesn't end the read:
//!
//! * The walk skips the element that didn't answer and goes on until it
//!   has seen the address field, with a shorter timeout
//!   (`AX_TIMEOUT_AFTER_STALL_SECS`) and at most `MAX_STALLS` times. It
//!   doesn't ask the page again.
//! * The address field's text then stands in for the page. Safari can show
//!   a shorter name there than the page's own (`example.com` for
//!   `www.example.com`), so when the two are the same site the page's own
//!   spelling, remembered from the last read that got it, is kept.
//! * When nothing that answered names a page, the last address read from
//!   the same browser is repeated for up to `HOLD`. After that the read
//!   gives nothing, as before.
//!
//! Without this the tab would come and go with the page's load, and the
//! block screen (BLOCKING.md §9) with it. A read that did get an answer is
//! never overridden: a new tab, a settings page or an address being typed
//! gives no URL at once and clears what was remembered.
//!
//! # The Firefox family
//!
//! Checked with LibreWolf 162 on macOS 27 (issue #81, PARITY.md §7.3).
//!
//! Firefox builds nothing for Accessibility until an assistive app shows
//! up: its window then has no children at all, neither the page nor the
//! address field. It takes a request for the application's own `AXRole` as
//! that sign (apps such as Voice Control never set
//! `AXEnhancedUserInterface`), so when a Firefox window has no address
//! field the read asks for that role, once per read, and the tree is there
//! on a later one. This turns on the same engine VoiceOver uses, for as
//! long as that browser runs, which costs it some memory and CPU. It is the
//! only way to read Firefox on a Mac without an extension, and reading it
//! through UI Automation on Windows does the same. Nothing is set on the
//! browser. A member who has set `accessibility.force_disabled` gets no
//! address and no block screen there.
//!
//! The address field is the combo box whose DOM id is `urlbar-input` (the
//! same id Windows reads). On a Mac the id is in `AXDOMIdentifier`;
//! `AXIdentifier` is read too. Its text omits `https://` while it doesn't
//! have the focus, which [`reduce_address_text`] reads as `https`. The page
//! is an `AXWebArea` under the tab panels, found from the focused element
//! or by the walk, so a focused address field doesn't hide it. If a build
//! exposes the browser's own interface as a web area (its `AXURL` is a
//! `chrome://` address), the walk goes into that one, and only that one,
//! because a page can't have a `chrome://` address.
//!
//! Chromium builds its web accessibility tree only once an assistive app
//! asks for it, so in Chrome, Edge, Brave and Arc step 3 is often the one
//! that answers. We don't set `AXEnhancedUserInterface` or
//! `AXManualAccessibility` to force the tree on: that would change how the
//! member's browser behaves and costs it memory and CPU.
//!
//! # What leaves the agent
//!
//! Only `scheme://host/`, for `http` and `https` pages ([`reduce_url`],
//! shared with Windows and the service in `faro_platform::browser_url`).
//! Domain categorization looks at the host only (`faro_detect`'s
//! `normalize_host`), and so does the report's top-domains list, so the
//! path, query, fragment, port and any user name or password are dropped
//! here. Other schemes (`file:`, `about:`, `chrome:`, `favorites:` and so
//! on) give no URL. The tab title is not sent either: the window title
//! already carries it.
//!
//! # Private windows
//!
//! `incognito` is always `false`. Neither Safari, the Chromium browsers nor
//! Firefox mark a private window in a way Accessibility can read reliably:
//! the only hints are localized labels and window styling. Private windows
//! are not told apart, on purpose (PARITY.md section 4), as on Windows. The browser extension
//! will report private windows; until then, ARCHITECTURE.md §3.3 notes the
//! limit.

use std::collections::VecDeque;
use std::ptr::NonNull;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use objc2::rc::autoreleasepool;
use objc2_application_services::{AXCopyMultipleAttributeOptions, AXError, AXUIElement};
use objc2_core_foundation::{CFArray, CFBoolean, CFRetained, CFString, CFType, CFURL};

pub use faro_platform::browser_url::{reduce_address_text, reduce_url};

use crate::cf;
use crate::foreground::AX_TIMEOUT_SECS;

/// Total time one read may take. Each request is also bounded by
/// [`AX_TIMEOUT_SECS`].
const READ_BUDGET: Duration = Duration::from_millis(500);

/// How long a request may block once one has timed out in this read: what
/// didn't answer is probably the page, and whatever else is asked of it
/// should cost less.
const AX_TIMEOUT_AFTER_STALL_SECS: f32 = 0.1;

/// Requests that may time out in one read before it gives up.
const MAX_STALLS: u32 = 3;

/// How long the last address read from a browser stands in for a read that
/// got no answer. Long enough for a busy page; short enough that a browser
/// that has stopped answering is soon reported as unreadable.
const HOLD: Duration = Duration::from_secs(3);

/// Elements the window walk may visit, and how deep it may go.
const MAX_NODES: usize = 400;
const MAX_DEPTH: usize = 24;

/// Parents followed up from the focused element.
const MAX_PARENTS: usize = 64;

/// Safari's address field.
const SAFARI_ADDRESS_FIELD: &str = "WEB_BROWSER_ADDRESS_AND_SEARCH_FIELD";

/// The Firefox family's address field, as a DOM id.
const FIREFOX_ADDRESS_FIELD: &str = "urlbar-input";

/// A browser whose tab URL we read through Accessibility.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Browser {
    Safari,
    Chrome,
    Edge,
    Brave,
    Arc,
    /// Firefox, LibreWolf, Waterfox and Zen: one engine, one address field.
    Firefox,
}

/// Bundle ids, compared ignoring ASCII case.
const BUNDLE_IDS: &[(&str, Browser)] = &[
    ("com.apple.Safari", Browser::Safari),
    ("com.apple.SafariTechnologyPreview", Browser::Safari),
    ("com.google.Chrome", Browser::Chrome),
    ("com.google.Chrome.beta", Browser::Chrome),
    ("com.google.Chrome.dev", Browser::Chrome),
    ("com.google.Chrome.canary", Browser::Chrome),
    ("com.microsoft.edgemac", Browser::Edge),
    ("com.microsoft.edgemac.Beta", Browser::Edge),
    ("com.microsoft.edgemac.Dev", Browser::Edge),
    ("com.microsoft.edgemac.Canary", Browser::Edge),
    ("com.brave.Browser", Browser::Brave),
    ("com.brave.Browser.beta", Browser::Brave),
    ("com.brave.Browser.nightly", Browser::Brave),
    ("company.thebrowser.Browser", Browser::Arc),
    ("org.mozilla.firefox", Browser::Firefox),
    ("org.mozilla.firefoxdeveloperedition", Browser::Firefox),
    ("org.mozilla.nightly", Browser::Firefox),
    // LibreWolf's id today, and the one its older builds had.
    ("net.librewolf.librewolf", Browser::Firefox),
    ("io.gitlab.librewolf-community.librewolf", Browser::Firefox),
    ("net.waterfox.waterfox", Browser::Firefox),
    ("org.waterfoxproject.waterfox", Browser::Firefox),
    ("app.zen-browser.zen", Browser::Firefox),
    ("org.mozilla.com.zen.browser", Browser::Firefox),
];

impl Browser {
    /// The browser with this bundle id, if it is one we support.
    pub fn from_bundle_id(id: &str) -> Option<Browser> {
        let id = id.trim();
        BUNDLE_IDS
            .iter()
            .find(|(known, _)| known.eq_ignore_ascii_case(id))
            .map(|&(_, b)| b)
    }
}

/// The reduced URL of `browser`'s active tab in the app with `pid`, or
/// `None` if it can't be read (or Accessibility isn't granted).
///
/// [`MacForeground`](crate::MacForeground) calls this for the frontmost
/// app; the `browser_probe` example calls it for any pid.
pub fn tab_url(pid: i32, browser: Browser) -> Option<String> {
    autoreleasepool(|_| tab_url_now(pid, browser))
}

/// See [`tab_url`]. Must run inside an autorelease pool.
pub(crate) fn tab_url_now(pid: i32, browser: Browser) -> Option<String> {
    tab_url_from(pid, browser).0
}

/// [`tab_url`], and where the answer came from. For the `browser_probe`
/// example: the agent uses only the URL.
pub fn tab_url_explained(pid: i32, browser: Browser) -> (Option<String>, Source) {
    autoreleasepool(|_| tab_url_from(pid, browser))
}

fn tab_url_from(pid: i32, browser: Browser) -> (Option<String>, Source) {
    if pid <= 0 {
        return (None, Source::Nothing);
    }
    // SAFETY: AXUIElementCreateApplication accepts any pid; for a positive
    // pid it returns a (possibly dead) element, never null.
    let app = unsafe { AXUIElement::new_application(pid) };
    let mut ax = Ax {
        deadline: Instant::now() + READ_BUDGET,
        stalls: 0,
    };
    let reading = ax.read(&app, browser);
    let mut last = LAST.lock().unwrap_or_else(|e| e.into_inner());
    settle(reading, pid, Instant::now(), &mut last)
}

/// What one read of a browser found.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Reading {
    /// The page's own address: its web area's `AXURL`, reduced.
    Page(String),
    /// The address field's text, reduced: the page gave no address.
    Address(String),
    /// The browser answered, and no web page is showing (a new tab, a
    /// settings page) or its address is being typed.
    Nothing,
    /// Something didn't answer in time, and what did names no page.
    NoAnswer,
}

/// Where [`tab_url_explained`]'s answer came from.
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

/// The last address read, for [`settle`].
#[derive(Debug, Clone, PartialEq, Eq)]
struct Last {
    pid: i32,
    url: String,
    /// It was the page's own address, not the address field's text.
    from_page: bool,
    at: Instant,
}

/// One for the process: the agent reads only the browser in front.
static LAST: Mutex<Option<Last>> = Mutex::new(None);

/// The URL to report for `reading`, given the last one (see "A page that
/// is slow to answer" in the module docs). Pure: `now` comes from the
/// caller.
fn settle(
    reading: Reading,
    pid: i32,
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
fn same_site(a: &str, b: &str) -> bool {
    fn site(url: &str) -> Option<&str> {
        let host = url.split_once("://")?.1.trim_end_matches('/');
        Some(host.strip_prefix("www.").unwrap_or(host))
    }
    site(a).is_some_and(|s| Some(s) == site(b))
}

/// A request timed out, or the read is out of time ([`Ax::gave_up`] tells
/// which).
struct Stop;

/// What one element told us.
struct Node {
    role: Option<String>,
    children: Vec<CFRetained<AXUIElement>>,
}

/// What the walk of a window found.
#[derive(Default)]
struct Found {
    /// The first web area's web URL, reduced.
    page: Option<String>,
    /// The address field's text, reduced, unless it has the focus.
    address: Option<String>,
    /// Safari and the Firefox family: the address field itself was seen,
    /// with or without the focus.
    address_field: bool,
    /// An element didn't answer in time.
    stalled: bool,
}

struct Ax {
    deadline: Instant,
    /// Requests that timed out in this read.
    stalls: u32,
}

impl Ax {
    fn read(&mut self, app: &AXUIElement, browser: Browser) -> Reading {
        // The application answers for the browser itself: if it doesn't,
        // nothing else will.
        let Ok(focused) = self.element(app, "AXFocusedUIElement") else {
            return Reading::NoAnswer;
        };
        // The focused element is usually in the page, which may be busy.
        let mut page_stalled = false;
        if let Some(focused) = focused {
            match self.page_above(focused) {
                Ok(Some(url)) => return Reading::Page(url),
                Ok(None) => {}
                Err(Stop) => page_stalled = true,
            }
        }
        let window = match self.element(app, "AXFocusedWindow") {
            Ok(Some(window)) => window,
            Ok(None) if !page_stalled => return Reading::Nothing,
            _ => return Reading::NoAnswer,
        };
        let found = self.walk(window, browser, page_stalled);
        let stalled = page_stalled || found.stalled;
        if browser == Browser::Firefox && !stalled && found.page.is_none() && !found.address_field {
            // No address field: Firefox hasn't built its tree. Asking for
            // the application's role is what makes it (module docs).
            let _ = self.copy(app, "AXRole");
        }
        match (found.page, found.address) {
            (Some(url), _) => Reading::Page(url),
            (None, Some(url)) => Reading::Address(url),
            (None, None) if stalled => Reading::NoAnswer,
            (None, None) => Reading::Nothing,
        }
    }

    /// The reduced URL of the outermost web area above `element`, if it has
    /// a web URL.
    fn page_above(&mut self, element: CFRetained<AXUIElement>) -> Result<Option<String>, Stop> {
        let mut outermost = None;
        let mut current = Some(element);
        for _ in 0..MAX_PARENTS {
            let Some(el) = current.take() else { break };
            let values = self.copy_many(&el, &["AXRole", "AXParent"])?;
            let role = string_at(&values, 0);
            match role.as_deref() {
                Some("AXWebArea") => outermost = Some(el.clone()),
                Some("AXWindow") | Some("AXApplication") => break,
                _ => {}
            }
            current = values
                .get(1)
                .and_then(|v| v.clone().downcast::<AXUIElement>().ok());
        }
        match outermost {
            Some(area) => Ok(self.web_area_url(&area)?.as_deref().and_then(reduce_url)),
            None => Ok(None),
        }
    }

    /// Breadth-first over `window`: the first web area with a web URL, and
    /// the address field's text. An element that doesn't answer in time is
    /// skipped, and once one hasn't (here, or the focused page before:
    /// `page_stalled`) the walk stops at the address field: the page won't
    /// answer this time.
    fn walk(
        &mut self,
        window: CFRetained<AXUIElement>,
        browser: Browser,
        page_stalled: bool,
    ) -> Found {
        let mut found = Found::default();
        let mut queue = VecDeque::from([(window, 0usize)]);
        let mut visited = 0usize;
        while let Some((el, depth)) = queue.pop_front() {
            visited += 1;
            if visited > MAX_NODES {
                break;
            }
            if let Err(Stop) = self.visit(&el, depth, browser, &mut found, &mut queue) {
                found.stalled = true;
            }
            // What doesn't answer is the page. Once the address field has
            // been seen there is nothing else to wait for.
            let address_known = found.address.is_some() || found.address_field;
            let page_silent = page_stalled || found.stalled;
            if found.page.is_some() || (page_silent && address_known) || self.gave_up() {
                break;
            }
        }
        found
    }

    /// One element of the walk: note what it is in `found`, and queue its
    /// children unless they can't hold the page or the address field.
    fn visit(
        &mut self,
        el: &CFRetained<AXUIElement>,
        depth: usize,
        browser: Browser,
        found: &mut Found,
        queue: &mut VecDeque<(CFRetained<AXUIElement>, usize)>,
    ) -> Result<(), Stop> {
        let node = self.node(el)?;
        match node.role.as_deref() {
            Some("AXWebArea") => {
                let raw = self.web_area_url(el)?;
                if let Some(url) = raw.as_deref().and_then(reduce_url) {
                    found.page = Some(url);
                    return Ok(());
                }
                // Firefox may expose its own interface as a web area. A
                // page can't have a `chrome://` address, so this one is
                // not page content. Any other web area is the page: never
                // enter it.
                if browser != Browser::Firefox || !is_browser_ui(raw.as_deref()) {
                    return Ok(());
                }
            }
            Some("AXTextField" | "AXComboBox") => {
                if found.address.is_none() {
                    self.address(el, browser, found)?;
                }
                return Ok(());
            }
            Some(role) if is_leaf(role) => return Ok(()),
            _ => {}
        }
        if depth < MAX_DEPTH {
            queue.extend(node.children.into_iter().map(|c| (c, depth + 1)));
        }
        Ok(())
    }

    /// Note in `found` whether `field` is the browser's address field, and
    /// its reduced text unless it is being edited.
    fn address(
        &mut self,
        field: &AXUIElement,
        browser: Browser,
        found: &mut Found,
    ) -> Result<(), Stop> {
        let values = self.copy_many(
            field,
            &["AXIdentifier", "AXFocused", "AXValue", "AXDOMIdentifier"],
        )?;
        if !is_address_field(
            browser,
            string_at(&values, 0).as_deref(),
            string_at(&values, 3).as_deref(),
        ) {
            return Ok(());
        }
        // Chromium's has no identifier, so there any field may be it.
        found.address_field |= matches!(browser, Browser::Safari | Browser::Firefox);
        let focused = values
            .get(1)
            .and_then(|v| v.downcast_ref::<CFBoolean>().map(CFBoolean::as_bool))
            .unwrap_or(false);
        if !focused {
            found.address = string_at(&values, 2)
                .as_deref()
                .and_then(reduce_address_text);
        }
        Ok(())
    }

    /// A web area's `AXURL`, unreduced.
    fn web_area_url(&mut self, area: &AXUIElement) -> Result<Option<String>, Stop> {
        let Some(v) = self.copy(area, "AXURL")? else {
            return Ok(None);
        };
        if let Some(u) = v.downcast_ref::<CFURL>() {
            let absolute = u.absolute_url();
            let u = absolute.as_deref().unwrap_or(u);
            return Ok(Some(u.string().to_string()));
        }
        // Some apps answer with a string.
        Ok(v.downcast_ref::<CFString>().map(ToString::to_string))
    }

    fn node(&mut self, el: &AXUIElement) -> Result<Node, Stop> {
        let values = self.copy_many(el, &["AXRole", "AXChildren"])?;
        let children = values
            .get(1)
            .and_then(|v| v.downcast_ref::<CFArray>().map(children_of))
            .unwrap_or_default();
        Ok(Node {
            role: string_at(&values, 0),
            children,
        })
    }

    fn element(
        &mut self,
        el: &AXUIElement,
        attribute: &str,
    ) -> Result<Option<CFRetained<AXUIElement>>, Stop> {
        Ok(self
            .copy(el, attribute)?
            .and_then(|v| v.downcast::<AXUIElement>().ok()))
    }

    /// One attribute. A missing attribute is `Ok(None)`; a request that
    /// timed out, or a read that has given up, is `Err(Stop)`.
    fn copy(
        &mut self,
        el: &AXUIElement,
        attribute: &str,
    ) -> Result<Option<CFRetained<CFType>>, Stop> {
        self.before_request(el)?;
        let attr = CFString::from_str(attribute);
        let mut out: *const CFType = std::ptr::null();
        // SAFETY: `out` is a valid out-pointer for the duration of the call.
        let err = unsafe { el.copy_attribute_value(&attr, NonNull::from(&mut out)) };
        if err == AXError::CannotComplete {
            self.stalls += 1;
            return Err(Stop);
        }
        if err != AXError::Success {
            return Ok(None);
        }
        // SAFETY: on success AXUIElementCopyAttributeValue stores a +1 (Copy
        // rule) reference, which `from_raw` adopts and releases on drop.
        Ok(NonNull::new(out.cast_mut()).map(|p| unsafe { CFRetained::from_raw(p) }))
    }

    /// Several attributes in one request. Each position holds the value, or
    /// an error placeholder that no type check accepts.
    fn copy_many(
        &mut self,
        el: &AXUIElement,
        attributes: &[&str],
    ) -> Result<Vec<CFRetained<CFType>>, Stop> {
        self.before_request(el)?;
        let names: Vec<CFRetained<CFString>> =
            attributes.iter().map(|a| CFString::from_str(a)).collect();
        let refs: Vec<&CFString> = names.iter().map(|n| &**n).collect();
        let names = CFArray::from_objects(&refs);
        let mut out: *const CFArray = std::ptr::null();
        // SAFETY: `names` is an array of CFStrings, as the call requires, and
        // `out` is a valid out-pointer for the duration of the call.
        let err = unsafe {
            el.copy_multiple_attribute_values(
                names.as_opaque(),
                AXCopyMultipleAttributeOptions::empty(),
                NonNull::from(&mut out),
            )
        };
        if err == AXError::CannotComplete {
            self.stalls += 1;
            return Err(Stop);
        }
        if err != AXError::Success {
            return Ok(Vec::new());
        }
        let Some(p) = NonNull::new(out.cast_mut()) else {
            return Ok(Vec::new());
        };
        // SAFETY: on success the call stores a +1 (Copy rule) CFArray.
        let values: CFRetained<CFArray> = unsafe { CFRetained::from_raw(p) };
        Ok(cf::as_type_array(&values).iter().collect())
    }

    /// The read is out of time, or too much of the browser isn't answering.
    fn gave_up(&self) -> bool {
        self.stalls >= MAX_STALLS || Instant::now() >= self.deadline
    }

    /// Spend the budget, and bound the coming request on `el`.
    fn before_request(&mut self, el: &AXUIElement) -> Result<(), Stop> {
        if self.gave_up() {
            return Err(Stop);
        }
        let timeout = if self.stalls == 0 {
            AX_TIMEOUT_SECS
        } else {
            AX_TIMEOUT_AFTER_STALL_SECS
        };
        // SAFETY: plain setter on a valid element.
        let _ = unsafe { el.set_messaging_timeout(timeout) };
        Ok(())
    }
}

/// Whether a text field with these identifiers is `browser`'s address field.
/// Chromium's has no identifier, so any unfocused field whose text looks
/// like an address stands in for it.
fn is_address_field(browser: Browser, identifier: Option<&str>, dom_id: Option<&str>) -> bool {
    match browser {
        Browser::Safari => identifier == Some(SAFARI_ADDRESS_FIELD),
        Browser::Firefox => {
            identifier == Some(FIREFOX_ADDRESS_FIELD) || dom_id == Some(FIREFOX_ADDRESS_FIELD)
        }
        _ => true,
    }
}

/// Whether a web area's `AXURL` is Firefox's own interface.
fn is_browser_ui(url: Option<&str>) -> bool {
    url.is_some_and(|u| {
        u.get(..9)
            .is_some_and(|p| p.eq_ignore_ascii_case("chrome://"))
    })
}

fn string_at(values: &[CFRetained<CFType>], i: usize) -> Option<String> {
    values
        .get(i)?
        .downcast_ref::<CFString>()
        .map(ToString::to_string)
}

fn children_of(array: &CFArray) -> Vec<CFRetained<AXUIElement>> {
    cf::as_type_array(array)
        .iter()
        .filter_map(|c| c.downcast::<AXUIElement>().ok())
        .collect()
}

/// Roles whose children can't hold a web area or the address field.
fn is_leaf(role: &str) -> bool {
    matches!(
        role,
        "AXButton"
            | "AXRadioButton"
            | "AXCheckBox"
            | "AXPopUpButton"
            | "AXMenuButton"
            | "AXDisclosureTriangle"
            | "AXStaticText"
            | "AXImage"
            | "AXLink"
            | "AXTextArea"
            | "AXMenuBar"
            | "AXMenu"
            | "AXMenuItem"
            | "AXSlider"
            | "AXScrollBar"
            | "AXValueIndicator"
            | "AXProgressIndicator"
            | "AXBusyIndicator"
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn known_browsers_by_bundle_id() {
        let cases = [
            ("com.apple.Safari", Some(Browser::Safari)),
            ("com.apple.SafariTechnologyPreview", Some(Browser::Safari)),
            ("com.google.Chrome", Some(Browser::Chrome)),
            ("com.google.Chrome.canary", Some(Browser::Chrome)),
            ("COM.GOOGLE.CHROME", Some(Browser::Chrome)),
            (" com.microsoft.edgemac ", Some(Browser::Edge)),
            ("com.brave.Browser", Some(Browser::Brave)),
            ("company.thebrowser.Browser", Some(Browser::Arc)),
            ("org.mozilla.firefox", Some(Browser::Firefox)),
            (
                "org.mozilla.firefoxdeveloperedition",
                Some(Browser::Firefox),
            ),
            ("net.librewolf.librewolf", Some(Browser::Firefox)),
            (
                "io.gitlab.librewolf-community.librewolf",
                Some(Browser::Firefox),
            ),
            ("net.waterfox.waterfox", Some(Browser::Firefox)),
            ("org.waterfoxproject.waterfox", Some(Browser::Firefox)),
            ("app.zen-browser.zen", Some(Browser::Firefox)),
            ("org.mozilla.com.zen.browser", Some(Browser::Firefox)),
            ("org.torproject.torbrowser", None),
            ("com.vivaldi.Vivaldi", None),
            ("com.google.Chrome.app.abcdef", None),
            ("com.apple.Terminal", None),
            ("", None),
        ];
        for (id, want) in cases {
            assert_eq!(Browser::from_bundle_id(id), want, "{id}");
        }
    }

    #[test]
    fn address_fields_by_browser() {
        let urlbar = Some("urlbar-input");
        assert!(is_address_field(Browser::Firefox, urlbar, None));
        assert!(is_address_field(Browser::Firefox, None, urlbar));
        assert!(!is_address_field(Browser::Firefox, None, None));
        assert!(!is_address_field(
            Browser::Firefox,
            Some("search"),
            Some("q")
        ));
        assert!(is_address_field(Browser::Chrome, None, None));
        assert!(!is_address_field(Browser::Safari, urlbar, urlbar));
        assert!(is_address_field(
            Browser::Safari,
            Some(SAFARI_ADDRESS_FIELD),
            None
        ));
    }

    #[test]
    fn only_the_browsers_own_interface_is_entered() {
        assert!(is_browser_ui(Some(
            "chrome://browser/content/browser.xhtml"
        )));
        assert!(is_browser_ui(Some("CHROME://browser/")));
        assert!(!is_browser_ui(Some("https://example.com/")));
        assert!(!is_browser_ui(Some("about:blank")));
        assert!(!is_browser_ui(Some("chrom")));
        assert!(!is_browser_ui(None));
    }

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
        assert_eq!(last, None);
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
        assert_eq!(last, None);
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
    fn tab_url_for_bogus_pids_is_none() {
        assert_eq!(tab_url(0, Browser::Safari), None);
        assert_eq!(tab_url(-1, Browser::Chrome), None);
        // A pid that cannot exist (pid_max on macOS is 99998).
        if crate::accessibility_trusted() {
            assert_eq!(tab_url(999_999, Browser::Safari), None);
        }
    }
}
