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
//! the same short messaging timeout as window titles, the whole read has a
//! time and size budget, and a request that times out ends the read, so a
//! hung browser can't stall the agent.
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
//! In the Firefox family the address field is the text field whose DOM id
//! is `urlbar-input` (the same id Windows reads through UI Automation). Its
//! text omits `https://`, which [`reduce_address_text`] reads as `https`.
//! Firefox may expose the browser's own interface as a web area too (its
//! `AXURL` is a `chrome://` address); the walk goes into that one, and only
//! that one, because a page can't have a `chrome://` address. Not
//! confirmed on a real Mac (issue #81): whether Firefox builds its tree
//! without being asked, and which of `AXIdentifier` and `AXDOMIdentifier`
//! carries the id, so both are read. Run `browser_probe`.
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
    ("io.gitlab.librewolf-community.librewolf", Browser::Firefox),
    ("net.waterfox.waterfox", Browser::Firefox),
    ("app.zen-browser.zen", Browser::Firefox),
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
    if pid <= 0 {
        return None;
    }
    // SAFETY: AXUIElementCreateApplication accepts any pid; for a positive
    // pid it returns a (possibly dead) element, never null.
    let app = unsafe { AXUIElement::new_application(pid) };
    let mut ax = Ax {
        deadline: Instant::now() + READ_BUDGET,
    };
    // `Err(Stop)`: out of time, or the browser stopped answering.
    ax.read(&app, browser).unwrap_or_default()
}

/// The read ran out of time, or the browser stopped answering.
struct Stop;

/// What one element told us.
struct Node {
    role: Option<String>,
    children: Vec<CFRetained<AXUIElement>>,
}

struct Ax {
    deadline: Instant,
}

impl Ax {
    fn read(&mut self, app: &AXUIElement, browser: Browser) -> Result<Option<String>, Stop> {
        if let Some(focused) = self.element(app, "AXFocusedUIElement")? {
            if let Some(url) = self.page_above(focused)? {
                return Ok(Some(url));
            }
        }
        let Some(window) = self.element(app, "AXFocusedWindow")? else {
            return Ok(None);
        };
        self.walk(window, browser)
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

    /// Breadth-first over `window`: the first web area with a web URL, else
    /// the address field's text.
    fn walk(
        &mut self,
        window: CFRetained<AXUIElement>,
        browser: Browser,
    ) -> Result<Option<String>, Stop> {
        let mut address: Option<String> = None;
        let mut queue = VecDeque::from([(window, 0usize)]);
        let mut visited = 0usize;
        while let Some((el, depth)) = queue.pop_front() {
            visited += 1;
            if visited > MAX_NODES {
                break;
            }
            let node = self.node(&el)?;
            match node.role.as_deref() {
                Some("AXWebArea") => {
                    let raw = self.web_area_url(&el)?;
                    if let Some(url) = raw.as_deref().and_then(reduce_url) {
                        return Ok(Some(url));
                    }
                    // Firefox may expose its own interface as a web area. A
                    // page can't have a `chrome://` address, so this one is
                    // not page content.
                    if browser == Browser::Firefox && is_browser_ui(raw.as_deref()) {
                        if depth < MAX_DEPTH {
                            queue.extend(node.children.into_iter().map(|c| (c, depth + 1)));
                        }
                        continue;
                    }
                    // Never enter a web area: its children are the page.
                    continue;
                }
                Some("AXTextField" | "AXComboBox") => {
                    if address.is_none() {
                        address = self.address(&el, browser)?;
                    }
                    continue;
                }
                Some(role) if is_leaf(role) => continue,
                _ => {}
            }
            if depth < MAX_DEPTH {
                queue.extend(node.children.into_iter().map(|c| (c, depth + 1)));
            }
        }
        Ok(address)
    }

    /// The reduced address in a text field, if it is the browser's address
    /// field and not being edited.
    fn address(&mut self, field: &AXUIElement, browser: Browser) -> Result<Option<String>, Stop> {
        let values = self.copy_many(
            field,
            &["AXIdentifier", "AXFocused", "AXValue", "AXDOMIdentifier"],
        )?;
        let focused = values
            .get(1)
            .and_then(|v| v.downcast_ref::<CFBoolean>().map(CFBoolean::as_bool))
            .unwrap_or(false);
        if focused {
            return Ok(None);
        }
        if !is_address_field(
            browser,
            string_at(&values, 0).as_deref(),
            string_at(&values, 3).as_deref(),
        ) {
            return Ok(None);
        }
        Ok(string_at(&values, 2)
            .as_deref()
            .and_then(reduce_address_text))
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
    /// timed out, or a spent budget, is `Err(Stop)`.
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

    /// Spend the budget, and bound the coming request on `el`.
    fn before_request(&mut self, el: &AXUIElement) -> Result<(), Stop> {
        if Instant::now() >= self.deadline {
            return Err(Stop);
        }
        // SAFETY: plain setter on a valid element.
        let _ = unsafe { el.set_messaging_timeout(AX_TIMEOUT_SECS) };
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
            (
                "io.gitlab.librewolf-community.librewolf",
                Some(Browser::Firefox),
            ),
            ("net.waterfox.waterfox", Some(Browser::Firefox)),
            ("app.zen-browser.zen", Some(Browser::Firefox)),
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
