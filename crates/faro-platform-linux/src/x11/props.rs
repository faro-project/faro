//! Reading what a window says about itself (LINUX.md §7.1).
//!
//! The window in front is named by `_NET_ACTIVE_WINDOW` on the root window.
//! Its `WM_CLASS` holds two strings, an instance and a class (`Navigator`
//! and `firefox`); its title is `_NET_WM_NAME` (UTF-8), or the older
//! `WM_NAME` (Latin-1) for a program that sets only that. This module turns
//! those bytes into a [`Focus`], from which [`crate::front`] makes the app
//! and the title, as on every other desktop.
//!
//! The word the window goes by is the app id that GTK
//! (`_GTK_APPLICATION_ID`) and Qt (`_KDE_NET_WM_DESKTOP_FILE`) put on the
//! windows of an app that has one, and which such an app gives a Wayland
//! compositor. Else it is the class, since desktop files name that one
//! (`StartupWMClass`). The instance is next. Toolkits often write the class
//! as the instance with a capital (`xterm`, `XTerm`); then it is the
//! instance, which is how the same app calls itself on Wayland.
//!
//! Any X client can set these properties on any window (LINUX.md §5.4), so
//! they are the session's word, not a fact. Titles are sensitive: nothing
//! here logs one.

use std::path::Path;

use crate::front::Focus;

/// The longest title kept, in characters, as on the other agents.
pub const MAX_TITLE_CHARS: usize = 1024;

/// The longest app id or name kept, in characters.
pub const MAX_APP_CHARS: usize = 128;

/// What the kernel appends to `/proc/<pid>/exe` when the program's file
/// was replaced or removed while it runs (an update of a running browser).
const DELETED: &str = " (deleted)";

/// `WM_CLASS`: the instance and the class, each ending in a NUL.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WmClass {
    pub instance: String,
    pub class: String,
}

impl WmClass {
    /// From the property's bytes. `None` when both strings are empty.
    pub fn parse(bytes: &[u8]) -> Option<WmClass> {
        let mut parts = bytes.split(|b| *b == 0);
        let instance = clean(&latin1(parts.next().unwrap_or_default()), MAX_APP_CHARS);
        let class = clean(&latin1(parts.next().unwrap_or_default()), MAX_APP_CHARS);
        (!instance.is_empty() || !class.is_empty()).then_some(WmClass { instance, class })
    }
}

/// Latin-1 bytes (the X `STRING` type) as text.
fn latin1(bytes: &[u8]) -> String {
    bytes.iter().map(|b| char::from(*b)).collect()
}

/// `s` without control characters or surrounding spaces, cut to `max`
/// characters.
pub fn clean(s: &str, max: usize) -> String {
    let kept: String = s
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect();
    kept.trim()
        .chars()
        .take(max)
        .collect::<String>()
        .trim_end()
        .to_owned()
}

/// A window title from `_NET_WM_NAME` (`utf8`) or `WM_NAME` (Latin-1),
/// cut to [`MAX_TITLE_CHARS`]. `None` when nothing is left.
pub fn title(bytes: &[u8], utf8: bool) -> Option<String> {
    // A property can hold several strings, NUL between them; the first is
    // the title.
    let first = bytes.split(|b| *b == 0).next().unwrap_or_default();
    let text = if utf8 {
        String::from_utf8_lossy(first).into_owned()
    } else {
        latin1(first)
    };
    let t = clean(&text, MAX_TITLE_CHARS);
    (!t.is_empty()).then_some(t)
}

/// The program's file name from where `/proc/<pid>/exe` points.
pub fn exe_name(exe: &Path) -> Option<String> {
    let name = exe.file_name()?.to_string_lossy();
    let name = name.strip_suffix(DELETED).unwrap_or(&name);
    let name = clean(name, MAX_APP_CHARS);
    (!name.is_empty()).then_some(name)
}

/// What the window said about itself. `app_id` is what one of the two
/// properties for it holds (module docs).
pub fn focus(
    app_id: Option<String>,
    class: Option<WmClass>,
    title: Option<String>,
    pid: u32,
) -> Focus {
    let WmClass { instance, class } = class.unwrap_or(WmClass {
        instance: String::new(),
        class: String::new(),
    });
    let (first, second) = if class.is_empty() || class.eq_ignore_ascii_case(&instance) {
        (instance, class)
    } else {
        (class, instance)
    };
    let (app_id, also) = match app_id.as_deref().map(desktop_id).filter(|i| !i.is_empty()) {
        Some(id) => (id.to_owned(), first),
        None => (first, second),
    };
    Focus {
        app_id,
        also,
        // An X server has no name of its own for the app.
        app_name: String::new(),
        title: title.unwrap_or_default(),
        pid,
    }
}

/// The id of the desktop file an app names, which some name by its path.
pub fn desktop_id(file: &str) -> &str {
    let name = file.rsplit('/').next().unwrap_or_default().trim();
    name.strip_suffix(".desktop").unwrap_or(name)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wm_class_is_two_strings() {
        let c = WmClass::parse(b"Navigator\0firefox\0").unwrap();
        assert_eq!(
            (c.instance.as_str(), c.class.as_str()),
            ("Navigator", "firefox")
        );
        // No final NUL, and only one string.
        let c = WmClass::parse(b"xterm").unwrap();
        assert_eq!((c.instance.as_str(), c.class.as_str()), ("xterm", ""));
        assert_eq!(WmClass::parse(b""), None);
        assert_eq!(WmClass::parse(b"\0\0"), None);
        let long = [b'a'; 4000];
        assert_eq!(WmClass::parse(&long).unwrap().instance.len(), MAX_APP_CHARS);
    }

    #[test]
    fn titles_are_decoded_cleaned_and_cut() {
        assert_eq!(
            title("Café – Notes".as_bytes(), true).unwrap(),
            "Café – Notes"
        );
        // Latin-1: 0xe9 is é.
        assert_eq!(title(b"Caf\xe9", false).unwrap(), "Café");
        // Bytes that aren't UTF-8 don't lose the rest of the title.
        assert_eq!(title(b"ok \xff end", true).unwrap(), "ok \u{fffd} end");
        assert_eq!(
            title(b"  two\nlines\t \0second", true).unwrap(),
            "two lines"
        );
        assert_eq!(title(b"", true), None);
        assert_eq!(title(b" \n ", true), None);
        let long = "é".repeat(3000);
        let t = title(long.as_bytes(), true).unwrap();
        assert_eq!(t.chars().count(), MAX_TITLE_CHARS);
    }

    #[test]
    fn the_program_is_named_by_its_file() {
        assert_eq!(
            exe_name(Path::new("/usr/lib/firefox/firefox")).unwrap(),
            "firefox"
        );
        assert_eq!(
            exe_name(Path::new("/opt/google/chrome/chrome (deleted)")).unwrap(),
            "chrome"
        );
        assert_eq!(exe_name(Path::new("/")), None);
    }

    #[test]
    fn the_class_is_the_first_word_and_the_instance_the_second() {
        let class = WmClass::parse(b"Navigator\0firefox\0");
        let f = focus(None, class.clone(), Some("Example".into()), 7);
        assert_eq!(
            (f.app_id.as_str(), f.also.as_str()),
            ("firefox", "Navigator")
        );
        assert_eq!((f.title.as_str(), f.pid), ("Example", 7));
        let only_instance = focus(None, WmClass::parse(b"xterm"), None, 0);
        assert_eq!(only_instance.app_id, "xterm");
        assert!(!focus(None, None, None, 0).is_window());
        // The same word twice: as the app itself writes it.
        let xterm = focus(None, WmClass::parse(b"xterm\0XTerm\0"), None, 0);
        assert_eq!(
            (xterm.app_id.as_str(), xterm.also.as_str()),
            ("xterm", "XTerm")
        );
        // An app id of its own, or its desktop file's path.
        for id in [
            "org.example.App",
            "/usr/share/applications/org.example.App.desktop",
        ] {
            let f = focus(Some(id.into()), class.clone(), None, 0);
            assert_eq!(
                (f.app_id.as_str(), f.also.as_str()),
                ("org.example.App", "firefox")
            );
        }
        assert_eq!(focus(Some("  ".into()), class, None, 0).app_id, "firefox");
    }
}
