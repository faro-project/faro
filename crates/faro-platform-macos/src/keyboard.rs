//! Which key carries a character on the keyboard layout in use.
//!
//! The block screen sends the browser ⌘[ (Back) and ⌘W (Close Tab) as key
//! events ([`crate::block_screen`]). A key event names a key by where it is
//! on the keyboard, and the browser matches its shortcuts by the character
//! that key types with ⌘ held. On a US layout those agree. On others they
//! don't: the key where a US keyboard has `W` types `Z` on AZERTY and a
//! comma on Dvorak. So the key is looked up: the one that types the wanted
//! character with ⌘ held on the current layout (which is how "Dvorak –
//! QWERTY ⌘" and the Cyrillic, Greek and Hebrew layouts give the Latin
//! letters their shortcuts), or else the one that types it alone.
//!
//! `None` when no key types it (a German or French keyboard has no key for
//! `[` without Option) or the layout can't be read; the caller then uses
//! the US position, as it did before this existed.
//!
//! The FFI is raw `extern "C"` against Carbon's Text Input Sources and
//! `UCKeyTranslate`, like `codesign`'s. Text Input Sources must be called
//! on the main thread, which the [`MainThreadMarker`] argument stands for.
//! Not yet run on a Mac: on BLOCKING.md §16 K8's list of what to try on
//! devices.

use std::ffi::c_void;
use std::ptr::NonNull;

use objc2::MainThreadMarker;
use objc2_core_foundation::{CFData, CFRetained, CFString, CFType};

/// The keys of the main block, `kVK_ANSI_A` (0) to `kVK_ANSI_Grave` (50),
/// which takes in `kVK_ISO_Section`. The keypad and the function keys are
/// never what a shortcut means.
const LAST_KEY: u16 = 50;

/// `kUCKeyActionDown`.
const KEY_ACTION_DOWN: u16 = 0;
/// `kUCKeyTranslateNoDeadKeysMask`: a dead key types its own character.
const NO_DEAD_KEYS: u32 = 1;
/// `cmdKey >> 8`: ⌘ held, in `UCKeyTranslate`'s modifier state.
const COMMAND: u32 = 1;

#[link(name = "Carbon", kind = "framework")]
extern "C" {
    static kTISPropertyUnicodeKeyLayoutData: *const CFString;
    /// Create rule: the caller owns the returned input source.
    fn TISCopyCurrentKeyboardLayoutInputSource() -> *mut CFType;
    /// Get rule: the value belongs to `source`.
    fn TISGetInputSourceProperty(source: *const CFType, key: *const CFString) -> *const c_void;
    fn LMGetKbdType() -> u8;
}

#[link(name = "CoreServices", kind = "framework")]
extern "C" {
    fn UCKeyTranslate(
        key_layout: *const c_void,
        virtual_key_code: u16,
        key_action: u16,
        modifier_key_state: u32,
        keyboard_type: u32,
        key_translate_options: u32,
        dead_key_state: *mut u32,
        max_string_length: usize,
        actual_string_length: *mut usize,
        unicode_string: *mut u16,
    ) -> i32;
}

/// The key that types `wanted` (a lowercase ASCII character) on the current
/// keyboard layout. See the module docs.
pub(crate) fn key_for(_mtm: MainThreadMarker, wanted: char) -> Option<u16> {
    // SAFETY: takes nothing; returns an input source the caller owns, or
    // null. On the main thread, as `_mtm` shows.
    let source = NonNull::new(unsafe { TISCopyCurrentKeyboardLayoutInputSource() })?;
    // SAFETY: the +1 reference just returned, released when this drops.
    let source: CFRetained<CFType> = unsafe { CFRetained::from_raw(source) };
    // SAFETY: a live input source and the framework's own property key; the
    // value, if any, is a CF object that lives as long as `source`.
    let data = unsafe { TISGetInputSourceProperty(&*source, kTISPropertyUnicodeKeyLayoutData) };
    let data = NonNull::new(data.cast_mut().cast::<CFType>())?;
    // SAFETY: a CF object `source` keeps alive past this function's last use
    // of it; its type is checked before it is read as data.
    let data = unsafe { data.as_ref() }.downcast_ref::<CFData>()?;
    let layout = data.byte_ptr();
    if layout.is_null() {
        return None;
    }
    // SAFETY: takes nothing and reads a global.
    let keyboard = u32::from(unsafe { LMGetKbdType() });
    let key = find_key(wanted, |key, modifiers| {
        typed(layout, key, modifiers, keyboard)
    });
    // `layout` points into `data`, which `source` owns: keep it to here.
    drop(source);
    key
}

/// The first key that `types` `wanted` with ⌘ held, or else alone.
fn find_key(wanted: char, types: impl Fn(u16, u32) -> Option<char>) -> Option<u16> {
    [COMMAND, 0]
        .into_iter()
        .find_map(|modifiers| (0..=LAST_KEY).find(|&key| types(key, modifiers) == Some(wanted)))
}

/// The one character `key` types on `layout` with `modifiers` held,
/// lowercased; `None` for a key that types nothing or more than one.
fn typed(layout: *const u8, key: u16, modifiers: u32, keyboard: u32) -> Option<char> {
    let mut dead_keys = 0u32;
    let mut len = 0usize;
    let mut out = [0u16; 4];
    // SAFETY: `layout` is the current layout's `UCKeyboardLayout`, alive for
    // the call (see `key_for`); the out-pointers are to locals, and at most
    // `out.len()` UTF-16 units are written to `out`.
    let status = unsafe {
        UCKeyTranslate(
            layout.cast(),
            key,
            KEY_ACTION_DOWN,
            modifiers,
            keyboard,
            NO_DEAD_KEYS,
            &mut dead_keys,
            out.len(),
            &mut len,
            out.as_mut_ptr(),
        )
    };
    if status != 0 || len != 1 {
        return None;
    }
    char::from_u32(u32::from(out[0])).map(|c| c.to_ascii_lowercase())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A layout as rows of `(key, with ⌘, alone)`.
    fn layout(keys: &'static [(u16, char, char)]) -> impl Fn(u16, u32) -> Option<char> {
        move |key, modifiers| {
            let (_, command, alone) = keys.iter().find(|(k, _, _)| *k == key)?;
            Some(if modifiers == COMMAND {
                *command
            } else {
                *alone
            })
        }
    }

    #[test]
    fn the_key_is_the_one_that_types_the_character() {
        // US: W and [ where the constants in `block_screen` say.
        let us = layout(&[(13, 'w', 'w'), (33, '[', '['), (6, 'z', 'z')]);
        assert_eq!(find_key('w', &us), Some(13));
        assert_eq!(find_key('[', &us), Some(33));

        // AZERTY: the US W key types Z, and W is on the US Z key. No key
        // types `[` without Option.
        let azerty = layout(&[(13, 'z', 'z'), (6, 'w', 'w'), (33, '^', '^')]);
        assert_eq!(find_key('w', &azerty), Some(6));
        assert_eq!(find_key('[', &azerty), None);

        // Dvorak: W on the US comma key, [ on the US minus key.
        let dvorak = layout(&[
            (13, ',', ','),
            (43, 'w', 'w'),
            (27, '[', '['),
            (33, '/', '/'),
        ]);
        assert_eq!(find_key('w', &dvorak), Some(43));
        assert_eq!(find_key('[', &dvorak), Some(27));
    }

    #[test]
    fn the_character_with_command_held_comes_first() {
        // "Dvorak – QWERTY ⌘": Dvorak alone, QWERTY with ⌘ held. The
        // shortcut is on the QWERTY key.
        let dvorak_qwerty = layout(&[(13, 'w', ','), (43, ',', 'w')]);
        assert_eq!(find_key('w', &dvorak_qwerty), Some(13));

        // Russian: Cyrillic alone, Latin with ⌘ held.
        let russian = layout(&[(13, 'w', 'ц'), (33, '[', 'х')]);
        assert_eq!(find_key('w', &russian), Some(13));
        assert_eq!(find_key('[', &russian), Some(33));

        // A layout that types the letter only without ⌘ still has a key.
        let odd = layout(&[(7, '\u{1b}', 'w')]);
        assert_eq!(find_key('w', &odd), Some(7));
    }
}
