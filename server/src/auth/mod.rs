//! Browser authentication for members, allies and admins.
//!
//! * [`session`]: the session cookie and the [`session::SessionUser`] extractor.
//! * Magic links (email sign-in) are handled in [`crate::api::auth`].
//! * [`passkey`]: WebAuthn, the intended primary login (§4.5); not yet built.
//!
//! Devices never use sessions; they authenticate every request with a device
//! token plus an Ed25519 request signature ([`crate::device_auth`]).

pub mod passkey;
pub mod session;

pub use faro_proto::email::normalize_email;

/// Whether `s` has an invisible or text-direction character (the set
/// `branding.rs` refuses in operator text). The zero-width joiner and the
/// emoji and text variation selectors stay allowed, since emoji need them.
/// Names go into email subjects ("Urgent: new alert for {member} on
/// {device}") sent to addresses the member chooses, where such characters
/// could reorder or hide text.
pub fn has_hidden_chars(s: &str) -> bool {
    s.chars().any(|c| {
        crate::branding::is_hidden_format_char(c)
            && !matches!(c, '\u{200D}' | '\u{FE0E}' | '\u{FE0F}')
    })
}

/// Validate a human display name: 1–64 printable characters after trimming,
/// with no invisible or text-direction characters.
pub fn normalize_display_name(input: &str) -> Option<String> {
    let n = input.trim();
    let len = n.chars().count();
    ((1..=64).contains(&len) && !n.chars().any(char::is_control) && !has_hidden_chars(n))
        .then(|| n.to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn display_names() {
        assert_eq!(normalize_display_name("  Sam ").as_deref(), Some("Sam"));
        assert!(normalize_display_name("   ").is_none());
        assert!(normalize_display_name("a\nb").is_none());
        assert!(normalize_display_name(&"x".repeat(65)).is_none());
        assert!(normalize_display_name(&"é".repeat(64)).is_some());
        // Text-direction and invisible characters are refused; emoji sequences are fine.
        for bad in [
            "Sam\u{202E}evil",
            "Sa\u{200B}m",
            "\u{2066}Sam",
            "Sam\u{FEFF}",
        ] {
            assert!(normalize_display_name(bad).is_none(), "{bad:?}");
        }
        assert!(normalize_display_name("Sam 👩\u{200D}💻 \u{2764}\u{FE0F}").is_some());
    }
}
