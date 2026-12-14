//! Words and art a member chose for their own block screen
//! (docs/BLOCKING.md §9.1, PROTOCOL.md §12.6): the member-signed
//! [`BlockScreen`].
//!
//! A member may choose a passage (of Scripture, or words of their own) and a
//! set of pictures to see when one of their devices blocks a page. It is
//! their own choice, shown only to them, on their own devices. It travels
//! inside the sealed block list (as the JSON member `screen` beside the
//! signed list), so the instance never sees it, and it is signed by the
//! member key, so nothing but the member's browser can put words on their
//! block screen.
//!
//! It is a separate signed object, not part of [`BlockList`]: a device that
//! doesn't know it ignores the extra member and reads the list as before,
//! and a device that does never refuses a list because of it. A screen that
//! is missing, malformed, not the member's, or made for another list is
//! treated as none.
//!
//! [`BlockList`]: crate::block::BlockList

use crate::block::BlockListRef;
use crate::encoding::{Canonical, Hash32};
use crate::ids::{InstanceId, UserId};
use serde::{Deserialize, Serialize};

const TAG_BLOCK_SCREEN: &str = "faro/block-screen/v1";

/// The JSON member of a sealed block list's plaintext that carries the
/// signed [`BlockScreen`], beside the signed list's own members.
pub const BLOCK_SCREEN_MEMBER: &str = "screen";

/// Longest passage, in characters. The longest verse in the bundled
/// translations is 528; a few shorter verses together fit as well.
pub const MAX_PASSAGE_CHARS: usize = 600;
/// Longest reference (`1 Corinthians 10:13`), in characters.
pub const MAX_REFERENCE_CHARS: usize = 80;
/// Longest source (a translation's short name, such as `BSB`), in characters.
pub const MAX_SOURCE_CHARS: usize = 40;
/// Longest art set name, in bytes.
pub const MAX_ART_LEN: usize = 32;

/// `art`: no picture.
pub const ART_NONE: &str = "none";
/// `art`: the bundled engravings, all of them.
pub const ART_ENGRAVINGS: &str = "engravings";
/// `art`: the bundled engravings that don't depict Christ.
pub const ART_ENGRAVINGS_NO_CHRIST: &str = "engravings_no_christ";

/// The art sets a device may know. A set it doesn't know is [`ArtSet::None`]
/// on that device, so a newer web app's sets never break an older device.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ArtSet {
    None,
    Engravings,
    EngravingsNoChrist,
}

impl ArtSet {
    /// The set `art` names, or [`ArtSet::None`] for one this build doesn't know.
    pub fn from_name(art: &str) -> Self {
        match art {
            ART_ENGRAVINGS => Self::Engravings,
            ART_ENGRAVINGS_NO_CHRIST => Self::EngravingsNoChrist,
            _ => Self::None,
        }
    }

    /// The name a [`BlockScreen`] carries for this set.
    pub fn name(self) -> &'static str {
        match self {
            Self::None => ART_NONE,
            Self::Engravings => ART_ENGRAVINGS,
            Self::EngravingsNoChrist => ART_ENGRAVINGS_NO_CHRIST,
        }
    }
}

/// What a member chose to see on their own block screen, signed by the
/// member key.
///
/// * `list_version` and `list_hash` name the exact block list it travels
///   with. A device shows a screen only with that list, so the instance
///   can't keep an old passage alive beside a newer list, or move one
///   member's words to another list. The web app signs a new one whenever it
///   issues a list.
/// * `passage` is the words, already in full: the web app fills them in
///   from the translation the member picked, or the member typed them.
///   Devices carry no Bible text. Empty means no words.
/// * `reference` (`1 Corinthians 10:13`) and `source` (`BSB`) are shown
///   under the passage. Both may be empty, as for the member's own words.
/// * `art` names a set of pictures the device carries ([`ArtSet`]).
/// * All three texts are single lines of plain text ([`is_plain_line`]).
///
/// Changing it is a new block list version with the same contents: it is
/// neither a tightening nor a loosening, so it waits for nothing and tells
/// nobody.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlockScreen {
    pub instance_id: InstanceId,
    pub member_id: UserId,
    pub list_version: u64,
    pub list_hash: Hash32,
    pub passage: String,
    pub reference: String,
    pub source: String,
    pub art: String,
}

/// Structural problems with a [`BlockScreen`], found without keys.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum BlockScreenError {
    #[error("malformed id")]
    MalformedId,
    #[error("a block screen must name a block list version of at least 1")]
    ZeroVersion,
    #[error("the {field} has more than {max} characters")]
    TooLong { field: &'static str, max: usize },
    #[error("the {0} must be one line of plain text, with no control or invisible characters")]
    NotPlain(&'static str),
    #[error("the art set is not a valid name")]
    BadArt,
}

/// Whether `c` is a character that takes no space or changes the direction
/// of text: what could hide words, or make a line read as something else.
pub fn is_hidden_format_char(c: char) -> bool {
    matches!(
        c,
        '\u{00AD}'                // soft hyphen
        | '\u{034F}'              // combining grapheme joiner
        | '\u{061C}'              // Arabic letter mark
        | '\u{115F}' | '\u{1160}' // Hangul fillers
        | '\u{180E}'              // Mongolian vowel separator
        | '\u{200B}'..='\u{200F}' // zero-width space, joiners, LRM, RLM
        | '\u{2028}'..='\u{202E}' // line/paragraph separators, bidi embeddings
        | '\u{2060}'..='\u{206F}' // word joiner, invisible operators, bidi isolates
        | '\u{3164}'              // Hangul filler
        | '\u{FE00}'..='\u{FE0F}' // variation selectors
        | '\u{FEFF}'              // zero-width no-break space
        | '\u{FFA0}'              // halfwidth Hangul filler
        | '\u{E0000}'..='\u{E0FFF}' // tags and variation selectors supplement
    )
}

/// Whether `s` is one line of plain text: no control characters (so no line
/// breaks or tabs), no invisible or text-direction characters, and no space
/// at either end.
pub fn is_plain_line(s: &str) -> bool {
    s.trim() == s
        && !s
            .chars()
            .any(|c| c.is_control() || is_hidden_format_char(c))
}

fn check_text(field: &'static str, s: &str, max: usize) -> Result<(), BlockScreenError> {
    // Bytes first: it bounds the character count without walking a huge string.
    if s.len() > max * 4 || s.chars().count() > max {
        return Err(BlockScreenError::TooLong { field, max });
    }
    if !is_plain_line(s) {
        return Err(BlockScreenError::NotPlain(field));
    }
    Ok(())
}

/// The rules for what a [`BlockScreen`] shows: the passage, reference and
/// source are single lines of plain text within their limits, and `art` is
/// a well-formed set name. [`BlockScreen::validate`] runs it, and so does
/// anything that carries these four on their own (the agent's IPC message
/// that hands them to the block screen), so both refuse the same things.
pub fn validate_words(
    passage: &str,
    reference: &str,
    source: &str,
    art: &str,
) -> Result<(), BlockScreenError> {
    check_text("passage", passage, MAX_PASSAGE_CHARS)?;
    check_text("reference", reference, MAX_REFERENCE_CHARS)?;
    check_text("source", source, MAX_SOURCE_CHARS)?;
    let art = art.as_bytes();
    if art.is_empty()
        || art.len() > MAX_ART_LEN
        || !art[0].is_ascii_lowercase()
        || !art
            .iter()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'_')
    {
        return Err(BlockScreenError::BadArt);
    }
    Ok(())
}

impl BlockScreen {
    /// The structural rules from the type docs. Run it **before** the
    /// signature check: it needs no keys and bounds the work a hostile
    /// document causes.
    pub fn validate(&self) -> Result<(), BlockScreenError> {
        if !self.instance_id.is_well_formed() || !self.member_id.is_well_formed() {
            return Err(BlockScreenError::MalformedId);
        }
        if self.list_version == 0 {
            return Err(BlockScreenError::ZeroVersion);
        }
        validate_words(&self.passage, &self.reference, &self.source, &self.art)
    }

    /// Canonical bytes the member signs:
    ///
    /// `Canonical("faro/block-screen/v1").str(instance_id).str(member_id)
    /// .u64(list_version).fixed(list_hash).str(passage).str(reference)
    /// .str(source).str(art)`.
    pub fn signing_bytes(&self) -> Vec<u8> {
        Canonical::new(TAG_BLOCK_SCREEN)
            .str(self.instance_id.as_str())
            .str(self.member_id.as_str())
            .u64(self.list_version)
            .fixed(self.list_hash.as_bytes())
            .str(&self.passage)
            .str(&self.reference)
            .str(&self.source)
            .str(&self.art)
            .finish()
    }

    /// The block list this screen was made for.
    pub fn list(&self) -> BlockListRef {
        BlockListRef {
            version: self.list_version,
            hash: self.list_hash,
        }
    }

    /// The art set this device shows for it.
    pub fn art_set(&self) -> ArtSet {
        ArtSet::from_name(&self.art)
    }

    /// Whether there is nothing to show: no words, and no picture this
    /// device knows.
    pub fn is_empty(&self) -> bool {
        self.passage.is_empty() && self.art_set() == ArtSet::None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn screen() -> BlockScreen {
        BlockScreen {
            instance_id: InstanceId::new("inst_a"),
            member_id: UserId::new("usr_m"),
            list_version: 3,
            list_hash: Hash32::of(b"list"),
            passage: "No temptation has seized you except what is common to man.".into(),
            reference: "1 Corinthians 10:13".into(),
            source: "BSB".into(),
            art: ART_ENGRAVINGS_NO_CHRIST.into(),
        }
    }

    #[test]
    fn a_plain_screen_is_valid() {
        let s = screen();
        assert_eq!(s.validate(), Ok(()));
        assert_eq!(s.art_set(), ArtSet::EngravingsNoChrist);
        assert!(!s.is_empty());
        assert_eq!(s.list().version, 3);
    }

    #[test]
    fn the_signing_bytes_cover_every_field() {
        let s = screen();
        let base = s.signing_bytes();
        assert_eq!(
            base,
            Canonical::new("faro/block-screen/v1")
                .str("inst_a")
                .str("usr_m")
                .u64(3)
                .fixed(Hash32::of(b"list").as_bytes())
                .str(&s.passage)
                .str("1 Corinthians 10:13")
                .str("BSB")
                .str("engravings_no_christ")
                .finish()
        );
        let changed: [fn(&mut BlockScreen); 8] = [
            |s| s.instance_id = InstanceId::new("inst_b"),
            |s| s.member_id = UserId::new("usr_n"),
            |s| s.list_version = 4,
            |s| s.list_hash = Hash32::of(b"other"),
            |s| s.passage.push('!'),
            |s| s.reference.push('a'),
            |s| s.source = "KJV".into(),
            |s| s.art = ART_NONE.into(),
        ];
        for change in changed {
            let mut other = s.clone();
            change(&mut other);
            assert_ne!(other.signing_bytes(), base);
        }
    }

    /// The words alone are checked by the same rules as a whole screen.
    #[test]
    fn the_words_alone_follow_the_screen_rules() {
        let mut s = screen();
        for change in [
            |s: &mut BlockScreen| s.passage = "two\nlines".into(),
            |s: &mut BlockScreen| s.reference = "r".repeat(MAX_REFERENCE_CHARS + 1),
            |s: &mut BlockScreen| s.source = " BSB".into(),
            |s: &mut BlockScreen| s.art = "Engravings".into(),
            |s: &mut BlockScreen| s.art = "icons_2".into(),
        ] {
            change(&mut s);
            assert_eq!(
                validate_words(&s.passage, &s.reference, &s.source, &s.art),
                s.validate()
            );
            s = screen();
        }
        assert_eq!(validate_words("", "", "", ART_NONE), Ok(()));
    }

    #[test]
    fn words_may_be_empty_but_art_is_always_named() {
        let mut s = screen();
        s.passage.clear();
        s.reference.clear();
        s.source.clear();
        assert_eq!(s.validate(), Ok(()));
        assert!(!s.is_empty());
        s.art = ART_NONE.into();
        assert_eq!(s.validate(), Ok(()));
        assert!(s.is_empty());
        s.art.clear();
        assert_eq!(s.validate(), Err(BlockScreenError::BadArt));
    }

    #[test]
    fn an_unknown_art_set_is_valid_and_shows_nothing() {
        let mut s = screen();
        s.art = "icons_2".into();
        assert_eq!(s.validate(), Ok(()));
        assert_eq!(s.art_set(), ArtSet::None);
        for bad in ["Engravings", "9lives", "a-b", "a b", &"a".repeat(33)] {
            s.art = bad.into();
            assert_eq!(s.validate(), Err(BlockScreenError::BadArt), "{bad}");
        }
    }

    #[test]
    fn texts_are_bounded_single_plain_lines() {
        let mut s = screen();
        s.passage = "é".repeat(MAX_PASSAGE_CHARS);
        assert_eq!(s.validate(), Ok(()));
        s.passage.push('é');
        assert!(matches!(
            s.validate(),
            Err(BlockScreenError::TooLong {
                field: "passage",
                ..
            })
        ));
        for bad in [
            "two\nlines",
            "a\ttab",
            " leading",
            "trailing ",
            "zero\u{200B}width",
            "right\u{202E}to left",
            "bell\u{7}",
        ] {
            let mut s = screen();
            s.passage = bad.into();
            assert_eq!(
                s.validate(),
                Err(BlockScreenError::NotPlain("passage")),
                "{bad:?}"
            );
            let mut s = screen();
            s.reference = bad.into();
            assert_eq!(
                s.validate(),
                Err(BlockScreenError::NotPlain("reference")),
                "{bad:?}"
            );
        }
        let mut s = screen();
        s.source = "x".repeat(MAX_SOURCE_CHARS + 1);
        assert!(matches!(
            s.validate(),
            Err(BlockScreenError::TooLong {
                field: "source",
                ..
            })
        ));
    }

    #[test]
    fn ids_and_version_are_checked() {
        let mut s = screen();
        s.list_version = 0;
        assert_eq!(s.validate(), Err(BlockScreenError::ZeroVersion));
        let mut s = screen();
        s.member_id = UserId::new("");
        assert_eq!(s.validate(), Err(BlockScreenError::MalformedId));
    }
}
