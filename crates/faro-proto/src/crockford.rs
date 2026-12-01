//! Crockford base32, for the codes people type: enrollment codes (the
//! server makes them, devices send them back) and recovery codes
//! (`faro_crypto::passphrase`).
//!
//! The device and the server must read a typed enrollment code the same
//! way, so both call [`normalize_enroll_code`].

/// Crockford's base32 alphabet: digits and letters without I, L, O and U.
pub const ALPHABET: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";

/// Characters in an enrollment code, without its hyphen (`XXXX-XXXX`).
pub const ENROLL_CODE_LEN: usize = 8;

/// Longest typed enrollment code read, in bytes, spaces and hyphens included.
pub const MAX_ENROLL_CODE_INPUT: usize = 32;

/// A typed enrollment code as its [`ENROLL_CODE_LEN`] canonical characters,
/// or `None` if it isn't one.
///
/// Follows Crockford's decoding rules: case-insensitive, `I` and `L` read as
/// `1`, `O` as `0`, hyphens and spaces ignored. Anything else (`U`, other
/// punctuation, non-ASCII, a wrong length) is refused, so malformed input
/// never reaches the database.
pub fn normalize_enroll_code(input: &str) -> Option<String> {
    if input.len() > MAX_ENROLL_CODE_INPUT {
        return None;
    }
    let mut out = String::with_capacity(ENROLL_CODE_LEN);
    for c in input.chars() {
        let c = match c.to_ascii_uppercase() {
            '-' | ' ' => continue,
            'I' | 'L' => '1',
            'O' => '0',
            c if c.is_ascii() && ALPHABET.contains(&(c as u8)) => c,
            _ => return None,
        };
        out.push(c);
    }
    (out.len() == ENROLL_CODE_LEN).then_some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_alphabet_is_crockfords() {
        assert_eq!(ALPHABET.len(), 32);
        for c in *b"ILOU" {
            assert!(!ALPHABET.contains(&c));
        }
        let mut sorted = ALPHABET.to_vec();
        sorted.dedup();
        assert_eq!(sorted.len(), 32);
    }

    #[test]
    fn enroll_codes_are_read_with_crockfords_rules() {
        assert_eq!(normalize_enroll_code("abcd-efgh").unwrap(), "ABCDEFGH");
        assert_eq!(normalize_enroll_code(" ABCD EFGH ").unwrap(), "ABCDEFGH");
        assert_eq!(normalize_enroll_code("o1l0 iIoO").unwrap(), "01101100");
        assert!(normalize_enroll_code("ABCD-EFGU").is_none()); // U is not Crockford
        assert!(normalize_enroll_code("ABCD-EFG").is_none());
        assert!(normalize_enroll_code("ABCD-EFGHJ").is_none());
        assert!(normalize_enroll_code("ABCD/EFGH").is_none());
        assert!(normalize_enroll_code("ÅBCD-EFGH").is_none());
        assert!(normalize_enroll_code("").is_none());
        assert!(normalize_enroll_code(&"-".repeat(100)).is_none());
    }

    #[test]
    fn long_input_is_refused_before_it_is_read() {
        let padded = format!("ABCD{}EFGH", " ".repeat(MAX_ENROLL_CODE_INPUT - 8));
        assert_eq!(padded.len(), MAX_ENROLL_CODE_INPUT);
        assert_eq!(normalize_enroll_code(&padded).unwrap(), "ABCDEFGH");
        assert!(normalize_enroll_code(&format!("{padded} ")).is_none());
    }
}
