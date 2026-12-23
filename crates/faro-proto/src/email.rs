//! Email addresses in the one form the instance stores and compares.

/// Normalise an email address for storage and lookup: trimmed and lowercased.
///
/// Lowercasing the local part is technically lossy (RFC 5321 allows
/// case-sensitive local parts) but no mainstream provider uses that, and it
/// prevents duplicate accounts that differ only in case.
///
/// The web app has a port of it (`web/src/lib/crypto/email.ts`), because the
/// secret of an invitation link names the invited address in this form
/// (PROTOCOL.md §5.3). The shared test vectors (`emails`) check that they agree.
pub fn normalize_email(input: &str) -> Option<String> {
    let e = input.trim().to_lowercase();
    if e.len() > 254 || e.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return None;
    }
    let (local, domain) = e.rsplit_once('@')?;
    if local.is_empty()
        || local.len() > 64
        || local.contains('@')
        || domain.len() < 3
        || !domain.contains('.')
        || domain.starts_with('.')
        || domain.ends_with('.')
        || domain.contains("..")
        || !domain
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
    {
        return None;
    }
    Some(e)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn emails() {
        assert_eq!(
            normalize_email("  Sam@Example.ORG ").as_deref(),
            Some("sam@example.org")
        );
        for bad in [
            "",
            "sam",
            "@example.org",
            "sam@",
            "sam@localhost",
            "sam@exa mple.org",
            "sam@@example.org",
            "sam@example..org",
            "sam@.example.org",
            "sam@example.org.",
            "sa\u{0}m@example.org",
            "sam@exam_ple.org",
        ] {
            assert!(normalize_email(bad).is_none(), "{bad:?}");
        }
        assert!(normalize_email(&format!("{}@example.org", "a".repeat(65))).is_none());
    }
}
