//! Reducing a browser tab's URL to what leaves the agent.
//!
//! Only `scheme://host/`, for `http` and `https` pages. Domain
//! categorization looks at the host only (`faro_detect`'s `normalize_host`),
//! and so does the report's top-domains list, so the path, query, fragment,
//! port and any user name or password are dropped. Other schemes (`file:`,
//! `about:`, `chrome:`, `favorites:` and so on) give no URL.
//!
//! One implementation for every place that reduces: the macOS and Windows
//! browser readers in the agent, and the service, which reduces again
//! whatever an agent sends (#249).

/// Longest URL or address-field text we parse. Real URLs can be longer, but
/// the host is always near the start and nothing past this is kept anyway.
/// `faro_ipc::limits::MAX_URL_BYTES` is defined from this.
pub const MAX_URL_LEN: usize = 8 * 1024;

/// Reduce a page URL to what leaves the agent: `scheme://host/` for `http`
/// and `https`, `None` for anything else. The host comes out lowercased and,
/// for international names, in punycode, as domain lists store it.
pub fn reduce_url(raw: &str) -> Option<String> {
    let raw = raw.trim();
    if raw.is_empty() || raw.len() > MAX_URL_LEN {
        return None;
    }
    let url = url::Url::parse(raw).ok()?;
    let scheme = url.scheme();
    if scheme != "http" && scheme != "https" {
        return None;
    }
    let host = match url.host()? {
        url::Host::Domain(d) => d.trim_end_matches('.').to_owned(),
        url::Host::Ipv4(ip) => ip.to_string(),
        url::Host::Ipv6(ip) => format!("[{ip}]"),
    };
    if host.is_empty() {
        return None;
    }
    Some(format!("{scheme}://{host}/"))
}

/// Reduce an address field's text like [`reduce_url`]. Browsers often hide
/// the scheme (`example.com/page`), so text without one is read as
/// `https`. Text with spaces, or a single word without a dot, is a search,
/// not an address.
pub fn reduce_address_text(text: &str) -> Option<String> {
    let t = text.trim();
    if t.is_empty() || t.len() > MAX_URL_LEN || t.chars().any(char::is_whitespace) {
        return None;
    }
    if has_scheme(t) {
        return reduce_url(t);
    }
    let reduced = reduce_url(&format!("https://{t}"))?;
    let host = reduced.strip_prefix("https://")?.trim_end_matches('/');
    let ip = host.starts_with('[') || host.parse::<std::net::Ipv4Addr>().is_ok();
    (ip || host.contains('.')).then_some(reduced)
}

/// `scheme://…`, where the scheme has only the characters a scheme may.
fn has_scheme(t: &str) -> bool {
    t.split_once("://").is_some_and(|(s, _)| {
        s.chars().next().is_some_and(|c| c.is_ascii_alphabetic())
            && s.chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.'))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn urls_reduce_to_scheme_and_host() {
        let cases = [
            (
                "https://example.com/a/b?q=secret#frag",
                Some("https://example.com/"),
            ),
            ("http://Example.COM", Some("http://example.com/")),
            (
                "https://user:pass@example.com:8443/x",
                Some("https://example.com/"),
            ),
            (
                "https://user:pw@Example.org:8443/a/b?q=1#f",
                Some("https://example.org/"),
            ),
            (
                "https://www.example.com./",
                Some("https://www.example.com/"),
            ),
            ("http://example.org.", Some("http://example.org/")),
            (
                "https://bücher.example/",
                Some("https://xn--bcher-kva.example/"),
            ),
            ("https://192.168.1.1/admin", Some("https://192.168.1.1/")),
            ("http://[::1]:8080/", Some("http://[::1]/")),
            ("  https://example.com  ", Some("https://example.com/")),
            ("file:///Users/sam/secret.pdf", None),
            ("file:///C:/Users/sam/secret.pdf", None),
            ("edge://settings", None),
            ("about:blank", None),
            ("chrome://newtab/", None),
            ("favorites://", None),
            ("data:text/html,hi", None),
            ("blob:https://example.com/uuid", None),
            ("javascript:alert(1)", None),
            ("not a url", None),
            ("", None),
        ];
        for (raw, want) in cases {
            assert_eq!(reduce_url(raw).as_deref(), want, "{raw}");
        }
    }

    #[test]
    fn long_urls_are_refused_past_the_limit_only() {
        let at_limit = format!("https://example.com/{}", "a".repeat(MAX_URL_LEN - 20));
        assert_eq!(at_limit.len(), MAX_URL_LEN);
        assert_eq!(
            reduce_url(&at_limit).as_deref(),
            Some("https://example.com/")
        );
        assert_eq!(
            reduce_url(&format!("https://example.com/{}", "a".repeat(MAX_URL_LEN))),
            None
        );
        assert_eq!(reduce_address_text(&"a".repeat(MAX_URL_LEN + 1)), None);
    }

    #[test]
    fn a_reduced_url_reduces_to_itself() {
        for raw in [
            "https://example.com/a?b",
            "http://[::1]:8080/",
            "https://bücher.example/",
        ] {
            let once = reduce_url(raw).unwrap();
            assert_eq!(reduce_url(&once).as_deref(), Some(once.as_str()));
        }
    }

    #[test]
    fn address_text_reduces_like_a_url() {
        let cases = [
            ("example.com/page?q=1", Some("https://example.com/")),
            ("example.com", Some("https://example.com/")),
            ("http://example.com/x", Some("http://example.com/")),
            ("localhost:3000/x", None),
            ("10.0.0.1/router", Some("https://10.0.0.1/")),
            ("chrome://settings", None),
            ("edge://settings", None),
            ("example.com:8080/x", Some("https://example.com/")),
            ("a.com/?u=http://b.com", Some("https://a.com/")),
            ("faro", None),
            ("how to fix a bike", None),
            ("about:blank", None),
            ("", None),
        ];
        for (text, want) in cases {
            assert_eq!(reduce_address_text(text).as_deref(), want, "{text}");
        }
    }

    #[test]
    fn scheme_detection() {
        assert!(has_scheme("https://x"));
        assert!(has_scheme("chrome-extension://abc"));
        assert!(!has_scheme("a.com/?u=http://b.com"));
        assert!(!has_scheme("://x"));
        assert!(!has_scheme("1http://x"));
        assert!(!has_scheme("example.com"));
    }
}
