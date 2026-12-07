//! The strict parser for every link the app accepts (docs/ALLY-APP.md §12).
//!
//! | Link | Means |
//! |---|---|
//! | `faro-ally://signin?i=<instance>#t=<token>` | Finish a sign-in this app started |
//! | `faro-ally://invite?i=<instance>#token=<token>` | Open an invitation |
//! | `https://<instance>/auth/verify#token=<token>` | The emailed sign-in link, pasted |
//!
//! Secrets ride in the fragment. Known parameters once each, nothing
//! unknown, `https` instances only (loopback `http` in a development
//! build), no credentials in a URL. Parsing a link does nothing: the caller
//! decides, and a link never acts without a screen the person confirms.

use faro_client::link::parse_instance_url;
use url::Url;

/// Longest link accepted.
pub const MAX_LINK_LEN: usize = 2048;
/// The app's URL scheme.
pub const SCHEME: &str = "faro-ally";
/// The web app's path for an emailed sign-in link.
const VERIFY_PATH: &str = "auth/verify";

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Link {
    SignIn { instance: Url, token: String },
    Invite { instance: Url, token: String },
}

impl Link {
    pub fn instance(&self) -> &Url {
        match self {
            Link::SignIn { instance, .. } | Link::Invite { instance, .. } => instance,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum LinkError {
    #[error("the link is too long")]
    TooLong,
    #[error("that isn't a Faro Ally link")]
    NotALink,
    #[error("the link names an instance Faro Ally can't use: {0}")]
    Instance(String),
    #[error("the link is missing its code or has something extra")]
    Malformed,
}

/// Whether `s` could be a token the instance issued: unpadded base64url of
/// a sensible length. Says nothing about whether it works.
pub fn is_token_shaped(s: &str) -> bool {
    (16..=128).contains(&s.len())
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// An instance address a person typed or a link carried, normalized to end
/// in `/`. `http` only for loopback, and only when `dev`.
pub fn instance_url(s: &str, dev: bool) -> Result<Url, LinkError> {
    let url = parse_instance_url(s).map_err(|e| LinkError::Instance(e.to_string()))?;
    if url.scheme() != "https" && !dev {
        return Err(LinkError::Instance("only https instances".into()));
    }
    if url.path().contains("//") {
        return Err(LinkError::Instance(
            "the address has an empty path part".into(),
        ));
    }
    Ok(url)
}

/// A link the pages asked to open outside the app: `https:` to a host,
/// `mailto:`, or a `faro://enroll` link ([`enroll_url`]). Nothing else
/// leaves the app (no `file:`, no other app's scheme, no plain `http`).
pub fn external_url(s: &str) -> Result<Url, LinkError> {
    if s.len() > MAX_LINK_LEN || s.bytes().any(|b| b.is_ascii_control() || b == b' ') {
        return Err(LinkError::NotALink);
    }
    let url = Url::parse(s).map_err(|_| LinkError::NotALink)?;
    match url.scheme() {
        "https" if url.host_str().is_some_and(|h| !h.is_empty()) => Ok(url),
        "mailto" if !url.path().is_empty() => Ok(url),
        ENROLL_SCHEME => enroll_url(s, url),
        _ => Err(LinkError::NotALink),
    }
}

/// The scheme of Faro's own client (the program on a member's computer or
/// phone), which is another app than this one.
const ENROLL_SCHEME: &str = "faro";

/// The one link of Faro's client the pages may open: the enrollment link a
/// member makes on **Computers** (`faro://enroll?i=…&c=…&m=…`), so "Open in
/// Faro" works on the computer or phone being added. It must be exactly
/// what the client's own parser takes, with the member key's fingerprint
/// and nothing else: no credentials, port, path, fragment or extra
/// parameter. Opening it enrolls nothing by itself: the client shows the
/// instance and asks the person (and, on a computer, an administrator).
fn enroll_url(s: &str, url: Url) -> Result<Url, LinkError> {
    let link = faro_client::link::parse_enroll_link(s).map_err(|_| LinkError::NotALink)?;
    let only_known = url
        .query_pairs()
        .all(|(k, _)| matches!(k.as_ref(), "i" | "c" | "m"));
    if link.member_key.is_none()
        || !only_known
        || !url.username().is_empty()
        || url.password().is_some()
        || url.port().is_some()
        || !url.path().is_empty()
    {
        return Err(LinkError::NotALink);
    }
    Ok(url)
}

/// Parse a link the app was opened with or a person pasted.
pub fn parse(s: &str, dev: bool) -> Result<Link, LinkError> {
    let s = s.trim();
    if s.len() > MAX_LINK_LEN {
        return Err(LinkError::TooLong);
    }
    if s.bytes().any(|b| b.is_ascii_control() || b == b' ') {
        return Err(LinkError::NotALink);
    }
    let url = Url::parse(s).map_err(|_| LinkError::NotALink)?;
    match url.scheme() {
        SCHEME => parse_app(&url, dev),
        "https" | "http" => parse_pasted(&url, dev),
        _ => Err(LinkError::NotALink),
    }
}

fn parse_app(url: &Url, dev: bool) -> Result<Link, LinkError> {
    if !url.username().is_empty()
        || url.password().is_some()
        || url.port().is_some()
        || !matches!(url.path(), "" | "/")
    {
        return Err(LinkError::Malformed);
    }
    // Exactly one parameter, `i`.
    let mut pairs = url.query_pairs();
    let instance = match (pairs.next(), pairs.next()) {
        (Some((k, v)), None) if k == "i" => instance_url(&v, dev)?,
        _ => return Err(LinkError::Malformed),
    };
    let fragment = url.fragment().ok_or(LinkError::Malformed)?;
    let token = |name: &str| -> Result<String, LinkError> {
        let t = fragment
            .strip_prefix(name)
            .and_then(|r| r.strip_prefix('='))
            .ok_or(LinkError::Malformed)?;
        if is_token_shaped(t) {
            Ok(t.to_owned())
        } else {
            Err(LinkError::Malformed)
        }
    };
    match url.host_str() {
        Some("signin") => Ok(Link::SignIn {
            instance,
            token: token("t")?,
        }),
        Some("invite") => Ok(Link::Invite {
            instance,
            token: token("token")?,
        }),
        _ => Err(LinkError::NotALink),
    }
}

/// `https://<instance>/auth/verify#token=<token>`, as the instance emails it.
fn parse_pasted(url: &Url, dev: bool) -> Result<Link, LinkError> {
    if url.query().is_some() {
        return Err(LinkError::Malformed);
    }
    let token = url
        .fragment()
        .and_then(|f| f.strip_prefix("token="))
        .filter(|t| is_token_shaped(t))
        .ok_or(LinkError::Malformed)?
        .to_owned();
    let base = url
        .path()
        .strip_suffix(VERIFY_PATH)
        .filter(|p| p.ends_with('/'))
        .ok_or(LinkError::NotALink)?;
    let mut instance = url.clone();
    instance.set_fragment(None);
    instance.set_path(base);
    let instance = instance_url(instance.as_str(), dev)?;
    Ok(Link::SignIn { instance, token })
}

#[cfg(test)]
mod tests {
    use super::*;

    const T: &str = "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789-_AbCdE";

    #[test]
    fn the_three_shapes() {
        let l = parse(
            &format!("faro-ally://signin?i=https%3A%2F%2Ffaro.example.org#t={T}"),
            false,
        )
        .unwrap();
        assert_eq!(
            l,
            Link::SignIn {
                instance: Url::parse("https://faro.example.org/").unwrap(),
                token: T.into()
            }
        );
        let l = parse(
            &format!("faro-ally://invite?i=https%3A%2F%2Ffaro.example.org%2Ffaro#token={T}"),
            false,
        )
        .unwrap();
        assert_eq!(
            l,
            Link::Invite {
                instance: Url::parse("https://faro.example.org/faro/").unwrap(),
                token: T.into()
            }
        );
        // The emailed link, at the root and under a path.
        for (pasted, want) in [
            (
                format!("https://faro.example.org/auth/verify#token={T}"),
                "https://faro.example.org/",
            ),
            (
                format!("  https://faro.example.org/faro/auth/verify#token={T}\n"),
                "https://faro.example.org/faro/",
            ),
        ] {
            assert_eq!(
                parse(&pasted, false).unwrap(),
                Link::SignIn {
                    instance: Url::parse(want).unwrap(),
                    token: T.into()
                }
            );
        }
    }

    #[test]
    fn refused() {
        let bad = [
            String::new(),
            "hello".into(),
            format!("faro://signin?i=https%3A%2F%2Fa.example#t={T}"),
            // Unknown action.
            format!("faro-ally://open?i=https%3A%2F%2Fa.example#t={T}"),
            // No instance, two instances, an extra parameter.
            format!("faro-ally://signin#t={T}"),
            format!("faro-ally://signin?i=https%3A%2F%2Fa.example&i=https%3A%2F%2Fb.example#t={T}"),
            format!("faro-ally://signin?i=https%3A%2F%2Fa.example&x=1#t={T}"),
            // The wrong fragment name for the action, no token, a bad token.
            format!("faro-ally://signin?i=https%3A%2F%2Fa.example#token={T}"),
            format!("faro-ally://invite?i=https%3A%2F%2Fa.example#t={T}"),
            "faro-ally://signin?i=https%3A%2F%2Fa.example".into(),
            "faro-ally://signin?i=https%3A%2F%2Fa.example#t=short".into(),
            format!("faro-ally://signin?i=https%3A%2F%2Fa.example#t={T}&u=1"),
            // The token in the query, where a server would see it.
            format!("faro-ally://signin?i=https%3A%2F%2Fa.example&t={T}"),
            // Not https; credentials; a query on the instance.
            format!("faro-ally://signin?i=http%3A%2F%2Fa.example#t={T}"),
            format!("faro-ally://signin?i=http%3A%2F%2Flocalhost%3A8080#t={T}"),
            format!("faro-ally://signin?i=https%3A%2F%2Fu%3Ap%40a.example#t={T}"),
            format!("faro-ally://signin?i=https%3A%2F%2Fa.example%2F%3Fq%3D1#t={T}"),
            format!("faro-ally://signin?i=javascript%3Aalert(1)#t={T}"),
            // A path, a port or credentials on the link itself.
            format!("faro-ally://signin/x?i=https%3A%2F%2Fa.example#t={T}"),
            format!("faro-ally://signin:80?i=https%3A%2F%2Fa.example#t={T}"),
            format!("faro-ally://u@signin?i=https%3A%2F%2Fa.example#t={T}"),
            // Pasted: another page, a query, http, no token.
            format!("https://a.example/signin#token={T}"),
            format!("https://a.example/xauth/verify#token={T}"),
            format!("https://a.example/auth/verify?x=1#token={T}"),
            format!("http://a.example/auth/verify#token={T}"),
            "https://a.example/auth/verify".into(),
            format!("https://a.example/auth/verify#token={T} extra"),
            format!(
                "https://a.example/auth/verify#token={}",
                "a".repeat(MAX_LINK_LEN)
            ),
        ];
        for b in bad {
            assert!(parse(&b, false).is_err(), "{b}");
        }
    }

    #[test]
    fn loopback_http_only_in_a_development_build() {
        let link = format!("faro-ally://signin?i=http%3A%2F%2F127.0.0.1%3A8080#t={T}");
        assert!(parse(&link, false).is_err());
        assert_eq!(
            parse(&link, true).unwrap().instance().as_str(),
            "http://127.0.0.1:8080/"
        );
        let pasted = format!("http://localhost:5173/auth/verify#token={T}");
        assert!(parse(&pasted, false).is_err());
        assert!(parse(&pasted, true).is_ok());
        // Never plain http to another host.
        assert!(parse(&format!("http://a.example/auth/verify#token={T}"), true).is_err());
    }

    #[test]
    fn what_may_be_opened_outside_the_app() {
        for ok in [
            "https://faro.example.org/admin",
            "https://example.org/a?b=c#d",
            "mailto:admin@example.org",
            // The enrollment link Computers makes, as the page writes it.
            "faro://enroll?i=https%3A%2F%2Ffaro.example.org%2F&c=ABCD-EFGH&m=0123456789abcdef",
            "faro://enroll?i=https%3A%2F%2Fexample.org%2Ffaro%2F&c=0123-4567&m=0123456789abcdef",
        ] {
            assert!(external_url(ok).is_ok(), "{ok}");
        }
        for bad in [
            "",
            "http://example.org",
            "file:///etc/passwd",
            "faro://enroll?i=x",
            // An enrollment link, but not exactly the one the pages make:
            // no fingerprint, something extra, something repeated, a
            // fragment, another host or path, or an instance over http.
            "faro://enroll?i=https%3A%2F%2Ffaro.example.org%2F&c=ABCD-EFGH",
            "faro://enroll?i=https%3A%2F%2Ffaro.example.org%2F&c=ABCD-EFGH&m=0123456789abcdef&x=1",
            "faro://enroll?i=https%3A%2F%2Ffaro.example.org%2F&c=ABCD-EFGH&m=0123456789abcdef&m=fedcba9876543210",
            "faro://enroll?i=https%3A%2F%2Ffaro.example.org%2F&c=ABCD-EFGH&m=0123456789abcdef#m=fedcba9876543210",
            "faro://enroll/x?i=https%3A%2F%2Ffaro.example.org%2F&c=ABCD-EFGH&m=0123456789abcdef",
            "faro://enroll:1?i=https%3A%2F%2Ffaro.example.org%2F&c=ABCD-EFGH&m=0123456789abcdef",
            "faro://u@enroll?i=https%3A%2F%2Ffaro.example.org%2F&c=ABCD-EFGH&m=0123456789abcdef",
            "faro://other?i=https%3A%2F%2Ffaro.example.org%2F&c=ABCD-EFGH&m=0123456789abcdef",
            "faro://enroll?i=http%3A%2F%2Ffaro.example.org%2F&c=ABCD-EFGH&m=0123456789abcdef",
            "faro://enroll?i=https%3A%2F%2Ffaro.example.org%2F&c=nope&m=0123456789abcdef",
            "faro://enroll?i=https%3A%2F%2Ffaro.example.org%2F&c=ABCD-EFGH&m=xyz",
            "faro:enroll?i=https%3A%2F%2Ffaro.example.org%2F&c=ABCD-EFGH&m=0123456789abcdef",
            "faro-ally://signin",
            "javascript:alert(1)",
            "data:text/html,hi",
            "tel:123",
            "https://",
            "mailto:",
            "https://example.org/a b",
            "x-apple.systempreferences:com.apple.preference.security",
        ] {
            assert!(external_url(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn typed_addresses() {
        assert_eq!(
            instance_url("https://faro.example.org", false)
                .unwrap()
                .as_str(),
            "https://faro.example.org/"
        );
        assert_eq!(
            instance_url(" https://faro.example.org/faro ", false)
                .unwrap()
                .as_str(),
            "https://faro.example.org/faro/"
        );
        for bad in [
            "faro.example.org",
            "ftp://a.example",
            "https://",
            "https://a.example/#x",
            "https://a.example//x",
            "http://a.example",
        ] {
            assert!(instance_url(bad, true).is_err(), "{bad}");
        }
    }
}
