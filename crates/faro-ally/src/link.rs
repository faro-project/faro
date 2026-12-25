//! The strict parser for every link the app accepts (docs/ALLY-APP.md §12).
//!
//! | Link | Means |
//! |---|---|
//! | `faro-ally://signin?i=<instance>#t=<token>` | Finish a sign-in this app started |
//! | `faro-ally://invite?i=<instance>#token=<token>[&s=<secret>&m=<key>]` | Open an invitation; `s` and `m` as in a link the member sent themself (PROTOCOL.md §5.3) |
//! | `faro-ally://open?i=<instance>&member=<id>[&n=<nonce>]` | A click on a desktop notification: open a member's feed |
//! | `https://<instance>/auth/verify#token=<token>` | The emailed sign-in link, pasted |
//!
//! Secrets ride in the fragment; `open` carries none. Known parameters once each, nothing
//! unknown, `https` instances only (loopback `http` in a development
//! build), no credentials in a URL. Parsing a link does nothing: the caller
//! decides, and a link never acts without a screen the person confirms.

use faro_client::link::parse_instance_url;
use serde::Serialize;
use url::Url;

/// Longest link accepted.
pub const MAX_LINK_LEN: usize = 2048;
/// The app's URL scheme.
pub const SCHEME: &str = "faro-ally";
/// The web app's path for an emailed sign-in link.
const VERIFY_PATH: &str = "auth/verify";

/// What a member's client adds to an invitation link it makes
/// (PROTOCOL.md §5.3). The app only carries it to its own invitation page,
/// which checks it and never sends `s` anywhere. `Debug` leaves `s` out.
#[derive(Clone, PartialEq, Eq, Serialize)]
pub struct InvitePrivate {
    /// The link secret, [`LINK_SECRET_LEN`] characters.
    pub s: String,
    /// The member's 32-byte signing key, base64url.
    pub m: String,
}

impl std::fmt::Debug for InvitePrivate {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("InvitePrivate")
            .field("m", &self.m)
            .finish_non_exhaustive()
    }
}

/// Characters of a link secret (PROTOCOL.md §5.3): 56 bytes, base64url.
const LINK_SECRET_LEN: usize = 75;
/// Characters of a 32-byte key, base64url.
const KEY_LEN: usize = 43;

/// Exactly `len` characters of base64url. The page (or the client an
/// enrollment link is for) decodes it and checks the rest.
fn is_b64url(s: &str, len: usize) -> bool {
    s.len() == len
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Link {
    SignIn {
        instance: Url,
        token: String,
    },
    Invite {
        instance: Url,
        token: String,
        /// What the member's own link adds to the token, if it is one.
        own: Option<InvitePrivate>,
    },
    /// Open a member's feed. Any page or program can fire this link, so the
    /// core acts on it only for an instance and member it already knows,
    /// and asks the person unless `nonce` is this run's (core.rs).
    Open {
        instance: Url,
        member: String,
        nonce: Option<String>,
    },
}

impl Link {
    pub fn instance(&self) -> &Url {
        match self {
            Link::SignIn { instance, .. }
            | Link::Invite { instance, .. }
            | Link::Open { instance, .. } => instance,
        }
    }
}

/// Whether `s` is a member's user id: `usr_` and a short run of the
/// characters an id is made of. Says nothing about whether it exists.
pub fn is_member_id(s: &str) -> bool {
    s.strip_prefix("usr_").is_some_and(|rest| {
        (1..=64).contains(&rest.len())
            && rest
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    })
}

/// The per-run value a notification's link carries: 32 lowercase hex
/// characters.
pub fn is_nonce(s: &str) -> bool {
    s.len() == 32 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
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
    (16..=128).contains(&s.len()) && is_b64url(s, s.len())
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
/// member makes on **Computers** (`faro://enroll?i=…&c=…&m=…[&s=…]`), so
/// "Open in Faro" works on the computer or phone being added. It must be
/// exactly what the client's own parser takes, with the member key's
/// fingerprint, at most one link secret (`s`, PROTOCOL.md §5.3) in its exact
/// length, and nothing else: no credentials, port, path, fragment or extra
/// parameter. Opening it enrolls nothing by itself: the client shows the
/// instance and asks the person (and, on a computer, an administrator).
fn enroll_url(s: &str, url: Url) -> Result<Url, LinkError> {
    let link = faro_client::link::parse_enroll_link(s).map_err(|_| LinkError::NotALink)?;
    let mut secrets = 0;
    let only_known = url.query_pairs().all(|(k, v)| match k.as_ref() {
        "i" | "c" | "m" => true,
        "s" => {
            secrets += 1;
            secrets == 1 && is_b64url(&v, LINK_SECRET_LEN)
        }
        _ => false,
    });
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
    if url.host_str() == Some("open") {
        return parse_open(url, dev);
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
        Some("invite") => {
            let (token, own) = parse_invite_fragment(fragment)?;
            Ok(Link::Invite {
                instance,
                token,
                own,
            })
        }
        _ => Err(LinkError::NotALink),
    }
}

/// `token=<token>`, or `token=<token>&s=<secret>&m=<key>`: in that order,
/// each once, both of the last two or neither, and nothing else.
fn parse_invite_fragment(fragment: &str) -> Result<(String, Option<InvitePrivate>), LinkError> {
    let mut parts = fragment.split('&');
    let mut value = |name: &str| {
        parts
            .next()
            .map(|p| {
                p.strip_prefix(name)
                    .and_then(|r| r.strip_prefix('='))
                    .ok_or(LinkError::Malformed)
            })
            .transpose()
    };
    let token = value("token")?.ok_or(LinkError::Malformed)?;
    let own = match (value("s")?, value("m")?) {
        (None, None) => None,
        (Some(s), Some(m)) if is_b64url(s, LINK_SECRET_LEN) && is_b64url(m, KEY_LEN) => {
            Some(InvitePrivate {
                s: s.to_owned(),
                m: m.to_owned(),
            })
        }
        _ => return Err(LinkError::Malformed),
    };
    if parts.next().is_some() || !is_token_shaped(token) {
        return Err(LinkError::Malformed);
    }
    Ok((token.to_owned(), own))
}

/// `faro-ally://open?i=<instance>&member=<id>[&n=<nonce>]`: each parameter
/// once, no others, and no fragment (it carries no secret).
fn parse_open(url: &Url, dev: bool) -> Result<Link, LinkError> {
    if url.fragment().is_some() {
        return Err(LinkError::Malformed);
    }
    let (mut instance, mut member, mut nonce) = (None, None, None);
    for (k, v) in url.query_pairs() {
        let slot = match k.as_ref() {
            "i" => &mut instance,
            "member" => &mut member,
            "n" => &mut nonce,
            _ => return Err(LinkError::Malformed),
        };
        if slot.replace(v.into_owned()).is_some() {
            return Err(LinkError::Malformed);
        }
    }
    let (Some(instance), Some(member)) = (instance, member) else {
        return Err(LinkError::Malformed);
    };
    if !is_member_id(&member) || nonce.as_deref().is_some_and(|n| !is_nonce(n)) {
        return Err(LinkError::Malformed);
    }
    Ok(Link::Open {
        instance: instance_url(&instance, dev)?,
        member,
        nonce,
    })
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
                token: T.into(),
                own: None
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
            format!("faro-ally://close?i=https%3A%2F%2Fa.example#t={T}"),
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

    /// A link secret's and a key's worth of base64url.
    fn secret() -> String {
        "aB-_9".repeat(15)
    }

    #[test]
    fn an_invitation_the_member_sent_themself() {
        let (s, m) = (secret(), T);
        let i = "faro-ally://invite?i=https%3A%2F%2Fa.example";
        let l = parse(&format!("{i}#token={T}&s={s}&m={m}"), false).unwrap();
        assert_eq!(
            l,
            Link::Invite {
                instance: Url::parse("https://a.example/").unwrap(),
                token: T.into(),
                own: Some(InvitePrivate {
                    s: s.clone(),
                    m: m.into()
                })
            }
        );
        // The secret never shows in a log line.
        assert!(!format!("{l:?}").contains(&s));
        for bad in [
            // One without the other, repeated, reordered, or something else.
            format!("{i}#token={T}&s={s}"),
            format!("{i}#token={T}&m={m}"),
            format!("{i}#token={T}&m={m}&s={s}"),
            format!("{i}#s={s}&m={m}&token={T}"),
            format!("{i}#s={s}&m={m}"),
            format!("{i}#token={T}&s={s}&s={s}&m={m}"),
            format!("{i}#token={T}&s={s}&m={m}&m={m}"),
            format!("{i}#token={T}&s={s}&m={m}&x=1"),
            format!("{i}#token={T}&s={s}&m={m}&"),
            format!("{i}#token={T}&"),
            // The wrong length or alphabet.
            format!("{i}#token={T}&s={s}A&m={m}"),
            format!("{i}#token={T}&s={}&m={m}", &s[1..]),
            format!("{i}#token={T}&s={s}&m={}", &m[1..]),
            format!("{i}#token={T}&s={s}&m={m}A"),
            format!("{i}#token={T}&s={}%41&m={m}", &s[3..]),
            format!("{i}#token={T}&s={}.&m={m}", &s[1..]),
            // Where a server would see it, or on another link.
            format!("{i}&s={s}&m={m}#token={T}"),
            format!("faro-ally://signin?i=https%3A%2F%2Fa.example#t={T}&s={s}&m={m}"),
            // Pasted: still only the emailed sign-in link.
            format!("https://a.example/invite#token={T}&s={s}&m={m}"),
            format!("https://a.example/invite#token={T}"),
            format!("https://a.example/auth/verify#token={T}&s={s}&m={m}"),
        ] {
            assert!(parse(&bad, false).is_err(), "{bad}");
        }
    }

    #[test]
    fn an_enrollment_link_may_carry_one_link_secret() {
        let s = secret();
        let l = "faro://enroll?i=https%3A%2F%2Ffaro.example.org%2F&c=ABCD-EFGH&m=0123456789abcdef";
        assert!(external_url(&format!("{l}&s={s}")).is_ok());
        for bad in [
            format!("{l}&s="),
            format!("{l}&s"),
            format!("{l}&s={}", &s[1..]),
            format!("{l}&s={s}A"),
            format!("{l}&s={}%2B", &s[1..]),
            format!("{l}&s={}.", &s[1..]),
            format!("{l}&s={s}&s={s}"),
            format!("{l}&S={s}"),
            format!("{l}&s={s}&x=1"),
            format!("{l}#s={s}"),
            // The fingerprint is still needed.
            format!("faro://enroll?i=https%3A%2F%2Ffaro.example.org%2F&c=ABCD-EFGH&s={s}"),
        ] {
            assert!(external_url(&bad).is_err(), "{bad}");
        }
    }

    const N: &str = "0123456789abcdef0123456789abcdef";

    #[test]
    fn the_open_link() {
        let a = "faro-ally://open?i=https%3A%2F%2Ffaro.example.org&member=usr_abc123";
        assert_eq!(
            parse(a, false).unwrap(),
            Link::Open {
                instance: Url::parse("https://faro.example.org/").unwrap(),
                member: "usr_abc123".into(),
                nonce: None
            }
        );
        let with_nonce = format!("{a}&n={N}");
        assert_eq!(
            parse(&with_nonce, false).unwrap(),
            Link::Open {
                instance: Url::parse("https://faro.example.org/").unwrap(),
                member: "usr_abc123".into(),
                nonce: Some(N.into())
            }
        );
        // The parameters in any order.
        assert!(parse(
            &format!("faro-ally://open?n={N}&member=usr_a&i=https%3A%2F%2Fa.example"),
            false
        )
        .is_ok());
    }

    #[test]
    fn the_open_link_is_strict() {
        let i = "i=https%3A%2F%2Fa.example";
        let bad = [
            // Missing parts.
            "faro-ally://open".to_owned(),
            format!("faro-ally://open?{i}"),
            "faro-ally://open?member=usr_a".to_owned(),
            // Each parameter once; no others.
            format!("faro-ally://open?{i}&{i}&member=usr_a"),
            format!("faro-ally://open?{i}&member=usr_a&member=usr_b"),
            format!("faro-ally://open?{i}&member=usr_a&n={N}&n={N}"),
            format!("faro-ally://open?{i}&member=usr_a&x=1"),
            // Not a member id.
            format!("faro-ally://open?{i}&member=abc"),
            format!("faro-ally://open?{i}&member=usr_"),
            format!("faro-ally://open?{i}&member=usr_a%2Fb"),
            format!("faro-ally://open?{i}&member=usr_a b"),
            format!("faro-ally://open?{i}&member=usr_{}", "a".repeat(65)),
            // Not this app's nonce: wrong length, case or characters.
            format!("faro-ally://open?{i}&member=usr_a&n=abc"),
            format!("faro-ally://open?{i}&member=usr_a&n={}", N.to_uppercase()),
            format!("faro-ally://open?{i}&member=usr_a&n={}g", &N[1..]),
            // A fragment, where the other links hide secrets.
            format!("faro-ally://open?{i}&member=usr_a#t={T}"),
            // An instance the other links wouldn't take.
            "faro-ally://open?i=http%3A%2F%2Fa.example&member=usr_a".to_owned(),
            "faro-ally://open?i=https%3A%2F%2Fu%3Ap%40a.example&member=usr_a".to_owned(),
            // A path, a port or credentials on the link itself.
            format!("faro-ally://open/x?{i}&member=usr_a"),
            format!("faro-ally://open:80?{i}&member=usr_a"),
            format!("faro-ally://u@open?{i}&member=usr_a"),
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
