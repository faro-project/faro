//! Every request the app makes goes through here.
//!
//! The pages have no network access of their own (the window's Content
//! Security Policy allows none). They ask the core, and the core decides
//! three things the pages can't influence:
//!
//! * **the host**, from the account, never from the page;
//! * **the path**, checked against [`allowed`] before anything is sent;
//! * **the credential**, added here and never shown to the pages.
//!
//! Redirects are never followed, responses are size-capped, and `http` is
//! only ever loopback in a development build ([`crate::link::instance_url`]).

use crate::error::{CoreError, CoreResult};
use faro_client::ClientOptions;
use std::sync::Mutex;
use std::time::Duration;
use url::Url;

/// A response larger than this is refused unless the caller asks for less.
pub const DEFAULT_MAX_BYTES: usize = 32 * 1024 * 1024;
/// The most a caller can ask for.
pub const HARD_MAX_BYTES: usize = 64 * 1024 * 1024;
/// Largest request body the pages may send.
pub const MAX_REQUEST_BYTES: usize = 8 * 1024 * 1024;
/// Longest path and query.
pub const MAX_PATH_LEN: usize = 2048;

const TIMEOUT: Duration = Duration::from_secs(30);

/// Readable without signing in.
const PUBLIC: &[&str] = &["/.well-known/faro", "/v1/branding", "/v1/privacy-notice"];

/// What the pages may call, by first path segment under `/v1/`.
const ALLOWED_V1: &[&str] = &[
    "me",
    "members",
    "ally",
    "blobs",
    "invites",
    "groups",
    "group-invites",
    "group-directory",
    "group-messages",
    "proposals",
    "join-requests",
    "reach-outs",
    "privacy-notice",
    "branding",
];

/// Under an allowed prefix and still not the pages' to call: the core owns
/// the push registration.
const REFUSED: &[&str] = &["/v1/me/push-registration"];

const METHODS: &[&str] = &["GET", "POST", "PUT", "PATCH", "DELETE"];

/// The one request under `/v1/devices` that is a person's and not a
/// device's: a member approving their own computer or phone,
/// `POST /v1/devices/{id}/endorse`. The instance takes it from a signed-in
/// member, with an endorsement the pages sign with the member's key. Every
/// other path under `/v1/devices` is a device's own (enrolling, its inbox
/// key, its block list) and stays refused.
fn is_endorsement(method: &str, path: &str) -> bool {
    method == "POST"
        && path
            .strip_prefix("/v1/devices/")
            .and_then(|rest| rest.strip_suffix("/endorse"))
            .is_some_and(|id| faro_proto::DeviceId::new(id).is_well_formed())
}

/// The part of `path_and_query` before `?`.
fn path_of(path_and_query: &str) -> &str {
    path_and_query
        .split_once('?')
        .map_or(path_and_query, |(p, _)| p)
}

/// Whether `prefix` is `path` or a whole-segment ancestor of it.
fn under(path: &str, prefix: &str) -> bool {
    path.strip_prefix(prefix)
        .is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
}

/// Whether the path is written plainly enough to judge: no dot segments,
/// no empty segments, no backslash, nothing encoded that could become one
/// of those after the instance decodes it.
fn is_plain(path_and_query: &str) -> bool {
    if path_and_query.len() > MAX_PATH_LEN || !path_and_query.starts_with('/') {
        return false;
    }
    if path_and_query
        .bytes()
        .any(|b| b.is_ascii_control() || b == b' ' || b == b'#' || b == b'\\' || !b.is_ascii())
    {
        return false;
    }
    let path = path_of(path_and_query);
    if path.contains("//") {
        return false;
    }
    // Percent escapes: well-formed, and never a slash, a backslash, a dot,
    // a percent sign or a control character.
    let bytes = path.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            let hex = bytes
                .get(i + 1..i + 3)
                .and_then(|h| std::str::from_utf8(h).ok());
            let Some(v) = hex.and_then(|h| u8::from_str_radix(h, 16).ok()) else {
                return false;
            };
            if matches!(v, b'/' | b'\\' | b'.' | b'%') || v < 0x20 || v == 0x7f {
                return false;
            }
            i += 3;
        } else {
            i += 1;
        }
    }
    path.split('/').all(|seg| seg != "." && seg != "..")
}

/// Whether the pages may make this request. `path_and_query` is as the
/// pages wrote it: `/v1/ally/feed?member=…`.
pub fn allowed(method: &str, path_and_query: &str) -> bool {
    if !METHODS.contains(&method) || !is_plain(path_and_query) {
        return false;
    }
    let path = path_of(path_and_query);
    if REFUSED.iter().any(|r| under(path, r)) {
        return false;
    }
    if path == "/.well-known/faro" {
        return method == "GET";
    }
    if is_endorsement(method, path) {
        return true;
    }
    path.strip_prefix("/v1/").is_some_and(|rest| {
        let first = rest.split('/').next().unwrap_or("");
        ALLOWED_V1.contains(&first)
    })
}

/// Whether an allowed path can be read by someone who isn't signed in.
pub fn is_public(method: &str, path_and_query: &str) -> bool {
    method == "GET" && PUBLIC.iter().any(|p| under(path_of(path_and_query), p))
}

/// `base` (ending in `/`) with `path_and_query` (starting with `/`) under
/// it. The result is checked to still be under `base`: nothing a path says
/// can change the host or climb out of the instance's own prefix.
pub fn join(base: &Url, path_and_query: &str) -> CoreResult<Url> {
    let refuse = || CoreError::new("path_not_allowed", "That request isn't one the app makes.");
    if !is_plain(path_and_query) || !base.path().ends_with('/') {
        return Err(refuse());
    }
    let url = base.join(&path_and_query[1..]).map_err(|_| refuse())?;
    let want = format!("{}{}", base.path(), &path_of(path_and_query)[1..]);
    if url.origin() != base.origin()
        || url.scheme() != base.scheme()
        || url.path() != want
        || url.fragment().is_some()
        || !url.username().is_empty()
        || url.password().is_some()
    {
        return Err(refuse());
    }
    Ok(url)
}

/// One answer from an instance or the relay.
#[derive(Debug, Clone)]
pub struct Reply {
    pub status: u16,
    pub retry_after_secs: Option<u64>,
    pub content_type: Option<String>,
    pub body: Vec<u8>,
}

impl Reply {
    pub fn is_success(&self) -> bool {
        (200..300).contains(&self.status)
    }

    pub fn json<T: serde::de::DeserializeOwned>(&self) -> CoreResult<T> {
        serde_json::from_slice(&self.body).map_err(|_| {
            CoreError::new(
                "bad_response",
                "The instance answered with something unexpected.",
            )
        })
    }

    /// The `error` code of the instance's error body, if it has one.
    pub fn error_code(&self) -> Option<String> {
        serde_json::from_slice::<serde_json::Value>(&self.body)
            .ok()?
            .get("error")?
            .as_str()
            .map(str::to_owned)
    }
}

/// The HTTP clients. One per scheme: an `https` client refuses anything
/// else, and the plain one exists only in a development build.
pub struct Http {
    user_agent: &'static str,
    https: Mutex<Option<reqwest::Client>>,
    plain: Mutex<Option<reqwest::Client>>,
}

impl Http {
    pub fn new() -> Self {
        Http {
            user_agent: "faro-ally",
            https: Mutex::new(None),
            plain: Mutex::new(None),
        }
    }

    fn client(&self, url: &Url) -> CoreResult<reqwest::Client> {
        let slot = if url.scheme() == "https" {
            &self.https
        } else {
            &self.plain
        };
        let mut slot = slot.lock().expect("lock");
        if let Some(c) = slot.as_ref() {
            return Ok(c.clone());
        }
        let opts = ClientOptions {
            timeout: TIMEOUT,
            ca_file: None,
            product: self.user_agent,
        };
        let client = faro_client::http_client_builder(url, &opts)
            .and_then(|b| {
                b.timeout(TIMEOUT)
                    .build()
                    .map_err(|e| faro_client::ClientError::Build(e.to_string()))
            })
            .map_err(|e| CoreError::network(e.to_string()))?;
        *slot = Some(client.clone());
        Ok(client)
    }

    /// Send one request. `url` is already checked by the caller.
    pub async fn send(
        &self,
        method: &str,
        url: Url,
        bearer: Option<&str>,
        body: Option<Vec<u8>>,
        max_bytes: usize,
    ) -> CoreResult<Reply> {
        let method = reqwest::Method::from_bytes(method.as_bytes())
            .map_err(|_| CoreError::new("path_not_allowed", "Unknown method."))?;
        let mut req = self
            .client(&url)?
            .request(method, url)
            .header(reqwest::header::ACCEPT, "application/json");
        if let Some(token) = bearer {
            req = req.bearer_auth(token);
        }
        if let Some(body) = body {
            req = req
                .header(reqwest::header::CONTENT_TYPE, "application/json")
                .body(body);
        }
        let mut resp = req
            .send()
            .await
            .map_err(|e| CoreError::network(faro_client::describe_transport_error(&e)))?;
        let status = resp.status().as_u16();
        let header = |name: reqwest::header::HeaderName| {
            resp.headers()
                .get(name)
                .and_then(|v| v.to_str().ok())
                .map(str::to_owned)
        };
        let retry_after_secs =
            header(reqwest::header::RETRY_AFTER).and_then(|v| v.trim().parse::<u64>().ok());
        let content_type = header(reqwest::header::CONTENT_TYPE);
        let too_large =
            || CoreError::new("too_large", "The answer was larger than the app accepts.");
        if resp.content_length().is_some_and(|n| n > max_bytes as u64) {
            return Err(too_large());
        }
        let mut body = Vec::new();
        while let Some(chunk) = resp
            .chunk()
            .await
            .map_err(|e| CoreError::network(faro_client::describe_transport_error(&e)))?
        {
            if body.len() + chunk.len() > max_bytes {
                return Err(too_large());
            }
            body.extend_from_slice(&chunk);
        }
        Ok(Reply {
            status,
            retry_after_secs,
            content_type,
            body,
        })
    }
}

/// Why no live connection opened.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LiveRefused {
    /// The session is gone (or the account can't be used): don't retry.
    Gone,
    /// The instance has no live hints.
    NotOffered,
    /// Anything else: retry later.
    Other,
}

impl Http {
    /// Open `url` (`/v1/live`) as a WebSocket with the session `bearer`.
    pub async fn live(
        &self,
        url: Url,
        bearer: &str,
    ) -> Result<faro_client::live::LiveSocket, LiveRefused> {
        use faro_client::live::{upgrade, UpgradeFailed};
        let req = self
            .client(&url)
            .map_err(|_| LiveRefused::Other)?
            .get(url)
            .bearer_auth(bearer);
        match upgrade(req).await {
            Ok(socket) => Ok(socket),
            Err(UpgradeFailed::Refused(resp)) => Err(match resp.status().as_u16() {
                401 | 403 => LiveRefused::Gone,
                404 => LiveRefused::NotOffered,
                _ => LiveRefused::Other,
            }),
            Err(UpgradeFailed::Transport(_)) => Err(LiveRefused::Other),
        }
    }
}

impl Default for Http {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn what_the_pages_may_call() {
        for (m, p) in [
            ("GET", "/.well-known/faro"),
            ("GET", "/v1/me"),
            ("PATCH", "/v1/me"),
            ("GET", "/v1/me/sessions"),
            ("DELETE", "/v1/me/sessions/0123456789abcdef01234567"),
            ("GET", "/v1/ally/feed?member=usr_1&limit=50"),
            ("GET", "/v1/ally/summary"),
            ("GET", "/v1/blobs/abc"),
            ("POST", "/v1/invites/accept"),
            // An ally's link proof (PROTOCOL.md §5.3): under `ally`, like
            // everything an ally does with their own links.
            ("PUT", "/v1/ally/members/usr_1/link-proof"),
            ("GET", "/v1/groups/grp_1/members"),
            ("POST", "/v1/reach-outs"),
            ("GET", "/v1/branding/logo"),
            ("GET", "/v1/members/usr_1/keys?x=a%2Fb"),
            ("GET", "/v1/members/a%20b"),
            // A member approving their own computer.
            ("POST", "/v1/devices/dev_1/endorse"),
            ("POST", "/v1/devices/dev_01HZX-a_b/endorse"),
        ] {
            assert!(allowed(m, p), "{m} {p}");
        }
    }

    #[test]
    fn what_they_may_not() {
        for (m, p) in [
            ("GET", "/admin/api/settings"),
            ("POST", "/v1/setup"),
            ("POST", "/v1/auth/magic-link"),
            ("POST", "/v1/auth/app/start"),
            ("POST", "/v1/auth/logout"),
            // A device's own routes, and anything near the one a member
            // may call that isn't exactly it.
            ("GET", "/v1/devices"),
            ("POST", "/v1/devices/enroll"),
            ("GET", "/v1/devices/self"),
            ("GET", "/v1/devices/dev_1"),
            ("DELETE", "/v1/devices/dev_1"),
            ("PUT", "/v1/devices/self/inbox-key"),
            ("GET", "/v1/devices/self/block-list"),
            ("POST", "/v1/devices/self/reach-out"),
            ("GET", "/v1/devices/dev_1/endorse"),
            ("PUT", "/v1/devices/dev_1/endorse"),
            ("POST", "/v1/devices/dev_1/endorse/x"),
            ("POST", "/v1/devices/dev_1/x/endorse"),
            ("POST", "/v1/devices/endorse"),
            ("POST", "/v1/devices/self/endorse"),
            ("POST", "/v1/devices/enroll/endorse"),
            ("POST", "/v1/devices/dev_/endorse"),
            ("POST", "/v1/devices/usr_1/endorse"),
            ("POST", "/v1/devices/dev_a%20b/endorse"),
            ("POST", "/v1/devicesx/dev_1/endorse"),
            ("POST", "/v1/events:batch"),
            ("POST", "/v1/heartbeat"),
            ("GET", "/v1/reports"),
            ("GET", "/v1/updates"),
            ("PUT", "/v1/me/push-registration"),
            ("DELETE", "/v1/me/push-registration"),
            ("POST", "/.well-known/faro"),
            ("GET", "/.well-known/other"),
            // A prefix that only looks allowed.
            ("GET", "/v1/mexico"),
            ("GET", "/v1/me-too"),
            ("GET", "/v1"),
            ("GET", "/v1/"),
            ("GET", "/"),
            ("GET", ""),
            ("GET", "v1/me"),
            // Climbing out, however it is spelled.
            ("GET", "/v1/me/../auth/logout"),
            ("GET", "/v1/me/%2e%2e/auth/logout"),
            ("GET", "/v1/me/%2E%2E/admin"),
            ("GET", "/v1/me/.%2e/admin"),
            ("GET", "/v1/me/./x"),
            ("GET", "/v1/me//x"),
            ("GET", "//evil.example/v1/me"),
            ("GET", "/v1/me%2f..%2fauth"),
            ("GET", "/v1/me%5c..%5cauth"),
            ("GET", "/v1/me\\..\\auth"),
            ("GET", "/v1/me/%252e%252e/auth"),
            ("GET", "/v1/me/%zz"),
            ("GET", "/v1/me/%2"),
            ("GET", "/v1/me#frag"),
            ("GET", "/v1/me\n"),
            ("GET", "/v1/me x"),
            ("GET", "/v1/mé"),
            // Methods the pages have no use for.
            ("HEAD", "/v1/me"),
            ("OPTIONS", "/v1/me"),
            ("CONNECT", "/v1/me"),
            ("get", "/v1/me"),
        ] {
            assert!(!allowed(m, p), "{m} {p:?}");
        }
        assert!(!allowed(
            "GET",
            &format!("/v1/me/{}", "a".repeat(MAX_PATH_LEN))
        ));
    }

    #[test]
    fn public_paths() {
        assert!(is_public("GET", "/.well-known/faro"));
        assert!(is_public("GET", "/v1/branding/logo?v=2"));
        assert!(is_public("GET", "/v1/privacy-notice"));
        assert!(!is_public("GET", "/v1/me"));
        assert!(!is_public("POST", "/v1/branding"));
        assert!(!is_public("GET", "/v1/brandingx"));
    }

    #[test]
    fn joins_stay_under_the_instance() {
        let root = Url::parse("https://faro.example.org/").unwrap();
        let sub = Url::parse("https://faro.example.org/faro/").unwrap();
        assert_eq!(
            join(&root, "/v1/me?x=1").unwrap().as_str(),
            "https://faro.example.org/v1/me?x=1"
        );
        assert_eq!(
            join(&sub, "/v1/ally/feed?member=a").unwrap().as_str(),
            "https://faro.example.org/faro/v1/ally/feed?member=a"
        );
        for bad in [
            "//evil.example/x",
            "/../x",
            "/v1/%2e%2e/%2e%2e/x",
            "https://evil.example/",
            "/v1/me#x",
            "/\\evil.example",
        ] {
            assert!(join(&sub, bad).is_err(), "{bad}");
        }
    }
}
