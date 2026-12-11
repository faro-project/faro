//! # faro-client
//!
//! The device side of the instance API, shared by every client platform:
//! the desktop service (`faro-service`) and the iOS core (`faro-mobile`).
//! Nothing here knows where a platform keeps its keys or its state; it
//! decides what to send and what to trust.
//!
//! | Module | Role |
//! |---|---|
//! | [`link`] | `faro://enroll` links and enrollment codes |
//! | [`client`] | the signed, size-bounded instance API client |
//! | [`enroll`] | discovery, registration, endorsement verification, manifest bootstrap |
//! | [`uplink`] | uploading the outbox and sending heartbeats |
//! | [`block`] | publishing the inbox key and fetching the sealed block list |
//! | [`reach_out`] | reaching out to the member's allies from the device |
//! | [`fetch`] | the instance's update mirror, and verifying its metadata |
//! | [`bundle`] | unpacking a verified data bundle |
//! | [`backoff`] | jittered exponential backoff |
//!
//! ## Invariants kept here
//!
//! * **The instance is untrusted.** Responses are size-capped before
//!   parsing, redirects are never followed, endorsements are verified
//!   against the member key pinned at enrollment, the first manifest is
//!   bootstrapped no lower than the endorsement's anchor, and the instance
//!   identity key is pinned and re-checked.
//! * **Updates trust the project, never the instance** (invariant 5):
//!   metadata goes through `faro-update` against the caller's root.
//! * **HTTP and TLS** are `reqwest` on rustls with ring and the OS trust
//!   store, which build for macOS, Windows, Linux and iOS alike. Android
//!   has no store `rustls-native-certs` can find, so there the client reads
//!   the system's CA directories itself (`tls`).

pub mod backoff;
pub mod block;
pub mod bundle;
pub mod client;
pub mod enroll;
pub mod fetch;
pub mod link;
pub mod live;
pub mod reach_out;
mod tls;
pub mod uplink;

pub use client::{ClientError, ClientOptions, Failure, InstanceClient};
pub use enroll::Enrollment;
pub use reach_out::ReachOutOutcome;

/// The HTTP client builder every Faro program that talks to an instance
/// starts from: no redirects, a connect timeout, the `User-Agent`,
/// `https_only` for an `https://` base, and the platform's trusted
/// certificates (the system's own verifier on iOS, the system CA
/// directories on Android; see `tls.rs`). For a program that is not a
/// device and so has no use for [`InstanceClient`] (Faro Ally).
pub fn http_client_builder(
    base: &url::Url,
    opts: &ClientOptions,
) -> Result<reqwest::ClientBuilder, ClientError> {
    tls::builder(base, opts)
}

/// What a failed request says to a person: a certificate that couldn't be
/// verified, or the network failure with its cause.
pub fn describe_transport_error(e: &reqwest::Error) -> String {
    tls::describe_transport(e)
}
