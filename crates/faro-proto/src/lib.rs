//! # faro-proto
//!
//! Wire types shared by every Faro component: the device client and
//! `faro-server` use them directly, and the web app mirrors them by hand
//! (the signing and encryption code in `web/src/lib/crypto`, the API types in
//! `web/src/lib/types.ts`). The shared test vectors
//! (`crates/faro-crypto/tests/data/web-vectors.json`) check that the signing
//! and encryption port agrees with this crate and `faro-crypto`.
//!
//! Signed and hashed structures expose a `signing_bytes()` method that builds
//! a **canonical, domain-separated** byte string (see [`encoding::Canonical`]
//! and `docs/PROTOCOL.md`). JSON is only a transport encoding and is never
//! signed directly.

pub mod api;
pub mod block;
pub mod body;
pub mod crockford;
pub mod email;
pub mod encoding;
pub mod event;
pub mod group;
pub mod ids;
pub mod keys;
pub mod push;
pub mod report;
pub mod roster;
pub mod screen;

pub use encoding::{EncPublicKey, Hash32, LinkNonce, LinkTag, Nonce24, SignPublicKey, Signature};
pub use event::{
    body_aad, genesis_hash, EncryptedItem, Envelope, EventHeader, EventKind, SignedEvent, Urgency,
    EVENT_HEADER_VERSION,
};
pub use ids::{DeviceId, InstanceId, UserId};
