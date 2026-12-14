//! Faro Ally's core (docs/ALLY-APP-PLAN.md §5): everything the app does
//! that needs no window.
//!
//! The shell (`apps/ally/src-tauri`) is a thin layer of Tauri commands over
//! [`Core`]; the pages reach the network only through it. The command
//! contract, with its types and error codes, is apps/ally/README.md.
//!
//! What the core guarantees, whatever the pages ask:
//!
//! * a request goes to the account's own instance, to an allowed path
//!   ([`transport::allowed`]), with the session token added here;
//! * the token and the sign-in verifier live in the [`SecretStore`] and are
//!   never returned by any method;
//! * an instance whose id or identity key is no longer the pinned one gets
//!   nothing more: the account is marked and every request refused;
//! * a sign-in link is accepted only for a sign-in this app started, to the
//!   same instance, while it is pending.

pub mod android_bio;
mod core;
pub mod envelope;
pub mod error;
pub mod keyring;
pub mod link;
pub mod secrets;
pub mod transport;
pub mod types;

pub use crate::core::{Core, CoreOptions};
pub use error::{CoreError, CoreResult};
#[cfg(target_os = "linux")]
pub use keyring::SecretServiceKeyring;
pub use keyring::{Keyring, KeyringError, PlacedSecrets};
#[cfg(windows)]
pub use secrets::CredentialSecrets;
#[cfg(target_vendor = "apple")]
pub use secrets::KeychainSecrets;
pub use secrets::{
    CachedSecrets, FileSecrets, MemorySecrets, SecretError, SecretPlace, SecretStore,
};
pub use types::*;
