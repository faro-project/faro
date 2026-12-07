//! The one error the core gives the shell: a stable `code` the pages switch
//! on and a sentence for a person.

use serde::Serialize;

/// A failed command. `code` is part of the command contract
/// (apps/ally/README.md); `message` is for a person and may change.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, thiserror::Error)]
#[error("{message}")]
pub struct CoreError {
    pub code: &'static str,
    pub message: String,
}

impl CoreError {
    pub fn new(code: &'static str, message: impl Into<String>) -> Self {
        CoreError {
            code,
            message: message.into(),
        }
    }

    pub(crate) fn no_account() -> Self {
        Self::new("no_such_account", "That account isn't in this app.")
    }

    pub(crate) fn not_signed_in() -> Self {
        Self::new("not_signed_in", "This account is signed out.")
    }

    pub(crate) fn identity_changed() -> Self {
        Self::new(
            "identity_changed",
            "This instance is no longer the one that was added. Faro Ally has stopped using the account.",
        )
    }

    pub(crate) fn storage(e: impl std::fmt::Display) -> Self {
        Self::new(
            "storage",
            format!("Couldn't read or write the app's files: {e}"),
        )
    }

    pub(crate) fn network(message: impl Into<String>) -> Self {
        Self::new("network", message)
    }
}

pub type CoreResult<T> = Result<T, CoreError>;
