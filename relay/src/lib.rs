//! The push relay (docs/ALLY-APP-PLAN.md §4).
//!
//! Faro Ally on a phone asks the relay for a **handle**: its push address,
//! sealed under a key only the relay holds and bound to the identity key of
//! one instance. The instance stores the handle and, when it has something
//! new for the ally, asks the relay to wake the phone with a **send** signed
//! by that identity key. The relay opens the handle, checks the signature,
//! and asks Apple or Google to show one of two fixed sentences.
//!
//! The relay keeps no database. It holds three secrets: the handle keys, the
//! APNs signing key and the FCM service account.
//!
//! | Module | Does |
//! |---|---|
//! | [`config`] | `relay.toml` plus `FARO_RELAY_*` overrides, checked at startup |
//! | [`handle`] | Seal and open handles |
//! | [`routes`] | `POST /v1/handles`, `POST /v1/push`, `GET /healthz` |
//! | [`limits`] | In-memory rate limits and the client address rule |
//! | [`sender`] | The [`Sender`](sender::Sender) trait and a recording one for tests |
//! | [`apns`], [`fcm`] | Apple's and Google's push services |
//! | [`cli`] | `serve`, `gen-key`, `check-config` |

pub mod apns;
pub mod cli;
pub mod config;
pub mod error;
pub mod fcm;
pub mod handle;
mod jwt;
pub mod limits;
pub mod routes;
pub mod sender;
pub mod state;

pub use routes::app;
pub use state::{AppState, Clock, RelayParts, SystemClock};
