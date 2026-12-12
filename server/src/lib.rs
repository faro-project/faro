//! # faro-server
//!
//! The Faro instance (ARCHITECTURE.md §4): a deliberately small **encrypted
//! mailbox** plus key directory, liveness monitor and notifier. It never
//! decrypts anything, runs no ML and never holds an unblurred image; all it
//! sees is ciphertext and the plaintext, device-signed header metadata
//! (§5.3).
//!
//! ## Layout
//!
//! | Module | Role |
//! |---|---|
//! | [`config`] | `faro.toml` + `FARO_*` env overrides, validated once at startup |
//! | [`bootstrap`] | data dir, identity key, DB + migrations, instance row, setup token |
//! | [`identity`] | the instance's Ed25519 identity key (pinned by clients) |
//! | [`db`] | sqlx `Any` pool (SQLite default / Postgres), the embedded migrations, and all SQL ([`db::repo`]) |
//! | [`blob`] | ciphertext blob store (local disk; S3 later) |
//! | [`auth`] | browser sessions, email normalisation, passkey plan |
//! | [`tokens`] | bearer secrets: generation, hashing, the typed enrollment code |
//! | [`device_auth`] | device token + Ed25519 request-signature extractors |
//! | [`device_limits`] | per-device and per-member upload limits, and the alerts they raise |
//! | [`api`] | HTTP handlers, one module per area of §4.5 |
//! | [`router`] | route table and the security middleware stack |
//! | [`csrf`] | same-origin check for cookie-bearing requests |
//! | [`ratelimit`] | per-address and per-account rate limits; the client address behind a proxy |
//! | [`conn_limit`], [`tls`], [`server`] | the listener: connection caps and timeouts, built-in HTTPS (ACME via `rustls-acme`, or static certificates), graceful shutdown |
//! | [`settings`] | admin-editable settings (registration, retention, grace) |
//! | [`groups`], [`meetings`], [`messages`] | group rules shared by the API, admin console and purge; meeting schedules and reminders; reach outs and signed notes (docs/GROUPS.md) |
//! | [`roles`] | granting and revoking the admin role, always told |
//! | [`deletion`] | the account-deletion hold and purge (§12) |
//! | [`branding`] | instance logo and customizations, and the rules for operator text |
//! | [`notify`] | the notifier: fan-out, immediate email, hourly digests (§5.4) |
//! | [`mailer`] | outgoing email (SMTP, or printed in `--dev`) |
//! | [`liveness`] | missed-check-in, upload-stall and report-cadence monitor, downtime-aware (§3.7) |
//! | [`retention`] | the daily retention worker (§8) |
//! | [`workers`] | cancellable background loops, their status, and uptime bookkeeping |
//! | [`updates`] | the update mirror (PROTOCOL.md §8) |
//! | [`backup`] | `faro-server backup`: DB snapshot + identity key + blobs tarball |
//! | [`doctor`] | `faro-server doctor`: read-only configuration checks |
//! | [`web`] | the embedded web app (setup wizard, …) built from `web/` |
//! | [`clock`] | the wall clock behind one trait, so tests can move time |
//! | [`cli`] | `faro-server serve \| init \| backup \| doctor \| updates \| admin \| version` |
//!
//! Integration tests build the full router in-process with
//! [`bootstrap::open`] + [`router::build`], exactly as `serve` does.

pub mod api;
pub mod auth;
pub mod backup;
pub mod blob;
pub mod bootstrap;
pub mod branding;
pub mod cli;
pub mod clock;
pub mod config;
pub mod conn_limit;
pub mod csrf;
pub mod db;
pub mod deletion;
pub mod device_auth;
pub mod device_limits;
pub mod doctor;
pub mod error;
pub mod groups;
pub mod identity;
pub mod live;
pub mod liveness;
pub mod mailer;
pub mod meetings;
pub mod messages;
pub mod notify;
pub mod push;
pub mod ratelimit;
pub mod retention;
pub mod roles;
pub mod router;
pub mod server;
pub mod settings;
pub mod state;
pub mod tls;
pub mod tokens;
pub mod updates;
pub mod web;
pub mod workers;

pub use error::{AppError, AppResult};
pub use state::AppState;

/// This server's version, as reported in `/.well-known/faro`.
pub const SERVER_VERSION: &str = env!("CARGO_PKG_VERSION");
