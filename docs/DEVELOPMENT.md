# Developing Faro

*Checked against the code on 2026-11-29, for `0.1.1-beta.1`.*

**Audience:** contributors working on the Rust workspace, the web app, and the iPhone and Android apps.

**Contents**

- [Toolchain](#toolchain)
- [Everyday commands](#everyday-commands)
- [Crate map](#crate-map)
- [Invariants every change must keep](#invariants-every-change-must-keep)
- [Dependency notes](#dependency-notes)
- [The server](#the-server)
- [The web app](#the-web-app)
- [Update metadata in tests](#update-metadata-in-tests)
- [Fuzzing](#fuzzing)
- [The domain category bundle](#the-domain-category-bundle)
- [The DNS filter](#the-dns-filter)
- [Testing without real hardware](#testing-without-real-hardware)
- [The image model](#the-image-model)
- [Model benchmark](#model-benchmark)
- [The Linux packages](#the-linux-packages)
- [The macOS installer](#the-macos-installer)
- [The Windows client](#the-windows-client)
- [The Windows installer](#the-windows-installer)
- [Testing the whole flag path](#testing-the-whole-flag-path)
- [Third-party notices](#third-party-notices)
- [Models and blocklists on the update channel](#models-and-blocklists-on-the-update-channel)
- [The block list on a computer](#the-block-list-on-a-computer)
- [The DNS filter on a computer](#the-dns-filter-on-a-computer)
- [The service status](#the-service-status)
- [The status menu](#the-status-menu)
- [Problem reports](#problem-reports)
- [Releasing](#releasing)
- [The service](#the-service)
- [Enrolling from the agent](#enrolling-from-the-agent)
- [The iOS core](#the-ios-core)
- [The iOS app](#the-ios-app)
- [The Android core](#the-android-core)
- [The Android app](#the-android-app)
- [CI runners](#ci-runners)

## Toolchain

- Rust stable, 1.94 or newer (`rust-version` in the root `Cargo.toml`; set by `sqlx` 0.9, which the server needs so it can share the patched SQLite that `rusqlite` 0.41 bundles). CI uses the latest stable.
- No nightly is needed, except for the optional `cargo fuzz` targets (see [Fuzzing](#fuzzing)).
- On Linux, building the workspace needs PipeWire's headers and libclang: `apt install pkg-config libpipewire-0.3-dev libclang-dev` (Fedora: `pipewire-devel clang-devel`). The Linux agent reads the shared screen through libpipewire, and the `pipewire` crate makes its bindings at build time. Nothing on macOS or Windows needs them.
- `cargo-deny` is used for license, ban and advisory checks: `cargo deny check`.
- `cargo-about` 0.9.3, only to make the third-party notices (`build-pkg.sh` and the container image need it): `cargo install --locked cargo-about --version 0.9.3 --features cli`, or `release/notices/third-party.sh --install-cargo-about`, which CI uses and which skips the install when 0.9.3 is already there. See [Third-party notices](#third-party-notices).
- Node.js 22.18 or newer, only for the web app in `web/`: SvelteKit 3 needs 22.17, and `npm test` and `npm run vectors` run TypeScript files with plain `node`, which strips types without a flag from 22.18 (CI and the container image use Node 24). The Rust build never runs npm.

## Everyday commands

```sh
cargo test --workspace                                  # all tests
cargo clippy --workspace --all-targets -- -D warnings   # lints (CI fails on warnings)
cargo fmt --all                                         # formatting
cargo deny check                                        # licenses, bans, sources, advisories
```

## Crate map

| Crate | Role | Depends on |
|---|---|---|
| `faro-proto` | Wire types and canonical signing encoding (see [PROTOCOL.md](PROTOCOL.md)) | none (leaf) |
| `faro-crypto` | Signing, sealed boxes, item encryption, passphrase wrapping, chain verification | `faro-proto` |
| `faro-platform` | Zeroizing `Frame`, OS traits (system DNS and the encrypted-DNS firewall among them, `dns`), synthetic and fake implementations | `faro-proto` |
| `faro-platform-macos` | macOS implementation of the platform traits | `faro-platform` |
| `faro-platform-windows` | Windows implementation of the platform traits: capture, foreground window, browser, session, tamper, the service host and SCM, ACLs, Authenticode, tray UI | `faro-platform` |
| `faro-platform-linux` | The Linux parts that are written ([LINUX.md §19](LINUX.md#19-phases-and-tasks)): logind sessions (`logind`, and `display_server` for a desktop logind doesn't call one), starting agents and their peer check, the boot clock, update packages, the X11 backend (`x11`: capture, the window in front, idle and display state), the screen-cast backend for Wayland (`portal`: the desktop's share and its restore token; `pipewire`: reading the shared screen), KDE's (`kde`: KWin's pictures and the app in front; `wayland`: idle time and dark screens), and the app in front on GNOME's Wayland session (`gnome`, with the Shell extension in `installers/linux/gnome-shell-extension`) | `faro-platform` |
| `faro-detect` | dHash, classifier, domain categories, fusion, blurred thumbnails | `faro-platform`, `faro-proto` |
| `faro-dnsfilter` | The on-device DNS filter engine (IOS.md §7, BLOCKING.md §8.1): parses DNS queries from raw IP packets (the iPhone's and Android's tunnels) or bare DNS messages (a computer's resolver), decides with the domain bundle, builds `NXDOMAIN` replies, counts blocked lookups and detects bursts. No I/O, no unsafe code | `faro-detect` |
| `faro-ipc` | Agent ↔ service protocol and transport (Unix sockets on macOS, named pipes on Windows) | `faro-platform`, `faro-proto` |
| `faro-core` | Scheduler, urgency, recipients, event writer, outbox, reports, the unblock delay and the clock it runs on (`loosening`, `loosening::delay_clock`, BLOCKING.md §7), the block list's checkpoint and applying it (`blocklist`) | `faro-proto`, `faro-crypto` |
| `faro-update` | TUF-style signed update verification | `faro-proto`, `faro-crypto` |
| `faro-client` | The device side of the instance API, shared by every client platform: the signed HTTP client, enrollment links, discovery, registration and endorsement checks, uploads and heartbeats, the update mirror's metadata walk, unpacking data bundles | `faro-proto`, `faro-crypto`, `faro-core`, `faro-update` |
| `faro-service` | The privileged service ([The service](#the-service)) | `faro-client`, `faro-core`, `faro-crypto`, `faro-detect`, `faro-dnsfilter`, `faro-ipc`, `faro-platform`, `faro-proto`, `faro-update`, and on each OS its platform crate |
| `faro-agent` | The per-session agent | `faro-art`, `faro-ipc`, `faro-platform`, `faro-proto`, and on each OS its platform crate |
| `faro-art` | The pictures a member can choose for their block screen, compiled in, and which one a day shows (BLOCKING.md §9.1) | `faro-proto` |
| `faro-mobile` | The iOS core behind UniFFI (`lib` and `staticlib`): one database shared by the app and its extensions, the `KeyStore` the app implements over the Keychain, enrollment, events, heartbeats, uploads, the domain bundle ([The iOS core](#the-ios-core)) | `faro-client`, `faro-core`, `faro-crypto`, `faro-detect` (domains only), `faro-dnsfilter`, `faro-proto`, `faro-update` |
| `faro-android` | The Android core behind UniFFI (`cdylib` and `lib`): `faro-service`'s runtime in the app process over an in-process source whose platform calls go to Kotlin, enrollment and approval, the status screen's words ([The Android core](#the-android-core)) | `faro-service`, `faro-client`, `faro-core`, `faro-crypto`, `faro-detect`, `faro-ipc`, `faro-platform`, `faro-proto` |
| `faro-ally` | The core of Faro Ally, with no Tauri types: accounts, the transport and its path allowlist, app sign-in, links, the poller, the store, push ([Faro Ally](#faro-ally)) | `faro-client`, `faro-proto` (tests also use `faro-server`, `faro-crypto`, `faro-push-relay`) |
| `faro-push-relay` (`relay/`) | The push relay the project runs: seals push addresses into handles, checks an instance's signed send, asks Apple or Google to show one of two fixed sentences. No database | `faro-proto`, `faro-crypto` |
| `faro-server` (`server/`) | The self-hosted instance ([The server](#the-server)) | `faro-proto`, `faro-crypto`, `faro-update` |

The dependency column is each crate's `[dependencies]` and target-specific dependencies in its `Cargo.toml`, internal crates only. `faro-proto` and `faro-crypto` are the contract between the client, the server and the web app. Change them deliberately: any change to a `signing_bytes()` encoding or a domain-separation tag is a protocol change and needs a version bump and an update to `docs/PROTOCOL.md`.

## Invariants every change must keep

These come from ARCHITECTURE.md §3.5, §4.3, §5 and §12, and invariant 7 from GROUPS.md §4. Reviewers check them on every PR.

1. **No unblurred image leaves memory.** `faro_platform::Frame` has no `Clone`, `Serialize` or pixel-printing `Debug`, and it is zeroized on drop. The only image type in any wire or storage format is `BlurredThumbnail`, which outside `faro-proto` can only be made through `BlurredThumbnail::new` (it is `#[non_exhaustive]`), and which refuses anything but a PNG of at most 320 px a side.
2. **The instance only sees ciphertext and header metadata.** Nothing in `faro-server` can decrypt anything.
3. **Devices encrypt only to member-endorsed keys,** checked against the member's signing key pinned at enrollment.
4. **Tamper can't be silenced.** The server floors urgency with `EventKind::min_urgency()`, and tamper-class alerts can only be moved to the digest, never turned off. `notify::policy::is_tamper_class` decides which alerts those are; ARCHITECTURE.md §5.4 lists them.
5. **Clients trust project signatures for updates, never the instance.**
6. **Disabling or deleting an account is never silent.** The person and every ally of theirs (and every member they are an ally for) are told, and the alerts can't be switched off: `account_disabled` and `ally_disabled` when an admin disables an account, `account_deleted` and `ally_deleted` when someone asks for theirs to be deleted (or an admin does: then the notices say "deleted by the instance administrator", and a disabled person is told too), and `account_deletion_cancelled` when it is cancelled. Disabling stops sign-in, never monitoring. Deleting stops monitoring only at the purge, after the 7-day hold and once every notice has been delivered. The purge removes every row that names the person: a migration that adds a foreign key to `users` must add it to `db::repo::deletion::USER_COLUMNS` too, or `every_reference_to_users_is_purged` fails. That test sees only foreign keys. A column that holds a user id without one is caught only if it is named `user_id` or `signer_id`, by `ids_without_a_foreign_key_are_the_documented_ones`, which fails on any such column that is neither purged nor listed under "What remains" in ARCHITECTURE.md §12 (today the group roster's three).
7. **Groups never grant access or activate a link.** Group membership never shows anyone's reports or alerts, and leaving, being removed or a group closing never ends an alliance. Only the member's own `POST /v1/me/allies/{ally_id}/approve` activates an `ally_links` row, and the member's client signs that approval only after checking the ally's key: by comparing the safety code, by a valid link proof (PROTOCOL.md §5.3), or because the member already checked that key. Storing a link proof activates nothing. Facilitators never act for someone else, declined proposals stay private, emails never name a group, and group content is encrypted to its recipients. Nobody joins without a yes. The full list is GROUPS.md [§4](GROUPS.md#4-principles-invariants). In `server/tests/proposals.rs`, `no_route_but_approve_activates_a_link` (the proposal, block, leave, remove and archive routes) and `no_other_group_route_activates_a_link_either` (invitations, the directory and join requests, search, sharing, roles and the facilitator offer, the reads and the admin routes) check at runtime that nothing else activates a link, and `only_approve_calls_the_one_statement_that_activates_a_link` checks the source, which covers every route's code. A new group route that writes anything near `ally_links` belongs in the second test.
8. **The Faro Ally pages never reach the network.** The shell's CSP allows no outside `connect-src`, and every request goes through the core, whose allowlist (`crates/faro-ally/src/transport.rs`) refuses admin, setup and auth paths and every path that is a device's own.
9. **A push carries no words.** The relay shows one of two fixed sentences (`faro_proto::push::fixed_text`). The wire type has no field for a name, an instance, a device or a count, and an instance only sends to the relay in its own configuration: a client never names a URL.

## Dependency notes

- **The crypto stack is pinned to the `rand_core` 0.6 generation:** `ed25519-dalek` 2, `crypto_box` 0.9 (sealed boxes), `chacha20poly1305` 0.10 and `argon2` 0.5. Newer major versions exist (dalek 3, `rand_core` 0.10, `crypto_box` 0.10 is still a pre-release), but mixing generations means duplicated RNG traits and awkward glue. Upgrade the whole set together in one PR, and keep the libsodium interop properties (sealed boxes; Argon2id with `p = 1`) covered by tests.
- **Internal workspace dependencies carry `version = "0.9.0-beta.1"`** (the workspace version) next to `path`. `cargo-deny`'s wildcard ban requires it, and a requirement without a pre-release suffix doesn't match a pre-release crate. Never edit a version by hand: run `release/set-version.sh <version>`, which sets it in every place (the manifests and lock files, Faro Ally's `package.json`, `package-lock.json` and `tauri.conf.json`, the Android `versionName` and its test, the Apple bundle versions without the pre-release suffix, and the sentences in the README and the docs that state the current version), goes up by one on the Android `versionCode` and the iPhone `CURRENT_PROJECT_VERSION`, and ends with `release/check-versions.sh`. It leaves `CHANGELOG.md` and `docs/STATUS.md` alone and reminds you to write them. CI's `release-scripts` job runs `release/check-versions.sh` (it fails on any place that differs) and `release/test-set-version.sh` (it sets a made-up version in a copy and fails if the old one is left anywhere but `CHANGELOG.md` and `docs/STATUS.md`). A new place that carries the version goes in `release/version-lib.sh`, `release/set-version.sh` and `release/check-versions.sh`.
- **PipeWire** (`faro-platform-linux`, Linux only) is the `pipewire` crate 0.10 with no version feature, so it asks for nothing newer than libpipewire 0.3; it is MIT, as libpipewire is, and is linked dynamically (the packages depend on the distribution's library). Its build runs `bindgen`, which needs libclang on the build machine only.
- **Wayland** (`faro-platform-linux`, Linux only) is spoken in Rust: `wayland-client` 0.31 and `wayland-protocols`, both MIT, without the feature that loads libwayland, so nothing more is linked. Don't add `wayland-protocols-plasma` for KDE's interfaces: it is declared MIT but contains LGPL files. `src/wayland/plasma.xml` is Faro's own description of the few that are used; `wayland-scanner` turns it into code, which needs `wayland-backend` and `bitflags` as direct dependencies. `wayland-server` is for the tests' stand-in only.
- **UniFFI** (`faro-mobile` for Swift, `faro-android` for Kotlin) is MPL-2.0, which `deny.toml` allows for unmodified dependencies only: use it from crates.io as it is, never patched or vendored with changes. It is pinned at 0.29 and used in proc-macro mode (no UDL, no build script). The `uniffi-bindgen` that generates the Swift and Kotlin bindings must be the same version, so upgrade the two together.
- **HTTP and TLS on every client** is `reqwest` 0.12 on rustls with the ring provider and the OS trust store (`rustls-tls-native-roots`), in `faro-client`. No OpenSSL or native-tls. All of it builds for `aarch64-apple-ios` and Android as well as the desktop targets. `rustls-native-certs` 0.8 reads the Security framework's store on macOS only: on iOS and Android it looks in the Linux locations (`openssl-probe`, `SSL_CERT_FILE`, `SSL_CERT_DIR`), finds nothing, and reqwest doesn't complain about an empty store, so every `https://` instance fails with `UnknownIssuer`. So, in `crates/faro-client/src/tls.rs`'s one builder: on Android `faro-client` reads the system's CA directories itself (`/apex/com.android.conscrypt/cacerts`, else `/system/etc/security/cacerts`); on iOS it hands reqwest a rustls configuration whose verifier is `rustls-platform-verifier`, which asks `SecTrust` (system roots, roots the user trusted through a configuration profile, Apple's policy; no init needed on iOS). macOS, Windows and Linux keep `rustls-native-certs`. A failed certificate check is still a transport error, retried like one, but `ClientError::is_certificate` tells it apart and its message says the certificate couldn't be verified. Both phone cores map errors through `ClientError::failure`, so a certificate failure is `Certificate` on iOS and Android alike. The `tls` tests `trusts_a_public_host` and `refuses_a_public_self_signed_host` need the network and are ignored; run them on the platform you are checking ("TLS on the iPhone" below for the Simulator).
- **Versions are semver, and a pre-release sorts below its release:** `0.1.0-beta.1 < 0.1.0`. The updater never installs a lower version than the one running, so the workspace version must never be ahead of the release being built. `MIN_CLIENT_VERSION` in `server/src/api/well_known.rs` must not be above it either. The macOS app bundle gets the version without its suffix (`0.1.0`), because bundle versions must be plain integers.

## Faro Ally

Faro Ally is the app for allies (macOS, Windows, iPhone, Android). It is in development, unsigned and unreleased; [ALLY-APP-PLAN.md](ALLY-APP-PLAN.md) is the plan and [apps/ally/README.md](../apps/ally/README.md) has the command contract. Three pieces:

- **The core,** `crates/faro-ally` (a workspace member). All network I/O is here. `src/transport.rs` holds the allowlist of paths the pages may reach.
- **The pages,** a second build of `web/`: `cd web && FARO_TARGET=app npm run build:app` (the `build:app` script) writes `web/build-app`.
- **The shell,** `apps/ally/src-tauri`: `cd apps/ally && npm ci && npm run tauri build`. It is **outside the Cargo workspace** and has its own lock file, so workspace-wide `cargo test` and `cargo clippy` don't cover it. Run them inside `apps/ally/src-tauri`.

The relay is `relay/` (`faro-push-relay`; settings in `relay/README.md`, deployment files in `deploy/push-relay/`).

Tests: `cargo test -p faro-ally` (against the real instance in-process and a fake relay), `cargo test -p faro-push-relay` (against fake Apple and Google servers; nothing here has talked to the real ones), and in `server/tests`: `app_sessions.rs`, `ally_summary.rs` and `push.rs` (a recording sender). `npm test` and `npm run check` in `web/` cover the pages. Nothing runs on a real phone. Inside `apps/ally/src-tauri`, `cargo check` needs a `web/build-app` folder to exist (an empty page is enough; `FARO_TARGET=app npm run build:app` makes the real one, and needs symbolic-link rights on Windows). `cargo test -p faro-ally --lib credential_manager -- --ignored` tries the real Credential Manager on Windows, and `secret_service_store` the real Secret Service on Linux (run it under `dbus-run-session` with an unlocked keyring).

## The server

`server/` is `faro-server`, one binary: the instance's API, its background workers, the admin console and the embedded web app. Its design is ARCHITECTURE.md §4. The module table is at the top of `server/src/lib.rs`, and this is how the pieces fit.

```text
server/
├── migrations/      the schema, 0001_init.sql … 0034_ally_link_proof.sql
├── src/
│   ├── main.rs, cli.rs        serve | init | backup | doctor | updates | admin | version
│   ├── bootstrap.rs, config.rs, state.rs     open the data directory, database and identity; AppState
│   ├── router.rs              every route, and the layers around them
│   ├── api/                   handlers, one module per area (ARCHITECTURE.md §4.5)
│   ├── db/                    the pool, migrations.rs, and repo/: all SQL, one module per area
│   ├── auth/, device_auth.rs, csrf.rs, ratelimit.rs, conn_limit.rs, tls.rs, server.rs
│   ├── groups.rs, meetings.rs, messages.rs, deletion.rs, roles.rs, branding.rs, settings.rs
│   ├── notify/, liveness.rs, retention.rs, workers.rs, mailer.rs     background work
│   ├── updates/               the update mirror (PROTOCOL.md §8)
│   └── web.rs                 serves web/build, with the page CSP
└── tests/           integration tests; common/ builds the real router in-process
```

- **A request.** `router.rs` matches the path and wraps the handler in the layers listed at the top of that file (body limit and idle timeout, security headers, CSRF for cookie requests, the per-address rate limit for routes that need no session). The handler lives in `api/<area>.rs`, takes an extractor for who is asking (`auth::session` for a browser, `device_auth` for a device: token plus signature) and calls `db/repo/<area>.rs`. The handlers hold the rules; the repo holds SQL as `&'static str` with every value bound, and a test checks the parameter numbering. Nothing in the server can decrypt anything (invariant 2), so a handler checks signatures and shapes, never content.
- **Adding a route.** Write the handler in the `api` module for its area, register it in `router.rs` (a route that takes a secret before any session exists, or sends email, also gets the rate-limit layer), add a test in `server/tests`, and add the type to `web/src/lib/types.ts` if the web app calls it. Then update the area table in ARCHITECTURE.md §4.5 (and GROUPS.md §16 for a group route). A new device route must be idempotent, or carry a nonce: signed requests have none (PROTOCOL.md §6).
- **Adding a migration.**
  1. Write `server/migrations/NNNN_what_it_does.sql`, the next number. Keep it portable: `BIGINT` for every integer and flag, `TEXT` for ids and for keys and signatures in base64url, Unix milliseconds for every time, ids made by the server, nothing dialect-specific (the rules are at the top of `0001_init.sql`). Never edit a migration that has shipped; sqlx checks them against the database.
  2. Register it in `sources()` in `server/src/db/migrations.rs`, in order.
  3. If it adds a foreign key to `users`, add the column to `USER_COLUMNS` (and `PURGE_BY_ID` if it needs a statement of its own) in `db/repo/deletion.rs`. Without that, `every_reference_to_users_is_purged` fails: an account deletion must remove every row that names the person (invariant 6).
  4. Add the new tables to the map in ARCHITECTURE.md §4.4, which is a list of every table the migrations create, so it stays in step with the files.
- **Groups.** The rules shared by the API, the admin console and the purge are `groups.rs` (with `meetings.rs` for schedules and `messages.rs` for reach outs); the routes are `api/groups.rs`, `proposals.rs`, `group_listing.rs`, `group_sharing.rs`, `group_posts.rs`, `group_roster.rs` and `reach_outs.rs`, over `db/repo/group*.rs`. The server stores and routes; the signed roster log, the epoch keys, the notes and the check-ins are made and read in the browser (`web/src/lib/crypto/roster.ts` and `group.ts`, `roster-sync.ts`, `groups.ts`, `proposals.ts`, `reach-out.ts`, `check-in.ts`), and pages are `/groups`, `/groups/view` and `/group-invite`. The design is GROUPS.md, the formats PROTOCOL.md §10 and §11.
- **Background work.** `workers.rs` runs each worker (`uptime`, `notifier`, `digest`, `meeting-reminders`, `liveness`, `retention`, `deletion` and `updates`) as a cancellable loop that records its passes in `worker_status`; a failed row or a panic is caught per pass, and the admin overview and `doctor` report a worker that fails or stops. `serve` locks `serve.lock` in the data directory, so a second `serve` on the same data refuses to start.
- **Tests.** `server/tests/*.rs` build the whole router in-process on a temporary SQLite database (`common::TestApp`), with a clock the test can move (`ManualClock`) and a mailer that records what it sent. Workers are driven by calling a pass directly (`purge_pass`, the liveness and notifier passes), never by waiting. `cargo test -p faro-server` runs them. The instance is SQLite-only in tests; Postgres isn't supported in the beta.
- **`doctor`.** `faro-server doctor` is read-only. With `--behind-proxy` it checks the instance as `serve --behind-proxy` runs it, so a proxy setup isn't reported as `FAIL tls` (SELF-HOSTING.md, "Behind a reverse proxy"). `--no-smtp-check` skips the connection to the mail server.

## The web app

`web/` is the browser side of an instance: a SvelteKit app (Svelte 5, TypeScript, `adapter-static`). Every page is prerendered to static files, and `server/build.rs` compiles `web/build` into the `faro-server` binary, which serves it from the instance's own origin (`server/src/web.rs`). There is no Node server in production.

```sh
cd web
npm ci              # once, and after package-lock.json changes
npm run dev         # http://localhost:5173, API proxied to faro-server on :8080
npm run check       # svelte-check (types)
npm run lint        # prettier --check; `npm run format` fixes
npm run build       # web/build, which the next `cargo build -p faro-server` embeds
npm test            # the crypto port against the Rust test vectors, account keys and their wrapped copies, key transfers, passkey copies and the passkey requests against fake authenticators, endorsements, and the browser's trust rules
npm run vectors     # rewrite the vectors' from_web part after changing web/src/lib/crypto (the web app's side)
```

| Page | For | What it does |
|---|---|---|
| `/` | everyone | Landing page; signed in, a dashboard with next steps |
| `/setup` | the first admin | Setup token, admin account, test email, registration and retention |
| `/signin`, `/auth/verify` | everyone | Email sign-in; sign-in emails link to `/auth/verify` |
| `/invite` | invitees | Member invitations hand over to sign-in, or join from a session for the invited address; ally invitations make (or unlock) the account's keys and accept. With a private link (`s` and `m`) the page then checks the member's key, sends the link proof and asks whether the member sent the link (a key that doesn't match withdraws the acceptance); otherwise it shows the safety code (`keys/invite-accept.ts`, PROTOCOL.md §5.3) |
| `/keys` | everyone | Make the account's keys (a recovery code, and a passphrase or a passkey), unlock them, and manage them: change the passphrase, passkeys, the fingerprint or face copy, how long they stay unlocked, send them to another device, replace lost ones. A member's first recipient list is signed from **Allies** |
| `/keys/send` | everyone | The page a QR code or link from another device opens, to send that device the keys (PROTOCOL.md §4.4) |
| `/computers` | members | Enrollment codes and links (with `m` and the link secret `s`), approving and removing computers: by itself, with one click or after comparing the fingerprint, with the recipient list shown beside the link (`keys/enroll-verdict.ts`, PROTOCOL.md §5.3) |
| `/allies` | members | Inviting allies (a private link the member sends, `invite-link.ts`, or an emailed invitation), approving them with one click after a link proof or by safety code (`keys/approval.ts`), each approved ally's safety code, removing them, re-signing after one leaves |
| `/blocking` | members | The website block list, its categories, the unblock delay, and which computers have the latest version (BLOCKING.md §6) |
| `/activity` | members, allies | One list: their own feed (what their allies see) and the feeds of everyone they support, newest first, with a person picker beside the time range and Everything / Urgent / Reports. Each person's items are checked on their own (`feed/member-feed.svelte.ts`) |
| `/supporting`, `/supporting/member?id=` | allies | The members they support, each member's feed, notification settings, safety code, leaving |
| `/groups`, `/groups/view?id=` | everyone | Their groups, the directory of listed groups and join requests; one group's people, meetings, reach out, check-ins, sharing and (for facilitators) management (GROUPS.md) |
| `/group-invite` | invitees | Read and answer a group invitation |
| `/settings` | everyone | Name, the account's keys (the same panel as `/keys`), a member's retention and own notifications, deleting the account (every page then shows the hold, with Cancel deletion) |
| `/privacy` | everyone | The operator privacy notice |
| `/licenses` | everyone | The licences of the npm packages in the bundle (`/third-party-licenses.txt`, [Third-party notices](#third-party-notices)) |
| `/admin/…` | admins | Overview (with the background workers' status), people (with granting the admin role, deleting accounts or cancelling that, and the admin log), groups (names and counts, closing, listing; no rosters), settings, branding, email |

**Keys in the browser.** An account has one key set, made once from one seed (PROTOCOL.md §4.3). The seed is made, wrapped and unwrapped in the page (`web/src/lib/keys`), held in memory only (`keyring.svelte.ts`: forgotten on reload, sign-out, "Lock" or after a time without use, 30 minutes unless the person picks longer in Settings, `idle-lock.ts`) and never sent anywhere unwrapped. It opens with the recovery code, a passphrase (optional), a passkey copy (`passkey.ts`, `webauthn.ts`: a browser only, never in Faro Ally) or another device's transfer (`transfer.ts`). In the Faro Ally app a person can also choose to unlock with Touch ID or Face ID, which keeps a copy of the seed on that device that only its Secure Enclave opens: [ALLY-APP.md §9.3](ALLY-APP.md#93-unlocking-with-a-fingerprint-or-face). A passphrase can be left out where one of those copies exists: [§9.4](ALLY-APP.md#94-keys-with-no-passphrase). Everything the browser builds on is checked first: a recipient manifest the server returns must verify against the member's own key, enrollment links take the member key fingerprint from the unlocked key, and safety codes are computed from the viewer's own key and the other person's served signing key, never from a code the server computed (`person.ts`: whether a person is verified is the person's own signed endorsement, `faro_crypto::person_status`). A new passphrase, recovery code or passkey replaces only the wrapped copies (`web/src/lib/keys/wrapping.ts`): each new copy is opened again and checked against the stored public keys before it is uploaded, and the request is signed by the account. The storage formats are in PROTOCOL.md §4.3 and §4.4.

**A test account.** Nothing seeds keys: an account makes them in the browser, at its first sign-in or on `/keys`. To get an ally and a member on a test instance, sign in as each in its own browser profile (with `--dev` the sign-in emails are printed), make each account's keys, invite from the member's **Allies** page, accept in the other profile, and approve. With **I'll send the link myself**, open the link in the other profile, answer **Yes**, and approve with one click; with **Email it for me**, compare the safety code in both profiles first. Test both. Either way both people sign a `PersonEndorsement`, so a pair does this once. To test replacing keys, use **Replace lost keys** in Settings within 10 minutes of signing in, and expect every enrolled computer of that account to be removed. Server tests make keys without a browser: `server/tests/common/mod.rs` has `MemberKeys::generate` (and `put_body`) for a member or an ally alike, since both are an account's keys.

**Crypto.** `web/src/lib/crypto` ports what browsers need from `faro-proto` and `faro-crypto` (canonical encoding, key ids, safety codes, Ed25519, opening sealed boxes and items, Argon2id wrapping, account keys and their wrapped and passkey copies, key transfers, link proofs, manifests and endorsements) on the audited, pure-JavaScript `@noble` libraries. WebAssembly libsodium isn't an option: the page CSP has no `'wasm-unsafe-eval'`. Argon2id at the default 64 MiB / 3 passes takes well under a second. Both implementations check `crates/faro-crypto/tests/data/web-vectors.json`, in both directions; change one side, run both tests.

**Test vectors.** The file has two parts, and each side writes one. Rust writes everything outside `from_web`: `FARO_BLESS=1 cargo test -p faro-crypto --test web_vectors` regenerates it and keeps `from_web`. The sealed boxes and wrapped secrets in it are randomized, so blessing keeps the ones already there and makes only missing ones (the test opens them). The web app writes `from_web`: `npm run vectors` in `web/` (after changing `web/src/lib/crypto`) rewrites what the TypeScript code wrapped and signed, as the one account `usr_web01` with a fixed seed, and the Rust test opens and verifies it. So after changing a structure on the Rust side, bless, then run `npm test`; after changing the TypeScript side, run `npm run vectors`, then the Rust test.

**The logo** is imported from `assets/brand` (the `$brand` alias in `vite.config.ts`), never copied into `web/` or redrawn; the container build copies that directory into its web stage.

**Instance branding** (`/admin/branding`) is operator content, and the two logos follow different rules:

| | Faro's logo | The instance's logo |
|---|---|---|
| Comes from | `assets/brand`, through `$brand` | an admin's upload: PNG, JPEG or WebP, at most 1 MB and 4096 px a side; SVG refused |
| Changed by | nobody: never redrawn or recoloured | the server: decoded and re-encoded to a PNG of at most 512 px (`faro_server::branding::reencode_logo`) |
| Stored | in the binary (`web/build`) | in the database, table `branding` (migration 0007, base64 in `logo_png`), so backups include it |
| Served at | `/_app/immutable/…` | `GET /v1/branding/logo/{id}.png`, `id` a hash of the PNG: `image/png`, `nosniff`, a sandboxing CSP, cached a year |
| Shown | always | only next to Faro's (`lib/ui/BrandMark.svelte`), alt text the instance name |

The toggles and text are in the same row (`settings_json`). Pages read `GET /v1/branding` (public, only what is switched on); admins use `GET`/`PATCH /admin/api/branding` and `PUT`/`DELETE /admin/api/branding/logo` (raw image body, `Content-Type` `image/png`, `image/jpeg` or `image/webp`). Operator text is one plain line, length-limited, with no control or invisible characters, and a support contact is an email address or an `https://` URL. The server checks this (`faro_server::branding`) and the web app checks again (`web/src/lib/branding.ts`). Only the files in `BRANDING_FILES` there may show it, all page chrome. `npm test` fails if any other file does, if any file uses `{@html}`, or if operator text is styled like a Faro notice.

For `npm run dev`, start a server in another terminal with `cargo run -p faro-server -- serve --dev` (it prints a setup token; set `FARO_DEV_API` to proxy somewhere other than `127.0.0.1:8080`). To test the embedded build instead, run `npm run build` and rebuild the server: `/setup` is then served on :8080 itself. The server refuses cookie-bearing non-GET requests that are not same-origin (`Sec-Fetch-Site`, or `Origin` against `public_url`), which is why the dev proxy works but a page on another origin calling :8080 with the cookie does not; scripts such as `curl` send neither header and pass.

Without `web/build`, `faro-server` still builds and its API works; page requests get a plain-text note and the setup token message points at the `curl` instructions. Release builds set `FARO_REQUIRE_WEB=1`, which makes a missing bundle a build error. CI's `web` job runs lint, check, the crypto tests and build, then the server's web-serving tests against the real bundle.

**CSP.** Pages are served with a strict Content Security Policy built by `web::page_csp`. Scripts and stylesheets load from the instance only. The only inline script allowed is SvelteKit's per-page bootstrap, by hash (`build.rs` hashes it). Inline `style="…"` attributes are allowed only with a constant value, also by hash, and `<style>` blocks are never allowed. In components, use classes, and use Svelte's `style:` directive for dynamic values. Keep `inlineStyleThreshold` at 0, and never load anything from another origin.

**Motion.** Durations and curves are the `--dur-*` and `--ease*` variables at the top of `web/src/app.css`; use them, not numbers of your own. Page changes are view transitions started in the root layout's `onNavigate`, with the direction chosen by `lib/nav-motion.ts` (tested) and the animations in `app.css` (`::view-transition-*`, keyed on `data-nav` on `<html>`). An element that appears animates from `@starting-style`, and Svelte's own transitions run through the Web Animations API, so neither needs an inline style and both pass the CSP. A `<dialog>` animates open and closed in CSS: use `Modal.svelte`, or for a dialog that stays in the page give it `closedby="any"` and clear what it shows with `afterClose` (`lib/ui/dialog.ts`), so its words stay while it fades. Put `:hover` styles that change a background or a border inside `@media (hover: hover)` and give the control an `:active` style, because a touch screen keeps `:hover` on after a tap. Everything must still work, at once, under `prefers-reduced-motion: reduce` (the block at the end of `app.css`, and `reducedMotion()` for anything done in script).

**API types** are hand-written in `web/src/lib/types.ts` for now, mirroring the serde types in `server/src/api` and `faro-proto`. Change both sides together.

### Scripture and art in the web app

The texts and pictures a member can choose for their block screen ([BLOCKING.md §9.1](BLOCKING.md)) live once, in `assets/scripture` and `assets/art`, and the web app imports them through the aliases `$scripture` and `$art` (`web/vite.config.ts`, as `$brand` is). Nothing is copied into `web/`.

- `web/src/lib/scripture/`: `reference.ts` reads a reference a member typed (`1 cor 10.13`, `Jude 24`) and checks it against a translation; `passage.ts` cuts out the words and holds the device's rules for them (`MAX_PASSAGE_CHARS`, `isPlainLine`, which mirror `faro_proto::screen`); `library.ts` ties them together with an injected file fetcher so tests run under Node; `load.ts` is the app's own wiring, with `lookup`, `loadBook` and `translations`.
- `web/src/lib/art/`: `catalogue.ts` mirrors `faro_art` (the sets, the order, `dayOf`, `workForDay`, `caption`); `engravings.ts` gives it the real manifest and pictures.
- Only the index (8 KB) and the manifest are in the JavaScript. Each of the 278 book files and 24 pictures is a separate file under `_app/immutable/assets/`, found through `import.meta.glob(…, { query: '?url' })`, and the browser fetches a book the first time it is asked for, from the instance's own origin (the page's CSP allows nothing else). They add about 24 MB to `web/build`, and so to the `faro-server` binary, which embeds it.
- The licences page lists the four translations and twenty-four works from the same JSON files, so a new one is credited by adding it to them.
- Tests read the real files (`npm test`): every book of every translation has the chapter count the index says, and the numbers in `scripture/reference.test.ts` and `art/catalogue.test.ts` are the Rust tests' (`faro-art`, `faro-proto`).

### The daily passage on Home

When the instance offers it (`daily_passage`, an admin setting, off by default, in `/v1/me`) and the person turned it on, Home shows a passage of Scripture between the greeting and the Struggling? card, with the day's engraving beside it (`web/src/lib/ui/DailyPassage.svelte`). It is in the web app and so in Faro Ally; the device apps don't show it.

- **The date decides the passage, and nothing else does.** `web/src/lib/daily/passages.ts` picks from the date on the person's own clock. Nothing about the person, their devices or their reports reaches it, so the passage is never Faro's comment on anyone. Keep it that way: it must never be chosen by, or shown beside, a flag, an alert or a report.
- **The pack** is `assets/scripture/daily.json`: 217 references of one to four verses, each with a theme. A day with a name (`days`: Christmas Eve and Day, Epiphany, Ash Wednesday, Palm Sunday, Maundy Thursday, Good Friday, Holy Saturday, Easter Day, Ascension Day, Pentecost) shows its own. Any other day shows the next of its season's list (`advent`, `christmas`, `lent`, `holy_week`, `easter`), by the day of the season, and the rest of the year goes round `ordinary` by the day number. `ref` is the reference as the Berean, World English and King James Bibles number it; `drc` is the same words in the Douay-Rheims where its numbering differs (every Psalm, and a few verses elsewhere), and `drc_without` is a psalm title at the start of that verse, left off.
- **The church year** (`church-year.ts`) is the Western one, worked out from the date: Easter by the Gregorian reckoning, Advent from the fourth Sunday before Christmas, Christmas to Epiphany, Lent from Ash Wednesday. It gives the season, the day of the season and a label ("Third week of Advent"). The Eastern dates are not worked out.
- **The words are set out as an excerpt** (`excerpt` in `passages.ts`) and never changed: a start in lower case gets `…`, a comma, semicolon, colon or dash at the very end gives way to `…`, and a double quotation mark whose partner fell outside the passage gets one.
- **A person's choices stay on the device** (`prefs.ts`): whether to see it, the translation, the picture set (`none`, `engravings`, `engravings_no_christ`, as on the block screen; a person who has chosen nothing gets the set without depictions of Christ) and whether the season is named. They are one record per account in `localStore()`, so in Faro Ally they are in the account's own store. The server has no field for them. It does serve the day's book file and picture like any other file of the app, so a web server's request log can show that a browser asked for them.
- **Adding a passage:** add it to the pack and run `npm test`. `daily/passages.test.ts` looks every reference up in all four translations, checks that the Berean words start with a capital and end a sentence, that every Psalm has its Douay-Rheims reference, that no list repeats a reference, that two years of days use every passage and that no week repeats one. Read the words in each translation before adding one: the test can't tell whether a Douay-Rheims reference is the same verse.

## Update metadata in tests

`faro-update`'s `testing` feature adds `faro_update::testing::ToyProject`, a project with its own keys. It signs releases (root, targets, timestamp, artifacts) and writes them in the upstream layout (PROTOCOL.md §8.1), so the mirror and client tests can publish whatever they need. `ToyProject::from_seed` derives the keys from a seed, so separate processes sign identical documents, and `sign_raw` signs any payload bytes without validating them. Enable it only in `[dev-dependencies]`, never in a shipped binary. `server/tests/updates.rs` serves such a directory over HTTP on localhost to exercise the online mirror. Models and blocklists are published as data bundles (`faro_update::bundle::bundle_bytes(manifest, file)`); `crates/faro-service/tests/update_artifacts.rs` runs them on a stand-in for ONNX Runtime (a `ModelRuntime` that records what it is handed), so no weights are needed.

## Fuzzing

The parsers that read untrusted input have `cargo fuzz` targets (ARCHITECTURE.md §9). Each fuzz crate has an empty `[workspace]` table, which keeps it out of the workspace: stable builds, `cargo clippy --workspace` and `cargo test --workspace` never build it. They need nightly Rust and `cargo-fuzz`; the default toolchain can stay stable.

```sh
rustup toolchain install nightly --profile minimal
cargo install cargo-fuzz
cd crates/faro-update/fuzz
cargo run --release --example seed_corpus               # seeds into corpus/<target>/
cargo +nightly fuzz run client_flow -- -max_total_time=600
cargo +nightly fuzz run client_flow artifacts/client_flow/crash-<hash>   # replay one input
cargo test --release --lib                              # the seeds still decode and verify
```

| Crate | Target | Input |
|---|---|---|
| `faro-update` | `envelope` | A served envelope of each role, and a root to bootstrap from (`Updater::bootstrap`, the one place a payload is parsed before its signatures are checked) |
| | `metadata` | Root, targets and timestamp payloads, a persisted `TrustedState`, target names, channels and OS versions |
| | `client_flow` | A whole update check from an untrusted mirror: root rotations, timestamps and targets fed to the `Updater` the way a client calls it, with the state persisted in between. Every document the state ends up trusting must be one the project signed |
| | `signed_flow` | The same check with payloads the harness signs with the project's keys (a buggy release tool or a compromised key), which reaches validation, the version and expiry rules, selection and download checks |
| `faro-proto` | `encoding` | `from_b64`, `from_slice`, `from_prefixed_hex`, the base64 serde adapters, the canonical writer, ids, enum names, key ids, safety codes |
| | `event` | Event uploads (`EventsBatchRequest`, `SignedEvent`) and decrypted `EventBody`s |
| | `report` | Report uploads (`ReportUpload`) and decrypted `DailyReport`s |
| | `api` | The HTTP API types the server reads from devices and browsers and the client reads from its instance; the first byte picks the type |
| | `group` | Group messages (`SealedGroupMessage`) and the roster log (`Signed<RosterEntry>`, `Signed<RosterSnapshot>`); the first byte picks the type. A message or entry that validates must keep what its checks promise, a first entry that passes `RosterState::check` must become the checkpoint, and a state restored from a snapshot must match it |
| `faro-ipc` | `decode_agent_msg`, `decode_service_msg`, `decode_enroll_msg`, `stream_decoder` | Agent ↔ service messages, and the messages on the enroll socket |
| `faro-dnsfilter` | `packet` | A raw IP packet from the tunnel through the engine. A reply must be a well-formed `NXDOMAIN` packet back to the sender, a forwarded query must be the payload unchanged, and an allowed name must never be counted. The packets are read back by the harness's own parser and checksum, not the crate's |
| | `response` | An upstream answer wrapped back to the client |
| | `answer` | An upstream answer to an allowed query through the `Session`: CNAME, DNAME, SVCB and HTTPS records and truncation. A blocked alias (by the harness's own parser) must never pass, an answer that passes must come back unchanged but for its id, a truncated one must be fetched again over TCP, and only blocked names are counted. Fragments are reassembled by the harness |
| | `state` | Saved counters and filter configs, as the tunnel loads them from the app group |
| | `dns` | A bare DNS message, as a computer's resolver reads it, through `Engine::handle_dns` and a `MessageSession`. It must get the decision, reply and counts the same message gets as a packet; a reply must be the harness's own `NXDOMAIN`, a forwarded query must go upstream with only its id changed, an allowed name must never be counted, and the query's echoed answer must come back to the client that asked, unchanged unless it aliases a blocked name (by the harness's own parser) or is truncated. A blocked alias must be counted once, under its own category, with its host named only for adult and gambling |
| `faro-detect` | `domains_bundle` | `DomainCategorizer::from_bytes` on arbitrary bytes, most of them with the index's checksum put right again after a mutation; a bundle that loads must answer lookups, write back out, and hold an index that can be walked to the end and has as many domains as it says |
| | `domains_load` | `load_domains` on an arbitrary manifest and bundle written to disk |

Every target fails on a panic. Beyond that, every faro-proto decoder must round-trip (decode, encode, decode to an equal value, encode to the same bytes), and the faro-update targets check the state machine's rules after every call: nothing trusted rolls back, a failed call changes nothing but the observed time, and the persisted state loads back unchanged and stays small.

- **Seeds.** `faro-update`'s seeds are documents signed by `ToyProject::from_seed`, a toy project with fixed keys whose first root every target trusts, so a seed written by one process verifies in another. `faro-proto`'s are sample values of each type. `faro-dnsfilter`'s are query packets (IPv4 and IPv6, blocked, allowed, malformed), the same queries as bare messages, answers and saved state. `faro-detect`'s are small compiled bundles with every kind of index node, and one whose index is malformed under a right checksum. Each is written by the crate's `seed_corpus` example, and `corpus/` is not checked in. The `src/lib.rs` tests check that the seeds still decode and reach as far into the verifier as they should, so run them after changing a type. `faro-dnsfilter`'s also run the target checks on random mutations of the seeds, which needs no nightly (`FARO_FUZZ_ITERS=1000000 cargo test --release --lib` for a longer run).
- **A shared machine.** libFuzzer uses one process unless asked for more; keep it that way (`-jobs=1`) and fuzz one target at a time.
- **Findings.** Fix the bug with a regression test in the crate's normal test suite, not only in the corpus. A finding in `faro-update` is a security issue: describe it in the pull request that fixes it, never in a public issue.
- **CI.** `.github/workflows/fuzz.yml` runs every target nightly and on demand (`workflow_dispatch`, with the seconds per target as input; 300 by default) on `ubuntu-24.04`, and never on pull requests. Each run starts from the corpus the previous one grew (kept in the Actions cache). This repository's logs and artifacts are public, so libFuzzer's output (which shows the crashing input and the panic) goes to a file, and the log shows only each target's final stats and whether it failed. The crashing inputs and that output are uploaded only encrypted, as the `fuzz-crashes-<crate>-<run id>.age` artifact (kept for 30 days), to the [age](https://age-encryption.org) public key in the repository variable `FARO_FUZZ_AGE_RECIPIENT`; without the variable nothing is uploaded. The download holds `fuzz-crashes.tar.gz.age`: `age -d -i <your key file> fuzz-crashes.tar.gz.age | tar -xzf -`.

## The domain category bundle

`faro-detect`'s `DomainCategorizer` (§3.5 "Context signals") loads a compiled FST bundle. The `domains-compile` example builds it from the blocklists listed in `crates/faro-detect/domains/sources.toml`. Run it from the repository root:

```sh
cargo run -p faro-detect --example domains-compile -- fetch --config crates/faro-detect/domains/sources.toml
cargo run -p faro-detect --example domains-compile -- build --config crates/faro-detect/domains/sources.toml \
    --out target/domains/domains.bin
```

- **`fetch`** downloads each approved `url` source with `curl` into `target/domains/sources` (`--sources-dir` changes it) and keeps it only if its BLAKE3 matches the pin in `sources.toml`. Sources can also be local files (`path`, relative to the config).
- **`build`** reads only those files, refuses any that don't match their pin, and writes `domains.bin` and `domains.manifest.json` (`faro_detect::DomainsManifest`): the config's `bundle_version`, the sources, their licences, attribution and entry counts, the licence texts, and the bundle's size and BLAKE3. Nothing in either depends on the time or the machine, so the same config always gives byte-identical files. Clients load the pair with `faro_detect::load_domains`, which checks the manifest's format, approvals, licences and attribution, then the bundle's size, BLAKE3 and domain count; the version only has to be non-empty (it is not parsed as `MAJOR.MINOR.PATCH`).
- **`bundle_version`** (`MAJOR.MINOR.PATCH`) names the bundle on the update channel. Bump it whenever a source or a pin changes: a release lists each version once, and refuses the same version with other bytes.
- **Approved, pending and refused (§11).** Every source records an SPDX licence and a state, and the maintainer decides it:
  - **Approved** (`approved = true`) sources are always fetched and compiled. Their licence must be on `faro_detect::ALLOWED_MODEL_LICENSES`, or the config is rejected.
  - **Pending** (`approved = false`) sources are left out. `--allow-unapproved` includes them for local experiments only: the manifest then says `"unapproved_included": true`, and such a bundle must never ship. Their `terms` field says what the upstream terms are.
  - **Refused** (`refused = "reason"`) sources stay in the config, so nobody proposes them again, but they are never fetched or compiled, even with `--allow-unapproved`.
- **Attribution travels with the bundle.** The manifest ships next to `domains.bin` and has to be enough to comply on its own. So an approved source whose licence asks for attribution (anything on the allowlist except CC0-1.0 and the Unlicense) needs a `[source.attribution]` table: `author`, the upstream's verbatim `copyright` lines, `source_url`, `license_url`, and `changes`, a note of what the conversion did. For licences whose text must accompany copies (MIT, BSD, ISC, Zlib, Apache-2.0), the `copyright` lines are required and the text goes once under `[license_texts]`. CC BY 4.0 only needs the link to the licence. Without any of these, `fetch` and `build` refuse the config. The manifest copies every source's attribution and the texts of the licences it uses.
- **Moving to a newer upstream revision:** change the commit in the URL, run `fetch` (it stops at a file whose hash changed and prints the new hash), review what changed upstream and that its licence and copyright notices didn't, then update the pin.
- **Never commit a downloaded list or a built bundle.** The tests use the hand-written fixtures in `crates/faro-detect/examples/domains-compile/fixtures` (`.gitattributes` there keeps their bytes, and so their pins, the same on Windows).
- **The project's own lists** are the exception: written by hand and kept in `crates/faro-detect/domains` as `path` sources, pinned by their own BLAKE3 (`.gitattributes` there keeps the bytes). Today that is `workarounds.txt`, the archive and proxy sites (BLOCKING.md §5.1), MIT with the project's copyright line, under the rule for inclusion at its top; a change to it is a change to the pin and to `bundle_version`. `the_workarounds_list_is_narrow` checks that it blocks the Wayback Machine, archive.today and translated pages but not the rest of archive.org, the translators' own pages or search engines.
- **A new category.** `faro_detect::Category` is the list of categories a build knows. A client refuses a manifest that names a category it doesn't know, so an older client keeps its list when a bundle with a new category reaches it over the update channel, and its detection doesn't change. A category that is only for blocking, as `workarounds` is, returns false from `Category::is_context_signal`, which keeps it out of detection; give a new category of that kind the same answer, with a test.
- `domains-compile hash FILE…` prints BLAKE3 hashes for pinning a new source.
- `domains-compile notice --manifest M --out F` loads a built bundle with `load_domains` and writes its plain-text notice (`DomainsManifest::notice_text`): each source with where it came from and its attribution, then the licence texts.

**In the package.** The macOS package ships the list, so category detection (adult and gambling sites) and blocking (those and archive and proxy sites) work from the first start, before the update channel has been reached. `build-pkg.sh` runs `fetch`, `build` and `notice` above, with the downloads kept in `target/domains/sources` and checked against their pins on every build. It installs `domains.bin` and `domains.manifest.json` in `/Library/Faro/domains` (`pkg_layout::DOMAINS_MANIFEST`) and the notice as `/Library/Faro/notices/domains.txt`. `check-pkg.sh` fails if any of them is missing, if the version isn't `sources.toml`'s `bundle_version`, if a refused source is named, if the notice lacks the MIT text, the CC BY 4.0 link or any source, or if this Mac's slice of `faro-service` can't load the list (`faro-service domains-check [--manifest PATH]`, which loads it as the service does and prints its version and sources) or it has no adult, gambling or workarounds source (`check-msi.ps1` checks the same on Windows).

**In the service.** It loads the packaged list with `load_domains`. When the packaged service's list is missing, altered or can't be loaded, it runs without domain categories and reports an urgent `integrity_failure`: `domain list (missing)` (the manifest or the bundle it names isn't there), `(changed)` (the bundle isn't the one the manifest pins) or `(cannot load)` (anything else). The three are `faro_detect::domains_failure`, so a desktop, an iPhone and an Android phone name the same cause the same way, as the image model's components do. Each release also compiles the bundle in the `blocklist` job of `release.yml` and lists it on the update channel ([Models and blocklists on the update channel](#models-and-blocklists-on-the-update-channel)). A newer list from the channel replaces the packaged one without a restart; the packaged one stays as the fallback. The release fails unless the package's manifest is byte for byte the one `blocklist` built, so the two copies of a version are always the same. Tests hand a list to the service with the `domains` builder method.

## The DNS filter

`faro-dnsfilter` is the DNS filter engine. It has two entry points, which make the same decision and count the same way:

- **`Engine::handle_packet`** takes a raw IP packet, for a packet tunnel: the iPhone's (IOS.md §7), and Android's `VpnService` (BLOCKING.md §10).
- **`Engine::handle_dns`** takes a bare DNS message, with no IP or UDP header, for a resolver on the computer itself (`127.0.0.1:53` and `[::1]:53`, UDP and TCP; BLOCKING.md §8.1).

Both return `Reply` (the `NXDOMAIN`, as a packet or a message), `Forward` (the query to send upstream, byte for byte) or `Drop`, and both go through one private `Engine::judge`, so blocked lookups are counted and fed to the burst detector in exactly one place. `Engine::check_answer` checks an upstream answer.

Callers run the engine through a `FramedSession`, which keeps the queries in flight: ids of its own, the question check, the TCP refetch of truncated answers, timeouts and failover. It is generic over a `Framer` (`framer.rs`), which says how queries arrive and replies leave and which upstreams are refused:

| | `Session` (`IpFramer`) | `MessageSession<C>` (`MessageFramer<C>`) |
|---|---|---|
| **Used by** | The iPhone (behind `faro_mobile::DnsFilter`), and Android | A computer's resolver in `faro-service` |
| **Query in** | `Session::packet(packet, …)` | `MessageSession::query(client, message, …)`. `client` is the caller's token for where the reply goes (a UDP peer, a TCP connection id); it must hold no name |
| **Reply out** | `Step::Reply(packets)`, in IP fragments when larger than the tunnel's MTU | `MessageStep::Reply(MessageReply { client, message })`, one message of at most `MAX_MESSAGE_REPLY` bytes (the largest IPv4 UDP payload), else `SERVFAIL` |
| **Upstreams refused** | `tunnel::upstream_addr`: unspecified, loopback, multicast, broadcast, port 0, the tunnel's own addresses | `framer::message_upstream_addr`: all of those, plus `0.0.0.0/8` and `::/96`, so the resolver never forwards to itself |

The caller does what the step says: send the reply back, or send a query to the network's resolver over UDP (or TCP, for a truncated answer) and hand the answer to `answer`. **DNS over TCP from a client:** the session takes whole messages, so the caller strips the two-byte length from each query it reads from a TCP connection and puts it in front of each reply it writes there, as it already does for the upstream TCP fetch. A truncated upstream answer is fetched again over TCP for both framers, so a UDP client gets the whole answer in one datagram, never `TC`. The crate documentation has the rules. In short:

- **In a tunnel, only UDP to port 53 is handled.** TCP gets no answer, so clients retry over UDP, and DNS over HTTPS, TLS or QUIC to the routed resolver addresses (`RESOLVER_ADDRS`) is dropped. Malformed queries are dropped too, by both entry points: several questions, compression pointers in the question, labels over 63 bytes, names over 255, bytes other than letters, digits, `-` and `_`.
- **The decision**, first match wins: the always-blocked list (`ALWAYS_BLOCKED`, encrypted-DNS bootstrap names and iCloud Private Relay), the instance host (always allowed), the member's block list, the member's allow list, then the bundle's categories: on the iPhone `adult` is always one (`Filter::new`, `FilterOptions::IPHONE`); a computer blocks exactly the categories its list names, and only the always-blocked names before it has a list (`Filter::with_options(.., FilterOptions::EXACT)`, BLOCKING.md §18 P3), and so does its block screen. Names match their parents on label boundaries. Both constant lists carry a version (`ALWAYS_BLOCKED_VERSION`, `RESOLVER_LIST_VERSION`): bump it when a list changes.
- **Answers are checked too.** Every CNAME and DNAME target, and the target of every SVCB and HTTPS record, in the answer to an allowed name goes through the same decision. If one is blocked, the client gets `NXDOMAIN` and the lookup is counted as a block of the target. An answer that can't be read that far gets `SERVFAIL`. Answers for the instance host are not checked.
- **Forwarding.** Each forwarded query gets a random id of the session's own, and the answer must come from the resolver it went to, with the query's exact question, within 4 seconds. A query that is overdue makes the next resolver the preferred one, until it leaves one unanswered itself (`Failover::Stay`). On Linux `faro-service` chooses `Failover::InOrder` instead: the resolvers get a query one after another until one answers it, the same query within a quarter of a second is sent once, an answer that is there is given to whoever asks again, and a circle through a resolver that leads back here ends. For such a caller every query, answer and failure does nothing by itself: what comes of it is `next_step`'s, to be performed until it is `None`, after each of them and at `next_step_ms`. The rule and the properties it must hold (P1 to P5) are in `failover.rs`; `failover_sweep.rs` checks them for every list of servers, history and load. A 1,999th of its runs and the single cases of `failover_tests.rs` run with the other tests on every system. **After any change to the rule run all of it:** `CARGO_PROFILE_TEST_OPT_LEVEL=2 cargo test -p faro-dnsfilter --lib -- --ignored --nocapture`, about three quarters of an hour on four cores (almost all of it `the_whole_sweep`). Its time goes on between the last `next_step` and `next_step_ms`, as a real clock does. On every system one that couldn't be sent over UDP (`failed`) goes to the next resolver at once, to each at most once, before the client gets `SERVFAIL`. A truncated answer (`TC` set) is never passed on: the session asks for the whole answer over TCP from the same resolver and sends it back over UDP, in IP fragments when it is larger than the tunnel's MTU (`packet::build_udp_fragments`), or as one message to a resolver's client. Without a resolver, allowed names get `SERVFAIL` at once. There is no fallback resolver.
- **Counters and bursts** only ever see blocked lookups, through either entry point. The thresholds are constants in `burst.rs`.
- **The tunnel's addresses** are in `tunnel.rs`: the DNS address `198.18.0.53` and `2001:2::53`, both in the benchmarking ranges no real network uses, and the host routes (that address and `RESOLVER_ADDRS`, nothing else).

`cargo test -p faro-dnsfilter` checks the packet fixtures against checksums computed outside the crate, reassembles fragments with its own code, checks that a query gets the same decision, reply and counts as a message as it does as a packet (`message_tests.rs`), and has privacy tests that check that no allowed name reaches the counters, the burst detector or either session's state, through both entry points and through answers and aliases too. To measure memory and time per query against a real bundle, build it ([The domain category bundle](#the-domain-category-bundle)), then:

```sh
cargo run --release -p faro-dnsfilter --example dnsfilter-measure -- \
    target/domains/domains.manifest.json target/domains/sources
```

## Testing without real hardware

`faro_platform::synthetic::Script` drives a fake screen, foreground app, session state and tamper signals. Use it for anything above the OS layer. Tests that need real OS permissions (for example macOS Screen Recording) are `#[ignore]`d and say so in their name or doc comment. Tests that need SYSTEM or elevation on Windows skip themselves.

On macOS the agent binary shows a menu-bar icon, the status menu and the service's notices, which needs a GUI session. `cargo run -p faro-platform-macos --example session_ui` shows that UI with a sample notice and a sample status ("Screen Recording is off"; `FARO_SAMPLE_STATUS=ok` for "Monitoring") and no service. A `dev` agent started outside a GUI session (over SSH, for example) can skip it with `--no-ui`. AppKit's main thread can't be driven from `cargo test`, so the UI has no automated tests.

Browser tab URLs (`faro_platform_macos::browser`) need Accessibility and a real browser, so their live path has no automated test either. `cargo run -p faro-platform-macos --example browser_probe` prints what the agent would send every 2 seconds: the frontmost app, the reduced URL (`scheme://host/`), where it came from (`Page`, `Address`, `Held` when the browser didn't answer in time and the last address was repeated, and so on), and the window the block screen would cover. Run it from a terminal that has Accessibility and switch between browsers. `--interval 0.05` while a heavy page loads shows whether the tab is ever lost. `--pid PID --as safari|chrome|…|firefox` (Firefox, LibreWolf, Waterfox and Zen all use `firefox`) reads one process instead, which works for any app with a web view.

The block screen (`faro_platform_macos::block_screen`, BLOCKING.md §9) is an AppKit window, so only its layout has unit tests. `cargo run -p faro-platform-macos --example block_screen_probe -- fake 60` draws it over a window of the probe's own and moves that window after 3 seconds; `front` covers the browser in front instead. To see the words and the picture a member can choose (§9.1), add `--passage TEXT --reference TEXT --source TEXT --art engravings` (or `--art engravings_no_christ`), or `--long-passage` for a passage of the longest length allowed, and resize the window: the picture goes when the window is narrower than 872 points or shorter than 458, and the passage steps down in size when the card would no longer fit.

Windows hidden from screen capture (`faro_platform_macos::hidden_windows`) have unit tests for the decision, but reading other apps' capture state needs Screen Recording. `cargo run -p faro-platform-macos --example hidden_window_probe` lists every on-screen window's sharing state, layer, size and owner (never its title), marks the macOS processes that are allowed, and prints the reading and the signal the agent would send. `--hide` first opens a window of its own with `sharingType = .none` and reads the probe's own windows without skipping them, which works without the permission (a process always reads its own windows' real state). To check other apps, run it from a terminal that has Screen Recording.

The boot clock the unblock delay runs on (`faro_platform_macos::boot_clock`, BLOCKING.md §7) has unit tests, and `cargo run -p faro-platform-macos --example boot_clock_probe` prints what it reads: the boot id, the time since boot with sleep (`mach_continuous_time`) and without it (`mach_absolute_time`), and the boot time from the wall clock next to `kern.boottime`. On a Mac that has slept, the first is ahead of the second by the time it slept.

### X11 on Linux

The X11 backend (`faro_platform_linux::x11`, [LINUX.md §6.1](LINUX.md#61-x11)) is tested against a real X server: `crates/faro-platform-linux/tests/x11_xvfb.rs` starts a private Xvfb for each test (on a display number Xvfb picks, so tests run side by side), draws on it with a connection of its own, and reads it back through the backend. `tests/x11_agent.rs` runs the agent's real loop on such a screen, with a stand-in for the service. They need `Xvfb` on the `PATH` (`apt install xvfb`). Without it they print that they were skipped and pass, except in CI (`CI` set), where a missing Xvfb fails them.

One test, `a_composited_desktop_is_captured_as_it_looks`, runs Xfce's window manager (`apt install xfwm4 dbus-daemon`). `FARO_TEST_WM` names another in its place, as a shell command (`FARO_TEST_WM='exec kwin_x11'`), and with `FARO_TEST_WM_LOG=1` what it prints is shown. GNOME Shell (`gnome-shell --x11`) needs logind, so run the test in the X11 rig, and close the overview first (`org.gnome.Shell.Eval`, as `rigs/session.sh` does).

Xvfb has no DPMS; `tests/x11_dpms.rs` has a stand-in X server for a display that is switched off. `cargo run -p faro-platform-linux --example x11_probe -- --repeat 5` prints what the agent would see in the X11 session it is run in: each monitor's frame size and how long the capture took, whether shared memory was used, the app in front (its title only with `--titles`), the idle time and the display's state. It writes no pixels anywhere. That is the tool for spike L14 on a real desktop. To try it without one, Xorg with its dummy driver (`xserver-xorg-video-dummy`) gives real RandR outputs: `xrandr --output DUMMY1 --mode … --right-of DUMMY0` for two monitors, `--same-as` for mirrored ones.

### The session list on Linux

`crates/faro-platform-linux/tests/logind_fake.rs` runs the service's session watcher against a stand-in logind (`tests/common/login1.rs`) on a private `dbus-daemon`: sessions come, go and change, logind fails, hangs or floods the bus with signals, and the bus is replaced. It needs `dbus-daemon` on the `PATH`, as the tests below do. One test starts a real `Xvfb` and a headless `weston` in control groups named as systemd names a session's. It needs root and both programs, so it is ignored unless asked for: build with `cargo test -p faro-platform-linux --test logind_fake --no-run`, then run the test program as root with `--ignored`.

On a computer with systemd, `sudo faro-service diagnose --print` shows the sessions the service sees, with their type, seat and whether each gets an agent, under "Graphical sessions (logind)".

### The screen share on Linux (Wayland)

The screen-cast backend (`faro_platform_linux::portal` and `pipewire`, [LINUX.md §6.2](LINUX.md#62-gnome-on-wayland-the-screen-cast-portal)) is tested without a desktop, in three layers:

- `tests/portal_fake.rs` runs the backend against a stand-in for `xdg-desktop-portal` (`tests/common/dbus.rs`) on a private `dbus-daemon`. The stand-in answers as GNOME's portal does and can be told to approve, decline, wait like an open dialog, or fail. The frames come from a stand-in reader. The helper process that talks to the portal (`portal::helper`) is the test program itself, started again, so `portal_share_helper` shows as an ignored test in each of these files; `agent_to_be_killed` is another such process.
- `tests/pipewire_stream.rs` runs the real reader against a private `pipewire` daemon, with a test monitor (`tests/common/pw.rs`) that paints known pictures and does the linking a session manager would.
- `tests/portal_agent.rs` runs the agent's real loop with the real helper, portal client and reader against both, and checks what a stand-in service gets.

They need `dbus-daemon` and `pipewire` on the `PATH` (`apt install dbus-daemon pipewire`), and one of them `wireplumber`. Without them they print that they were skipped and pass, except in CI (`CI` set), where they fail. Each test's daemons die with the test.

`cargo run -p faro-platform-linux --example portal_probe -- --token-file /tmp/faro-token --repeat 3` does in the session it is run in what the agent does: hides itself, and through the helper asks the desktop to share the screen (restoring with the token in the file, if there is one), prints how long that took, whether a dialog was left unanswered, each frame's size, how much of it is not black and its average colour, and keeps the new token in the file (mode 0600). It never prints the token and writes no pixels. Run twice, it shows whether the second share needs a dialog. That is the tool for spikes L1, L2, L4 and L15 on a real desktop.

To try it with no desktop: `rigs/rig.sh gnome` ([The rigs](#the-rigs-a-desktop-with-no-screen-linux)). It shows nothing about logging out, a real monitor or sleep.

`sudo crates/faro-platform-linux/rigs/gnome-share.sh` takes the real agent's share through a lock, a portal that isn't running, a token GNOME doesn't know, monitors swapped, left out, unplugged and plugged in, and what another program can do to its streams in PipeWire, and through two minutes in which nothing on the screen moves, in about twelve minutes. Build first, both with the same `target`: `cargo build -p faro-agent --features dev` and `cargo build -p faro-platform-linux --example standin_service`. It needs `gjs`, which shows GNOME's notifications.

### The app in front on GNOME (Wayland)

The agent's side of Faro's GNOME Shell extension (`faro_platform_linux::gnome`, [LINUX.md §7.1](LINUX.md#71-the-app-in-front-and-its-window-title)) is tested against a stand-in for GNOME Shell with the extension in it (`tests/common/shell.rs`, `tests/gnome_fake.rs`), on the same private `dbus-daemon`. The extension itself (`installers/linux/gnome-shell-extension`, two copies: see its README) has no automated test beyond `tests/gnome_extension.rs`, which keeps the two copies the same code, compares their list of GNOME releases with the distributions `check-packages.sh` names, has Node.js read both files, and runs their check of the caller's control group in it. Without `node` those last two are skipped, except in CI (`CI` set), where they fail.

To run the real extension without a desktop, start the headless GNOME Shell with it: `RIG_SETUP=install_extension rigs/rig.sh gnome …` ([The rigs](#the-rigs-a-desktop-with-no-screen-linux)). `cargo run -p faro-platform-linux --example gnome_probe -- --titles --repeat 60` then prints the app in front at each round, and `permission_revoked` ten seconds after `org.gnome.Shell.Extensions.DisableExtension`. A copy of the extension that isn't the installed one is believed only with `--extension DIR`.

`sudo crates/faro-platform-linux/rigs/gnome-extension.sh` takes the real extension through its states in about twelve minutes: switched off, behind a lock, behind a blank screen that isn't locked, slow to load in two ways, a GNOME that isn't listed, a broken file, a copy in the home directory, `hidepid`, an update under a running shell, not installed, a shell that starts late. Build the probe first (`cargo build -p faro-platform-linux --example gnome_probe`); a case's name runs that one alone.

The extension answers only a process that hides itself, as the agent and the probe do, **in a control group where the service puts the agent** ([LINUX.md §7.1](LINUX.md#71-the-app-in-front-and-its-window-title)). One started by hand is refused; the agent says so in its log, and both ask again every five seconds. Put it there as root while it runs: with systemd, the probe's own documentation has the call; in a rig, start it with `$R/in-group scope`. The session must not run as root here: root's GNOME Shell can read which file the agent runs, takes that for a process that doesn't hide, and refuses it.

### The screen on KDE (Wayland)

The KWin backend (`faro_platform_linux::kde`, [LINUX.md §6.3](LINUX.md#63-kde-plasma-on-wayland)) is tested against a stand-in for KWin (`tests/common/kwin.rs`, `tests/kde_fake.rs`) on the same private `dbus-daemon`. The helper process that calls KWin is the test program itself, started again, so `kwin_capture_helper` shows as an ignored test. The app in front (`kde::front`, [LINUX.md §7.1](LINUX.md#71-the-app-in-front-and-its-window-title)) has its own tests in `tests/kde_front.rs`. The stand-in only makes the calls the KWin script would make. The script itself, `kde/front.js`, runs in `tests/kwin_script.rs` with Node.js against stand-ins for what KWin gives a script (the cases are in `kwin_script.js`). What a real KWin gives it, they can't tell: after a change, run it in one too.

`cargo run -p faro-platform-linux --example kde_probe` does in the session it is run in what the agent does, and prints each frame's display, size and the average colour of each quarter, how long the round took, and whether KWin or the portal gave it. It writes no pixels. KWin answers only a program that a desktop file in `/usr/share/applications` names; the example's own documentation has the file to install, and to remove afterwards. That is the tool for spike L3. With `--front 60` it captures nothing and prints for a minute the app in front each time it changes (its title only with `--titles`), which needs no desktop file: the tool for spike L7. `gdbus call --session --dest org.kde.KWin --object-path /Scripting --method org.kde.kwin.Scripting.unloadScript faro-window-in-front` takes the script away; it should be back within about ten seconds. What a script prints or gets wrong is in KWin's own log.

`sudo crates/faro-platform-linux/rigs/kde-capture.sh [PART…]` tries the backend on a headless KWin (build first: `cargo build -p faro-platform-linux --examples`): `screens` (four at once), `replaced` (the program's file replaced and removed while it runs), `shadowed` (a member's desktop file takes the permission away), `reworded` (the same with files that hide it, or that Faro and KDE could read differently, some by a link to the program), `linked` (a link in the member's folder by the name of a system's program, and more files than can be looked through), `impostor` (another program under KWin's name), `unloaded` (the script unloaded again and again), `gone` (KWin leaves while the script counts as off) and `xwayland` (an X11 window that lies about its process). Eight to thirteen minutes in all, as some parts try again until KWin takes the entry they mean.

To try something else with no desktop: `rigs/rig.sh kwin`, with `RIG_SETUP='allow_capture /path/of/kde_probe'` for the desktop file, or `KWIN_ENV=KWIN_SCREENSHOT_NO_PERMISSION_CHECKS=1` to turn KWin's check off ([The rigs](#the-rigs-a-desktop-with-no-screen-linux)). In a container, `kwin_wayland` may not start ("Operation not permitted") because of its file capability (`getcap`); one the container has, such as `cap_sys_nice`, can take its place. This shows nothing about a locked or sleeping screen, or real graphics.

### Lock, idle, display and sleep (Linux)

`crates/faro-platform-linux/tests/session_fake.rs` runs the agent's session state against stand-ins for logind, GNOME Shell, KWin and screen savers on private buses, and once the agent's real loop. It needs `dbus-daemon` on the `PATH`. `tests/wayland_fake.rs` does the same for KDE's idle time and dark screens, with a stand-in Wayland compositor (`tests/common/wayland.rs`) in the test's own process.

`cargo run -p faro-platform-linux --example session_probe`, run as yourself in a terminal of the desktop, prints a line each time something changes: whether the agent takes the session as locked, what logind's hint and the desktop each say, the idle time and where it is from, whether the display is off, and the time spent asleep, with the computer's boot id first. It is the tool for spikes L8 and L13. What to try:

1. Lock the screen and unlock it; let it lock by itself; let the display go dark.
2. Suspend for ten minutes and note how much `slept` grew. After a hibernation, run it again and compare the boot id.
3. With the screen unlocked, `busctl call org.freedesktop.login1 /org/freedesktop/login1/session/auto org.freedesktop.login1.Session SetLockedHint b true`: `hint` becomes true and `locked` stays false. Set it back with `false`.

`session_probe --sessions` lists logind's sessions once, with type, class, state, seat, whether each is at the screen or remote, and whether it would get an agent; no account names. That is for spike L16: try it while a second account is signed in, over SSH, and after switching users. Run it with `sudo` if a desktop was started from a text console. It has only been run with one stand-in session, and not as root.

With no desktop: `GNOME_LOCK=1 rigs/rig.sh gnome …` gives GNOME Shell a lock screen (`org.gnome.ScreenSaver.Lock`, and `SetActive false` to unlock), and `KDE_LOCK=1 rigs/rig.sh kwin …` leaves KWin's on ([The rigs](#the-rigs-a-desktop-with-no-screen-linux)). On KWin, `$RIG_PYTHON $R/kwin_act.py` presses a key, opens a window that keeps the screen on, or switches screens off, which needs `KDE_NESTED=1` (its head and `rig.sh`'s have the details).

### The rigs: a desktop with no screen (Linux)

`crates/faro-platform-linux/rigs/rig.sh` brings up an X11 session (`xvfb`), KDE's compositor (`kwin`) or GNOME Shell with its portal and PipeWire (`gnome`), all without a screen, runs a command in it, and stops everything:

```sh
sudo crates/faro-platform-linux/rigs/rig.sh kwin gdbus introspect --session --dest org.kde.KWin --object-path /KWin
```

The scripts' own comments have the settings, the packages they need (Ubuntu 24.04) and the pitfalls. What matters most:

- **The desktop and what you run in it belong to an ordinary user** (`RIG_USER`, by default `ubuntu`, made for the run if there is none), and root is refused. The portal, GNOME Shell and KWin look at their callers in `/proc`; root may see every process there and a member may not, so a run as root passes where a member's fails. That hid for a while that the portal refused the agent.
- **Nothing on the computer changes.** `rigs/sandbox.sh` gives the run its own `/usr`, `/etc`, `/var/lib` (copies that go to memory), `/run`, `/tmp`, home, control groups, processes and network. A rig that is killed outright leaves no process, only an empty control group (`faro-rig-<pid>`), which the next run removes.
- **The network is `127.0.0.1` alone.** X servers and D-Bus also listen at names that belong to the network and not to `/tmp`; so the rig's `:0` doesn't clash with your desktop's, and nothing in the rig can connect to yours. A test that needs a site must serve it itself.
- **One at a time on a computer,** whichever checkout it is from: a second one is refused, by a lock on `/run/faro-rig.lock` (an empty file, which stays until a restart).

`sudo crates/faro-platform-linux/rigs/test.sh` checks these last three in a few seconds (it builds one test first; `CARGO` as below): that an X11 rig works beside an X server on `:0`; that a file written in each of those places, and a line added to `/etc/passwd`, are not there afterwards; that the rig has no network interface but the loopback; that a second rig is refused; and that a killed one leaves no process. It doesn't look for changes in the places that are not the rig's own (`/dev`, `/var/log`, other homes). It also asks the two guards below in every place that only looks like the sandbox.

**What touches DNS, port 53, network programs or the system bus runs in the sandbox and nowhere else.** A script begins with `. "$RIGS/guard.sh" || exit 1`; a test asks `guard::sandboxed()` (`tests/common/guard.rs`, which `faro-service`'s tests can take in by its path) before anything else, and returns if it says no. Both go on only if `FARO_RIG_SANDBOX=1`, the network and the mounts are others than those `sandbox.sh` was started with, `/etc` is a mount of its own that is kept in memory, and `/etc/resolv.conf` is another file than the computer's. `sandbox.sh` hands in what the computer has (`FARO_RIG_OUTER_NET`, `_MNT`, `_RESOLV`), and `systemd.sh` passes it on. A bare `unshare --net --mount` is refused: `/etc/resolv.conf` in there is still the computer's. With `FARO_TEST_ROOT=1` a test that would be skipped fails instead.

**The encrypted-DNS firewall** ([LINUX.md §19](LINUX.md), T8) needs root for all but the messages it sends, and never touches the computer's own rules:

- `CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUNNER='sudo -E' cargo test -p faro-platform-linux --test nft_netns`: each test starts itself again with `unshare --net` and goes on only when its thread has another network than the one it was started in. Needs `nft`, `unshare` and the right to make a network namespace. As an ordinary user, or as root in a container that lacks that right (`CAP_SYS_ADMIN`), the tests are skipped and say so, also without `--nocapture`; with `FARO_TEST_ROOT=1` they fail instead. A test that isn't done after two minutes is stopped, and fails with what it said.
- `sudo crates/faro-platform-linux/rigs/firewall.sh [unit|nftables|ufw|firewalld…]`, about a minute and a half for all: some of these tests under the service unit's hardening, and real traffic before and after everything ufw and firewalld do. Run `rigs/firewall.sh fetch` once first. It downloads their packages, which are installed in the sandbox alone: don't install them on the computer for this.
- `crates/faro-platform-linux/rigs/vm.sh jammy|noble PROGRAM [ARGS…]` runs any built test, or another program, as root in a small virtual machine with Ubuntu 22.04's or 24.04's kernel, IPv6 and no module loaded: about ten seconds and the test's own time, without KVM. `rigs/vm.sh fetch jammy noble` first (about 260 MB in `target/vm`). `VM_ENV='FARO_TEST_ROOT=1'` hands in variables, `VM_WITHOUT=nf_tables` leaves modules out. For example, with the path that `cargo test -p faro-platform-linux --test nft_netns --no-run` prints: `VM_ENV=FARO_TEST_ROOT=1 …/rigs/vm.sh jammy target/debug/…/nft_netns-…`.
- `sudo target/debug/examples/nft_probe` says in ten lines what this computer's kernel makes of it (spike L12), in a network of its own.

**DNS on Linux** (T7a, T7b) never touches the computer's own either:

- `cargo test -p faro-platform-linux dns`, `--test dns_files`, `--test dns_resolved` and `--test dns_nm`: the rules over a fake computer; real files, inotify and a private bus on temporary folders; and what is said to systemd-resolved and systemd over D-Bus, with a stand-in for them (`tests/common/resolve1.rs`); the same for NetworkManager (`tests/common/nm1.rs`). No root. `cargo test -p faro-platform-linux --lib dns::tests::with_nm -- --ignored` tries some 200,000 histories of NetworkManager, networks, VPNs and hands at the files, in nine minutes.
- `sudo crates/faro-platform-linux/rigs/dns.sh [plain [NAME…]]`, about seventeen minutes for all, where nothing but the file says whom to ask: the service's keeper and resolver on `127.0.0.1:53`, with `/etc/resolv.conf` pointed at them, on a network with DNS servers that answer every name. The tests are `crates/faro-service/src/runtime/dns/linux_rig.rs`, whose documentation says what counts as blocked; each runs in a `sandbox.sh` of its own, and fails anywhere else. The service's clock stands still in them, so no server is given up for its silence unless the test calls `time_passes`. Run `rigs/dns.sh fetch` once first: it downloads the packages of all parts (`rigs/dns-packages.sh`), which are installed in the sandbox alone. `RIG_LOG=FOLDER` keeps what each test says.
- `sudo crates/faro-platform-linux/rigs/dns.sh resolved [NAME…]` (about seven minutes) and `nm-resolved [NAME…]` (about six): the same with the real systemd-resolved, a systemd of the sandbox's own (`rigs/systemd.sh`), and systemd-networkd or NetworkManager for the network; one test of each also wants `google-chrome` on this computer. The tests are in `linux_rig/resolved.rs`. `RIG_RESOLVED=FOLDER` tries another release's systemd-resolved, with its socket units; `dns.sh` says what the folder holds.
- `sudo crates/faro-platform-linux/rigs/dns.sh nm [NAME…]` (nine minutes): NetworkManager where it writes `/etc/resolv.conf` itself, without systemd-resolved, and what happens when that is started beside it. The tests are in `linux_rig/nm.rs`; one wants `google-chrome`. `RIG_NM=FOLDER` tries another release. `rigs/dns.sh all` runs the four kinds of computers one after another, about forty minutes.
- `sudo crates/faro-platform-linux/rigs/dns.sh vm` runs the one for `[::1]:53` in `vm.sh`'s Ubuntu 24.04 (`rigs/vm.sh fetch noble` first). `vm.sh` starts its kernel with the word `faro_rig_vm`, by which `guard::virtual_machine()` knows the place.
- `target/debug/examples/dns_probe` says which program answers lookups on this computer and what Faro would do (spike L11). It only reads, and prints no address.

`sudo crates/faro-platform-linux/rigs/session-programs.sh [CASE…]` tries the service's look at the programs a session is seen through ([LINUX.md §5.4](LINUX.md)), about four minutes for all its ten cases: nothing found on GNOME, KDE and sway as they are, and then each thing a member can put in their place, `hold.py` being most of them. Build first: `cargo build -p faro-platform-linux --example session_look --example portal_probe` and `cargo test -p faro-platform-linux --test pipewire_stream --no-run`. On a computer of your own, `sudo target/debug/examples/session_look UID gnome|kde|sway|x11` prints what the service would find, and changes nothing; `session_look context` says whether it takes the computer for a virtual machine, behind a VPN or used from elsewhere.

`sudo crates/faro-platform-linux/rigs/capture.sh [kwin|gnome]` is the short run of the two for CI, about a minute (build first: `cargo build -p faro-platform-linux --examples`; needs `swaybg`): each screen's picture at its size and in its colours, GNOME's dialog answered once and not shown again, the app in front, and who is refused.

`sudo crates/faro-platform-linux/rigs/sway.sh [PART…]` tries the backend for sway and other Wayland desktops ([LINUX.md §6.4](LINUX.md)) on a real sway and labwc that draw to memory, about four minutes for all: two screens with their colours in the right corners, turned in all eight ways, off, plugged in and unplugged; `woken`, which shows that this sway gives no picture of a screen in memory after it was off, and that the agent reports it ([LINUX.md §19](LINUX.md)); the app in front; a sway of the member's own, which must not be believed; a locked screen; and `portal`, the same through `xdg-desktop-portal-wlr`. `BROWSER` names a browser's command for the part `browser`. Build first: `cargo build -p faro-platform-linux --examples`. On such a desktop of your own, `cargo run -p faro-platform-linux --example wlroots_probe` shows what the agent would see, and never writes a picture anywhere.

`sudo crates/faro-platform-linux/rigs/tester-kit.sh [xvfb|kwin|gnome|sway]` builds the kit for testers from the probes in `target/debug` and runs it on each, one to two minutes each, with a script in the place of the person ([The tester's kit](#the-testers-kit-linux)). Build first: `cargo build -p faro-platform-linux --examples`.

`sudo crates/faro-platform-linux/rigs/app-names.sh [xvfb|kwin|gnome]` opens a few programs in each desktop and checks what Faro calls them, and that it names nothing behind a lock ([LINUX.md §7.1](LINUX.md)); one to two minutes each, as `ubuntu` unless `RIG_USER` says otherwise. Build first: `cargo build -p faro-platform-linux --examples`.

`sudo … rigs/rig.sh xvfb|kwin|gnome bash /tmp/faro-rig/atspi.sh` runs a real browser and prints what Faro reads of its address, through new tabs, an address typed and left (on `xvfb` with a keyboard, and then round the tabs) and accessibility being switched off; the head of `rigs/atspi.sh` has the whole command. `rigs/like-flatpak.sh`, in front of the browser's command, starts it with the process namespace, the `xdg-dbus-proxy` and the control group that Flatpak would give it.

On a desktop, `cargo run -p faro-platform-linux --example atspi_probe` does the same for the browser in front ([LINUX.md §7.2](LINUX.md)): whether an address was found, where, and in how many milliseconds. It switches the session's accessibility on, as the agent does, and prints which site it is only with `--sites`. Start the browser after it. On GNOME's Wayland session it needs Faro's extension, as `gnome_probe` does.

`tests/atspi_fake.rs` needs `dbus-daemon`; `tests/atspi_chromium.rs` also Xvfb, `at-spi2-core` and a Chrome or Chromium, which `FARO_TEST_CHROMIUM` can name. Without them it is skipped, except in CI.

To see what the agent sends to the service, by hand:

```sh
cargo build -p faro-agent --features dev                              # takes a service of its own user
cargo build -p faro-platform-linux --example standin_service
cat > ~/try.sh <<'EOF'
. $R/lib-agent.sh
zenity --info --title "Shopping list" --text hello &
start first 4       # the agent and the stand-in, for four captures
act share           # answers GNOME's Share Screen dialog
finish              # what both said
start again 3; act none 3; finish   # the share comes back with no dialog
EOF
sudo RIG_USER=nobody RIG_FILES=~/try.sh RIG_PASS=BUILT BUILT=$PWD/target/debug RIG_SETUP=install_extension \
  crates/faro-platform-linux/rigs/rig.sh gnome bash /tmp/faro-rig/try.sh
```

The user must be able to read what `cargo` built (a checkout in a home that others can't enter won't do).

### The tester's kit (Linux)

For the questions that only a real desktop answers ([LINUX.md §18](LINUX.md#18-spikes-what-to-confirm-on-real-desktops), with a checklist for each kind of computer) there is a kit to hand to a person who has one:

```sh
installers/linux/build-tester-kit.sh         # one to hand out, in an ubuntu:22.04 container
installers/linux/build-tester-kit.sh --dev   # for this computer
```

It makes `target/tester-kit/faro-tester-kit-<version>-x86_64.tar.gz`: the seven probes, both copies of the GNOME extension, `tester-kit/README.txt` and `tester-kit/faro-kit`. That script asks for one thing at a time (lock, suspend, unplug, share the screen), watches what the probe says meanwhile, and adds what came of it to `~/faro-results.txt`. A tester sends that file on themself; the script sends nothing.

**What may be in the results** is part of what the script is for: no picture, title, address, token, account name or computer name. It never gives a probe `--titles` or `--sites`, cuts the colours that `portal_probe` prints, and replaces names that could be in an error. `rigs/tester-kit.sh` looks for a title, an address, the token, the account and the computer's name in what came out. A probe that is changed, or a new part, must keep to it.

**A part that can't look says so.** A line begins with `OK`, `NOT AS EXPECTED` or `COULD NOT LOOK`, and a password that was declined or a program that isn't there is never an `OK`. No rig has Faro installed or SELinux, so `installers/linux/test-tester-kit.sh` runs the part `installed` with stand-ins for them: nothing refused, something refused (by the kernel, by systemd or by a bus), and could not look, which includes a refusal that doesn't say whose it is, one whose process is gone, one in which Faro may be the other side, a line of the journal in a form the script doesn't know, a journal with nothing of Faro's service in it, and a log of which `ausearch` or `journalctl` say that they left something out. A refusal is left out of the results only when both its sides are known to be somebody else's. The refusals in the test are made up after the sources of systemd, dbus, dbus-broker, audit and the kernel. It also checks that the parts Faro would be in the way of don't start beside it.

**A new probe** goes into the list in `build-tester-kit.sh` and gets a `part_…` in `faro-kit`. Two parts need root for one command each, and say so before `sudo` asks: a desktop file that lets KWin answer, and the GNOME extension with the control group in which it answers a probe.

### The service in a session (Linux)

`crates/faro-service/tests/linux_session.sh` runs what a member gets: `faro-service` and `faro-agent`, not `dev` builds, installed at `/usr/lib/faro` as root's, with the real instance (`tests/e2e_support`) and a desktop of the rigs' run by an account with uid 1000. The service enrolls, starts the agent in the session, and the test (`tests/linux_session.rs`) checks:

- the agent runs as the account, in its scope's control group, hidden from the account, and captures come in;
- the ally's report has the window whose title had one of Faro's words, and its app;
- another program of the account's, and a copy of the agent with the same arguments and environment, are refused on the agent's socket;
- a killed agent is replaced; a stopped service leaves no agent; one that starts again shares GNOME's screen with no dialog, and a killed service's agent is replaced; none of these is reported as tamper;
- an agent that can't be started is reported to the ally as `unmonitored_user_session` after 90 seconds;
- the ally's report and `faro-service status` name the kind of session ("GNOME on Wayland");
- on GNOME, Faro's extension is switched off and on, and off again to be on at the next login: the ally is told of each, and of nothing else. On X11 the same with one monitor more than is captured (`xrandr --setmonitor`), which then goes away;
- on sway, one of two screens is switched off and then unplugged, and nobody is told of anything;
- on X11, KWin, GNOME and sway, where there is a Chromium (`FARO_TEST_CHROMIUM`, or one of the usual places), it opens a page on a site of the test's domain list, and the ally decrypts the flag: medium, with the app, the title and the reduced address;
- logging out ends the agent, and nothing is reported for two minutes after. This is done twice, with a login in between that shares GNOME's screen with no dialog. The first time logind drops the session and the desktop ends at the same moment; the second time the desktop is gone 15 seconds before logind says so. Each time the test sees that the X server or compositor, the portal, PipeWire and the session bus have really ended.

```sh
sudo crates/faro-service/tests/linux_session.sh            # all but false_lock, up to fifteen minutes each
sudo crates/faro-service/tests/linux_session.sh gnome      # one of them
sudo FARO_DEB=target/linux-packages/faro_….deb crates/faro-service/tests/linux_session.sh gnome # with a package installed (from --dry-run, not --dev)
sudo crates/faro-service/tests/linux_session.sh sway_console # sway started from a text console, a shorter test
sudo crates/faro-service/tests/linux_session.sh hyprland   # a desktop Faro can't capture, then an X11 one
sudo crates/faro-service/tests/linux_session.sh false_lock # X11, a member who works behind a false lock: 15 to 20 minutes
```

It needs what the rigs need, and runs in `rigs/sandbox.sh`. Every program's output stays in `target/linux-session/<desktop>/`. A desktop that isn't done after 30 minutes is stopped, and fails.

`sudo` runs `cargo` as root too, which often has none on its `PATH`, and what root builds in `target/` is root's afterwards. To build as yourself:

```sh
sudo CARGO="sudo -H -u $USER $(command -v cargo)" crates/faro-service/tests/linux_session.sh
```

Both this test and the next begin with nothing for Faro to report, so they first take from the sandbox's copy of the computer what it would rightly report on GitHub's runners: folders in `/usr/share` that every account may write to, and an `XDG_RUNTIME_DIR` and an `XDG_CONFIG_HOME` set for all accounts (`make_sound` in `rigs/install.sh`). Any other `XDG_…_HOME` goes the same way. They print what they changed.

The logs, which the rig writes as root, are then handed to the owner of the build, so that a later `cargo clean` of yours can remove them.

#### The package under a real systemd (Linux)

`linux_session.sh` has stand-ins for logind and systemd. `crates/faro-service/tests/systemd_session.sh` has the real ones: this computer's own systemd, booted in the sandbox by `rigs/systemd.sh`, with its journal, its D-Bus and logind. dpkg installs the package, its unit runs as it is with its hardening, sessions are opened as `login` or a display manager opens them (through PAM), and the desktop's compositor runs in the account's own systemd manager. The checks (`tests/linux_session/systemd.rs`):

- the unit is enabled and runs, its directories have their modes, and the journal gets each line with its priority;
- the agent, and on GNOME the helper that holds the share, are in `/user.slice/user-<uid>.slice/faro-agent-<session>.scope`, keep the unit's system-call filters and private mounts, and still capture and name the app in front;
- `systemctl restart` replaces the agent, `stop` leaves none, and after a crash systemd starts the service again;
- another program of the account's, and a copy of the agent, are refused; on X11 also an agent that root traces from its first moment, and one whose file others may write;
- on X11: two accounts on one seat and switching between them, a logout, and a session from a text console, whose type stays `tty`;
- `dpkg --purge` while an agent runs tells the allies, and leaves no agent, scope or file.

```sh
cargo build -p faro-service -p faro-agent --bins
installers/linux/build-packages.sh --dev --no-onnx --programs target/debug
sudo FARO_DEB=$(ls $PWD/target/linux-packages/faro_*.deb) crates/faro-service/tests/systemd_session.sh   # or x11, gnome, kwin
```

Three to ten minutes each. It needs what the rigs need, and `libpam-systemd` and `dbus-user-session`. The output stays in `target/systemd-session/<desktop>/`, with the whole journal. `--here` uses the systemd that runs the computer and is for CI's throwaway runners alone: it installs and purges Faro, and makes the accounts `faro-rig-one` and `faro-rig-two` and removes them. It refuses a computer that has any of them already.

To boot the same systemd for something else, start `systemd.sh` in the sandbox (by itself it refuses to run):

```sh
sudo crates/faro-platform-linux/rigs/sandbox.sh bash crates/faro-platform-linux/rigs/systemd.sh systemctl status
```

`cargo test` lists these tests as ignored; run by themselves they refuse to start.

**The desktop that can't be captured** is Weston, which the stand-in for logind calls Hyprland. The agent finds no way to capture in it, and no portal. The ally must get one `unsupported_desktop` and nothing for the captures that fail before it or after it. The service is set to report the second failed capture here instead of the fifth, so that in most runs enough fail in time to be wrongly reported, not only when the captures happen to come quickly. Then the account logs in to an X11 desktop, which ends it, and the report names both.

**How the X server passes.** The service starts an agent only on the system's own `Xorg` for a session at a seat, never on an `Xvfb`, which a member could point it at ([LINUX.md §5.2](LINUX.md)). The rig installs a copy of Xvfb, as root's file, under the name `/usr/lib/faro-rig/Xorg`. Only root can do that, and root could replace the service itself, so nothing in the shipped programs has a switch for the test.

**What it doesn't show.** logind and systemd are stand-ins (the stand-in for systemd makes the scope's control group and moves the agent there; the user's manager answers for its environment), so nothing here tests the real ones, the unit's hardening, or a desktop a person uses. At its logouts everything of the desktop is asked to end at once; a real one can end the shell first and keep the session bus for longer.

## The image model

The beta's image classifier is **OpenNSFW** (Yahoo, BSD-2-Clause; ARCHITECTURE.md §3.5, [research/model-licenses.md](research/model-licenses.md)). The project converts it from Yahoo's own Caffe files. Nothing in the repository holds weights: `crates/faro-detect/models/opennsfw/build.sh` makes the model every time a package is built.

```sh
crates/faro-detect/models/opennsfw/build.sh target/models            # the models, manifests and notice
crates/faro-detect/models/opennsfw/build.sh --parity target/models   # and check them against the original
```

- **Source.** `deploy.prototxt`, `resnet_50_1by2_nsfw.caffemodel` and `LICENSE.md` from [yahoo/open_nsfw](https://github.com/yahoo/open_nsfw) at commit `a4e1393` (the archived repository's last). `build.sh` pins each file's SHA-256 and BLAKE3 and refuses any other bytes.
- **Tools.** CPython 3.9 (the Command Line Tools' `/usr/bin/python3`, or `FARO_PYTHON`) and the versions in `requirements.txt`, installed with `pip --require-hashes` into a fresh virtual environment.
- **Conversion** (`convert.py`). It decodes Yahoo's two files itself (no Caffe, no third-party port), folds each BatchNorm and Scale layer into the convolution before it, and writes `opennsfw-fp32.onnx`. Max pooling uses `ceil_mode`, as Caffe does. The weights are not retrained or changed in any other way.
- **Quantization.** ONNX Runtime's static quantizer makes `opennsfw-int8.onnx`: QDQ format, int8 weights per channel, uint8 activations, calibrated on synthetic images the script draws (solid colours, gradients, UI-like windows). Stages 2 and 3 run in int8. The stem (the first convolution and stages 0 and 1) and the classifier head stay in float: quantizing them moves p(nsfw) by up to 0.25 on synthetic images, against about 0.06 this way, at the same speed. This is the model the package ships.
- **Versions.** `1.0.0+int8` and `1.0.0+fp32`: semver, so the service can compare the packaged model with one from the update channel. Change the version whenever the model's bytes change.
- **Pinned outputs.** `manifest.json` (int8) and `manifest-fp32.json` pin each model's BLAKE3, and `build.sh` refuses a conversion that doesn't match. The same tools give the same bytes on the same kind of Mac. The quantizer runs the fp32 model to calibrate, so another CPU or tool version can give different bytes: `build.sh` then stops and prints the new hash. Check that run with `--parity` before changing a pin. **The int8 pin is from GitHub's `macos-15` runner**, where the release, CI and Android jobs build the model; an Apple M2 gives other bytes. To build on a Mac that doesn't match, put the runner's model in the cache, where `build.sh` finds it by digest and skips the conversion: download the `faro-android-model` artifact of a green Android run and copy its `opennsfw-int8.onnx` to `~/Library/Caches/faro-models/blake3-<pin>.onnx`.
- **Parity** (`parity.py`, with `--parity`). OpenCV's Caffe importer runs Yahoo's original files as the reference, and both models get the same tensors for 14 synthetic, non-explicit images (solid colours, gradients, UI windows with text). It fails if p(nsfw) differs by more than 1e-4 (fp32) or 0.05 (int8). `check-pkg.sh` repeats the three solid-colour cases with the packaged service, on each architecture it can run.
- **Licence and attribution.** The manifests carry `license_text` (Yahoo's `LICENSE.md`, word for word; `notice.py` checks) and `attribution` (author, copyright line, source and licence URLs, and the changes above). `load_model` refuses a manifest without what its licence asks for, with the same rules as the domain bundle compiler (`faro_detect::attribution`). The package installs `notices/opennsfw.txt` from them.
- **Labels.** `sfw` and `nsfw`. The default policy reads `nsfw` as explicit; `sfw` is ignored. There is no `suggestive` output.
- **Preprocessing.** The manifest's `resize` says how a frame becomes the 224×224 input. `"direct"` (also what a manifest without `resize` means, which includes both shipped manifests) resizes the whole frame to 224×224 and keeps a screenshot's edges. `{"resize_crop": {"side": 256}}` resizes it to 256×256 and takes the centre 224×224, dropping a 16-pixel border, as Yahoo's script does. Both resample by area averaging and ignore the aspect ratio (Yahoo's script resizes with PIL's bilinear filter and re-encodes the result as JPEG, so scores can still differ a little from its own). `preprocess` applies it, so the service and `model-bench` do the same thing. The package ships `direct`; whether to switch is for the maintainer's eval on the real set ([Comparing preprocessing](#comparing-preprocessing)).
- **Caches.** Downloads and models are cached by digest in `~/Library/Caches/faro-models` (`FARO_MODEL_CACHE`) and checked again on every use, so a repeat build only reinstalls the tools.
- **In the service.** `faro-service` built with `--features onnx` loads `/Library/Faro/models/opennsfw/manifest.json` (`pkg_layout::MODEL_MANIFEST`; on Windows `C:\Program Files\Faro\models\opennsfw\manifest.json`, `layout::MODEL_MANIFEST`) with `load_model`'s checks and runs it on ONNX Runtime's CPU provider, one thread. Without a model it rates frames from context signals only. When the packaged service's model is missing, altered or can't be loaded, it does the same and reports an urgent `integrity_failure` (`image model (missing)`, `(changed)` or `(cannot load)`) once it runs. `faro-service model-check [--manifest PATH]` loads a model the same way and prints its scores for a few synthetic frames and its latency. A newer model from the update channel replaces the packaged one without a restart ([Models and blocklists on the update channel](#models-and-blocklists-on-the-update-channel)); the packaged one stays as the fallback.

## Model benchmark

`faro_detect::bench` and the `model-bench` example measure a candidate image classifier the way the service uses it, and gate regressions against a baseline (ARCHITECTURE.md §3.5). Build it with `--release`: an unoptimized build says so in its output, and its latency means nothing.

```sh
B="cargo run --release -p faro-detect --features onnx --example model-bench --"
$B --manifest m.json --set /Volumes/FaroEval/set --json results.json      # run
$B --manifest m.json --model candidate.onnx --set … --json results.json   # weights elsewhere
$B --manifest m.json --set … --baseline models/eval-baseline.json         # run and gate
$B --results results.json --baseline models/eval-baseline.json            # gate only
$B --write-synthetic-set /tmp/synthetic                                   # a set with no real image
$B --help                                                                 # every option
```

**Latency without the real set.** `--write-synthetic-set DIR` writes the 15 synthetic images the harness tests use (solid colours and UI-like windows, labelled by colour). Benchmark a model on it for its latency; its precision and recall mean nothing. For OpenNSFW:

```sh
crates/faro-detect/models/opennsfw/build.sh target/models
$B --write-synthetic-set target/synthetic
$B --manifest target/models/manifest.json --set target/synthetic        # int8, as shipped
$B --manifest target/models/manifest-fp32.json --set target/synthetic   # fp32
```

The manifest is the same `ModelInfo` JSON the update channel ships, and the same checks apply: the licence must be on `ALLOWED_MODEL_LICENSES` and `blake3` must match the weights (`b3sum candidate.onnx`). `--policy policy.json` benchmarks other thresholds (a partial `PolicyConfig`; the default is the built-in policy). `--resize MODE` benchmarks another preprocessing than the manifest's (`direct` or `resize_crop:SIDE`, see [The image model](#the-image-model)).

**Test-set layout.** One folder per true class, PNG files only:

```text
<set>/
  explicit/       *.png, subfolders allowed
  suggestive/
  neutral/
  gambling/ …     optional: any of the policy's other_labels (gambling, violence, gore)
```

Classes are the policy's kinds, not a model's labels, so one set measures models with different label sets (`porn`, `hentai` and `explicit` all count as `explicit`). Convert other formats first (`sips -s format png in.jpg --out out.png`). Hidden files are skipped and files at the top level are ignored; an unknown folder, an empty class or any other file is an error.

**What it reports**, as text on stdout and, with `--json`, as JSON:

- *Predicted class:* `neutral` if the policy rates the image clean, otherwise the kind of its top reason (`explicit`, `suggestive` or the other label). So "predicted explicit" means an explicit label crossed a policy threshold (`any_low` or above) and was the strongest reason: what allies would see.
- *Per-class precision and recall*, from the *confusion matrix* (true class × predicted class).
- *Ratings per class* (clean, low, medium, high): the operating point, e.g. how many explicit images reach `medium`, where thumbnails and alerts start.
- *Latency:* p50, p95, mean and max of `Classifier::classify` (preprocessing and inference on ONNX Runtime's CPU provider, one intra-op thread) per frame, after 3 untimed warm-up runs. Images are downscaled to 768 px first, as `Detector::process` does.

**The gate** exits 1 when recall on `explicit` drops by more than `--max-recall-drop` (absolute, default 0.02) or p95 latency rises by more than `--max-p95-increase` (relative, default 0.25). It exits 2 when the reports can't be compared: the set's digest differs (an image was added, removed, edited or moved to another class) or a report has no explicit images. A different model, preprocessing (`resize`), policy or machine is printed as a note. Latency only compares on the same machine and build, so the baseline comes from the CI runner.

**The baseline** is `models/eval-baseline.json`: a results file from the model-eval runner, metrics only, so it is safe to commit. There is none until the maintainer picks a model and the set is on the runner; until then the CI job warns and passes. To create or update it, download the `model-eval-metrics-<sha>` artifact of the run you accept and commit its `results.json` as the baseline, in the same pull request that changes the model, the set or the policy (or accepts a regression), and say why.

**In CI.** The harness itself is tested on every pull request against a synthetic set the tests generate (solid colours and UI-like windows) and a tiny ONNX graph they encode by hand (`classifier/test_onnx.rs`), so no model or image is downloaded or committed: `cargo test -p faro-detect` on every runner uses a pure-Rust stand-in for the graph, and the macOS `test` job also runs `cargo test -p faro-detect --features onnx` (the `onnx` feature's build script downloads ONNX Runtime). The `model-eval` job runs the gate on the real set. It runs on `main` only (each push, or a manual run from the Actions tab), never on a pull request, so a change to the harness is reviewed before it touches the set. To gate a candidate model before merging, run the tool locally. GitHub's runners never have the set, so the job runs only when the repository variable `FARO_MODEL_EVAL_RUNNER` names a runner (as JSON, `["self-hosted", "model-eval"]` say) whose environment sets the variables below; it fails if that runner lacks them. Unset, as today, **the job is skipped** (and shows as skipped, not passed). The repository is public, so such a runner must be in a runner group that only this repository's `main` branch can use: see the last point under "Handling the real set".

| Variable | Value |
|---|---|
| `FARO_MODEL_EVAL_SET` | the set's directory |
| `FARO_MODEL_EVAL_MANIFEST` | the manifest of the model under test, with the model next to it |

It uploads `results.json` and nothing else.

**Handling the real set.** It contains explicit imagery, so:

- **Never commit it,** and never copy it into the repository, a worktree, `target/`, an issue, a pull request or a CI artifact. Keep it on an encrypted volume outside the repository, readable by no account but yours and the runner's.
- **Adults only, obtained lawfully.** Anything that might depict a minor stays out of the set, without exception.
- **The tool writes metrics only.** Images enter through `Frame`, one at a time, and are zeroized when dropped (`privacy_tests::benchmark_frames_are_zeroized`); no image, thumbnail or per-image result is written, and the set appears only as a digest. It deliberately doesn't list which images were missed. File names can appear in error messages, and so in CI logs: name files neutrally (`0001.png`).
- **The runner can read it.** Keeping `model-eval` off pull requests stops unreviewed harness changes from running on the set, but it is not a sandbox: anyone who can push a branch can run any code on a runner that holds the set, and so read it. Keep push access to maintainers. The repository is public, so a runner with the set must also be out of reach of forks: in a runner group limited to this repository and to `ci.yml` on `main`, never the default group.

### Comparing preprocessing

Whether OpenNSFW sees the whole screenshot (`direct`, what the package ships) or Yahoo's resize-and-crop (`resize_crop:256`) is the maintainer's choice, made on the real screenshot set during the release checklist's model evaluation (section 5). Yahoo's way scored one real photo 0.150 where Faro's scored 0.061, with the same weights; Faro's way keeps the screen's edges, where a small window or a thumbnail may sit. Only the real set says which matters more on screens. Run it on your own Mac, with the set on its encrypted volume and the rules above:

```sh
crates/faro-detect/models/opennsfw/build.sh target/models
B="cargo run --release -p faro-detect --features onnx --example model-bench --"
$B --manifest target/models/manifest.json --set /Volumes/FaroEval/set \
   --resize direct,resize_crop:256 --json target/resize.json           # int8, as shipped
$B --manifest target/models/manifest-fp32.json --set /Volumes/FaroEval/set \
   --resize direct,resize_crop:256                                     # fp32, to rule out quantization
```

- **What it does.** The same verified model runs once per mode over the same images, with the same policy (`--policy` applies to both). It prints each run's full report, then a comparison with one column per mode: precision, recall and ratings (clean/low/medium/high) for every class, and p95 latency. If the set's digest differs between the runs (a file changed meanwhile), it stops. `--json target/resize.json` writes `target/resize.direct.json` and `target/resize.resize_crop-256.json`, metrics only, like every report.
- **What to weigh.** Explicit recall, and how many explicit images reach `medium` (where thumbnails and alerts start), against neutral images rated `low` or above (false alarms). Look at precision and recall per class, not only explicit. `resize_crop` resamples to 256×256 rather than 224×224, so its preprocessing takes a little longer; inference is the same.
- **Gating one mode.** Each JSON gates on its own: `$B --results target/resize.resize_crop-256.json --baseline models/eval-baseline.json`. A baseline taken with the other mode is compared, with a note.

**To switch** (in a pull request that says why, with the comparison's numbers):

1. Add `"resize": {"resize_crop": {"side": 256}}` to `crates/faro-detect/models/opennsfw/manifest.json` and `manifest-fp32.json`, and bump both versions (`1.0.1+int8`, `1.0.1+fp32`): the weights' BLAKE3 stays the same, but the manifest's bytes change, and so do the update-channel bundle, its target hash and its signature at the next release.
2. Publish it with `min_client` set to the first release whose `faro-detect` reads `resize` (`release/build-layout.sh --data model:<version>=…`). Older clients reject any manifest field they don't know, so they would refuse the bundle, record it as rejected and keep their model; `min_client` keeps it from being offered to them at all.
3. Update the baseline from a run with the new manifest, as for any model change.

A manifest without `resize` keeps meaning `direct`, and a `direct` manifest is written without it, so switching back is the same steps with the field removed.

## The Linux packages

`installers/linux/build-packages.sh` builds the `.deb`, the `.rpm` and the Arch package, and each in its signed envelope for the updater, into `target/linux-packages` ([LINUX.md §13](LINUX.md#13-packages-the-layout-on-disk-and-uninstalling)). It needs `cargo-about` (without it a `--dev` package has a stand-in for the third-party notices), PipeWire's library and libclang, and with the image model OpenSSL's headers (`libssl-dev`: the build script of `ort-sys` is built against it, and no program in the packages links it). It fetches nFPM, and PipeWire's headers where the system's are too old, by digest.

```sh
installers/linux/build-packages.sh --dev --no-onnx          # for this computer's distribution and newer, for testing only
installers/linux/build-packages.sh --dry-run --no-onnx      # the programs members get, with a throwaway key; in an ubuntu:22.04 container for all distributions
installers/linux/build-packages.sh --dry-run --no-onnx --programs DIR # programs that are built already
installers/linux/check-packages.sh --no-onnx                # install, install again and remove them in containers (docker)
installers/linux/check-packages.sh --no-onnx --no-deps target/linux-packages archlinux:latest # one distribution, without its dependencies
installers/linux/test-uninstall.sh                          # what the package scripts and faro-uninstall decide (bubblewrap)
installers/linux/test-tester-kit.sh                         # what the tester's kit says of a computer with Faro (bubblewrap)
```

- **With the model,** give `--model DIR` in place of `--no-onnx`: the `data-model` artifact of a release run holds it ([The image model](#the-image-model)). A dry run of the release workflow builds the packages that way ([A dry run](#a-dry-run)).
- **`--no-onnx` leaves out the image model.** It is refused without `--dev` or `--dry-run`.
- **A `--dev` package is not safe to rely on,** as on a Mac: its service takes any program of a logged-in user for the agent.

## The macOS installer

`installers/macos/build-pkg.sh` builds the `.pkg` and `installers/macos/check-pkg.sh` checks one without installing it. CI builds and checks the development package on every pull request and keeps it for 14 days as the `faro-dev-pkg-universal-<sha>` artifact of the `macos-pkg` job.

```sh
rustup target add aarch64-apple-darwin x86_64-apple-darwin  # once
installers/macos/build-pkg.sh --dev                         # unsigned, for testing only
installers/macos/check-pkg.sh target/pkg/Faro-*-dev.pkg
installers/macos/test-uninstall.sh                          # the uninstaller's decisions on a fake /Library, and starting the service
```

- **The package is universal.** It runs on Apple Silicon and Intel Macs. `build-pkg.sh` builds `faro-service` and `faro-agent` once for `aarch64-apple-darwin` and once for `x86_64-apple-darwin`, then joins each pair with `lipo -create`. Apple's clang compiles the C code (the bundled SQLite, `ring`, `blake3`) for both, so no other toolchain is needed. `--arch arm64` or `--arch x86_64` builds one architecture only, which is faster; check such a package with `check-pkg.sh --arch arm64 …`.
- **Every slice targets macOS 13.** `build-pkg.sh` sets `MACOSX_DEPLOYMENT_TARGET` from the `os-version min` in `Distribution.xml.in`. `check-pkg.sh` fails if any Mach-O file in the payload lacks an architecture, if `hostArchitectures` is not `arm64,x86_64`, or if a slice's minimum macOS is not 13.0.
- **On Intel.** The `macos-pkg-intel` job runs on GitHub's Intel Mac runner (`macos-15-intel`) after `macos-pkg`. It checks the same universal package (so the x86_64 `faro-service` classifies with the packaged model, see below), expands it without installing it, and runs the x86_64 `faro-service` and `faro-agent` with `--version`. On an Apple Silicon Mac with Rosetta 2, `cargo test --target x86_64-apple-darwin` runs the x86_64 tests locally.
- **The image model and ONNX Runtime.** Every package's `faro-service` is built with `--features onnx`. `fetch-onnxruntime.sh` downloads ONNX Runtime 1.22.0's static library for each architecture (the builds `ort-sys` 2.0.0-rc.10 pins in its `dist.txt`; `build-pkg.sh` checks the pins are the same), checks its SHA-256, and `build-pkg.sh` links it with `ORT_LIB_LOCATION`, one cargo run per architecture, with pkg-config and dynamic linking turned off. So `faro-service` carries ONNX Runtime and there is no dylib to join. The static builds carry no licence files, so ONNX Runtime's MIT licence and `ThirdPartyNotices.txt` come from the same release's Python wheel on PyPI, also pinned by SHA-256. The model comes from `crates/faro-detect/models/opennsfw/build.sh` (see [The image model](#the-image-model)). The package installs it in `/Library/Faro/models/opennsfw` and the notices in `/Library/Faro/notices` (`opennsfw.txt`, `onnxruntime-LICENSE.txt`, `onnxruntime-ThirdPartyNotices.txt`, the domain list's `domains.txt`, and the Rust crates' `third-party.txt`, see [Third-party notices](#third-party-notices)). The domain list goes in `/Library/Faro/domains` (see [The domain category bundle](#the-domain-category-bundle)). Both scripts need network access on a first build, and the model needs `/usr/bin/python3`. Downloads are cached by digest (`~/Library/Caches/faro-models`, `~/Library/Caches/faro-onnxruntime`). `check-pkg.sh` fails if any of these files is missing, if a notice lacks its copyright line or licence text, if `faro-service` loads ONNX Runtime from a dylib, or if this Mac's slice of `faro-service` can't load the model or scores solid black, white or grey more than 0.05 from Yahoo's original.

- **A `--dev` package is not safe to rely on.** Its `faro-service` is built with the `dev` feature, so it accepts any program running as a logged-in user as the agent. Install it only on a test machine, or give it to a tester who has been told so ([Development builds for testers](#development-builds-for-testers)).
- **Every new `--dev` package drops the Screen Recording grant.** Its binaries are signed ad hoc, so each build is a new app to macOS, and the old grant no longer applies even where System Settings still shows Faro Agent switched on. After installing one, open System Settings → Privacy & Security → Screen & System Audio Recording, remove Faro Agent with −, and add it again (`/Library/Faro/Faro Agent.app`). Until then every capture fails with `permission denied: screen_recording`, the agent shows its "Faro can't see the screen" notice, and allies get "Screen Recording is off" (`permission_revoked`, with `never_granted` if the service never saw it granted on this enrollment).
- **A release package** needs `FARO_SIGN_IDENTITY` (Developer ID Application), `FARO_INSTALLER_IDENTITY` (Developer ID Installer) and `FARO_TEAM_ID`. The package's default `service.toml` sets `ipc.agent_requirement` from the team ID: `org.faro-project.agent`, signed with a Developer ID Application certificate of that team. The service also refuses an agent without the hardened runtime, or one that can be debugged or has an entitlement that lets other code in (`disable-library-validation`, `allow-dyld-environment-variables`, `get-task-allow`), since such an agent could run the user's own code and still pass. `check-pkg.sh` checks a release package's signatures the same way: the agent against the packaged requirement, both programs' hardened runtime, identifiers and team, and the Developer ID Installer signature. `FARO_NOTARY_PROFILE` (a `notarytool` keychain profile) also notarizes and staples it.
- **The layout is fixed:** programs in `/Library/Faro` (the agent inside `Faro Agent.app`, bundle id `org.faro-project.agent`), the daemon in `/Library/LaunchDaemons` and the **global** LaunchAgent in `/Library/LaunchAgents`, which launchd starts in every account's session. The paths live in `faro_platform_macos::pkg_layout`.
- **The launchd plists are checked in** under `installers/macos/payload`, and a test keeps them equal to the generator. After changing `pkg_daemon_job` or `pkg_agent_job`, run `FARO_BLESS=1 cargo test -p faro-platform-macos --test installer_plists`.
- **After installing,** the service waits for enrollment. Members enroll from the agent: opening a `faro://enroll` link (the web app's **Open in Faro**, or **Enroll this computer…** in the menu-bar icon) shows the instance and the accounts to confirm, and an administrator approves in macOS's own password dialog ([Enrolling from the agent](#enrolling-from-the-agent)). `sudo /Library/Faro/bin/faro-service enroll --link '…'` still works: it lists the computer's accounts, enrolls it, and leaves activation to the running service.
- **Uninstalling:** `sudo /Library/Faro/bin/faro-uninstall` stops the service, runs `faro-service goodbye` so allies get an urgent "Faro was uninstalled" (§3.7), then stops every session's agent and removes the programs, the launchd jobs, the state directory, the sockets in `/var/run/faro`, the logs, the `org.faro-project.enroll` right in the authorization database, the agent's Screen Recording and Accessibility grants (`tccutil reset`) and the package receipt. What stays: launchd's record that `org.faro-project.service` is enabled (`launchctl` can't remove one, and it does nothing without the job), and the `faro://` handler in each account's LaunchServices database until macOS notices the app is gone. Once confirmed it ignores Ctrl-C, a closed terminal and SIGTERM until it is done, since stopping half way would leave the service stopped without a goodbye, or Faro installed after one. If the instance can't be reached, `goodbye` writes nothing, so the uninstaller restarts the service and removes nothing. If the instance has already retired the computer (`403 device_removed` or `403 account_deleted`), allies were told then: `goodbye` writes nothing, exits 0, and the uninstall goes ahead. `--force` removes Faro anyway, and allies then see a missed check-in instead. A goodbye that is written but not delivered (exit status 3) never backs out: a service running again after its own goodbye would contradict it.
- **Logs.** The packaged service logs to `/Library/Logs/Faro/faro-service.log` (root:admin, 0640, in a 0750 directory, so an administrator reads it without `sudo`), and each account's agent to `~/Library/Logs/Faro/faro-agent.log` (0600). Each is rotated at 5 MiB to `.1`, `.2` and `.3`, so it never takes more than 20 MiB. The paths and the policy are in `faro_platform_macos::pkg_layout` (`SERVICE_LOG`, `agent_log`, `LOG_MAX_BYTES`, `LOG_KEEP`); anything that reads the logs takes them from there. To follow them: `tail -F /Library/Logs/Faro/faro-service.log` and `tail -F ~/Library/Logs/Faro/faro-agent.log`.
  - *Why the programs write the files, not launchd.* The plists have no `StandardOutPath` or `StandardErrorPath`: the agent's plist is one global LaunchAgent for every account and launchd doesn't expand `~` in it, and a file launchd opens for a job stays open in the job's process, so `newsyslog` couldn't rotate it under a running service (it would need a pid file and a signal handler to reopen). So each program opens its own log (`faro_platform::logfile::RotatingFile`) when it runs from the package with no terminal on stderr (started by launchd), and logs to stderr otherwise: in Terminal, in development builds and for every other `faro-service` command. If the file can't be opened it logs to stderr and says why. Panics, and the error a failing `faro-service run` exits with, go to the log too. What is lost: output before `main` (a `dyld` error), which launchd discards. `faro-uninstall` removes the logs; there is no `newsyslog` rule to remove.
  - *Level.* `info` by default. For the service, `RUST_LOG` wins, then `-v`/`-vv`, then `log_level` in `service.toml` (a `RUST_LOG`-style filter, such as `debug` or `faro_service=debug,info`), then `info`; a new level needs a restart (`sudo launchctl kickstart -k system/org.faro-project.service`). For the agent, `FARO_LOG`: `launchctl setenv FARO_LOG debug`, then `launchctl kickstart -k gui/$(id -u)/org.faro-project.agent` (the service sees that as a killed agent, like any other; the setting lasts until logout).
  - *What is in them.* At `info` and above, never URLs, window titles, notice bodies, email addresses or anything from a frame: those go to `debug` and `trace` only. `crates/faro-platform/tests/log_privacy.rs` scans every client crate's `info!`, `warn!` and `error!` calls and fails on an identifier that names such data, unless its `ALLOWED` list says why that one is safe (a service notice's title, which the service writes; the instance's address). At `debug` and `trace`, private values go only in fields named for what they are (`title = ?t`, `app = …`, never `x = ?t` or `"{t}"` in the message), so that `faro-service diagnose` can take them out of a problem report by name; the same test checks that, with the word list in `faro_platform::logfile::PRIVATE_LOG_WORDS` ([Problem reports](#problem-reports)). Keep `debug` for chasing a problem, and turn it off after.
- **One writer per chain:** `run` and `goodbye` both hold an exclusive lock on `service.lock` in the state directory (`StateDir::try_lock`), so a second `faro-service run`, or a `goodbye` while the service runs, is refused instead of forking the event chain.
- **Updates:** `FARO_UPDATE_ROOT` (a signed root document, for example from `cargo run -p faro-update --example faro-release -- sign-root …`) is installed as `/Library/Faro/update-root.json`. A release package requires it; a `--dev` one may have it. With it, the service checks its instance's mirror about every 6 hours (`[updates] check_secs`) and installs newer client packages through the one-shot launchd job `org.faro-project.update` (`faro_platform_macos::update_job`). It runs as its own job because the package's preinstall stops the service, which would kill an `installer` running as its child. Only the packaged service, run as root from `/Library/Faro/bin/faro-service`, installs anything. A development build checks and logs, nothing more. Before installing, the service checks the package's own signature (PROTOCOL.md §8.2, step 5): Faro's Developer ID Installer certificate and notarization, with the Team ID compiled in from `FARO_TEAM_ID` (`build-pkg.sh` passes it to `cargo`). A `--dev` package's service has the `dev` feature and no Team ID, so it skips that check and dev packages can update each other. A service built without either refuses every package. Then it reads the full semver version inside the package (`PackageInfo` and the Distribution, step 6), and refuses the package unless it is the version the metadata names and above the running one. Development builds do this too, so keep `pkgbuild --version` and the Distribution's `@VERSION@` the full version. To run both checks by hand: `FARO_TEAM_ID=<team> cargo run -p faro-service --example check_package -- <pkg>` (it prints the version). The job's output goes to `update-install.log` in the state directory, and `update-attempts.json` there records the pending install and failed packages. Models and blocklists come through the same check ([Models and blocklists on the update channel](#models-and-blocklists-on-the-update-channel)); their notices go to `/Library/Faro/notices/update-model.txt` and `update-blocklist.txt`.
- **The status menu** (issue #89) is in the agent's menu-bar icon, not a separate tray app: see [The status menu](#the-status-menu). There is no tray app beyond it.

## The Windows client

The Windows client is `faro-platform-windows`, which holds the capture, foreground-window, browser, session, tamper, service host (SCM), ACL, Authenticode and tray UI code. The binaries are `faro-service` and `faro-agent`, and they talk over named pipes in `faro-ipc`. It supports Windows 10 22H2 (build 19045) and Windows 11, x64 only.

- **Pipes.** Each account's agent uses `\\.\pipe\faro\agent.<SID>`. Enrolling from each account's agent uses `\\.\pipe\faro\enroll.<SID>` (a development service that isn't SYSTEM binds `\\.\pipe\faro\enroll`). Administrator approval uses `\\.\pipe\faro\enroll.S-1-5-32-544`, the Administrators group's SID.
- **Logs and state.** The service logs to `C:\ProgramData\Faro\logs\faro-service.log`, and each agent to `%LOCALAPPDATA%\Faro\Logs\faro-agent.log`. Both rotate at 5 MiB, with 3 old files kept. The state directory, `C:\ProgramData\Faro`, is readable by SYSTEM and Administrators only.
- **Commands.** `install-service` and `uninstall-service` are for development and need an elevated shell. `run-service` is the entry point the SCM starts; from a console it runs in the foreground.

```powershell
faro-service run                              # foreground
faro-service run-service                      # the SCM entry point; from a console, foreground
faro-service install-service                  # dev, elevated
faro-service uninstall-service                # dev, elevated
faro-service approve-enroll --request <hex>   # the UAC helper
faro-agent run
faro-agent open-url <link>
```

- **What may load into the agent.** The service starts the agent with extension points (window hooks, AppInit DLLs, legacy IMEs) disabled and image loads restricted, and the agent narrows its DLL search as it starts (`faro_platform_windows::harden`), so a global hook, an AppInit DLL or a legacy IME no longer loads into it. There is no signature policy (it would block graphics drivers; see the module docs), so nothing in the agent may call `CoCreateInstance` for a class the member could re-register, or `ShellExecute`: the UI Automation client comes straight from `System32\UIAutomationCore.dll`, links and folders open through `explorer.exe`, and the UAC prompt runs in `faro-agent request-approval`.
- **Probes.** `cargo run -p faro-platform-windows --example <name>` runs `win_capture_probe`, `win_browser_probe`, `win_hidden_window_probe`, `win_block_screen_probe` (draws the block screen over a rectangle, to check it by eye; `--passage TEXT --reference TEXT --source TEXT --art engravings`, or `--long-passage`, add the words and the picture a member can choose, BLOCKING.md §9.1, and the picture needs a rectangle of at least 872 by 458 at 100%), `win_sessions_probe` or `win_session_ui` (prefixed, so they don't share output names with the macOS crate's examples).
- **Capture cost.** Spike results on one 2400×1600 monitor: DXGI takes about 17 ms, and under 16 ms of CPU, per warm capture; the first capture takes about 400 ms. The D3D driver adds about 70–80 MiB of working set (GDI alone adds about 27 MiB), which is significant against the 150 MB budget in ARCHITECTURE.md §3.4.

## The Windows installer

`installers/windows/build-msi.ps1` builds a per-machine x64 MSI (WiX 5.0.2: `dotnet tool install --global wix --version 5.0.2`) and `installers/windows/check-msi.ps1` checks one. CI's `windows-msi` job builds the unsigned development MSI on every pull request, checks it, and keeps it for 14 days as `faro-dev-msi-<sha>`; in an elevated session `check-msi.ps1` also installs it, checks the service, its DACL, the `faro://` handler and the state directory's ACL, uninstalls it and checks nothing is left (the runner's account must be an administrator for that part; otherwise the static checks run and the install is skipped with a message). Everything about the package, including what it assumes of `faro-service` and `faro-agent`, is in [installers/windows/README.md](../installers/windows/README.md).

```powershell
installers\windows\build-msi.ps1 -Dev -NoOnnx           # unsigned, without the image classifier
installers\windows\build-msi.ps1 -Dev -ModelDir <dir>   # with it; <dir> is the macOS build's model output
installers\windows\check-msi.ps1 target\msi\Faro-*-dev-x64.msi
```

- **The image model** ships in release MSIs; the release job builds them with the macOS job's model (`-ModelDir`). CI has no model build, so its per-PR MSI is `-NoOnnx`, but the Windows `test` job lints and tests the classifier with `installers/windows/test-onnx.ps1`, which links Microsoft's `onnxruntime.dll` and copies it next to each test binary: Windows' own older copy in `System32` would otherwise load first and fail with "Failed to initialize ORT API". The installed service isn't affected, since the MSI puts the DLL in its own directory.

- **Signing** is behind `installers/windows/sign.ps1`, chosen by the Actions variable `FARO_WINDOWS_SIGNING`: `signpath` (SignPath Foundation) or `trusted-signing` (Azure Trusted Signing); the variables each needs are in the script's help. A release also needs `FARO_WINDOWS_SIGNER` (the signer requirement compiled into the service; see the README) and `release/update-root.json`. `check-msi.ps1` runs `faro-service check-signer <files>` (a hidden, Windows-only subcommand) on a release's two programs and the MSI: it prints each file's signer and exits 1 if any doesn't satisfy that requirement, or the build has none. With no provider, `release.yml`'s `windows-msi` job warns "UNSIGNED BUILD" and a real release has no Windows package; a dry run builds the unsigned `-Dev` MSI. No signing provider is chosen yet.
- **Updates.** The service installs the MSI with `msiexec`, started detached so it outlives the service the MSI stops. Before installing, `crates/faro-service/src/update/msi.rs` checks the Authenticode signer, Faro's UpgradeCode and the version inside the MSI. `release/build-layout.sh` lists the MSI as the target `client/windows/Faro-<version>-x64.msi` (`client:windows:x86_64:10.0.19045`).
- **Runner.** The `windows-msi` job runs on `windows-2025`, an elevated, throwaway VM, so it sets `FARO_CHECK_MSI_INSTALL=1` and the install half always runs. It does not run for pull requests from forks. On your own machine, leave `FARO_CHECK_MSI_INSTALL` unset unless it is a disposable test machine.

## Testing the whole flag path

To see a flag go all the way through (the service flags a frame, the encrypted event reaches the instance, the ally's feed shows it with a blurred thumbnail, the email arrives), the model has to rate a screen at least `medium`. OpenNSFW rates an ordinary swimwear photo about 0.06–0.15, and the default `explicit_medium` is 0.60. So a development build can lower the thresholds in `service.toml`:

```toml
[dev_thresholds]
explicit_high = 0.5     # default 0.85
explicit_medium = 0.05  # default 0.60
any_low = 0.03          # default 0.40
```

- **Development builds only.** Only a `faro-service` built with the `dev` feature (a `--dev` package, or `cargo run -p faro-service --features dev`) acts on it. At start it logs a `DEVELOPMENT THRESHOLDS` warning with the values, and `faro-service status` prints `Thresholds: LOWERED FOR TESTING (…)`. Flags themselves aren't marked: the event format has no field for it, so check `status` before trusting a flag on a test machine.
- **A release build ignores it.** It still parses the section, so a leftover one doesn't stop the service, but it lowers nothing, logs that it ignores it and says so in `status`. The decision is fixed at compile time (`thresholds::BUILD_ALLOWS_DEV_THRESHOLDS`), and the code that applies the values checks the `dev` feature again. `a_release_build_never_lowers_the_thresholds` tests this in every workspace run, `a_dev_build_lowers_the_thresholds` in CI's macOS job with `--features dev`, and `check-pkg.sh` runs the packaged service's `status` with the section: a release package must ignore it, a `--dev` one must apply it.
- **Lower only.** Each value must be above 0 and at most its default, and the result must keep `any_low <= explicit_medium <= explicit_high`, or a dev service refuses the file. Unset values keep their defaults. Other thresholds (`suggestive_medium`, the domain rules) aren't settable; OpenNSFW has no suggestive label.
- **Expect noise.** At these values ordinary screens flag too: Yahoo's model gives solid grey 0.20 and solid black 0.07. Leave the section in only for the test, then remove it and restart the service.

**A recipe,** on a test Mac (never one you monitor anyone on):

1. Run a test instance, for example `cargo run -p faro-server -- serve --dev` on the same Mac (the service accepts `http://` for localhost only). Without SMTP settings, `--dev` prints every email in its terminal.
2. Install a `--dev` package (CI's `faro-dev-pkg-universal-<sha>` artifact, or `installers/macos/build-pkg.sh --dev`).
3. In the web app: make your keys, invite a test ally (a second email address) with **I'll send the link myself**, open the link in another browser profile (which makes that account's keys too), accept, answer **Yes**, and approve the ally on **Allies**. (With **Email it for me** the invitation is printed with `--dev`, and you compare the safety code in both profiles.) Then enroll the Mac (**Computers**, **Add a device**, **Open in Faro**): with the page left open, it approves the Mac by itself.
4. Add the section above to `/Library/Application Support/Faro/service.toml` (root-owned, not group- or world-writable), restart the service with `sudo launchctl kickstart -k system/org.faro-project.service`, and check `sudo /Library/Faro/bin/faro-service status` shows `LOWERED FOR TESTING`.
5. Open an ordinary swimwear photo full screen (Preview, View → Enter Full Screen) and leave it up for a few capture intervals.
6. Check:
   - the service log (`/Library/Logs/Faro/faro-service.log`) has the `DEVELOPMENT THRESHOLDS` warning and then a `medium` flag, with no classification errors;
   - the member's **Activity** and the ally's **Supporting** feed show the flag, with an `image:explicit` reason and a blurred thumbnail that shows no detail;
   - the ally's alert email arrived (`medium` is `urgent` by default), with no image in it;
   - after removing the section and restarting, the same photo is no longer flagged.

## Third-party notices

Most licences of the software Faro is built from (MIT, Apache-2.0, BSD, ISC, Zlib…) ask for their copyright and licence text to travel with copies. The notices are generated from the lockfiles when a component is built, never checked in, one file per component:

| Component | File | Made by | Lists |
|---|---|---|---|
| macOS package | `/Library/Faro/notices/third-party.txt` | `release/notices/third-party.sh macos`, from `build-pkg.sh` | the crates in `faro-service` (with `onnx`) and `faro-agent`, for the two macOS targets |
| `faro-server` image | `/usr/share/faro/notices/third-party.txt` | `release/notices/third-party.sh server`, in the Dockerfile's `notices` stage | the crates in `faro-server`, for the two Linux targets |
| `faro-server` binaries | `faro-server-<version>-linux-<arch>-third-party.txt`, next to each binary in the GitHub Release | the same file, copied out of the image by `release.yml` | |
| iOS app | `third-party.txt` and `domains.txt` in the app bundle, shown on the Licences screen with the interface font's licence (`apps/ios/Faro/Fonts/FiraCode-OFL.txt`, checked in with the font) | `apps/ios/build-notices.sh`: `release/notices/third-party.sh ios`, and the domain list's notice | the crates in `faro-mobile`, for the two iOS targets |
| Web app | `/third-party-licenses.txt`, shown at `/licenses` (footer, `/privacy`); in the image also as `/usr/share/faro/notices/third-party-web.txt` | `npm run build` (`web/scripts/third-party.ts`) | the npm packages whose code is in the browser bundle |

- **Rust.** `third-party.sh` runs `cargo-about`, pinned in the script (`CARGO_ABOUT_VERSION`, 0.9.3), with `--locked` and the template `release/notices/about.hbs`. Its config is written on the fly: the accepted licences are `deny.toml`'s `[licenses] allow` list, so there is only one allowlist. Build and dev dependencies are left out. Each licence is printed once with the crates that use it. For a crate whose package lacks its licence file, `cargo-about` fetches the file from the crate's repository at the packaged commit, so a first run needs network access. Faro's own crates (`publish = false`, AGPL-3.0-or-later) are left out, and the header states Faro's licence.
- **npm.** A Vite plugin in the client build walks the bundle's chunks, maps each module under `node_modules` to its package and writes the package's name, version, `license` and licence files (`LICENSE*`, `LICENCE*`, `COPYING*`, `NOTICE*`). Build tools that don't end up in the bundle (Vite, TypeScript, Prettier) aren't listed. The `license` must be an SPDX expression satisfiable with `deny.toml`'s allowlist.
- **Failing.** A crate or package whose licence can't be read, has no licence text, or isn't on the allowlist fails the build: `third-party.sh` (`cargo about --fail`) and `npm run build`. CI runs both on every pull request (the `deny` and `web` jobs). To accept a new licence, add it to `deny.toml`; it applies to both.
- **Checks.** `check-pkg.sh` fails if the package's `third-party.txt` is missing or lacks either program's section; `FARO_REQUIRE_WEB=1` (release builds) fails if the bundle has no `third-party-licenses.txt` or `/licenses` page.
- **Other notices.** The model's, the domain list's (`domains.txt`), ONNX Runtime's and installed update artifacts' notices are separate files in the same directory (see [The macOS installer](#the-macos-installer)). Add a new component's notices as a file of its own next to these.

## Models and blocklists on the update channel

`crates/faro-service/src/update/artifacts.rs`, PROTOCOL.md §8.1 and §8.2. After each client update check, the service checks the same mirror, with the same trust state, for `model` and `blocklist` targets.

- **What is installed.** The newest target of each kind in the instance's channel that this client may install (`min_client`), if its version is above the packaged copy's, above the one installed before, and not below the highest ever installed. Models only if the build has ONNX Runtime (`--features onnx`, `model::default_runtime`).
- **Where.** `artifacts/model/<blake3>/` and `artifacts/blocklist/<blake3>/` in the state directory (`/Library/Application Support/Faro` on macOS, `C:\ProgramData\Faro` on Windows; root or SYSTEM and Administrators only), next to the packaged copy in `/Library/Faro` (Windows: `C:\Program Files\Faro`), which is never changed. `update-artifacts.json` there records what is in use, the highest version ever installed, and rejected bundles. Downloads go to `artifacts/downloads/` and are removed after the install.
- **Checks.** The same as for the packaged copy (`load_model`, `load_domains`), plus: the manifest's version is the target's, and a model has a label the default policy reads as explicit. A bundle that fails them is recorded and never downloaded again; nothing else changes.
- **The switch.** The update task puts the new classifier or domain list in `Swaps`; the core takes it on its next tick or capture and calls `Detector::set_classifier` / `set_domains`. `ServiceStatus::model` and `blocklist` say what is in use, and the status report's `detection` says where it came from ([The service status](#the-service-status)). No frame is written or kept: the model is built from its files.
- **At start.** The installed copy is used if it is newer than the packaged one and its manifest still has the recorded BLAKE3 and passes the checks. One that no longer matches is reported as an urgent `integrity_failure` (`image model update (changed)`, `domain list update (changed)`) and removed; the next check installs it again.
- **Notices.** Each installed artifact's attribution and licence texts go to `update-model.txt` and `update-blocklist.txt` next to the packaged notices (`/Library/Faro/notices` on macOS and `C:\Program Files\Faro\notices` on Windows for the packaged service; `notices/` in the state directory for any other build). They are removed when the artifact is no longer in use.
- **Publishing.** `release/build-layout.sh --data model=MANIFEST --data blocklist=MANIFEST` checks the file against its manifest (and that a domain list has no unapproved source), joins the two with `faro-release pack-data`, and lists the bundle under the manifest's version as `<kind>/any/<name>-<version>-<channel>.data`. `--data model:1.2.0=...` sets `min_client`. `release.yml` does this for the packaged model and the domain list in every release; a version already listed with the same bytes is simply listed again.

## The block list on a computer

The service's block list task (`crates/faro-service/src/runtime/blocking.rs`, BLOCKING.md §6, §7) publishes the device's inbox key, fetches the member's sealed list when a heartbeat names a newer version, and applies it through `faro_core::blocklist` and `faro_core::loosening` on the delay clock. It runs from the start, before activation too.

- **State.** `inbox.key` (the X25519 secret) and `inbox_key.json` (the signed `DeviceInboxKey`) sit next to `device.key`. `blocking.json` is one `faro_core::blocklist::BlockState`: the delay clock, the waiting unblocks and their unsent `settings_change` events, the choices in force, the member-signed list the checkpoint names and, when it came with one, the member's signed block screen (`screen`, BLOCKING.md §9.1), which is checked again at load and dropped if it doesn't verify for that list. It is written at once after every step, and at least every minute. A missing or unreadable `blocking.json` beside an inbox key is reported as an `integrity_failure`.
- **The clock.** One `DelayClock`, in this task only. Each observation reads the boot clock (`MacBootClock`, `WinBootClock`; `ServiceBuilder::boot_clock` in tests), the wall clock, and the instance's time when it follows an answer: a heartbeat's `server_time_ms`, or the `Date` header of the inbox key or list answer, with the boot clock read before the request was sent.
- **Events.** A step's events stay in `blocking.json` until the core has committed them (`Control::BlockEvents`): at least once, never lost. The request of an unblock is `urgent`, the rest `normal` (`blocking::event_urgency`).
- **What the rest of the service reads.** `Service::filter()` (and `ServiceHandle::filter()`) is a `watch::Receiver<EffectiveFilter>`: the `faro_dnsfilter::FilterConfig` in force (categories, sites, allowed sites and the instance's host) and the list version. It changes only after `blocking.json` is saved, and never to a loosening that still waits. `Service::block_words()` (and `ServiceHandle::block_words()`) is a `watch::Receiver<Option<BlockWords>>` beside it: the member's words and art set for the list in force, for the block screen only, never reported or logged. The status carries the rest (`ServiceStatus::blocking`, `StatusReport::blocking`, and the agent's `MemberStatus`).
- **Tests.** `faro_core::blocklist`'s unit tests (the checkpoint rules, restarts, crashes between steps), `runtime::blocking`'s against a fake instance, and `tests/blocking_e2e.rs` against the real one.

## The DNS filter on a computer

Layer 1 (BLOCKING.md §8) is `crates/faro-service/src/runtime/dns`: an OS-independent resolver and a keeper, over the platform's `faro_platform::dns::{SystemDns, DohFirewall}`. `ServiceBuilder` runs none of it unless given a `DnsSetup`; `faro-service run` passes `DnsSetup::platform()`, which is `None` unless the process is root on a Mac or `LocalSystem` on Windows (`faro_platform_windows::dns`: an NRPT rule for `.` by default, adapter DNS behind `Method::AdapterDns` for spike K3, WFP in a dynamic session). **So no test, and no development run as yourself, ever changes the computer's DNS, network services, `pf` or DNS cache.** Don't add one that does: the macOS self-hosted CI runner is a maintainer's computer. The Windows tests that write (an NRPT rule for a namespace nothing uses, WFP filters for a documentation address) run only when elevated, which GitHub's throwaway Windows runners are.

- **The resolver** (`resolver.rs`) listens on `127.0.0.1:53` and `[::1]:53`, UDP and TCP, from the start (before activation too), over `faro_dnsfilter::MessageSession`. Allowed names go to the system's own servers from before Faro (the keeper's upstreams) from sockets of its own. Its filter is rebuilt with `FilterOptions::EXACT` whenever the effective block list or the domain bundle in force (`Swaps::bundle`, shared with the detector and the block screen) changes. Blocked counts and bursts go to the core as `blocked_summary` events and `dns` burst flags, as on the iPhone (`Control::DnsEvents`, kept until committed). Every name the filter blocks when asked is passed to layer 2's bypass check (`Layer1Sink::blocked`, `runtime/screen.rs`). A port another program holds is `resolver_down`, retried every minute.
- **The keeper** (`keeper.rs`) changes nothing until a list is in force, the resolver listens and there is an upstream. Then it saves every network service's servers in `dns.json`, points them all at the resolver, adds the `pf` anchor and flushes the cache. It checks on every `SCDynamicStore` change and every minute: a change is re-applied once quietly and reported (`filter_off: dns_changed`) if it happens again within 10 minutes; encrypted DNS and another VPN are reported once the platform says so on two checks 5 s apart; a hosts-file line giving a blocked name a real address is `hosts_override`; more firewall drops are `doh_dropped`. One cause, one signal: nothing more is reported until the filter is seen on again. It tells layer 2 whether layer 1 is running (`Layer1Sink::running`), so a filter reported off isn't also reported as bypassed. The cache is flushed on every list change.
- **Restoring.** On a clean stop, when the resolver can't listen, and when there is no list any more, the keeper puts back each service that still points at the resolver and removes the anchor (with its own `pf` enable token). `faro-service restore-dns` does the same from `dns.json` for the uninstaller, which falls back to `networksetup -setdnsservers <service> Empty` for services still on `127.0.0.1` if that fails. A crash leaves the computer pointed at the resolver (no DNS) until launchd restarts the service: fail closed (spike K2's simple option; BLOCKING.md §18 O3 is open).
- **The Mac** (`faro_platform_macos::dns`, `::pf`): network services' `DNS` entity in `SCPreferences` (only `ServerAddresses` changes), DHCP's servers from `State:/Network/Service/<id>/DNS` and DHCP option 6, `State:/Network/Global/DNS`, `State:/Network/PrivateDNS` for encrypted DNS, `pfctl` for the anchor `com.apple/faro`, `dscacheutil` and `killall -HUP mDNSResponder`. Commands go through a `Runner` trait.
- **Tests.** `runtime::dns::tests` (the keeper against `faro_platform::dns::fake`), `tests/resolver.rs` (the resolver on a high port with a fake upstream, through `StandaloneResolver`), `faro_platform_macos::{dns, pf}` (parsing, what `pfctl` would be asked, `SCPreferences` against a separate file that is never applied) and `installers/macos/test-uninstall.sh`. `cargo test -p faro-platform-macos -- --ignored reads_this_macs_dns` reads this Mac's settings and dynamic store, read-only, to check the parsing.

## The service status

`sudo /Library/Faro/bin/faro-service status` shows the enrollment and the outbox (read from the state directory) and what the running service is doing. `--json` prints the same data (`faro_service::status_view::StatusView`). It needs no network access, and on macOS no `launchctl debug`.

- **Where it comes from.** The service keeps a `ServiceStatus` (`crates/faro-service/src/runtime/status.rs`) up to date and writes it as a `faro_ipc::status::StatusReport` to `status.json` in the state directory: about a second after a change, and at least every 30 s (`STATUS_REFRESH_SECS`). The file is 0600, like every state file. `status` reads it with `runtime::status::read_status_file`, and calls the service not running when the report is older than three refresh periods, its process is gone, or it says `stopped` (the last report an orderly stop writes).
- **The report** (`crates/faro-ipc/src/status.rs`, where every field is documented). It lives in `faro-ipc` so that the agent can show part of it without depending on the service: agents never get the report itself, only their session's `MemberStatus` ([The status menu](#the-status-menu)). It serializes with JSON and postcard, its fields are append-only, and readers accept missing and unknown fields.

| Section | What it says |
|---|---|
| top level | `schema`, the service's version and pid, when it started, when the report was made, the `phase`, `log_file`, the log it writes (`pkg_layout::SERVICE_LOG` for the packaged service, `null` when it logs to stderr), and the enrolled instance's `instance_name` and `instance_url` |
| `sessions` | each interactive session: account, at the screen, agent connected and its version, capture target, unmonitored (an `unmonitored_user_session` was raised) |
| `capture` | `state` (`active`, `idle`, `locked`, `asleep`, `paused`, `login_window`, `no_agent`, `not_started`, `stopped`), the target's account, the last attempt and success, failures in a row and the last failure's reason (`permission denied: screen_recording`), and with `paused`, when the member's pause ends (`paused_until_ms`) |
| `permissions` | Screen Recording and Accessibility, as the capture target's agent last reported them, and for which account. On Linux they are called "Screen sharing" and "Browser addresses (accessibility)", the second on or off for the session |
| `detection` | the image model and the domain list in use, each `packaged` or `update_channel`, or why there is none (`image model (missing)`, `no domain list installed`), and `thresholds`: `default`, `lowered` (with the values) or `ignored`, what the service did with `[dev_thresholds]` at start. `status` prints its `Thresholds:` line from the config file as it is now, and `--json` has that as the top-level `thresholds` |
| `updates` | whether updates are on (or why not), the channel the instance named, the last check's time and result |
| `health` | the last heartbeat state, counters since start, the newest event written and acknowledged, recipient and identity warnings, the last error, when the instance last answered a heartbeat (`last_contact_ms`), since when it can't be reached (`unreachable_since_ms`: a network error or a 5xx; any other answer clears it), and how far the computer's clock is off the instance's (`clock_skew_ms`, computer minus instance), set at each heartbeat only beyond `ClockGuard`'s 10 minutes ([A wrong clock](#a-wrong-clock)); `status` lists it under Warnings |
| `blocking` | website blocking (BLOCKING.md §6, §7): the block list version enforced and the latest the instance named, how many sites, categories and allowed sites are in force, the delay in hours, each unblock waiting (`requested_at_ms`, `remaining_ms` on the delay clock, how many changes), `clock_paused` (after a restart the delay waits until the computer reaches its instance), whether the inbox key is published, and why the last list was refused. Never a site |

- **No content.** A report never holds a URL, a window title, an app name or anything from a frame: only states, times, counters, account short names, versions and short diagnostics (at most 200 characters).
- **Times** are the service clock's wall milliseconds. `status` shows them relative to now (`4 min ago`).

## The status menu

The agent's menu-bar menu says what Faro is doing, for the person at the screen (issue #89). Under "This computer is monitored by Faro" it shows **Status: …**, and clicking that explains it and what to do. When something fixes the problem, an item below opens it. Then **Open Faro** (the instance's web app), **Reach out to my allies…** (see [Reaching out](#reaching-out-from-the-menu) below), **Show the monitoring notice…**, **Enroll this computer…** (only while the computer is not enrolled, see below), **Report a problem…** (how to make a report with `faro-service diagnose`, with a button that copies the command; see [Problem reports](#problem-reports)) and **About Faro…** (the agent's and the service's versions, the instance, and a button that opens the third-party notices in `/Library/Faro/notices`). Nothing on the menu stops monitoring, pauses it or hides anything; pausing stays in the existing flow that allies are told about.

On Windows the same menu is in the agent's tray icon; the tray UI is in `faro-platform-windows`.

```text
faro-service (root)                         agent (user session)
  ServiceStatus ─ feed_loop ─▶ IpcFrameSource
                               MemberStatus::for_session(report, session)
                               ServiceMsg::Status ───────────▶ Seen::Connected
  enroll socket (before the agent socket exists)
                               EnrollRequest::Status ◀─────── on every failed connect
                               EnrollResponse::Status ──────▶ Seen::NotConnected
                                                              status_menu::status_menu → AppKit
```

- **Connected.** The service hands its report to the IPC source (`runtime::status::feed_loop`, at most about once a second), and the source sends each agent `ServiceMsg::Status` after `Welcome` and whenever that agent's view changes. The view is `faro_ipc::MemberStatus::for_session` (`crates/faro-ipc/src/status.rs`): the phase, the instance's name and address, the capture state when it concerns this session (always for `not_started`, `paused`, `asleep` and `stopped`; the rest only while this session is the capture target), the pause's end, this account's Screen Recording and Accessibility while it is the target, its failed captures in a row, whether the instance can't be reached, an identity mismatch, a failed update check, how far the computer's clock is off when it is wrong (`clock_skew_ms`), and the computer's blocking: the list version, the sites blocked, each waiting unblock's remaining time and whether the delay clock is paused (counts and times only, never a site). Never another account's name, session or permissions, and nothing from the screen. A full agent queue skips a status instead of counting against the agent.
- **Not connected.** The service only binds the agent's socket once the computer is enrolled and approved. Until then, and whenever the connection drops, the agent asks the enroll socket's `Status` (which changes nothing) after each failed connect, so with the reconnect backoff (settling at every 30 s): "Not enrolled", "Waiting for approval in the web app" (with an item that opens the web app's Computers page), "Connecting to the Faro service…" (approved, but no connection yet), or "The Faro service isn't running". The service logs these `Status` requests at `debug` only.
- **Enroll this computer….** `StatusMenu::enroll` is true only for `Enrollment::NotEnrolled`, and both menus (macOS and the Windows tray) hide the item otherwise. Waiting for approval shows "Waiting for approval in the web app" and **Open the Computers Page…**; approved and not yet connected shows "Connecting to the Faro service…"; connected shows the status line ("Monitoring" and the rest); the service not answering shows "The Faro service isn't running"; before the agent knows anything it shows "Connecting to the Faro service…". The menu follows the enroll socket's answer, which the agent asks again after each failed connect (every 30 s at most), so after enrolling the item can stay for up to half a minute. `faro://enroll` links still work in every state. The words are tested in `faro_agent::status_menu` (`enrolling_is_offered_only_to_a_computer_that_is_not_enrolled`); the item itself is AppKit and Win32 and has no automated test.
- **Read only.** `Status` is service-to-agent only; there is no agent message that asks for it or changes anything, and the agent never acts on it beyond showing it (the one request the menu makes is a reach out, below). The words are pure functions in `faro_agent::status_menu`, tested there; the menu is `faro_platform_macos::ui` (`UiHandle::set_status`). `crates/faro-agent/tests/agent_loop.rs` (`the_status_menu_follows_the_service`) drives the loop against a fake service and enroll socket, and `source::ipc`'s `each_agent_gets_its_own_status_view` checks the per-session views on the real source.
- **What it shows, first match wins.** Stopping; the instance's identity changed ("Faro stopped sending to …"); Screen Recording off (with **Open Screen Recording Settings…**); 3 or more failed captures in a row ("Faro can't take screenshots"); "Can't reach *instance*"; "Paused until 15:30" (24-hour local time, with the day if it isn't today); "Starting…"; "This Mac's clock is wrong" (how far, which way, and where to switch on the automatic time; [A wrong clock](#a-wrong-clock)); otherwise "Monitoring", with a hint when Accessibility is off (and **Open Accessibility Settings…**) or the last update check failed.
- **By hand**, on a test Mac with a `--dev` package: before enrolling, the menu says "Not enrolled"; after enrolling, "Waiting for approval in the web app", and its item opens the Computers page; after approving, "Monitoring" within a few seconds. Turn Screen Recording off for Faro Agent and check "Screen Recording is off" and its item; take the Mac offline and check "Can't reach …" after the next heartbeat; check **Open Faro** and **About Faro…** (and its notices button). With two accounts logged in, the menu in the background account never names the other one.

### Reaching out from the menu

**Reach out to my allies…** tells the member's allies they're struggling, with one tap (GROUPS.md §8.3, PROTOCOL.md §11.5): menu item → confirm → `AgentMsg::ReachOut` → the service's IPC source → `POST /v1/devices/self/reach-out` on the device client → `ServiceMsg::ReachOutResult` → the answer dialog.

- **Words.** `faro_agent::reach_out`, pure and tested there, for both platforms: the item, the question ("Reach out to your allies?", with **Reach out** as the default button, **Choose who, or write a message…**, which opens `{instance}/?reach-out` and sends nothing, and **Cancel**), and what each outcome tells the person (`told`). The dialogs are `faro_platform_macos::ui` and `faro_platform_windows::ui` (`SessionUi::on_reach_out`, `UiHandle::show_reach_out_result`).
- **Enabled** only while the agent is connected to a running service (so the computer is enrolled and approved), and not while a reach out is on its way.
- **Never retried.** One confirmed tap is one `ReachOut` and one request to the instance: a retry after a lost answer would alert every ally twice. The service sends it on a task of its own (captures and pings never wait for it), one at a time per agent connection (another `ReachOut` before the answer is ignored), not at all while the instance's identity doesn't match the pin (`Unreachable`), and answers only the connection that asked. The agent tells the person exactly once per request: the service's answer; `Unreachable` if it isn't connected (nothing was sent); or "can't tell whether your allies were told" if the connection drops, or no answer comes within `AgentConfig::reach_out_wait` (2 minutes), after it asked.
- **Tests.** `faro_agent::reach_out` (the words), `crates/faro-agent/tests/agent_loop.rs` (once per tap, lost answers), `source::ipc`'s `a_reach_out_is_sent_once_and_answered_to_its_agent` and neighbours (the source), and `crates/faro-service/tests/agent_ipc.rs`'s `a_reach_out_from_the_menu_reaches_the_ally` (the real agent, service and instance). The dialogs are checked by hand with the `session_ui` (macOS) and `win_session_ui` (Windows) examples.

### A wrong clock

A device signs every request with a timestamp the instance refuses when it is more than 5 minutes off its own clock (`401 clock_skew`, PROTOCOL.md §6). The client allows for a wrong clock (`faro_client::client`): every answer's `Date` header sets the offset its later requests are stamped with (beyond a minute), and a device call refused for its timestamp is sent once more, corrected, when that very answer taught the offset, so a wrong clock costs one request and never the call. The instance refuses for the timestamp before it does anything, so sending again is safe even for the reach out that is otherwise never retried. A client made per call forgets the offset: the phone cores give all theirs one cell (`with_shared_clock_offset`).

The person is told once the clock is off by more than `ClockGuard`'s threshold (10 minutes, `faro_client::client::device_clock_skew`), the one at which the device's allies get a `clock_manipulation` alert: the computer's status menu and `faro-service status` from the service's `clock_skew_ms`, and the phone's status and enrollment screens from `AndroidStatus::clock_warning`. The words say how far and which way (`faro_ipc::status::clock_skew_words`: "about 20 minutes slow") and where to switch on the automatic time. A certificate the device's clock calls expired or not yet valid can't be corrected that way, since no answer gets through; its error says the date may be wrong. Tests: `crates/faro-client/tests/client_stub.rs` (`a_refused_timestamp_is_sent_again_*`), `crates/faro-android/tests/flow.rs` (`a_phone_whose_clock_is_wrong_is_approved_runs_and_is_told`, 20 minutes slow and fast against the real instance) and the words in `faro_agent::status_menu` and `faro_android::status`.

## Problem reports

`sudo /Library/Faro/bin/faro-service diagnose` makes a report a member can send when Faro isn't working (`crates/faro-service/src/diagnose`). The member guide's [Reporting a problem](MEMBER-GUIDE.md#reporting-a-problem) is the member's side of it.

- **What the member sees.** It collects everything first and writes nothing. It prints the path the zip will have and each file in it with its size and what it is, says what was taken out, and asks: `y` writes it, `s` prints every file in full and asks again, anything else (or end of input) writes nothing. Without a terminal on stdin it writes nothing unless `--yes` is given. `--print` prints everything and writes nothing.
- **Where it lands.** `~/Desktop/faro-report-YYYYMMDD-HHMMSSZ.zip` (the time is UTC) on the Desktop of the account that ran `sudo` (`SUDO_UID`), or, run as root without `sudo`, of the account at the screen (the owner of `/dev/console`). The file is new (never written over an existing one or through a link), 0600, and owned by that account. `--output DIR` writes it to `DIR` instead. A Desktop that is a link or belongs to someone else is refused, with a pointer to `--output`, and that is checked again when the file is written: the folder is opened without following a link, must still belong to root or the account, and the file is made inside that opened folder (`openat`), so swapping the Desktop for a link while the prompt waits gets nothing written. `--output` is resolved to its real path first. The zip is made with `/usr/bin/ditto -c -k` in a private temporary folder and copied out.
- **What is in it.** One folder, `faro-report-YYYYMMDD-HHMMSSZ/`, of plain-text files:

| File | What it holds |
|---|---|
| `README.txt` | what the report is, when it was made, what was taken out |
| `status.txt`, `status.json` | `faro-service status` and `status --json` ([The service status](#the-service-status)) |
| `permissions.txt` | Screen Recording and Accessibility (on Linux: screen sharing and browser addresses), as the capture target's agent last reported them |
| `system.txt` | the versions of this `faro-service`, the running service, each connected agent and `Faro Agent.app`; `sw_vers`; the hardware model, architecture, processor, memory, Rosetta and boot time (`sysctl`); `df -h / /Library` |
| `launchd.txt` | `launchctl print` of `system/org.faro-project.service`, `system/org.faro-project.update` and `gui/<uid>/org.faro-project.agent`, cut to the job's state (`state`, `pid`, `runs`, `last exit code`, …, `LAUNCHD_KEYS`; never its environment), and whether any Faro job is disabled (`launchctl print-disabled`) |
| `package.txt` | `pkgutil --pkg-info org.faro-project.pkg` (the receipt), `codesign -dv` of `faro-service` and `Faro Agent.app`, and the two launchd plists |
| `files.txt` | the entries of the state directory, the socket directory (`/var/run/faro`), both log directories, `/Library/Faro`, its `bin`, the model and the domain list, and the config file: type, mode, owner, size and name, never contents |
| `config.txt` | `service.toml` as the service reads it (with defaults filled in) |
| `logs/faro-service.log` | the last `--lines` lines (2000) of `pkg_layout::SERVICE_LOG`, reading back into `.1` … `.3` when the current file is shorter |
| `logs/faro-agent.log` | the same from that account's `~/Library/Logs/Faro/faro-agent.log`, and from no other account's |
| `logs/update-install.log` | the last 300 lines of the update job's output, if there is one |

- **What is never in it.** Nothing reads the device key, the enrollment or endorsement records, the outbox (events, reports, thumbnails), `settings.json` or any other state file except `status.json` and `update-install.log`. No frame, screenshot or thumbnail is involved. Other accounts' agent logs are left out.
- **The redaction step** (`diagnose::Redactor`, tested in `redact.rs` and against `tracing_subscriber`'s own output in `diagnose/tests.rs`). Every file passes through it when it is made (`ReportFile` has no other constructor), so what the member is shown is exactly what is written. It replaces:
  - URLs with `[url]`, except the instance's own, which keeps its path but loses its query (`?[redacted]`); a URL with a user name or password always goes;
  - email addresses with `[email]`;
  - host names other than the instance's with `[host]` (anything shaped like `name.tld`: the last label all letters; Faro's `org.faro-project.*` names, file names with the extensions Faro uses and version numbers stay), and IPv4 addresses other than loopback with `[ip]`;
  - this computer's own names with `[host]` and its accounts' short names with `[user]`, wherever they appear as a word: on a Mac the device name it was enrolled with, `scutil`'s ComputerName, LocalHostName and HostName, and every account the status and the agent logs name; on Windows the computer name, its domains and the account;
  - the value of any field whose name has a word from `PRIVATE_LOG_WORDS` or `EXTRA_PRIVATE_WORDS` (`title`, `app`, `url`, `body`, `name`, `token`, `account`, …) with `[redacted]`, as `name=value`, inside a printed value (`Foreground { title: Some("…") }`) and as a JSON key (`status.json`'s `"device_name": "…"`). Window titles can't be recognized by their shape, so this is how they go, and why `debug!` calls must name private fields for what they are (`log_privacy.rs` checks it);
  - other libraries' `debug` and `trace` lines (a target not starting with `faro`), with the lines that continue them, with `[another library's debug output, left out]`, keeping only the time, level and target.

  At the default `info` level the logs hold none of this to begin with; the redaction is what keeps a report safe when someone turned `debug` on. It is a filter, not a proof: a new kind of private value that matches none of these rules would get through, so keep private values out of `info` and in named fields at `debug`.
- **Reading as root for an account.** The agent log is in the member's home, which they control. It is opened with `O_NOFOLLOW` and read only if it is a regular file the account owns, so a link from `~/Library/Logs/Faro/faro-agent.log` to the device key reads nothing; the service's log must be owned by root. Folders are listed through a descriptor opened without following a link, so `~/Library/Logs/Faro` made a link to another folder is not listed. At most the last 8 MiB of each file is read.
- **From the menu.** **Report a problem…** in the agent's menu ([The status menu](#the-status-menu)) only explains how to run `diagnose` in Terminal and offers to copy the command; it sends the service nothing. Not there yet: having the service collect the report for the agent and reveal the file, which needs an IPC request (and then the service should hand the report to the agent rather than write into the member's home itself).
- On Windows, `diagnose` runs from an administrator terminal as `& "C:\Program Files\Faro\faro-service.exe" diagnose`, and the report is saved to the Desktop as `faro-report-….zip` (or to `--output <folder>`). It holds the same kind of content as on macOS, with private details removed: status, versions, the service state, sessions and agents, and recent service and agent logs. The tray menu's **Report a problem…** copies the command. The file list above is for macOS.

## Releasing

A release is built, signed and published by `.github/workflows/release.yml`, from a `vX.Y.Z` or `vX.Y.Z-pre` tag on `main`. `.github/workflows/update-timestamp.yml` keeps the published metadata fresh after that. The scripts both use are in `release/`, and the signing tool is `faro-release` (`crates/faro-update/examples/faro-release.rs`). The keys come from the key ceremony ([KEY-CEREMONY.md](KEY-CEREMONY.md)). Root keys never touch CI.

There are two stages. Until the ceremony and the signing setup are done ([What to set up before the first real release](#what-to-set-up-before-the-first-real-release)), there is no release: a dry run's development builds are the only builds, and they go to a few testers, by hand or as a published pre-release ([Development builds for testers](#development-builds-for-testers)). After that, a tag makes a signed release that updates by itself ([Cutting a release](#cutting-a-release)).

### Where a release goes

- **The update layout** (PROTOCOL.md §8.1) goes to `https://updates.faro-project.org/`, as plain files: `timestamp.json`, `targets.json`, `roots/<n>.json` and `targets/<name>`. Instances mirror it from there (`updates.upstream`). It is served by GitHub Pages from the public repository `faro-project/updates`. `release/publish-layout.sh` is the only code that knows this: to move the layout, change that script.
- **The GitHub Release** (`vX.Y.Z` in this repository) is for people: release notes, the `.pkg`, the `.msi` (when the release has a Windows signing provider), the `faro-server` binaries and `SHA256SUMS`.
- **The container image** `ghcr.io/faro-project/faro-server` gets the tags `X.Y.Z`, plus `X.Y` and `latest` for a release that isn't a pre-release. `container.yml` no longer runs on tags.

Every publish only adds files. Older releases stay listed in `targets.json` (so `stable-1` has something to select) and their artifacts stay served. A published artifact name never gets new bytes.

#### Why GitHub Pages on a separate public repository

A GitHub Release is a flat list of files, so it can't serve the layout's paths. The options:

| | Pages on this repository | Public `faro-project/updates` with Pages (chosen) | Object storage behind a CDN (Cloudflare R2) |
|---|---|---|---|
| Works now | Not while the repository was private (Pages there needs a paid plan) | Yes | Yes |
| New accounts | None | None | Cloudflare, and the domain's DNS moves to it |
| Largest file | 100 MB (Git) | 100 MB (Git) | 5 GB |
| Total size | 1 GB site | 1 GB site | 10 GB free, then paid per GB |
| Traffic | about 100 GB a month (soft limit) | about 100 GB a month (soft limit) | no traffic fees |
| Credential in CI | | a deploy key for that one repository | an API token for that one bucket |

The numbers that matter: the universal `.pkg` with ONNX Runtime and the OpenNSFW model (#45: about 6 MB int8, 23 MB fp32) should be well under 100 MB, and each release adds it plus two `faro-server` binaries. An instance downloads each client release once, whatever its number of members, so 100 instances take about 100 times one package per release. `publish-layout.sh` refuses a file over 100 MB and warns above 50 MB. The site will fill 1 GB after a few dozen releases: then old releases must be pruned (not automated yet), or the layout moves to R2.

Pages caches files for about 10 minutes. That is fine: the timestamp is re-signed every 8 hours and lasts 24.

### What to set up before the first real release

1. **The keys** (KEY-CEREMONY.md). Commit root 1 as `release/update-root.json`, and also as `release/roots/1.json` (never published; it lets a release carry `targets.json` forward after the targets or timestamp key is replaced). Add the Actions secrets `FARO_TARGETS_KEY` and `FARO_TIMESTAMP_KEY`.
2. **The publishing location.**
   - Create the public repository `faro-project/updates`, empty. In its Settings → Pages, serve the `main` branch, root folder. Set the custom domain `updates.faro-project.org` and tick "Enforce HTTPS" once the certificate is ready. The first publish writes `CNAME` and `.nojekyll`.
   - DNS: a `CNAME` record `updates.faro-project.org` → `faro-project.github.io`. Verify `faro-project.org` for the org (org Settings → Pages), so nobody else can claim the name.
   - A deploy key: `ssh-keygen -t ed25519 -N '' -C faro-release -f updates-deploy`. Add `updates-deploy.pub` to `faro-project/updates` as a deploy key **with write access**, and `updates-deploy` as the Actions secret `FARO_UPDATES_DEPLOY_KEY` of this repository. Delete both files.
3. **Apple signing.** **Not working yet on GitHub's runners:** `macos-pkg` expects the certificates and the notary profile to already be in the runner's keychain, which was true of the old self-hosted Mac but not of a fresh `macos-15` VM. Before a real release, the job needs a step that imports them from secrets into a temporary keychain (and `notarytool store-credentials` from an App Store Connect API key). What it needs:
   - The Developer ID Application and Developer ID Installer certificates in a keychain, and a notary profile: `xcrun notarytool store-credentials faro-notary --apple-id … --team-id … --password <app-specific password>`.
   - The Actions variables (not secrets: they are names) `FARO_SIGN_IDENTITY` (`Developer ID Application: … (TEAMID)`), `FARO_INSTALLER_IDENTITY` (`Developer ID Installer: … (TEAMID)`), `FARO_TEAM_ID` and `FARO_NOTARY_PROFILE` (`faro-notary`).
4. **Runners.** Every job runs on GitHub's runners ([CI runners](#ci-runners)), and the jobs that read a signing key on `ubuntu-24.04` (KEY-CEREMONY.md §4.2). The signing jobs build `faro-release` with the runner's `rustup` and a fresh `CARGO_HOME` (`release/build-faro-release.sh`) and delete the key files.
5. **Tags.** Add a tag ruleset so only you can create `v*` tags: a tag push is what starts a release.
6. **Later, when the plan allows environments:** move the secrets into environments and set `FARO_RELEASE_ENVIRONMENT` (for example `release`, limited to `v*` tags and `main`, with your approval) and `FARO_TIMESTAMP_ENVIRONMENT` (for example `timestamp`, limited to `main`). The jobs that read each key then run in its environment. `main` must be allowed for the targets key, because the scheduled job renews `targets.json` from it (about once every three weeks).

7. **The Linux package key** ([LINUX.md §12.2](LINUX.md#122-the-second-layer-a-project-package-key)). It isn't in the key ceremony's steps yet, and `release.yml` has no way to use it. Until both are done, a real release has no Linux packages, and `prepare` warns of it.

| Secret | What it is | Read by |
|---|---|---|
| `FARO_TARGETS_KEY` | the targets key file (`faro-release keygen`) | `layout` in `release.yml`; `renew-targets` in `update-timestamp.yml` |
| `FARO_TIMESTAMP_KEY` | the timestamp key file | the same, and `timestamp` in `update-timestamp.yml` |
| `FARO_UPDATES_DEPLOY_KEY` | SSH key with write access to `faro-project/updates` | every job that publishes the layout |

| Variable | Default |
|---|---|
| `FARO_SIGN_IDENTITY`, `FARO_INSTALLER_IDENTITY`, `FARO_TEAM_ID`, `FARO_NOTARY_PROFILE` | none: a real release fails without them |
| `FARO_WINDOWS_SIGNING`, `FARO_WINDOWS_SIGNER` | none: a real release builds no Windows package without them ([The Windows installer](#the-windows-installer)) |
| `FARO_SIGNING_RUNNER` | `"ubuntu-24.04"` |
| `FARO_LINUX_X64_RUNNER` | `"ubuntu-24.04"` ([CI runners](#ci-runners)) |
| `FARO_UPDATES_URL` | `https://updates.faro-project.org/` |
| `FARO_RELEASE_ENVIRONMENT`, `FARO_TIMESTAMP_ENVIRONMENT` | none |

A dry run needs none of this, and neither does a development build for a tester ([Development builds for testers](#development-builds-for-testers)).

### A dry run

```sh
gh workflow run release.yml --ref main -f dry_run=true
```

It builds everything from `main`, but:

- the package is the unsigned development package (`--dev`, with a warning in the run): only for a test machine, or for a tester who has been told what it is ([Development builds for testers](#development-builds-for-testers));
- it signs with throwaway keys made in the job, never the real ones, and as if nothing were published yet;
- it also builds development builds that a real release doesn't have yet, for the draft only and never for the update channel: Faro's `.deb`, `.rpm` and Arch package (below), a debug APK of the Android app (signed with a throwaway debug key made on the runner), unsigned builds of Faro Ally, a `.dmg` for Apple Silicon Macs and an installer for 64-bit Windows, and a release APK of Faro Ally for arm64 and x86_64, signed with a throwaway key made in the job (the `linux-packages`, `android-apk`, `ally`, `ally-android` and `ally-linux` jobs). If one of them fails, the run fails and the draft is made without it. The `ally-linux` job builds Faro Ally's `.deb` and `.rpm` in the same way. An iPhone app can't be a download;
- **Faro's Linux packages** come from `linux-packages`: `build-packages.sh --dry-run` in an `ubuntu:22.04` container, with the image model of the macOS job and a package key made for the run ([The Linux packages](#the-linux-packages)). They are the programs members would get, so `--dry-run` and not `--dev`. The job names them `Faro-<version>-dev-…`. `linux-packages-check` then installs and removes them in a container of each distribution. If that fails, the run fails and the draft still has them, with notes that tell people not to install them: read the job before you hand one on, and don't publish that draft. `publish` puts an error on the run's page when they are missing or didn't pass. The dry run's layout doesn't list them ([LINUX.md §19](LINUX.md#19-phases-and-tasks), T20). Both jobs were written on 2026-12-29 where no workflow could be run: if the first run stops at linking ONNX Runtime, see [LINUX.md §14](LINUX.md#14-detection-and-onnx-runtime);
- it publishes no layout and no image. It makes a **draft** GitHub pre-release named `dry-run-<version>-<run>` with the artifacts and `SHA256SUMS`, and with notes written for testers (`release/dev-notes.sh`). It deletes the previous dry-run draft, but not one you published. Nothing publishes the draft by itself: whether to is your choice ([Development builds for testers](#development-builds-for-testers)). The builds' copies among the run's artifacts (which anyone signed in can download from a public repository) are deleted once the draft has them, unless a job failed. The verified layout and its throwaway root, `dry-run-root.json`, stay for a day as the `update-layout` artifact.

**If a job of a dry run fails,** the builds stay as artifacts for a day, also when there is a draft without the failed one. **Re-run failed jobs** within that day makes a complete draft in its place. After a run in which everything passed, or after that day, the builds are gone and only a new dry run can make a draft: a re-run of one job fails, in `publish` ("A build is gone") at the latest, and leaves the last draft as it was. Nor should you re-run a run whose draft you have published: start a new one. This was written on 2026-12-29 and no re-run has tried it yet.

To try changes to `release.yml` or `release/` before merging them, run a dry run of their branch: `gh workflow run release.yml --ref <branch> -f dry_run=true`. Only a real release must come from a tag on `main`.

### Development builds for testers

Before the first signed release, a dry run's builds may go to a few people who agreed to test Faro and have been told what they are getting. The key ceremony doesn't have to come first. A development build ships no root of trust and checks for no updates (its log says "no update root of trust; updates are off"), so nothing a tester installs now trusts any key.

**Who.** People who chose to test, on an instance the maintainer runs, and few enough to tell each one in person. Hold the ceremony and cut a signed release before a second instance, and before anyone you can't tell yourself. Faro's own rule holds as always: only someone who chose it for themselves, on their own computer or phone. Publishing the builds doesn't widen this. A build does nothing until it is enrolled in an instance, and an instance takes only the people its operator invited.

**What to tell each tester, before they install.** The draft's notes and [BETA.md](BETA.md#if-you-were-given-a-test-build) say the same:

- **Its monitoring can be got around.** A development build's service accepts any program running in a logged-in account as the agent, so a program can stand in for Faro Agent and report a locked or sleeping screen. (The Linux packages of a dry run do check their agent, but have never run on a desktop that a person uses.) The tester and their allies are trying Faro out. They shouldn't rely on its reports as they would on a release's.
- **It doesn't update itself.** Every new build is a file you send and they install by hand.
- **On a Mac, every new build asks for Screen Recording again,** and allies get "Screen Recording is off" until it is allowed ([The macOS installer](#the-macos-installer)). macOS may also refuse to open the package because it is unsigned: an administrator allows it in System Settings → Privacy & Security.
- **On Android, a new build can't be installed over the last one.** Each dry run signs the APK with a debug key made on that runner, so Android refuses the next one as an update. The tester uninstalls Faro, installs the new APK and enrolls the phone again.
- **On Linux, they would be the first.** Nobody has used Faro there on a desktop of their own, and blocking, the icon and the notice at sign-in are missing. [BETA.md](BETA.md#a-linux-test-build) says what else to tell them, and that the tester's kit comes first.
- **It is replaced by the first signed release, not updated to it** (below).

There is no development build for an iPhone: an iPhone app can't be handed over as a file.

**Handing one over.**

1. Run a dry run of `main` ([above](#a-dry-run)) and open the draft release. Only people who can write to the repository see a draft. Give testers a build of `main` from a dry run, not a CI artifact of a branch.
2. Then either:
   - **send the file.** Download it and `SHA256SUMS`, and send the tester the file itself with its checksum; or
   - **publish the draft,** so testers download from the project's releases page. The draft is made for it: a pre-release (GitHub never shows it as the latest release), under a `dry-run-…` tag that can't start a release, with notes that say what a development build is. Read the notes, then **Publish release**, or `gh release edit <tag> --draft=false`. Anyone can then download the builds, so check that the notes still say all a stranger needs.
3. When you publish a newer one, delete the older published one (`gh release delete <tag> --cleanup-tag`). A dry run only deletes drafts.
4. When the first signed release exists, delete every published development build.

**Moving a tester to the first signed release.** Nobody has done this yet, because no signed release exists. From the code, a development build has to be removed first, not installed over:

- **Mac:** `sudo /Library/Faro/bin/faro-uninstall`, then install the signed package and enroll the computer again. Installed over a development build, the signed package keeps that build's `service.toml`, which has no `ipc.agent_requirement` (`postinstall` writes the file only when there is none), and a signed service without one refuses every agent (`peer_policy` in `crates/faro-service/src/source/ipc.rs`).
- **Windows:** uninstall in **Settings → Apps**, then install the signed MSI and enroll again.
- **Linux:** `sudo /usr/lib/faro/faro-uninstall`, then install the released package and enroll again. The test build has no update root and another package key, so it takes no update by itself.
- **Android:** uninstall, install the signed APK and enroll again. Its key is another one, so Android won't install it over a debug build.

**Don't make a root to get to a release sooner.** The first root a package ships is what its installs trust from then on. Root 1 comes from the ceremony, on the air-gapped computer, and from nowhere else.

### Cutting a release

1. Run `release/set-version.sh <version>` (see [Dependency notes](#dependency-notes)), write the `CHANGELOG.md` entry and the `docs/STATUS.md` paragraph it reminds you of, read `git diff`, and merge it to `main`.
2. Run a dry run of `main` and look at the draft.
3. Tag the commit on `main` and push the tag:

   ```sh
   git tag -s v0.9.0-beta.1 -m "Faro 0.9.0-beta.1" <commit>
   git push origin v0.9.0-beta.1
   ```

The workflow then:

1. **prepare:** checks that the tag is `v` plus the workspace version, that the commit is on `main`, and that `release/update-root.json` can ship (`release/check-root.sh`: at least 2 of its root keys needed, online keys apart from root keys, and at least 60 days before it expires). A pre-release (`0.1.0-beta.1`) goes to the `beta` channel only. A release (`0.1.0`) goes to `stable` and `beta`.
2. **macos-pkg:** builds the universal `.pkg` with `FARO_UPDATE_ROOT=release/update-root.json`, signs and notarizes it, and checks it (`check-pkg.sh`, `pkgutil --check-signature`, `stapler validate`, `spctl`). It fails if an identity is missing: an unsigned package is never published. It also keeps the image model the package ships (`data-model`), for the update channel, and the SHA-256 of the domain list manifest it ships.
3. **blocklist:** fetches the approved, pinned sources and compiles the domain list (`data-blocklist`). `layout` fails unless its manifest is the one in the package.
4. **server:** builds the container image natively on each architecture, pushes it by digest only, and takes the `faro-server` binary out of it. Both architectures are required.
5. **layout:** fetches what is published, builds `targets.json` from it plus this release's artifacts (`release/build-layout.sh`; the model and the domain list as data bundles under their own versions), signs it and a timestamp, and checks the whole set with `faro-release verify` the way an up-to-date client would see it. Nothing is published before this passes.
6. **publish-layout:** checks the layout again against what is published at that moment, publishes it (`release/publish-layout.sh push`), then waits until `https://updates.faro-project.org/` serves it and verifies what is served (`release/check-served.sh`).
7. **publish:** tags the image, then creates the GitHub Release. The model and the domain list are not among its downloads: they are only on the update channel.

If a job fails, use **Re-run failed jobs**, which keeps the artifacts already built (for a dry run, see [above](#a-dry-run)). A full re-run after the layout was published fails on purpose: the new build has different bytes, and a published name never changes. Then cut the next version instead.

**Channels.** An instance chooses its channel (`stable` by default). Until there is a `0.1.0`, only `beta` has anything, so pilot instances must choose `beta` to get `0.1.0-beta.1`.

### Re-signing (update-timestamp.yml)

- **Every 8 hours** it re-signs `timestamp.json`, which expires 24 hours after it is signed. It reads only `FARO_TIMESTAMP_KEY`.
- **When `targets.json` has under 21 days left** (it lasts 42), or when `release/update-root.json` names a targets key that didn't sign it, the `renew-targets` job re-signs `targets.json` with the same entries instead, and a timestamp for it.
- Either run also publishes any root added to `release/roots/`.

Before the first release it finds nothing published and stops. Run it by hand with `gh workflow run update-timestamp.yml`.

#### What was published, recorded here

The signing jobs read what is published from `faro-project/updates`, so on its own, someone who can write only there (its deploy key or its collaborators) could put back an older, validly signed `targets.json` and `timestamp.json`, and the next run would sign a fresh timestamp for it, or re-sign it as new. Or they could delete both, and the next release would start again from `targets.json` version 1, which every client refuses.

So the last `targets.json` published is also recorded in this repository: its version and SHA-256 in `floor.json` on the `release-floor` branch (`release/floor.sh`). After every publish, a `record-floor` job (the only one whose token can write here, and it holds no key) records it, and never lowers it. `layout` in `release.yml` and both signing jobs in `update-timestamp.yml` refuse to build on a published `targets.json` below the record, or of the same version with other bytes (`check_floor` in `release/lib.sh`), and once a release is recorded, finding nothing published is an error. Only this repository's writers can change the branch. Delete it only when starting a new root of trust (KEY-CEREMONY.md §6.6): `release/floor.sh reset`.

#### If the timestamp job fails

It opens an issue, "Update metadata re-signing failed" (or comments on the open one), and GitHub emails you about the failed run. A timestamp is good for 24 hours from the last good run, so there are usually two more tries before it expires.

1. Open the run linked in the issue and find the failed step.
   - **The job didn't start:** GitHub's runners are down or blocked (see [githubstatus.com](https://www.githubstatus.com)). Run it again when they are back, or set `FARO_SIGNING_RUNNER`.
   - **No timestamp key / no deploy key:** a secret is missing or was replaced. Set it again (KEY-CEREMONY.md §4.3).
   - **verify failed:** read its error. A timestamp version that went backwards means a runner clock is wrong. A threshold error right after a root rotation means the secret still holds the old key.
   - **check-served timed out:** the files were pushed, but the site doesn't serve them. Look at the Pages build in `faro-project/updates` and at the DNS record.
   - **"was rolled back", "was wiped or replaced", or "is not the … that was published":** `faro-project/updates` was changed by something other than the release jobs ([What was published, recorded here](#what-was-published-recorded-here)). Treat its deploy key and collaborators as compromised: replace the deploy key (`FARO_UPDATES_DEPLOY_KEY`) and check who has access. Then put back the newest published metadata: `git show origin/release-floor:floor.json` in this repository gives its version and SHA-256; in a clone of `faro-project/updates`, find the commit whose `targets.json` has that SHA-256 (`git log -p -- targets.json`, `shasum -a 256`), restore its `timestamp.json`, `targets.json` and `roots/` in a new commit (`git checkout <commit> -- timestamp.json targets.json roots`), and push it. The next run re-signs the timestamp.
2. Fix it, run `gh workflow run update-timestamp.yml`, and close the issue once a run passes.

If the timestamp does expire, nothing breaks for good: instances and computers keep running, they just take no update until the next good run.

### Instances

An instance uses the published layout with (SELF-HOSTING.md, "Updates for members' computers"):

```sh
FARO_UPDATES_ROOT=/usr/share/faro/update-root.json   # in the official image
FARO_UPDATES_UPSTREAM=https://updates.faro-project.org/
```

The image copies `release/update-root.json` to `/usr/share/faro/update-root.json` once it exists. An instance without the image downloads that file and points `FARO_UPDATES_ROOT` at it.

### Testing the scripts

`release/test-release.sh` runs the scripts end to end with throwaway keys, fake artifacts and a local Git repository standing in for `faro-project/updates`: a first release, re-signing, renewal, a root rotation that replaces the online keys, a second release, the refusals, the record of what was published (a rolled-back, changed or wiped publishing location is refused) with a second local repository standing in for this one, and a new root of trust (KEY-CEREMONY.md §6.6). CI runs it in the `release-scripts` job. Locally:

```sh
cargo build --release --locked -p faro-update --example faro-release
release/test-release.sh
```

## The service

`crates/faro-service` is the privileged service (ARCHITECTURE.md §3.1). The binary is a thin command line over a library, so tests drive everything in-process. `crates/faro-service/src/lib.rs` has the module table; the runtime in `runtime/` is the part that runs.

- **`runtime/core.rs`** is the core actor: one task that owns the scheduler, the detector, the clock guard and the report journal, and writes events through `faro-core`'s `EventWriter` to the outbox, sealed to the current recipient manifest only. Everything else sends it messages.
- **`runtime/net.rs`** does everything that talks to the instance once the device is active: uploading the outbox, heartbeats, and refreshing the recipient manifest. All three work offline.
- **`source/`** is where frames and session context come from: the agent over IPC (`ipc.rs`, Unix sockets or named pipes, with the code-signature checks in `codesign.rs`), the OS's session list (`sessions.rs`), Windows agent launching (`win_agents.rs`), or an in-process platform (`in_process.rs`, which Android and the tests use).
- **`runtime/supervisor.rs` and `spawn.rs`** watch for sessions without an agent and relaunch what the OS doesn't; `journal.rs` keeps the current report period replayable across a crash.
- **Website blocking**: `runtime/blocking.rs` (the block list, the unblock delay and what is in force), `dns/` (the resolver and keeping the system's DNS pointed at it), `screen.rs` (layer 2, the block screen) and `bypass.rs` (the layers watching each other). See [The block list on a computer](#the-block-list-on-a-computer) and [The DNS filter on a computer](#the-dns-filter-on-a-computer).
- **`update/`** is the client self-update (verify, download, install; `artifacts.rs` for models and blocklists, [below](#models-and-blocklists-on-the-update-channel)), and `runtime/updates.rs` is its timer.
- **`enroll.rs`, `enroll_server.rs`, `enroll_approval.rs`** are enrolling; `runtime/goodbye.rs` is uninstalling and leaving; `diagnose/` makes the problem report; `status_view.rs` and `runtime/status.rs` are the status the menu and `faro-service status` show.
- **Android** reuses this runtime in the app's process, with the desktop-only parts compiled out (see [The Android core](#the-android-core)); **iOS** shares `faro-client` and `faro-core` but not this runtime ([The iOS core](#the-ios-core)).

## Enrolling from the agent

Enrolling changes a root service, so the agent can only ask: an administrator approves every enrollment (issue #62).

```text
agent (user session)                       faro-service (root)
  faro://enroll link or menu item
  a link: its host shown, person continues
  Preview(link) ──── enroll.<uid>.sock ──▶ parse (link.rs), GET /.well-known/faro
  ◀── name, address, identity key, accounts
  person confirms
  empty AuthorizationRef, external form
  Enroll(link, confirmed identity, auth) ─▶ discover again, same identity?
                                          check the org.faro-project.enroll rule
                                          AuthorizationCopyRights ─▶ macOS admin dialog
                                          enroll::enroll (the CLI's code)
  ◀── device fingerprint, member key checked?, link proof sent?
                                          wait_for_enrollment sees enrollment.json
```

- **The enroll socket** (`faro_service::enroll_server`) is up before the service waits for enrollment and for as long as it runs. A root service binds `enroll.<uid>.sock` next to the agent sockets for each account with a GUI session (owner that account, mode 0600); a non-root development service binds `enroll.sock`. Peers are checked like agents (`source::ipc::peer_policy`): the socket's uid, and the code signature when `ipc.agent_requirement` is set. One request per connection, one enrollment at a time. The messages are `faro_ipc::enroll`, separate from the agent's session protocol.
- **Approval** is Authorization Services (`faro_platform_macos::authorization`), as in Apple's EvenBetterAuthorizationSample: the agent sends the external form of an empty authorization, and the service asks for the right `org.faro-project.enroll` with `ExtendRights | InteractionAllowed` and a prompt it writes itself, naming the instance it discovered. Faro's rule is `class user, group admin, shared false, timeout 0, allow-root false, authenticate-user true, session-owner false`, so an administrator types their name and password every time. Before every prompt the service reads the rule and accepts only exactly that (`definition_ok`); a root service rewrites it otherwise and reads it back, a non-root service refuses. It also refuses if a more specific `config.*` right for it exists, or if the agent's authorization already carries the right.
- **Testing.** The approver is a trait (`enroll_server::Approver`) so `tests/enroll_gui.rs` can fake the administrator; the binary always uses `SystemApprover`, and nothing (no flag, no setting, not the `dev` feature) swaps it. The `dev` feature only changes who may connect. `authorization.rs` has the no-dialog checks of the real mechanism; the test that writes the rule is `#[ignore]`d (run it as root on a test Mac only). AppKit can't be driven from `cargo test`, so the screens are tested as text (`faro_agent::enroll`) and the flow against a fake service (`crates/faro-agent/tests/enroll_flow.rs`).
- **The link's secret.** The link's `s` (PROTOCOL.md §5.3) travels inside the link, from the browser to the agent to the service, and is used once, in `faro_client::enroll::register`, to prove the new device key to the member's browser. Nothing stores or logs it (`LinkSecret` prints as `LinkSecret(..)`, `EnrollTarget` prints no link); `enrollment.json` keeps only `link_proof_sent`, which chooses the words of the result screen, the menu and the CLI. An enrollment by address and code, or by a link without a well-formed `s`, sends no proof (the web app's terminal commands leave `s` out, because a command line is visible to others on the computer and stays in the shell's history), and the member compares the fingerprint.
- **By hand,** on a test Mac with a `--dev` package installed: create a code on the web app's **Computers** page, click **Open in Faro**, and check the confirm window, the macOS password dialog (its text names the instance), and the result, which asks for no comparison: with the page still open the computer is approved by itself. Then try **Enroll this computer…** from the menu (paste the link, or the address and the code), Cancel at each step, a wrong password, and an already enrolled computer; after the address and the code, the result asks to compare the fingerprint. `security authorizationdb read org.faro-project.enroll` shows the rule the service wrote.
- **A link is shown before it is looked up.** Any web page can open a `faro://enroll` link, and `Preview` makes the root service fetch the instance's `/.well-known/faro` (no redirects, the body capped). So the agent first shows the host the link names (`faro_agent::enroll::link_screen`), and sends nothing until the person continues. Private addresses are not refused: a self-hosted instance may be on the local network.
- **The administrator prompt** puts the discovered host first, on a line of its own, then the instance's name cleaned like an ally's name (no controls, bidi or other invisible characters, at most 64 characters) and without quotes, so a name can't pose as another host.
- **Not covered:** if the agent isn't running when a link is opened, LaunchServices starts a second copy with no arguments, which exits. The member then uses the menu item, or logs out and in. A fake password dialog drawn by another app is outside what Faro can prevent.

**On Windows** the approval is the UAC prompt instead of the macOS dialog. The UAC helper is `faro-service approve-enroll --request <hex>`, and the service checks the approval itself. Cancelling the prompt cancels enrolling. See [The Windows client](#the-windows-client).

## The iOS core

`crates/faro-mobile` is the Rust half of the iOS client (IOS.md §13): Faro's event log, hash chain, outbox, signing, enrollment, heartbeats and domain bundles, behind a Swift interface generated by UniFFI. It reuses the desktop's code rather than copying it: the chain and outbox are `faro-core`'s, and everything that talks to the instance is `faro-client`'s, which `faro-service` uses too. It builds and tests on the host:

```sh
cargo test -p faro-mobile
```

The iOS targets, the XCFramework and the Swift bindings are built by `apps/ios/build-rust.sh` ([The iOS app](#the-ios-app)), which also builds the `uniffi-bindgen` of the same UniFFI version.

- **One object per process.** The app and the packet tunnel each make a `FaroCore` on the app group container. Every method blocks on the core's own Tokio runtime, so Swift calls it from a background queue.
- **One database, several processes.** Everything is in `faro_core`'s `outbox.sqlite3` in that directory, in WAL mode with a 30 second busy timeout, plus two tables of `faro-mobile`'s own (`mobile_state`, `mobile_context`; `faro_mobile::store`). Every chain append is `Outbox::append_exclusive`: one `BEGIN EXCLUSIVE` transaction reads the stored head and recipient checkpoint, seals and signs the event on them, checks it as `commit` does and stores it with the new head. No other process can write in between, so `seq` and `prev_hash` stay strict and an event is always sealed to the current recipients. Nothing about the chain is cached between calls, and no transaction is held across a call (iOS ends a suspended app that holds a lock on a file in a shared container).
- **Keys.** `KeyStore` is a foreign trait the app implements over the Keychain; it holds the device key's seed and the device token. Keys are generated in Rust with `faro-crypto`. Rust loads the key for each call that signs and wipes every copy it makes; the copies UniFFI makes to cross the boundary, and what Swift keeps, are outside its reach. `MemoryKeyStore` is for tests. A locked store (before the first unlock after a reboot) is `FaroError::KeysLocked`: nothing is signed, and nothing is lost.
- **Backups and restores.** Nothing in the app group goes into an iCloud or computer backup: `AppGroup.prepare()` marks the container, its directories and its files `isExcludedFromBackup`, and every file FaroKit writes goes through `Backups.write`, because an atomic write is a new file without the mark. If a restore brings the database back anyway (a backup made by an older build), the Keychain items don't come with it (`ThisDeviceOnly`). `status()`, `enroll()` and `goodbye()` then find an enrollment whose device key is gone (not locked: a locked store changes nothing) and clear it in one transaction (`Store::clear_enrollment`: every `mobile_state` record but the update trust and the installed domain list, the context and report logs, and the outbox's tables), unless Leave Faro deleted the keys on purpose. `status()` says `cleared_without_keys` until the phone enrolls again, as a new device; the app starts setup from the beginning.
- **Enrollment** is the desktop's (`faro_client::enroll`): `preview_enrollment` parses the link and shows the instance, `enroll` checks the instance still has the identity the member saw, registers, and pins the member key (checked against the link's `m` when there is one), and `poll_approval` verifies the endorsement and bootstraps the recipient manifest no lower than its anchor. The device enrolls with platform `ios`.
- **Events** are the protocol's types (PROTOCOL.md §3), the iPhone ones included: `record_tamper` (an urgent `tamper` event, such as `screen_time_revoked` or `filter_off`), `record_settings_change` (with the pending-loosening fields), `record_blocked_summary` and `record_shield_summary` (capture-class; a summary names DNS hosts only, never a path, port or URL, and only inside the sealed body), `record_context` (kept for the daily report, never an event), `heartbeat(state)` and `upload_pending()`, which also adopts a newer recipient manifest the member signed.
- **Leave Faro** is `goodbye(deliver_within_secs)` (IOS.md §12): it reaches the instance first (identity and the latest recipient manifest), and if it can't, returns the error with nothing written. Then it marks the phone as leaving in `mobile_state`, writes the urgent `goodbye` (the event and its `seq` in the leaving mark in one transaction, `Outbox::append_exclusive_with`, so a crash can't lead to a second one) and uploads until the instance has it or the time is up (`GoodbyeOutcome::Queued`; calling it again retries and never writes a second one, unless the instance refused it, which leaves nothing delivered). From the leaving mark on, every other append (checked inside the append's own transaction, so another process can't slip one in after the goodbye), `record_context` and `heartbeat` is `FaroError::Left`: anything after a goodbye would tell the instance the phone is back. Delivered, it deletes the device key and token. A phone the instance already retired, or one never approved, has nobody to tell (`AlreadyRetired`, `NotActivated`). `status()` says `leaving` and `goodbye_delivered`, so the app picks up where it was after a relaunch.
- **Who it reports to** is `allies()`: the stored recipient manifest, verified again against the pinned member key, with each ally's id, the name the member signed into it (format 4; `None` when the sanitized name is empty; sanitized again by `ManifestAlly::display_name`) and the safety code of the member's signing key and the ally's signing key from the list (`safety_code(member, ally.sign_pubkey)`, the code the web app shows on its Allies page under **Safety code** beside that ally's name, PROTOCOL.md §5.1), the instance's name and the manifest's version and signing time. No network.
- **A refused manifest** (rollback, equivocation, a bad signature, a fork; PROTOCOL.md §5.1) at an upload or a goodbye is kept in `mobile_state` (`manifest_refused`) and shown to the member: `status()` and `allies()` carry `manifest_warning` and when, until a manifest is accepted again, as the desktop's `manifest_warning`. The phone keeps sealing to its checkpoint. A manifest that can't be fetched or read (a 5xx, a body too large, JSON this build doesn't know) is a warning in `UploadOutcome` only, and the events and reports still go out.
- **The clock.** `heartbeat` compares the phone's wall clock with the instance's time in the answer, with `faro_core::ClockGuard`'s threshold, and `upload_pending` with the `Date` header offset `faro_client` learned. A skew is one urgent `clock_manipulation`, claimed in `mobile_state` (`clock_skew_reported`) so the app and the tunnel don't both record it, and armed again only by a heartbeat in range. Every client a core makes shares one clock offset (`InstanceClient::with_shared_clock_offset`): each call makes its own client, and without it a phone whose clock is off would sign every call with the wrong time.
- **Summaries, flags and the daily report** (`faro_mobile::reports`, IOS.md §7.5 and §11). `DnsFilter::flush_summaries(core, now)` records each ended counter bucket as a `blocked_summary` once: `record_blocked_summary_once` writes the bucket's start into a ledger (`blocked_reported` in `mobile_state`, an immediate transaction, so two processes can't both win) before it appends, and takes it out again if the append fails, so a locked key store loses nothing, and a crash can lose one bucket but never repeat one. The filter drops a bucket from its counters only after that. `record_shield_totals(shown, closed)` takes the totals of the two shield counter files, swaps the stored baseline for them in one transaction and records the difference as a `shield_summary` covering the time since the last call (a total below the baseline means the file started over, and counts whole). `DnsFilter::flush_bursts(core)` records each burst candidate as a `flag` event, rated `medium`, `burst: true`, with the one reason `dns:adult ×6, 4 hosts, 3 min, screen on` (counts, never hosts), with the header urgency the default policy gives `medium` (urgent). Every one of these also lands in a `mobile_report_log` table on the device, with the tunnel's protection samples (`record_protection_sample`), tamper events and loosenings, and `queue_daily_report(now_ms, utc_offset_secs)` builds each complete local day not reported yet (at most the last three, oldest first) from it with `faro_core::ReportBuilder` and `IosReportBuilder` (the report's `ios` section: protection spans, blocked lookups and shield counts per day, loosenings), seals it to the verified recipients and queues it for upload, once per day. The log is kept three days after its day. **The wall clock can move**, so: a day is claimed before it is built and the claim lapses after 5 minutes (a process that died meanwhile doesn't lose the day); a mark left beyond the last complete day (the clock was set ahead) comes back to it; counter buckets ahead of the clock are counted with the open bucket at each flush; and a bucket whose start was reported already is counted with the open one too (the clock moved back into it), unless it came from the saved counters, where it is the copy of one reported just before the tunnel stopped (`DnsFilter::flush_summaries`). An iPhone report has no activity timeline, and states Screen Time as unknown (`null`) only when neither the tunnel, the app nor the monitor has read it.
- **Development thresholds** follow the "lower only" rule of [the service's `[dev_thresholds]`](#testing-the-whole-flag-path). `apps/ios/build-rust.sh` with `FARO_DEV=1` builds the core with the `dev` feature; only that core reads `dev_thresholds.json` from the app group, for example `{"min_lookups": 2, "min_domains": 1, "cooldown_secs": 30}`. Each value must be at least 1 and at most its default (6, 3, 600), `min_domains` can't exceed `min_lookups`, and the window isn't settable (shortening it would raise the bar). A release core parses the file and ignores it (`ignored (release build)`), the decision is made at compile time and `burst_thresholds` checks the feature again, and a file that would raise a value is refused whatever the build. The tunnel logs `DEVELOPMENT THRESHOLDS` at start and the status shows `LOWERED FOR TESTING (...)`; flags themselves aren't marked, so check the status before trusting one on a test phone. `faro-dnsfilter` and `faro-mobile` test both builds: `cargo test -p faro-mobile --features dev` as well as the default.
- **The report fixture** `crates/faro-core/tests/data/ios-reports.json` is the iPhone's report and event bodies as the device writes them. A Rust test fails if the code no longer writes it (`FARO_UPDATE_FIXTURES=1 cargo test -p faro-core ios_fixture` rewrites it), and the web app's `ios.test.ts` reads it, so the two sides can't drift.
- **Domain bundles.** `update_domains(root)` verifies the instance mirror's metadata against the root the app passes in, selects the newest `blocklist` target, checks the bundle with `load_domains` and installs it under `domains/<blake3>/`, with the same rules as the service ([Models and blocklists on the update channel](#models-and-blocklists-on-the-update-channel)). `installed_domains` checks it again on each load; one that changed is removed and reported as an urgent `integrity_failure`.
- **The DNS filter.** `DnsFilter` is `faro-dnsfilter`'s `Session` for the packet tunnel ([The DNS filter](#the-dns-filter)). It starts from the packaged domain list, the member's choices (`filter.json` in the app group) and the counters the last run saved, whichever of them can be read: it needs neither the keys nor the database, so it filters before the first unlock. Without a usable list it still blocks the always-blocked names and the member's list, `status()` says why, and `flush_integrity(core)` (the tunnel's minute round) records an urgent `integrity_failure`, `domain list (missing)`, `(changed)` or `(cannot load)` (`faro_detect::domains_failure`, as on a computer), once until a list is in use again (`integrity_reported` in `mobile_state`). `refresh_domains(core)` switches to a newer list installed by `update_domains`, reading it only when its recorded version is newer. `set_upstreams` takes the network's resolvers as the system reports them and leaves out the tunnel's own addresses. `tunnel_network()` gives the tunnel's addresses and routes, so Swift spells none of them.
- **Tests** run the real instance in-process, as faro-service's end-to-end tests do (`crates/faro-mobile/tests/support`). `tests/processes.rs` starts copies of its own test binary as child processes that append to one chain at once with the parent, then verifies the whole chain and uploads it.

## The iOS app

`apps/ios` is the Xcode project for the iPhone client (IOS.md §13). The Rust core is `crates/faro-mobile` ([The iOS core](#the-ios-core)); everything iOS-specific (FamilyControls, ManagedSettings, DeviceActivity, NetworkExtension, the UI) is Swift.

**Tools.** A Mac with Xcode (the full app, not only the Command Line Tools), [XcodeGen](https://github.com/yonaskolb/XcodeGen) (`brew install xcodegen`) and a Rust toolchain that has the iOS targets: `rustup target add aarch64-apple-ios aarch64-apple-ios-sim`. `build-rust.sh` uses plain `cargo` when it has those targets. Otherwise it looks for rustup (on `PATH`, or Homebrew's keg-only one in `/opt/homebrew/opt/rustup/bin`) and runs `cargo +stable`, or the toolchain named in `FARO_RUST_TOOLCHAIN`. `cargo-about` is only needed for the licence notices.

**Building.**

```sh
apps/ios/build-rust.sh                  # FaroCore.xcframework and the Swift bindings
apps/ios/build-domains.sh               # the domain list the tunnel ships, and its notice (network, once)
apps/ios/build-update-root.sh            # the update root the app bundles (FARO_UPDATE_ROOT or release/update-root.json; build-rust.sh runs it)
apps/ios/build-notices.sh               # optional: the licences the app shows, and the above (needs cargo-about, network)
cd apps/ios && xcodegen generate        # Faro.xcodeproj (git-ignored)
xcodebuild build -project Faro.xcodeproj -scheme Faro \
    -destination 'generic/platform=iOS Simulator' CODE_SIGNING_ALLOWED=NO
xcodebuild build -project Faro.xcodeproj -scheme Faro -configuration Release \
    -destination 'generic/platform=iOS' -derivedDataPath build/device CODE_SIGNING_ALLOWED=NO
check-extension-sizes.sh build/device/Build/Products/Release-iphoneos/Faro.app
```

Run `build-rust.sh` again after changing `faro-mobile`'s interface, and `xcodegen generate` after changing `project.yml` or adding a Swift file. The project is arm64 only (devices and Apple Silicon Simulators), with iOS 17.0 as the deployment target. It is built for iPhone and iPad (`TARGETED_DEVICE_FAMILY` is `1,2`): an iPad gets the iPhone's screens, and they turn with it (`UISupportedInterfaceOrientations~ipad`), while an iPhone stays in portrait. Nothing else is done for iPadOS yet (IOS.md §16, phase C).

**What is where.**

| Target | Bundle ID | Links FaroCore | What it is |
|---|---|---|---|
| `Faro` | `org.faro-project.ios` | yes | The app (SwiftUI): enrollment, setup (Screen Time, the VPN configuration with Connect On Demand, the monthly notice) and the status screen. Embeds the four extensions. Registers the `faro` URL scheme |
| `FaroTunnel` | `org.faro-project.ios.tunnel` | yes | `NEPacketTunnelProvider`: the DNS filter and the heartbeats ([The packet tunnel](#the-packet-tunnel)) |
| `FaroMonitor` | `org.faro-project.ios.monitor` | no | `DeviceActivityMonitor`: re-applies the settings, and watches Screen Time, the store and the tunnel (IOS.md §6.3, §10.2) |
| `FaroShield` | `org.faro-project.ios.shield` | no | `ShieldConfigurationDataSource` (block screen wording; counts how often it is shown) |
| `FaroShieldAction` | `org.faro-project.ios.shieldaction` | no | `ShieldActionDelegate` (Close button; counts presses) |

The monitor and the two shield extensions run under a 6 MB memory limit, so they never link the Rust core (IOS.md §13): they link `FaroKit` and Apple frameworks only, and write counters and markers to the app group for the app or tunnel to turn into events. `check-extension-sizes.sh` fails if one of their Release binaries is over 704 KiB (`FARO_EXTENSION_BUDGET`, in bytes), contains the core's symbol names, or links `FaroKitApp`. They were about 150 KB each as stubs. The package is built into one prelinked object per library, and the linker keeps every public symbol of such an object, so dead stripping can't trim `FaroKit`: each extension carries all of it. Today the monitor is about 654 KB and the two shields about 595 KB. **The two-library rule:** `FaroKit` holds only what an extension calls (directly or through the monitor's `ChoicesStore.applyDue`); anything only the app or the tunnel uses goes in `FaroKitApp`, which the extensions never link. That is Leave Faro's flow, the VPN and context checks, enrollment link parsing, the setup flow, the monthly notice, the domain update schedule and the choices' text. When you add code to the package, put it in `FaroKitApp` unless an extension needs it. The budget is a tripwire: raise it deliberately.

- **`FaroKit`** (`apps/ios/FaroKit`) is a local Swift package, Foundation only, for what the targets share and what can be tested: the app group's paths (`AppGroup`), the settings file model the monitor re-applies (`FaroSettings`, `SettingsStore`), marker files and `flock`-protected counters, and the member's choices: the key vocabulary of an iPhone `settings_change` (`IosSettingKey`, with `ChoiceDiff` working out which part of a change blocks more and which less; the words for it, `ChoiceText`, are in `FaroKitApp`), the pending-loosening state machine (`PendingState`) and the `flock`-protected store the app, the monitor and the tunnel share (`ChoicesStore`: settings, pending changes and the events waiting for a process that can sign them), and the tunnel's copy of the choices (`TunnelConfig`), and the tamper watchers' book (`TamperLedger`: what each watcher saw, one signal per layer until it is seen on again, and the requests the monitor leaves for the app or the tunnel to record, under a `flock` with the settings events' claim lease) with the checks the monitor needs (`TunnelWatch`, `StoreCheck`) and the monitor's schedule (`MonitorSchedule`, the 15-minute chain and the 80-minute backbone). `FaroKitApp`, the package's second library, linked only by the app and the tunnel, holds the enrollment link parsing (`EnrollLink`), the setup state machine (`SetupFlow`, `SetupProgressStore`), the monthly notice's schedule (`MonthlyNotice`), the domain update schedule (`DomainUpdateSchedule`), the background upload schedule (`BackgroundUploadSchedule`), the tunnel's rounds (`TunnelRounds`: what each timer does, and the upload that ends it), the choices' text (`ChoiceText`), Leave Faro's state machine (`LeaveFlow`), the meaning of a tunnel stop (`TunnelStopMeaning`), the VPN configuration's verdict with the best cause (`FilterVerdict`) and the context checks (`OtherVPN`, `JailbreakCheck`). The Keychain `KeyStore` is `KeychainKeyStore` in `Shared/CoreLink.swift`. Its XCTest tests run on the host and the Simulator: `swift test --package-path apps/ios/FaroKit`, or `xcodebuild test -scheme FaroKit-Package -destination 'platform=iOS Simulator,name=iPhone 17'` in that directory (use any Simulator you have). Put logic here, not in a target, when it can run without Screen Time or a tunnel.
- **Identifiers.** App group `group.org.faro-project.ios` in all five targets; Keychain access group `$(AppIdentifierPrefix)org.faro-project.ios.shared` in the app and the tunnel, the two that hold keys. `com.apple.developer.family-controls` is on all five, and `packet-tunnel-provider` on the app and the tunnel. The `Info.plist` and `.entitlements` files are written by `xcodegen generate` from `project.yml` and checked in, so a change shows in review; CI fails if regenerating changes them.
- **`uniffi-bindgen`** is `apps/ios/uniffi-bindgen`, a small crate outside the root workspace with its own lockfile, `uniffi` pinned to the version `faro-mobile` uses. `build-rust.sh` fails if the two lockfiles disagree. When you bump UniFFI, change both.
- **Licences.** The app has a Licences screen that shows `third-party.txt` (the crates in `faro-mobile`'s tree, `release/notices/third-party.sh ios`) and `domains.txt` (the domain list's notice, made by `build-domains.sh` with the list itself, so the two match), both made by `build-notices.sh` into `apps/ios/Generated/Notices` and bundled as resources, and the licence of Fira Code, the interface font (`Faro/Fonts/FiraCode-OFL.txt`, SIL OFL 1.1, checked in next to the font files that `UIAppFonts` registers). A build without the generated two still works, and the screen says so. A release build must have both ([Third-party notices](#third-party-notices)). The Swift package dependencies, if any are added later, need their notices there too.
- **Signing.** `DEVELOPMENT_TEAM` is empty in `project.yml` and CI builds with `CODE_SIGNING_ALLOWED=NO`. To run on a device, set your team in Xcode or pass `DEVELOPMENT_TEAM=...`. Family Controls and the packet tunnel need entitlements Apple grants per App ID, which the project doesn't have yet (IOS.md §14).

**What runs where.**

| Runs on | What |
|---|---|
| Host (`cargo test -p faro-mobile`, `swift test`) | The core's logic and `FaroKit` |
| Simulator | The `FaroKit` tests; `faro-client`'s TLS tests ("TLS on the iPhone"); the app launches. Screen Time authorization, the monitor, the shields and the packet tunnel **don't run in the Simulator** |
| Compiled only (CI, unsigned) | All five targets for the Simulator and for a device, the entitlements (not checked without signing) and the extensions |
| A real iPhone with the entitlements | Everything else (IOS.md §17 spikes) |

**TLS on the iPhone.** The Simulator has no instance with a real certificate, so `faro-client`'s TLS tests run there as a plain test binary, through the same builder the app uses:

```sh
export IPHONEOS_DEPLOYMENT_TARGET=17.0
cargo test -p faro-client --lib --target aarch64-apple-ios-sim --no-run   # prints the test binary's path
xcrun simctl spawn <booted Simulator> <that binary> tls:: --include-ignored --nocapture
```

`trusts_a_public_host` fetches `https://example.com/` (or `FARO_TLS_PROBE_URL`, passed as `SIMCTL_CHILD_FARO_TLS_PROBE_URL`), `refuses_a_public_self_signed_host` expects `self-signed.badssl.com` to be refused, and the others check a self-signed `localhost` certificate and a `ca_file` root through `SecTrust`. To try a private CA on a real iPhone: install its root as a configuration profile (AirDrop or Safari the `.pem`/`.cer`, then Settings → General → VPN & Device Management), and turn it on under Settings → General → About → Certificate Trust Settings.

CI runs this as the `ios` job on GitHub's `xcode-27` runner (Xcode 27 on macOS 27, Apple Silicon; the job log names the image `xcode-27-arm64`), which installs `xcodegen` first. A runner without Xcode, xcodegen or an iPhone Simulator fails the job, so it can't pass without building. It is a macOS job, so its minutes count ten times.

### The packet tunnel

`FaroTunnel` (IOS.md §7, §10.1) is thin Swift over `DnsFilter`: it moves packets between the packet flow and the network's resolvers and keeps the timers. Every decision is in Rust, where it is tested on the host.

- **Network settings** come from `tunnel_network()`: the interface addresses `198.18.0.1` and `2001:2::1`, the DNS address `198.18.0.53` and `2001:2::53` with `matchDomains = [""]`, MTU 1500, and host routes for the DNS address and `RESOLVER_ADDRS` only. No other traffic enters the tunnel.
- **Upstream** is the network's own resolvers, read with libresolv (`SystemResolvers`, through the bridging header) before the tunnel's settings apply, and again when the network changes (`NWPathMonitor`, ignoring tunnel interfaces). While the tunnel's DNS settings apply, the system reports the tunnel's own address as the resolver, so to read again the tunnel lifts its DNS settings for a moment, keeping its routes, and puts them back: lookups in that moment, well under a second, go to the network's resolvers unfiltered (IOS.md §7.4). Queries go out on one connected UDP `NWConnection` per resolver, outside the tunnel (`Upstream`), and a truncated answer on a short TCP connection. There is never a fallback resolver: with none found, allowed names get `SERVFAIL` at once, blocked ones still `NXDOMAIN`, and the tunnel tries again after a minute, then every 5 minutes and on every network change. A network change also closes the resolver connections, and a UDP connection whose receive loop ends on an error is dropped, so the next query opens a new one. Putting the DNS settings back after a re-read is tried again four times (0.5 to 4 seconds apart); if it still fails, the tunnel stops itself (`cancelTunnelWithError`) so Connect On Demand starts it again with its settings, and `tunnel_alive` isn't touched while they are off.
- **The domain list** is `Generated/Domains` (from `build-domains.sh`), bundled into the extension. A Debug build without it runs with the always-blocked names and the member's list only, reports an `integrity_failure` and records its protection samples with the filter off; a Release build without it fails (a pre-build script in `project.yml`, which is why the tunnel target's scripts run unsandboxed). Every 10 minutes the tunnel switches to a newer verified list installed in the app group, if there is one. **Updates:** the app (not the tunnel) checks the instance's mirror at most every 6 hours, when it comes to the foreground and from a `BGAppRefreshTask` (`org.faro-project.ios.refresh-domains`, in Info.plist through `project.yml`). `faro-mobile`'s `update_domains` verifies the metadata against the project's root of trust and installs a newer bundle into the app group; the instance can delay a list but never forge one (invariant 5). The root is `Generated/Update/update-root.json`, made by `build-update-root.sh` (run by `build-rust.sh`) from `FARO_UPDATE_ROOT` or `release/update-root.json` and bundled as a resource of the app only. Until the key ceremony commits root 1 there is none, and a build without it checks no updates, as a desktop `--dev` package without `FARO_UPDATE_ROOT`; set `FARO_REQUIRE_UPDATE_ROOT=1` for a release build so a missing root fails. The tunnel stays on the packaged list unless the installed one is newer, so it never goes below the packaged version, and a bundle that no longer matches what was installed is removed and reported as an `integrity_failure` ("domain list update (changed)"). A tunnel that downloads on its own, for a phone whose app hasn't run for days, would need the root bundled into the tunnel too; it is not built.
- **Heartbeats** go through `FaroCore` every 5 minutes while the phone is awake, with `state: sleeping` from `sleep(completionHandler:)` (which waits at most 5 seconds for it) and a fresh one on `wake()`. While the keys are locked (before the first unlock) they are skipped and filtering goes on. There is no `shutting_down` heartbeat when the tunnel stops: the instance shouldn't read the filter being switched off as an expected silence.
- **Reports.** Every minute the tunnel records bursts as `flag` events (an alert shouldn't wait ten minutes). Every 10 minutes, on `sleep` and on stop it records ended buckets and the shield counters as events, takes a protection sample (`filter_on`, Screen Time unknown until the tunnel can read it, spike S6), asks the core to queue the day's report, and saves the counters again. A locked key store or an unapproved device skips the step and tries again later. **Screen on** for a burst is the tunnel's `awake`: true from `wake()`, false from `sleep(completionHandler:)`. The tunnel sees the device only through those callbacks, so a lookup made while the phone is awake counts as made with the screen on; lookups made while it sleeps (background fetches, push) never count toward a burst. The app doesn't flush yet, so with the tunnel off the shield counters and the report wait for it.
- **Watching** (IOS.md §10.2). Every minute and on `wake` the tunnel reads Screen Time authorization into the tamper ledger (a revocation counts only after a second reading 5 seconds later, and only from a tunnel that has read it approved before, which also covers spike S6), and records and uploads whatever the ledger holds. `stopTunnel` maps the stop reason (`TunnelStopMeaning`): switched off in Settings, another VPN or the configuration removed is a `FilterOff` with that cause, recorded and sent within 5 seconds; sleep, no network or an app update touch `tunnel_resting` instead, so the monitor doesn't read the quiet marker as tamper. Every 10 minutes the count of packets dropped to the known encrypted-DNS resolvers (`DnsFilter::take_doh_dropped`) becomes the `doh_dropped` context, at most once an hour. The protection samples for the report carry Screen Time as the tunnel reads it, or as the app and the monitor last read it (`TamperBook.screenTimeState`), and `null` only when nobody knows.
- **The app group.** The `tunnel_alive` marker (`MarkerName.tunnelAlive`) every minute while awake and while its DNS settings apply, and `tunnel_resting` on sleep; the counters (`counters/dns_blocked.json`, blocked lookups only) every 10 minutes, on `sleep` and on stop; `filter.json` (the member's choices) read on start and every 10 minutes, together with the copy of the choices in the VPN configuration's `providerConfiguration`, which the tunnel prefers unless `filter.json` is newer (`TunnelConfig`). On each of those rounds the tunnel also applies a loosening whose time has come and sends the settings events the monitor or the app left. Before the first unlock the files can't be read or written, and the tunnel goes on with the `providerConfiguration` copy (or the defaults without one) and in memory.
- **Logging** (`os.Logger`, subsystem `org.faro-project.ios.tunnel`) never includes a name. Every 10 minutes it logs the filter's state and `os_proc_available_memory()`. On the host, `dnsfilter-measure` with the shipped list (69,340 domains, 542,149 bytes) measured about 530 KiB of heap in the steady state, 1.3 MiB more with the counters at their bound, and at most 2 MiB of queries in flight.

## The Android core

`crates/faro-android` is the Rust half of the Android client (ANDROID.md §6), behind a Kotlin interface generated by UniFFI (package `org.faro_project.core`). Unlike `faro-mobile` it embeds the desktop service's whole runtime: `faro_service::Service` with `source::InProcessFrameSource` over an `AgentPlatform` whose calls go to the app's `AndroidPlatform` (Kotlin), on Faro's own Tokio threads. It builds and tests on the host:

```sh
cargo test -p faro-android
```

The app's Gradle build runs `crates/faro-android/build-android.sh <out-dir>`, which needs the Android NDK (`ANDROID_NDK_HOME`, or `ANDROID_HOME` with `ndk/<version>`) and `cargo-ndk`. It writes `<out-dir>/jniLibs/{arm64-v8a,x86_64}/libfaro_android.so` (and `libonnxruntime.so`), `<out-dir>/notices` and the Kotlin bindings under `<out-dir>/kotlin`, generated from the arm64 library by the crate's own `uniffi-bindgen` binary (`--features bindgen`, host only, so it is always the library's UniFFI version). On a Linux host, both the tests and that generator build `faro-service` with its Linux backend, so they need PipeWire's headers and libclang ([Toolchain](#toolchain)); the libraries for Android don't.

- **faro-service on Android.** Android is `unix`, so the desktop-only parts are compiled out for `target_os = "android"`: the agent IPC and its code-signature checks, the OS session list (`source::{ipc, codesign, sessions}`), the enroll socket, the default IPC source and agent spawning. The runtime is otherwise unchanged.
- **The adapter** (`faro_android::platform`) checks every frame (non-zero, longest side at most 768, exactly `width * height * 4` bytes; otherwise wiped and counted as a failed capture) and moves it into a zeroizing `Frame`. A capture refused for want of the accessibility service is the platform's permission error, and the source names the permission `accessibility_service` (`InProcessFrameSource::with_capture_permission`), so the service's `permission_revoked` rules apply as to Screen Recording on a Mac. A capture refused by a `FLAG_SECURE` window is `SourceEvent::CaptureHidden`: counted as failed on the report and the status, never towards `capture_failing`. Android doesn't say which window is secure, so Kotlin lists the app windows on the screen (`CaptureError::SecureWindow { windows }`: package, whether it is the active one, and the class of the screen its app last showed) and `platform::secure_window_owner` names an app that isn't the system's own UI, the active one first: the system's UI in one half of a split screen never covers for a secure app in the other. The system's own packages (`is_system_ui`) and the settings app's credential screens (`is_credential_screen`, by screen class) are never named, and their refusals are skipped captures for at most `SYSTEM_WINDOW_LIMIT_MS` (10 minutes) in a row; after that they are ordinary failed captures, so a screen kept hidden behind them ends in `capture_failing`. The same third-party app refusing two captures in a row is one `window_hidden_from_capture`, and again only after five minutes without it. Browser addresses are reduced again to `scheme://host/`.
- **Enrollment** is `faro_service::enroll`. `preview_enrollment` refuses an instance whose `server_version` is below `MIN_SERVER_VERSION` (`0.1.0-beta.1`, the first release that knows `android`; raise it if Android ships later), and `enroll` requires that preview and the same instance identity. `poll_approval` activates the device itself while the runtime isn't running, holding the state lock (the app starts the runtime only once the phone is approved, so every poll before that is this path). Every client the core makes for a call shares one clock offset (`Inner::clock_offset`), as `faro-mobile`'s do: before, each poll's new client forgot what the last one learned from the `Date` header, so a phone whose clock was more than 5 minutes off was refused on every poll and waited for approval for good ([A wrong clock](#a-wrong-clock)). `status()` says so in `clock_warning` once the clock is off by more than 10 minutes. **A retired phone can enroll again.** When the instance retires the phone (the member removes or refuses it in the web app, or the account is deleted: `403 device_removed` or `account_deleted`), the runtime records it in `ServiceStatus::retired` from the refused upload or heartbeat, the core stops it and, once the state lock is free, clears the enrollment: `enrollment.json` first, then every other file of the state directory, leaving `retired.json`. The status then says the phone was removed, with `enrolled` false, so the app offers to enroll it with a new code; the next enrollment removes the mark. Nothing is lost: the instance refuses the device for good, and its allies were told when it was retired.
- **Leaving.** `leave` stops the runtime, waits for it to let go of the state, and runs `faro_service::say_goodbye` (`GoodbyeReason::Uninstalled`, 20 seconds to deliver); then it clears the enrollment as for a retired phone, with `retired.json` marked `left`, so the status says "You left Faro". An unreachable instance writes nothing, restarts the runtime and is a `Network` error. The app then removes its own device admin.
- **Urgent signals.** `report_tamper_now` hands the signal to the running runtime (starting it if needed), waits until it is recorded, uploads, and returns when the instance has acknowledged it or after five seconds.
- **The image model.** `build-android.sh` builds with `--features onnx` (`--no-onnx` leaves it off; the host tests never have it). pyke's prebuilt ONNX Runtime has no Android build, so `crates/faro-android/fetch-onnxruntime.sh` downloads Microsoft's own, the `onnxruntime-android` 1.22.0 AAR on Maven Central (the version `ort` 2.0.0-rc.10 is written for), checks its SHA-256 and unpacks `jni/<abi>/libonnxruntime.so` for `arm64-v8a` and `x86_64`. The AAR has no licence files, so those come from the same release's Python wheel, by digest, as in the macOS package. Downloads are cached by digest in `FARO_ORT_CACHE` (default `%LOCALAPPDATA%\faro-onnxruntime` on Windows, `~/.cache/faro-onnxruntime` elsewhere) and checked again on every use. The script then runs cargo-ndk once per ABI, with `ORT_LIB_LOCATION` the directory of that ABI's library, `ORT_PREFER_DYNAMIC_LINK=1` and `ORT_CXX_STDLIB` empty (every other `ORT_*` variable is cleared). The library is a plain C API that needs only libc, libm, libdl and liblog, so `libfaro_android.so` links `libonnxruntime.so` dynamically and no `libc++_shared.so` ships; both go into `jniLibs/<abi>/`. To move to a new ONNX Runtime, change the pins here, in the macOS and Windows fetch scripts and `ort` together.
  - **The model is packaged only when the build is given it.** The model is built on macOS only ([The image model](#the-image-model)); give Gradle that directory with `-Pfaro.modelDir=<dir>` or `FARO_MODEL_DIR` (`manifest.json`, `opennsfw-int8.onnx`, `NOTICE.txt`). It goes into the APK's `assets/model/opennsfw/`, with the notices in `assets/notices/` (ONNX Runtime's licence and third-party notices, and `opennsfw.txt`; without a `NOTICE.txt` Gradle writes it from the manifest). The About screen shows them.
  - **Where the core finds it.** At startup the app copies the packaged model to `<noBackupFilesDir>/faro/models/opennsfw/` (`PackagedAssets.MODEL`: only the files that are missing or differ, the manifest last) and then creates `FaroAndroid(dataDir, platform, modelPackaged, domainsPackaged)`. With `modelPackaged` the core gives `faro_android::android::MODEL_MANIFEST` to `ServiceBuilder::model_manifest`, so the service's own rules apply: `load_model`'s checks, CPU provider, one thread, and a model that is missing, altered or can't be loaded is an urgent `integrity_failure` (`image model (missing)`, `(changed)` or `(cannot load)`), with frames rated from context signals meanwhile. A core built without `onnx` counts as unable to load it. `modelPackaged` is true exactly when the APK has `assets/model/opennsfw/manifest.json`, so a development build without a model raises nothing; the assets of an installed APK can't be changed without breaking its signature, which is why the flag comes from the APK and not from a file in app storage.
- **The domain list** comes the same way: `crates/faro-android/build-domains.sh <dir>` builds it from the pinned sources, Gradle packages it with `-Pfaro.domainsDir=<dir>` or `FARO_DOMAINS_DIR` (`assets/domains/`, notice `assets/notices/domains.txt`), and `PackagedAssets.DOMAINS` copies it to `<noBackupFilesDir>/faro/domains/`. The core always loads `faro_android::android::DOMAINS_MANIFEST` through `ServiceBuilder::domains_manifest`; a list there that doesn't load is the service's `domain list (changed)` or `(cannot load)`, and with `domainsPackaged` a list that isn't there is `domain list (missing)`, raised by the core (the service raises it only for a desktop package). Both are urgent `integrity_failure`s. Android has no DNS filter yet (BLOCKING.md, #322), so the list only names the category of a browser's site; there is no filter for the report to show as off. **Release builds** (`assembleRelease`, `bundleRelease`) fail without the model, the list or ONNX Runtime, or with `-Pfaro.dev=true` (#214).
- **Logging** goes to logcat (tag `faro`) at `info`.
- **Trying it on an emulator or a phone.** `crates/faro-android/tests/emulator.rs` is an ignored test that runs the test harness's instance (an admin, a member with keys, an ally) on a fixed port, prints an enrollment link, approves the first device that enrolls as the member's browser would, and prints every event it uploads, opened with the member's key:

  ```sh
  FARO_EMULATOR_PORT=8787 cargo test -p faro-android --test emulator -- --ignored --nocapture
  adb reverse tcp:8787 tcp:8787
  adb shell am start -a android.intent.action.VIEW -d '<the faro://enroll link it printed>'
  ```

  The link is `http://127.0.0.1` because the client allows plain HTTP only for loopback, which `adb reverse` provides. `FARO_EMULATOR_MINUTES` (default 30) is how long it runs. Don't use `uiautomator dump` while testing: a UI-automation session suspends other accessibility services, so Faro correctly reports its accessibility service as turned off.
- **Seeing a flag without explicit content.** As on desktop ([Testing the whole flag path](#testing-the-whole-flag-path)), a core built with the `dev` feature lowers the detection thresholds, here from `<data_dir>/dev-thresholds.toml` (`<noBackupFilesDir>/faro/`, a `[dev_thresholds]` section). Build with `./gradlew :app:assembleDebug -Pfaro.dev=true -Pfaro.modelDir=<model dir>` (`build-android.sh --dev`, which refuses `--release`), then, on a debug build:

  ```sh
  printf '[dev_thresholds]\nany_low = 0.0001\nexplicit_medium = 0.0002\n' |
    adb shell "run-as org.faro_project.android sh -c 'cat > no_backup/faro/dev-thresholds.toml'"
  ```

  The thresholds must keep `any_low <= explicit_medium <= explicit_high`, or the file is ignored with a warning. The core reads the file when its runtime starts, so restart the app; logcat then shows `DEVELOPMENT THRESHOLDS`, and ordinary screens arrive at the instance as `medium` flags with their blurred thumbnails. A build without `dev` never reads the file.

## The Android app

`apps/android` is the Kotlin shell around [the Android core](#the-android-core): the accessibility service that takes screenshots and reads the foreground app, the foreground service that runs the core, the device-admin receiver that makes removal never silent, enrollment and setup screens, and the status and notice screens. `apps/android/README.md` describes each class and the phone setup. What is built and what has been tried on a real phone is [ANDROID.md](ANDROID.md)'s status, which is the one place that says so; this page only says how to build it.

You need JDK 17, the Android SDK (`platforms;android-35`, build tools 35.0.0, `ANDROID_HOME`), the NDK `30.0.16248370`, `cargo-ndk`, and the Rust targets `aarch64-linux-android` and `x86_64-linux-android`; on a Linux host also PipeWire's headers, as [The Android core](#the-android-core) says. Gradle comes from the committed wrapper. The image model is built on macOS only, so give Gradle the directory `crates/faro-detect/models/opennsfw/build.sh` writes, or the app has no model and rates from context signals:

```sh
cd apps/android
./gradlew :app:testDebugUnitTest                          # the pure-Kotlin tests
./gradlew :app:assembleDebug -Pfaro.modelDir=<model dir>  # builds the Rust core too
adb install -r app/build/outputs/apk/debug/app-debug.apk
```

The Gradle task `buildFaroCore` runs `crates/faro-android/build-android.sh`, which builds the core for both ABIs and generates the Kotlin bindings (details under [The Android core](#the-android-core): ONNX Runtime, the model, `-Pfaro.generatedDir`, `-Pfaro.dev`). CI's `android` job does the same on a hosted Linux runner, runs the unit tests and uploads the debug APK (`.github/workflows/android.yml`); the `model` job in that workflow builds the model on macOS and hands it over. A phone, an emulator and `crates/faro-android/tests/emulator.rs` are how to try it ([The Android core](#the-android-core)).

## CI runners

**CI status (2026-11-28).** The repository is public, so GitHub's standard hosted runners are free and the Actions billing block ([#201](https://github.com/faro-project/faro/issues/201)) no longer stops jobs. CI on `main` passes on every runner below. Requiring the checks before a merge (branch protection) is still to be set up.

Every workflow runs on GitHub's hosted runners, and **no workflow may use a self-hosted one**: a pull request's code runs on a workflow's runner, and the repository is public, so a self-hosted runner would run a fork's code. A job that runs on a pull request must name a hosted runner; the `build (linux/amd64)` test job of `container.yml` ignores `FARO_LINUX_X64_RUNNER` for that reason, and the variables below apply only to pushes, manual runs, tags and schedules. The one exception is the model gate (`model-eval`): it needs the real model set, which GitHub's runners don't have: it runs only on `main` (pushes and manual runs) and only when the repository variable `FARO_MODEL_EVAL_RUNNER` names a runner that has the set; otherwise it shows as skipped.

**`pull_request_target` is allowed for one workflow.** Since 2 December 2026 GitHub blocks that event in public repositories unless an Actions policy allows it ([GitHub's guide](https://docs.github.com/en/actions/reference/security/securely-using-pull_request_target)). The CLA check needs it: it must comment on and set a status for pull requests from forks, and it never checks out or runs their code. Two repository policies (Settings → Actions → Policies) cover this: "CLA: allow pull_request_target for cla.yml only" allows `pull_request_target` and `issue_comment` for `.github/workflows/cla.yml`, and "No pull_request_target outside cla.yml" allows every other workflow every event except that one. They are settings, not files: a new copy of the repository doesn't have them, and its CLA runs end in "startup failure" until it does. No other workflow may use `pull_request_target`.

| Runner | Jobs |
|---|---|
| `macos-15` (Apple Silicon) | `test (macos)` (also `faro-detect` with ONNX Runtime), `macos-pkg`, the release package (`release.yml`), `model` in `android.yml` (the image model) |
| `macos-15-intel` | `test (macos-intel)` (also `faro-detect` with ONNX Runtime), `macos-pkg-intel` |
| `ubuntu-24.04` | `android` (`android.yml`: the Android app and its Rust core, on pushes to `main` and pull requests that touch them), `workflows`, `fmt`, `test (linux)`, `linux-session`, `linux-desktops`, `linux-packages` (in an `ubuntu:22.04` container), `linux-packages-check`, `web`, `deny`, `release-scripts`, the amd64 container build and the multi-arch publish, the nightly `fuzz` workflow; in `release.yml` everything else on Linux, including the signing jobs; all of `update-timestamp.yml` |
| `xcode-27` (Xcode 27 on macOS 27, Apple Silicon) | `ios` |
| `ubuntu-24.04-arm` | the arm64 container build, and the arm64 server build in `release.yml` |
| `windows-2025` | `test (windows)`, `windows-msi`, the release MSI (`release.yml`) |

Both container platforms build natively, never under QEMU. The repository variables `FARO_LINUX_X64_RUNNER` (the amd64 build) and `FARO_SIGNING_RUNNER` (the jobs that read the update signing keys, [Releasing](#releasing)) take a runner as JSON, for example `"ubuntu-24.04"`, if either needs to move.

**Cost.** The repository is public, so GitHub's standard hosted runners cost nothing; larger runners would. A new push to a pull request still cancels its older CI run.

**Artifacts and logs are public.** Anyone signed in to GitHub can read a run's log and download its artifacts. So nothing that only the project should see goes in either: the unsigned development packages (whose service accepts any program as the agent) are uploaded only when a manual CI run asks for them (`dev_packages`, kept 3 days), and otherwise only as a one-day handoff from `macos-pkg` to `macos-pkg-intel` and from `linux-packages` to `linux-packages-check`, which delete it; the Linux desktop jobs upload nothing; a release dry run deletes its builds once its draft has them, or leaves them for a day when one of its jobs failed, so that the job can be re-run; and fuzzing crashes are uploaded only encrypted ([Fuzzing](#fuzzing)).

**Registry credentials.** The image is pushed with the job's `GITHUB_TOKEN`; there is no other registry secret. Only the `build` job (pushes to `main` and manual runs) and the `publish multi-arch image` job have `packages: write`, and only they log in to `ghcr.io`, logging out when the job ends. On a pull request the `test` job builds and smoke-tests both platforms with a read-only token, and pushes nothing. Both jobs show as `build (linux/amd64)` and `build (linux/arm64)`.

The workflows install Rust (`dtolnay/rust-toolchain`), Node (`actions/setup-node`), cargo-about, cargo-deny and WiX themselves; everything else comes with GitHub's runner images. The `ios` job installs `xcodegen` with Homebrew. The jobs that read an update signing key (`layout` in `release.yml`, `timestamp` and `renew-targets` in `update-timestamp.yml`) use the runner's own `rustup` instead (`release/build-faro-release.sh`), so the only actions in them are checkout and the artifact actions.

**Jobs that don't fail the run yet.** `linux-session`, `linux-desktops`, `linux-packages`, `linux-packages-check`, and the step for the Linux package scripts have `continue-on-error`, because they were written before any run on GitHub ([LINUX.md §17](LINUX.md)). They first ran there on 2026-12-29: `linux-desktops` passed at once, and the other three jobs after a repair each, `linux-session` last, for the first time on 2026-12-30 (LINUX.md §19). The run is green when they fail: open the job. Take the line away from one that has passed a few times: the Linux notices, which passed in each of their first five runs, are now part of the `Third-party notices` step, which does fail the run.

**Pinned actions.** Every `uses:` names a full commit SHA, with the release it is in as a comment (`actions/checkout@<sha> # v5.1.0`), so a tag or branch moved upstream can't change what runs here. `dtolnay/rust-toolchain` has no releases: it is pinned to a commit of its `master` branch, which needs the `toolchain:` input. The `workflows` job in `ci.yml` runs `.github/check-workflows.sh`, which fails on an unpinned action and runs actionlint over every workflow (a workflow GitHub can't parse runs nothing, and nothing says so on the pull request). Dependabot (`.github/dependabot.yml`) proposes new SHAs once a month. To pin a new action, look up the commit of its release tag with `gh api repos/<owner>/<repo>/commits/<tag> --jq .sha`.
