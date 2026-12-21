# Faro Ally: implementation plan

**Status:** Plan, v2 (2026-12-09; the proposals it waited on were signed off on 2026-12-12). §11 says what of it is built and what isn't. v2 adds the work for all five platforms (epic #383): the maintainer's decisions of 2026-12-09 (D9 to D12), work packages WP12 to WP31 (§9.1), and the external prerequisites for each platform (§10). **WP12 to WP31 are design. None is finished; part of WP26, the Android project, is built (§11 row 10).**
**Implements:** [ALLY-APP.md](ALLY-APP.md), the design (v0.3). Where the two differ, this page is newer, and §1 lists each difference.
**Needs sign-off before a release:** the decisions in §1, the new signed structure in §4.3, the proposals P1 to P8 in ALLY-APP.md §19, and everything §11 marks as unverified. v0.3's P9 to P21 were signed off on 2026-12-12.

---

## 1. What changed from the design

The design left phones and push notifications out. This plan puts both in.

| # | Decision | Replaces |
|---|---|---|
| D1 | **Faro Ally also ships for iPhone and Android,** from the same Tauri project and the same Rust core as the desktop app | ALLY-APP.md §3 non-goal "Phones", open question O4 |
| D2 | **Push notifications go through a relay the project runs** (`faro-push-relay`), because only the app's publisher can send to Apple's and Google's push services. It is off unless the instance's operator turns it on **and** the ally turns it on in the app | ALLY-APP.md §3 non-goal "Push notifications", §18 "A project push relay" |
| D3 | **A push says nothing.** The relay sends one of two fixed sentences. No name, instance, device or count passes through it. The app fetches the words from the instance itself | New |
| D4 | **The relay keeps no database.** What an instance holds is a sealed handle only the relay can open, bound to that instance's identity key | New |
| D5 | **One account is active in the window at a time.** Switching accounts locks the keys and reloads the pages. The accounts screen shows every account's counts without unlocking anything | Narrows ALLY-APP.md §7 "several accounts" for the first release |
| D6 | **A pasted sign-in link works** as well as the **Open Faro Ally** button, for an email opened on another device or a link handler that fails | Answers ALLY-APP.md O2 and spike A4's fallback |
| D7 | **Phones update through their app store.** `faro-update` is for the desktop app only | Narrows ALLY-APP.md §13.2 |
| D8 | **An instance says what it supports** in `/.well-known/faro` (`ally_app`), not by its version number | ALLY-APP.md §14, the `well_known.rs` row |

Decided by the maintainer on 2026-12-09, for epic #383:

| # | Decision | Replaces |
|---|---|---|
| D9 | **Faro Ally ships on macOS, Windows, Linux, iPhone and Android,** with the same features wherever the system allows (ALLY-APP.md §1.1) | ALLY-APP.md §16 "D: Later: Linux packages" |
| D10 | **Linux means Ubuntu 22.04+, the Fedora releases Fedora still supports, and Arch Linux;** GNOME and KDE on Wayland first, then X11 | New. Fedora was "39+" until 2026-12-12 (O7) |
| D11 | **No fingerprint unlock on Linux:** the passphrase and the recovery code only, so keys with no passphrase (ALLY-APP.md §9.4) aren't available there | New |
| D12 | **Out of scope:** Windows on ARM; features that exist on no platform; the member's own pages in the app (ALLY-APP.md §10, Phase C), which the docs don't commit to | New |

Still open, and not decided here: O1 (the member's pages and the name), O5 (asking the project for updates directly), O6 (passkeys), and v0.3's O8 to O12 (ALLY-APP.md §19). O7 (Fedora: the supported releases) and O13 (no Windows Hello without a TPM) were decided on 2026-12-12. O3 (unlocking with Touch ID or Face ID) was decided after this plan, as the person's choice: ALLY-APP.md §9.3. Windows Hello and Android's prompt are designed there (P10, P13) and written, not yet run on a PC or a phone (§11).

### What the relay costs, plainly

Faro has had no central service. This is the first one, and it is why D2 needs two people to say yes.

| Who | Learns |
|---|---|
| **The relay** (the project) | A phone's push address, the public identity key and network address of the instance that alerted it, when, and whether it was urgent. It keeps none of this |
| **Apple or Google** | That the Faro Ally app on a phone was sent "New urgent alert" or "Something new", and when |
| **Nobody new** | Who the ally is, their email address, who they support, which device raised the alert, or anything a report contains |

An instance that never sets `push.relay_url` sends the project nothing, and an ally who never turns push on is told by email exactly as today.

---

## 2. Parts

| Part | Where | New? |
|---|---|---|
| Instance: app sessions, session list, summary, push registrations | `server/` | Changes |
| Shared wire types for push | `crates/faro-proto/src/push.rs` | New |
| The push relay | `relay/` (crate `faro-push-relay`, a workspace member) | New |
| The app's core: accounts, transport, sign-in, links, poller, store, push | `crates/faro-ally` (workspace member, no Tauri types) | New |
| The shell: window, commands, links, notifications, the iOS push plugin | `apps/ally/src-tauri` (its own lock file, outside the workspace) | New |
| The pages: a second build of `web/` | `web/src/lib/platform`, `web/src/routes/app` | Changes |
| Updates: tolerate unknown target kinds, add `ally` | `crates/faro-update` | Changes |
| Package checks shared by the client's service and the app (v2) | A new crate, from `crates/faro-service/src/update` (WP20) | New, not started |
| The Android project, and the Android halves of the plugins (v2) | `apps/ally/src-tauri/gen/android`, `apps/ally/plugins/push/android`, `apps/ally/plugins/keystore` | Written; the Keystore plugin has its biometric half only, and none has run on a phone |
| Linux and Windows packaging (v2) | `apps/ally/linux/`, `tauri.conf.json`, `release/`, `release.yml`, `ally.yml` | New, not started |

---

## 3. The instance

### 3.1 Migration `0024_app_sessions_push.sql`

```sql
ALTER TABLE sessions ADD COLUMN kind TEXT NOT NULL DEFAULT 'browser';   -- 'browser' | 'app'
ALTER TABLE sessions ADD COLUMN label TEXT;                             -- the app's own name for itself
ALTER TABLE magic_links ADD COLUMN app_challenge TEXT;                  -- hex; NULL for a browser link
ALTER TABLE magic_links ADD COLUMN app_label TEXT;

CREATE TABLE push_registrations (
    session_hash TEXT PRIMARY KEY REFERENCES sessions(id_hash) ON DELETE CASCADE,
    user_id      TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    platform     TEXT NOT NULL,          -- 'apns' | 'fcm'
    handle       TEXT NOT NULL,          -- sealed by the relay; opaque here
    created_at   BIGINT NOT NULL,
    updated_at   BIGINT NOT NULL,
    last_sent_at BIGINT,
    failures     BIGINT NOT NULL DEFAULT 0
);
CREATE INDEX push_registrations_user ON push_registrations(user_id);

ALTER TABLE notifications ADD COLUMN pushed_at BIGINT;
```

A registration belongs to one app session, so signing out, revoking the session, or disabling or deleting the account ends it with no extra code.

### 3.2 Signing in from an app

| Route | Auth | Body | Answer |
|---|---|---|---|
| `POST /v1/auth/app/start` | None, rate-limited as `magic-link` | `{ email, challenge, label }` | `202 { status: "if_account_exists_email_sent" }`, always |
| `POST /v1/auth/magic-link/verify` (changed) | None | `{ token }` | For a link an app asked for: `409 { error: "app_sign_in", message, label }`. **The link is not used up** |
| `POST /v1/auth/app/finish` | None, rate-limited | `{ token, verifier }` | `200 { session_token, user, created }` |

- `verifier` is a fresh 43-character token the app keeps. `challenge` is the lowercase hex of `blake3::derive_key("faro app-sign-in challenge v1", verifier)`.
- `finish` compares in constant time. A wrong verifier answers `401 invalid_or_expired_link` and does **not** use the link up, so someone who intercepts the link can't burn it.
- `label` is 1 to 64 printable characters, by the display-name rule. It is never put in the email: anyone can ask for a link to any address, so the email carries no text a stranger chose.
- The email is the usual one, plus one fixed line: "This link was asked for by the Faro Ally app."
- Account creation, invitations and the `registration_closed` re-check are the browser path's, shared in one function.

### 3.3 App sessions

- Sent as `Authorization: Bearer <token>`. A request with that header is authenticated by it alone, and the token must be an `app` session. A cookie must be a `browser` session. Neither works as the other.
- An app session ends 90 days after it was last used (`expires_at` moves when `last_seen_at` does). A browser session keeps its fixed 30 days.
- `SessionUser` gains `kind`. `require_admin` refuses an app session with `403 app_session`, which covers every `/admin/api/` route.
- `POST /v1/auth/logout` ends the bearer's session too.
- `csrf.rs` is unchanged: it only looks at requests that carry the cookie.

### 3.4 Where you're signed in

| Route | Answer |
|---|---|
| `GET /v1/me/sessions` | `[{ id, kind, label, created_at_ms, last_seen_at_ms, current, push }]` |
| `DELETE /v1/me/sessions/{id}` | `204`. Ending the current session is allowed |

`id` is the first 24 hex characters of the stored keyed hash: it identifies a row to its owner and is useless to anyone else.

### 3.5 What is new for me

`GET /v1/ally/summary?since_ms=` answers, in one request, for the caller and every member they have an active link to:

```json
{ "now_ms": 0,
  "members": [ { "member_id": "usr_…", "display_name": "Sam", "is_self": false,
                 "urgent": 1, "normal": 0, "reports": 0, "newest_ms": 0,
                 "newest_urgent": { "received_at_ms": 0, "device_name": "Laptop-X" },
                 "capped": false } ] }
```

Counts are of feed items received after `since_ms`, by the instance's clock: the app passes back the `now_ms` of the poll the person last looked at. A member with more than 200 items since then is `capped`, and the counts are a floor. It is metadata the feed already serves to the same caller.

### 3.6 Push

Configuration, off by default:

```toml
[push]
relay_url = "https://push.faro-project.org"   # FARO_PUSH_RELAY_URL
```

`/.well-known/faro` gains `"ally_app": { "push_relay": "https://push.faro-project.org" | null }`. An instance without `ally_app` is too old for the app.

| Route | Auth | Does |
|---|---|---|
| `GET /v1/me/push-registration` | App session | `{ available, registered, platform }` |
| `PUT /v1/me/push-registration` | App session | `{ platform, handle }` → `204`. `409 push_not_configured` when the instance has no relay |
| `DELETE /v1/me/push-registration` | App session | `204` |
| `GET /v1/me/notification-settings` | Any session | The default, quiet hours, exceptions, the people the caller hears about, `tamper_minimum`, and `push: { available, phones: [{ label, platform, since_ms, this_session }] }` |
| `PUT /v1/me/notification-settings` | Any session | Patch-style `{ default?, quiet_hours?, exceptions?: { <member id>: change or null } }` → the same as `GET`. `404` for anyone but the caller and members they have a live link to |

**The instance sends only to the relay in its own configuration.** A client never names a URL.

**When.** Push is a choice of its own, per urgency, in the person's default or their exception for a member (ARCHITECTURE.md §5.4; built in: on for urgent only). A notification whose push is on owes one (`push_due_at`), once (`pushed_at`). With an immediate email, the notifier pushes to that recipient's registrations just before it sends the email (`notify::send_immediate`), so those pushes follow the email's rules: quiet hours, the two-minute merge window and the email interval. With the digest or no email, `notify::send_pushes` wakes the phone on its own after quiet hours (a tamper-class alert held 12 hours at most), at most once per person every two minutes, counting every push they were sent; what comes due meanwhile goes as one wake when the two minutes end. Neither depends on the email succeeding, so an SMTP outage doesn't silence the phone, and a push never takes the place of the email a tamper-class alert always gets. Reach outs, other group notices and admin log notices push exactly when they are emailed right away, as before push was a choice. People make these choices on the Notifications page (`/notifications`); turning push on or off for one phone stays in that phone's app.

**Failure.** A push that fails is logged by code and counted. It never delays or fails the email. `410` from the relay deletes the registration.

---

## 4. The push relay

### 4.1 Shape

One small binary, `faro-push-relay serve`, with no database. It holds three secrets: a handle-sealing key, the APNs signing key and the FCM service account.

| Route | From | Body | Answer |
|---|---|---|---|
| `POST /v1/handles` | The app | `{ platform, token, environment, instance_key }` | `{ handle, expires_at_ms }` |
| `POST /v1/push` | An instance | `PushSend` (§4.3) | `200 { status: "sent" }`, or an error below |
| `GET /healthz` | Anyone | | `200` |

### 4.2 Handles

`handle = "fph1." + base64url(key_id ‖ nonce ‖ XChaCha20-Poly1305(K, nonce, body, aad = "faro/push-handle/v1"))`, where `body` is the JSON of `{ platform, environment, token, instance_key, issued_at_ms }`.

- **Bound to one instance.** `instance_key` is the instance's identity key, which the app pinned when the account was added. A handle taken from an instance's database is useless without that instance's private key.
- **Expires after 60 days.** The app asks for a new one at each start once the old one is a week old, and whenever the push address changes.
- **No revocation list.** Turning push off deletes the registration on the instance. An instance that kept the handle anyway could send the two fixed sentences until it expires, and the phone's own notification switch stops that.
- **Key rotation.** `key_id` is one byte. The relay accepts handles under any key in its list and seals under the first.

### 4.3 A send (a new signed structure)

```json
{ "v": 1, "handle": "fph1.…", "id": "<32 hex>", "sent_at_ms": 0, "urgent": true, "sig": "<base64url>" }
```

`sig` is the instance identity key's Ed25519 signature over

```
Canonical("faro/push-send/v1").str(handle).str(id).i64(sent_at_ms).u16(urgent ? 1 : 0)
```

This is the first thing an instance identity key signs, and it gets a row in PROTOCOL.md §13.

The relay opens the handle, checks `sig` against the `instance_key` inside it, and refuses a `sent_at_ms` more than 5 minutes off. `id` becomes the collapse id at Apple and Google, so a replayed send replaces the notification it copies.

| Answer | Meaning | The instance |
|---|---|---|
| `200` | Accepted by Apple or Google | Records the time |
| `400 bad_request`, `403 bad_signature` | Malformed, a clock more than 5 minutes off, or not this instance's handle | Counts a failure |
| `413 payload_too_large` | A body over 64 KiB | Counts a failure |
| `410 gone` | The handle expired, or the phone no longer has the app | Deletes the registration |
| `429 rate_limited` | Too many for this phone, this instance or this network address | Drops this push |
| `502 upstream`, `503 not_configured` | Apple or Google failed, or this platform has no key here | Counts a failure |

### 4.4 What a phone shows

| `urgent` | Title | Body |
|---|---|---|
| `true` | Faro | New urgent alert. Open Faro Ally to view. |
| `false` | Faro | Something new. Open Faro Ally to view. |

The sentences are in the relay, not the request. An instance has no field to put a word in.

### 4.5 Limits and logs

- Per phone: 6 a minute, counted by push address, so asking for more handles for a phone brings no more sends. Per instance key: 600 a minute. Both are spent only after the signature verifies.
- Per network address, before any of that: 1,200 sends a minute, and 30 handles an hour.
- Apple's `DeviceTokenNotForTopic` is treated as the relay's own fault, not as "gone": it is what a wrong `topic` setting answers for every phone, and "gone" makes instances delete registrations.
- Logs carry the route, the status and a short error code. Never a token, a handle or an instance key.

### 4.6 Running it

`relay/README.md` has the settings (`FARO_RELAY_*`), `deploy/push-relay/` a Dockerfile and compose file. It needs an Apple Developer account with the Push Notifications capability for `org.faro-project.ally` and an APNs auth key, and a Firebase project for Android.

---

## 5. The core (`crates/faro-ally`)

| Module | Holds |
|---|---|
| `accounts` | The account list (`accounts.json`), the pinned `instance_id` and `identity_pubkey`, the active account |
| `secrets` | `SecretStore`: the keychain (Apple, built); Credential Manager (Windows), the Secret Service with a stated fallback (Linux), and on Android a file the Keystore encrypts through the shell's plugin (v2, design: ALLY-APP.md §9.6); a `0600` file in development builds and tests |
| `transport` | Every request. The path allowlist, the bearer token, response size caps, `https` only (loopback `http` in a `dev` build) |
| `signin` | `start`, `finish`, and the one pending sign-in per account |
| `link` | The strict parser for `faro-ally://signin`, `faro-ally://invite` and a pasted `https://…/auth/verify#token=` |
| `store` | One JSON file per account: checkpoints, verified marks, the pending invitation |
| `poll` | `GET /v1/ally/summary` per account, the diff since the last poll, the notification words |
| `push` | Relay handle, registration with the instance, refresh, turning off |
| `Core` | The façade the shell calls |

**The allowlist** is by prefix and method. Allowed: `/.well-known/faro`, and under `/v1/`: `me`, `members`, `ally`, `blobs`, `invites`, `groups`, `group-invites`, `group-directory`, `group-messages`, `proposals`, `join-requests`, `reach-outs`, `privacy-notice`, `branding`. Refused always: `/admin/api/`, `/v1/setup`, `/v1/auth/` (the core's own sign-in code is the only caller), `/v1/devices` (but for `POST /v1/devices/{id}/endorse`, a member approving their own computer, which is matched by its whole path), `/v1/events:batch`, `/v1/heartbeat`, `/v1/reports`, `/v1/updates`, and any path with `..`, `//`, a backslash, a control character or an encoded slash.

**Tests** run against the real instance in-process, with `server/tests/common` as `faro-mobile` does, and against a fake relay.

---

## 6. The pages

`npm run build:app` (`FARO_TARGET=app`) writes `web/build-app`. One import, `#platform`, is `src/lib/platform/web.ts` in the browser build and `app.ts` in the app build. A second, `#place` (`src/lib/place/`), is swapped the same way and holds the words the pages use for where they run ("this browser" or "this app"), so the app never calls itself a browser, a tab or a web app. The app build is a single-page app with one `index.html`: no page can render before the core says which account is open.

| | `web.ts` | `app.ts` |
|---|---|---|
| `request(method, path, body)` | `fetch`, same origin | `invoke('api', { account, … })` |
| `store()` | `localStorage` | A `Storage`-shaped cache, loaded from the core when the account is picked, written through |
| `signOut()` | `POST /v1/auth/logout` | `invoke('account_sign_out')` |
| `openExternal(url)` | A normal link | `invoke('open_external')` |
| `isApp` | `false` | `true` |

App-only routes, left out of the browser build:

| Route | Shows |
|---|---|
| `/app` | Accounts: each instance, who you're signed in as, what's new, **Add an instance**, notification and push switches |
| `/app/add` | Type the instance's address, confirm its name and key, sign in by email, wait for the link or paste it |

Browser-only routes, left out of the app build: `/setup`, `/admin/**`, `/auth/verify`.

Changes both builds get: **Open Faro Ally** on `/auth/verify` when the server answers `app_sign_in`; **Where you're signed in** in Settings.

---

## 7. The shell (`apps/ally/src-tauri`)

Tauri 2.13. One project for macOS, Windows, Linux, iPhone and Android (each platform's part: ALLY-APP.md §6.4).

- **Commands** are thin calls into the core. `build.rs` lists them, and the one capability file allows only those, plus `deep-link:default`, `notification:default` and nothing from the file-system, shell or HTTP plugins.
- **CSP:** `default-src 'self'; script-src 'self'; style-src 'self'; connect-src ipc: http://ipc.localhost; img-src 'self' data: blob:; object-src 'none'; base-uri 'none'; form-action 'none'`. Tauri adds the hash of SvelteKit's inline bootstrap script at build time. `freezePrototype` is on.
- **The window** only ever shows the app's own pages (`on_navigation`). A link that leaves goes to the system's browser through `open_external`, which opens `https:`, `mailto:`, and one link of Faro's own client: the `faro://enroll` link a member makes on Computers, so **Open in Faro** works on the computer being added. The core takes that link only in the exact form the client's parser does, with the member key's fingerprint and nothing extra (`link::external_url`). Nothing else leaves.
- **The session token** is in the keychain on a Mac and an iPhone. On Windows, Linux and Android it is in a file only the user can read, until those get their own stores: Credential Manager, the Secret Service and the Keystore (ALLY-APP.md §9.6; WP13, WP14, WP27).
- **Links:** `tauri-plugin-deep-link` for `faro-ally://`, with `tauri-plugin-single-instance` on the desktop so a second copy hands the link to the first. The link the app was started with isn't read yet (WP12).
- **Desktop only:** **Open at login**, the two-minute poll while running. No tray or menu-bar item: on a Mac the app runs on in the Dock with its window closed, and on Windows and Linux closing the window quits it.
- **Phones:** poll when the app comes to the front. Push is the only thing that reaches a phone whose app isn't open.
- **The iOS push plugin** (`apps/ally/plugins/push`): Tauri has no remote-push support (its pull requests #11652 and tao #1015 are unmerged), so a small Swift plugin asks for permission, calls `registerForRemoteNotifications`, adds the two delegate methods to tao's app delegate at run time and returns the token. It displays nothing itself: the system shows the relay's sentence.
- **The Android push plugin** (v2, written on 2026-12-13; it compiles in CI and has never run): the Kotlin half of the same plugin (`apps/ally/plugins/push/android`), through FCM. It has the same `token` command and two of its own: `forget`, which deletes the token when no account uses push, and `watch`, by which it tells the core that a push arrived while the app is open (ALLY-APP.md §6.4.3; WP28).
- **Identifiers:** `org.faro-project.ally` (Apple, Windows, Linux), `org.faro_project.ally` (Android, which allows no hyphen), set for Android in `tauri.android.conf.json` because Tauri takes the Android package from `identifier`.

---

## 8. Updates

- `faro-update`: a target of a kind this build doesn't know is skipped, not fatal, and the signer refuses to sign one. `ally` becomes a kind. Pinned by a test. This must ship in the first real client release, with or without Faro Ally.
- The desktop app's own update check and install (ALLY-APP.md §13.2) is Phase 6: WP20 to WP22.
- Phones: the store. The Android APK built for the GitHub Release checks and tells only (ALLY-APP.md §13.2).

---

## 9. Work packages and order

| WP | What | Needs | Tests |
|---|---|---|---|
| 1 | Migration; app sign-in; bearer sessions; session list | | `server/tests/app_sessions.rs` |
| 2 | `GET /v1/ally/summary` | 1 | `server/tests/ally_summary.rs` |
| 3 | `faro-proto::push`; `[push]`; registrations; the notifier hook; `ally_app` in well-known | 1 | `server/tests/push.rs`, with a recording sender |
| 4 | `relay/` | 3's wire types | Unit tests; `relay/tests/` against fake Apple and Google endpoints |
| 5 | `faro-update` unknown kinds and `ally` | | `crates/faro-update` tests |
| 6 | `crates/faro-ally` | 1 to 4 | Against the real instance and the real relay, both in-process, with a recording sender where Apple would be |
| 7 | `web/` platform layer, app build, app routes, shared page changes | The command list in §7 | `npm test` for both targets, `npm run check` |
| 8 | Shell: desktop | 6, 7 | Builds and starts on a Mac; `ally.yml` |
| 9 | Shell: iPhone, with the push plugin | 8 | Simulator build |
| 10 | Shell: Android, with FCM | 8 | Needs the Android SDK |
| 11 | Docs: ALLY-APP.md v0.2, PROTOCOL.md, SELF-HOSTING.md, the privacy notice template, STATUS.md, DEVELOPMENT.md | All | |

Phases: **1** WP 1, 2, 3, 5 (useful to the web app alone). **2** WP 4, 6. **3** WP 7, 8. **4** WP 9. **5** WP 10. **6** desktop self-update, packaging, signing, store submissions. v2 splits WP10 and Phase 6 into the packages below.

### 9.1 The five platforms (v2, 2026-12-09)

Each package is sized for one agent in one session, and could become one GitHub issue under epic #383. "Model" is the suggestion: Opus for key handling, token storage and anything security-sensitive; Sonnet for shells, CI, packaging and screens; Haiku for guides. **None of these is started.** Each one's tests are the automated ones CI can run; what only a person can confirm is in ALLY-APP.md §17.1, named by number.

| WP | What | Needs | Files | Tests in CI | Model |
|---|---|---|---|---|---|
| 12 | **Gaps on every platform:** read the link the app was started with (`get_current`); run `bio_enable` off the window's thread and change `Biometrics::seal`'s contract to "may ask"; on a first start with no `accounts.json`, delete every keychain item under the app's service (Apple) | | `apps/ally/src-tauri/src/lib.rs`, `commands.rs`; `crates/faro-ally/src/core.rs`, `types.rs`, `secrets.rs` | `cargo test` in the shell and the core; the keychain sweep against `MemorySecrets` | Sonnet |
| 13 | **Windows: Credential Manager** as the `SecretStore` (`CRED_PERSIST_LOCAL_MACHINE`, names `org.faro-project.ally/<key>`); the app's files in the local profile | | `crates/faro-ally/src/secrets.rs` (`cfg(windows)`), `apps/ally/src-tauri/src/lib.rs` | The store's shared test on `windows-2025`; ignored by default if the runner's session has no credential store | Opus |
| 14 | **Linux: the Secret Service** as the `SecretStore`, the stated fallback to the file, the choice recorded in `accounts.json`, and the commands the pages need to say which is in use and to move to the keyring | | `crates/faro-ally/src/secrets.rs`, `core.rs`, `types.rs`; `apps/ally/README.md` (the command table) | The store's test on `ubuntu-24.04` against `gnome-keyring-daemon` under `dbus-run-session`; the fallback rules with a fake bus | Opus |
| 15 | **Linux shell and CI:** the shell builds and tests on Linux; bundle targets `deb` and `rpm` with their dependencies and `.desktop` file (`x-scheme-handler/faro-ally`); autostart; an `ally.yml` job in an Ubuntu 22.04 container that lints, tests and builds both packages and checks their metadata | | `apps/ally/src-tauri/tauri.conf.json` (or `tauri.linux.conf.json`), `src/*.rs` where `cfg` is needed, `.github/workflows/ally.yml` | `cargo clippy`, `cargo test`; `dpkg-deb --info`, `rpm -qpR` on the outputs; installing the `.deb` in the container | Sonnet |
| 16 | **Arch package:** `PKGBUILD` (`faro-ally-bin`) repacking the release `.deb`, pinned by SHA-256; `.SRCINFO`; a CI job that runs `makepkg` and `namcap` in an Arch container on the `.deb` WP15 built | 15 | `apps/ally/linux/arch/`, `.github/workflows/ally.yml` | `makepkg`, `namcap`, installing it with `pacman -U` in the container | Sonnet |
| 17 | **Windows installer:** NSIS, `installMode: currentUser`, WebView2 by the embedded bootstrapper, the Start menu shortcut's AppUserModelID, `faro-ally://` under `HKCU`; the signing hook through `installers/windows/sign.ps1` (no provider yet: unsigned); a CI job that builds it and installs and uninstalls it silently | | `apps/ally/src-tauri/tauri.conf.json` (or `tauri.windows.conf.json`), `.github/workflows/ally.yml` | Silent install and uninstall on `windows-2025`; the registry key and shortcut are there, then gone | Sonnet |
| 18 | **`faro-ally://open`:** the parser (and its fuzz target), the per-run nonce, a `PendingLink::Open`, the core switching account, and the pages' confirmation screen and navigation to the member's feed | | `crates/faro-ally/src/link.rs`, `core.rs`, `types.rs`; a new `crates/faro-ally/fuzz`; `web/src/lib/platform/app.ts`, `web/src/routes-app/` | Unit tests, the fuzz target, `npm test` | Opus |
| 19 | **Desktop notification clicks:** macOS through `UNUserNotificationCenter` in the Swift library; Windows toasts with the link as a protocol launch; Linux's `default` action; all handing the link of WP18 to the core | 18 | `apps/ally/src-tauri/swift/`, `src/desktop.rs`, `Cargo.toml` | `swift test` for the Swift half; the toast XML and the D-Bus call by unit tests | Sonnet |
| 20 | **Shared package checks:** move `faro-service`'s package checks (the `.pkg`, the MSI, Authenticode) into a new crate both use; add a `.app` bundle check (`codesign`, Team ID, `spctl --type execute`, `Info.plist` version) and an NSIS `.exe` check (Authenticode, version resource) | | `crates/faro-service/src/update/`, a new `crates/faro-package-check`, `faro-platform-windows/src/authenticode.rs` | The moved tests still pass; the parsers of the tools' output, from recorded output | Opus |
| 21 | **Self-update, the check:** root 1 compiled in; the core's trust state; mirrors from its accounts' instances in turn; the person's channel; selection of `kind: ally` by the build's package kind; download with streaming verification; the attempts and rejections files | | `crates/faro-ally/src/update.rs` (new), `core.rs` | Against the real instance's mirror in-process, with throwaway keys (as `faro-service`'s tests) | Opus |
| 22 | **Self-update, installing:** the Mac swap or opening the `.dmg`; the Windows installer started detached; Linux saving the package and the command; Arch and the APK telling only; the pages' **Updates** card and restart question | 20, 21 | `crates/faro-ally/src/update.rs`, `apps/ally/src-tauri/src/`, `web/src/routes-app/`, Settings | The installers' decisions by unit tests with fake tools; nothing is installed in CI | Opus |
| 23 | **The release pipeline for the app:** `release.yml` builds the `.dmg` (signed when the identities exist), the NSIS installer (signed when a provider exists), the `.deb` and `.rpm`; `build-layout.sh` lists the `ally:*` targets; `third-party.sh` gains components for the app and the relay | 15, 17 | `.github/workflows/release.yml`, `release/build-layout.sh`, `release/notices/third-party.sh`, `release/test-release.sh` | A dry run (`dry_run=true`); `test-release.sh` with `ally` targets | Sonnet |
| 24 | **Windows Hello:** `hello.rs` implementing `Biometrics` with `KeyCredentialManager`, the `FAW1` envelope in Rust, the TPM check by attestation, error mapping (not found → invalidated); `bio_status` method `windows_hello` | 12, 13 | `apps/ally/src-tauri/src/hello.rs`, `lib.rs`, `Cargo.toml`; `crates/faro-ally/src/types.rs` | The envelope with a fake signer (sealing, opening, wrong context, wrong signature); it compiles and lints on `windows-2025`. Hello itself: W4 to W7 | Opus |
| 25 | **The pages on each platform:** the method names (`windows_hello`, `android_biometric`) in the system's words; on Linux no fingerprint choice, the form that makes keys always asking for a passphrase, and P21's offer; where the token is kept and the move to the keyring (WP14); the platform's words in `#place` where they differ | 14, 24 | `web/src/lib/keys/device-copy.ts`, `biometric.svelte.ts`, `web/src/lib/ui/MakeKeys.svelte`, Settings, `web/src/lib/platform/` | `npm test` for both builds, `npm run check` | Sonnet |
| 26 | **The Android project.** *Done (#386):* `tauri android init`, `gen/android` checked in as `org.faro_project.ally` (no `tauri.android.conf.json` was needed), the `faro-ally` intent filter, `singleTask`, and an APK in a release dry run. *Left:* `minSdk` 30 (it is 24), backups off; an `ally.yml` job on `ubuntu-24.04` building a debug APK for the emulator and `aarch64` | | `apps/ally/src-tauri/gen/android/`, `tauri.android.conf.json`, `.github/workflows/ally.yml` | The build; the manifest's intent filter, `allowBackup` and `minSdk` checked by a script; starting it in an emulator if the runner allows (KVM) | Sonnet |
| 27 | **Android Keystore plugin:** the Kotlin plugin with the secrets file (`secrets` key, no check) and the biometric copy (`FAN1`, Class 3, a check for every use, made useless by enrolment); the Rust side's `SecretStore` and `Biometrics` | 12, 26 | `apps/ally/plugins/keystore/` (new), `crates/faro-ally/src/android_bio.rs`, `apps/ally/src-tauri/src/lib.rs`, `Cargo.toml` | The envelope, the prompt's words and the plugin's answers with a fake Keystore (`cargo test -p faro-ally`); an instrumented test on the emulator for the Keystore, and the fingerprint through `adb emu finger touch` if CI can run it (otherwise N4, N5) | Opus |
| 28 | **Android push plugin:** the Kotlin half of `plugins/push`: `token { prompt }`, `POST_NOTIFICATIONS`, Firebase off until asked and set up from build-time options, `deleteToken()`, `onNewToken` and `onMessageReceived` reaching the core, the two channels; the Rust side's `PushTokens` for FCM | 26 | `apps/ally/plugins/push/android/` (new), `plugins/push/src/lib.rs`, `build.rs`, `apps/ally/src-tauri/src/lib.rs` | Builds with and without Firebase options; Kotlin unit tests; a build without options offers no push | Sonnet |
| 29 | **The relay's Android channel and tag** (P15, signed off 2026-12-12): `android.notification.channel_id` and `tag` from fixed values | | `relay/src/fcm.rs`, `relay/README.md` | The fake-Google tests check the new fields | Sonnet |
| 30 | **iPhone, what needs no phone:** a Simulator build job in `ally.yml` on `xcode-27`; the team id and the release `aps-environment` from build settings, not edits by hand; the export-compliance key in `Info.plist` | | `.github/workflows/ally.yml`, `apps/ally/src-tauri/gen/apple/project.yml`, `tauri.conf.json` | The Simulator build | Sonnet |
| 31 | **Guides:** ALLY-GUIDE.md's install sections for each platform (Linux: which package, the keyring note, no fingerprint), `apps/ally/README.md`'s building on Linux, Windows and Android, DEVELOPMENT.md's Faro Ally section | All above that have shipped | `docs/ALLY-GUIDE.md`, `apps/ally/README.md`, `docs/DEVELOPMENT.md` | | Haiku |

**Waves.** The first two need no real device and no external account; only the last needs either.

| Wave | Packages | Needs from outside |
|---|---|---|
| 1 | 12, 13, 14, 15, 17, 18, 20, 26, 30 | Nothing: each is independent of the others |
| 2 | 16, 19, 21, 23 (dry run only), 24, 27, 28 | Nothing |
| 3 | 22, 25, 29 | Nothing |
| 4 | The device checks (ALLY-APP.md §17.1), signing, the hosted relay, store submissions, then 31 | §10 |

The order inside a platform: Windows is 13 → 17 → 24 → 22; Linux 14 → 15 → 16 → 22; Android 26 → 27, 28; iPhone 12 → 30 → the device. Notification clicks (18, 19) and self-update (20 to 22) serve every computer.

---

## 10. What only a person can do

| What | Why |
|---|---|
| Sign off D1 to D8 and the `faro/push-send/v1` structure | Design and protocol decisions |
| Apple Developer account: the `org.faro-project.ally` App ID with Push Notifications, an APNs auth key, a team id in `tauri.conf.json` | Nothing reaches a real iPhone without them |
| A Firebase project, its client options and a service account (§10.1). *Done 2026-12-13: the test relay has the service account, and a build is given the client options as `FARO_ALLY_FCM_*`* | Android push |
| Host `faro-push-relay` at `push.faro-project.org` and publish who runs it and what it logs. *Hosted since 2026-12-13 as a test, for Android only. The note is not published* | The relay is a service with an operator |
| The key ceremony, and Apple and Windows signing in CI | An app the project hasn't signed gives none of what the design promises |
| A real iPhone and Android phone: push end to end, the sign-in link, cold-start links | The simulator can't receive real pushes |
| App Store and Play review | The notes must explain self-hosted instances and include a test instance |

### 10.1 External prerequisites, by platform (v2)

What the project has to get from outside before a feature can work for real, and what each blocks. None of it is needed for waves 1 to 3 of §9.1. The checks a person makes on each kind of device are ALLY-APP.md §17.1.

| Platform | Prerequisite | Blocks |
|---|---|---|
| **All** | Answers to the questions still open, O8 to O12 (ALLY-APP.md §19). P9 to P21, O7 and O13 were answered on 2026-12-12 | Starting the packages that depend on each |
| All | The key ceremony: root 1 committed as `release/update-root.json`, the targets and timestamp keys in CI (KEY-CEREMONY.md) | Self-update on every computer (WP21, WP22), any real release |
| All | `faro-project/updates` and `updates.faro-project.org` set up (DEVELOPMENT.md, "What to set up") | Publishing the app's update targets |
| All | A test instance on `https` with a real certificate and working email, reachable from phones, with a test account | Every phone check (I2 to I8, N3 to N8), the App Store's and Play's review notes |
| iPhone, Android | `faro-push-relay` hosted at `push.faro-project.org`, with a published note of who runs it and what it logs (§4.6). *Up since 2026-12-13 as a test, for Android only: no key for iPhones, and no note yet* | Push on both phones (I3, I4, I7, N6), and so phone alerts at all |
| **macOS** | Apple Developer Program membership; a Developer ID Application certificate and notary credentials imported into CI (DEVELOPMENT.md, "Apple signing", not working on hosted runners yet) | A signed, notarized `.dmg`; the keychain without prompts (M1); the Mac's self-update check (M4) |
| **Windows** | A code-signing provider (`FARO_WINDOWS_SIGNING`: SignPath Foundation or Azure Trusted Signing) and the signer requirement (`FARO_WINDOWS_SIGNER`); none is chosen yet | A signed installer, SmartScreen's trust (W1), the self-update check (W10). Windows Hello and Credential Manager don't need it |
| Windows | A Windows 10 22H2 PC and a Windows 11 PC, one with a TPM and a Hello fingerprint or face | W1 to W11, and so Windows Hello shipping at all |
| **Linux** | An AUR account for the project | Publishing `faro-ally-bin` |
| Linux | If O8 says yes: a repository signing key, kept like the release keys, and hosting | A signed apt and dnf repository |
| Linux | Ubuntu 22.04 and 24.04, Fedora and Arch with GNOME and KDE (virtual machines will do for most; one PC with an NVIDIA card) | L1 to L8 |
| **iPhone** | The same Apple membership; the App ID `org.faro-project.ally` with Push Notifications; development and distribution profiles; an APNs auth key for the relay; an App Store Connect record; the export-compliance answer | Running on a phone at all (I1), APNs (I3, I4), TestFlight (I7), the App Store |
| iPhone | A real iPhone with Face ID | I1 to I8 |
| **Android** | A Firebase project with the Android app `org.faro_project.ally`; its client options for the build (`FARO_ALLY_FCM_*`) and a service account for the relay (`relay/README.md` §7). *Done 2026-12-13* | Push on Android (N6) |
| Android | A Google Play Console developer account (an organisation account needs a D-U-N-S number; a new personal account must run a closed test with testers before production, by Play's rules when checked) | Play distribution |
| Android | Android developer verification of the project as the APK's developer, and the app registered with its signing certificate | The APK installing on certified phones where verification is enforced (N9) |
| Android | The app's signing key (and an upload key if O9 says two), made and kept like the release keys | Any APK or App Bundle that can be updated later |
| Android | A phone with Android 11 or 12 and a current one, with a Class 3 fingerprint; a phone without Google Play services | N1 to N9 |

---

## 11. Status

As of 2026-12-07, rechecked on 2026-12-09 for v2: nothing was built between the two dates, and the one change below is that `ally.yml` has since run. "Tested" means automated tests that pass on a Mac; "run by hand" means a person or a script drove the real thing once. Nothing here is signed, published or hosted.

| WP | State | Not checked, or not built |
|---|---|---|
| 1 App sign-in, app sessions, session list | Built and tested (`server/tests/app_sessions.rs`). Run by hand: the core signed in to a local instance over HTTP | |
| 2 `GET /v1/ally/summary` | Built and tested (`server/tests/ally_summary.rs`) | |
| 3 Push on the instance | Built and tested with a recording sender (`server/tests/push.rs`) | No instance has sent to a relay over a network |
| 4 The relay | Built and tested: 76 tests, with fake Apple and Google endpoints | Real APNs and FCM. Since 2026-12-13 the image in `deploy/push-relay/` has been built once (arm64 Linux) and answers `/healthz` at `push.faro-project.org`, with an FCM service account and no APNs key. No send has gone through it |
| 5 `faro-update` | Built and tested: an unknown kind is skipped, the signer refuses one, `ally` is a kind | No release of any kind is published |
| 6 The core | Built and tested: 26 tests against the real instance and the real relay in-process. The keychain store's test is ignored by default and was run once on macOS | Windows Credential Manager, the Linux Secret Service and Android Keystore storage aren't built: a per-user file holds the token there (WP13, WP14, WP27) |
| 7 The pages | Built. `npm test`, `npm run check`, lint, and both builds pass | The app's pages were looked at on one Mac and one simulator, not across screen sizes |
| 8 The shell, desktop | Builds on a Mac, debug and as a release `.app`. A development build was run by hand against a local instance: the pages render with the signed-in account, and from inside the window other plugins' commands, `fetch` to any site, `eval`, outside frames, an admin path and a `file:` link were all refused | Windows: `ally.yml` now runs and passes on `windows-2025` (format, lint, tests), but no installer is built and the app has never been started on Windows. Linux: nothing (no bundle target, no CI job). The release build has never been started. A link reaching the bundled app, notifications and start at sign-in were not exercised. Signing and notarization. Self-update isn't built |
| 9 The shell, iPhone | Builds for the Simulator with the push plugin. Started in an iPhone 17 simulator (iOS 27.2): the accounts page renders, and iOS offers a `faro-ally://` link to the app | The link past iOS's own prompt; sign-in; the push plugin at run time (it adds two methods to the app delegate, and that has only been compiled); a real iPhone; APNs. No team id is set |
| 10 The shell, Android | The Android project (`src-tauri/gen/android`) is generated and checked in, and builds as a debug and a release APK. A development build was run in an Android 16 emulator against a local instance: the accounts page, adding the instance, signing in with a pasted link and the signed-in pages work, the session lasts past a force-stop, and Android resolves `faro-ally://` to the app. A release dry run's draft has a release APK signed with a throwaway key | The FCM plugin (WP28) compiles in CI and has never run on a phone or in an emulator, so no push has been tried on Android. A link reaching the app from outside; a real phone; Android Keystore storage (the token is in a file only the app can read); a real signing key. Not in `ally.yml`. The biometric unlock (WP27's first half) is written and has never run. What is left is WP27's secrets file, and running WP26 to WP28 on a phone (§9.1) |
| 11 Docs | Written: ALLY-APP.md v0.2, PROTOCOL.md §14, SELF-HOSTING.md, the privacy notice template, STATUS.md, DEVELOPMENT.md, ARCHITECTURE.md §4.6. ALLY-APP.md v0.3 and this plan's v2 (2026-12-09): the design for the five platforms | `faro/push-send/v1` and D1 to D8 are not signed off (§10). v0.3's P9 to P21 were signed off on 2026-12-12 |
| 12 to 31 The five platforms (§9.1) | **Written on branch `parity-ally`, not yet released or run on a device.** Done in code and tests (workspace tests pass): WP12 (store `clear`, the place a secret is kept, `Biometrics` takes the account and can `discard`, the link the app was started with is read, a link delivered twice is handled once), WP13 (Credential Manager store; its ignored test passes on this Windows PC), WP14 (Secret Service store with the fallback rules, tested with a fake keyring; the real one only in CI), WP18 (`faro-ally://open`, with its confirmation page), WP24 (Windows Hello: the envelope is tested; the Windows code compiles only in CI), WP29 (relay: FCM channel and tag). Configs and CI written, not yet run: WP15, WP16, WP17, WP23, WP26 (minSdk 30, backups off, iOS `APS_ENVIRONMENT`), WP30 (fuzz target). The shell compiles, passes clippy and its 5 unit tests on Windows. Partly done: WP25 (the method names and the `secrets` calls are in the pages' platform layer; no page uses them yet: no Linux form for keys that always ask, no move-to-keyring button) and WP31 (the app README and DEVELOPMENT.md; not ALLY-GUIDE.md). **Written on 2026-12-13, compiled in CI and never run on a device:** WP28, the FCM plugin: `token`, `forget` and `watch`, Firebase started from build-time options, the two channels; its Kotlin unit tests pass in CI, and the core's `PushTokens::forget` is tested. **Written on 2026-12-14, never compiled outside CI or run on a device:** WP27's biometric half: the Kotlin plugin `apps/ally/plugins/keystore` (the Class 3 key per account, `BiometricPrompt` with a `CryptoObject`), and `faro_ally::android_bio` (the `FAN1` envelope, the prompt's words, what each answer means), tested with a fake Keystore; every `bio_*` command runs off the window's thread; the pages name the check and where the copy is kept in each system's words. **Not done:** WP19 (notification clicks), WP20 to WP22 (self-update), WP27's secrets file (the token is still in a file only the app can read) | Everything not listed as done |

Also open:

- `release/notices/third-party.sh` has no component for the relay or the app, so neither has a third-party notices file yet (WP23). `cargo deny` covers both: the relay as a workspace member, the shell's own lock file (`apps/ally/src-tauri/Cargo.lock`) as a second run in `ci.yml`. Licences, bans and sources pass for both.
- The shell's lock file is separate from the workspace's. `rustls` is pinned in it to the workspace's version by hand.
- The notification plugin's own page script asks a command the window isn't allowed (`is_permission_granted`), so every page load logs one refusal. Harmless; see `apps/ally/README.md`.
