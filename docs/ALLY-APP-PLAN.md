# Faro Ally: implementation plan

**Status:** Plan, v1 (2026-12-07). §11 says what of it is built and what isn't.
**Implements:** [ALLY-APP.md](ALLY-APP.md), the design. Where the two differ, this page is newer, and §1 lists each difference.
**Needs sign-off before a release:** the decisions in §1, the new signed structure in §4.3, and everything §11 marks as unverified.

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

Still open, and not decided here: O1 (the member's pages and the name), O5 (asking the project for updates directly), O6 (passkeys). O3 (unlocking with Touch ID or Face ID) was decided after this plan, as the person's choice: ALLY-APP.md §9.3. Windows Hello and Android's prompt are not built.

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

**The instance sends only to the relay in its own configuration.** A client never names a URL.

**When.** Wherever the notifier is about to send an immediate email (`notify::send_immediate`), it first pushes to that recipient's registrations, once per notification (`pushed_at`). So push follows the email's rules exactly: preferences, quiet hours, the two-minute merge window and the tamper floor. It doesn't depend on the email succeeding, so an SMTP outage no longer silences the phone. Digests don't push.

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
| `secrets` | `SecretStore`: the OS keychain (Apple, Windows), a `0600` file elsewhere and in tests |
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

Tauri 2.13. One project for macOS, Windows, iPhone and Android.

- **Commands** are thin calls into the core. `build.rs` lists them, and the one capability file allows only those, plus `deep-link:default`, `notification:default` and nothing from the file-system, shell or HTTP plugins.
- **CSP:** `default-src 'self'; script-src 'self'; style-src 'self'; connect-src ipc: http://ipc.localhost; img-src 'self' data: blob:; object-src 'none'; base-uri 'none'; form-action 'none'`. Tauri adds the hash of SvelteKit's inline bootstrap script at build time. `freezePrototype` is on.
- **The window** only ever shows the app's own pages (`on_navigation`). A link that leaves goes to the system's browser through `open_external`, which opens `https:`, `mailto:`, and one link of Faro's own client: the `faro://enroll` link a member makes on Computers, so **Open in Faro** works on the computer being added. The core takes that link only in the exact form the client's parser does, with the member key's fingerprint and nothing extra (`link::external_url`). Nothing else leaves.
- **The session token** is in the keychain on a Mac and an iPhone. On Windows, Linux and Android it is in a file only the user can read, until those get their own keystores.
- **Links:** `tauri-plugin-deep-link` for `faro-ally://`, with `tauri-plugin-single-instance` on the desktop so a second copy hands the link to the first.
- **Desktop only:** **Open at login**, the two-minute poll while running. No tray or menu-bar item: on a Mac the app runs on in the Dock with its window closed, and on Windows closing the window quits it.
- **Phones:** poll when the app comes to the front. Push is the only thing that reaches a phone whose app isn't open.
- **The iOS push plugin** (`apps/ally/plugins/push`): Tauri has no remote-push support (its pull requests #11652 and tao #1015 are unmerged), so a small Swift plugin asks for permission, calls `registerForRemoteNotifications`, adds the two delegate methods to tao's app delegate at run time and returns the token. It displays nothing itself: the system shows the relay's sentence.
- **Identifiers:** `org.faro-project.ally` (Apple, Windows), `org.faro_project.ally` (Android, which allows no hyphen).

---

## 8. Updates

- `faro-update`: a target of a kind this build doesn't know is skipped, not fatal, and the signer refuses to sign one. `ally` becomes a kind. Pinned by a test. This must ship in the first real client release, with or without Faro Ally.
- The desktop app's own update check and install (ALLY-APP.md §13.2) is Phase 6.
- Phones: the store.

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

Phases: **1** WP 1, 2, 3, 5 (useful to the web app alone). **2** WP 4, 6. **3** WP 7, 8. **4** WP 9. **5** WP 10. **6** desktop self-update, packaging, signing, store submissions.

---

## 10. What only a person can do

| What | Why |
|---|---|
| Sign off D1 to D8 and the `faro/push-send/v1` structure | Design and protocol decisions |
| Apple Developer account: the `org.faro-project.ally` App ID with Push Notifications, an APNs auth key, a team id in `tauri.conf.json` | Nothing reaches a real iPhone without them |
| A Firebase project and `google-services.json` | Android push |
| Host `faro-push-relay` at `push.faro-project.org` and publish who runs it and what it logs | The relay is a service with an operator |
| The key ceremony, and Apple and Windows signing in CI | An app the project hasn't signed gives none of what the design promises |
| A real iPhone and Android phone: push end to end, the sign-in link, cold-start links | The simulator can't receive real pushes |
| App Store and Play review | The notes must explain self-hosted instances and include a test instance |

---

## 11. Status

As of 2026-12-07. "Tested" means automated tests that pass on a Mac; "run by hand" means a person or a script drove the real thing once. Nothing here is signed, published or hosted.

| WP | State | Not checked, or not built |
|---|---|---|
| 1 App sign-in, app sessions, session list | Built and tested (`server/tests/app_sessions.rs`). Run by hand: the core signed in to a local instance over HTTP | |
| 2 `GET /v1/ally/summary` | Built and tested (`server/tests/ally_summary.rs`) | |
| 3 Push on the instance | Built and tested with a recording sender (`server/tests/push.rs`) | No instance has sent to a relay over a network |
| 4 The relay | Built and tested: 76 tests, with fake Apple and Google endpoints | Real APNs and FCM. The image in `deploy/push-relay/` has never been built. It isn't hosted |
| 5 `faro-update` | Built and tested: an unknown kind is skipped, the signer refuses one, `ally` is a kind | No release of any kind is published |
| 6 The core | Built and tested: 26 tests against the real instance and the real relay in-process. The keychain store's test is ignored by default and was run once on macOS | Windows Credential Manager and Android Keystore storage aren't built: a per-user file holds the token there |
| 7 The pages | Built. `npm test`, `npm run check`, lint, and both builds pass | The app's pages were looked at on one Mac and one simulator, not across screen sizes |
| 8 The shell, desktop | Builds on a Mac, debug and as a release `.app`. A development build was run by hand against a local instance: the pages render with the signed-in account, and from inside the window other plugins' commands, `fetch` to any site, `eval`, outside frames, an admin path and a `file:` link were all refused | Windows (`ally.yml` is written and has never run). The release build has never been started. A link reaching the bundled app, notifications and start at sign-in were not exercised. Signing and notarization. Self-update isn't built |
| 9 The shell, iPhone | Builds for the Simulator with the push plugin. Started in an iPhone 17 simulator (iOS 27.2): the accounts page renders, and iOS offers a `faro-ally://` link to the app | The link past iOS's own prompt; sign-in; the push plugin at run time (it adds two methods to the app delegate, and that has only been compiled); a real iPhone; APNs. No team id is set |
| 10 The shell, Android | The Android project (`src-tauri/gen/android`) is generated and checked in, and builds as a debug and a release APK. A development build was run in an Android 16 emulator against a local instance: the accounts page, adding the instance, signing in with a pasted link and the signed-in pages work, the session lasts past a force-stop, and Android resolves `faro-ally://` to the app. A release dry run's draft has a release APK signed with a throwaway key | There is no FCM plugin, so no push: the core gets no push address off iOS. A link reaching the app from outside; a real phone; Android Keystore storage (the token is in a file only the app can read); a real signing key. Not in `ally.yml` |
| 11 Docs | Written: ALLY-APP.md v0.2, PROTOCOL.md §14, SELF-HOSTING.md, the privacy notice template, STATUS.md, DEVELOPMENT.md, ARCHITECTURE.md §4.6 | `faro/push-send/v1` and D1 to D8 are not signed off (§10) |

Also open:

- `release/notices/third-party.sh` has no component for the relay or the app, so neither has a third-party notices file yet. `cargo deny` covers both: the relay as a workspace member, the shell's own lock file (`apps/ally/src-tauri/Cargo.lock`) as a second run in `ci.yml`. Licences, bans and sources pass for both.
- The shell's lock file is separate from the workspace's. `rustls` is pinned in it to the workspace's version by hand.
- The notification plugin's own page script asks a command the window isn't allowed (`is_permission_granted`), so every page load logs one refusal. Harmless; see `apps/ally/README.md`.
