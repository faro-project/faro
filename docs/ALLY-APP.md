# Faro Ally: a desktop app for allies

**Status:** Design, v0.2 (2026-12-07). In development, not released; [ALLY-APP-PLAN.md](ALLY-APP-PLAN.md) says what is built.

> **v0.2 (2026-12-07).** The implementation plan, [ALLY-APP-PLAN.md](ALLY-APP-PLAN.md), changes three things from this design. Where the two differ, the plan is newer. (1) **Phones are in scope:** Faro Ally also ships for iPhone and Android (D1). (2) **Push exists,** through an opt-in relay the project runs, off unless the operator and the ally both turn it on, and it carries no words (D2 to D4). (3) **The app has one account active per window** at a time, not several at once (D5). The rest of this document is as written in v0.1, so some sections (the phrases about a desktop-only app, polling only, and "several accounts" in one window) are older than the plan.
**Replaces:** "Faro Ally desktop app" in [ARCHITECTURE.md §13](ARCHITECTURE.md#13-roadmap) Phase 2, and fills in mitigation (b) of [§5.3](ARCHITECTURE.md#53-trusting-the-instance-operator) and the multi-instance note in [§6](ARCHITECTURE.md#6-reports-and-the-ally-experience).
**Builds on:** the web app (`web/`, [DEVELOPMENT.md](DEVELOPMENT.md#the-web-app)), which it ships unchanged in meaning; the signed update channel ([PROTOCOL.md §8](PROTOCOL.md#8-updates)); email sign-in links (`server/src/api/auth.rs`).
**Waits on:** the key ceremony ([KEY-CEREMONY.md](KEY-CEREMONY.md)) and Apple signing in CI ([DEVELOPMENT.md](DEVELOPMENT.md#what-to-set-up-before-the-first-real-release)). Neither is done, and an app that isn't project-signed gives none of what this document promises.

---

## 1. Summary

An ally reads reports in the web app, which is JavaScript their instance serves. Whoever runs the instance can change that JavaScript and take the ally's keys, and nothing built today stops it ([STATUS.md](STATUS.md#what-this-means-for-security)).

**Faro Ally** is the same web app, packaged as a desktop app that the project signs. The pages come from inside the app, never from the instance. The instance supplies data only: ciphertext, signed headers and metadata, which the pages already treat as untrusted.

It is a second app, not a new part of the Faro client, and it lives in this repository (§5). It adds three things the web app can't offer:

1. **Code the operator can't change.** The pages and the crypto are in a project-signed bundle, updated through the project-signed update channel.
2. **Several instances in one place.** An ally with accounts on two instances can switch between them in one app. (The plan, D5, keeps one account active per window at a time.)
3. **Alerts on the desktop** while the app is running, with the same content-free words as the emails. Email stays as it is.

The web app stays, and stays complete. Nobody has to install Faro Ally to be an ally.

---

## 2. What exists, and what is missing

| Piece | Today | For Faro Ally |
|---|---|---|
| Ally pages (`/supporting`, the feed, reports, safety codes, settings) | Built, in `web/` | Reused as they are |
| Reader-side crypto and checks (`web/src/lib/crypto`, `keys`, `feed`) | Built: a TypeScript port of `faro-crypto`, checked against shared vectors in both directions | Reused as it is. No second implementation |
| How pages reach the API | `fetch` to the page's own origin, with the session cookie (`web/src/lib/api.ts`) | Missing: the app's pages have no instance origin. They need a transport that names an account (§6.2) |
| Sign-in | An emailed link that gives **the browser** a cookie: `HttpOnly`, `SameSite=Strict`, `__Host-` | Missing: a way for an app to hold a session (§8) |
| Cross-origin API use | Refused: no CORS, and cookie-bearing unsafe requests must be same-origin (`server/src/csrf.rs`) | Unchanged. The app's requests come from Rust, carry no cookie and need no CORS (§6.2) |
| Rollback checkpoints and "verified" marks | `localStorage`: per browser, and lost when browsing data is cleared (`storage.ts`, `keys/manifest-trust.ts`, `roster-sync.ts`, `keys/verified.ts`) | Kept in the app's own files, per account (§9.2) |
| More than one instance | One account per instance, one browser tab each | Missing: an account list (§7) |
| Notifications | Email only. Web Push is planned and not built | Local notifications from a poll (§11); on a phone, push through the project's opt-in relay (plan §3.6, §4) |
| A desktop app shell | None. `apps/` holds `ios` and `android`; the tray app in ARCHITECTURE.md §3.1 was never built | New: `apps/ally` (§6) |
| Project-signed desktop releases | The pipeline exists (`release.yml`); no real signed release has been published | The same pipeline, with new targets (§13) |

The first row is why this is a packaging project and not a new client. The work is in rows three, four and the last three.

---

## 3. Goals and non-goals

### Goals

1. **An ally can read reports without running code from their instance.**
2. **One app for every instance** the person has an account on.
3. **Desktop alerts** for urgent items while the app runs, with nothing in them the email wouldn't say.
4. **The same words and the same checks as the web app.** One source for the pages, one for the crypto. A feature added to the ally pages reaches both.
5. **Updates the project signs,** verified on the ally's computer, as the Faro client's are.

### Non-goals

- **Replacing the web app.** It stays the way most allies start, and the only way on a phone or a computer the app doesn't support.
- **Phones, in this document.** v0.1 left them out (§17, §18 O4). The plan (D1) puts iPhone and Android in, from the same Tauri project and Rust core.
- **Push notifications, in this document.** They need a key only the project holds, and so a project-run relay ([IOS.md §10.1](IOS.md#101-liveness-without-push)). v0.1 left this out. The plan (D2 to D4) adds an opt-in relay, `faro-push-relay`, whose pushes carry two fixed sentences and nothing else.
- **The admin console and first-run setup.** They stay on the web.
- **Anything a member's device does.** The app doesn't capture, block, enroll or send heartbeats. It is a reader.
- **Federation.** One account per instance, as decided ([ARCHITECTURE.md §14](ARCHITECTURE.md#decisions)). The app holds several accounts. It doesn't join them.
- **New cryptography.** No new key or format for reading reports. (The plan adds one signed structure, an instance's push send, `faro/push-send/v1`; it has nothing to do with reading.)

---

## 4. Principles (invariants)

These add to DEVELOPMENT.md's invariants and would join that list when Phase A ships.

1. **No code from an instance.** The window loads only files from the app's bundle. It never navigates to an instance, never loads a script, style, font or frame from one, and has no `eval` and no WebAssembly.
2. **An instance is data, and data is untrusted.** Everything an instance returns is checked as the web app checks it today (PROTOCOL.md §3.5). Instance text is shown as text.
3. **Instances don't meet.** Nothing from one instance is ever sent to another: no token, no key, no id, no member name.
4. **Private keys and passphrases never leave the app,** and the session token never enters the window (§6.2).
5. **The project signs it, not the instance** (DEVELOPMENT.md invariant 5). The app verifies updates against the root it shipped with. It never installs anything on an instance's word.
6. **Notifications say that, never what.** A desktop notification carries what the email carries and nothing decrypted.
7. **The app can't weaken an alert.** It changes nothing about who is emailed or when. Turning the app's notifications off is a setting on that computer.
8. **Same rights as the web.** The app's session can do what a browser session can, and no more. The server doesn't trust the app for anything.

**What this does not fix.** Trust moves from the operator to the project: someone who controls the project's release keys or pipeline can ship a bad app, as they can ship a bad client. It doesn't protect against malware on the ally's computer. And an account is still as strong as its mailbox ([ARCHITECTURE.md §9](ARCHITECTURE.md#9-security-considerations)).

---

## 5. A separate app, in this repository

### 5.1 Two apps, not one

Faro Ally is its own app, with its own bundle id (`org.faro-project.ally`) and name.

- **On a computer there is no member app to add it to.** The member side is a root service and a session agent. The agent runs in every OS account's session, can't be quit, and holds as little state as possible (ARCHITECTURE.md §3.1). It is the wrong process to hold an ally's keys or show someone else's reports.
- **An ally is often not a member.** They shouldn't install a monitoring client, with its service, its permissions and its notices, to read a friend's reports.
- **A member's computer enrolls with one instance.** An ally may have accounts on several.
- **They ship differently.** The client is installed by an administrator and updated by a root service. Faro Ally is one user's app.

Someone who is both runs both. The status menu's **Open Faro** keeps opening the web app.

### 5.2 One repository

`apps/ally` and a new crate sit beside everything else.

- **The pages and the crypto are here.** A second repository would copy `web/` or publish it as packages for one consumer.
- **Protocol changes stay in one PR:** `faro-proto`, the server, the web pages and the app together, tested against the real server in-process as `faro-mobile` and `faro-service` are.
- **The release machinery is here:** the update keys, `release.yml`, the notices, `cargo-deny` and the CLA check.
- **The licence and the name are settled here** (AGPL-3.0-or-later, the CLA, the "Faro" mark for official builds, ARCHITECTURE.md §11).

The cost is CI time, which a path-filtered workflow covers, as `android.yml` does.

---

## 6. The shell

### 6.1 Shape

A [Tauri 2](https://v2.tauri.app/) app: a Rust process and one window that shows the system's web view (WKWebView on a Mac, WebView2 on Windows). Tauri is MIT or Apache-2.0, which `deny.toml` allows. Use 2.11.1 or later: an origin-confusion flaw on Windows and Android (CVE-2026-42184) is fixed there.

| Part | Runs | Holds |
|---|---|---|
| **The pages** | In the window | The SvelteKit build of `web/` for the app (§6.3). Unlocked keys, in memory, as in a browser tab |
| **The core** (`crates/faro-ally`) | In the Rust process | The account list, session tokens (in the OS keychain), every network request, the poller, the update check, the local store |
| **The shell** (`apps/ally/src-tauri`) | In the Rust process | The window, the `faro-ally://` handler, notifications. As thin as possible |

Everything that can be tested without a window is in the core, which is an ordinary workspace crate. The shell is **not** a workspace member: CI runs `cargo clippy` and `cargo test` over the whole workspace on every runner, and on the Linux one a Tauri crate needs the system's web view libraries. It has its own lock file and its own workflow.

### 6.2 The window can't reach the network

The pages make no network requests themselves. `web/src/lib/api.ts` gets a transport: in a browser it is today's `fetch`; in the app it calls the core.

```
api(account, method, path, body) -> { status, headers: { retry-after }, body }
```

- **The core adds the session token.** The pages never see it, so a rendering bug can't take a session.
- **Paths are an allowlist:** `/.well-known/faro` and the `/v1/` routes a signed-in person uses. Never `/admin/api/`, `/v1/setup`, or a device's own route. (`POST /v1/devices/{id}/endorse` is a member's request, approving their own computer, and is allowed by its whole path.)
- **The host is the account's,** fixed when the account was added. A page can't name another host.
- **Blobs and the instance logo** come the same way, as bytes.
- **TLS** is `reqwest` on rustls with the OS trust store, the stack every Faro client uses (DEVELOPMENT.md, "Dependency notes"), so an instance on a locally installed CA works. `https` only, except `localhost` in a `dev` build.

So the window's Content Security Policy allows the bundle and Tauri's own IPC, and nothing else: no remote origin in any directive, no inline script beyond what the build hashes, no `'unsafe-eval'`, no `'wasm-unsafe-eval'`. Only this app's commands are in the window's capability. No shell, file-system or HTTP plugin is.

Links to anywhere else (an instance's privacy notice, a support address) open in the system browser, `https` and `mailto` only. One more link leaves, to Faro's own client: the enrollment link on Computers (`faro://enroll`), checked by the core and opened by its own button.

### 6.3 One source, two builds

The app's pages are built from `web/` with `FARO_TARGET=app`, into `web/build-app`. The differences live behind one module (`web/src/lib/platform`), not scattered through pages:

| | Browser build | App build |
|---|---|---|
| Transport | `fetch`, same origin, cookie | The core's `api` command, by account |
| Checkpoints, verified marks, pending invite | `localStorage` (`lib/storage.ts`) | The core's store, per account (§9.2) |
| Which instance | The page's origin | The account picked in the app |
| Routes | All | No `/setup`, no `/admin`. Pages not offered show **Open on the web** |
| Chrome | Header and footer | Adds the account switcher (§7) |

`npm test` runs for both targets. The branding test (`BRANDING_FILES`, no `{@html}`) covers the app's files too.

---

## 7. Accounts and instances

**Adding an account.** The person types their instance's address, or opens a link that carries it (§12). The app fetches `/.well-known/faro` and shows the instance's name and address to confirm, as the agent does before enrolling. It then records the `instance_id` and `identity_pubkey`. If either later changes, the app stops using the account and says so. It doesn't carry on quietly.

**Several accounts.** Each account is one person on one instance: its own session, its own keys, its own passphrase (if it has one), its own lock. The home page lists everyone the person supports, grouped under the instance's name. A feed item always shows which instance it came from.

**Instances stay apart** (§4 principle 3). The web gives each instance its own origin, and the app gives that up, so the separation is by construction instead:

- the core fixes the host of every request from the account, never from the page;
- the local store is one file per account;
- the keyring is per account, and unlocking one account unlocks only that one, even when the passphrases are the same;
- instance text (its name, a welcome line, member and device names) is shown as text and labelled, as branding already is.

**Removing an account** signs the session out on the instance, then deletes the token and the account's local store.

**Deleting an account** (on the instance, from Settings) needs a sign-in within the last 10 minutes (ARCHITECTURE.md §12). The pages can't ask for a browser's sign-in link, so "Confirm it's you" is the app's own sign-in again, for the account that is open: the core takes the new session, ends the one it replaces, keeps the person's counts, and leaves push on (the next poll registers the phone for the new session). The page then goes back to the card in Settings.

---

## 8. Signing in

The app holds a **session token** instead of a cookie. It is the same thing on the server: a random 256-bit value, stored as a keyed hash, tied to one user.

### 8.1 The flow

```text
app                                   instance                         browser (the person's email)
verifier = 32 random bytes
POST /v1/auth/app/start
  { email, challenge: BLAKE3(verifier),
    label: "Faro Ally on Sam's Mac" } ─▶ same answer whether or not
                                         the account exists; emails
                                         the usual link ───────────────▶ /auth/verify#token=T
                                                                        POST /v1/auth/magic-link/verify
                                       ◀──────────────────────────────── { token: T }
                                         409 app_sign_in { label } ────▶ "This link signs in Faro Ally
                                         (no cookie is set)              on Sam's Mac."  [Open Faro Ally]
  ◀──────────────────── faro-ally://signin?i=<instance>#t=T ────────────
POST /v1/auth/app/finish
  { token: T, verifier } ─────────────▶ checks T, and that
                                         BLAKE3(verifier) is the
                                         challenge it was asked with
  ◀── { session_token, user }
```

- **The link only works in the app that asked.** `finish` needs the verifier, which never left that app. Someone who starts a sign-in for another person's address gets nothing: the token goes to that person's mailbox, and their app has no matching verifier. A program that grabs the `faro-ally://` link has `T` and no verifier.
- **The app accepts a sign-in link only for a sign-in it started,** to the same instance, within the link's 15 minutes. Any other `faro-ally://signin` link is ignored.
- **The link doesn't sign the browser in.** A token asked for by an app is refused by `magic-link/verify` with `app_sign_in`, and the page offers the button instead.
- **The label is the app's word.** The page shows it as such ("the app calls itself…"). It is for the person to recognise, and nothing checks it.
- **Rate limits, the 15-minute life and the one use** are the magic link's own.
- **The same computer.** The email has to be opened on the computer the app is on, as today's link has to be opened in the same browser (ALLY-GUIDE.md §2). §18 O2 asks about a typed code for the other case.

### 8.2 App sessions

`sessions` gains `kind` (`browser` or `app`) and `label`.

- **Sent as** `Authorization: Bearer <token>`. A bearer request carries no cookie, so `csrf.rs` has nothing to check and needs no change. The cookie extractor refuses an `app` token and the bearer extractor refuses a `browser` one.
- **Lifetime:** 90 days from last use (§18 P4). A browser session keeps its 30 days.
- **Not for the admin console.** `/admin/api/` refuses app sessions (§18 P5).
- **Listed and revocable.** Settings gains **Where you're signed in**: each session's kind, label, when it started and when it was last used, with **Sign out**. `GET /v1/me/sessions`, `DELETE /v1/me/sessions/{id}`. This is new for browser sessions too.
- **Recent sign-in** checks (deleting an account) read the session's start time, as now.
- **Disabling or deleting an account** ends its app sessions with its browser sessions.

Passkeys, when they are built, will need their own answer for an app (§18 O6).

---

## 9. Keys and local state

### 9.1 Keys

An account has one key set, whatever the person does on the instance (PROTOCOL.md §4.3). In the app there is no separate ally key.

- The wrapped copies come from the instance (`wrapped_keys`: the seed under the recovery code and, if there is one, under a passphrase). The passphrase and the recovery code are the ones the person already has, and work in the web app and the app alike. A browser can also keep a passkey copy (PROTOCOL.md §4.3); the app doesn't offer it, because it has its own device copy (§9.3).
- The pages unwrap them and hold the keys in memory (`keyring.svelte.ts`): forgotten on **Lock**, on quitting, and after a time without use that the person chooses (§9.5; 30 minutes unless they change it). They are never written to disk and never handed to the core, with one exception the person chooses: unlocking with a fingerprint or face (§9.3).
- The checks after unlocking are the web app's: both public keys derived from the seed must be the stored ones, and the stored binding must verify.
- **Another device can give the app the keys** (PROTOCOL.md §4.4). The pages offer **Get my keys from another device** and **Send my keys to another device**, with six digits typed on the receiving side. The recovery code is then needed only when no device holds them.
- **Replacing lost keys** (Settings, **Replace lost keys**, after a fresh sign-in) is the web app's page unchanged (PROTOCOL.md §4.3). It costs more than it did for an ally alone: every person linked with the account approves again after comparing a new safety code, and every device the account has enrolled is removed and has to be enrolled again. The device copy of the old keys is refused and deleted the next time it is used.

Keeping the app running for days doesn't keep keys unlocked, unless the person chose that (§9.5). The poller (§11) needs no key: it reads metadata.

### 9.2 The local store

The web app keeps two things in `localStorage` that matter for trust, and says itself that it is "a convenience only":

| What | Why it matters |
|---|---|
| Recipient-manifest (for each member and signing key) and group-roster checkpoints | They stop an instance serving an older signed list (a rollback). Clearing browsing data forgets them |
| The pending invitation | Carries an invitation across sign-in |

The marks of who compared a safety code with whom are not kept here: they are signed `PersonEndorsement`s kept by the instance, so every device of the person sees them (PROTOCOL.md §5.2).

In the app these live in one file per account in the app's data directory, written by the core (atomically, and readable only by the user). They survive what clears a browser, so a rollback or a changed key is caught months later, not only until the next cleanup.

The store also pins, per account, the `instance_id`, the `identity_pubkey` (§7) and the person's own public keys as first seen.

Nothing decrypted is ever stored. Decrypted items live in the window's memory and go when the keys do.

### 9.3 Unlocking with a fingerprint or face

On a Mac with Touch ID, an iPhone or an iPad, a person can choose to unlock their keys with Touch ID or Face ID instead of typing the passphrase (decision O3). It is off until they turn it on, for each account and each device, and it means **a copy of the account's keys is kept on the device**: one copy for each account. The passphrase, if there is one, and the recovery code keep working, and the idle lock (§9.5) is the same however the keys were unlocked.

**What is kept.** The account's 32-byte seed (PROTOCOL.md §4.3), from which both keys are derived, encrypted to a P-256 key made in the device's Secure Enclave, in an envelope:

```text
"FAB1" | u16 length | the enclave key's blob | ephemeral P-256 public key (65 bytes) | ChaCha20-Poly1305 box
```

The box's key is HKDF-SHA256 over the ECDH secret of the ephemeral key and the enclave key, with both public keys and the context in its info. The context is also the box's associated data: the instance id, the app's account and the person's user id. So an envelope opens only for the account and person it was made for.

The envelope is kept in the system's keychain, with the session token, one for each account. Only builds that keep their secrets in the keychain offer this at all: a development build, which uses a file, does not.

**What protects it.** The enclave key never leaves the Secure Enclave; its "blob" is usable only by that enclave. Its access control is `kSecAttrAccessibleWhenUnlockedThisDeviceOnly` with `.privateKeyUsage` and `.biometryCurrentSet`:

- It works on this device only, and only while the device is unlocked.
- Every use needs a match against the fingerprints or face enrolled **when the key was made**. The enclave checks that itself, so no code in the app can skip it.
- There is no passcode or password fallback.
- Enrolling another fingerprint or face, or removing them all, makes the key useless for good. The app then deletes the envelope and asks for the passphrase, or the recovery code if there is no passphrase.

Sealing uses only the public key, so turning it on asks nothing. Opening asks every time; nothing is cached between unlocks.

A keychain item with biometric access control would be the more usual design. On a Mac it needs a keychain access group, which only a signed build has, so an unsigned build is refused (`errSecMissingEntitlement`). An enclave key needs no entitlement, and the guarantee is the same one: the enclave releases nothing without the match.

**What the pages check.** What comes out of the envelope becomes the unlocked keys only if it is a seed whose keys are the ones the instance has for the person, by the same check any unlock passes (`fromSeed` in `web/src/lib/keys/unlock.ts`, called by `keysFromCopy` in `device-copy.ts`). A copy of keys that were since replaced is refused and deleted.

**When the copy is deleted.** When the person turns it off (Settings); on sign-out; when the account is removed; when the app learns its session was ended elsewhere; when someone else signs in to that account in the app; when the enclave key no longer opens it; and when it isn't of the person's current keys, which is what replacing the keys does to it. Signing in again as the same person (**Confirm it's you**) keeps it.

**What stays as it was.** Changing the passphrase doesn't touch the copy: the keys are the same keys. Someone who fears their passphrase is known and changes it has not thereby turned Touch ID unlock off, and doesn't need to: the copy never depended on the passphrase.

**What it costs,** which the app says where the person turns it on:

- "Private keys are in memory only" is no longer true on that device. What is on disk is ciphertext that only that device's enclave opens, and only for an enrolled finger or face; a copy of the disk, a backup or the keychain's contents is useless elsewhere.
- Someone at the unlocked device needs an enrolled finger or face where they needed the passphrase. A finger can be forced or borrowed in ways a passphrase can't.
- Software running as the person on that device could already read the keys from the app's memory while they were unlocked. With a copy kept, software that gets the envelope out of the keychain can also ask the enclave to open it, at any time. The enclave still demands the match, with the system's own prompt (on a Mac it names the program that asked).
- On its way between the pages and the core the copy is, for a moment, a string in the window's memory that can't be wiped (a command's arguments are JSON), as a typed passphrase is.

**The commands.** The pages reach the copy through four commands of the core, each naming the account and nothing else about which keys: `bio_status {account}`, `bio_enable {account, secret}`, `bio_unlock {account}`, which answers `{secret}`, and `bio_disable {account}`. The secret is the seed in base64.

**Where it isn't.** Windows Hello and Android's biometric prompt are not built: the core takes a `Biometrics` implementation (`crates/faro-ally/src/types.rs`) and those platforms give it none, so the pages never offer it. A browser never offers it.

The code: `apps/ally/src-tauri/swift/` (the envelope and the enclave, with its tests), `apps/ally/src-tauri/src/biometric.rs`, the `bio_*` methods in `crates/faro-ally/src/core.rs`, and `web/src/lib/keys/device-copy.ts` and `biometric.svelte.ts`.

### 9.4 Keys with no passphrase

A passphrase is optional wherever the person has another way to open their keys on that device: the device copy of §9.3 here, or a passkey copy in a browser (PROTOCOL.md §4.3). On a device where §9.3 is available, the form that makes keys offers it first (the first sign-in, accepting an invitation or a proposal, opening a group, replacing lost keys), with **Use a passphrase instead** beside it. The person then has two ways to open the keys and no third:

- **Touch ID or Face ID on this device,** through the copy of §9.3, kept as soon as the instance has stored the keys (stored first, kept second, so the device never holds a copy of keys the instance doesn't have).
- **The recovery code,** shown once when the keys are made. It is the only way in from a browser, or from another device that holds no copy, and on this device once the copy stops working, which it does by design when a fingerprint or face is added or removed (§9.3). Another device that is unlocked can also hand the keys over (§9.1).

What the instance stores is the seed under the recovery code only (PROTOCOL.md §4.3); there is no passphrase copy for anyone to guess at. The unlock form asks for the recovery code and never a passphrase, and doesn't suggest setting one afterwards.

**Moving between the two.** In Settings keys with no passphrase can be given one (**Add a passphrase…**). Keys with a passphrase can stop having it (**Remove my passphrase…**), in the app only while the fingerprint or face already opens them on the device, and in a browser only while a passkey copy exists; that makes a new recovery code, shown once, because the code is about to matter more. Both are the ordinary change of copies, signed with the account's key (PROTOCOL.md §4.3).

**What it costs.** The recovery code stops being a spare and becomes the only thing between the person and lost keys. Someone who loses it, and then changes a fingerprint, gets a new Mac or loses the phone, can't open the keys again, and neither can anyone else, unless another device is still unlocked. The way out is to replace the keys (PROTOCOL.md §4.3; **Replace lost keys** in Settings), which every person linked with the account approves again after comparing a new safety code, and which removes the account's enrolled devices, so they have to be enrolled again. The form says so where the choice is made and the recovery-code screen says so again. A passphrase can also be forgotten; this trades one thing to remember for one thing to keep.

If the device can't keep its copy after the keys were stored, the keys are still good: they are unlocked, the recovery-code screen says what happened, and the person turns the fingerprint or face on in Settings or adds a passphrase before locking.

The code: `web/src/lib/ui/MakeKeys.svelte`, `keepNewKeys` in `biometric.svelte.ts`, `hasPassphrase` in `web/src/lib/crypto/wrapped.ts`, and `ChangePassphrase.svelte`. The core needed no change except the commands above.

### 9.5 How long keys stay unlocked

Unlocked keys are forgotten when the person chooses **Lock**, signs out, or closes the tab or quits the app. They are also forgotten after a time without use, which the person picks in Settings (**Lock my keys again**): 30 minutes (the default), 2 hours or 8 hours, and in the app also **Only when I lock them or quit the app**. The choice is kept on that browser or device.

"Until I quit" is offered only in the app. A browser tab is easy to leave open on a shared computer and loads its code from the instance each time (§3), so there the longest choice is 8 hours. On a Mac, closing Faro Ally's window hides it and the app keeps running (§10), so with that choice the keys stay unlocked until **Lock** or Quit. Putting the Mac to sleep or locking its screen doesn't lock them. Someone who picks it is relying on the device's own lock.

The code: `web/src/lib/keys/idle-lock.ts` and `keyring.svelte.ts`.

---

## 10. What the app shows

| Pages | Phase | Notes |
|---|---|---|
| Sign-in, accounts | A | New (§7, §8) |
| `/supporting`, `/supporting/member` | A | The feed, reports, notifications tab, safety code, leaving |
| `/invite` (ally invitations) | A | Makes or unlocks the account's keys and accepts. Opened by a link (§12) |
| `/settings` | A | Name, fingerprints, passphrase and recovery code, the fingerprint or face copy, sending and receiving keys, replacing lost keys, sessions, deleting the account |
| `/groups`, reach outs and check-ins | A | An ally answers a reach out here (GROUPS.md §8.3) |
| `/privacy`, `/licenses` | A | The instance's notice, as text; the app's own notices |
| `/keys`, `/allies`, `/computers`, `/activity`, `/blocking` | C | The member's pages. See below |
| `/setup`, `/admin/…` | Never | **Open on the web** |

**The member's pages matter more than the name suggests.** The member's signing key approves allies and computers, and it is unlocked in the same instance-served JavaScript. An operator who takes it can add an ally of their own, which is the one thing signing every recipient list with the member's key exists to prevent. Phase C puts those pages in the app. Whether an app called Faro Ally is where a member looks for them is §18 O1.

---

## 11. Notifications

Email is unchanged and remains how allies are told. The app adds a desktop notification while it is running.

- **The poll.** The core asks each account for what is new: `GET /v1/ally/summary?since_ms=…` (new), one request per account, answering for every member the person supports (and themself): the newest receive time and the count of urgent and normal items since. Every 2 minutes with jitter, which is how often the feed page refreshes today, and at once when the computer wakes. It is metadata the feed already serves, without one request per member.
- **Live hints.** On a computer the core also keeps a WebSocket open for each signed-in account (`GET /v1/live`, [PROTOCOL.md §9](PROTOCOL.md#9-live-hints)). When a feed the person reads or their inbox changes, it polls at once (hints that come together make one poll), so an urgent item notifies within seconds, and sends the window a `live-hint` event so the open page reloads. The two-minute poll stays for when hints can't come.
- **The words** are the email's: *"Urgent: new alert for Sam on Laptop-X. Open Faro Ally to view."* The instance's name is added when the person has more than one account. Nothing decrypted is ever in a notification, even when the keys are unlocked: notification centres keep and sync their text.
- **What notifies.** Urgent items, and reach outs. Normal items show as a count in the window.
- **Clicking** opens the member's feed, which asks for the passphrase if the account is locked.
- **Quiet hours** set for a member on the instance are respected, with the reach-out exception the person chose (GROUPS.md §8.3).
- **Running in the background.** There is no menu-bar or tray item. On a Mac, closing the window leaves the app running in the Dock, as Mac apps do: clicking it there opens the window again, and **Quit** quits. On Windows, closing the window quits the app, so notifications need the window open or minimized. **Open at login** is offered on first run and off by default. If the app isn't running there are no desktop notifications, and the first-run screen says so.
- **Turning them off** is a setting in the app, per account. It changes nothing on the instance (§4 principle 7).

---

## 12. Links

The app registers `faro-ally://`. The Faro client keeps `faro://`.

| Link | From | Does |
|---|---|---|
| `faro-ally://signin?i=<instance>#t=<token>` | The **Open Faro Ally** button on `/auth/verify` | Finishes a sign-in this app started (§8.1) |
| `faro-ally://invite?i=<instance>#token=<token>` | An **Open in Faro Ally** link on the web invitation page | Opens the invitation in the app, adding the instance first (§7) |
| `faro-ally://open?i=<instance>&member=<id>` | Reserved | Opens a member's feed. Emails keep their `https` links in Phase A |

Every link is parsed in the core by one strict parser, as `faro-client`'s `link.rs` parses `faro://enroll`, and fuzzed as the wire and IPC parsers are: `https` instance URLs only, no credentials in the URL, known parameters once each. Secrets ride in the fragment, as the sign-in link's do today. A link never does anything without a screen the person confirms, and a link naming an instance the app doesn't know always shows the instance's name and address first.

---

## 13. Distribution and updates

### 13.1 Packages

| | Mac | Windows |
|---|---|---|
| Package | A universal `.app` in a `.dmg`, hardened runtime, Developer ID, notarized and stapled | An installer for one user, x64, Authenticode-signed |
| Needs | macOS 13 or later, as the client | Windows 10 22H2 or 11, and the WebView2 runtime (part of Windows 11; the installer adds it on 10) |
| Privileges | None. No service, no helper, no system permission prompts | The same |
| Waits on | Apple signing in CI, not working yet | A Windows signing certificate. No signed Windows client is published yet either |

The app carries its third-party notices, generated at build time like every other artifact (DEVELOPMENT.md, "Third-party notices"), and shows them under **Licences**.

### 13.2 Updates

The app verifies updates itself with `faro-update`, against root 1 shipped inside it, by the client's rules (PROTOCOL.md §8.2 steps 1 to 4). Tauri's own updater isn't used: it would be a second signing key and a second root of trust.

- **Where from.** The update mirror of an instance the app has an account on (`/v1/updates`, public), trying each in turn. Every mirror serves the same project-signed bytes, so which one answers doesn't matter. Whether the app may also ask the project's site directly is §18 O5.
- **Which channel.** `stable`, or `beta` if the person picks it in the app (§18 P6). An instance's channel pin is for the member clients it manages. It doesn't hold an ally's own app back.
- **The second layer.** Before installing, the app checks the package's own signature against the identity it was built with (the Team ID on a Mac, the signer requirement on Windows), and that the version inside the signed package equals the target's and is above its own. This is steps 5 and 6, and the code in `crates/faro-service/src/update` moves somewhere both can use.
- **Never silent.** The app downloads and verifies, then asks to restart. It installs nothing while a window is in use without asking.

**A new kind of target needs a fix first.** `TargetKind` is a closed enum and `targets.json` is parsed whole. One entry with a kind a client doesn't know makes that client fail to read the file, and a client that can't read it can't update to one that can. No release has been published, so nothing installed has this problem yet. Before the first real release, clients and the mirror learn to skip a target whose kind they don't know (a change in `faro-update`, pinned by a test). Faro Ally's packages are then `kind: ally`, with the platforms `macos` and `windows`.

If a release goes out before that change, the app's packages are `kind: client` with the platforms `macos-ally` and `windows-ally` instead. `platform` is a free string and selection matches it exactly, so those clients would skip them.

An instance older than the release that knows the new kind doesn't mirror the app's packages. The app then tries its other instances.

---

## 14. Server, protocol and web app changes

Nothing here changes a signed structure, a domain-separation tag or anything a device sends, so PROTOCOL.md §13 gains no row. (v0.2: the plan's push send, `faro/push-send/v1`, is the one new signed structure, and gets a row.)

| Where | Change |
|---|---|
| `server/` migration (next free number) | `sessions.kind`, `sessions.label`; the challenge and label on `magic_links` |
| `server/src/api/auth.rs` | `POST /v1/auth/app/start`, `POST /v1/auth/app/finish`; `magic-link/verify` answers `409 app_sign_in` for an app's token |
| `server/src/auth/session.rs` | A bearer extractor beside the cookie one; kinds kept apart; `/admin/api/` refuses app sessions |
| `server/src/api/` | `GET /v1/me/sessions`, `DELETE /v1/me/sessions/{id}`; `GET /v1/ally/summary` |
| `server/src/api/well_known.rs` | Nothing. The app reads `server_version` and offers app sign-in only where the instance has it |
| `web/` | The transport and store behind `lib/platform`; the `app` build; **Open Faro Ally** on `/auth/verify`; **Open in Faro Ally** on `/invite`; **Where you're signed in** in Settings |
| `crates/faro-update`, `release/` | Skipping a target of an unknown kind; the `ally` kind; the app's targets in the layout |
| `docs/` | ALLY-GUIDE.md (a section on the app), SELF-HOSTING.md (nothing to configure; what operators will see in the session list), ARCHITECTURE.md §4.5 and §5.3, STATUS.md |

An instance older than the release with app sign-in can't be added to the app. The app says "*instance* needs to be updated before Faro Ally can sign in", and the web app keeps working.

---

## 15. Code layout

| Where | What |
|---|---|
| `crates/faro-ally` (new, workspace member) | The account list and keychain use behind a trait; the transport and its path allowlist; sign-in; the link parser; the poller; the local store; the update check and install. No window, no Tauri types, so it builds and tests on every CI runner |
| `apps/ally/src-tauri` (new, outside the workspace) | The Tauri app: commands that call the core, the capability file, the CSP, notifications, the link handler |
| `apps/ally/` | Icons from `assets/brand`, `tauri.conf.json`, packaging scripts |
| `web/` | `src/lib/platform`, the `app` build target, the account switcher, the pages in §14 |
| `server/` | §14 |
| `crates/faro-update` | Package signature and version checks shared with `faro-service` (§13.2) |
| `.github/workflows/ally.yml` | Path-filtered: the core's tests run with the workspace; this builds the shell on a Mac and on Windows, and runs `cargo-deny` on its lock file |
| `release/`, `release.yml` | Build, sign, notarize and list the app's targets |

**Tests.** The core's sign-in, transport and poller run against the real instance in-process, with the harness in `server/tests/common` that `faro-mobile` and `faro-service` already reuse. The allowlist and the link parser get unit tests and a fuzz target. `npm test` covers both builds. Driving the real window (WebDriver) waits for the Playwright work the web app is also waiting for (ARCHITECTURE.md §10).

---

## 16. Rollout

| Phase | Contents | Exit |
|---|---|---|
| **0: Spikes** | A1 to A7 (§17) | Every spike answered, this document at v0.2 |
| **A: Mac** | §6 to §12 for the ally pages, on a Mac; the server changes in §14; updates (§13.2) | Beta with the pilot instances' allies ([BETA.md](BETA.md)), from a real signed release |
| **B: Windows** | The same app on Windows | When a Windows signing certificate exists |
| **C: The member's pages** | `/keys`, `/allies`, `/computers`, `/activity`, `/blocking` in the app | O1 decided |
| **D: Later** | Linux packages; phones, if O4 is answered | |

Phase A's server changes can ship first, on their own: the session list is useful to the web app without the app.

---

## 17. Spikes: what to confirm first

| # | Question | If the answer is bad |
|---|---|---|
| A1 | Does the SvelteKit static build run under Tauri's CSP handling as it is (prerendered pages, the hashed inline bootstrap), on WKWebView and WebView2? | Build the app target as a single-page app (`ssr = false`, one `index.html`) |
| A2 | Can the window's CSP forbid every remote origin and still reach Tauri's IPC on both platforms? Which exact sources does IPC need on each? | Use Tauri's isolation pattern, or a custom protocol handler for `api` |
| A3 | Argon2id at 64 MiB and 3 passes in WKWebView and WebView2 without WebAssembly: how long does unlocking take on an old laptop? | Do the one Argon2id run in the core (`faro-crypto`), handing the derived key back; the passphrase then crosses into Rust, and §4 principle 4 is reworded to say so |
| A4 | Does `faro-ally://` reach a running app reliably on both platforms, including when the app isn't running, without starting a second copy that exits (the agent's known gap, DEVELOPMENT.md "Enrolling from the agent")? | Keep the button, and add "paste this link into Faro Ally" |
| A5 | Can one user's app replace itself after verifying an update, on a Mac (a standard user can't write to `/Applications`) and on Windows, with the second-layer checks of §13.2? | The app downloads, verifies and opens the installer for the person to finish |
| A6 | With unknown kinds skipped, do a client and a mirror read a `targets.json` that has `kind: ally` entries, skip them, and still update? | `kind: client` with the platforms `macos-ally` and `windows-ally` (§13.2) |
| A7 | Does Tauri's dependency tree pass `deny.toml` on a Mac and Windows (licences, advisories), and how big is the signed app? | Vendor less, or pick plugins one by one. If it can't pass: §18's Electron row |

---

## 18. Considered and left out

| Option | Why not |
|---|---|
| **Ally features inside the Faro client** | §5.1. The agent is the wrong process, and most allies aren't members |
| **A separate repository** | §5.2. It would split the pages, the vectors and the release keys' pipeline across two places for no gain |
| **A window that loads the instance's own pages** | It is the web app with a different icon. The instance still serves the code, which is the whole problem |
| **A native rewrite** (SwiftUI, WinUI) or **the reader in Rust** | A second implementation of every check in `web/src/lib` (about 10,000 lines with its tests, pinned by shared vectors). Two implementations of feed verification is how they drift apart |
| **Electron** | Works, and gives one browser engine everywhere. But it ships a whole browser, which makes a much larger download and one the project would have to keep patched. The system web view is patched by the OS. Revisit if A1 to A3 go badly |
| **Tauri's updater** | A second signing key and root of trust beside `faro-update` (§13.2) |
| **Signed web bundles alone** (ARCHITECTURE.md §5.3 (a)) | Still worth building: they stop anyone *but* the operator changing the pages. An operator who patches the server serves what they like |
| **A browser extension that checks the pages** | One browser at a time, a store review per browser, and it still runs the instance's code after checking it |
| **A project push relay** | A central service, which Faro doesn't have. Left to O4 in v0.1; the plan (D2) builds it as an opt-in |
| **Requiring the app** for some instances or roles | An ally who can't install software must still be able to be an ally |

---

## 19. Decisions and open questions

### Proposed (need the maintainer's sign-off)

- **P1.** Faro Ally is a separate app from the Faro client (§5.1).
- **P2.** It lives in this repository, as `apps/ally` and `crates/faro-ally` (§5.2).
- **P3.** It is the web app's pages in a Tauri shell, with every network request made by the Rust core (§6).
- **P4.** App sessions last 90 days from last use, and every session is listed and revocable in Settings (§8.2).
- **P5.** App sessions can't use the admin console (§8.2).
- **P6.** The app follows `stable` or `beta` by the person's choice, not an instance's pin (§13.2).
- **P7.** Clients and mirrors learn to skip unknown target kinds before the first real release, and the app's updates are `kind: ally` (§13.2).
- **P8.** Desktop notifications are for urgent items and reach outs, and say only what the email says (§11).

### Open

- **O1. The member's pages, and the name.** Phase C puts the member's key pages in an app called Faro Ally. Keep the name and explain it, rename the app (for example to plain "Faro" for the desktop reader, which collides with the client), or ship the same shell twice under two names?
- **O2. Signing in when the email is on another device.** A short code shown on the web page and typed into the app would cover it. It also lets someone who started a sign-in ask the person to read them the code. Today's link has no such weakness, because the browser that opens it is the one signed in.
- **O3. Unlocking with Touch ID or Windows Hello.** *(Decided: yes, as the person's choice, and built for Touch ID and Face ID: §9.3.)* It needs a copy of the key on the device. More convenient, and more people would keep the app locked when away. It ends "private keys are held in memory only" for whoever turns it on. Windows Hello and Android are not built.
- **O4. Phones.** *(Answered by the plan, D1 and D2: yes, with an opt-in relay. The text below is v0.1's question.)* Tauri builds for iOS and Android, so the shell would carry over. Without push, a phone app adds little over the web app and email. With push, the project runs a relay that learns which device belongs to which account on which instance, and when it is alerted. Is that acceptable for content-free wake-ups, and who runs it?
- **O5. Asking the project for updates directly.** If every instance the app knows is unreachable or serves no updates, may the app fetch from `updates.faro-project.org`? It tells the project's host the ally's address and that they run Faro Ally.
- **O6. Passkeys in the app.** A passkey belongs to the instance's domain, and an app can use it only if that domain vouches for the app. A self-hosted instance could serve the file that does. Decide with the passkey work, not here.
