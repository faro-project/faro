# Faro: what is built

**As of 2026-11-29, for the `0.1.1-beta.1` release: checked against `release-0.1.1` at `eb9ee56`, which holds pull requests #349 to #365.** The version in the code has since moved to `0.3.0-beta.1`. Nothing has been published: no signed release exists, and the project's update root key has not been made.

[ARCHITECTURE.md](ARCHITECTURE.md) is the design. It describes the finished system, and parts of it are not built yet. This page says which parts. Where the two disagree, this page is right for today and ARCHITECTURE.md is right for the intent. Each item below was checked against the code on the date above; the evidence column names the file. "Built" means the code is in the tree and passes its automated tests. Much of it has never run on a real Mac, Windows PC or iPhone: [BETA.md](BETA.md) section 4 lists what is untested on real hardware. The phone clients have their own status in [IOS.md](IOS.md) and [ANDROID.md](ANDROID.md).

## Built

- **The instance:** email sign-in links (the only way to sign in today), built-in ACME (HTTPS) and the strict Content Security Policy, local-disk blob storage, SQLite, SMTP email, in-process workers whose status `doctor` and the admin overview show, `faro-server backup` to a tarball, `faro-server doctor`, the update mirror, and running behind a reverse proxy.
- **The web app:** keys, computers, allies, the feed (checked in the browser against each device's signature), notification settings and quiet hours (in a time zone), the admin console, groups, reach outs, website blocking, and account deletion.
- **Groups** ([GROUPS.md](GROUPS.md)): facilitators, invitations, a directory, proposals between members, reach outs and check-ins. Nothing in a group shares anyone's reports.
- **Clients:** the macOS and Windows desktop clients (Windows x64 only; no signed Windows release is published yet), and the iPhone app (built; see below for what is unconfirmed).
- **Website blocking on Mac and Windows** ([BLOCKING.md](BLOCKING.md)): the member's block list (signed, sealed to each computer), the unblock delay on a clock the member can't set, the DNS filter, the block screen, and the bypass and hosts-file signals.
- **Detection and tamper evidence:** clock-tamper detection, burst-mode capture, dHash dedupe (bounded), safety codes, hourly digests, version channel pinning, the IPC code-signature check (on macOS it also requires the hardened runtime), and alerts when a computer stops checking in or stops sending reports.
- **Daily reports,** built on the device.

- **Faro Ally, the instance side** (in development, not released: see "Partly built"): app sign-in and app sessions (`server/src/api/auth.rs`, `server/src/auth/session.rs`), the session list (`server/src/api/sessions.rs`), `GET /v1/ally/summary` (`server/src/api/summary.rs`), push registrations and the notifier's push hook (`server/src/api/push.rs`, `server/src/push.rs`), the opt-in `[push]` setting, and `faro-update` skipping unknown target kinds and knowing `ally`. Tested by `server/tests/app_sessions.rs`, `ally_summary.rs` and `push.rs`.
- **The push relay** (`relay/`, `faro-push-relay`), tested against fake Apple and Google servers only. Not in service.

## Partly built

| Item | What exists | What is missing | Evidence |
|---|---|---|---|
| Linux client | Session parsing, in the service (logind) | Capture, agent UI, packages; the agent refuses to run | `crates/faro-service/src/source/sessions.rs`, `crates/faro-agent/src/main.rs` (`native_platform`) |
| iPhone app | The whole app, tunnel and shields; Leave Faro; blocking | The eight device checks in [IOS.md §17](IOS.md#17-spikes-what-to-confirm-on-a-device-first); Apple's approval of the entitlements, so no TestFlight build; that app-group files stay out of backups and that a restore clears an enrollment were only checked on the Simulator | `apps/ios`, `crates/faro-mobile`, [IOS.md](IOS.md) |
| Faro Ally (app for allies) | The core (`crates/faro-ally`), tested against the real instance and the real relay in-process; the web app's second build (`FARO_TARGET=app`); the Tauri shell. The macOS desktop app was run by hand, unsigned, against a local dev instance. The iPhone app builds for the Simulator and starts there: its first page renders and iOS offers `faro-ally://` links to it. Unlocking keys with Touch ID or Face ID (ALLY-APP.md §9.3): the core's side is tested with a fake sensor, the envelope with a software key, and sealing against a real Secure Enclave on one Mac; turning it on and unlocking a key with a real fingerprint was done by hand on that Mac, with the unsigned build (no test does it: it asks a person). An ally key with no passphrase (§9.4), and choosing how long keys stay unlocked (§9.5): the wrapped format, opening it and moving to and from a passphrase are unit-tested in `web/` | **Not verified:** making a key with no passphrase in the running app, and everything that follows from one (unlocking it by fingerprint, the recovery-code screen, adding and removing a passphrase in Settings): no test drives those screens and nobody has tried them by hand yet; biometric unlock after a cancelled prompt or a change of enrolled fingerprints, other than with a fake sensor, and anything of it on an iPhone; any real iPhone or Android phone; real APNs or FCM (the relay has only met fakes); on the iPhone, everything past the first page: sign-in, a link arriving in the app, and the push plugin, which has only been compiled; the Windows build; signing and notarization; store distribution; the relay's Docker image; the relay itself isn't hosted, so no instance can use push. **Not built:** the Android app (no project is generated and there is no FCM plugin; needs the Android SDK); the desktop app updating itself; Windows Credential Manager and Android Keystore storage for the app's token (a per-user file is used there; the Apple keychain is used on macOS and iOS); unlocking with Windows Hello or Android's biometric prompt; opening a member's feed from a notification click | `crates/faro-ally`, `apps/ally`, `relay/`, [ALLY-APP-PLAN.md](ALLY-APP-PLAN.md) |
| Android app | An app in the tree | No package is published, and [ANDROID.md](ANDROID.md) says what has and hasn't run on a real phone | `apps/android`, `crates/faro-android` |
| Replacing a lost ally key | `POST /v1/me/ally-key/replace` and what follows from it on the instance, tested end to end against real keys (`server/tests/ally_key_replace.rs`): the old key revoked, each approved link back to waiting, the alert and the notices, the member's list and approval, the limits. The web app's card in Settings, the member's **Allies** page and the feed wording | **Not verified:** the screens, in a browser or in Faro Ally: nothing drives them and nobody has tried them by hand. What a group's roster does after a participant's key is replaced is the existing key-change path (PROTOCOL.md §10.7) and has no test of its own for this case. **Not built:** replacing a member key | `server/src/api/invites.rs`, `web/src/lib/ui/ReplaceAllyKey.svelte`, [PROTOCOL.md §4.3](PROTOCOL.md#43-passphrase-wrapping) |
| Pausing | The service handles a pause request, sends `paused` and `resumed`, ends any pause after 24 hours, and a restart ends it | Nothing can start a pause: no web or menu control | `crates/faro-service/src/runtime/core.rs` (`MAX_PAUSE`), `crates/faro-service/src/runtime/mod.rs` (`pause` has no caller outside tests) |
| Member settings (capture mean, urgency mapping, top domains, which reports are shared) | Settings in `service.toml`, announced to allies when changed | No web or menu control | `crates/faro-service/src/config.rs` |
| False-positive marking | The report field and its display to allies | Nothing sets it; the report builder always writes none | `crates/faro-proto/src/report.rs`, `crates/faro-core/src/report.rs` |
| Binary integrity check | Windows checks program-file ACLs | macOS has no check of the binaries | `crates/faro-service/src/cli.rs` |
| Device keys | A key file in the protected state directory (desktop); Keychain on iOS | TPM, CNG, Keychain and Secure Enclave on desktop; hardware keys on Android | `crates/faro-service/src/state.rs` |
| Monthly on-device notice | The notice at sign-in | The monthly notice; the sign-in text names no allies | `crates/faro-agent/src/notice.rs` |
| Privacy notice | A link at the bottom of every page, and `/privacy` | Showing it at signup | `web/src/routes/+layout.svelte` |
| Postgres | Code path in `server/src/db`, with a write lock | Experimental and unsupported in the beta; the lock and the new queries were only compiled | `server/faro.example.toml` |
| Capturing from more than one session on a Mac | Every account's agent is connected | Only the console session is captured; a Screen Sharing session is connected but never captured ([#210](https://github.com/faro-project/faro/issues/210)) | `crates/faro-platform-macos/src/service.rs` (`sessions_from_records`) |
| Updates | Signing, checking, the mirror, install on Mac and Windows | A root key and a first release: nothing is published, so no client has updated this way | [KEY-CEREMONY.md](KEY-CEREMONY.md), `release/` |
| Website blocking, on real computers | Everything under "Built" | Nothing has run with effect on a real computer: system DNS, `pf`, WFP and the block screen are only compiled and tested with fakes, except the read-only parts. Windows has no published installer | `crates/faro-service/src/runtime/dns/`, `crates/faro-service/src/runtime/blocking.rs`, `crates/faro-core/src/loosening.rs`, `crates/faro-platform-windows/src/dns/`, `web/src/routes/blocking/+page.svelte` |

## Planned (not built)

| Item | Evidence it isn't there |
|---|---|
| Passkeys (WebAuthn, and passkey PRF unlock) | `server/src/auth/passkey.rs` is a design note with no routes |
| Signed web bundle, and the server refusing an unsigned one | `server/src/web.rs` ("Not built yet") |
| Subresource Integrity | No `integrity` attributes in `web/` or `server/build.rs` |
| Tauri tray app | `apps/` holds only `android` and `ios`; the status menu lives in the agent |
| Browser extension | `apps/` has no extension; URLs come from Accessibility or UI Automation |
| S3 blob storage, presigned URLs, backup to S3 | `server/src/blob.rs` ("Not implemented"); `backup` writes a tarball only |
| Web Push | A CHECK constraint in `0001_init.sql` only |
| `faro-server worker` | No such subcommand (`server/src/cli.rs`) |
| A DNS or network capture trigger on desktop | The trigger exists in `faro-core`'s scheduler and is never raised |
| CoreML and DirectML execution providers | CPU only |
| Weekly reports | Daily only |
| Installer link in the web app | The computers page has no link |
| Playwright E2E, Xvfb and Weston tests, reproducible builds | `crates/faro-service/tests/e2e.rs` says the Playwright suite doesn't exist |
| Generated TypeScript types | Hand-written (`DEVELOPMENT.md`, "API types") |
| Website blocking on Android ([ANDROID.md](ANDROID.md) waits for [#322](https://github.com/faro-project/faro/issues/322)) | No blocking code in `apps/android` or `crates/faro-android`; the design is in [BLOCKING.md §10](BLOCKING.md#10-on-android), rollout phase B in [§15](BLOCKING.md#15-rollout) |
| The iPhone taking the shared block list ([#323](https://github.com/faro-project/faro/issues/323)) | `crates/faro-mobile` has no shared list; the iPhone keeps its own Choices screen. Design in [BLOCKING.md §15](BLOCKING.md#15-rollout), phase C |
| Telling allies that a computer's update check is failing | The member's menu shows it; reporting it to allies needs a protocol change |
| A restore marker, so allies can tell a restored instance from tampering | After a restore each computer raises a chain-gap alert ([SELF-HOSTING.md §9](SELF-HOSTING.md#9-backups-and-restore)) |
| Helm chart, `.deb` and `.rpm` packages | None in the tree |
| A fully static server binary | The image links against Debian's glibc (`deploy/Dockerfile`) |
| OIDC/SAML SSO, an opt-in list of instances | Roadmap only (ARCHITECTURE.md §13) |

## What this means for security

Every account is as strong as its mailbox: sign-in is by emailed link, and the web app's JavaScript is neither signed nor pinned by Subresource Integrity, so a member or ally using the web app trusts the instance operator not to modify it. ARCHITECTURE.md §5.3 and §9 say so; [SECURITY.md](../SECURITY.md) links here.

Faro is tamper-evident, not tamper-proof. Someone with administrator rights on their own computer can stop it, and `faro-uninstall --force` or a Windows uninstall with the instance unreachable leave allies with a missed check-in, which looks like a closed laptop.
