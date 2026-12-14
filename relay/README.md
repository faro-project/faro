# faro-push-relay

**Audience:** whoever runs the Faro project's push relay. Instance operators don't run one; they point their instance at the project's (`push.relay_url`, docs/ALLY-APP-PLAN.md §3.6).

> **Status: a test relay is running, for Android only, and one phone has had pushes through it.** Since 2026-12-13 a relay built from this code answers at `https://push.faro-project.org`. It has an FCM service account and no APNs key, so iPhones get `503 not_configured`. On 2026-12-13 it issued handles to Faro Ally on one Android phone and passed that phone's sends to `fcm.googleapis.com`: FCM refused one for a token the app had deleted, which the relay answered with `410 token_gone`, and took two, of which one was seen on the phone, with the app in the background (docs/ALLY-APP.md §6.4.3). No urgent send has gone through it. The relay's routes, handles, signatures and limits are tested in-process, and its APNs and FCM senders are tested end to end against fake Apple and Google servers on the same machine. **No request from this code has reached `api.push.apple.com`.** The request formats were checked against Apple's and Google's documentation in December 2026; only FCM's has met the service itself. The note of who runs the relay and what it logs (docs/ALLY-APP-PLAN.md §10) isn't published, so don't point an instance people rely on at it.

## Contents

1. [What it is](#1-what-it-is)
2. [What it learns and what it keeps](#2-what-it-learns-and-what-it-keeps)
3. [Routes and answers](#3-routes-and-answers)
4. [Settings](#4-settings)
5. [The handle key](#5-the-handle-key)
6. [The APNs key (iPhone)](#6-the-apns-key-iphone)
7. [The FCM service account (Android)](#7-the-fcm-service-account-android)
8. [Running it](#8-running-it)
9. [Rotating the handle key](#9-rotating-the-handle-key)
10. [Logs](#10-logs)
11. [What is not done](#11-what-is-not-done)

## 1. What it is

Only an app's publisher can send to Apple's and Google's push services. So when an instance wants to wake Faro Ally on someone's phone, it asks the project's relay, and the relay asks Apple or Google.

1. Faro Ally on a phone sends the relay its push address and the identity key of the instance it signed in to. The relay answers with a **handle**: those two things sealed under a key only the relay has.
2. The app gives the handle to its instance.
3. When the instance has something new for that person, it sends the relay the handle and a **send** signed with its identity key.
4. The relay opens the handle, checks the signature against the key inside it, and asks Apple or Google to show one of two fixed sentences.

| `urgent` | Title | Body |
|---|---|---|
| `true` | Faro | New urgent alert. Open Faro Ally to view. |
| `false` | Faro | Something new. Open Faro Ally to view. |

An instance has no field to put a word in. The app fetches what happened from the instance itself.

A handle taken from an instance's database is useless to anyone without that instance's private key. A handle expires 60 days after it was made.

## 2. What it learns and what it keeps

| Who | Learns |
|---|---|
| **The relay** | A phone's push address, the public identity key and network address of the instance that sent, when, and whether it was urgent |
| **Apple or Google** | That Faro Ally on a phone was sent one of the two sentences, and when |
| **Nobody new** | Who the person is, their email address, who they support, which device raised the alert, or anything a report contains |

The relay keeps none of it. It has no database and writes nothing to disk. Its rate limits are counters in memory, keyed by network address, by a hash of the handle and by instance key, and an idle counter is dropped after a minute or so (an hour for the handle route). Its log lines carry the route, the status and a short code (section 10).

It holds three secrets: the handle key, the APNs signing key and the FCM service account.

## 3. Routes and answers

| Route | From | Body | Answer |
|---|---|---|---|
| `POST /v1/handles` | The app | `{ platform, token, environment, instance_key }` | `{ handle, expires_at_ms }` |
| `POST /v1/push` | An instance | `{ v, handle, id, sent_at_ms, urgent, sig }` | `200 { "status": "sent" }` |
| `GET /healthz` | Anyone | | `200 { "status": "ok" }` |

Errors are `{ "error": "<code>", "message": "…" }`:

| Answer | Meaning | The instance |
|---|---|---|
| `400 bad_request` | Malformed, a handle this relay can't open, or `sent_at_ms` more than 5 minutes from the relay's clock | Counts a failure |
| `403 bad_signature` | Not this instance's handle | Counts a failure |
| `410 gone` | The handle expired, or Apple or Google says the phone no longer has the app | Deletes the registration |
| `413 payload_too_large` | A body over 64 KiB (16 KiB for `/v1/handles`) | Counts a failure |
| `429 rate_limited` | Too many for this handle, this instance or this address. `Retry-After` says how long | Drops this push |
| `502 upstream` | Apple or Google failed or refused the relay | Counts a failure |
| `503 not_configured` | This relay has no key for that platform | Counts a failure |

The order a send is checked in: the per-address limit, the body, the handle, **the signature**, the clock, the handle's age, then the per-phone and per-instance limits. Nothing before the signature check spends the instance's or the phone's budget, so someone flooding the relay with unsigned sends can't use them up.

Limits (all settable, section 4):

| What | Default |
|---|---|
| `POST /v1/handles` per network address | 30 an hour |
| `POST /v1/push` per network address, before anything is checked | 1,200 a minute |
| Signed sends per phone (every handle for one push address shares it) | 6 a minute |
| Signed sends per instance key | 600 a minute |

## 4. Settings

A TOML file (`--config relay.toml`, or `FARO_RELAY_CONFIG`) and environment variables. A variable wins over the file. [`relay.example.toml`](relay.example.toml) has every setting. The relay checks them all at startup and refuses to start on a mistake.

| Setting | Variable | Default | |
|---|---|---|---|
| `listen` | `FARO_RELAY_LISTEN` | `0.0.0.0:8080` | Plain HTTP. Put a TLS proxy in front |
| `behind_proxy` | `FARO_RELAY_BEHIND_PROXY` | `false` | Rate-limit by the last `X-Forwarded-For` entry, from a loopback or private peer only (the server's rule) |
| `[[handle_keys]]` `id`, `key` or `key_path` | `FARO_RELAY_HANDLE_KEYS` | none, required | The first seals, all open. The variable is `ID:KEY` or `ID:/path/to/file`, comma-separated |
| `apns.team_id` | `FARO_RELAY_APNS_TEAM_ID` | | 10 characters, from the developer account |
| `apns.key_id` | `FARO_RELAY_APNS_KEY_ID` | | 10 characters, shown with the key |
| `apns.key_path` | `FARO_RELAY_APNS_KEY_PATH` | | The `.p8` file |
| `apns.topic` | `FARO_RELAY_APNS_TOPIC` | `org.faro-project.ally` | The app's bundle id |
| `apns.production_url` | `FARO_RELAY_APNS_PRODUCTION_URL` | `https://api.push.apple.com` | For tests only |
| `apns.sandbox_url` | `FARO_RELAY_APNS_SANDBOX_URL` | `https://api.sandbox.push.apple.com` | For tests only |
| `fcm.service_account_path` | `FARO_RELAY_FCM_SERVICE_ACCOUNT_PATH` | | The service account JSON file |
| `fcm.token_url` | `FARO_RELAY_FCM_TOKEN_URL` | the file's `token_uri` | For tests only |
| `fcm.send_url` | `FARO_RELAY_FCM_SEND_URL` | `https://fcm.googleapis.com/v1/projects/{project_id}/messages:send` | For tests only |
| `limits.handles_per_hour_per_address` | `FARO_RELAY_HANDLES_PER_HOUR_PER_ADDRESS` | `30` | |
| `limits.push_per_minute_per_address` | `FARO_RELAY_PUSH_PER_MINUTE_PER_ADDRESS` | `1200` | |
| `limits.push_per_minute_per_handle` | `FARO_RELAY_PUSH_PER_MINUTE_PER_HANDLE` | `6` | |
| `limits.push_per_minute_per_instance` | `FARO_RELAY_PUSH_PER_MINUTE_PER_INSTANCE` | `600` | |
| | `FARO_RELAY_LOG` | `info` | A `tracing` filter, e.g. `debug` |

Leave out `[apns]` (or all the `FARO_RELAY_APNS_*` variables) and iPhones get `503 not_configured`, both for new handles and for sends; the same for `[fcm]` and Android. `apns` needs all three of `team_id`, `key_id` and `key_path`.

The URL overrides must be `https://`, or `http://` to `localhost`, `127.0.0.1` or `[::1]`. They exist for tests. A plain `http://` APNs URL is spoken to over HTTP/1.1; an `https://` one over HTTP/2 only, which is what Apple requires.

`faro-push-relay check-config` reads every file, checks every key can be loaded, and says what is configured. It doesn't contact Apple or Google.

## 5. The handle key

```sh
faro-push-relay gen-key > handle-key-1
chmod 600 handle-key-1
```

It prints 32 random bytes as base64url and nothing else. Keep it with the relay's other secrets. **Anyone with it can read every phone's push address out of every handle.** Losing it means every handle stops working, and each person's app asks for a new one the next time it starts after a week.

## 6. The APNs key (iPhone)

You need an Apple Developer Program membership for the team that publishes Faro Ally.

1. In **Certificates, Identifiers & Profiles**, make sure the App ID `org.faro-project.ally` has the **Push Notifications** capability.
2. Under **Keys**, create a key with **Apple Push Notifications service (APNs)** enabled. Download the `.p8` file. Apple lets you download it once.
3. Note the **Key ID** shown with the key, and your **Team ID** (Membership details).
4. Give the relay the three: `FARO_RELAY_APNS_TEAM_ID`, `FARO_RELAY_APNS_KEY_ID`, `FARO_RELAY_APNS_KEY_PATH`.

**Use a key that works in both Sandbox and Production.** A development build of the app gets sandbox push addresses, a TestFlight or App Store build production ones, and the relay signs for both with the one key. Apple now offers keys limited to one environment; with one of those, sends to the other environment fail with `502 upstream` (Apple's `BadEnvironmentKeyIdInToken`). The relay can't hold two APNs keys yet.

The relay makes a new token for Apple every 50 minutes (Apple refuses one more than an hour old, and one made again more than once every 20 minutes). If Apple says the token expired anyway, the relay makes a new one and tries once more.

If the key is ever exposed, revoke it in the same place and create another.

## 7. The FCM service account (Android)

1. In the Firebase console, create a project (or use the existing one) and add the Android app `org.faro_project.ally`.
2. In **Project settings → Service accounts**, generate a new private key. You get a JSON file with `project_id`, `client_email` and `private_key`.
3. Give the relay the file: `FARO_RELAY_FCM_SERVICE_ACCOUNT_PATH`.

The relay trades the account's key for an access token at Google (scope `https://www.googleapis.com/auth/firebase.messaging`) and reuses it until five minutes before it expires. If Google answers `401`, it gets a new one and tries once more.

Each send names a notification channel and a tag, from fixed values. The channel is `urgent` or `other`, by the send's urgency: Faro Ally's Android app makes two channels with those ids ("Urgent alerts" and "Other news"), so a person can silence one. The tag is the send's `id`, so a replayed send replaces the notification already shown (FCM's `collapse_key` only collapses messages not yet delivered). The relay never takes either from a request.

**The relay must use the same Firebase project as the app.** With the wrong one, every send fails with `502 upstream` (Google's `SENDER_ID_MISMATCH`, or `404` for a project that doesn't exist). The relay deliberately doesn't treat those as `410 gone`, so a misconfigured relay can't make every instance delete every registration.

## 8. Running it

With Docker Compose, from the repository root:

```sh
cd deploy/push-relay
cp relay.env.example relay.env && chmod 600 relay.env    # then edit relay.env
docker compose build
mkdir -p secrets
docker compose run --rm --no-TTY relay gen-key > secrets/handle-key-1
cp ~/Downloads/AuthKey_XXXXXXXXXX.p8 secrets/apns-key.p8
cp ~/Downloads/faro-ally-firebase-adminsdk.json secrets/fcm-service-account.json
sudo chown -R 10001:10001 secrets && sudo chmod 600 secrets/*
docker compose run --rm relay check-config
docker compose up -d
```

The compose file publishes the relay on `127.0.0.1:8080` only. Put a TLS proxy in front of it (Caddy, nginx) that sets `X-Forwarded-For`, and keep `FARO_RELAY_BEHIND_PROXY=true`. The relay itself has no TLS and no limit on how long a client takes to send its headers; the proxy should have both.

Without Docker:

```sh
cargo build --release -p faro-push-relay
target/release/faro-push-relay check-config --config relay.toml
target/release/faro-push-relay serve --config relay.toml
```

It stops on SIGINT or SIGTERM, finishing the requests it has.

The relay keeps its rate limits in memory, per process. Run one process, or accept that each counts on its own.

## 9. Rotating the handle key

Handles last 60 days and the app asks for a new one once its own is a week old, so:

1. Make a new key: `faro-push-relay gen-key > handle-key-2`.
2. Put it **first** in the list and keep the old one: `FARO_RELAY_HANDLE_KEYS=2:/run/secrets/handle-key-2,1:/run/secrets/handle-key-1`. Restart. New handles are sealed under key 2; old ones still open.
3. After 60 days every handle under key 1 has expired. Remove it and restart.

Key ids are one byte (0 to 255), and two keys can't share one. Don't reuse an id for a different key while handles under the old one are still alive: they would fail to open (`400`) instead of opening.

If a handle key leaks, remove it at once: every handle sealed under it stops working (`400` at the instance), and each person's app gets a new one at its next start once its handle is a week old. A person can also turn push off and on again in the app.

## 10. Logs

One line per request to stderr:

```text
INFO faro_push_relay::routes: request method=POST route="/v1/push" status=403 code="bad_signature"
```

`code` says which check failed: `issued`, `sent`, `bad_json`, `bad_version`, `bad_id`, `bad_handle`, `handle_malformed`, `handle_unknown_key`, `handle_aead`, `handle_bad_body`, `bad_signature`, `clock_skew`, `handle_expired`, `token_gone`, `push_per_address`, `push_per_handle`, `push_per_instance`, `handles_per_address`, `token_empty`, `token_too_long`, `token_not_printable`, `token_not_hex`, `bad_instance_key`, `not_configured`, `payload_too_large`, and `apns_*` or `fcm_*` for what Apple or Google answered. When Apple or Google refuses a send, a second line gives its status and reason word (`BadCollapseId`, `QUOTA_EXCEEDED`, …).

The relay never logs a push address, a handle, an instance key, a signature, a request body, a URL path with a token in it, or a token for Apple or Google. A test (`tests/logs.rs`) sends requests of every kind with every crate logging at TRACE and checks none of those appear.

## 11. What is not done

- **Never sent to real Apple or Google servers.** See the status note at the top.
- The relay in service has no APNs key: Android only.
- The image has been built and run on one arm64 Linux machine. It is published nowhere and has no third-party licence notices (`deploy/push-relay/Dockerfile`).
- One APNs key for both environments (section 6).
- No metrics endpoint. Count the log lines.
- No limit on header time or connections of its own: that is the proxy's job.
- The rate limits are per process and forgotten on restart.
