# Faro wire protocol, v2

**Status:** Draft, matches `crates/faro-proto`, `crates/faro-crypto`, `server/` and `web/` at protocol version 2 (one key set for each account), as of 2026-12-07 (`0.4.0-beta.1`). Version 1 no longer exists in the code, and nothing upgrades to version 2 (§15.11). The device clients and the phone apps are being brought to version 2: for them this document and `crates/faro-proto` are the specification. §15 says what changed from version 1 and why.
**Audience:** anyone re-implementing Faro's signing, hashing or encryption (the web app's TypeScript port in `web/src/lib/crypto`, alternative clients) and security reviewers.

The Rust crates are the reference implementation. If this document and the code disagree, the code is right and this document has a bug.

Cross-implementation test vectors live in `crates/faro-crypto/tests/data/web-vectors.json`. The Rust test `web_vectors` and the web app's `npm test` both check them, and its `from_web` section holds what the TypeScript code wrapped and signed, which Rust must open and verify. The file's sections for account keys are `account_keys`, `account_safety_code`, `person_endorsement`, `person_status`, `key_rewrap_v2`, `wrapped_keys`, `passkey_copy`, `key_transfer` and `manifest_v4`.

---

## 1. Principles

- **JSON is transport only.** Nothing is signed or hashed as JSON. Every signed or hashed structure has a *canonical byte encoding* (§2), built field by field.
- **Every canonical encoding starts with a domain-separation tag**, so a signature over one structure can never be replayed as a signature over another.
- **The instance sees headers, never bodies.** Headers carry only what the instance needs for routing, liveness, chain verification and notification timing. Everything else is in an encrypted body.

## 2. Canonical encoding

A canonical byte string is built by appending, in order:

| Item | Encoding |
|---|---|
| Tag | ASCII bytes of the tag, then a single `0x00` byte (`faro_proto::encoding::Canonical::new`). Two uses of a tag are not a canonical encoding; see below |
| `u16`, `u64`, `i64` | Big-endian, fixed width |
| String / byte string | `u32` big-endian length, then the bytes (strings are UTF-8) |
| Fixed-size value (hash, key) | Raw bytes, no length prefix |
| `Option<u64>` | `u64`: `0` for none, `n + 1` for `Some(n)`; see the next list for `2^64 - 1` |

Encoded values have exactly one JSON form, and both implementations parse the same way:

- **`Option<u64>`** can't hold `2^64 - 1`: `n + 1` has no room for it. A signed field of this kind that carries it is refused when parsed (`faro_proto::encoding::signed_opt_u64`; the web app's `optU64` refuses to encode it), so no signed value reaches the encoder with it. If one did, Rust's `Canonical::opt_u64` would saturate (it would encode as `2^64 - 1`) and never wrap to the encoding of none. The roster `epoch` is the same kind of field and is refused at `2^64 - 1` too (§10.2). An optional hash written as 32 zero bytes for none (a heartbeat's `last_hash`, §7) refuses the all-zero hash the same way.
- **Hashes** are `b3:` and 64 **lowercase** hex digits. Upper case is refused.
- **Integers** are JSON numbers. The web app reads them as JavaScript numbers, so it signs and checks only integers up to `2^53 - 1` in magnitude and refuses larger ones (JSON parsing has already rounded them), and anything else that isn't an integer. Values Faro uses (milliseconds, sequence numbers, versions) stay far below that.
- **A field that may be left out** reads the same left out or `null`. A recipient manifest's `format` can't be left out (§5.1).

Two tags are used outside this encoding:

- **`faro/wrapped-secret/v1`** is the associated data of a wrapped secret (§4.3) as the **bare 22 ASCII bytes** of the tag, with no `0x00` and no length prefix (`WRAP_AAD` in `crates/faro-crypto/src/passphrase.rs`); both implementations pass the same bytes.
- **`faro/update-envelope/v1`** begins the pre-authentication encoding of update metadata (§8), which is a `Canonical` string: `Canonical("faro/update-envelope/v1").str(payload_type).bytes(payload)`.

Tags in use:

| Tag | Structure |
|---|---|
| `faro/event-header/v1` | Event header (§3) |
| `faro/genesis/v1` | Genesis `prev_hash` |
| `faro/event-body/v1` | Event body AAD |
| `faro/report-header/v1` | Report header (§3.6) |
| `faro/report-body/v1` | Report body AAD |
| `faro/heartbeat/v1` | Heartbeat (§7) |
| `faro/request/v1` | Device request signature (§6) |
| `faro/update-envelope/v1` | Update metadata signing input (§8) |
| `faro/person-endorsement/v1` | Signer's record that they compared codes with a person (§5.2) |
| `faro/device-endorsement/v2` | Member-signed device key, with the `min_manifest` anchor (§5) |
| `faro/device-name/v1` | Member-signed name of one of their devices (§5) |
| `faro/member-enc-key/v1` | An account's encryption key binding (§4.3, §5) |
| `faro/recipient-manifest/v4` | Member-signed, versioned recipient list (§5.1) |
| `faro/key-id/v1` | Key identifier |
| `faro/safety-code/v1` | Safety code |
| `faro/wrapped-secret/v1` | AAD for passphrase-wrapped secrets, as the bare tag bytes (above) |
| `faro/key-rewrap/v2` | Account-signed replacement of its wrapped copies (§4.3) |
| `faro/passkey-copy/v1` | AAD of a passkey copy of the seed (§4.3) |
| `faro/key-transfer/v1` | Payload sealed to hand the seed to another device (§4.4) |
| `faro/link-secret/v1` | What a link's secret is made from (§5.3) |
| `faro/enroll-proof/v1` | What a device's link proof authenticates (§5.3) |
| `faro/invite-proof/v1` | What an ally's link proof authenticates (§5.3) |
| `faro/group-roster/v1` | Facilitator-signed group roster entry (§10.2) |
| `faro/group-roster-genesis/v1` | `prev_hash` of a group's first roster entry (§10.2) |
| `faro/group-roster-snapshot/v1` | Facilitator-signed roster snapshot (§10.5) |
| `faro/group-epoch-key/v1` | Commitment to a group epoch key (§10.3) |
| `faro/group-safety-code/v1` | Group safety code (§10.8) |
| `faro/group-message/v1` | Author-signed group message: a reach out, a note, a check-in or a reply (§11) |
| `faro/group-message-epoch/v1` | AAD under which an epoch key wraps a whole-group message's content key (§11.2) |
| `faro/group-message-body/v1` | Group message body AAD (§11) |
| `faro/device-inbox-key/v1` | Device-signed inbox key a block list is sealed to (§12.1) |
| `faro/block-list/v1` | Member-signed, versioned block list (§12.2) |
| `faro/block-list-body/v1` | Sealed block list AAD (§12.3) |
| `faro/push-send/v1` | Instance-signed request to the push relay (§14.3) |
| `faro/push-handle/v1` | AAD of a push handle, as the bare tag bytes (§14.2). Only the relay seals and opens one |

Six more strings are not tags but the contexts of `BLAKE3-derive-key`, which makes a key or an id from a secret: `faro account signing key v1`, `faro account encryption key v1` and `faro passkey copy v1` (§4.3), `faro key transfer id v1` (§4.4), `faro link proof root v1` (§5.3) and `faro app-sign-in challenge v1` (§14.1).

## 3. Events and the hash chain

### 3.1 Header

| Field | Type | Notes |
|---|---|---|
| `v` | u16 | `1` |
| `instance_id` | string | `inst_…` |
| `device_id` | string | `dev_…` |
| `seq` | u64 | Strictly increasing per device, starting at `0` |
| `prev_hash` | 32 bytes | Chain hash of the previous event, or the genesis hash for `seq = 0` |
| `ts_ms` | i64 | Wall clock, Unix milliseconds |
| `mono_ms` | u64 | Monotonic milliseconds since boot |
| `boot_id` | string | Opaque, per boot |
| `kind` | string | `capture`, `flag`, `tamper`, `settings_change`, `agent_restarted`, `paused`, `resumed`, `goodbye`, `boot`, `shutdown` (a `restored` body, §3.7, is `resumed`) |
| `urgency` | string | `none`, `normal`, `urgent` |
| `body_hash` | 32 bytes | `BLAKE3(nonce ‖ ciphertext)` of the encrypted body, or 32 zero bytes if there is none |
| `body_len` | u64 | Ciphertext length, or `0` |

`signing_bytes` encodes these fields in table order under the tag `faro/event-header/v1`. `kind` and `urgency` are encoded as their strings.

- **Signature:** Ed25519 (strict verification) by the device key over `signing_bytes`.
- **Chain hash:** `BLAKE3(signing_bytes)`. The next event's `prev_hash` must equal it.
- **Genesis hash:** `BLAKE3(Canonical("faro/genesis/v1").str(instance_id).str(device_id))`.

Because the header commits to the body through `body_hash`, the instance can verify the whole chain from headers alone, even after retention has deleted the body blobs.

### 3.2 Verification outcomes

`faro_crypto::chain::verify_next` checks a header against the stored chain head:

| Situation | Result | Instance action |
|---|---|---|
| `seq == next_seq` and `prev_hash` matches | `Contiguous` | Store |
| `seq > next_seq` | `Gap` | Store, raise an urgent `chain_gap` alert |
| `seq == next_seq` but `prev_hash` differs | `Fork` | Reject, raise an urgent alert (history was rewritten) |
| `seq < next_seq` | `Behind` | `duplicate` if the header hash matches what is stored, otherwise reject and raise an alert |
| Bad signature | `BadSignature` | Reject, raise an urgent `invalid_signature` alert |

**Device upload rules** (`faro_client::uplink::drain_events`). The device uploads in `seq` order, at most 200 events and 4 MiB of events per batch, and reads the per-event answers in order. It deletes an event from its outbox only when the answer is `accepted` or `duplicate`, or when it is `rejected` for any reason but `retry_later`: the same bytes will never be accepted, so the device reports the refusal and then drops it rather than resending it on every pass. Refusals the instance raises no alert for itself (an event over the 1 MiB body limit, a malformed one) are reported by the desktop service as an urgent `integrity_failure` naming the event's kind and the reason, so allies don't see a bare `chain_gap` when the next event arrives. The first `retry_later` and everything after it stay queued. `acked_through` doesn't decide what is deleted (after a refused event it counts the gap as held, and after a restore it counts events the device no longer has), and neither does a heartbeat's. A `413` halves the batch and tries again; for one event alone it stops the pass and keeps the event (the instance's `upload_stalled` then tells allies). A `429` stops uploads until its `Retry-After` (at most 15 minutes; 60 s without one).

**A device behind the instance** (`faro_core::Outbox::skip_past`). When a device's state is put back to an older copy (a backup, a VM snapshot, a restored phone) or its outbox is lost, the instance already holds events at the seqs the device would sign next: each is refused as `conflicting_rewrite`, and the first one after the instance's head as a `fork`. The device can't re-sign those events at new seqs (the body is sealed to its `seq`), so it moves its chain head past the instance's instead: to `acked_through + 2`, keeping `prev_hash`, since nothing can link to an event whose hash it doesn't know. It does so when an upload's or a heartbeat's `acked_through` is at or past its head, or when the instance refuses one of its events as `conflicting_rewrite`, `late_event_in_recorded_gap` or `fork` while its head is at most `acked_through + 1`. It then records an urgent `integrity_failure` saying the event log was put back to an older copy, which the instance stores as a gap (and raises `chain_gap` for); everything after it links on. Of what was signed before the instance answered, a `tamper` event is written again past the instance's head: the device still knows what it said (the service's memory of the events it committed in this run, the phone's report log), so it seals the same signal at a new seq, at most twice. The other events signed before the answer are lost, and the instance has alerted on each of those. A skip of more than 2³² seqs is refused, so an instance can't use up the device's `seq` space.

### 3.3 Urgency floor

The member controls the device, so a modified client could sign a tamper event as `none`. The instance stores the signed header verbatim but computes `effective_urgency = max(header.urgency, kind.min_urgency())`:

| Kind | Floor |
|---|---|
| `tamper`, `goodbye` | `urgent` |
| `settings_change`, `paused`, `resumed` | `normal` |
| everything else | `none` |

Context-only signals (VPN, VM, remote desktop, browser without the extension, which on Linux is a browser whose address couldn't be read) are **not** sent as `tamper` events. They appear in the daily report's `health.context`.

An interactive session of any OS account with no connected agent for 90 s **is** a `tamper` event (urgent floor), `unmonitored_user_session` with the account's short name: every account on the computer is monitored (ARCHITECTURE §3.1).

A window hidden from screen capture is a `tamper` event (urgent floor), `window_hidden_from_capture` with `app`: the app's display name (or its bundle id when it has none), at most 64 characters, never a window title (ARCHITECTURE §3.7). It is appended to the agent ↔ service IPC's positional `TamperSignal` mirror, so older variants keep their positions; an agent and service of different versions that don't both know it can't exchange it, which the package avoids by shipping them together.

A `capture_failing` tamper event is raised for repeated failed captures (`capture_failure_threshold` of the last 10 attempts; `consecutive_failures` is then the failures among them, or in a row if more), and also when the session at the screen has a connected agent that nothing is captured from: no capture attempt for the longest regular interval plus two mean intervals of awake time, while no member pause, lock, idle or sleep explains it. `consecutive_failures` then counts the captures missed at the mean interval.

Its optional `one_display` (boolean, default `false`, left out when `false`) is `true` when it is one monitor that failed, or was left out of what is shared, several captures in a row while the others were captured. Which monitor is not said: its id means nothing to a reader. Readers must accept bodies without it, and readers that predate it read the event as the whole screen failing. On the agent ↔ service IPC it is a variant of its own at the end of the mirror, since a field can't be added to one.

A desktop session whose screen Faro has no way to see is a `tamper` event (urgent floor), `unsupported_desktop` with `desktop`: the desktop's name as the session gives it (`gnome` and `kde` for those two, `unknown` when there is none), without control characters and those that reorder text (the list of §5.1), at most 64 bytes. Only Linux sends it (LINUX.md §8.3), once for each start of the agent, and no `capture_failing` follows for the same session until a capture has worked in it. Where a `capture_failing` for that session is already open, it is left out, and a `restored` for `capture_failing` follows when a capture works for the account. The service knows this until it restarts: an agent that starts after that can bring an `unsupported_desktop` beside the open `capture_failing`, and each then has its own `restored`. A reader that predates it shows a tamper event it has no words for. It is at the end of the IPC mirror too.

When the failures are because Screen Recording is off, the event is `permission_revoked` (`permission: "screen_recording"`) instead, and no `capture_failing` follows for the same run of failures. Its optional `never_granted` (boolean, default `false`, left out when `false`) is `true` when the device never saw the permission granted to that account on this enrollment, rather than saw it turned off. Readers must accept bodies without it, and readers that predate it read the event as a permission turned off. The agent ↔ service IPC doesn't carry the field: only the service decides it.

**On Linux** `permission_revoked` has these `permission` strings (LINUX.md §8.1). A reader that doesn't know one shows it as a permission that was turned off, by its name.

| `permission` | What was taken away | Who decides | Over (§3.7) when |
|---|---|---|---|
| `screen_cast` | The member declined or stopped the desktop's screen share, or never allowed it (`never_granted`) | The service, from a failed capture that gives this as its reason. Refused as a signal from an agent | A capture works for the account |
| `gnome_shell_extension` | Faro's GNOME Shell extension was turned off: the app in front isn't known | The agent | The extension answers the agent |
| `gnome_shell_extension_unavailable` | The extension is there and can't run. Nobody is said to have done it | The agent | The same |
| `kwin_script` | Faro's script in KWin is kept from running: the app in front isn't always known | The agent | It ran for ten minutes of use |
| `kwin_screenshot` | A desktop file or link of the member's own took KWin's permission from Faro, which then shares the screen instead | The agent | KWin gives a picture |
| `accessibility` | The session's accessibility was switched off: the address in a browser can't be read. (On a Mac the same string is the permission for window titles and addresses) | The agent | It is seen on again |

`wayland_token_lost` has no fields. It means that the desktop had allowed the share, refused to restore it (after another monitor or an update, say) and asked anew, and that ten minutes went by without a new approval (LINUX.md §6.5). The agent decides it. It is over when a share is open again, not when it is only approved, or when a capture works in a session that needs no share. A first question that is declined is `screen_cast`, never this.

`flag` and `tamper` bodies carry an optional `account` field: the short name of the OS account the event came from, when it concerns one session (ARCHITECTURE §3.6). Report flagged moments, tamper records and timeline spans carry it too. It is inside the encrypted body, so the instance never sees it. Readers must accept bodies without it.

A report's timeline span carries an optional `session` as well, on Linux: `{ "type": "wayland", "desktop": "gnome" }`, the kind of that account's desktop session (LINUX.md §8.4). `type` is `x11` or `wayland`, a string so that a reader can show another; `desktop` is made fit as in `unsupported_desktop` and left out when it isn't known. The service on the computer takes it from the operating system, not from the agent. A change of it starts a new span. Readers must accept spans without it.

### 3.4 iPhone additions

An iPhone enrolls with `platform: "ios"` (`POST /v1/devices/enroll`). It blocks rather than watches (docs/IOS.md), so it sends no thumbnails. Everything below is additive: readers must accept bodies without the new fields, and no signed or hashed encoding changes, so `PROTOCOL_VERSION` stays 1. Every new body is inside the encrypted body; the instance sees only the usual header.

**Tamper signals.** Three new `tamper` signals, all active tamper and so floored at `urgent` like every `tamper` event, and tamper-class (`notify::policy::is_tamper_class` picks them out by kind):

| `signal` | Fields | Meaning |
|---|---|---|
| `screen_time_revoked` | none | Screen Time authorization is no longer approved, so Faro can be deleted. |
| `filter_off` | `cause`: `vpn_disconnected`, `on_demand_off`, `other_vpn`, `profile_removed` or `unknown` | The DNS filter is off, and how the phone could tell. |
| `settings_cleared` | none | Faro's Screen Time settings were found cleared or changed while authorization stands. |

Three new context-only signals, `doh_dropped`, `other_vpn` and `jailbreak_suspected` (no fields), are not sent as `tamper` events. They appear in the daily report's `health.context` like the desktop ones. The agent to service IPC mirror does not carry any of the six: only an iPhone produces them.

**Android.** An Android phone enrolls with `platform: "android"` and watches like a computer (docs/ANDROID.md), so it reuses the desktop's signals (`permission_revoked` with `permission` `accessibility_service` or `device_admin`; `accessibility` stays the Mac's window-title permission, `window_hidden_from_capture`, `capture_failing`). It adds two context-only signals with no fields, `battery_optimization_on` and `usb_debugging_on`, which appear in `health.context` only. The IPC mirror doesn't carry them: the Android app runs the service in its own process.

**Blocked lookups and shields.** Two new body types, both `capture`-class: the header `kind` is `capture` and the urgency is `none`.

- `blocked_summary`: `bucket_start` (ms since the epoch), `bucket_secs`, `by_category` (category to count), `hosts` (a list of `{host, category, count}`, the host only, never a path or query) and `other_hosts` (blocked lookups of hosts not listed).
- `shield_summary`: `bucket_start`, `bucket_secs`, `shown` and `closed`. Counts only, never app names.

**Flags from DNS bursts.** A burst of blocked lookups is an ordinary `flag`. Its reason has source `dns`, and the label carries the explanation, for example `dns:adult ×6, 4 hosts, 3 min, screen on`.

**Pending loosening.** A `settings_change` body gains optional `requested_at`, `takes_effect_at` and `cancelled_at` (ms since the epoch) and `delay_secs`. They are left out when not set. A change that blocks more carries none of them. A loosening is sent when it is asked for (`requested_at`, `takes_effect_at`, `delay_secs`), again when it takes effect (the same fields) and, if the member cancels it, with `cancelled_at`. An iPhone sends them for its own choices (the `ios.*` keys below, waited on the wall clock) and for the member's web block list (the `block.*` keys of §12.5, waited on the boot clock as on a computer), both through `faro_core::loosening`, and the request is `urgent` in both (docs/IOS.md §9).

**iPhone setting keys.** An iPhone's `settings_change` entries (`key`, `old`, `new`) use this vocabulary, which the web app renders in words ("Gambling sites will be unblocked on iPhone-X tomorrow at 21:04"). The code is `apps/ios/FaroKit/Sources/FaroKit/Choices.swift` and `web/src/lib/feed/ios-settings.ts`.

| Key | Values |
|---|---|
| `ios.category.<name>` (`gambling`, `violence`, `proxy_vpn`) | `blocked` or `allowed` |
| `ios.site` | `old` is the domain when it was unblocked, `new` when it was blocked |
| `ios.apps`, `ios.app_categories`, `ios.web_domains`, `ios.web_domain_categories` | how many are blocked, as a number. Which ones is never sent: Screen Time hides them |
| `ios.explicit_media`, `ios.app_removal_protection`, `ios.automatic_time` | `on` or `off` |
| `ios.app_rating` | `4`, `9`, `12`, `17` or `off` |
| `ios.delay_hours` | the loosening delay in hours, `0` to `72` |

A reader that doesn't know a key shows it as `key: old → new`.

**Allies see** these in the web app and reports, which render them from the decrypted body: "Screen Time protection is off on iPhone-X", "Faro's web filter is off on iPhone-X", "Faro's Screen Time settings were changed on iPhone-X". Alert emails stay content-free (the instance cannot tell which signal it was).

### 3.5 What the feed's readers check

The instance knows every recipient's public key and sealed boxes are anonymous, so a valid seal proves nothing about who wrote an item. The web app therefore checks every event and report in `GET /v1/ally/feed` against the device's signature before it shows it, the same way for the member and for allies (`web/src/lib/feed/verify.ts`, `open.ts`; the encodings are `web/src/lib/crypto/event.ts`, checked against the `event_chain` and `report_header` test vectors).

**What the instance serves.** Each `event` and `report` item carries `header` (the `EventHeader` or `ReportHeader` as the device signed it) and `sig`. The response carries `device_endorsements`: `device_id` to the member-signed `Signed<DeviceEndorsement>` of each device in the page, and `device_names`: `device_id` to the member-signed `Signed<DeviceName>` (§5) of each device in the page that has one, which the member stores with `PUT /v1/me/devices/{id}/name` (the instance keeps only one newer than the last). A reader shows a device's name from it only if it verifies under the member key and names this instance, member and device; otherwise it names the device from a report it signed, or not at all. `GET /v1/ally/chain?member_id=&device_id=&from_seq=&limit=` (at most 1000 per page, the same access as the feed) serves one device's stored headers in ascending `seq` as `{received_at_ms, header, sig}`, including the urgency `none` events the feed leaves out, with `has_more`. All of these fields are additive: older readers ignore them.

**The member key.** Everything is checked against the member's signing key, from a source the reader trusts:

- the member's own key, once unlocked in their browser;
- for an ally, the key they compared by safety code, which their `PersonEndorsement` of the member records (§5.2). If the server now reports a different key, the compared one is still used, and anything signed only with the new one fails.
- An ally who hasn't compared codes is checked against the key the server reports, and every item is shown as **Unconfirmed** with a notice saying the server could have made it up.

**Checks, in order.**

1. The device's endorsement verifies under the member key and names this instance, member and device.
2. The header verifies under the endorsed device key (strict Ed25519 over `signing_bytes`), names this instance (and, for a report, this member), and agrees with the item's plain fields: device, `seq`, `ts_ms`, `kind`, and `urgency` equal to `max(header.urgency, kind floor)` (§3.3); for a report, device and period.
3. When the content is fetched: `alg`, `BLAKE3(nonce ‖ ciphertext)` and the ciphertext length match `body_hash` and `body_len`, and a decrypted report's `device_id`, period, `first_seq` and `last_seq` match its header (as `open_report` does).
4. For each device, the chain from the lowest to the highest `seq` the passing items cover (events' `seq`, reports' `first_seq` and `last_seq`): every link verifies under the device key; `seq 0` carries the genesis hash; each `prev_hash` is the chain hash of the link before it; `seq` and receive times only go up; every feed event is the link at its `seq`; no `seq` in the range is missing; and every stored link above urgency `none` that was received inside the feed's time window is in the feed.

**What the reader shows.** An item failing step 1, 2 or 3, or not in its device's chain, is marked **Not verified** with the reason, and its details are not shown. A missing `seq` (a gap, also noting when a daily report counts those events), a link left out of the feed, and a chain that doesn't link are listed above the feed. Server alerts (`type: alert`) are the instance's own and carry nothing to check; they stay labelled **Server**.

**Limits.**

- A gap doesn't say who made it: a device that lost events from its outbox leaves one too (and the instance raises a `chain_gap` alert). The reader can only say that something is missing.
- The newest events can be withheld without a trace until a later event, or the next daily report's `last_seq`, shows the gap. Events before the lowest `seq` the feed shows are judged only where a report's range covers them.
- A whole daily report can be withheld; only the events it would count are checked, through the chain.
- Fetching stops at 20,000 headers per device; the reader then says the history was checked only in part.
- Headers expire after `event_header_days`. A member who chose a shorter header window than blob window can see gaps inside an old report's range.

### 3.6 Report header

A daily report is sealed like an event body (§4.1) and uploaded with `POST /v1/reports`. It is not a chain event: it has no `seq` and no `prev_hash`. The device signs a `ReportHeader` with its device key (strict Ed25519), flattened with `sig`:

| Field | Type | Notes |
|---|---|---|
| `v` | u16 | `1` |
| `instance_id` | string | |
| `member_id` | string | `usr_…` |
| `device_id` | string | |
| `period_start_ms`, `period_end_ms` | i64 | The report's day, in Unix milliseconds |
| `first_seq`, `last_seq` | `Option<u64>` | The events the report counts; absent when it counts none. `2^64 - 1` is refused (§2) |
| `body_hash` | 32 bytes | `BLAKE3(nonce ‖ ciphertext)` of the report |
| `body_len` | u64 | Ciphertext length |

`signing_bytes = Canonical("faro/report-header/v1").u16(v).str(instance_id).str(member_id).str(device_id).i64(period_start_ms).i64(period_end_ms).opt_u64(first_seq).opt_u64(last_seq).fixed(body_hash).u64(body_len)`, with `opt_u64` as in §2. The body's AAD is in §4.1. The header is checked against the device's endorsement like an event header (§3.5).

### 3.7 Back on: `restored`

A `tamper` event says something went off at one moment. A device that later sees that condition end says so with a `restored` body, so a reader can show next to the alert whether it is still off ("Screen Recording has been back on since 14:05"). It is additive, as in §3.4: only inside the encrypted body, no signed or hashed encoding changes, and no new header `kind`.

| Field | Type | Notes |
|---|---|---|
| `type` | string | `restored` |
| `signal` | string | The `signal` of the tamper signal whose condition ended (`faro_proto::body::TamperSignal::name`). A string, so a reader shows one it doesn't know as a plain resume |
| `permission` | string, optional | For `permission_revoked`: which permission is back |
| `one_display` | boolean, optional | For `capture_failing`: it was one monitor, not the whole screen (§3.3). Left out when `false` |
| `account` | string, optional | The OS account, as on the `tamper` body it ends |

- **Header.** `kind` is `resumed` (`EventBody::kind`) and the device signs it `normal`, the `resumed` floor (§3.3). So the instance sees a `resumed` event and its time, as it does for a member's resume, and nothing about what came back. An instance of any version stores it; it is not tamper-class and goes to the hourly digest, where it can be switched off.
- **When it is sent.** Only when the device saw the condition end, and only after it reported it, never because a device went quiet. Today: `permission_revoked` for the capture permission (`screen_recording`, Linux's `screen_cast`, or Android's `accessibility_service`) when it is seen granted again, including after a `never_granted` report (the accounts with one outstanding are kept in the service's `permissions.json`, so a restart in between doesn't lose it); a Mac's optional `accessibility` when it is seen on again; `capture_failing` once the failures have left the window of the last 10 attempts; `filter_off` on a computer when the DNS keeper sees the filter on again (BLOCKING.md §11), and on Android when every cause the app raised has cleared (the app's `AndroidTamper::FilterOn`, through `TamperSignals::poll_restored`). What only an agent sees begin and end comes from the agent (`AgentMsg::Restored`): GNOME's extension on again (`permission_revoked` with `gnome_shell_extension` or `gnome_shell_extension_unavailable`), Faro's script in KDE left to run again or KDE's permission to see the screen back (`kwin_script`, `kwin_screenshot`), every monitor seen again or known to be gone (`capture_failing` with `one_display`), a lost screen share open again (`wayland_token_lost`). The service passes it on only for a condition that was reported for that account, which it keeps in `permissions.json` with the rest, so that an agent started at a later login can end it, and one can't make it up. `unsupported_desktop` ends when a capture works for the account; so does `wayland_token_lost` where no share is needed. All these, and `accessibility`, wait until the report is 60 s old: within that time a second report would be left out as a repeat, and the last word would be wrong. One `restored` per reported condition. A `restored` still waiting to commit is dropped when the same condition is reported again, so it can never land after a newer `tamper` event it doesn't answer.
- **Not sent** for `unmonitored_user_session`, `window_hidden_from_capture`, `filter_bypassed`, `integrity_failure` and the other one-off signals, nor by an iPhone: an iPhone's daily report already says when its filter and Screen Time were on (`ios.protection`), and readers use that.
- **Readers.** Readers before this version can't parse the body: the web app shows the item as **Monitoring resumed** (its title comes from the header `kind`), and `faro_core::open_event_body` in older builds refuses it as it refuses any body type it doesn't know. A reader matches a `restored` to the alert it ends by device, `signal`, `permission`, `one_display` and `account`, in chain order, and believes it only when the item passed the checks of §3.5. `web/src/lib/feed/now.ts` does this for the feed; with no later word from the device it says the device hasn't said so, and after a `missed_checkin` that it doesn't know.
- **Old devices** never send it, so a reader can't tell "still off" from "a device that predates `restored`". The web app's wording says only what the device said.

## 4. Encryption

### 4.1 Items

Every encrypted item (an event body or a report) uses the same layout:

1. Generate a random 32-byte content key (CK) and a 24-byte nonce.
2. `ciphertext = XChaCha20-Poly1305(CK, nonce, plaintext, aad)`.
3. For each recipient, `wrapped_key = crypto_box_seal(CK, recipient_x25519_pubkey)` (libsodium sealed box).

```json
{
  "alg": "xchacha20poly1305",
  "nonce": "<base64url>",
  "ciphertext": "<base64url>",
  "envelopes": [{ "recipient": "usr_…", "key_id": "<16 hex>", "wrapped_key": "<base64url>" }]
}
```

The recipients are every active ally **and the member** (§5.1 transparency).

The AAD binds a ciphertext to its context, so the instance cannot swap bodies between events:

| Item | AAD |
|---|---|
| Event body | `Canonical("faro/event-body/v1").str(instance_id).str(device_id).u64(seq)` |
| Report body | `Canonical("faro/report-body/v1").str(instance_id).str(device_id).i64(period_start_ms).i64(period_end_ms)` |

The plaintext is UTF-8 JSON of `EventBody` (tagged by `"type"`) or `DailyReport`. The only image type that can appear in it is `BlurredThumbnail` (`{width, height, transform, png}`, the PNG in base64url), a PNG that was blurred before encryption. Rust makes and reads one only through its checks (`BlurredThumbnail::new`): at most 320 px a side, `width` and `height` equal to the PNG header's, a `transform` of 1 to 32 printable ASCII characters and at most 512 KiB of PNG.

### 4.2 Keys, signatures, key identifiers and safety codes

- **Signing keys** are accepted only as the canonical encoding (`y < p`) of an Ed25519 point that is not of small order (`faro_crypto::validate_sign_pubkey`, the web app's `isUsableSignKey`).
- **Signature verification is strict** everywhere (`faro_crypto::verify`, which is ed25519-dalek's `verify_strict`, and the web app's `verify`): the key is accepted as above, `s` is below the group order `L`, `R` decodes canonically and is not of small order, and `[s]B - [k]A` with `k = SHA-512(R ‖ A ‖ msg) mod L` encodes to exactly `R`. That last check is the cofactorless equation. A verifier that checks the cofactored equation instead (RFC 8032 allows either, and `@noble/curves`' own `verify` does) also accepts an `R` with a torsion component, so it accepts signatures Rust refuses. The vectors' `ed25519_strict` cases are where the two differ.
- `key_id(pk)` is the first 8 bytes of `BLAKE3(Canonical("faro/key-id/v1").bytes(pk))`, as lowercase hex.
- `safety_code(a, b)`: over the two accounts' signing keys (§5.2). Sort the two keys bytewise, compute `h = BLAKE3(Canonical("faro/safety-code/v1").bytes(lo).bytes(hi))`, then take 60 bytes of BLAKE3 XOF output from `h`. Map each byte `b` to the digit `b mod 10` and print the result as 12 groups of 5 digits.

### 4.3 Account keys

Every account has one key set, made once in the client, whatever the person does on the instance. Member, ally, participant and facilitator are relationships between accounts, recorded in signed lists that name those keys (§5, §5.1, §10). A person who is several of these holds one set.

**The key set.** It comes from one secret. `BLAKE3-derive-key(context, input)` below is BLAKE3 in its key-derivation mode with that context string (`blake3::derive_key`).

- **The seed** is 32 random bytes, made in the client (`faro_crypto::AccountSeed`; the web app's port is `web/src/lib/crypto/account.ts`). It leaves the client only wrapped (below) or sealed to another of the same person's devices (§4.4).
- **The signing key** is the Ed25519 key whose seed is `BLAKE3-derive-key("faro account signing key v1", seed)`.
- **The encryption key** is the X25519 key whose secret is `BLAKE3-derive-key("faro account encryption key v1", seed)`.
- **The binding** is a `MemberEncKeyBinding` (§5) signed by the signing key. Its `member_id` is the account's id, whatever the account does.

The signing key is the account's identity. A safety code covers it (§4.2, §5.2), a device pins it at enrollment, and it signs the account's manifests, block lists, roster entries, messages and endorsements. The two keys are made together and replaced together. There is no way to change one and keep the other.

| Route | |
|---|---|
| `PUT /v1/me/keys` | `{sign_pubkey, enc_pubkey, enc_binding, wrapped_keys}`, once: `409 keys_exist` afterwards. Answers `201` with the same four fields |
| `GET /v1/me/keys` | The same four fields. `404` before the account has keys |
| `PUT /v1/me/keys/wrapped` | A signed `KeyRewrap`: new wrapped copies of the same keys (below) |
| `POST /v1/me/keys/replace` | New keys in place of lost ones (below) |
| `GET /v1/members/{id}/keys` | `{member_id, member_sign_pubkey, member_enc_key}`, `member_enc_key` being the signed binding. Served to the member and to the member's own devices (a pending one included); `404` to anyone else, an instance admin too |

`PUT /v1/me/keys` and a replacement check, cheapest first: `wrapped_keys` is a JSON object of at most 16 KiB (`400 invalid_wrapped_keys`); both keys are usable (`400 invalid_sign_pubkey`, `400 invalid_enc_pubkey`; §4.2 and §5.1 rule 4); the binding names this instance, this account and exactly `enc_pubkey` (`400 binding_mismatch`); and it verifies under `sign_pubkey` (`400 bad_binding_signature`). Keys another account already holds are `409 key_in_use`.

**When.** An account makes its keys before the first thing that needs them: enrolling a device, sending or accepting an invitation or a proposal, opening or joining a group, writing a message, an endorsement or a key transfer. Each answers `409 keys_required` without them, and clients offer to make them at the first sign-in. `POST /v1/invites/{token}/accept` carries no key. An account without keys can still sign in, and an admin can still administer.

**Other people's keys.** Wherever the instance serves one person's key to another (`ally_keys` in `GET /v1/me/allies`, `member_keys` in `GET /v1/ally/members`, the recipients of a message), it serves `{sign_pubkey, enc_pubkey, enc_binding}` together (`AccountPublicKeys`). A client uses an encryption key only after it has checked both keys as in §4.2 and verified the binding under the signing key served with it (`faro_crypto::verify_account_keys`). What that signing key is worth is §5.2.

#### Wrapped copies

`wrapped_keys` is the seed, locked once for each way of opening it:

```json
{ "v": 2,
  "recovery":   WrappedSecret,
  "passphrase": WrappedSecret,
  "passkeys":   [ PasskeyCopy ] }
```

- **`recovery` is always there.** A client never writes `wrapped_keys` without it and refuses to use one it is served without it. Recovery codes are 160 random bits written as 8 groups of 4 Crockford-base32 characters. The code is wrapped in its canonical form: uppercase, groups joined by `-` (`7K2M-…`). Clients normalize what a person types first: case, spaces and dashes don't matter, `I` and `L` read as `1`, and `O` as `0`.
- **`passphrase` is optional.** A client offers to leave it out only where the person has another copy they can open on that device: Faro Ally's device copy (ALLY-APP.md §9.3) or a passkey copy (below). Without either, the recovery code would be typed at every unlock.
- **`passkeys`** is optional, at most 8. `null` reads as none.
- `v` is `2`. Readers ignore fields they don't know. To the instance the whole value is a JSON object of at most 16 KiB and nothing more.

Each `WrappedSecret` holds the 32-byte seed:

```json
{ "v": 1, "kdf": "argon2id13", "params": { "m_cost_kib": 65536, "t_cost": 3, "p_cost": 1 },
  "salt": "<16 bytes b64url>", "nonce": "<24 bytes b64url>", "ciphertext": "<b64url>" }
```

- The key is derived with Argon2id v1.3 and `p = 1`, which matches libsodium's `crypto_pwhash_ALG_ARGON2ID13`. The cipher is XChaCha20-Poly1305 with AAD `faro/wrapped-secret/v1`.
- **Passphrase bytes.** A passphrase is wrapped under its UTF-8 in Unicode **NFC** (`faro_crypto::passphrase_bytes`, `passphraseBytes` in the web app), so the same text typed or pasted in decomposed form elsewhere (an "é" as `e` plus a combining accent, Hangul as jamo) opens it. NFC, not NFKC: compatibility characters such as full-width letters stay as typed. A passphrase copy is opened under the NFC form only. Both sides check the rule against `passphrase_nfc` in the shared test vectors.
- Readers must ignore fields they don't know, and must refuse parameters they can't afford. The web app accepts `m_cost_kib` up to 1 GiB (Rust: 4 GiB).

After opening any copy, the client derives both keys from the seed, compares them with the stored public keys and verifies the binding (`faro_crypto::AccountKeys::open`). A changed copy can't put other keys in their place.

#### Changing the copies

The keys never change, only their copies. Setting, changing or removing a passphrase, making a new recovery code, and adding or removing a passkey copy are all one request: `PUT /v1/me/keys/wrapped` takes a signed `KeyRewrap`, flattened with `sig` like an endorsement:

| Field | Type | Notes |
|---|---|---|
| `instance_id` | string | |
| `account_id` | string | |
| `sign_pubkey` | 32 bytes | The account's signing key, which must be the stored one |
| `issued_at_ms` | i64 | Within 5 minutes of the instance's clock, and later than the last change |
| `wrapped_keys` | string | The **JSON text** of the new value, exactly as signed. The instance verifies, then parses and stores it |

`signing_bytes = Canonical("faro/key-rewrap/v2").str(instance_id).str(account_id).fixed(sign_pubkey).i64(issued_at_ms).str(wrapped_keys)`.

It answers `{updated_at_ms}`. Refusals: `400 rewrap_mismatch` (another instance or account), `400 stale_request` (`issued_at_ms` too far from the clock), `400 invalid_wrapped_keys`, `409 keys_required`, `400 bad_rewrap_signature` (not the stored key, or a bad signature) and `409 stale_request` (the copies were changed more recently than `issued_at_ms`).

The instance can't tell a good wrapped copy from garbage, so the signature is what stops a stolen session from overwriting an account's copies and locking the person out. Carrying the value as signed text means nobody has to canonicalize JSON. The freshness rules stop an old request from being replayed to restore an old passphrase.

Before uploading, the client opens the `recovery` and `passphrase` copies from the exact text it will send and checks that the seed inside is the account's. A passkey copy can't be opened again without asking the person, so it is checked once, when it is made. A client removes the passphrase only together with a new recovery code. A change of copies notifies no one: the keys are the same.

#### Passkey copies

A browser has nowhere the instance can't reach to keep a key, which is why the web app asks for a secret at every unlock. A passkey gives it one: an authenticator computes a secret that only it can compute (the WebAuthn `prf` extension), and that secret opens a copy of the seed.

```json
{ "credential_id": "<base64url>", "prf_salt": "<32 bytes, base64url>",
  "nonce": "<24 bytes, base64url>", "ciphertext": "<base64url>",
  "label": "…", "added_at_ms": 0 }
```

- **Making one.** The browser creates a credential with the instance's host as relying-party id, user verification required and the `prf` extension asked for. It stops if the answer says `prf.enabled` is false, or if it has no `prf` and comes from a provider known to give no PRF output (by AAGUID: Bitwarden, today). An answer with no `prf` from anything else goes on, because only the next step can tell. It then asks for an assertion from that credential alone (`allowCredentials`), again with user verification required, and with `prf.evalByCredential` mapping its id to `{first: prf_salt}`, a fresh random salt. With the 32-byte result `prf.results.first` as `out`: `key = BLAKE3-derive-key("faro passkey copy v1", out)` and `ciphertext = XChaCha20-Poly1305(key, nonce, seed, aad = Canonical("faro/passkey-copy/v1").str(instance_id).str(account_id).bytes(credential_id))`. The ciphertext is 48 bytes. The copy is added to `wrapped_keys` by a `KeyRewrap`, so only someone holding the keys can add one. A credential made but left without a copy (no PRF output, the second step cancelled, or the copy not opening) is reported with `PublicKeyCredential.signalUnknownCredential` where the browser has it, so a provider that listens can delete it, and the person is told it was saved and where to delete it.
- **Opening one.** The browser asks for one assertion with every copy's credential in `allowCredentials` and each one's own salt in `prf.evalByCredential`, user verification required. It opens the copy of whichever credential answered, then makes the checks above.
- **Limits.** `credential_id` is 1 to 1023 bytes. `label` is what the person called it, at most 64 characters, shown in Settings next to `added_at_ms`. Removing a copy is a `KeyRewrap` without it.
- **No sign-in.** The instance never sees or verifies the assertion. The browser makes the challenge itself, and nothing checks it. A passkey copy unlocks keys for someone who is already signed in. It is not a way to sign in, and signing in with a passkey (the note in `server/src/auth/passkey.rs`) is a separate thing that may later use the same credential.

A passkey that a provider syncs between a person's devices opens the copy on each of them. That is the convenience, and it means the provider's account protects the keys as well. An authenticator without `prf` can't be used, and the client says so. That includes passkeys kept in Bitwarden: as of December 2026 its browser extension answers WebAuthn requests in the browser's place and passes on no `prf`, and its Android and iOS passkey providers return no PRF output either. A passkey provider can't be made to work here without a PRF output: the copy needs a secret the instance can't get, and nothing else in the assertion is one. The result is asked for in a second step, not at creation, because fewer authenticators give one then. The extension uses the secret an authenticator keeps for requests with user verification, so a copy can't be opened without the device's own check. Faro Ally keeps its device copy (ALLY-APP.md §9.3) and doesn't use passkey copies.

#### Replacing lost keys

A person who can open no copy of their seed can't be helped by anyone: the instance holds only wrapped copies. They may start a new key set. `POST /v1/me/keys/replace` takes what `PUT /v1/me/keys` takes, for a new seed, and answers `{sign_pubkey, enc_pubkey, to_reapprove: [user ids]}`, the people whose active link ended.

Nothing carries over, because everything other people trusted was a statement about the old signing key. In one transaction the instance:

1. marks the old keys revoked, drops their wrapped copies, and stores the new ones. The old public keys stay, so something the account signed before can still be checked;
2. for each **active** ally link the account has, **in either direction**: ends it and starts a **pending** link in its place, marked `rekeyed_at`. Where the account was the ally, the member's feed gets the `ally_removed` alert of an ally who leaves, with detail `rekeyed:<account id>`. Where the account was the member, all of its links end together: its feed gets **one** `ally_removed` alert with that detail for all of them, and each ally is told by an alert that only they receive and that is in no feed. Links that were pending stay as they were;
3. **removes each of the account's devices**, raising `device_removed` (detail `keys_replaced`) for each one that was active. A device pinned the old signing key at enrollment and accepts nothing signed by another, so it has to be enrolled again;
4. deletes what the old key signed for the account: its recipient manifests and its block lists. It also deletes every endorsement the account made and every one made of it (§5.2);
5. leaves the account in its groups. Its roster entry changes by a `keys` change that a facilitator signs (§10.7), and whole-group posting pauses until then.

From then on it is the ordinary path. Each pair compares the new code, and each member signs a list. A member whose ally replaced their keys first signs the next version without the old key, as for an ally who left (§5.1), and then approves. A member who replaced their own keys starts a new list at version 1 and enrolls each device again. Items sealed to the old encryption key stay sealed to it.

**Checkpoints follow the key.** A browser keeps its manifest checkpoint (§5.1) for each member **and signing key**, so the first list under a new key isn't refused as a rollback of the old one. A device needs no such rule: it is enrolled again, takes a new anchor, and starts its block list checkpoint (§12.3) again with it.

**What a stolen session gains.** The old key can't prove anything, since it is lost, so this takes only a session. It is bounded:

- it needs a sign-in within the last 10 minutes (`403 reauth_required`);
- the person is emailed at once, and so is everyone whose link ended;
- it is refused for 24 hours after the last replacement (`409 keys_replaced_recently`);
- it shares nothing: the new keys read nothing until a person compares the new code (§5.2) and approves;
- what it takes away (the account's access as an ally, and its devices' reporting) a session could already take away by leaving and by removing devices. Both are announced the same way, by alerts nobody can switch off.

Other refusals: `409 keys_required` (nothing to replace), `400 keys_unchanged` (the signing or encryption key is one the account already has), `409 account_deleting`, and the checks of `PUT /v1/me/keys` above.

### 4.4 Giving keys to another device

A person signed in on a second device (a browser or Faro Ally) can be given their seed by a device that holds it. The recovery code is then needed only when no device holds it. Both devices need a session for the same account. Call the new one N and the unlocked one U.

1. N makes an X25519 key pair `(t_sk, t_pk)` for this one use and shows `t_pk` as a QR code and as text: `https://<instance>/keys/send#k=<t_pk, base64url>`. The key is in the fragment, so the instance isn't sent it.
2. U reads it by scanning or pasting. U asks the person to confirm, saying which account and that the other device must be their own and in front of them. U then opens its keys afresh, by fingerprint, passkey, passphrase or recovery code. Keys that are merely still unlocked aren't enough.
3. U chooses `check`: six decimal digits, uniformly from `000000` to `999999`. It computes `sealed = crypto_box_seal(payload, t_pk)` with `payload = Canonical("faro/key-transfer/v1").str(instance_id).str(account_id).fixed(t_pk).str(check).fixed(seed)` (`faro_crypto::seal_key_transfer`), and sends `PUT /v1/me/key-transfers/{id}` with `{sealed}`, `sealed` in base64url. `id` is the first 16 bytes of `BLAKE3-derive-key("faro key transfer id v1", t_pk)` as 32 lowercase hex digits. Then U shows the digits, and nothing else about the transfer, until the person dismisses them.
4. N asks `GET /v1/me/key-transfers/{id}` until it answers. N opens the box and checks the tag, the instance, the account and its own `t_pk` inside, then checks the seed against the stored public keys as after any unlock (§4.3). N forgets `t_sk`.
5. N asks the person to type the digits U is showing, and compares them with `check` in constant time (spaces in what was typed are ignored). N never shows `check` itself. It uses the seed only once they match. After three wrong entries it forgets the seed, and the transfer starts again from step 1.

| Route | |
|---|---|
| `PUT /v1/me/key-transfers/{id}` | `{sealed}`, 1 to 512 bytes decoded. Answers `201 {id, expires_at_ms}`. Refusals: `400 invalid_key_transfer_id`, `400 invalid_key_transfer`, `409 keys_required`, `409 key_transfer_waiting` (one waiting transfer for an account), `409 key_transfer_exists` (an id is used once), `429 rate_limited` with `Retry-After` (10 an hour) |
| `GET /v1/me/key-transfers/{id}` | `{sealed}`, once, then it is forgotten. A malformed, unknown, already served, expired or another account's id is `404`, and N keeps asking until it answers |

Both take a session of the account (a browser's cookie or Faro Ally's token), never a device key. The instance keeps a transfer for 5 minutes and serves it once. Its sealed bytes are cleared when it is served or expires, and the row (id and times, nothing secret) stays an hour for the hourly limit. It emails the person when one is stored.

**What protects it.** Only N can open the box, so only N learns the seed and the digits. That proves the receiver. The digits prove the sender: anyone who knows `t_pk` can seal a box to it, and someone who photographed N's screen and has the instance's help could deliver a false seed together with public keys that match it. They can't read U's box, though, so theirs carries digits of their own, and N refuses it unless they guessed right: three chances in a million for each code N shows. The instance alone can't do even that, because `t_pk` is never sent to it. A transferred seed is then as sure as one opened with a recovery code.

The digits do nothing for a person who is led to scan a code that isn't their own device's: the box is sealed before anything is typed. U's confirmation in step 2 stands against that, and so does serving a transfer only to the account's own sessions. N keeps the seed as any client does after an unlock: in memory, and in a device copy or under a passkey if the person chooses.

## 5. Trust: endorsements

An account's Ed25519 signing key (§4.3) is the root of trust for what it signs. For a member, that is their key directory: the devices that report for them and the people they share with. The instance stores endorsements but cannot forge them.

- `DeviceEndorsement {instance_id, member_id, device_id, device_sign_pubkey, endorsed_at_ms, min_manifest}`: the member vouches for a device key. `min_manifest` is a `ManifestRef {version, hash}` (§5.1): the manifest that was current when the member approved the device, which the device's first accepted manifest must match or exceed.
- `DeviceName {instance_id, member_id, device_id, name, named_at_ms}`: what the member calls one of their devices (1 to 64 characters, no controls, no surrounding spaces). The member's web app signs it when the member approves the device, and for a device approved before names were signed, when the member next opens their computers page. A reader who has no device list of the member's (an ally) names the device from it, so the instance can't relabel one computer as another. It is a separate statement, not a field of `DeviceEndorsement`, because devices already check the endorsement's bytes: a new field would stop older devices from activating. Of several for a device, the newest `named_at_ms` wins.
- `PersonEndorsement {instance_id, signer_id, subject_id, subject_sign_pubkey, endorsed_at_ms}`: the signer compared the safety code with the subject and it matched. It says that the signer verified the person who holds that signing key (§5.2). A valid link proof can stand in for the comparison (§5.3). It is signed by the signer, and a member's approval of an ally is one.
- `MemberEncKeyBinding {instance_id, member_id, member_enc_pubkey, endorsed_at_ms}`: an account binds its own encryption key to its signing key (§4.3). `member_id` is the account's id.

Each is signed with its signer's Ed25519 account key over its `signing_bytes` (strict verification, §4.2):

| Structure | `signing_bytes` |
|---|---|
| `DeviceEndorsement` | `Canonical("faro/device-endorsement/v2").str(instance_id).str(member_id).str(device_id).fixed(device_sign_pubkey).i64(endorsed_at_ms).u64(min_manifest.version).fixed(min_manifest.hash)` |
| `DeviceName` | `Canonical("faro/device-name/v1").str(instance_id).str(member_id).str(device_id).str(name).i64(named_at_ms)` |
| `PersonEndorsement` | `Canonical("faro/person-endorsement/v1").str(instance_id).str(signer_id).str(subject_id).fixed(subject_sign_pubkey).i64(endorsed_at_ms)` |
| `MemberEncKeyBinding` | `Canonical("faro/member-enc-key/v1").str(instance_id).str(member_id).fixed(member_enc_pubkey).i64(endorsed_at_ms)` |

The device endorsement's tag is `v2` because `min_manifest` was added; there is no `v1` in use.

On the wire, each one is the struct's JSON fields flattened together with `"sig"`.

A device **pins the member's signing key at enrollment**, and everything it trusts must be signed by that key. Endorsements record individual approvals, but they **cannot express removal**: a removed ally's old endorsement still verifies. So devices do not pick recipients from endorsements. They use the recipient manifest (§5.1).

### 5.1 Recipient manifest

`RecipientManifest` is a single member-signed, versioned list of everyone a device may encrypt to:

| Field | Type | Notes |
|---|---|---|
| `format` | u16 | `4`. Always present: a document without it doesn't parse |
| `instance_id` | string | |
| `member_id` | string | |
| `version` | u64 | Starts at 1 and goes up by exactly 1 with every change |
| `prev_hash` | hash | The `hash` of version `version - 1`, the list this one was built on. Present in every document above version 1; absent at version 1 |
| `issued_at_ms` | i64 | |
| `member_enc_pubkey` | 32 bytes | The member's own X25519 key |
| `allies` | list | `{ally_id, sign_pubkey, enc_pubkey, name}`. At most 32, sorted strictly ascending by `ally_id` |

- **Encoding:** `signing_bytes = Canonical("faro/recipient-manifest/v4").str(instance_id).str(member_id).u64(version).fixed(prev_hash).i64(issued_at_ms).fixed(member_enc_pubkey).u64(len(allies))`, followed by `.str(ally_id).fixed(sign_pubkey).fixed(enc_pubkey).str(name)` for each ally in order. At version 1, which has no `prev_hash`, the 32 bytes are zero. `format` itself isn't encoded: the tag carries it.
- **Identity:** a manifest's identity is `hash = BLAKE3(signing_bytes)`. A `ManifestRef` is `{version, hash}`.
- **Uploads:** the member signs a new version whenever they approve or remove an ally, or take out an ally who left or replaced their keys (§4.3). The instance stores the latest version and serves it at `GET /v1/members/{id}/recipient-manifest`. A member who replaced their own keys starts again at version 1.

**Each ally's keys.** A device shows the member who their allies are, by name and safety code (below). The code is over signing keys (§5.2), so the device computes `safety_code(pinned member signing key, ally.sign_pubkey)` and shows the same digits the two people compared. The list is also the member's signed statement of which identity each reader is. A device doesn't check an ally's binding: it trusts the member's signature that the two keys belong together. The member's client puts into the list exactly the signing key it endorsed and the encryption key bound to it (§5.2).

**Ally names.** Devices show the allies by name (the monthly notice, ARCHITECTURE.md §12), and the only ally list a device trusts is this one. So the names are inside the member's signature: an instance can't put a false name next to a real key, swap two names, or name anyone the member didn't sign. That holds at a device, which checks every list against a checkpoint it keeps. A browser has the same protection only once it holds a checkpoint (the member's web app, below), and a browser that has never seen the member's list trusts the first one it is served.

- **Where they come from.** The member's web app signs a new ally's display name as the instance gives it to that page, which shows it (the member approves "*name*"). Every other ally keeps the name the list it builds on signed, so an instance can't rename or swap allies by changing what it shows. 
- **Renames** don't force a new version: the instance never compares the names with its own. When the member signs a new version for any reason, the page shows each ally whose name on the instance differs from the signed one, and signs the new name only if the member ticks it.
- **Sanitizing.** Names are text people typed, so `sanitize_ally_name` (Rust, `faro_proto::keys`) and `sanitizeAllyName` (the web app) make them safe, the same way byte for byte. The web app applies it before signing, and devices apply it again before showing a name. In order:
  1. remove C0 controls (other than the ones in the next item), `DEL`, C1 controls (other than `NEL`), `U+061C`, `U+200E`, `U+200F`, `U+202A` to `U+202E`, `U+2066` to `U+2069`, `U+FEFF` and `U+FFF9` to `U+FFFB`; turn tab, line feed, vertical tab, form feed, carriage return, `NEL` (`U+0085`), `U+2028` and `U+2029` into a space;
  2. normalize to NFC;
  3. collapse runs of spaces (`U+0020`) into one, and trim them from both ends;
  4. keep at most 64 code points, then trim a trailing space again.

  The removed characters are an explicit list, not a Unicode property, so implementations agree whatever their Unicode version. The joiners (`U+200C`, `U+200D`) stay, because emoji and some scripts need them. The test vectors' `ally_names` section has inputs and outputs, and `from_web.manifest_v4_raw_names_hex` is the bytes of a manifest the web app signed from raw names.
- **Verifying.** `validate()` refuses any `format` but 4 (formats 1 to 3 are unknown), a version of 0, a manifest above version 1 without a `prev_hash`, a `prev_hash` at version 1, more than 32 allies, ids that are malformed or not sorted and unique, the member listed as their own ally, and a name longer than 256 bytes. A document with an ally without a `sign_pubkey` doesn't parse. It doesn't refuse a name that isn't in sanitized form: a device sanitizes it before showing it. Refusing would make every recipient change, removals included, depend on two Unicode implementations agreeing. An empty name (after sanitizing) is no name: the device shows that ally by safety code only.
- **The instance** checks names for length only (`validate()`), and compares ally sets by id and keys, never by name. It refuses any other format (`400 invalid_manifest`), a `prev_hash` that isn't the hash of the latest version it stores (`manifest_prev_mismatch`), and an ally whose listed keys aren't the ones it holds for them (`manifest_key_mismatch`).

**Fork links.** A version number alone can't tell a successor from a fork: if an instance serves the member's page an older list N-1 (which still names an ally removed at N) and the page signs a version N on it, a device at N refuses that as equivocation, but would accept the version N+1 signed on top of it. So each version names the hash of the one it was built on, and a device holding version N refuses an N+1 built on anything else (a **fork**, rule 5). The web app also refuses to build on an older list in the first place (below).

**Format 4 is the only format.** Nobody signs formats 1 to 3, and devices and browsers refuse them as unknown, as they refuse a tag other than `faro/recipient-manifest/v4`.

**Device rules.** The device keeps a persisted checkpoint: the highest `ManifestRef` it has accepted, **together with that signed manifest itself**. Both are stored atomically in the outbox database. Storing the document, not just its ref, is what lets a device that restarts while offline, or whose instance withholds manifests, keep using its last accepted manifest.

**Bootstrapping (first manifest).** Version checks only protect a device that already has a checkpoint. A freshly enrolled or reinstalled device must not trust whatever the instance serves first, which could be a pre-removal manifest. So the member-signed `DeviceEndorsement` carries `min_manifest: ManifestRef`, the manifest current when the member approved the device. A device accepts its first manifest only if it is at or above that version, and, at exactly that version, has that hash. The device stays `pending` (it seals nothing) until it holds its endorsement. A client that has no anchor must opt into trust-on-first-use explicitly; it never falls into it by default. This guarantee is the device's. A browser has no anchor of this kind (see the member's web app, below).

A fetched manifest is accepted only if all of the following hold:

1. It passes `validate()`: format 4, version ≥ 1, at most 32 allies, ids well formed, sorted and unique, the member not listed as their own ally, names at most 256 bytes each, and a `prev_hash` exactly above version 1. This check runs **before** the signature, because it needs no keys and bounds the encoding and hashing work a hostile document can cause. The result for a bad document is the same rejection either way.
2. Its signature verifies against the **pinned** member signing key.
3. `instance_id` and `member_id` match the enrollment.
4. No encryption key in it is a small-order X25519 point, and every ally's signing key is usable (§4.2) (`faro_crypto::validate_manifest_keys`).
5. Against the checkpoint (or, for the first manifest, against the `min_manifest` anchor):
   - a lower `version` is **rollback**: reject it;
   - the same `version` with a different `hash` is **equivocation**: reject it;
   - the same `version` and `hash` means nothing changed;
   - exactly the next `version` with a `prev_hash` other than the checkpoint's `hash` is a **fork**: reject it;
   - a higher `version` is accepted, and the checkpoint advances. Further ahead than the next version there is no link to check: the versions in between were never seen.

On any rejection the device keeps using its last accepted manifest and surfaces a warning to the member: the desktop's and Android's status, and the iPhone's status and "Who Faro reports to" screens (the iPhone keeps a refusal until a manifest is accepted again, and a manifest it can't fetch or read adds a warning without stopping the upload). It **never** falls back to endorsements.

**The member's web app** builds every new version on the latest one and anchors every new computer to it, so it holds the list it is given to the same rules as a device (`web/src/lib/keys/manifest-trust.ts`):

- it keeps a checkpoint for each member **and signing key** in the browser's `localStorage`: the highest `ManifestRef` it has signed (once the instance accepted the upload) or seen. After the member replaces their keys (§4.3), the first list under the new key starts again at version 1 and isn't a rollback of the old one;
- it refuses a served list that is older than the checkpoint (rollback), a different list at the checkpoint's version, or the next version with another `prev_hash` (fork), and a 404 once it has a checkpoint (rollback: the member already has a list). It then signs nothing and anchors nothing, and says why;
- the first list, signed when the instance answers 404 to a browser with no checkpoint, names only the member. Allies are added only by approving them (ARCHITECTURE.md §5.2), so nothing the instance lists as an active ally is ever signed without the member's approval;
- before signing a new version, or approving a computer (whose `min_manifest` is that list), it shows the list: each person's signed name and key id, who is added, who has a new key and who is removed, and any name changes for the member to tick. A computer that is approved without a click (§5.3) is no exception: the list is shown beside the enrollment link, before anything can enroll with it, and the page signs without asking only if the list to anchor to is exactly that one (the same `ManifestRef`). If it is another, the page shows it and waits for the member.

`localStorage` is per browser and can be cleared, so a browser that has never seen the member's list trusts the first one it is served. A device that already holds a newer version still refuses what is signed on top of an older one (the fork rule), and the anchor of a computer approved in that browser is checked when the computer bootstraps.

**Recipients:** for every new item, the recipients are the member plus exactly the allies in the accepted manifest. The device refuses to queue anything sealed to a manifest other than its current checkpoint, so a stale recipient set held in memory can't keep encrypting to a removed ally.

**Fetch limits:** clients cap the response body of `GET /v1/members/{id}/recipient-manifest` at 64 KiB before JSON parsing. A maximal manifest (32 allies, bounded ids and names) is under 20 KiB.

**Limits** (documented, not solved):

- **Removal is forward-only.** A removed ally can still decrypt items sealed to them before the device accepted the new manifest. No scheme can take back a key that was already shared. The instance limits the damage: it serves an ally a blob only if the item was received while that ally held an active link. Being approved again later never opens items from the gap.
- **Withholding.** A malicious instance can delay delivering a newer manifest, though it can't forge one or roll one back **for a device**, which keeps a checkpoint, or for a browser that holds one. The planned mitigations:
  - the tray UI and the monthly consent notice show the ally list the device is actually using;
  - the member's own client can hand a newly signed manifest to the device locally;
  - reports will carry the `ManifestRef` used, so the ally web app can flag a device still encrypting to an outdated list.

### 5.2 Verifying a person

**The safety code** of two people is `safety_code(a.sign_pubkey, b.sign_pubkey)` (§4.2), over the two account **signing** keys. There is one code for a pair of people. It is the same on both screens, the same whichever of them is the member, and the same in whichever group they meet.

**The record.** When a person confirms that the codes match, their client signs a `PersonEndorsement` (§5) of the other. Both people sign one at the same comparison, so a pair who are each other's ally compare once.

| Route | |
|---|---|
| `PUT /v1/me/endorsements/{user_id}` | A signed endorsement. One is kept for each subject, and a newer one replaces it; the same one again changes nothing. Answers the stored endorsement |
| `GET /v1/me/endorsements` | `{endorsements: […]}`, the caller's own. Nobody else is served them, the subject included, and no admin view shows them |
| `DELETE /v1/me/endorsements/{user_id}` | `204`, or `404` if there was none |

The instance checks, in this order: the body is well formed (`400 invalid_endorsement`) and names this instance, the caller as signer and the person in the path as subject (`400 endorsement_mismatch`); it isn't dated more than 5 minutes ahead (`400 clock_skew`); the two people share an ally link in any state or an active group (`404` otherwise); the caller has keys (`409 keys_required`) and the subject's current signing key is `subject_sign_pubkey` (`409 subject_key_mismatch`); the signature verifies under the caller's signing key (`400 bad_endorsement_signature`); and it is newer than the one stored (`409 stale_endorsement` for an older one, or another made in the same millisecond). That only keeps junk out. No client relies on it.

**What a client does with one.** A person is **verified** for the signed-in account when all of these hold (`faro_crypto::person_status`, the web app's `personStatus`):

1. the endorsement verifies under the account's own signing key, which the client holds unlocked;
2. it names this instance, this account as the signer and that person as the subject;
3. `subject_sign_pubkey` is the signing key the instance serves for that person now;
4. the encryption key served with it has a binding that verifies under that signing key (§4.3).

Then the client treats that person's keys as checked wherever it meets them: as an ally to approve, as the member they support, as a participant to add to a group, as the author of a message. It asks for no second comparison. The result is one of four: verified; not yet verified (no endorsement, or rules 1 and 2 fail); **keys replaced** (rule 3 fails: the person replaced their keys, §4.3, so the client says so, shows the new code and treats them as unverified until it is compared); or bad keys (rule 4 fails or a key is unusable: the client uses neither key).

**Approving an ally.** `POST /v1/me/allies/{ally_id}/approve` takes `{endorsement, manifest}`: the member's `PersonEndorsement` of the ally, and the next recipient manifest (§5.1) with the ally added. The member's client requires the ally to be verified first, and puts into the list exactly the signing key it endorsed and the encryption key bound to it. The instance requires the endorsement to name this instance, the member as signer, the ally as subject and the ally's stored signing key (`400 endorsement_mismatch`), to verify under the member's key (`400 bad_endorsement_signature`), and both keys in the list to be the ones it holds for the ally (`manifest_key_mismatch`); the ally must have keys (`409 ally_has_no_keys`). The link becomes active, the manifest is stored and the endorsement is kept as the member's endorsement of the ally, in one transaction. Nothing else makes a link active.

**What an ally sees.** The ally's client signs its own endorsement of the member when the ally confirms the code. Until the member is verified for the ally, what the feed shows from that member is marked **Unconfirmed** (§3.5): the ally is checking against the key the server reports.

What this can't do is in §15.10.

### 5.3 Link proofs

A comparison (the device fingerprint, or the safety code of §5.2) is there so that the instance can't put a key of its own in place of a device's or an ally's. A **link proof** does the same without one. The member's client puts a secret into the link it makes, and the instance is never sent it. Whoever redeems the link uses the secret to authenticate a statement that names their own signing key. The member's client can then tell that the key came from someone who held the link. `BLAKE3-keyed(key, input)` below is BLAKE3 in its keyed mode, with a 32-byte key and 32 bytes of output.

**The link secret.** The member's client makes one for each link (`faro_crypto::make_link_secret`, the web app's `makeLinkSecret`):

1. `root = BLAKE3-derive-key("faro link proof root v1", seed)`, where `seed` is the member's account seed (§4.3). Every client that has unlocked the account holds the seed, so any of the member's browsers or Faro Ally can check a link that another one made. Nothing about a link has to be stored to check its proof.
2. `nonce` is 16 random bytes. `expires_at_ms` is the client's own clock plus how long such a link works: 10 minutes for an enrollment code, 7 days for an invitation. The client doesn't take the expiry the instance answered with, which could be years ahead and would lengthen the window below. An `expires_at_ms` that isn't later than the client's clock is refused.
3. `k = BLAKE3-keyed(root, input)`, where `account_id` is the member's account id and `input` is:
   - for an enrollment link, `Canonical("faro/link-secret/v1").str("enroll").str(instance_id).str(account_id).fixed(nonce).i64(expires_at_ms)`;
   - for an invitation, `Canonical("faro/link-secret/v1").str("invite").str(instance_id).str(account_id).str(email).fixed(nonce).i64(expires_at_ms)`. `email` is the invited address in the form the instance keeps it in: trimmed of white space and lowercased, both as Unicode defines them (`faro_proto::email::normalize_email`, the web app's `normalizeEmail`; the test vectors' `emails` section has inputs and outputs). An address that function refuses makes no link.

   So the secret in an invitation is tied to the person the member made it for. Without the address, someone who holds one invitation link could prove a key for any other account that waits, and the instance could serve that proof on another person's row. If the two implementations ever normalize an unusual address differently, the proof is invalid and the two people compare the safety code.
4. The text that goes into the link is `base64url(nonce ‖ expires_at_ms ‖ k)`, `expires_at_ms` as 8 bytes big-endian: 56 bytes, so 75 characters.

A reader takes exactly 75 characters of unpadded base64url with the last character's two unused bits zero, and an `expires_at_ms` from 1 to `2^53 - 1` (§2). Anything else is not a link secret, and nothing is trimmed. The reader doesn't check the expiry against its own clock: the instance says whether the code or invitation still works. The secret never goes into a request or a log.

**The two links.**

| Link | Parameters |
|---|---|
| `faro://enroll?i=…&c=…&m=…&s=<secret>` | `i` is the instance's address, `c` the one-time code and `m` the member key's `key_id` (§4.2), as before. `s` is the link secret, with purpose `enroll`. A device that doesn't know `s` ignores it |
| `https://<instance>/invite#token=…&s=<secret>&m=<key>` | `token` is the invitation's token, `s` the link secret with purpose `invite`, and `m` the member's whole 32-byte signing key in base64url, not its `key_id`. All three are in the fragment |

The member sends the invitation link themself. The instance must never be given `s`, so an invitation the instance emails carries no `s` and no `m`. If a link has `m`, the ally's client compares it with the signing key the instance serves for the member, and accepts nothing when they differ. What it means when they are the same is under the limits below.

**The proof.** `LinkProof {nonce, expires_at_ms, tag}`: `nonce` and `expires_at_ms` are the ones in the link, and `tag = BLAKE3-keyed(k, statement)`, 32 bytes. On the wire, `nonce` and `tag` are base64url and `expires_at_ms` is a number. Another size of `nonce` or `tag` is refused when parsed. Whoever holds the link makes it, from the secret alone (`LinkSecret::enroll_proof` and `LinkSecret::invite_proof`; `enrollProof` and `inviteProof` in the web app):

| Purpose | Made by | `statement` |
|---|---|---|
| `enroll` | The new device | `Canonical("faro/enroll-proof/v1").str(instance_id).fixed(device_sign_pubkey)` |
| `invite` | The ally's client | `Canonical("faro/invite-proof/v1").str(instance_id).str(member_id).str(ally_id).fixed(ally_sign_pubkey)` |

`instance_id` is the one in the discovery document the client is using. The device's statement names neither the device's id nor the member, because the device makes it before the instance has told it either; `k` already names the member's account.

A device sends its proof as the optional `link_proof` field of `POST /v1/devices/enroll`. A device whose link had no `s` leaves the field out, and an instance that doesn't know the field ignores it. An ally's client stores an invitation proof with the route under "Invitations" below. The instance can't check a proof, so it stores it and serves it to the member as it came.

The instance keeps an enrollment proof with the device it enrolled while the device waits for approval, and drops it when the device is endorsed or removed. It serves it in `GET /v1/me/devices` as that device's `link_proof`, to the device's owner and to nobody else. The field is absent when there is no proof. A `link_proof` that doesn't parse is refused with the whole enrollment request, and the code stays unused.

**Checking one.** Only the member's client can, because only it can make `k` again (`faro_crypto::verify_enroll_proof` and `verify_invite_proof`; `verifyEnrollProof` and `verifyInviteProof` in the web app). It uses its own seed, account id and instance id, the `nonce` and `expires_at_ms` in the proof, and the key (for an ally, also the id and the address) that the instance serves now:

1. It computes `k` and the tag again and compares the tag in constant time. If they differ, the proof is **invalid**.
2. The proof counts while `now_ms <= expires_at_ms + grace` by the member's own clock. `grace` is 24 hours for `enroll` and 7 days for `invite` (so an invitation's proof counts until 14 days after the link was made), because the member may not open the page until some time after the link was used. After that the proof is **expired**.
3. Otherwise it is **valid**.

`expires_at_ms` is part of what `k` is made from, so the instance can't lengthen the window by changing it.

**What follows from it.** With a valid proof, the client may sign the `DeviceEndorsement` or the `PersonEndorsement` for that key without asking for a comparison. All other checks on the keys stay: that they are usable (§4.2), and that an ally's encryption key is bound to the signing key (§4.3). A `PersonEndorsement` signed after a valid proof has the same form and means the same as one signed after the codes were compared, so nothing that reads one changes. A missing, expired or invalid proof is not an error: the member compares the device's fingerprint or the safety code (§5.2), as without link proofs.

Two things in a list of those who wait are signs that something is wrong, and the client says so and asks for the comparison:

- **The same `nonce` twice.** A code or an invitation works once, so an honest instance never lists two waiting devices, or two waiting allies, whose proofs have the same `nonce`. Neither of the two is approved on its proof, whether or not a proof verifies.
- **A `nonce` of this page's own with an invalid proof.** The device or the instance got the `nonce` from a link this page made, but the key listed isn't the one the proof is for. The key was changed on the way, or the proof was.

*The member's client, approving a device.* A valid proof lets it approve without a comparison. It approves without a click only if all of the following hold; if one doesn't, it shows the recipient list and one button:

1. The link was made on the page that is still open. The page keeps the nonces of its links in memory only, so after a reload the member is asked.
2. The page hasn't acted on that link yet. It marks a link as used when it begins to approve with it, when the member approves a device by comparing or removes one or says it isn't theirs, and when the instance lists a device with that `nonce` that isn't waiting.
3. It has no earlier answer about the device's **key**: the member didn't approve or remove a device with that key while the page was open, or say it isn't theirs, and the instance didn't list the key as one that isn't waiting. Keys are remembered and not only ids, because the instance can list the same key under a new id. If there was an answer, the page says so.
4. The link expired no longer than 2 minutes ago, which is how long the page goes on looking for the device. Until 24 hours after the expiry a valid proof still saves the comparison.
5. The recipient list that becomes the device's `min_manifest` is exactly the one the page showed beside the link (§5.1). A browser with no checkpoint accepts an older list than the member's latest, one that still names an ally they removed, for example. The member has to be able to see that before anything is signed.

It checks the proof again for the key it signs, immediately before signing, and that no other waiting device has the same `nonce`. Then it tells the member what it added, with the list, and that a device of their own that is told its code was already used means that somebody else used the link.

The commands the web app shows for a terminal hold the link without `s`. A command line is visible to other people on the computer, and stays in the shell's history. A device enrolled that way sends no proof, and the member compares its fingerprint.

**What protects it.** To pass the check with another key, someone needs `k`. The instance is never sent it: an enrollment link goes from the member's browser straight to the device (opened on the same computer, scanned as a QR code, or pasted), and an invitation link has it in the fragment, which browsers don't send. The instance sees the proof, but a tag tells it nothing about `k`, and it can't make the tag of another key from it. A secret made for one purpose, account, instance or invited address is worth nothing for another.

**What it can't do.** A proof is exactly as good as the secrecy of the link. A comparison gave more than that, and this is what the member gives up for not having to make one:

- **A comparison detected a stolen link, and a proof doesn't.** Whoever gets a link first can redeem it. Before link proofs, the member then saw a fingerprint or a code that didn't match and stopped. A proof can't tell the right holder of a link from a thief: it verifies for both. A device that somebody else enrolls with the link is approved without a click while the page is open. What is left is that the member is told what was added, that their own device then fails with a used code and says to look for a device they don't recognise, and that the page asks the member to send the link only to themself and not by email. For an invitation, the instance also requires a session for the invited address, but that is the instance's word.
- **A comparison checked the person, live, in both directions.** Two people who read a code to each other know each other's voice or face. With a proof, the member's side rests on the link having stayed secret, and the ally's side on knowing who sent it. For the ally, somebody who can write to them as the member, from the member's phone or a messenger account that was taken over, is as good as the member.
- **A comparison was fresh.** A proof counts for days, and the link can sit in a chat history and its backups for as long as they are kept. That is why the windows above are short.
- **What is signed looks the same.** A `PersonEndorsement` signed after a proof carries into everything that reads one, groups included (§10). "Keys checked" beside a name therefore covers people nobody compared a code with. An endorsement doesn't say which of the two it came from.

The particular limits:

- **A link the instance's operator can read proves nothing against that operator.** If the member sends the link through a channel the operator can read, for example a mailbox the same operator runs, the operator has what it needs to pass the check with a key of its own.
- **The web app is served by the instance.** A page from a malicious instance could give it the secret, or the seed itself. That is the limit ARCHITECTURE.md §5.3 states for everything the web app does.
- **It proves who holds the link, not who the person is.** The member knows the address they made it for, and to whom they sent it. The name beside a waiting ally is the instance's word, so the client leads with the address when it says that there is nothing to compare. The safety code is still there for a pair who want to compare it, before the approval and after it.
- **It proves the ally's key to the member, not the member's key to the ally.** `m` is only as good as the ally's knowledge that the link came from the member. An instance that sends someone a link of its own making can put its own key into `m`. A different key is always a reason to stop. The same key is a reason to trust it only when the ally knows the member sent the link.
- **It can be shown again.** A proof names a key, not a moment. Until the window ends, the instance can present a device or an ally the member has since removed as waiting again, with the same key and the same proof, and the check passes again. A client that approves without asking the person must therefore accept each `nonce` only once, and ask before it approves a key the member removed (the rules for approving a device, above). An ally always takes a click, and the page says not to approve somebody the member removed or declined before.

**Invitations.** What the instance and the two clients do with an invitation link that has a proof in it. An invitation without `s` and `m` works as before: the two people compare the safety code.

| Route | |
|---|---|
| `POST /v1/me/invites` | `{email, send_email}`. `send_email` is optional and `true` when left out; with `false` the instance makes the invitation and emails nothing. Answers `{email, expires_at_ms, invite_url, emailed}`: `invite_url` has the token only, and `emailed` says whether it is being emailed. An instance older than link proofs ignores `send_email`, emails the invitation all the same and leaves `emailed` out |
| `PUT /v1/ally/members/{member_id}/link-proof` | A `LinkProof`, from the ally, for their own link to that member. `204`. The instance checks its shape only (`400 invalid_json`, or `400 invalid_link_proof` for an `expires_at_ms` outside 1 to `2^53 - 1`). `404` without a live link; `409 not_pending` once the link is approved, and for a link that took the place of one whose keys were replaced (§4.3). The ally can replace it while the link waits |
| `GET /v1/me/allies` | Each waiting ally's entry has their `link_proof` as they sent it, if they sent one. Nobody but that member is served it, the ally included |

The instance drops a proof when the link is approved or ends, and when either of the two replaces their keys. Storing one never makes a link active: only the approve route of §5.2 does.

*The member's client, making the link.* It creates the invitation with `send_email: false`, then puts the link together itself. It takes `invite_url` only if that is on the instance's own origin, at the path `/invite` (under any prefix the instance has), with no query and a fragment that is exactly one well-formed `token`; an `s` or an `m` from the instance is refused. It adds `s` and `m`, and sends neither to the instance in any request. If `emailed` isn't `false`, it tells the member that an invitation was emailed too. An invitation stays bound to one address, so someone else who gets the link can't accept with it. The page forgets the link when the keys lock or another account signs in, and the link can't be shown again: inviting the address again makes another link, and the earlier ones work until they expire or one of them is accepted.

*The ally's client.* It takes `s` and `m` out of the address with the token, and keeps and clears them with it. If one of them is missing, repeated or malformed, it treats the link as one with neither. Accepting is as in §4.3. Once the instance has stored the acceptance:

1. It gets the member's keys as the instance serves them. If the signing key isn't `m`, byte for byte, or the encryption key's binding doesn't verify, it **stops**. It says that the link doesn't match the keys the instance lists for the member, that the ally should tell the member, and that this also happens when the member replaced their keys after sending the link, which takes a new invitation. It sends no proof and signs nothing, and it doesn't offer the safety code as a way on. It also takes the acceptance back (`DELETE /v1/ally/members/{member_id}`), so that the member doesn't see the ally waiting and the ally's other pages don't offer a code for that member. That is best effort, because the instance carries it out: the client says whether it worked, and offers to try again if it didn't.
2. It makes the proof from its own unlocked signing key and stores it with the route above. If that fails, the member has no proof to check, so it shows the safety code.
3. It asks the ally whether the member sent them this link themself, in a message or by showing a code to scan. No answer is selected beforehand. **Yes** signs the ally's `PersonEndorsement` of the member for the key `m`, the record that confirming a comparison signs (§5.2), and there is nothing to compare. **No** and **not sure** sign nothing and show the safety code. The member may still approve without comparing it, because the proof from step 2 shows them the ally's key either way. Until the two compare the code, what the ally sees of the member stays unconfirmed. The member's client shows the code beside each ally, approved ones included. The question names the member as the instance does, so the client puts the name in quotation marks, on one line, without control, invisible or text-direction characters.

The question is needed because step 1 only shows that the instance and the link agree, and an instance that made the link itself would agree with it: it can email someone a link with a key of its own as `m`, and serve that key as the member's. Only the ally knows whether the link came from the member. For the ally, that answer takes the place of comparing the code.

*The member's client, approving.* With the account unlocked, it checks each waiting ally's proof for the ally's id, address and signing key as served. If the proof is **valid**, no other waiting ally's proof has the same `nonce`, the ally's keys are bound to each other (§4.3), the link didn't take the place of one whose keys were replaced, the member has no endorsement of another key of this ally, and their latest signed list doesn't name the ally with another signing key, it asks for no comparison: it shows the ally's address, the next recipient list and one button. An ally whose key differs from the one in the latest list is marked as having a new key. It checks the proof again for the key it signs, immediately before signing. If the proof no longer holds, it asks for the comparison. In every other case it asks for the comparison from the start. The member always clicks, because a proof can be shown again (see "What it can't do" above), and can always choose to compare the code instead. The approval is the one of §5.2, unchanged.

## 6. Device request authentication

Every device request carries:

```
Authorization: Bearer <device_token>
faro-device: dev_…
faro-timestamp: <unix ms>
faro-signature: <base64url Ed25519 over request_signing_bytes>
```

`request_signing_bytes = Canonical("faro/request/v1").str(METHOD).str(path_and_query).str(device_id).i64(ts_ms).fixed(BLAKE3(body))`

`path_and_query` is relative to the instance's base URL: `/v1/heartbeat`, whether the instance is at `https://host/` or at `https://host/faro/`. An instance under a path prefix sits behind a proxy that strips the prefix and passes the rest of the path and the query unchanged, so the instance verifies exactly the path it routes. At the root this is the whole path, as before.

The instance rejects requests whose timestamp is more than 5 minutes off its own clock. There is no nonce, so a captured request verifies again inside that window; every device endpoint is idempotent, except the one-tap reach out (§11.5), which a replay could send again within its limit of 3 an hour. Capturing one takes the TLS traffic's plaintext, which only the instance and its proxy see, and the instance can send a content-free reach out on its own.

Refusals a device can act on (every other credential failure is a plain `401 unauthorized`):

| Response | Meaning |
|---|---|
| `403 device_pending_endorsement` | Enrolled, but the member hasn't approved it yet. Only heartbeats and key and status fetches are allowed. |
| `403 device_removed` | The member removed this device. Sent only when the token **and** the signature check out. |
| `403 account_deleted` | The account this device reported to was deleted. Sent on the token alone, because the device's key was deleted with the account. The instance keeps the token's keyed hash for 365 days. |

The last two are final. Allies were told when each happened (`device_removed`, `account_deleted`), so `faro-service goodbye` writes nothing and lets an uninstall go ahead.

## 7. Heartbeats

Heartbeats are **not** chain events, so 288 pings a day don't grow the chain. A `Heartbeat` carries `{instance_id, device_id, ts_ms, mono_ms, boot_id, state, last_seq?, last_hash?, block_list_applied?}` and is signed under `faro/heartbeat/v1`: `signing_bytes = Canonical("faro/heartbeat/v1").str(instance_id).str(device_id).i64(ts_ms).u64(mono_ms).str(boot_id).str(state).opt_u64(last_seq).fixed(last_hash or 32 zero bytes)`, then, only when present, `.str("block_list_applied").u64(version)`. There is no `v` field and no length for the optional part. An absent `last_hash` signs as 32 zero bytes, and a `last_hash` that really is all zeros is refused when parsed, so the two can't be confused (§2). `state` is one of `active`, `idle`, `locked`, `paused`, `sleeping` or `shutting_down`. `block_list_applied` (§12.4) is left out of the JSON and of the signed bytes when the device holds no block list, so a heartbeat without it signs exactly the bytes it always did.

The instance uses these fields for liveness and to tell the device which `seq` it holds (`acked_through`). It also returns `server_time_ms`, which the device compares with its own clock to detect clock tampering.

`last_seq` and `last_hash` are checked against what the instance holds:

- **Upload stall.** If `last_seq` stays ahead of the highest event the instance has verified for longer than the liveness grace period, the device is alive but not uploading what it records. The instance raises one urgent `upload_stalled` alert per stall. Once the instance holds part of the device's chain, a heartbeat that leaves `last_seq` out or names a `seq` below the verified head counts as behind too, and an upload doesn't end that: only a heartbeat naming the head does. A device always names its own head, which is never below what it uploaded.
- **Report cadence.** A device seals a daily report at midnight in its member's time zone (`report_time_zone`, §12.4), or when it next wakes, and uploads it at once. If a device keeps checking in but the instance stores no new report from it for a day plus the grace period, the instance raises one urgent `upload_stalled` alert with `reports_lapsed` in its detail. A device back from a missed check-in first gets a grace period to upload what it sealed while it was away, and the instance's own downtime never counts. A re-sent report the instance already holds doesn't count as a new one.
- **Fork.** If `last_seq` names an event the instance holds but `last_hash` differs from that event's chain hash, the device's history differs from what it uploaded. The instance raises an urgent `chain_gap` alert. So `last_hash` must be the `chain_hash` of the event at `last_seq`.

Both alerts are tamper-class: allies can move them to the digest but not turn them off.

## 8. Updates

Releases are signed by the project with TUF-style metadata (`faro-update`; the roles, threshold, rollback and freeze rules are documented in `crates/faro-update/src/lib.rs`, and the keys are made and rotated as in [KEY-CEREMONY.md](KEY-CEREMONY.md)). Every document is a DSSE-style envelope whose signatures cover `PAE(payload_type, payload)` under the tag `faro/update-envelope/v1`, with payload types `application/vnd.faro.{root,targets,timestamp}+json`.

### 8.1 Layout

The project's publishing location, a release directory for an air-gapped import, and an instance's mirror all use the same layout. An instance serves it under `/v1/updates`:

| Path | Content |
|---|---|
| `roots/<n>.json` | Root version `n`, for `n >= 2`. Root 1 ships with every client and server. |
| `timestamp.json` | The current timestamp: commits to the exact length and BLAKE3 of `targets.json`. |
| `targets.json` | The artifact list: target name → length, BLAKE3, `{kind, platform, arch, version, channels, min_os?, min_client?}`. |
| `targets/<name>` | An artifact, under its target name. |

`kind` is `client`, `model`, `blocklist` or `server`. `min_client` (semver, optional) is the oldest client that may install the target. Clients skip targets above their own version and take the newest one they can use; it is meant for models and blocklists that need a newer client than the oldest one that fetches them.

**Models and blocklists.** A model or a domain list is two files: a JSON manifest (a model's `faro_detect::ModelInfo`, or the `faro-domains-manifest/1` that `domains-compile` writes) and the file it names. One target carries both, as a *data bundle* (`faro_update::bundle`):

| Offset | Size | Content |
|---|---|---|
| 0 | 8 | `FARODATA` |
| 8 | 1 | format version, `1` |
| 9 | 4 | manifest length `m`, big-endian, 1 to 1 MiB |
| 13 | `m` | the manifest, byte for byte |
| 13 + `m` | rest | the file the manifest names (the model, or the domain bundle) |

The target's BLAKE3 covers the whole bundle, and the manifest pins the file's BLAKE3. Such targets have platform and arch `any`, and their `version` is the manifest's `version` (semver), not a client release's. The release workflow names them `<kind>/any/<name>-<version>-<first channel>.data` (`+` in the version becomes `_`), for example `model/any/opennsfw-1.0.0_int8-stable.data`: a version listed for `beta` and later for `stable` is two entries with the same bytes. An iPhone (`platform: "ios"`) takes only these `any` data bundles (the domain bundle), never packages: the App Store updates the app.

`GET /v1/updates` returns `{"available": bool, "channel": "<channel>"}`: whether the instance has verified metadata to serve, and the channel its admin chose (`stable`, `beta`, … or the pin `stable-1`). Every path under `/v1/updates` is public: the content is project-signed, and a member's browser may download the installer from it.

### 8.2 Client rules

A client trusts the root it shipped with, never the instance. On each check it:

1. fetches `roots/<v+1>.json` until a 404, verifying each rotation against the previous root;
2. fetches and verifies `timestamp.json`, then `targets.json`, which must match the timestamp's commitment byte for byte (a mirror that switches release between the two requests is retried later);
3. selects for its platform, arch and OS version (macOS's product version; on Windows `10.0.<build>`, the build number the MSI's launch condition reads) in the instance's channel, never below its installed version;
4. downloads the artifact, reading at most the signed length plus one byte, and keeps it only if length and BLAKE3 match;
5. on macOS, checks the package's own signature before installing it: a Developer ID Installer certificate that chains to Apple's Developer ID CA, from the Team ID the installed client was built with, and notarized (Gatekeeper accepts it as "Notarized Developer ID");
6. on macOS, reads the version inside the package and installs it only if that version equals the target's `version` and is above the installed version (semver precedence, so `0.1.0-beta.1 < 0.1.0`).

On Windows, steps 5 and 6 check the MSI instead, before `msiexec` runs: its Authenticode signature must chain to a trusted root, and its signer must meet the requirement the installed service was built with (a certificate subject plus a pinned leaf or issuing-CA thumbprint, never taken from the update, the mirror or the config); its `UpgradeCode` must be Faro's; and its `FaroVersion` property must equal the target's `version` and be above the installed version, with `ProductVersion` its numeric part. The signature covers the `Property` table, and it is checked first, so the version read is the signed one.

It persists its trust state after every step, including failed ones. The instance chooses the channel, so it can hold clients back or move them between channels, but it can't make them install anything the project didn't sign or go back to an older release. It can also offer nothing (`available: false`); a desktop client that has had nothing for 7 days past the expiry of the last metadata it verified (or since its first check, if it never verified any) reports its update check as failing in its status, so the member sees it is being held back.

**Models and blocklists** use the same steps 1 to 4, the same trust state and the same channel, after the client package (not while a client install has just started). A client checks for models only if it can run them (ONNX Runtime), and for blocklists always. It selects kind `model` or `blocklist` with `min_client` against its own version, and installs the target only if its version is above the copy its package ships, above the one it installed before, and not below the highest it ever installed: a model or a blocklist never goes back. Then, instead of steps 5 and 6:

1. it unpacks the bundle into a new directory in its state directory (`artifacts/<kind>/`), taking the file name from the manifest (a plain file name only);
2. it checks it exactly as the packaged copy is checked: a model with `load_model` (the licence allowlist, the attribution and licence text the licence asks for, the weights' BLAKE3), a manifest `version` equal to the target's, at least one label the client's policy reads as explicit, and ONNX Runtime loading it; a blocklist with `load_domains` (approved sources only, allowlisted licences, their attribution and texts, the bundle's length, BLAKE3 and domain count) and the same version check;
3. only then it moves the directory into place, writes the notice next to the packaged ones, and records it (`update-artifacts.json`, with the manifest's BLAKE3);
4. it hands the model or list to the detector, which switches between two captures without a restart. No frame is involved.

A bundle that fails step 2 was signed but can't be used: it is not installed, it is recorded by BLAKE3 and never downloaded again, and nothing else changes. It is not tamper (nothing on the computer changed), so it is logged, not reported. The exception is ONNX Runtime refusing a model that passed every other check (or the check crashing): that may be this computer, not the bundle, so it is tried again at later checks, up to 3 times per client version, and then left until the client is updated or another bundle is published. At each start the service uses the installed copy if it is newer than the packaged one and its manifest still has the recorded BLAKE3 and passes step 2 again; otherwise it uses the packaged copy. An installed model that only ONNX Runtime refuses is kept and tried again at the next start, and is not reported. An installed copy that no longer matches is reported as an urgent `integrity_failure` (`image model update (changed)`, `domain list update (changed)`) and removed, and the next check installs it again. One that is no newer than the packaged copy (the client was updated since) is removed quietly.

There is no second layer like steps 5 and 6 for models: the metadata alone decides. ONNX Runtime parses the model, so a model signed with leaked targets and timestamp keys reaches a parser that is not built for hostile input (KEY-CEREMONY.md §4.2).

**Steps 5 and 6 are a second layer.** The metadata (steps 1 to 4) decides what to install. The package signature only stops a package the metadata approved but Faro's Apple identity didn't sign, for example if the targets and timestamp keys leak (KEY-CEREMONY.md §4.2). The Team ID is compiled into the client (`FARO_TEAM_ID`, the value `ipc.agent_requirement` is built from), never read from the update, its metadata or the mirror. The checks are `pkgutil --check-signature` and `spctl --assess --type install` (`crates/faro-service/src/update/signature.rs`):

- **Rejected** (unsigned, another team, not a Developer ID Installer certificate): not installed and never retried. The service reports it as a tamper-class `integrity_failure` (ARCHITECTURE.md §3.7), once each time it starts while the metadata still offers that package.
- **Unconfirmed** (a tool failed, Gatekeeper didn't confirm notarization, or the client has no Team ID): not installed, and tried again at the next check.
- **Offline:** release packages carry a stapled notarization ticket, so the check needs no connection to Apple. Without a ticket Gatekeeper asks Apple; offline that is unconfirmed, never a pass.
- **Development builds** (the `dev` feature, no Team ID) skip step 5. A build without the `dev` feature never does: without a Team ID it installs nothing.

**Step 6 stops a signed package listed under another version.** Without it, someone holding the targets and timestamp keys could list an old release Faro really signed, say `0.1.0-beta.1`'s package, as `99.0.0`. Its signature passes, so the client would go back to that release while it thinks it upgraded. Rollback protection in the metadata doesn't help, because the metadata is what lies. The version comes from the package itself:

- **Where.** `build-pkg.sh` passes the full semver version to `pkgbuild --version`, which writes it into the component's `PackageInfo` (`<pkg-info identifier="org.faro-project.pkg" version="…">`), and puts it in the Distribution's `pkg-ref`. Both must agree. The app bundle's version can't serve: bundle versions are plain integers (`0.1.0` for `0.1.0-beta.1`). `check-pkg.sh` checks both, and that the packaged `faro-service --version` reports the same version.
- **How.** The client reads the xar archive itself (`crates/faro-service/src/update/package_version.rs`). It runs nothing from the package and unpacks nothing to disk. It reads only the table of contents, `Distribution`, and the `PackageInfo` of the one component the Distribution installs. The table of contents must match the checksum the package signature covers, and both files their archived and extracted checksums in it. So the version read is in the bytes Faro signed.
- **Rejected:** the version isn't the target's or isn't above the installed one, the component isn't `org.faro-project.pkg`, or a checksum doesn't match. As in step 5: not installed, never retried, and reported as `integrity_failure`.
- **Unconfirmed:** the archive is in a form the reader doesn't know: an unsupported checksum or encoding, an entry missing or given twice, a version that isn't semver, or a `Distribution` and `PackageInfo` that disagree. Not installed, and tried again at the next check.
- **Development builds** run step 6 too.

### 8.3 What the mirror does

The mirror is configured with the same root of trust (`updates.root`) and runs the same verification before it stores anything. It serves exactly the bytes it verified. Artifacts are cached by BLAKE3. For each kind, platform and arch, an online mirror prefetches what its channel selects (models and blocklists included, the newest whatever its `min_client`) and fetches other listed artifacts on first request: at most two such fetches at a time (another request gets 503 `upstream_unavailable`), and an artifact whose fetch just failed, or that upstream lacked, gets the same answer for 10 minutes without asking upstream again. `kind = server` artifacts are never fetched or served. Each refresh or import also keeps the roots a client with an older root needs (when the mirror started from a newer root file than the client): the mirror's own root and every earlier one down to root 2, from upstream or the import directory. The mirror can't verify roots older than its own, so it keeps only a chain in which each root is self-signed and its root keys signed the next one, ending at its own root; the client verifies each root against the one it holds. Roots are served only from what the mirror holds, never fetched when a client asks.

## 9. Live hints

A WebSocket on which the instance says, at once, that something a client reads has changed. A hint carries no content and is never trusted: the client makes the request it would have made on its next poll, with the same checks. Clients keep polling, so a lost hint or a closed connection costs only time. (This number was unused; the section numbers around it stay what they were.)

- `GET /v1/live`, for a signed-in person: a browser with its session cookie, or Faro Ally with its bearer token. A browser's upgrade must come from the instance's own origin (`Sec-Fetch-Site: same-origin`, or else an `Origin` equal to the public URL's), or it is refused with `403 cross_site_request`. It hears `{"type":"feed","member_id":…}` when the feed of a member it may read changes (its own, as a member, and those of members it actively supports), and `{"type":"inbox"}` when a reach out arrives for it or one of its own is answered for the first time.
- `GET /v1/devices/self/live`, for a device, with the signed headers of §6 on the upgrade request (an empty body). It hears `{"type":"block_list"}` when its member saves a block list (§12) and `{"type":"manifest"}` when the member's recipient manifest changes (§5.1), and sends a heartbeat or fetches the manifest at once. A computer keeps it open; an Android phone only while its screen is on, and sends a heartbeat when the screen comes on, so a list saved while it was off is fetched then (docs/BLOCKING.md §6.3).
- Every connection first gets `{"type":"ready"}`: nothing published after it is missed. `{"type":"resync"}` means hints were dropped (the connection fell behind, or the person's alliances changed): fetch everything again. A client that connects again treats its next `ready` as a `resync`.
- The instance pings every 25 seconds and closes each connection after 10 minutes, so a revoked session or a removed device stops hearing within that time; the client connects again. It reads nothing a client sends but pongs and a close. Text messages are JSON objects under 4 KiB; a client ignores a `type` it doesn't know.
- An instance without live hints answers `404`, and one with too many open connections `503 live_full`: the client keeps polling and tries again later (devices after an hour for a `404`).

## 10. Group roster log

**Status:** Phase C of [GROUPS.md](GROUPS.md) (§10.3, §10.5), built and in the tree. Reference implementation: `faro_proto::roster` (structure) and `faro_crypto::roster` (signatures and epoch keys); the web app's port is `web/src/lib/crypto/roster.ts`, and both check the `roster` sections of the shared vectors.

Sending to "the whole group" means sealing to keys the instance hands out, and an instance could slip in a key of its own. The roster log closes that the way recipient manifests do for devices (§5.1): the instance stores and serves a signed, versioned record of who may read, but can't add a reader, roll it back or fork it without clients noticing.

### 10.1 Keys

Every participant has an X25519 encryption key and an Ed25519 signing key: the account keys (§4.3). Nothing is made on first opening a group, and nothing is sealed to a special key.

| Who | Encryption key | Signing key |
|---|---|---|
| Everyone | Their account encryption key | Their account signing key |

A person without account keys can't be added: `GET /v1/groups/{id}/roster/pending` lists them under `waiting_for_keys` until they make them, and opening or joining a group answers `409 keys_required`. Replacing lost keys (§4.3) changes the roster's entry for the person like any other key change (§10.7), signed by a facilitator. A group's only facilitator who replaces their keys can't have the new ones signed in by anyone.

### 10.2 Entries

A `RosterEntry` is one facilitator-signed change set:

| Field | Type | Notes |
|---|---|---|
| `instance_id` | string | |
| `group_id` | string | 1 to 64 of `[A-Za-z0-9_-]` |
| `seq` | u64 | 0 for the first entry, then +1 each. Never `2^64 - 1`, in an entry or a snapshot: it has no next `seq` |
| `prev_hash` | 32 bytes | The previous entry's hash, or the genesis hash for `seq = 0` |
| `at_ms` | i64 | The signer's clock; informational, not checked for order |
| `signer` | string | `usr_…` |
| `changes` | list | At most 256, sorted strictly by `user_id` (one change per person per entry) |
| `epoch` | `{epoch, key_check}` or null | A new epoch key (§10.3). `epoch` is 1 to `2^64 - 2` |

A change is one of:

| `kind` | Fields | Encoding after `.str(kind).str(user_id)` |
|---|---|---|
| `join` | `role`, `enc_pubkey`, `sign_pubkey` | `.str(role).fixed(enc_pubkey).bytes(sign_pubkey or empty)` |
| `leave` | | (nothing) |
| `remove` | | (nothing); also used when the person's account was deleted |
| `role` | `role` | `.str(role)` |
| `keys` | `enc_pubkey`, `sign_pubkey` | `.fixed(enc_pubkey).bytes(sign_pubkey or empty)` |

`role` is `facilitator` or `participant`. A signing key is encoded as a length-prefixed byte string, so the encoding has room for none; but every `join` and `keys` change carries one, and `validate()` refuses an entry, or a snapshot member, without it (`NoSigningKey`).

- **Encoding:** `signing_bytes = Canonical("faro/group-roster/v1").str(instance_id).str(group_id).u64(seq).fixed(prev_hash).i64(at_ms).str(signer).u64(len(changes))`, then each change, then the epoch as an `Option<u64>` (`0`, or `epoch + 1` followed by `.fixed(key_check)`).
- **Identity:** `hash = BLAKE3(signing_bytes)`. The next entry's `prev_hash` must equal it. A `RosterHead` is `{seq, hash}`.
- **Genesis hash:** `BLAKE3(Canonical("faro/group-roster-genesis/v1").str(instance_id).str(group_id))`.
- **On the wire:** the entry's JSON fields flattened with `sig` (base64url Ed25519), like an endorsement.

**Structure** (`validate()`, before any key work): well-formed ids, at most 256 changes, sorted and unique by user, a signing key in every `join` and `keys` change, not empty unless it starts an epoch, and **every `join`, `leave`, `remove` and `keys` change comes with a new epoch** in the same entry. A `role` change alone doesn't rotate.

**Against the roster as of the previous entry** (`RosterState::check`):

1. same instance and group;
2. `seq` is the next one (lower: **rollback**; higher: an entry is **missing**) and `prev_hash` is the head (otherwise a **fork**);
3. the signer was a **facilitator with a signing key** in that roster, and the signature verifies with that key. For the first entry, the signer joins in it as a facilitator with the signing key it is signed with, and the entry may only add people;
4. a `join` names someone not in the roster; every other change someone who is; a `role` or `keys` change changes something;
5. a new epoch is the current epoch + 1 (the first entry starts epoch 1);
6. no key is a small-order X25519 point or an unusable Ed25519 key.

Applying it adds, removes and updates the people it names, sets the epoch, and moves the head.

### 10.3 Epoch keys

Whole-group content is sealed with the group's current **epoch key**, a random 32 bytes, so each item costs one envelope whatever the group's size (GROUPS.md §10.5).

- The entry that starts epoch `e` carries `key_check = BLAKE3(Canonical("faro/group-epoch-key/v1").str(instance_id).str(group_id).u64(e).fixed(key))`, never the key.
- The facilitator's browser seals the key (`crypto_box_seal`, 80 bytes) to the encryption key of **everyone in the roster after the entry**, the facilitator included, and uploads the sealed copies with the entry.
- A participant opens their copy and **checks it against `key_check`** from the entry they verified. A key the instance made up, or one moved from another epoch or group, fails.
- Joiners get a copy of the new epoch only, so they can't read what came before. Someone who leaves gets no copy of the epoch their departure starts.

### 10.4 Client rules

Each browser persists a checkpoint per user and group, in `localStorage`: the head it last accepted, a digest of the roster as of that entry, and that roster itself. The digest is `BLAKE3(Canonical("faro/group-roster-state/v1").str(instance_id).str(group_id).u64(seq + 1).fixed(head).u64(epoch).fixed(epoch_key_check).u64(len(members)))`, then each member as in a snapshot (§10.5), sorted by `user_id`. It never leaves the browser. If the roster doesn't fit, the head and digest alone are kept, and the roster is rebuilt from the latest snapshot at or below the head and replayed up to it. The rebuilt roster must match both exactly: entry hashes don't commit to the member list, and a snapshot is vouched for only by a facilitator listed in it, so without the digest the instance could serve a snapshot at the head's `seq` and hash with any members and a facilitator key of its own. A checkpoint with a head but no digest (saved before digests existed) is rebuilt from the first entry, never from a snapshot.

On every visit it fetches `GET /v1/groups/{id}/roster?after_seq=<checkpoint seq>`:

- a reported head below the checkpoint is a **rollback**, and one at the checkpoint's `seq` with another hash a **fork**;
- each entry is checked as in §10.2, in order;
- entries that end before the reported head mean the instance is **withholding** some.

On any refusal the browser keeps every entry it accepted before it, keeps using that roster, stops, and shows a warning. It never moves its checkpoint back or sideways. Page bodies and snapshots are capped at 8 MiB before parsing.

**Bootstrapping.** A browser with no checkpoint (a first visit, another browser) has nothing to compare with. It starts from the latest facilitator-signed snapshot (or from the first entry when there is none) and checks everything after it. That is trust on first use, as for a device without an anchor (§5.1): an instance could serve a whole parallel log signed by a facilitator key of its own. The group safety code (§10.8) is how people find out.

### 10.5 Snapshots

A `RosterSnapshot` is the full roster at one entry: `{instance_id, group_id, seq, head, at_ms, signer, epoch, epoch_key_check, members}`, members sorted strictly by `user_id`, each `{user_id, role, enc_pubkey, sign_pubkey}`, at most 100,000. `signing_bytes = Canonical("faro/group-roster-snapshot/v1").str(instance_id).str(group_id).u64(seq).fixed(head).i64(at_ms).str(signer).u64(epoch).fixed(epoch_key_check).u64(len(members))`, then `.str(user_id).str(role).fixed(enc_pubkey).bytes(sign_pubkey or empty)` for each. It is signed by a facilitator with a signing key **listed in it**.

A facilitator's browser signs one at the head whenever the head is 256 or more entries past the last one. A browser with a checkpoint never jumps to a snapshot above it; it replays entries.

### 10.6 What the instance stores and checks

| Route | |
|---|---|
| `GET /v1/groups/{id}/roster?after_seq=` | `{head, epoch, latest_snapshot_seq, entries, more}`, 100 entries per page |
| `GET /v1/groups/{id}/roster/snapshot?max_seq=` | The latest snapshot at or below `max_seq`, byte for byte |
| `GET /v1/groups/{id}/roster/pending` | `{head, epoch, changes, bindings, waiting_for_keys, posting_paused, snapshot_due, latest_snapshot_seq}`. `bindings` maps the user id of everyone a `join` or `keys` change names to their signed `MemberEncKeyBinding` |
| `POST /v1/groups/{id}/roster` | `{entry, epoch_keys: [{user_id, sealed_key}]}`, facilitators |
| `POST /v1/groups/{id}/roster/snapshot` | A signed snapshot, facilitators |
| `GET /v1/groups/{id}/epoch-key?epoch=` | `{epoch, seq, key_check, sealed_key}`: the caller's copy |

The instance runs the §10.2 checks on uploads against its own copy of the roster, but only to keep garbage out: clients don't rely on it. It also ties the roster to the group: a `join` or `keys` change must carry the keys the instance holds for that person and their current role, a `leave` or `remove` must name someone no longer active, and a new epoch must come with exactly one sealed copy for each person in the roster after the entry, **all of them active participants**. Everything here answers `404` to anyone who isn't an active participant, from the moment they leave or are removed, before any facilitator has signed anything.

### 10.7 Facilitators' pending work

`/roster/pending` compares the roster with who is in the group and lists the changes to sign. A facilitator's browser checks them against the roster it verified, and when it opens the group with the facilitator's keys unlocked:

- **signs on its own** other people's leaves and removals, and changes to the facilitator's own keys (checked against the keys it holds), departures in the first entries so no new epoch is ever sealed to someone who left. A removal only takes a reader away; an instance proposing one nobody asked for gains nothing it couldn't by not serving that person;
- **asks first** before joins and other people's key changes, showing names and key ids: they add a reader, with a key the instance supplied. Before it asks, it checks the signed binding the instance served in `bindings` (the encryption key in the change must be bound to the signing key in it, §4.3), and shows whether the facilitator has verified that person (§5.2). A change whose binding doesn't verify is never signed; It also asks before role changes and the facilitator's own leave or removal: they change who may sign the roster, on the instance's word. An approval covers that exact change only;
- never signs a change that gives the facilitator keys that aren't theirs.

While `posting_paused` (someone who left is still in the roster, or someone's keys changed), clients pause whole-group posting: "Waiting for a facilitator to update the group". Nothing is escalated to admins (GROUPS.md decision 9).

### 10.8 Group safety code

`h = BLAKE3(Canonical("faro/group-safety-code/v1").str(instance_id).str(group_id).u64(seq).fixed(hash))` of the roster head, printed like a safety code (§4.2): 60 bytes of BLAKE3 XOF output from `h`, each byte mod 10, in 12 groups of 5 digits. Two people whose browsers show the same code hold the same roster history. The web app shows it on the group page, computed from the head of the roster the browser itself verified (never from a head the instance reports), for comparison with any facilitator.

### 10.9 Limits

- **Facilitators choose who reads.** A facilitator can add anyone; every addition is in the signed log, which every participant's browser holds.
- **Keys come from the instance the first time.** A facilitator adds someone with the key the instance holds for them, and a new browser starts from whatever signed history it is served. Approving joins in the browser and comparing the group safety code are the checks; neither is automatic.
- **Withholding.** The instance can delay entries (clients report a short log) or stop serving the group, but can't forge, reorder or roll back entries for a browser that has a checkpoint.
- **Removal is forward-only.** Someone who leaves keeps the epoch keys they already had. The instance stops serving them group items at once; the next epoch is never sealed to them.
- **Checkpoints are per browser.** Clearing site data or using another browser starts again from §10.4's bootstrapping.

## 11. Group messages: reach outs, notes, check-ins and replies

Reach outs, the notes on alliance proposals and join requests, check-ins and replies to them (GROUPS.md §8.3, §8.6, §10.2) are written by one person for specific people, or for a whole group. The instance stores and routes them but can neither read nor forge them. They are made and read only by the web app (`web/src/lib/crypto/group.ts`); the Rust reference is `faro_proto::group` and `faro_crypto::{seal,verify,open}_group_message`.

### 11.1 Header

`GroupMessage`, signed by the author's **account signing key** (§4.3) and flattened with `sig` like an endorsement:

| Field | Type | Notes |
|---|---|---|
| `instance_id` | string | |
| `group_id` | string or null | 32 lowercase hex. `null` only for a reach out outside any group, and always for an explanation; notes always name their group |
| `item_id` | string | 32 lowercase hex, chosen at random by the author's browser. The instance files the message under it |
| `kind` | string | `reach_out`, `proposal_note`, `join_request_note`, `check_in`, `check_in_reply` or `explanation`. A check-in names its group like a note does. An explanation is a member's note on an item in their own activity, to their allies (§11.6) |
| `author_id` | string | |
| `issued_at_ms` | i64 | Within 5 minutes of the instance's clock on upload |
| `recipients` | list | `{user_id, enc_pubkey}`: 1 to 32 entries, sorted strictly ascending by `user_id`, never the author. A proposal note and a reply have exactly one. **Empty** in whole-group mode (`epoch` set) |
| `body_hash` | 32 bytes | `BLAKE3(nonce ‖ ciphertext)` of the body, or 32 zero bytes when there is none. The format allows a message with no body for **every** kind (`SealedGroupMessage::validate` accepts no body exactly when `body_hash` is zero, whatever the kind, and the web app's reader does the same); the web app writes one only for a signed, content-free reach out |
| `epoch` | u64, optional | **Whole-group mode:** the group epoch (§10.3) whose key seals the body. Only a `reach_out` or a `check_in`, with a group, no recipients, and an epoch of at least 1. Omitted from the JSON otherwise |
| `parent_id` | string, optional | For a `check_in_reply`, 32 lowercase hex: the check-in it answers, not the reply's own id. For an `explanation`, the feed item's key (§11.6). Required for those two, and for nothing else. Omitted from the JSON otherwise |

`signing_bytes = Canonical("faro/group-message/v1").str(instance_id).str(group_id or "").str(item_id).str(kind).str(author_id).i64(issued_at_ms).u64(len(recipients))`, then `.str(user_id).fixed(enc_pubkey)` for each recipient in order, then `.fixed(body_hash)`, then, **only when present**, `.str("epoch").u64(epoch)` and then `.str("parent").str(parent_id)`. A message without them signs exactly the bytes it always did (the vectors for reach outs and notes are unchanged), and the tags keep the optional parts apart. The empty string is never a valid group id, so "no group" can't collide with one.

The signature covers who it is for and the exact keys it was sealed to, so the instance can't add a reader, drop one, move a message to another group or item, or pass off one kind as another. `author_id` and `issued_at_ms` go beyond GROUPS.md §10.2's list: the first binds the message to its author independently of which key verifies it, the second lets readers show a time the instance can't change.

### 11.2 Body

The item construction of §4.1, with:

- `aad = Canonical("faro/group-message-body/v1").str(instance_id).str(item_id)`;
- plaintext: UTF-8 JSON, at most 500 characters per text (Unicode scalar values), not blank. Readers ignore other fields. A reach out, a note and a reply: `{"text": "…"}`. A **check-in**: `{"scale": 1..5, "went_well"?: "…", "was_hard"?: "…", "ask"?: "…"}`, the three texts optional ("What went well", "What was hard", "What I'd like from the group"), each not blank when present;
- envelopes: exactly one per recipient, with `key_id` of the signed `enc_pubkey`, and exactly one for the author, sealed to the author's own account encryption key so they can read what they sent. At most 33, inside the instance's 64;
- ciphertext at most 4096 bytes (8192 for a check-in, which has three texts).

**Whole-group mode** (`epoch` set). The content key `CK` is wrapped once with the epoch key `EK` (32 bytes, §10.3) instead of being sealed to each person, so the item costs one envelope whatever the group's size. The body has **exactly one envelope**: `recipient` is the author, `key_id` is `"epoch:<epoch>"`, and `wrapped_key = wrap_nonce(24) ‖ XChaCha20-Poly1305(EK, wrap_nonce, CK, aad = Canonical("faro/group-message-epoch/v1").str(instance_id).str(group_id).str(item_id).u64(epoch))`, 72 bytes. The author needs no copy of their own: they hold `EK` like every participant. Whoever has the epoch key can read the message; the instance serves it only to people who are active participants now and were when it arrived (GROUPS.md §10.5). A reach out in whole-group mode is offered only in groups of 32 or fewer, but the format has no such limit; a check-in has none.

On the wire, upload and download alike: `{"message": Signed<GroupMessage>, "body": EncryptedItem | null}`.

### 11.3 Readers

A browser shows a message only after all of these, in order:

1. The structure checks above (`validate`), before any signature: they bound the work a hostile document causes.
2. The body against the header: present exactly when `body_hash` isn't zero, hashing to it, and with the envelope set above.
3. Strict Ed25519 verification against the author's account signing key.
4. The context: `item_id` is the message asked for, `author_id` is the author the instance names, `instance_id` is this instance, and the reader is the author or a recipient. In whole-group mode there are no recipients: the reader opens it with the epoch key (§10.3) of `epoch`, which they checked against the signed roster, and the group is the one they asked for. A reply also names the check-in it answers: the reader checks the parent the instance reports against the signed `parent_id`.

A message that fails any of these is not shown at all, with a warning. The signing key is served by the instance, so how far a reader can trust it depends on what they checked themselves: a reader who has verified the author (§5.2: they compared safety codes, which cover the signing key, and the author hasn't replaced their keys since) sees the message as **verified**. Anyone else sees it marked *not yet verified*. For a message in a group (other than a join request's note, whose author isn't in the group yet), the reader also requires the served signing key to be the author's in the roster it verified (§10.4), once that roster has an entry; an author who isn't in it is refused.

Senders check the other way round before sealing: each key the instance serves for a recipient must be the one in the sender's own manifest (for their allies), in an endorsement they signed (§5.2, for anyone they have verified, such as the member they support), or in the roster the sender's browser verified (for anyone else in a group), checked in that order, and each recipient must be someone the sender chose. Otherwise nothing is sealed. The keys of people outside a group who aren't the sender's allies, and of the facilitators of a group the sender asks to join, can't be checked; they are marked *not yet verified* (GROUPS.md §10.2).

### 11.4 What the instance checks

On upload the instance runs steps 1 to 3 with the author's stored key, and also checks the kind and group for the route, the author's own copy (sealed to their account encryption key), that every recipient is someone this message may go to, and that each signed key is one it knows for that person. It gains nothing by skipping these, since every reader checks again, but they keep junk out of the database.

For a check-in or a reply, the instance also checks the group: the author is an active participant, the group isn't archived, and a whole-group post names the group's **current** epoch and is refused while whole-group posting is paused (`posting_paused`, §10.7). A reply goes only to the author of a check-in the replier can read, once each. A check-in to "my allies in this group" goes to the author's active allies who are also participants. Check-ins are filed in the group's feed (`POST` and `GET /v1/groups/{id}/posts`), never notify anyone, and follow blob retention (GROUPS.md §18).

Anyone with unlocked keys can write every kind of message. Someone whose keys are locked can still send a **content-free reach out**, which is not a group message at all: no signature and no body. Readers mark it *"Sent through the server. Can't be verified."* A device sends the same kind (§11.5).

### 11.5 Reaching out from a device

A member can also reach out from a phone or computer running Faro, with one tap and without signing in: `POST /v1/devices/self/reach-out` with the body `{}`, device-signed (§6). Only an **active** device can send it (`403 device_pending_endorsement` otherwise). It is a content-free reach out to the member's allies, exactly as if the member had sent `{}` to `POST /v1/me/reach-outs`: the same 3-an-hour limit (shared with the web app), quiet hours, per-person settings and answers. The device holds no account keys, so it can't sign or seal a message, and readers mark it *"Sent through the server. Can't be verified."*

| Response | Meaning |
|---|---|
| `201 {reach_out_id, recipients}` | Sent. `recipients` is how many allies were told. |
| `409 no_recipients` | The member has no active allies. |
| `429 rate_limited` + `Retry-After` | Already 3 reach outs in the last hour. |
| `403 account_disabled`, `409 account_deleting` | An admin disabled the account, or it is being deleted. |

Devices send it **once per tap and never retry it**: a retry after a lost answer would alert everyone twice. The one answer a device may send again after is `401 clock_skew` (§6), once, with the timestamp corrected from that answer's `Date`: the instance gives it before it does anything else, so nobody was told. To choose other people or write a message, the apps open the web app at `{instance}/?reach-out`, which opens its Reach out dialog once the member is signed in (`faro_client::reach_out`).

### 11.6 Notes on your own activity

A member can address an item in their own activity with `PUT /v1/me/feed-notes` `{item_key, resolved?, explanation?, remove_explanation?}`. `item_key` is the reader's key for the item: `e:{device_id}:{seq}` for an event, `r:{report_id}` for a daily report, `a:{alert_id}` for a server alert (at most 160 characters of `A-Za-z0-9_-` after the prefix, and digits for `seq`). The item must be the caller's own, or the answer is `404`.

- **Resolved** is the member's alone: the feed tells only them (`resolved_at_ms`), so allies never learn what was dismissed. The web app hides resolved items until "Show resolved" is ticked.
- **An ally's own mark.** With `member_id` naming someone the caller is an ally of, the same request marks one of that person's items resolved for the caller alone (`resolved` only; an explanation is `400 invalid_note`, and someone who isn't an ally gets `404`). The feed tells only that ally: the member and their other allies never learn it.
- **Explanation**: a `GroupMessage` of kind `explanation` (§11.1), outside any group, with `parent_id` the item's key, so the instance can't move it to another item. It is sealed to allies of the member (`GET /v1/me/message-recipients?for=explanation`), checked on upload like any message, and stored with the item. Every reader of the feed gets it in `notes` and shows it only if it verifies under the member's key (the one they compared by safety code), names this member and this item, and opens with their own key: an ally added later can't read one sealed before.

`GET /v1/ally/feed` carries `notes`: item key to `{resolved_at_ms?, explanation?, explained_at_ms?}`, for items on the page; `resolved_at_ms` is the reader's own mark. Notes go when their item does (retention).

## 12. Block lists

A member chooses which websites their computers and phones block (docs/BLOCKING.md; an iPhone joins the list to its own choices, docs/IOS.md §9). The choice is a member-signed, versioned document, sealed to the member's devices: the instance stores and serves it, and sees how often it changes and when, never what is in it. The Rust reference is `faro_proto::block` and `faro_crypto::{verify_inbox_key, seal_block_list, open_block_list}`; the web app's port is in `web/src/lib/crypto/proto.ts`, checked against the `device_inbox_key`, `block_list`, `block_list_v2` and `block_list_sealed` test vectors (and `from_web` the other way).

### 12.1 Device inbox keys

The design is in [BLOCKING.md §6.1](BLOCKING.md#61-device-inbox-keys).

Nothing could be sealed to a device before: devices hold signing keys only. Each device makes an X25519 **inbox key** and publishes it, signed with its own Ed25519 device key (not the member's), as `PUT /v1/devices/self/inbox-key` (a signed device request, §6). The member's device list returns it.

| Field | Type | Notes |
|---|---|---|
| `instance_id` | string | |
| `member_id` | string | |
| `device_id` | string | |
| `inbox_pubkey` | 32 bytes | X25519 |
| `created_at_ms` | i64 | |

`signing_bytes = Canonical("faro/device-inbox-key/v1").str(instance_id).str(member_id).str(device_id).fixed(inbox_pubkey).i64(created_at_ms)`. On the wire it is flattened with `sig` like an endorsement.

A browser seals to an inbox key only if, in order: the ids are well formed; the device's `DeviceEndorsement` (§5) verifies under the member key it trusts; the inbox key names the same instance, member and device; its signature verifies under that endorsement's `device_sign_pubkey`; and it isn't a small-order point. The instance holds neither the member key nor the device key, so it can't substitute a key of its own. This needs no change to `DeviceEndorsement` and no new approval: an enrolled device makes its inbox key the first time it runs a version with blocking. The secret is kept with the device signing key: on an iPhone in the Keychain (`device-inbox-key`, docs/IOS.md §13), made new at each enrollment. A device publishes its key again when a list arrives that it can't open; a computer and the iPhone's app also do at every start.

### 12.2 The list

The design is in [BLOCKING.md §6.2](BLOCKING.md#62-the-list), and how a device applies it in [§7](BLOCKING.md#7-applying-a-list-on-the-device).

`BlockList`, signed by the **member signing key**:

| Field | Type | Notes |
|---|---|---|
| `instance_id` | string | |
| `member_id` | string | |
| `version` | u64 | Starts at 1 and goes up by exactly 1 with every change |
| `prev_hash` | hash | The `hash` of version `version - 1`. 32 zero bytes at version 1, never zero above it. Always present in the JSON |
| `issued_at_ms` | i64 | |
| `delay_secs` | u32 | How long a loosening waits on each device: 0 to 259200 (72 hours) |
| `categories` | list of strings | Domain bundle categories to block (`adult`, `gambling`): 1 to 32 bytes of `a-z`, `0-9` and `_`, starting with a letter. At most 64. A device ignores a category its bundle doesn't have |
| `sites` | list of strings | Hosts to block, with their subdomains. At most 2,000 |
| `allowed` | list of strings | Hosts a category would block but the member allows, with their subdomains. At most 2,000. The block list wins over it |

Hosts are labels of 1 to 63 bytes of `a-z`, `0-9`, `-` and `_`, joined by dots, at most 253 bytes: lower case, internationalized names as IDNA A-labels (`xn--…`), no trailing dot and no `*.`. These are exactly the names `faro_dnsfilter::normalize_entry` returns unchanged. Each of the three lists is sorted strictly ascending by bytes, so one choice has one encoding and none has duplicates.

- **Encoding:** `signing_bytes = Canonical("faro/block-list/v1").str(instance_id).str(member_id).u64(version).fixed(prev_hash).i64(issued_at_ms).u64(delay_secs)`, then for each of `categories`, `sites` and `allowed` in that order, `.u64(len)` and `.str(entry)` for each entry. `delay_secs` is written as a `u64`.
- **Identity:** `hash = BLAKE3(signing_bytes)`, and a `BlockListRef` is `{version, hash}`, as for manifests (§5.1).
- **Validation** (`BlockList::validate`, `validateBlockList`) checks the ids, the version and link, the delay range, the size limits, host and category syntax and the ordering. Readers run it **before** the signature: it needs no keys and bounds the work a hostile document causes.
- **Building one** (`nextBlockList` in the web app): version 1 after nothing, otherwise the latest version plus 1 with its hash as `prev_hash`; the entries sorted and deduplicated; `issued_at_ms` never earlier than the last one's plus 1.

### 12.3 Sealing and storage

The server's storage and the re-issue on approval are in [BLOCKING.md §6.2](BLOCKING.md#62-the-list) and [§6.4](BLOCKING.md#64-new-devices-and-concurrent-edits).

The member's browser signs the list, then seals `Signed<BlockList>` (its UTF-8 JSON) as one item (§4.1):

- `aad = Canonical("faro/block-list-body/v1").str(instance_id).str(member_id).u64(version)`;
- one envelope for each approved device's inbox key, whose `recipient` is the **device's id** (`dev_…`), and one for the member's own encryption key (recipient: the member), so the web app can read the current list back. 1 to 64 envelopes;
- ciphertext at most 1,152 KiB, which a list at every limit fits.

On the wire, upload and download alike, a `SealedBlockList` is `{version, prev_hash, hash, item}`. The first three repeat what is inside, in the clear, because the instance can't open the item. It stores one row per version and refuses an upload unless `version` is one more than the latest it holds (1 when it holds none) and `prev_hash` is that latest row's `hash` (zero when none), like `manifest_prev_mismatch` (§5.1). So two tabs editing at once can't both succeed: the second save fails the check, and the web app reloads the list and asks again. Clients read at most 2 MiB of `GET /v1/devices/self/block-list` before parsing.

A reader (`open_block_list`, `openBlockList`) accepts a sealed list only if, in order: the sealed form's version and link are well formed and it has 1 to 64 envelopes; the item opens under the AAD for this instance, member and the labelled version; the plaintext is a `Signed<BlockList>` that passes validation; its signature verifies under the member key (the one a device pinned at enrollment); it names this instance and member; and its `version`, `prev_hash` and `hash` are the labelled ones. The instance can't relabel a list or serve one version's ciphertext as another's.

**Device rules.** A device keeps a checkpoint, the `BlockListRef` it enforces, together with the signed list itself, stored atomically like the manifest's (§5.1). Against it, a version lower than or equal to the checkpoint's is refused, and so is the next version with another `prev_hash` (a fork). On a refusal the device keeps enforcing what it has. A device with no checkpoint (a new one) takes the version it is served: the lag warning (§12.4) shows when that is old.

**Re-issue on approval.** Approving a device already needs the member key unlocked, so the web app signs version n+1 with the same contents, sealed to the new device too. Devices that hold version n see no difference.

### 12.4 Heartbeats

The lag warning and how a device reaches the latest list are in [BLOCKING.md §6.3](BLOCKING.md#63-reaching-the-device).

- `HeartbeatResponse.report_time_zone` (optional): the IANA zone the device's member lives by, their own (`PATCH /v1/me {time_zone}`) or else the instance's (`[instance] time_zone`, default `UTC`). The device ends each daily report at midnight in it, with daylight saving, instead of at its configured fixed offset, and keeps it in `report-zone.json` across restarts. When it changes, the current report ends at the next midnight in the new zone, at least an hour away. Setting a zone sends the member's devices a block-list hint so they check in at once. Devices that predate it ignore it and keep the fixed offset.
- `HeartbeatResponse.block_list_version` (optional, left out when there is none): the latest version the instance holds for the device's member. A device holding a lower one fetches `GET /v1/devices/self/block-list`. Devices that predate it ignore it.
- `Heartbeat.block_list_applied` (optional, signed): the version the device enforces. When present, `.str("block_list_applied").u64(version)` is appended to the heartbeat's signing bytes (§7), after `last_hash`; when absent nothing is, so every existing heartbeat signs the same bytes. The label keeps the optional part apart from anything before it. The web app compares it with the latest version and shows when a device lags ("New-Mac has block list 4; the latest is 5"). An iPhone sends it too, from the app and the tunnel alike (`faro-mobile`), and fetches the list when a heartbeat answer names a newer version than it holds.

An instance that predates the field would ignore it, verify the heartbeat without it and refuse the signature. A device therefore sends it only once it holds a list, which it can only have fetched from an instance that knows the field.

### 12.5 Events

The `block.*` keys are rendered in [BLOCKING.md §7](BLOCKING.md#7-applying-a-list-on-the-device). The tamper signals, with the layer that raises each one, are in [BLOCKING.md §11](BLOCKING.md#11-how-the-layers-watch-each-other).

Everything here is inside encrypted bodies and additive, as in §3.4: readers accept bodies without the new fields and ignore what they don't know, and no signed or hashed encoding changes.

**Tamper signals.** `filter_off`'s `cause` gains `dns_changed` (a computer's DNS no longer points at Faro after a re-apply), `encrypted_dns` (encrypted DNS for the whole computer, or Android's Private DNS set to a provider) and `resolver_down` (the resolver can't bind port 53). Computers also send `other_vpn`, and Android `vpn_disconnected`, `on_demand_off` (Always-on VPN off) and `other_vpn`. Two new signals, neither with fields, and neither naming a site:

| `signal` | Kind | Meaning |
|---|---|---|
| `filter_bypassed` | `tamper` (floored `urgent`, §3.3) | A blocked site reached the screen without going through the DNS filter: the block screen saw a blocked host and the filter hadn't blocked a lookup for it in the last 5 minutes |
| `hosts_override` | context only (`health.context`) | The hosts file has an entry for a blocked name |

The service raises both itself, so the agent ↔ service IPC mirror doesn't carry them.

**Block screen counts.** `block_screen_summary` is a `capture`-class body (header `kind` `capture`, urgency `none`): `bucket_start` (ms since the epoch), `bucket_secs` (600), `shown` and `went_back` (how often the block screen was shown, and how often its **Go back** was used). Counts only, never a site. It is the computer's `shield_summary`.

**Setting keys.** A device announces each change a new list makes with a `settings_change` (`faro_proto::block::setting`), in this vocabulary:

| Key | Values |
|---|---|
| `block.site` | `old` is the domain when it was unblocked, `new` when it was blocked |
| `block.allowed` | `new` is the domain when it was allowed, `old` when it no longer is |
| `block.category.<name>` | `blocked` or `allowed` |
| `block.delay_hours` | the delay in hours, `0` to `72`: an integer for whole hours, which is all the web app signs, otherwise a decimal |

Loosenings (a site removed, a category turned off, an allowed site added, the delay shortened) carry the pending fields of §3.4 and wait for the delay **in force before** the list. The device sends the request at `urgent` urgency, and its taking effect, a cancellation and every tightening at `normal` (docs/BLOCKING.md §12, proposal P1). A device's first list is the exception: a device with no list blocks nothing, so nothing in its first list blocks less, and every change in it, an allowed site included, is sent at `normal` without the pending fields, as a tightening is (docs/BLOCKING.md §7). The `settings_change` floor stays `normal` (§3.3): the instance can't see which a change is.

### 12.6 The block screen

What a member chose to see on their own block screen ([BLOCKING.md §9.1](BLOCKING.md#91-words-and-art-the-member-chose)). It is optional, and additive: no existing encoding changes.

```
BlockScreen { instance_id, member_id, list_version, list_hash, passage, reference, source, art }
```

- `list_version` and `list_hash` name the exact block list it travels with.
- `passage` is the words in full, at most 600 characters; empty means none. `reference` (`1 Corinthians 10:13`, at most 80) and `source` (`BSB`, at most 40) are shown under it and may be empty.
- Each of the three is one line of plain text: no control characters (so no line breaks), none of the invisible or text-direction characters `faro_proto::screen::is_hidden_format_char` lists, and no space at either end.
- `art` names a set of pictures: `none`, `engravings` or `engravings_no_christ`. It is 1 to 32 bytes of lower-case ASCII letters, digits and `_`, starting with a letter. A set a device doesn't know is `none` on that device.

The member key signs `Canonical("faro/block-screen/v1").str(instance_id).str(member_id).u64(list_version).fixed(list_hash).str(passage).str(reference).str(source).str(art)`.

**Where it travels.** Inside the sealed list (§12.3): the plaintext is the signed list's JSON object with one more member, `screen`, holding `Signed<BlockScreen>` (its fields and `sig`). The list's own fields and signature are unchanged, so a reader that doesn't know `screen` ignores it and reads the list as before. Without a screen there is no such member. The instance can't read it, add it, change it or tell whether there is one, beyond the ciphertext's length.

**Reading it** (`open_block_list_with_screen`, `openBlockListWithScreen`). The list is accepted exactly as in §12.3, whatever `screen` holds. The screen is used only if, after the list was accepted: it parses and passes validation; its signature verifies under the same member key; it names the same instance and member; and its `list_version` and `list_hash` are this list's. Anything else is no screen: the device shows its plain block screen and reports nothing, because a missing screen is also what an older web app sends. A device keeps the screen with the list it came with, and drops it when it takes a newer list.

**Writing it.** The web app signs a new `BlockScreen` every time it issues a list, including the re-issue on approval (§12.3) and a list saved from another page, so a member's words follow their list. Changing only the words or the art is a new list version with the same contents: devices compare the contents, find nothing tightened or loosened, wait for nothing and send no `settings_change`.

## 13. Format changes

Signed structures change by getting a new format and a new domain-separation tag, never by changing an existing encoding.

| Structure | Change | Old format |
|---|---|---|
| Recipient manifest (§5.1) | Format 4 (`faro/recipient-manifest/v4`) names each ally's display name and `prev_hash`, the hash of the version it was built on, as formats 2 and 3 did, and adds each ally's signing key, so devices can show the safety code the two people compared | None: formats 1 to 3 and their tags are retired, and refused as unknown |
| Account keys (§4.3) | `KeyRewrap` format 2 (`faro/key-rewrap/v2`) names an account and carries one `wrapped_keys` value, in place of a member's three wrapped secrets | None: `faro/key-rewrap/v1` and `faro/ally-key-rewrap/v1` are retired |
| Person endorsement (§5.2) | New structure, `faro/person-endorsement/v1`, signed by the person who compared the safety code | None: it replaces `faro/ally-endorsement/v1`, which is retired |
| Safety code (§4.2, §5.2) | Over the two signing keys, one code for a pair of people, under the same tag, `faro/safety-code/v1` | None: the codes of version 1 were over other keys and nothing carries over |
| Key transfer (§4.4), passkey copy (§4.3) | New structures, `faro/key-transfer/v1` and `faro/passkey-copy/v1` | None |
| Link proof (§5.3) | New: `faro/link-secret/v1`, `faro/enroll-proof/v1` and `faro/invite-proof/v1`, an optional `s` in the enrollment and invitation links, and an optional `link_proof` in `POST /v1/devices/enroll`. The protocol version stays 2 | Unchanged: a link without `s` and a request without `link_proof` are the bytes they were. An older device ignores `s`, an older instance ignores `link_proof`, and the member compares codes as before |
| Group roster entry (§10.2) | The encoding is unchanged and keeps its optional signing key; every `join` and `keys` change must now carry one | Unchanged bytes: `faro/group-roster/v1` stays, and an entry without a signing key is refused by `validate()` |
| Device inbox key (§12.1) | New structure, `faro/device-inbox-key/v1`, signed by the device key | None: nothing could be sealed to a device before |
| Block list (§12.2, §12.3) | New structure, `faro/block-list/v1`, member-signed and sealed under `faro/block-list-body/v1` | None |
| Heartbeat (§7, §12.4) | Optional `block_list_applied`, appended to the signed bytes only when present, under its own label | Unchanged: a heartbeat without it signs the same bytes, so `faro/heartbeat/v1` stays |
| Push send (§14.3) | New structure, `faro/push-send/v1`, signed by the **instance identity key**. It is the first thing that key signs: until now it was only pinned by clients and used to derive the instance's token-hashing key | None |
| Update targets (§8.1) | A target whose `kind` a client doesn't know is skipped instead of making the whole `targets.json` unreadable, and the signer refuses to sign one. `ally` is a kind | Unchanged on the wire. No release was published under the old rule |

## 14. The Faro Ally app: sign-in and push

Faro Ally (docs/ALLY-APP.md, docs/ALLY-APP-PLAN.md) is not a device. It holds no device key and signs nothing. It is a second way for a person to hold a session, and on a phone it can be woken by a push. Nothing in this section changes what an ally can read or how items are sealed.

### 14.1 App sign-in

A browser signs in by opening an emailed link (`/auth/verify#token=…`), which sets a cookie. An app can't receive a cookie that way, and a link that signed in whoever opened it would sign in anything that can register a URL scheme. So the app's sign-in is bound to the app that asked:

1. The app makes a random **verifier**: 32 bytes, as unpadded base64url. It never leaves the app.
2. `POST /v1/auth/app/start { email, challenge, label }`, where `challenge` is 64 lowercase hex characters: `BLAKE3-derive-key("faro app-sign-in challenge v1", verifier)`, over the verifier's base64url text. `label` is the app's name for itself, shown where the person sees their sessions and never checked. The answer is `202` whether or not the address has an account, as for a browser.
3. The instance emails the same kind of link, stored with the challenge. The email says the Faro Ally app asked. It never repeats `label`, which whoever asked for the link wrote.
4. A browser that opens the link gets `409 app_sign_in` from `POST /v1/auth/magic-link/verify`, with the label. **The link is not consumed.** The page offers `faro-ally://signin?i=<instance>#t=<token>`.
5. `POST /v1/auth/app/finish { token, verifier }` answers `{ session_token, user, created }` if the link is live, was asked for by an app, and `challenge` matches the verifier (compared in constant time). Anything else is `401 invalid_or_expired_link` and leaves the link unused, so someone who intercepts a link can neither sign in with it nor spend it.

The app accepts a link only for a sign-in it started itself, to the same instance, within the link's 15 minutes. It sends the token nowhere otherwise.

**App sessions.** `session_token` is sent as `Authorization: Bearer <token>`. It is stored the way a browser's session id is, as a keyed hash, with `kind = app`.

- A request with an `Authorization` header is judged by it alone, and a cookie on the same request is ignored. A bearer token must name an app session and a cookie a browser session: neither works as the other.
- A device request also carries `Authorization` (§6). It is told apart by its `faro-device` header.
- An app session expires 90 days after it was last used. A browser session still expires 30 days after sign-in.
- An app session is never an admin session: every admin route answers `403 app_session`.
- `GET /v1/me/sessions` lists a person's sessions (kind, label, when created and last used, whether it has a push registration, never a token). `DELETE /v1/me/sessions/{id}` ends one; `id` is the first 24 hex characters of the stored hash.

The app pins the instance's `instance_id` and `identity_pubkey` from `/.well-known/faro` when the account is added. If either later differs, it marks the account and sends nothing more, the session token included.

### 14.2 Push handles

Apple and Google deliver a push only from whoever holds the app's signing key with them. A self-hosted instance can't hold that key, so pushes go through a **relay** the project runs (`relay/`, `faro-push-relay`). An instance uses it only if its operator sets `push.relay_url`, and a person only if they turn push on in the app on their phone. `/.well-known/faro` names the relay in `ally_app.push_relay`, and the app offers push only when that is the relay it was built for.

The app sends the relay `POST /v1/handles { platform, token, environment, instance_key }`: the phone's push address (`token`), `apns` or `fcm`, Apple's `production` or `sandbox`, and the pinned identity key of the one instance that may use the result. The relay answers `{ handle, expires_at_ms }`:

```
handle = "fph1." ‖ base64url( key_id(1) ‖ nonce(24) ‖ XChaCha20-Poly1305(K, nonce, body, aad) )
body   = JSON { platform, environment, token, instance_key, issued_at_ms }
aad    = the bare bytes "faro/push-handle/v1"
```

`K` is a key only the relay holds. The relay keeps no database: a handle is its own record. It works for 60 days, and the app asks for a new one after 7, when the system changes the push address, or when the instance no longer has one. The app gives the handle to its instance (`PUT /v1/me/push-registration { platform, handle }`, app sessions only), which stores it against the session and deletes it with the session. The instance never sees the push address, and the relay never sees who the person is.

### 14.3 Sends

When the notifier has something for a person with a registration, the instance asks the relay to wake the phone:

```
POST /v1/push { v: 1, handle, id, sent_at_ms, urgent, sig }
sig = Ed25519(instance identity key,
        Canonical("faro/push-send/v1").str(handle).str(id).i64(sent_at_ms).u16(urgent ? 1 : 0))
```

`id` is 32 lowercase hex characters, fresh for each send. Unknown fields are refused. **There is no field for words.** The relay opens the handle, checks `sig` against the `instance_key` sealed inside it, and asks Apple or Google to show one of two fixed sentences with the title "Faro":

| `urgent` | The phone shows |
|---|---|
| `true` | New urgent alert. Open Faro Ally to view. |
| `false` | Something new. Open Faro Ally to view. |

So a handle is useless to anyone but the instance it was made for, and an instance can make a phone show nothing but those sentences. `id` is passed on as the collapse id, so a replayed send replaces the notification it copies.

| The relay answers | When |
|---|---|
| `200 { "status": "sent" }` | Apple or Google accepted it |
| `400` | Not a send, a handle that doesn't open, or `sent_at_ms` more than 5 minutes from the relay's clock |
| `403` | The signature isn't the handle's instance's |
| `410` | The handle has expired, or Apple or Google said the push address is gone. The instance deletes the registration |
| `413` | A body over 64 KiB |
| `429` | A limit (below), with `Retry-After` |
| `502`, `503` | Apple or Google refused or couldn't be reached; the relay has no key for that platform |

The checks run in that order, and the limits that belong to a phone (6 sends a minute, counted per push address) and to an instance (600 a minute, per identity key) are spent only after the signature verifies. A limit per network address (1,200 sends a minute, 30 handles an hour) covers everything before it.

**The instance** sends one wake per person per notifier pass, before the emails and whatever happens to them, and marks each notification so it is pushed once. Whether a notification wakes a phone is the person's own choice for that urgency, separate from its email (ARCHITECTURE.md §5.4): a push that rides an immediate email goes with it, and one whose email is in the digest or off goes on its own, after quiet hours, at most once per person every two minutes. A relay that fails or is slow delays nothing: the email is the notification, and the push is a faster way to learn there is one.

**What the relay and the push service learn:** that a phone has Faro Ally, which instance (by identity key and network address) woke it and when, and whether it was urgent. Not who the person is on the instance, whom they support, which member or device the item is about, or anything from the item.

## 15. Version 2: what changed and why

Protocol version 2 gives every account one key set, made once, whatever the person does on the instance (§4.3). Version 1 had three kinds of key for a person: a member's signing and encryption keys, an ally's encryption key, which couldn't sign, and, for someone who was neither, an ally key made when they first opened a group, with a signing key sealed to it for a facilitator. Each kind had its own passphrase, recovery code, way of changing them and limits on what its holder could do. A person who was both a member and an ally held two key sets and four secrets.

The numbers of this section's subsections are kept from the specification the code cites (§15.2 to §15.9 were folded into §4.3, §4.4, §5, §5.1, §5.2, §10 and §11).

### 15.1 What it replaced

| Version 1 | Version 2 |
|---|---|
| Member keys and an ally key, each wrapped on its own | One account seed, wrapped once (§4.3) |
| Every member key had a passphrase. Only an ally key made in Faro Ally could have none | A passphrase is optional for every account. The recovery code is the one copy every account has |
| A signed `KeyRewrap` for members, a sealed challenge for allies | A signed `KeyRewrap`, format 2, for everyone |
| A safety code over the member's signing key and the ally's encryption key: one for each direction of a pair | A safety code over the two signing keys: one for each pair of people (§5.2) |
| `AllyEndorsement` | `PersonEndorsement` (§5, §5.2) |
| Recipient manifest formats 1 to 3 | Format 4, which adds each ally's signing key (§5.1) |
| Group keys that depended on what kind of person someone was, and ally-only participants who couldn't write a message | Everyone's account keys. Everyone can sign (§10.1, §11) |
| An ally could replace a lost key. A member who had lost every way in deleted their account | One replacement, for any account (§4.3) |
| Another device needed the passphrase or the recovery code typed in | It can be given the keys by a device that is already unlocked (§4.4), and a browser can keep a copy under a passkey (§4.3) |

**What didn't change:** canonical encoding (§2); events, reports, the hash chain and what readers check (§3); items and their AAD (§4.1); `key_id`, `safety_code` and strict verification (§4.2); `WrappedSecret` and recovery codes (§4.3); `DeviceEndorsement` and the encryption key binding (§5); every device rule for manifests (§5.1) but the format; device requests, heartbeats and updates (§6 to §8); the roster log's entries, epochs, snapshots and client rules (§10.2 to §10.5, §10.8); a group message's header and body (§11.1, §11.2); block lists (§12); app sign-in and push (§14). A device still holds a device key and nothing else: it never holds account keys.

### 15.10 Limits

- **One secret opens everything a person has.** In version 1 a stolen ally key read what that person's members shared with them and signed nothing. In version 2 a stolen seed also signs as that person: their recipient list, their devices' approvals, their block lists, their messages. Devices still report what they see, and every list change is still shown on the member's devices.
- **Endorsements can be withheld or replayed.** They are single signed statements, not a versioned list, so the instance can leave one out (the person shows as unverified, and the code is compared again) or serve an old one. An old one matters only together with the old key it names: an instance that also holds a signing key the subject has since replaced could present that key as verified. A recipient list has rollback protection (§5.1) and an endorsement doesn't.
- **A link proof is as good as the secrecy of the link.** Someone who can read the link the member sent, the instance's operator included, can pass the check with a key of their own (§5.3), and unlike a comparison it doesn't show that the link was stolen. The endorsement that follows doesn't say whether it came from a proof or a comparison.
- **The instance learns who compared codes with whom.** Endorsements aren't sealed. It already knows every ally link and every group's participants.
- **A group's only facilitator who replaces their keys** can't have the new ones signed into the roster by anyone (§10.1).
- **A new browser trusts what it is served,** as in §5.1 and §10.4. The web app itself is served by the instance, and that is as true of the page that receives a transferred seed as of the page that asks for a recovery code.
- **One encryption key for each person, not for each device.** A person's devices share the seed, so a lost device that was unlocked can't be cut off alone: the person replaces their keys (§4.3). Per-device keys were not chosen, because every item would be sealed to every device of every reader and a new device couldn't read what came before it.

### 15.11 Moving to version 2

- `/.well-known/faro` answers `protocol: 2`. A device refuses to enroll with an instance whose number isn't its own (`faro_client::enroll`), and the web app refuses one too (`web/src/lib/protocol.ts`).
- **There is no upgrade.** A version 1 ally key can't sign and wasn't derived from a seed, every safety code changes, and every manifest changes format. An instance moves by starting from an empty database: accounts are made again, keys are made again, devices are enrolled again and codes are compared again.
- **The server refuses a version 1 database.** Migration `0026_account_keys.sql` drops version 1's key tables (`member_keys`, `ally_keys`, `participant_sign_keys`) and makes the version 2 ones (`account_keys`, `person_endorsements`, `key_transfers`). Before it runs anything, `Db::migrate` looks at the database: if the newest migration applied is below 26 and the `users` table has any row, it stops with `DbError::ProtocolV1` and the message "this database belongs to Faro protocol version 1 and has N account(s). This release speaks protocol version 2, which can't use it: there is no upgrade from version 1 … Nothing was changed. Start this release with a new, empty database …". The server doesn't start, and `faro-server doctor` reports the same message as a failed `database` check. A new database, or a version 1 one with no accounts, runs every migration.
- **New tags:** `faro/key-rewrap/v2`, `faro/person-endorsement/v1`, `faro/recipient-manifest/v4`, `faro/key-transfer/v1`, `faro/passkey-copy/v1`. **Retired:** `faro/ally-endorsement/v1`, `faro/key-rewrap/v1`, `faro/ally-key-rewrap/v1`, `faro/recipient-manifest/v1` to `v3`. **Retired routes:** `PUT /v1/me/ally-key`, `POST /v1/me/ally-key/challenge`, `PUT /v1/me/ally-key/wrapped`, `POST /v1/me/ally-key/replace`, `GET` and `PUT /v1/me/group-sign-key`.

### 15.12 Choices this rests on

The maintainer agreed to each of these on 2026-12-07. They are kept here because each has another answer that was not taken.

1. **One secret for both roles** (§15.10, first limit). This is the point of the change, and also its cost.
2. **Replacing keys removes the account's devices** (§4.3, step 3). The other choice was to leave them reporting under the old list until each is enrolled again. That keeps reports arriving that no approved ally can be served, and needs a link that is active without an approval, which version 1 chose not to have.
3. **Endorsements are single statements** (§15.10, second limit). The other choice was one signed, versioned list for each account, with the rules of §5.1. It closes the replay for a browser that holds a checkpoint, and costs a second list for every member to keep in step with their recipient list.
4. **Formats 1 to 3 are refused outright** (§5.1), not kept as readable.
5. **A member may leave out the passphrase** where a device copy or a passkey copy exists (§4.3). Version 1 allowed this only for an ally key in Faro Ally.
6. **A key transfer proves both ends** (§4.4): the receiver by the key it showed, the sender by six typed digits. Without the digits, a false seed needed only sight of N's screen and the instance. They cost the person one more step.
