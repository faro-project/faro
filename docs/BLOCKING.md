# Faro: blocking websites on computers and Android

**Status:** Built on the Mac and Windows clients and in the closed beta, as of 2026-11-29 (the `blocking` epic, #309, is merged). The design below is still the reference, and where it and the code differ, the code is right. **Not built:** blocking on Android ([#322](https://github.com/faro-project/faro/issues/322), §10). The iPhone taking the shared list ([#323](https://github.com/faro-project/faro/issues/323), §15 phase C) is built in its Rust core and tested there, and written in Swift but not compiled or run on a device yet. **Never run on a real computer with effect:** [STATUS.md](STATUS.md) and [BETA.md §4.4](BETA.md#44-not-yet-tested-on-real-macs) say which parts are only tested with fakes. Draft v0.1 was written 2026-11-28.
**Changes a v1 non-goal:** content **blocking** ([ARCHITECTURE.md §1](ARCHITECTURE.md#non-goals-for-v1)) on the Mac, Windows and Android clients, and the "watch, don't block" decision in [ANDROID.md](ANDROID.md) (§1, §17, §18). Computers and Android phones would **watch and block**: capture and classification are unchanged.
**Builds on:** the iPhone's blocking ([IOS.md](IOS.md) §7 and §9): `faro-dnsfilter`, the loosening delay and the `settings_change` pending fields ([PROTOCOL.md §3.4](PROTOCOL.md#34-iphone-additions)). It also depends on the member-signed recipient manifest (§5.1) as the pattern for a signed, versioned document, and on the domain category bundle ([DEVELOPMENT.md](DEVELOPMENT.md#the-domain-category-bundle)).

---

## 1. Summary

A member chooses websites to block **for themselves**, in the web app. The list is signed with their member key and end-to-end encrypted to each of their devices, so the instance can't read it, forge it or roll it back. Each computer and Android phone enforces it with **two layers that watch each other**:

1. **A DNS filter on the device.** The privileged service (on a computer) or a DNS-only VPN (on Android) answers every lookup, and blocked names get `NXDOMAIN`. It reuses `faro-dnsfilter`, the iPhone's engine, so the matching, alias checks and privacy rules are the same code.
2. **A block screen over the browser.** The agent (on a computer) or the accessibility service (on Android) already reads the address bar of the browser in front. When that shows a blocked site, it covers the page with **"Blocked by Faro. You chose to block example.com."**

Blocking more takes effect at once. **Unblocking waits**, 24 hours by default (the member chooses 24 to 72 hours), and allies get an **urgent** alert when an unblock is asked for, so there is time to talk before it takes effect. They are told again when it takes effect or is cancelled. This is the iPhone's loosening delay (IOS.md §9), moved into shared Rust so every platform runs one implementation.

Nothing about browsing leaves the device except the encrypted report to allies, as on the iPhone.

---

## 2. What exists, and what is missing

*This table is the starting point of the design: it describes the code before the blocking epic. The "Computers" column is now built; [STATUS.md](STATUS.md) says what is built today. The iPhone column has changed too (phase C, [IOS.md §9](IOS.md#the-web-list-joins-the-choices)): its loosening delay runs on `faro_core::loosening` through `faro-mobile`, and it has an inbox key and takes the web list through the same `faro_client::block` and `faro_core::blocklist` code as a computer, joined to its own choices in the tunnel's filter. Its Swift is not yet compiled or run on a device.*

| Piece | iPhone | Computers | Android |
|---|---|---|---|
| DNS filter engine (`faro-dnsfilter`) | Used by the packet tunnel through `faro-mobile` | Not used. No payload-level entry point (§8.1) | Not used. `faro-android` has no binding |
| Member-chosen sites | The Choices screen, on the phone | None | None |
| Loosening delay | Swift (`FaroKit` `PendingState`, `ChoiceDiff`) | None | None |
| Address bar reading | n/a | Agent, every 2 s poll: Safari, Chrome, Edge, Brave, Arc, Firefox and its forks (Mac); Edge, Chrome, Brave, Firefox and its forks (Windows). `scheme://host/` only | Accessibility service, on demand: the Chromium family, the Firefox family, Samsung Internet, Opera, DuckDuckGo |
| Custom windows over other apps | n/a (Screen Time shields) | None: every notice is a stock `NSAlert` or Win32 dialog | None |
| Web app → device channel | None | None | None |
| Device encryption key | None: a device has only an Ed25519 signing key | None | None |

The last two rows are the real new work. Today nothing the member does in the web app reaches a device. The only signed document a device fetches is the recipient manifest, and nothing can be encrypted *to* a device. §6 adds both.

---

## 3. Goals and non-goals

### Goals

1. **A member can block sites for themselves** on every computer and Android phone they have, from one list in the web app.
2. **Unblocking is slow and never silent.** An unblock waits for the member's delay, and allies hear about it when it is asked for, so they can talk before it happens.
3. **Tamper-evident, not tamper-proof,** as everywhere else in Faro. A member who owns the computer can always get around a block. Allies find out.
4. **Filtering never leaves the device** (IOS.md §4 principle 1). No lookup is sent anywhere to decide whether to block it.
5. **The instance can't read, forge or roll back the list.** It stores ciphertext.

### Non-goals

- **Allies or admins choosing what is blocked** (ARCHITECTURE.md §12, IOS.md §4 principle 5). They see it. They can't change it.
- **Full-URL or page-content blocking.** The filter sees host names only, as on the iPhone. Detection already covers what is on the screen.
- **Blocking apps** on computers or Android. Only websites.
- **A kernel driver, a system extension or a browser extension** for this release (§17).
- **Changing the iPhone** in the first release. It keeps its Choices screen. Phase C (§15) has it take the web list too.

---

## 4. Principles (invariants)

These add to DEVELOPMENT.md's invariants and IOS.md §4, and would join DEVELOPMENT.md's list when Phase A ships.

1. **Filtering never leaves the device.** Every decision is made on the device, from the member's signed list and the project-signed domain bundle.
2. **Allowed names are never recorded.** Only blocked lookups are counted or named, as `faro-dnsfilter` already guarantees (its privacy tests). The block screen sends nothing for a host that isn't blocked.
3. **The device is the clock for unblocking.** The delay runs on the device, from when the device receives the change, and is measured on a clock the member can't set (§7). Neither setting the device's clock nor anything the web app or the instance sends can make an unblock take effect sooner.
4. **Loosening is never silent.** Anything that blocks less (a site removed, a category off, an allowed site added, the delay shortened) is a pending `settings_change` that allies see when it is asked for and again when it applies or is cancelled.
5. **The instance can delay a list, never forge or roll it back.** Lists are member-signed and versioned, and a device refuses a lower version. A device that falls behind says which version it has, and the web app shows that.
6. **Every layer is watched by another** (IOS.md §4 principle 2). Turning either layer off is reported (§11).
7. **Never invisible.** The person at the computer always sees what is blocked and why (§9, §13).

---

## 5. What a member can block

| Choice | Values | Default |
|---|---|---|
| **Sites** | Domains. A domain also blocks its subdomains (`example.com` blocks `www.example.com`). Entered as a name or a pasted link; the web app keeps the host only, lower-cased, as IDNA A-labels. At most 2,000 | None |
| **Categories** | From the signed domain bundle: `adult`, `gambling` and `workarounds` (the categories the bundle lists with hosts; the web app's `OFFERED_CATEGORIES`) | None on existing devices; the web app offers `adult` first and recommends it (§18, P3). `workarounds` is ticked with `adult` on a first list, and offered once to members who already block `adult` (§5.1, D7) |
| **Allowed sites** | Domains that a category would block but the member needs (a work site the bundle gets wrong) | None |
| **Unblock delay** | 24 to 72 hours | 24 hours |

`faro-dnsfilter`'s `Filter::new` already takes exactly this shape (`FilterConfig { categories, block, allow, instance_host }`), and its order of checks applies unchanged: the always-blocked names (DoH bootstrap names), the instance host, the block list, the allow list, then the categories. So an allowed site lifts a category's block only. It never opens part of a site the member blocked by name: with `youtube.com` blocked and `accounts.youtube.com` allowed, `accounts.youtube.com` stays blocked, because a blocked domain blocks its subdomains and the block list is checked first.

### 5.1 Archive and proxy sites (`workarounds`)

Some sites exist to show other sites: web archives and caches (the Wayback Machine, archive.today and its mirrors), web proxies, and services that fetch a page and serve it again (a translator's proxy for whole pages, such as `translate.goog`). Through any of them a site blocked by name can still be seen, so the bundle has a category for them, `workarounds` (decided 2026-12-14, D7). The web app calls it **Archive and proxy sites**.

- **The list** is the project's own, `crates/faro-detect/domains/workarounds.txt`, with the rule for inclusion at its top: a site whose main purpose is to show other sites, each entry defensible in one sentence. Not in it: search engines, VPN providers' own sites, the translators' front pages (`translate.google.com`), and hosts that also serve what many sites need (`cdn.ampproject.org`). No upstream list was usable: UT1's `redirector` list is CC BY-SA, which the bundle refuses (§11 of ARCHITECTURE.md).
- **The Wayback Machine, not archive.org.** Only its hosts are listed (`web.archive.org`, `wayback.archive.org`, `wayback.archive-it.org`). Everything served from `web.archive.org` is blocked with it: archived pages, Save Page Now and the Wayback's search. The rest of archive.org (books, audio, video, software, its download servers) stays open.
- **Blocking only.** Detection never uses it as context (`Category::is_context_signal`): the context analyzer finds nothing for it and fusion ignores it, so a page seen through an archive is rated as the page alone, and a visit to one never raises a flag or adds a reason to a report. A blocked lookup is counted under `workarounds` like any other category, but its host is not itemised (only `adult` and `gambling` hosts are) and it never makes a burst (only `adult` does).
- **Never forced** (§17, P3). On a first list the web app ticks it when the member ticks `adult`, and they can untick it before saving. A member whose saved list blocks `adult` but not `workarounds` is asked once on the Blocking page; the answer is remembered in that browser (`web/src/lib/workarounds.ts`), and yes only ticks the box. Nothing changes on a device until the member saves. Turning it off later is a loosening like any other (§7).
- **Older clients.** A client from before `workarounds` refuses a bundle whose manifest names it (`load_domains` doesn't know the category), so it keeps the list it has and detection doesn't change; a list naming the category is applied without it (an unknown category is left out). A newer client with an older bundle takes the category from the list but finds no sites in it, so it blocks nothing for it until the bundle arrives.

**What counts as loosening:** removing a site, turning a category off, adding an allowed site, and shortening the delay. Lengthening the delay, adding a site, turning a category on and removing an allowed site are tightenings. (The iPhone doesn't gate allowed sites today, `ChoiceDiff` skips `allowedDomains`. The shared version fixes that, §7.)

---

## 6. The block list document

### 6.1 Device inbox keys

Each device makes an X25519 **inbox key** and publishes it signed with its device signing key:

```
DeviceInboxKey { instance_id, member_id, device_id, inbox_pubkey: [u8; 32], created_at_ms }
signed by the device's Ed25519 key, tag faro/device-inbox-key/v1
```

The browser trusts an inbox key only if it verifies against `device_sign_pubkey` in that device's member-signed `DeviceEndorsement`, which the browser checks against the member key. The operator can't substitute a key of its own, because it doesn't hold the device's signing key. This needs **no change to `DeviceEndorsement`** and no new approval for devices already enrolled: an enrolled device makes its inbox key the first time it runs a version with blocking.

The secret stays with the device signing key: the protected state directory on a computer (`/Library/Application Support/Faro`, `%ProgramData%\Faro`), Keystore-wrapped app storage on Android.

`PUT /v1/devices/self/inbox-key` (a signed device request) stores it; the member's device list returns it.

### 6.2 The list

```
BlockList {
  instance_id, member_id,
  version: u64,            // exactly previous + 1
  prev_hash: [u8; 32],     // BLAKE3 of the previous signed list's canonical bytes; zeros for version 1
  issued_at_ms,
  delay_secs: u32,         // 0 to 259200
  categories: [String],
  sites: [String],
  allowed: [String],
}
signed by the member key, tag faro/block-list/v1, canonical encoding (PROTOCOL.md §2)
```

The browser signs it, then seals the signed bytes as one item (`seal_item`, PROTOCOL.md §4.1) to **every approved device's inbox key and the member's own encryption key**, so the web app can read back the current list.

**Server storage** (migration `0019_block_lists.sql`): `block_lists(member_id, version, prev_hash, ciphertext, received_at)`, primary key `(member_id, version)`. Like `manifests::store`, the server refuses anything but `version = latest + 1` and a `prev_hash` that matches the latest stored row. It sees how many times the list changed, and when. It never sees what is in it.

### 6.3 Reaching the device

- `HeartbeatResponse` gains `block_list_version` (additive). A device that sees a higher version than it holds fetches `GET /v1/devices/self/block-list`. A computer also keeps a live connection open ([PROTOCOL.md §9](PROTOCOL.md#9-live-hints)), on which the instance says when the member saves a list, and sends its heartbeat at once: a saved list reaches a connected computer in seconds. An Android phone keeps the connection open only while its screen is on, since a socket held open while it sleeps would keep the radio awake, and sends a heartbeat each time the screen comes on (`ServiceBuilder::live_while`, from `FaroAndroid::session_changed`): a list saved while someone is using the phone arrives in seconds, and one saved while it sleeps when the screen next comes on, or with the next heartbeat if that is sooner. An iPhone's tunnel syncs after its heartbeat, every 5 minutes while the phone is awake, and when it wakes. Without a live connection (an instance that predates it, or a proxy that doesn't pass WebSockets) a list arrives with the next heartbeat, within about 5 minutes.
- The device opens the item with its inbox key, verifies the member signature against the member key pinned at enrollment, and refuses a version lower than or equal to its checkpoint. It stores the signed list and its checkpoint atomically, as `accept_manifest` does for the manifest (`crates/faro-core/src/outbox.rs`).
- Every heartbeat carries the version the device has applied (`block_list_applied`, additive and signed). The web app shows **"New-Mac has block list 4; the latest is 5"** when a device lags, to the member and to allies.

### 6.4 New devices and concurrent edits

- **Approving a device re-issues the list.** Approval already needs the member key unlocked. The web app then signs version n+1 with the same contents, sealed to the new device too. Devices that already hold it see no difference.
- **A new device starts with nothing blocked.** The instance could hand it an old version. The lag warning (§6.3) shows that, and an anchor in a future `DeviceEndorsement` v3 could prevent it (§18, O4).
- **Two tabs editing at once:** the second save fails the `prev_hash` check, and the web app reloads the list and asks again.

---

## 7. Applying a list on the device

The device compares the new list with what it enforces now:

- **Tightenings apply at once.** A normal-urgency `settings_change`.
- **Loosenings become pending**, with `requested_at` (when the device received it), `takes_effect_at` (`requested_at` plus the delay **in force before this list**) and `delay_secs`. The device sends an **urgent** `settings_change` now and a normal one when it applies. The delay is at least 24 hours (`MIN_BLOCK_DELAY_SECS`): the web app signs nothing shorter, and a device holds a list saved with less (0 was allowed before) to 24 hours. A device with no list has no delay, so its first list applies at once.
- **A first list loosens nothing.** A device with no list (one just added, or one that has just started blocking) blocks nothing and has nothing waiting, so nothing in its first list can block less: an allowed site in it allows nothing that was blocked. The device takes it up at once and announces every change in it, allowed sites included, as a tightening is announced: `normal`, with no pending fields (`faro_core::blocklist`, `PendingState::adopt_at`). Up to 0.7.5 an allowed site in a first list was sent as an unblock applied at once, so the feed said "Protection on Phone-X is being loosened", asked for at the moment the device was added. This changes only the words: the first list applied at once before too. It doesn't open a way around the delay. A device that holds a list never takes one up this way, so the instance can't reset it by serving an old or empty list. Removing a device raises an urgent `device_removed` alert that allies can't turn off, and adding it again makes a new device, which needs the member's key to approve, and blocks nothing until it is approved and has the list; it is no faster than adding any new device, and a waiting unblock on the removed device never applies there. Deleting a computer's `blocking.json` (which needs the service stopped and administrator rights) is reported as an `integrity_failure` when the inbox key is still there; deleting the inbox key too is not detected (§18, O6).
- **The member's words change nothing here.** A list can carry the words and art the member chose for their block screen (§9.1). They are kept with the list and never compared: a list that changes only them has the same contents, so it tightens and loosens nothing, sends no `settings_change`, and leaves each waiting unblock, its request time and its wait as they were, exactly as a re-issue with the same contents does (§6.4).
- **Cancelling is re-adding.** If a later list restores something that is waiting (the site is back), the waiting change is cancelled and announced with `cancelled_at`. A list that arrives after the time is too late: the change has already applied.
- **Clock.** On a computer and on Android the delay is measured as time waited, not against the wall clock, so setting the clock either way changes nothing. Each waiting change keeps how long it has waited (`waited_ms`) and applies when that reaches its delay.
  - **Within one boot**, waiting time comes from the system's boot clock, which can't be set and keeps counting during sleep: `mach_continuous_time` on a Mac, `QueryInterruptTime` on Windows, `SystemClock.elapsedRealtime` on Android. A service restart within the same boot loses nothing. The boot is told apart by `kern.bootsessionuuid` on a Mac and `Settings.Global.BOOT_COUNT` on Android. Windows has no documented boot id that doesn't move with the wall clock, so there every service start counts as a restart.
  - **Across a restart** the boot clock starts again, so the time the device was off counts only as far as both the wall clock and the instance's clock agree that it passed: the smaller of the wall-clock gap and the gap between the instance times (`Date` headers) seen before and after, less any of that gap already counted on the boot clock. It is credited when the device first reaches its instance after starting, and nothing is credited before then. So neither the member (through the clock) nor the instance (through its `Date` header) can make an unblock sooner on its own. An instance time is taken as a range, from the `Date` header to the header plus the request's round trip plus a second: the gap runs from the latest the earlier time can have been to the earliest the later one can, so a slow response counts for less.
  - **The cost:** a device that restarts while offline waits longer than the delay, never shorter. The waited times are saved at least every minute, and anything uncertain (an unreadable boot id, a boot clock that went backwards) counts as a restart.
  - **The known limit** (#334): the readings can't tell a boot clock that silently ran slow, or a boot id repeated across a reboot, from a device that was off for longer. If that happens while the member also sets the wall clock, an unblock can apply early by at most what the boot clock lost. Real boot clocks don't run slow or go back unseen, and real boot ids don't repeat (on Windows every service start already counts as a restart), so this is a limit of the model, not a practical way around the delay. It is pinned by a test in `faro_core::loosening::delay_clock`.
  - `takes_effect_at` in the request event is the wall-clock estimate when it was asked for. The event that applies it carries the time it really applied.
  - The iPhone's own choices keep the wall clock (IOS.md §9), where setting the clock back keeps a change waiting and setting it forward is for the clock-skew checks (ARCHITECTURE.md §3.6) to catch. Its copy of the web list waits on the boot clock as a computer does (`faro_platform::apple_boot_clock`, IOS-2); whether the tunnel can read the boot id is not confirmed on a device.
- **Several devices.** Each device runs its own delay from when it received the list, so a Mac and a phone may unblock a few minutes apart. Each announces it under its own name.

This is the iPhone's state machine (`PendingState` and `ChoiceDiff`, about 250 lines of pure Swift). It moves to Rust as **`faro_core::loosening`**, generic over a list of `(key, old, new)` settings with a tighten/loosen rule per key, with property tests for the clock and cancel cases. Computers and Android use it from the start. The iPhone moves onto it in Phase C.

**Setting keys.** A new `block.*` vocabulary, rendered in words by the web app (a new `web/src/lib/feed/block-settings.ts`, alongside `ios-settings.ts`):

| Key | Values |
|---|---|
| `block.site` | `old` is the domain when it was unblocked, `new` when it was blocked |
| `block.allowed` | `new` is the domain when it was allowed, `old` when it no longer is |
| `block.category.<name>` | `blocked` or `allowed` |
| `block.delay_hours` | `24` to `72`, or `0` for a device with no list yet (older devices may also report `1` to `23`) |

---

## 8. Layer 1 on a computer: the DNS filter

### 8.1 The resolver

The service runs a resolver on `127.0.0.1:53` and `[::1]:53`, UDP and TCP, as a new task in `Service::run` started **before activation**, so blocking holds while a device waits for approval. It uses `faro-dnsfilter`:

- **A new payload-level entry point**, `Engine::handle_dns(payload, now_ms, screen_on) -> Reply | Forward | Drop`, next to `handle_packet`. It does the counting and burst detection that `handle_packet` does today. `Session`'s id remapping, question matching and TCP refetch are generalised over a framer, so the iPhone and Android keep raw IP packets and the computer uses plain DNS messages.
- **Allowed names are forwarded** to the resolvers the system had before Faro (§8.2), from a socket of the service's own that never goes back through `127.0.0.1`. Answers are checked with `check_answer`, as on the iPhone, so a CNAME to a blocked name is blocked.
- **The same `DomainCategorizer`** the detector already loads (`/Library/Faro/domains`, its Windows equivalent) is shared by `Arc`, and bundle updates swap both at once.
- **Counts and bursts** go out as the existing `blocked_summary` body and `dns` flags (PROTOCOL.md §3.4).

### 8.2 Pointing the computer at it

| | Mac | Windows |
|---|---|---|
| **How** | Set every network service's DNS servers to `127.0.0.1` and `::1` through `SCPreferences`, the way `networksetup -setdnsservers` does. The DHCP-supplied servers stay readable in the dynamic store and become the upstreams | A Name Resolution Policy Table rule for the namespace `.` pointing at `127.0.0.1`, under `HKLM\…\DNSClient\DnsPolicyConfig` (spike K3). Adapter DNS settings are left alone and are the upstreams. Fallback if NRPT fails K3: set each adapter's DNS with `SetInterfaceDnsSettings` |
| **Kept up** | An `SCDynamicStore` notification on DNS changes, plus the 60 s check: the service re-applies once, and reports if it was changed again within 10 minutes (§11) | `RegNotifyChangeKeyValue` on the NRPT key and `NotifyIpInterfaceChange`, plus the 60 s check |
| **Cache** | Flush (`dscacheutil -flushcache`, `killall -HUP mDNSResponder`) after every list change | `DnsFlushResolverCache` after every list change |
| **Restored** | On Leave Faro, on uninstall, and when the service stops cleanly. The originals are kept in the state directory | The same |

### 8.3 Encrypted DNS around it

The service adds firewall rules that drop TCP and UDP to ports 443 and 853 on the addresses in `faro_dnsfilter::RESOLVER_ADDRS` (Google, Cloudflare, Quad9 and the rest, the list the iPhone routes into its tunnel). Browsers using DNS over HTTPS to those fall back to system DNS, and so to Faro. The drops are counted as the existing `DohDropped` context signal.

- **Mac:** a `pf` anchor loaded under `com.apple/faro` so `pf.conf` isn't edited, with its own enable token (spike K4).
- **Windows:** WFP filters in a Faro sublayer, added from the service in a dynamic session so they vanish if the service stops (no driver: WFP's user-mode API filters by address).

Faro doesn't write browser policies (Chrome's `DnsOverHttpsMode` and the like): on Windows that makes browsers say they are "managed by your organization", which reads as surveillance (§17).

### 8.4 What gets around it

| Bypass | Response |
|---|---|
| DNS over HTTPS to an unknown resolver, or Firefox with a custom one | Not caught by layer 1. Layer 2 covers it in the supported browsers, and its bypass check reports it (§11) |
| Encrypted DNS set for the whole computer (a DNS configuration profile on a Mac, Windows 11's DoH per adapter) | Detected on the 60 s check: `FilterOff { cause: encrypted_dns }` |
| A VPN that pushes its own DNS | The system's resolver is no longer Faro: `FilterOff { cause: other_vpn }`, plus the existing `VpnActive` context. Layer 2 still works. Members who need a work VPN are told at setup |
| Changing the DNS settings by hand, or removing the NRPT rule | Re-applied once, then reported (§11) |
| An entry for a blocked name in `/etc/hosts` or Windows' `hosts` file | The 60 s check reads the hosts file and reports any line for a blocked name (`HostsOverride`, context in the report; urgent on the second within a day, §18 O2) |
| IP-literal links, brand-new domains | Not covered by DNS. Layer 2 sees an IP address, not a name, and doesn't catch it either. Detection still watches the screen |
| Stopping or deleting the service | As today: the service-stopped tamper events and missed check-ins |

---

## 9. Layer 2 on a computer: the block screen

- **Deciding.** The agent already sends the front browser's `scheme://host/` to the service (`AgentMsg::Browser`). The service runs it through the same `Filter`. For a blocked host it sends a new `ServiceMsg::Blocked { host, category }` to that agent, and `Unblocked` when the front tab moves on. Nothing is sent for an allowed host. Decisions stay in the service, so the agent never holds the list.
- **Faster when it matters.** While a browser is in front, the agent reads its address bar every 500 ms instead of every 2 s, and on the accessibility or UI Automation "value changed" events where the browser sends them (spike K5).
- **Drawing.** A borderless window over the browser window's frame (`AXPosition`/`AXSize` of the focused window on a Mac, `DwmGetWindowAttribute` on Windows), one level above it, opaque, in Faro's look (the web app's colours, light or dark with the system; a card with a beam of Faro amber along its top). It reads **"Blocked by Faro"**, **"You chose to block example.com."**, and "If this was habit, going back is all it takes. If something heavier is going on, you don't have to carry it alone." Its two buttons: **Go back**, which sends the browser's own Back shortcut (`⌘[`, `Alt+←`), and **Reach out to my allies…**, because a blocked site can be a sign of something heavier. It asks the same question as the status menu's item (GROUPS.md §8.3) and sends nothing unless the person confirms. It moves and resizes with the window, and goes when the tab's host is no longer blocked. It is an ordinary shareable window, so the hidden-window check (ARCHITECTURE.md §3.7) doesn't report it, and captures see the block screen, not the page.
- **The first custom windows.** Every notice today is a stock alert, so this is new UI code in `faro-platform-macos` (AppKit through objc2) and `faro-platform-windows` (Win32), behind a small `BlockScreen` trait in `faro-platform`.
- **Counted.** `block_screen_summary`: how many times it was shown and how many times **Go back** was used, per 10-minute bucket, counts only. It is the computer's `shield_summary`.

**Its limits.** Only the browsers the agent can read (on a Mac, a Firefox with `accessibility.force_disabled` set can't be). It acts after the address bar changes, so a page that layer 1 didn't stop may show for under a second.

**As built** (`crates/faro-service/src/runtime/screen.rs`, `bypass.rs`; `faro-platform::block_screen`; `faro-platform-macos::block_screen`; `faro-platform-windows::block_screen`):

- With no block list yet, nothing is blocked, so the `adult` default of `Filter` (§7) does not reach a browser of a member who never turned blocking on. The always-blocked encrypted-DNS and Private Relay names are about lookups, not pages the member chose, so layer 2 ignores them.
- The agent reads the address bar every 500 ms (`AgentConfig::browser_poll_interval`; `None` is the K5 switch) with a light probe that never drains tamper signals, and the block screen goes at once, without waiting for `Unblocked`, when the tab, the app or the window changes. The "value changed" events of K5 are not built: they need a real check on each browser first.
- **It doesn't come and go with a busy page** (found in Safari on macOS 27, 2026-12-13). While a heavy page loads or runs, its process answers Accessibility too slowly, on and off, and each read that timed out used to be reported as "no tab": the service answered `Unblocked`, the screen went, and the next read brought it back. On a Mac a read that gets no answer from the page now takes the address field's text, or repeats the last address for up to 3 seconds (`faro_platform_macos::browser`, "A page that is slow to answer"), and the agent keeps the screen where it was when a sample read the tab but not the window's frame. A site that layer 1 stopped shows Safari's own error page, whose address is `safari-resource:`, not the site's: there the address field is the only source.
- The window is a non-activating panel on a Mac and a `WS_EX_NOACTIVATE` popup on Windows, at the floating (Mac) or topmost (Windows) level, which is "one level above" the browser's window while it is shown. `Placement::WholeScreen` (K6's fallback) covers the display instead (`--block-screen-whole-screen` in `dev` builds).
- **Reach out to my allies…** is not counted and tells the service nothing by itself: the agent opens the status menu's reach-out question (`NoticeSink::ask_reach_out`), above the block screen, and only a confirmed reach out is sent, as from the menu. The question takes the focus from the browser, so the block screen goes until the browser is in front again. Pressed twice before the question shows, it asks once; while a reach out is on its way it does nothing. The words and colours are in `faro_platform::block_screen` (`EYEBROW`, `headline`, `BODY`, `Palette`), so both platforms agree; Windows uses the system's colours in a high-contrast theme.
- **Go back** with nothing to go back to (a link another app opened, a new tab, the first page) closes the tab. The Back shortcut does nothing there, and the screen covers the tab strip, so the member would be stuck behind it. The agent decides, not the window: when **Go back** was pressed and the blocked tab is still on the address it had before the press after `AgentConfig::go_back_wait` (1.5 s, so 1.5 to 2 s at the 500 ms read), it asks for `BlockScreen::close_tab`, which sends the browser its Close Tab shortcut: Ctrl+W on Windows, only while that browser is the foreground window, and ⌘W on a Mac. On a Mac both shortcuts go on the key that types the character on the keyboard layout in use (`faro_platform_macos::keyboard`: the key that types `W` or `[` with ⌘ held, or else alone, so AZERTY, Dvorak, "Dvorak – QWERTY ⌘" and the Cyrillic layouts each get their own), and on the US position when the layout has no key for it, as a German or French keyboard has none for `[`; on K8's list of things to try on devices. A tab that went to another page of the blocked site did go back and is left alone, a press is forgotten when the tab or the app changes, and each press gets one try. Two things it can get wrong: a Back so slow that the address has not changed after the wait closes the tab it was leaving, and the last tab of a window takes the window with it, as the shortcut does. Counting: shown once each time it goes from hidden to shown (so switching away and back counts again); went back once per press.
- **The member's words and picture** (§9.1). The service hands the agent the words and the art set of the screen that came with the list it holds, `ServiceMsg::BlockWords { passage, reference, source, art }` (appended after `Unblocked`, so the protocol version stays 1). It is checked by the codec with the same rules as a signed `BlockScreen` (`faro_proto::screen::validate_words`); one that breaks them is refused like any invalid message from the service, and the agent drops the connection and connects again. The agent keeps the latest for the connection and draws it on every block screen until told otherwise; before the first, and after a lost connection, there is none, so the service sends it afresh on each connection: with the agent's first front-tab report or the next deadline tick, always before the `Blocked` that raises the screen, and again whenever the words change (`source::ipc`'s `sync_block`). An agent whose member chose nothing is sent nothing. An empty passage is no words, and `art` `none` or a set the agent doesn't know is no picture. The day's picture (`faro_art::work_for_day`) is chosen when the screen is shown, so a screen left up past midnight UTC takes the next day's. The words go to the block screen only: never to the status menu, a notice, the log (`Words`' `Debug` prints only the passage's length) or a report. An agent from before 0.8.0 can't read `BlockWords`: it would take it for a broken connection and connect again, over and over. The service therefore sends it only to an agent whose `Hello` says 0.8 or later (`knows_block_words`); an older one, which can only be there while an update is going on, draws the plain screen.
- **Drawing them** (`faro_platform::block_screen`: `WORDS_LABEL`, `attribution`, `show_art`, `passage_size` and the metrics, the same on a Mac and on Windows, in points or in pixels at 96 DPI). Under the body and 24 above it, "Words you chose for this moment" (13, interface face, muted), 8 below it the passage in the serif face (New York through the serif system design on a Mac, the system font if there is none; Georgia on Windows, Segoe UI if it is missing), and 8 below that the reference and source joined by " · " (13, muted), left out when both are empty; then the buttons, 28 below, as before. All of it is plain text: string values on a Mac, `DrawTextW` with `DT_NOPREFIX` on Windows, so an `&` is shown. The card grows to hold them. The passage is set at 20 and steps down through 18, 17, 16, 15 and 14 to 13 until the card fits the window less its 24 margins; at 13 a passage that still doesn't fit runs off the bottom of a very short window, as the card already did. The picture is 240 by 320 on a #181818 plate with 16 around it and its caption (12, #a3a3a3) 10 under it, the plate 272 wide and at most 410 high with three lines of caption; it stands 32 to the right of the card, the two centred together, only when the window is at least 872 wide (24 + 520 + 32 + 272 + 24) and 458 high (24 + 410 + 24). Otherwise it is left out and the card is laid out as without it. On a Mac the picture is an `NSImageView` of the JPEG decoded by `NSImage`, whose accessibility description is the picture's `alt`. On Windows it is decoded in Rust (`faro_platform_windows::picture`, not WIC, whose codecs are found by COM registration in the member's own hive first) and drawn with `StretchDIBits`, under an owner-drawn `STATIC` whose text is the `alt`, for screen readers; in a high-contrast theme the words take the system's colours and the picture is left out. The words on Windows are painted, as the headline is, so a screen reader doesn't read them yet.
- The bypass check (`runtime::bypass`) raises nothing until layer 1 says it is running (`LayerTwo::set_layer1_running`), nor in the 2 minutes after that or a list change, and not for the same host within an hour. The core also folds repeated `filter_bypassed` signals within a minute into one.

### 9.1 Words and art the member chose

A member can choose a passage to read at the moment a site is blocked, and a picture beside it: a verse of Scripture, or words of their own, chosen in a clear-headed hour for the one that isn't. It is opt-in twice: the instance offers it (off by default, an admin setting), and then each member turns it on for themselves on the Blocking page.

**Three rules it keeps.**

1. **It is the member's voice, never Faro's.** The words are shown only on the member's own block screen, under "Words you chose for this moment". Nothing chooses them for the member, and they never appear beside a flag, an alert, a report or a tamper notice, or anywhere an ally reads.
2. **It tells nobody.** The instance can't read it (it travels inside the sealed list), allies aren't told it exists, and changing it is not a tightening or a loosening: no delay, no event, no alert.
3. **Everything is bundled.** The translations and the pictures ship with Faro (`assets/scripture`, `assets/art`). Nothing is fetched from anywhere else, so no third party learns that a member reads Scripture, or when a site was blocked.

**What it is.** A `BlockScreen` (PROTOCOL.md §12.6), signed by the member key and sealed beside the list: the passage in full, a reference and a source to show under it (`1 Corinthians 10:13`, `BSB`), and the name of an art set. The web app fills in the words from the translation the member picked, so devices carry no Bible text, and a member can type any words they like instead. A device shows it only if it verifies under the member key it pinned and was made for the list it holds; otherwise it shows the plain block screen. An older device ignores it.

**Art.** Three choices: none, the engravings, or the engravings without depictions of Christ. The pictures are the twenty-four public-domain engravings in `assets/art/engravings`; the smaller set is the twelve whose manifest entry says `depicts_christ: false`, which is read strictly (`assets/art/README.md`). A device shows one picture a day, the same on all of a member's devices: the day number (days since 1 January 1970, UTC) modulo the number of pictures in the set, in manifest order. Under it, a caption in the manner of a museum label: title, artist, date.

**Drawing.** The passage is set in the system's serif face, so it reads as another voice than Faro's own words, with the reference and source under it in the interface face. The picture stands beside the card on a wide window and is left out on a narrow one; the words never are. The pictures are amber on graphite and are shown on a graphite plate in a light theme too. On Android the overlay shows the same. On an iPhone the shield takes only a title, a subtitle and buttons, so it shows the words and no picture.

**Shared computers.** Everyone who uses the computer sees its block screen, so the Blocking page says so before the member turns this on.

**In the code.** `faro_proto::screen` (the type and its limits), `faro_crypto::{seal_block_list_with_screen, open_block_list_with_screen}`, `ServiceMsg::BlockWords` (the service to the agent), `faro_platform::block_screen` (what both desktops draw), `faro-art` (the pictures and which one a day shows).

**As built on the devices** (`faro_core::blocklist`, `runtime::blocking`, `faro-android`, `faro-mobile`):

- **Kept with its list.** `BlockState::accept_sealed` opens a list with `open_block_list_with_screen` and keeps the signed screen beside it, in the same saved state and the same atomic write (`blocking.json` on a computer and Android, the shared database on an iPhone), as an optional `screen` member. The state stays format 1: an older build ignores the member (and drops it when it next saves), and a newer one reads an older file without it. Taking a newer list replaces the screen with that list's, or with none; a refused list changes nothing. At load the screen is checked again (valid, signed by the pinned member key, made for the stored list) and dropped if it fails, and one that doesn't parse is dropped without making the state unreadable. `BlockState::screen` is `None` for a screen with nothing to show (no words and no art set the build knows). The very same list served again gives its screen to a state that has none (one saved by an older build). A device that took the list on a build from before 0.8.0 holds the latest version, so nothing would fetch it again; each therefore asks for the list in force once more after it starts. On a computer and Android that is once per start of the service, when the first heartbeat answer names the very version it holds (`runtime::blocking`, `wants_fetch`), whether or not it holds a screen, so the instance learns nothing from it; on an iPhone it is the app's launch, which always fetches (`sync_web_list` with `force`). So an updated device shows the member's words and picture within its first check-in, without a new save.
- **Tells nobody.** Nothing reports, logs or counts the words: no event, nothing in the status, the heartbeat or a problem report. `BlockWords` and the Android and iPhone records print no passage in `Debug`.
- **The service.** The block list task publishes the words for the list in force after each save (`Service::block_words`, `ServiceHandle::block_words`: a `watch` of `Option<BlockWords>`), as it publishes the filter. Layer 2 hands them to the agent side (`BlockScreenHost::words`, `words_feed`). `source::ipc`'s `sync_block` sends them to each agent as `ServiceMsg::BlockWords` when they differ from what that agent was last sent (§9, "As built").
- **Android.** `FaroAndroid::block_screen_words(now_ms)` gives the overlay the words, the attribution line and the day's picture (`faro_art::work_for_day`) with its caption and alt text; the twenty-four pictures are compiled into `libfaro_android.so` (§10).
- **iPhone.** `FaroCore::shield_words` gives the line a shield shows, which the app and the tunnel leave in the app group; the shield adds it under its own subtitle ([IOS.md §6.4](IOS.md#64-shields)). A shield only covers what the member picked in Apple's picker, so on an iPhone the words appear there and not for a site on the web list, which the tunnel's DNS filter stops before any page Faro could draw on.

---

## 10. On Android

Android gets both layers, as the iPhone's tunnel and the computer's block screen:

- **Layer 1: a DNS-only VPN.** A `VpnService` with the iPhone tunnel's addresses (`faro_dnsfilter::tunnel`: interface `198.18.0.1`, DNS `198.18.0.53` and `2001:2::53`) and routes for only those and `RESOLVER_ADDRS`, so no other traffic enters it. Packets go through `faro-dnsfilter`'s `Session` exactly as on the iPhone, through a new UniFFI wrapper in `faro-android` (the iPhone's wrapper lives in `faro-mobile`, which is iOS-only). Upstream sockets are `protect()`ed and bound to the network each resolver came from, Wi-Fi's before mobile data's, since mobile data stays up beside Wi-Fi on most phones and a carrier's resolver often answers only on its own network. Setup asks the member to turn on **Always-on VPN**.
- **Always-on, yes; "Block connections without VPN", no.** With lockdown on, Android drops every connection that isn't routed into the VPN, and only DNS is. So the phone can't reach anything but Faro's own sockets, which Android exempts. Carrying all traffic would take a full packet forwarder (a TCP and UDP stack in the app), which Faro doesn't have. So the service reads `VpnService.isLockdownEnabled` (Android 10 and later) when it starts, whenever Android starts it again and every minute, and when lockdown is on it posts a notification that opens the VPN settings, the status screen's web filter says "Blocking everything", and setup has a step that asks for it to be turned off. Turning it off weakens nothing: Always-on VPN keeps the filter running, and its being turned off is reported (below).
- **What the status screen tells apart.** The web filter row is not "the VPN was allowed" but what is true now: not allowed, lockdown, not connected, Private DNS naming a provider, no block list on the phone yet, a list the running filter hasn't taken up (the core's list version against the filter's, `DnsFilterStatus::list_version`), a list it refused, or on. A Block screen row says whether layer 2 is on: it needs only Accessibility and a list, never the VPN.
- **Layer 2: a block screen.** The accessibility service already reads the address bar of the browsers in `BrowserAddressBars.kt`. It starts reading on `TYPE_WINDOW_CONTENT_CHANGED` for those packages (debounced), not only when the core asks. On a blocked host it shows a `TYPE_ACCESSIBILITY_OVERLAY` window with the same words, and **Go back** is `performGlobalAction(GLOBAL_ACTION_BACK)`. With the member's words (§9.1) it adds them under the hint, with the day's picture above them on a graphite plate. A phone's window is narrow, so the picture goes above, never beside, and takes only the room the words leave (at most 240 dp high, at least 96 dp, or none, as in landscape or when a long passage needs the room). The words scroll between the header and the buttons, which stay at the foot of the screen. The pictures add about 2.8 MB to the core's library for each ABI, so about 5.5 MB to an APK with both.
- **Distribution is unchanged:** a project-signed APK. Play's VpnService and accessibility policies matter only if Play is ever pursued (ANDROID.md §11); §2 of ANDROID.md gains a VpnService row.

**Tamper signals added to ANDROID.md §8:**

| Signal | Detected by | Reported as | Urgency | Ally sees |
|---|---|---|---|---|
| The VPN switched off, or another VPN took over | `onRevoke()`; the accessibility service checks the active network every minute | `FilterOff { cause: vpn_disconnected \| other_vpn }` | urgent | "Faro's web filter is off on Phone-X" |
| Always-on VPN turned off | The app and the accessibility service, every minute | `FilterOff { cause: on_demand_off }` | urgent | "Faro's web filter is off on Phone-X" |
| Private DNS set to a provider hostname | `LinkProperties.getPrivateDnsServerName()` (spike K7) | `FilterOff { cause: encrypted_dns }` | urgent | "Faro's web filter is off on Phone-X" |
| The accessibility service off | As today | `PermissionRevoked { permission: "accessibility_service" }` | urgent | As today. The block screen goes with it |

---

## 10a. On Linux

*Being built (2026-12-31), and nothing is blocked on Linux yet. Built so far: the encrypted-DNS firewall (`nft.rs`), tried on real kernels, and DNS through systemd-resolved and through a plain `/etc/resolv.conf` (`dns/`), both tried with the real resolver on a network in a sandbox ([LINUX.md §19](LINUX.md#19-phases-and-tasks)). The service starts neither yet. The rest is the design of 2026-12-09, with what was decided on 2026-12-31 marked so. Numbered 10a so that the sections after it keep the numbers other documents cite. The rest of the Linux client (processes, capture, the GNOME Shell extension, AT-SPI, the spikes L1 to L23 and the tasks) is [LINUX.md](LINUX.md); its P14, signed off on 2026-12-12, is this section.*

Linux gets both layers, like a Mac and a Windows PC. The list, its delivery, the unblock delay, the resolver (§8.1), the keeper's rules (re-apply once, report the second change within 10 minutes, restore on stop, Leave and uninstall) and the bypass check are the shared code, unchanged. What differs is how the computer is pointed at the resolver, the firewall, and how the block screen is drawn. Linux's boot clock for the delay is `CLOCK_BOOTTIME` with the kernel's `boot_id` (LINUX.md §8.5).

### Layer 1: pointing the computer at the resolver

The resolver listens on `127.0.0.1:53` and `[::1]:53`, as on the other computers. systemd-resolved's own stub listens on `127.0.0.53` and `127.0.0.54`, which doesn't conflict (K9). A program already holding port 53 on every address is `FilterOff { cause: resolver_down }`.

Three programs can own a Linux computer's DNS, often two at once. **Decided 2026-12-31: which way is used depends on who answers lookups,** not on NetworkManager being tried first, as this section said before. Where NetworkManager hands DNS to systemd-resolved, its global DNS has no effect (seen on 1.46.0). `dns/plan.rs` has the rule:

1. **systemd-resolved** runs, and `/etc/resolv.conf` leads to one of its two files or the `hosts:` line names `resolve`: resolved's drop-in.
2. **NetworkManager** writes `resolv.conf` itself (its DNS manager's mode is `default`): its global DNS.
3. Otherwise **`/etc/resolv.conf`** itself, also where it lists the servers resolved would ask.

Programs that read `resolv.conf` and glibc through `resolve` can be served by different ones, so more than one may be needed. All three are built.

| | NetworkManager, where it writes `resolv.conf` itself (most Arch desktops). **Built** | systemd-resolved, with NetworkManager (Ubuntu and Fedora desktops) or without (systemd-networkd). **Built** | A plain `/etc/resolv.conf` (neither). **Built** |
|---|---|---|---|
| **How** | NetworkManager's **global DNS**: a drop-in `/etc/NetworkManager/conf.d/zz-faro.conf` with `[global-dns-domain-*]` `servers=127.0.0.1,::1`, then NetworkManager's `Reload` over D-Bus. It then writes only these servers to `resolv.conf`, whatever its connections say. Their search lists and options are left out with their servers, so those go into the drop-in's `[global-dns]`. The name was `90-faro.conf` in this design, but the last file counts and a member's may be called `dns-servers.conf`. If NetworkManager doesn't write Faro's addresses after that, Faro writes the file as in the last column | A drop-in `/etc/systemd/resolved.conf.d/zz-faro.conf` that makes Faro's addresses the only global servers, for every name (`~.`), with DNS over TLS and DNSSEC off; then resolved's unit is reloaded, or restarted where it can't be (before systemd 257), over systemd's D-Bus. That is enough: a link that is only a default route is no longer asked. A link that has `~.` itself is asked as well, so that is taken away from it (below) | `/etc/resolv.conf` replaced in one step by one with `nameserver 127.0.0.1` and, where the resolver could listen there, `nameserver ::1` after it (first, it would stop every lookup on a computer without IPv6). The original's `search` and `options` stay in it. The original is kept whole in `/var/lib/faro/dns-original/`, a link as a link, in plain files that a shell script can put back |
| **Upstreams** | Each active connection's servers as they are now, from NetworkManager's D-Bus (`IP4Config`, `IP6Config`), in its own order: by DNS priority, a VPN first, then the primary connection. A negative priority leaves the later ones out. (Its DNS manager's own list stands still while a global DNS is set.) First of all what a VPN's script, or anybody else than NetworkManager, had written in the file. The last known while NetworkManager can't be asked | The links' servers, read from resolved each time, since Faro's change leaves them there: first of a link with `~.`, then of those that are a default route; then the member's own global servers, noted before the change. resolved's built-in public ones (`FallbackDNS`) only if there is no other and the computer has a network. At most 8 | The original file's `nameserver` lines; if it was a link (Debian's `resolvconf`), those of the file behind it as it is now, which its program goes on writing |
| **Kept up** | NetworkManager's `PropertiesChanged`, its coming and going on the bus, inotify on its `conf.d` and on `/etc/resolv.conf`, plus the 60 s check. What counts is what `/etc/resolv.conf` names, not what NetworkManager says | resolved's `PropertiesChanged`, its coming and going on the bus, inotify on its drop-in folders and on the two files it writes at each change (it doesn't announce a link's domains), plus the 60 s check | inotify on the folders of `/etc/resolv.conf`, of what it led to, and of the other files below, plus the 60 s check. A network program's own rewrite is taken in (below) |
| **Cache** | resolved's `FlushCaches` when it runs; nscd's hosts cache when it runs | resolved's `FlushCaches`. (It keeps no answers of a server on this computer) | nscd's hosts cache when it runs |
| **Restored** | The drop-in removed (and its folder, if Faro made it) and NetworkManager reloaded, which then writes the networks' own servers. Where somebody else had written the file, that is put back after it. Without NetworkManager as in the last column | The links' `~.` given back where nobody has changed them since, the drop-in removed (and its folder, if Faro made it), resolved restarted (told to read its files again, systemd 259 keeps `~.`). While the computer shuts down the removal is all. Works without a bus, too | The original put back, byte for byte, with its owner and rights. If it is lost: a link to the program that owns DNS, or a file with the network's last known servers; never Faro's version. The same if it was a link and the file it led to isn't there at that moment: the link is then gone for good. That is meant for a program that was removed, but also happens when Faro is stopped after a crash and a restart, before that program has written its file under `/run` again |

**What systemd-resolved is told, and why** (built 2026-12-31; it departs in places from the design of 2026-12-09):

- **No `SetLinkDefaultRoute`,** which that design had. It isn't needed, and resolved refuses it for a link of systemd-networkd's.
- **The drop-in's name sorts last.** Lists in several files add up, and the files are read in the order of their names. A member's own is often called `dns_servers.conf`; after a file called `90-…` its servers would have been added to Faro's.
- **DNSSEC is off while Faro blocks,** also if the member had it on. Faro's "there is no such name" has no signature, so with `DNSSEC=yes` resolved calls it a failure (tried), and so does it for every name if the network's server hides the signatures. Faro doesn't check signatures.
- **DNS over TLS is off, too,** between resolved and Faro, on the same computer. Faro asks the network's servers in the clear, also where resolved asked them over TLS before.
- **A link's own domains stay with it.** Names under them (`corp.example` of a work VPN, `home.example` of a router) go to that link's server, past Faro. That is what they are for, and it isn't reported. A member could name a whole ending there (`~com`), which would get around layer 1; layer 2 and its bypass check are left for that.
- **A restart only when it is needed:** when the drop-in changed, or resolved doesn't do what the drop-in says (or may not have read it, below) and wasn't told by this service since it was started and its files last changed. Only another run of resolved, or one that systemd saw read its files again, counts as told: systemd can refuse a restart. If it fails, it is tried again after 20 s, then after twice as long each time, at most half an hour; until it works the filter counts as off. systemd refuses a sixth start within ten seconds and leaves resolved dead; then the count is reset and it is started once more. With NetworkManager, a link's settings made by hand with `resolvectl` are gone after any restart of resolved, Faro's included: NetworkManager gives it its own again.
- **If a file read after Faro's overrides it,** pointing succeeds all the same and `dns_changed` follows. Failing would have meant two restarts of resolved at every try, without a word to anybody.
- **While resolved is stopped,** `resolv.conf` leads to it and nobody else answers at its address, no name is found at all, so nothing goes past Faro and nothing is reported. Faro doesn't start it, nor by asking whether it runs: from systemd 258 on, a connection to its socket would, so systemd's own note under `/run/systemd/units` is read instead.
- **Another program at resolved's address** (`127.0.0.53`) gets the lookups of everybody who reads `resolv.conf`, without a change to any file. It can listen there while resolved is stopped, or was told not to (`DNSStubListener=no`), or came back too late. So the owner of that socket is looked up in the kernel's tables: if it isn't the user that resolved runs as (known from the bus, and from the owner of `/run/systemd/resolve`), that is a change. Should neither say that user while resolved runs, Faro doesn't judge the socket. Faro then replaces `/etc/resolv.conf` as on a computer without resolved, until it stops. Nobody announces a program that begins to listen, so up to a minute of lookups may go past Faro first.
- **While resolved runs and isn't on the bus** it can't be asked. That is so for a moment at each start, at the start of the computer until the bus is there, and, seen with 249, 255 and 259, from a restart of `dbus.service` until resolved is restarted itself. It isn't a change by itself, but nothing is taken for granted then, neither that resolved read Faro's drop-in nor that it still does what it did last:
  - **Whether this run of resolved has read the settings that are there** isn't told by the files and their times: a file that it read can be gone with its folder, or be a link whose target changed. It must be known of this very run (the number that systemd gives each, and the time since when systemd has it as it is, which changes when it is told to read its files again) and of these very settings (a fingerprint of the files, links and folders). It is known if Faro had it read them, or if it said over the bus, while they were there, that it asks Faro. Both are written down in `/var/lib/faro/dns-original/`. And if this run wrote its list of servers (`/run/systemd/resolve/resolv.conf`), Faro must stand first in it. In doubt the answer is no: that counts as a change, and resolved is restarted.
  - **What that costs:** where there is no bus, any restart of resolved by somebody else is followed by one of Faro's, and by the shared rule the second within 10 minutes is `dns_changed`, although nothing went past Faro. Where there is a bus, a resolved that has just started is waited for (at most 5 seconds) and asked, so none of this happens; if it is restarted while Faro looks, Faro looks again. At the start of the computer it costs one more restart if resolved is there well before the bus.
  - **Delegates** (systemd 258 and later) count without the bus as well, unless this resolved said earlier that it doesn't know them and its program is still the same.
  - **What it asks besides** is read from the files of systemd-networkd (`/run/systemd/netif/links`) and resolved's own (`/run/systemd/resolve/netif`, where it keeps what NetworkManager, `resolvectl` and VPN programs told it). So a VPN that takes every name is seen, and seen to end; so are other networks that do. systemd calls these files private. What is read of them is the same in 249, 255 and 259; should that change, a network or VPN that takes every name is noticed only once resolved is on the bus again.
  - **It is put right without the bus:** the drop-in is written and resolved restarted, by `systemctl`, which reaches systemd at a socket of its own. That brings resolved back to the bus if there is one. The first pointing and the end work in the same way. If systemd refuses the restart, the filter goes on counting as off, over the bus or without it. Refused at the end, putting back fails with an error in the log, and resolved goes on asking Faro, which doesn't answer any more: no name is found until resolved is restarted or Faro starts again. Only a link's `~.` can't be taken away without a bus, and stays reported.
  - **Not seen:** without a bus, a file that is made and removed again together with its folder within the moment of Faro's own restart of resolved.
  - A VPN of NetworkManager's without a device of its own (IPsec) can't be told from another network while there is no bus, and counts as `dns_changed`.

  The whole table is in the docs of `crates/faro-platform-linux/src/dns/mod.rs`, and a test walks it.
- **`nameserver 8.8.8.8` written to `/etc/resolv.conf` by hand** goes through the link into resolved's own file, which resolved doesn't read. That is a change too, or was there before Faro, and is met in the same way.
- **A network whose own settings have `~.`** (a NetworkManager connection, a `.network` file) gives it to resolved again each time it connects. Faro takes it away each time, but by the shared rule the second time within 10 minutes is `dns_changed`, although nobody changed anything. NetworkManager also gives it again after a restart of resolved, Faro's own at the start included, which can be the first of the two. Not decided yet: whether such a network should be told apart.
- If `resolv.conf` becomes a link to resolved's while Faro's plain file is there, as when it is installed, that link is the new original.

**Where NetworkManager writes `resolv.conf`** (`dns/nm.rs` has the table of states, and a test walks it):

- This is so when its DNS manager's mode is `default` and it writes the file itself (`rc-manager` `symlink` or `file`). With `dns=none`, `dns=dnsmasq`, or the file left to `resolvconf` or nobody, `/etc/resolv.conf` is treated as a plain file.
- **Nothing that NetworkManager does by itself is a change:** a start, a stop, another network, or taking the file over when it starts after Faro, as at each start of the computer. The drop-in gone or edited, `resolv.conf` edited, or a later file of settings is somebody's work: put right once, then `dns_changed`.
- **A member's own file that is read after Faro's** (`zzz.conf` with servers for every name) is left alone. NetworkManager then writes those servers, Faro writes its own file over that, and asks them. This design had `dns_changed` for as long as such a file is there; but the filter is on, so that would be a false alert. Each time NetworkManager writes the file again it counts as a change, so the second within 10 minutes is reported. Global servers for a single domain have no effect here, and nothing is said.
- **When the way changes while the service runs** (systemd-resolved installed or removed beside it), the drop-in of the old way is removed and that of the new one written, within seconds. It can count as the first change of the two.
- **Not covered:** a NetworkManager that is on the bus and doesn't answer. What is in place stays, and the service can't look or point until it does.

**A network program's rewrite is nobody's edit** (decided 2026-12-31). dhcpcd, netctl, openresolv, Debian's `resolvconf` and `dhclient` write `resolv.conf` at every new lease, and by the shared rule the second within 10 minutes would be a false alert. So when the file is pointed at Faro and one of them writes it (known by its words in the file's comments, or, as Debian's and Ubuntu's `dhclient` leaves none, by its last lease in `/var/lib/dhcp` naming the same servers), what it wrote becomes the new original and the new upstreams, and Faro's version goes back in within about a second, without a signal. Until then lookups go past Faro. More than 10 in 10 minutes count as a change. Only the running service does this; whatever only looks changes nothing.

**Any other rewrite is a change,** and doesn't become the original. The servers it names are asked all the same, but behind the ones known until then: on another network the old ones may be out of reach, and no name at all would be found. They come second because such a server may not work at all (one for IPv6 on a computer without it, or one that leads back to Faro). An address of the computer itself is left out: a VPN client's forwarder there may ask whoever `resolv.conf` names, so Faro, and lookups would go round in a circle.

**Which server is asked** (`faro_dnsfilter::failover`, on Linux alone; also for the servers of systemd-resolved's networks). The list has an order, and the resolver keeps to it:

- **One after another, and all that were asked are listened to.** A lookup goes to the first server. The next one gets it too as soon as the one before answered with an error, can't be sent anything, or gave no answer for half a second. Each has 4 seconds for its answer, and the first proper answer is the one. So what any server of the list knows is found, whatever the others do, and for each server before it half a second later at most.
- **A server in doubt isn't waited for.** One that left a lookup unanswered for all of its 4 seconds, and has answered nothing since, is still asked, but the next one at the same time, until it answers again. A single name whose own servers are down is enough for that, if nothing else is looked up meanwhile. So after such a name a stranger's server can be asked for the names until the known one's next answer, and if it is faster those are its answers.
- **A stranger's server** otherwise gets only a name that every server before it failed or left alone for half a second. That includes names that are only slow there.
- **An error is the answer only when every server failed the name or had its 4 seconds.** A name that no server answers properly therefore takes 4 seconds to fail wherever one of them is silent, and half a second more for each server after the first. It takes longer if a server that wasn't asked for the name for a while (below, "A circle ends") is let in again just then, since that one has its 4 seconds too: 8.5 seconds at most in the tests, and never more than 4 seconds for each server of the list. It takes 10 seconds where a server cuts its answer and can't be reached over TCP, which is where the whole one is to be had. Giving up sooner would turn away names that a slow server has.
- **"No such name" is an answer.** A later server's is held back for an earlier one that has the lookup too: for half a second, and for all its 4 seconds if that one isn't in doubt and the name wasn't looked up twice at once. So a name that only an unsigned VPN's server knows isn't found while the network's server answers. The other way round, a name that only the network's server knows can be "no such name" if that server is in doubt, or the name is looked up by two programs at once, and it takes longer than half a second. Where the first server is dead, every "no such name" takes half a second, and up to 4 seconds until it is known to be dead.
- **The same lookup at the same time is sent once.** However many programs ask for a name within a quarter of a second, one question goes out and all share what comes of it. Who asks later has a question of their own, since the first one may have been lost, and shares it in turn with those that come within a quarter of a second after it. Whoever asks after an answer gets that one at once, even if a later question is still on its way: while a server still has the question that was answered, for 4 seconds at most (10 over TCP), and for 4 seconds after the answer if the name was asked for again before it.
- **A circle ends.** A server that leads back to Faro asks the very question that it was asked. The name that it asks for goes round until another server has answered it. If nobody does, the server hears an error and may ask again; one that gave nothing for such a name three times in a row isn't asked for it any more, for 20 seconds after the last server was found out in this way. Or until it shows that it is back: it had been silent, and answers any name of its own. Where such a server stands first, one name in a minute takes half a second longer, and so does one after a name that nobody answers; every "no such name" takes up to half a second. Where it is all there is, no name is found, and each takes 4 seconds to fail. This can only be the original itself or one that a network program wrote, such as a DNS program on an address of this computer that takes its servers from `resolv.conf`.

**Not found although a server knows it:**

- a name that two servers disagree on, as said above;
- the oldest of more than 512 lookups that wait at the same time. A name that goes in a circle counts again each time it comes round, so a few dozen names that nobody answers can be enough there;
- a name that the server which knows it left alone three times in a row, each time for its 4 seconds, while the name was looked up again meanwhile: for up to 20 seconds more after that, unless the server was silent to everything and answers another name first. The same after three errors in a row that took longer than half a second each;
- a lookup whose question was lost on the way, or for which the one server that knows the name came back only after it was asked. The question isn't sent there a second time, and every lookup that shares it fails with it, even if an earlier question for the name is answered in the meantime. If the program asks again, it gets that answer if there is one. If there is none, the name is asked for afresh, provided that a quarter of a second has passed since it last was; but a fifth try while four are under way (those of a circle included) shares the fourth's question.

**Not ended is a circle** that takes longer than 4 seconds to come back to Faro, or that goes on asking by itself for longer than 20 seconds after an error.

**Measured,** in the tests of the order (`failover_sweep.rs`), not with real programs: every list of two and of three servers of eighteen kinds (well, slow by 0.1 to 3 seconds, refusing, failing, silent, out of reach, cutting their answers with and without TCP behind it, and six that lead back, one of which asks again each second and gives up after three), after twenty-five histories (up to ten minutes of quiet, up to two names that nobody answered) and with sixteen loads (one name, a page, missing names, up to 300 lookups of one name at once, one name asked for again 0.3 to 3.4 seconds after what was sent to the servers that know it was lost, or just after the answer to an earlier lookup while a later one is lost, and a name that nobody answers, forty times, each second or each 4.1 seconds), 5,701,300 runs in all. In each, every name that a server had was found within the time above, and so was each that had been lost, when it was asked for again. (In 4,479 runs, all with a server that leads back, more than 512 lookups waited at some time. What a server had was found there too, but where none had it some lookups got no answer at all.) Every circle was over within 54 seconds of the last lookup, and within 92 where a server cuts its answers and is dead over TCP, with at most 53 questions for one name (161 for the one that was asked for forty times, over almost three minutes); and a server behind one that is well was asked for nothing but what is said above. 1,902 of the errors took longer than usual, since a server was let in again meanwhile. Of a million random cases of one name asked two to four times, with a loss of up to 0.3 seconds, a lookup failed only if its own question or the one it shared was lost; before the eighth repair it also failed in 11,617 of them although the answer was there. Of a sample of 9,589 such runs the rule as it was before the seventh repair lost names in 325 and had circles that went on for five minutes or more: it hadn't been tried with lost questions, with cut answers that never come, nor with a server that asks again by itself. Every pair of twelve kinds of circle beside a server that works (1,728 mixes) was over within some 14 seconds of the last name that nobody answers, and of 5,000 lists of two to four servers none lost a name. 20,000 lists of up to five servers of any kind, with lookups at random and servers that hear nothing for two seconds now and then, were all quiet within 111 seconds.

At a new network, with an unsigned rewrite and an old server that is silent, the first name took 4.1 seconds (with a `search` line, which makes glibc look for a name that isn't there as well), and each after that less than one. Until the old server has let 4 seconds pass, each question takes half a second longer.

On a Mac, Windows, Android and the iPhone the session stays with the next server when one is silent for 4 seconds, and an error is an answer, as before: there all servers are the network's own. New on a Mac, Windows and Android is only that a lookup which can't be sent goes on to the next server at once. The iPhone app doesn't report one, so it waits the 4 seconds, as before.

Asking the servers of an unsigned rewrite is for a VPN client that leaves no known word, and for a `dhclient` whose own configuration changes what it writes. What is put back when Faro stops is still the last original that was known, so on a computer that has changed networks through such a program it may name the old network's servers until that program writes again.

**What counts as Faro's version:** the `nameserver` lines exactly as Faro writes them. glibc also takes `nameserver 3232255235` for 192.168.77.3, so a line in any other form is a change, whatever it says.

As on a Mac (§8.2, spike K2's simple option), a crash leaves the computer pointed at the resolver, so there is no DNS until systemd starts the service again, 10 s later.

**What else is watched:** the `hosts:` line of `/etc/nsswitch.conf` (glibc asks its modules in that order, and `resolve` talks to systemd-resolved directly, without `resolv.conf`); a module Faro doesn't know there, or neither `dns` nor `resolve`, is `FilterOff { cause: dns_changed }`. The computer is pointed at Faro all the same. And `/etc/hosts`, through inotify as well as the 60 s check (`HostsOverride`).

### Layer 1: the encrypted-DNS firewall, on nftables

A table of Faro's own, `inet faro`, with sets of the addresses in `faro_dnsfilter::RESOLVER_ADDRS`, and on the `output` and `forward` hooks a rule that counts and drops TCP and UDP to ports 443 and 853 on them (`forward` covers containers and virtual machines on the computer). It is added from the service over netlink, in one transaction, with no `nft` program and no library (`crates/faro-platform-linux/src/nft.rs`):

- **Its own table,** so ufw and firewalld, which flush and rebuild only their own tables, leave it alone. In nftables a drop in any table's chain is final, so another table's accept doesn't undo it.
- **Owned by the service's netlink socket** (nftables' table owner flag, Linux 5.12 and later; seen on Ubuntu 22.04's 5.15 and 24.04's 6.8, K10). The kernel removes the table when the service's process ends, like the dynamic WFP session on Windows. So a crash removes the firewall while DNS stays pointed at the resolver, and the service adds it again when it starts. While the service runs nobody else can change or delete the table, root included: `nft flush ruleset` says that it is done and leaves it, and `nft delete table inet faro` is refused.
- **Without the owner flag** (an older kernel) it is the same table, which anyone with root can change and which outlives a crash. It is removed at start, at stop and by `faro-service restore-dns`.
- **Removed or changed by someone,** which only a table without the owner flag can be (`nft flush ruleset`, a firewall that flushes everything on reload, a rule put before Faro's): `DohFirewall::dropped` returns `None`, and the keeper adds it again at the next check, as on a Mac.
- **No nftables in the kernel** (also on Arch between a kernel update and the restart, when the running kernel's modules are gone): installing it fails and is logged, DNS is filtered all the same, and removing it succeeds.
- The counter gives `DohDropped` (context), as on the other computers. It counts packets, so one connection that is tried again counts more than once. Another program may set it back to 0 (`nft reset counters`), which is no signal.

### What gets around layer 1 on Linux

| Bypass | Response |
|---|---|
| DNS over HTTPS to an unknown resolver, or a browser with a custom one | As §8.4: layer 2 and its bypass check |
| systemd-resolved told to use other servers, with or without `DNSOverTLS` (a drop-in of the member's, or a link's settings) | The servers asked for any name are no longer only Faro's: re-applied once (a link's `~.` is taken away), then `FilterOff { cause: dns_changed }`. If they have DNS over TLS on: re-applied once as well, and `encrypted_dns` when it is there again within 11 minutes, or still there because it can't be put right |
| Another DNS program at systemd-resolved's address, or a server written into its file (both above) | `/etc/resolv.conf` itself is replaced: re-applied once, then `FilterOff { cause: dns_changed }` |
| A VPN that sets its DNS through `resolvconf` or openresolv (`wg-quick`, OpenVPN's scripts, Tailscale where it finds one of them) | **Decided 2026-12-31:** no signal, since nothing is got around. Its servers become the upstreams, as at a new lease: the filter stays on, and names that only the VPN knows still resolve. (This table said `other_vpn` before.) |
| Tailscale writing `/etc/resolv.conf` itself | `FilterOff { cause: other_vpn }`, plus `VpnActive` context, and its file is left alone. It keeps Faro's file under another name and forwards to the servers in it, so its address is never taken as an upstream: lookups would go round in a circle. It puts Faro's file back when it ends. (It may be that blocked names are refused meanwhile; to be tried, K9) |
| Another VPN client that writes `resolv.conf` and leaves no known word in it | Put right once, then `dns_changed`: it can't be told from a person's edit. Its servers are asked as well (above) |
| A VPN that takes over systemd-resolved: its link (WireGuard, a tunnel, PPP, or what NetworkManager calls a VPN) has `~.` | `FilterOff { cause: other_vpn }`, plus `VpnActive` context, and its link is left alone. A VPN with only its own names there is no signal, and those names go to its server. Members who need a work VPN with names only it resolves are told at setup that those names may not resolve (K9). Where NetworkManager writes `resolv.conf`, its global DNS stands for its own VPN connections too, and their servers are asked first |
| Editing NetworkManager's, resolved's or `resolv.conf`'s settings by hand | Re-applied once, then reported (§11) |
| A file in `/etc/systemd/dns-delegate.d` (systemd 258 and later) that gives every name (`~.`) to other servers | `FilterOff { cause: dns_changed }`. Faro can't take it away: only its file can. One for some domains is as a link's own |
| A local encrypted-DNS proxy (`dnscrypt-proxy`, `cloudflared`) the system is pointed at | The servers in effect are no longer Faro's: `dns_changed` |
| An entry in `/etc/hosts` | `HostsOverride`, as §8.4 |
| A browser in a container or virtual machine with DNS of its own (Docker falls back to public resolvers when the host's servers are all loopback addresses) | Not caught by layer 1. A browser window shown on the member's screen is still seen by layer 2 if its address can be read, and by detection; `VirtualMachine` context |
| IP-literal links, brand-new domains | As §8.4 |
| Stopping or removing the service | Root only, as today: the service-stopped events and missed check-ins |

### Layer 2: the block screen on Linux

- **Deciding** is §9's, unchanged: the agent sends the front browser's `scheme://host/` (`AgentMsg::Browser`), and the service answers `Blocked` or `Unblocked`. On Linux the address comes from AT-SPI (LINUX.md §7.2). **A browser whose address can't be read gets no block screen**, so blocking there is layer 1 only, and the bypass check can't run for it. Which browsers can be read is LINUX.md's spike L9.
- **Faster when it matters:** every 500 ms while a browser is in front, as on the other computers, and on AT-SPI's change events for the address field where a browser sends them (L9).
- **Drawing,** per kind of session, always an ordinary window or surface that captures see (§9), opaque, and never taking keyboard focus from the browser:

| Session | How | Placement |
|---|---|---|
| X11 | An override-redirect window, stacked just above the browser's window | Over the browser window's frame (`_NET_FRAME_EXTENTS`), moving with it |
| GNOME, Wayland | Drawn by Faro's GNOME Shell extension, over the browser window, in the compositor (LINUX.md §7.1). An ordinary Wayland client can't place itself over another window on GNOME | Over the window, following it (L6) |
| KDE, Wayland | A layer-shell surface in the overlay layer, placed with margins from the window geometry the KWin script reports | Over the window (L7); the whole monitor if following proves unreliable |
| wlroots (later) | A layer-shell surface in the overlay layer | The whole monitor (`Placement::WholeScreen`) at first |

- **Go back:** on X11, the agent focuses the browser window and sends Alt+Left through XTest. On Wayland, an ordinary client can't send keys to another; the agent presses the browser's own Back button through AT-SPI (L9). Where neither works, the button isn't shown and the screen says "Go to another site or close this tab."
- **Every account** (§18 D6): each session's agent draws it.
- **Counted** in `block_screen_summary`, as §9.

### What each tamper signal means on Linux

| Signal | Detected by | Reported as | Urgency | Ally sees |
|---|---|---|---|---|
| The computer's DNS no longer points at Faro after a re-apply (NetworkManager, resolved or `resolv.conf` changed, or the `hosts:` line of `nsswitch.conf`) | Service | `FilterOff { cause: dns_changed }` | urgent | "Faro's web filter is off on Laptop-X" |
| DNS over TLS turned on for servers other than Faro's | Service | `FilterOff { cause: encrypted_dns }` | urgent | The same |
| A VPN took over DNS | Service | `FilterOff { cause: other_vpn }` | urgent | The same |
| The resolver can't bind port 53 | Service | `FilterOff { cause: resolver_down }` | urgent | The same |
| A blocked site reached the screen without a blocked lookup | Service, from both layers | `FilterBypassed` | urgent | As §11 |
| The block screen can't work on GNOME: Faro's GNOME Shell extension is off | Agent | `PermissionRevoked { permission: "gnome_shell_extension" }` | urgent | "Faro's GNOME Shell extension was turned off on Laptop-X, so Faro can't see which app is in front or block websites there" |
| The same, but the extension can't run on this GNOME, or failed (LINUX.md §7.1) | Agent | `PermissionRevoked { permission: "gnome_shell_extension_unavailable" }` | urgent | "Faro's GNOME Shell extension can't run on Laptop-X" |
| Browser addresses can't be read: accessibility turned off | Agent | `PermissionRevoked { permission: "accessibility" }` | urgent | "Faro can no longer read the browser's address on Laptop-X" |
| A hosts-file entry for a blocked name | Service | `HostsOverride` | none (context) | Listed in the report |
| Known encrypted-DNS connections dropped | Service | `DohDropped` | none (context) | Listed in the report |

No new variant: the two `permission` strings are new words for the web app, not a wire change.

### Spikes for Linux blocking

These join §16's list for the Linux phase. LINUX.md's L6, L7 and L9 cover the block screen and the addresses.

| # | Question | If the answer is bad |
|---|---|---|
| K9 | Ubuntu 22.04 and 24.04 (NetworkManager and resolved), Fedora (the same), Arch (NetworkManager writing `resolv.conf`; systemd-networkd with resolved): with Faro's NetworkManager or resolved drop-in, does every lookup reach `127.0.0.1` (glibc through `nss-resolve`, `resolvectl query`, Firefox and Chrome with their own secure DNS in automatic mode)? Does binding `127.0.0.1:53` conflict with resolved's stub? What do NetworkManager's WireGuard, `wg-quick`, Tailscale and OpenVPN do, and are a work VPN's own names still resolvable? **The plain `resolv.conf` part: yes, as far as it could be run (2026-12-31, LINUX.md §19):** every lookup of glibc's reached the resolver, beside the real dhcpcd, `dhclient` and nscd; stand-ins for openresolv, `resolvconf` and Tailscale. **systemd-resolved: yes, too (the same day):** systemd 255.4 (Ubuntu 24.04's), and the systemd-resolved of 249.11 (22.04's) and 259.9 (26.04's) in its place, with systemd-networkd; the first with NetworkManager 1.46.0 as well; glibc with and without `resolve`, `resolvectl query`, `dig`, and Chrome with its secure DNS on automatic; no conflict with the stub's addresses. NetworkManager's global DNS does nothing there. **NetworkManager writing `resolv.conf`: yes (2027-01-01):** 1.46.0, and 1.36.6 and 1.54.3 in its place, with glibc and, as they are installed, Chrome. **Open:** NetworkManager's own VPNs, Fedora's and Arch's packages, the real VPN programs, Firefox, a browser whose network's DNS server also offers DNS over HTTPS | Set each link's DNS through resolved's D-Bus instead and re-apply on every change; say in the member guide which VPNs break blocking |
| K10 | With an owned `inet faro` table: does it work beside firewalld (Fedora), ufw (Ubuntu, on iptables-nft) and Docker's rules? Are the counters right? Does the table go when the service is killed? Do Ubuntu 22.04's 5.15 kernel and the others have the owner flag? **Yes, as far as it could be run (2026-12-31, LINUX.md §19):** beside ufw 0.36.2 and firewalld 2.1.1 through their reloads, the counter right, gone when killed, the flag there on 5.15, 6.8 and 6.18. **Open:** Docker's rules, Fedora's and Arch's kernels | A table without the flag, removed at start and stop; or no encrypted-DNS firewall on Linux, leaning on layer 2 and the bypass check |

### Where the code goes

`crates/faro-platform-linux` (`dns/`: one `SystemDns` for all three ways; `nft.rs`: `DohFirewall`; `block_screen.rs`), the Linux branch of `DnsSetup::platform` in `crates/faro-service/src/runtime/dns/mod.rs`, the GNOME Shell extension, and the Linux package's removal script, which restores DNS (`faro-service restore-dns`). The tasks are LINUX.md §19's T7a, T7b, T8, T15 and T17.

---

## 11. How the layers watch each other

| Signal | Detected by | Reported as | Urgency | Ally sees |
|---|---|---|---|---|
| The computer's DNS no longer points at Faro after a re-apply | Service (§8.2) | `FilterOff { cause: dns_changed }` | urgent | "Faro's web filter is off on Mac-X" |
| Encrypted DNS for the whole computer | Service, 60 s check | `FilterOff { cause: encrypted_dns }` | urgent | "Faro's web filter is off on Mac-X" |
| A VPN took over DNS | Service | `FilterOff { cause: other_vpn }` | urgent | "Faro's web filter is off on Mac-X" |
| The resolver can't bind port 53 (another program has it) | Service, at start and every minute | `FilterOff { cause: resolver_down }` | urgent | "Faro's web filter is off on Mac-X" |
| **A blocked site reached the screen:** layer 2 saw a blocked host, and layer 1 hadn't blocked a lookup for it in the last 5 minutes (outside the 2 minutes after a list change, for browser caches) | Service, from both layers | `FilterBypassed` (new, PROTOCOL.md) | urgent (§18 D5) | "A blocked site was opened on Mac-X without going through Faro's web filter" |
| Block screen can't work: the agent lost Accessibility on a Mac | Agent, as today | `PermissionRevoked { permission: "accessibility" }` | urgent | As today |
| Hosts-file entry for a blocked name | Service | `HostsOverride` (new, context) | none | Listed in the report |
| Known encrypted-DNS connections dropped | Service, Android VPN | `DohDropped` (exists) | none | Listed in the report |
| The filter is seen on again after one of the `FilterOff` rows above (in place for 10 minutes after `dns_changed`; at the next check for the others) | Service, the DNS keeper | `restored` (`signal: filter_off`, PROTOCOL.md §3.7) | normal | "Mac-X: Faro's web filter is back on", and the alert's **Now:** line says since when |

`FilterOffCause` gains `dns_changed`, `encrypted_dns` and `resolver_down`; `FilterBypassed` and `HostsOverride` are new `TamperSignal` variants. These are additive, which is fine because only the web app reads event bodies (PROTOCOL.md §13 governs signed structures, and none changes encoding). One cause, one signal (ARCHITECTURE.md §3.7): a layer reported off isn't reported again until it has been seen on.

---

## 12. Alerts, and what allies see

- **An unblock asked for is urgent.** Allies get the content-free email within about a minute, at the start of the delay rather than in the next hourly digest. This changes the iPhone too: `faro-mobile` hard-codes `normal` for every `settings_change` today, and with this change a loosening request would be urgent there as well. Taking effect, cancelling and every tightening stay `normal`. Allies can still choose to get urgent alerts as a digest (`notify::policy`); loosenings aren't tamper-class, so they can also turn them off.
- **One email for several devices.** A list change reaches every device, and each one announces it. The notifier merges urgent alerts for the same member within 2 minutes into one email naming each device (a small change in `server/src/notify`). The instance can't tell what the events say. It only merges what it already sends.
- **In the web app**, the feed already renders the pending fields ("…will take effect tomorrow at 21:04. The member can still cancel it", `web/src/lib/feed/describe.ts`). It gains the `block.*` words (§7), "Blocked by Faro" counts in the daily report, and a lag warning per device (§6.3).
- **Allies don't see the list itself,** only the changes to it, as on the iPhone: each change names the site in a `settings_change` they can already read. The current list is sealed only to the member and their devices.

**Ally guide wording**, alongside the iPhone rows:

| What it says | What it means | What to say |
|---|---|---|
| **The member asked to unblock example.com on *Mac-X*** (urgent) | It takes effect after the delay, unless the member cancels it | "You asked to unblock a site. Can we talk about it before it takes effect?" |
| **Faro's web filter is off on *Mac-X*** | The computer's DNS no longer goes through Faro. The alert says why | "Faro's web filter stopped on your computer. Do you know why?" |
| **A blocked site was opened on *Mac-X* without going through Faro's web filter** | Something got around the DNS filter: a browser's own secure DNS, a cached name, a proxy | "A site you blocked opened anyway. What happened?" |

---

## 13. The web app

- **A Blocking page for the member** (`web/src/routes/blocking/+page.svelte`), linked from the member's devices page. It needs the member key unlocked, as approving a device does.
  - Sites, categories, allowed sites and the delay, with **Save**. Saving signs and seals version n+1 (§6.2). Each category says what it blocks, and for archive and proxy sites what the member loses (§5.1).
  - For each site that is waiting: **"Unblocks on Mac-X tomorrow at 21:04"**, rebuilt from the devices' own `settings_change` events in the member's feed (the device is the clock, §4 principle 3), with **Keep it blocked**, which saves a list that puts it back.
  - For each device: the version it has, and a warning if it lags.
  - It explains plainly: "Blocking more works within a few minutes. Unblocking waits 24 hours, and your allies are told when you ask."
  - **Words for your block screen** (§9.1, `lib/ui/BlockScreenCard.svelte`, logic in `lib/block-screen.ts`): shown when the instance offers it (`block_screen_words`, an admin setting, off by default, which members read from `GET /v1/me`) or the member's latest list already carries a screen, so it can always be removed. Off, a passage of Scripture looked up in the bundled texts, or the member's own words; a picture set; a preview of the block screen. Saving issues version n+1 with the contents already saved and the new screen, so it is no change to the list: no loosening, no wait. It needs a saved list first: an empty first list would end the first-list behaviour of the page (§5.1) before the member chose anything to block.
- **Every list is issued in one place** (`issueBlockList` in `lib/blocking.ts`): the Blocking page's saves, **Keep it blocked** and the re-issue on approval all sign the member's current screen again for the new version, read back from the latest list in their own envelope, so no issuer drops it. Without a screen the plaintext has no `screen` member, exactly as before.
- **Approving a device** re-issues the list to it (§6.4).
- Normalising input (a pasted link to a host, IDNA, refusing an IP address or a bare TLD) is shared TypeScript with tests, and the device checks it again.

---

## 14. Code layout

| Where | What |
|---|---|
| `crates/faro-proto` | `DeviceInboxKey`, `BlockList` (signed, canonical, test vectors in `web-vectors.json`), `block.*` keys, new `TamperSignal`/`FilterOffCause` variants, `block_screen_summary`, heartbeat fields |
| `crates/faro-core` | `loosening` (the shared state machine, §7); block list checkpoint and apply, next to the manifest's |
| `crates/faro-dnsfilter` | `Engine::handle_dns`; `Session` over a framer |
| `crates/faro-client` | Inbox key upload, block list fetch |
| `crates/faro-service` | The resolver task; the list applier; `platform::dns` per OS (§8.2) and the firewall rules (§8.3); the watchers; restore on stop, Leave and uninstall |
| `crates/faro-platform-macos`, `-windows` | System DNS, `pf`/WFP, the block screen window |
| `crates/faro-ipc` | `ServiceMsg::Blocked`, `Unblocked` (append-only variants) |
| `crates/faro-agent` | Faster address-bar reads while a browser is in front; the block screen; status menu lines ("Web filter: on, 12 sites"; "1 unblock waiting") |
| `crates/faro-android`, `apps/android` | The UniFFI DNS filter wrapper, `FaroVpnService`, the overlay, the watchers |
| `server/` | `0019_block_lists.sql`, `0020_device_inbox_keys.sql`; the inbox key and block list routes; heartbeat hint; alert merging |
| `web/` | The Blocking page, sealing, re-issue on approval, `block-settings.ts`, lag warnings, report counts |
| `installers/` | The Mac uninstaller and the MSI restore DNS and remove the firewall rules |

---

## 15. Rollout

| Phase | Contents | Exit |
|---|---|---|
| **0: Spikes** | K1 to K8 (§16), on a real Mac, a Windows 11 PC and two Android phones | Every spike answered, this doc at v0.2 |
| **A: Computers** | §6 to §9, §11 to §13: the list, layer 1 and layer 2 on Mac and Windows, the alerts | Beta on the pilot instances (BETA.md) |
| **B: Android** | §10 | Android beta |
| **C: iPhone joins** | The iPhone takes the web list for sites and categories (alongside its own Screen Time choices) and moves its loosening onto `faro_core::loosening`. Built in Rust and tested against the real instance (IOS-1, IOS-2); the Swift is written, not compiled or run on a device (IOS-3, IOS-4; [IOS.md §16](IOS.md#16-rollout)) | One list for every device |
| **D: Linux** (design, 2026-12-09) | §10a, with the Linux client ([LINUX.md §19](LINUX.md#19-phases-and-tasks)): layer 1 (NetworkManager, systemd-resolved or `resolv.conf`; nftables) in its wave 1, built and tested in CI without a desktop; layer 2 in its wave 2, after spikes K9, K10 and LINUX.md's L6, L7 and L9 | Blocking on the Linux pilots' computers |

---

## 16. Spikes: what to confirm on a device first

| # | Question | If the answer is bad |
|---|---|---|
| K1 | Mac: with every network service's DNS set to `127.0.0.1`, do Safari, Chrome, Edge, Firefox and Arc all resolve through it, including Chrome's "secure DNS" in automatic mode? Do VPN clients (WireGuard, Tailscale, a corporate client) override it, and is that visible in the dynamic store? | Firewall known resolvers harder; lean on layer 2 and the bypass signal |
| K2 | Mac: what happens to lookups while the service restarts (launchd throttle is 10 s), and after a crash loop? Is fail-closed (no DNS at all) acceptable, or do we need a watchdog that restores the originals? | Add a small launchd-run watchdog that restores DNS when the service is down for over a minute, and report it |
| K3 | Windows: does an NRPT rule for `.` send every lookup to `127.0.0.1`, for the DNS Client and for Chrome's and Firefox's own resolvers? | Set adapter DNS with `SetInterfaceDnsSettings` instead |
| K4 | Mac: can a `pf` anchor under `com.apple/faro` with its own enable token coexist with the macOS firewall and with other `pf` users, and survive sleep and network changes? | Drop the DoH firewall on the Mac; rely on layer 2 and report bypasses |
| K5 | Which browsers send accessibility (Mac) and UI Automation (Windows) value-changed events for the address bar, and how fast can we read it without hurting battery? | Keep the 500 ms poll in front browsers only |
| K6 | Can the block screen follow the browser window smoothly (moves, full screen, Spaces, Stage Manager, Windows snap) without flicker, and stay above it without being above everything? | Cover the whole screen while a blocked tab is in front |
| K7 | Android: with a DNS-only VPN, what does Private DNS do in automatic and in strict (hostname) mode? Does "Block connections without VPN" break anything when only DNS is routed? | Ask the member to set Private DNS to Off at setup, and report the strict setting. **Lockdown answered (2026-12-14, a Samsung Galaxy S21):** it blocks every web request, as it must when only DNS is routed. The app now says so and asks for it off (§10). Private DNS is still to try |
| K8 | How many false `FilterBypassed` signals in a week of normal use (prefetch, cached names, sites open before a list change)? | Widen the window or tighten the check, since a false one is an urgent alert (§18 D5) |

---

## 17. Considered and left out

| Option | Why not |
|---|---|
| **The hosts file** | No subdomain matching, so `example.com` doesn't block `www.example.com`; categories of thousands of names don't fit; trivial to edit. |
| **Per-domain resolvers** (`/etc/resolver/<domain>` on a Mac, one NRPT rule per domain) | The service would never see allowed names, which is attractive. But categories don't fit, the files list the member's blocked sites in plain text for every account on the computer, and Chrome's handling of scoped resolvers is uncertain. |
| **A network system extension (Mac) or a WFP callout driver (Windows)** | Strongest, but needs a new Apple entitlement and system extension approval, and kernel driver signing. Months of work and blocked on the signing and stewardship question (ARCHITECTURE.md §14). Revisit if K1 or K3 go badly. |
| **A browser extension** | Planned for other reasons (ARCHITECTURE.md §13). It would make layer 2 exact and instant, but members could remove it, and it covers one browser at a time. Layer 2 would use it when it exists. |
| **Writing browser policies** (Chrome/Edge `DnsOverHttpsMode`, Firefox `policies.json`) | Browsers then say they are managed by an organization, which looks like surveillance. The firewall rules do the same job for known resolvers. |
| **Blocking by default** on devices already enrolled | Changing what someone's computer does without them choosing it isn't consent-forward. The web app recommends `adult` instead, and offers archive and proxy sites with it (§5.1, D7): ticked or offered, never on until the member saves. |
| **Answering a blocked name with the address of a "Blocked by Faro" page** | Almost every page is HTTPS. A browser sent to another server for `https://blocked.example` is shown a certificate for the wrong name, so the person gets a certificate warning and not Faro's page, and for many sites (HSTS) not even a way past it. The only way around that is a root certificate of Faro's on the device that can stand in for any site, which Faro must never have. The page people see is layer 2 instead: the block screen over the browser on a computer and on Android (§9, §10), and on an iPhone the Screen Time shield, which only covers what was picked in Apple's picker ([IOS.md](IOS.md)). |
| **Allies approving an unblock** | Allies can't change anything (§3). The delay plus the urgent alert gives them time to talk, which is the point. |

---

## 18. Decisions and open questions

### Decisions (2026-11-28, from the maintainer)

- **D1. Platforms:** Mac, Windows and Android. The iPhone keeps its own blocking and joins the shared list in Phase C.
- **D2. Mechanism:** a DNS filter plus a block screen, two layers that watch each other.
- **D3. Where the list is edited:** the web app, member-signed and sealed to devices.
- **D4. The delay is measured on a clock the member can't set** on computers and Android (§7), not the wall clock (2026-11-28).
- **D5. `FilterBypassed` is urgent** (2026-11-28), like every `tamper` event: the urgency floor (PROTOCOL.md §3.3) applies and the instance can't tell signals apart. K8 decides how strict the check must be to keep false alerts rare.
- **D6. Blocking covers every account on the computer** (2026-11-29). Layer 1 does already, since system DNS is shared, and layer 2 does too: the block screen shows in every account's sessions, not only the member's. So a second account isn't a way around it, and the two layers agree in every session, which the bypass check (§10) relies on. Setup, the status menu and the Blocking page say so.
- **D7. Archive and proxy sites** (2026-12-14). Sites that show other sites (web archives and caches, web proxies, translators' page proxies) get around a block list (Covenant Eyes blocks them by default, which is where the request came from). They are a category of their own, `workarounds`, separate from `adult` and `gambling` so that a visit to the Wayback Machine is never treated as a visit to an adult site (§5.1). It is pre-ticked with `adult` on a first list and offered once to members who already block `adult`, but never on without the member saving a list that names it: P3 and "Blocking by default" (§17) still hold. Turning it off waits the unblock delay and allies are told, as for any category.

### Proposed (need the maintainer's sign-off)

- **P1.** An unblock asked for is **urgent**, on every platform including the iPhone (§12).
- **P2.** Device inbox keys signed by the device key, not a new `DeviceEndorsement` (§6.1).
- **P3.** Nothing is blocked on an existing device until the member saves a list; `adult` is recommended, not on by default (§5).
- **P4.** The delay is shared by all of a member's devices and runs on each device from when it receives the change (§7).

### Open

- **O2.** Should a hosts-file entry for a blocked name be urgent? It is a deliberate act, but rare.
- **O3.** Fail-closed DNS (K2): is losing all DNS while the service is down acceptable, or must the computer fall back to its original DNS?
- **O4.** Do we want `min_block_list` in a `DeviceEndorsement` v3, so a new device can't be handed an old list? It changes a signed structure (sign-off).
- **O6.** A computer whose `blocking.json` and inbox key are both deleted (with the service stopped, by an administrator) starts again as a device with no list, and that isn't reported as tamper: the stopped service and the lag warning are the only signs. Waiting unblocks are lost with the state, so they apply at once when the list is taken up again. A mark kept outside those two files (or the instance's record of the last `block_list_applied`) could tell it apart from a new device.
- **O5.** Should an unblock be cancellable from the device (the status menu) as well as the web app? Cancelling only ever blocks more, so it is safe, but it means the device writes the list, which it doesn't today.
