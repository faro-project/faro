# Faro: iOS client

**Status:** Built and in the tree (epic #138 is merged), as of 2026-11-29. The design below is still the reference, and §10.2 and §11 describe what the code does. **Not yet confirmed on real phones:** the eight spikes in §17 are unanswered (BETA.md lists them as a check before the pilot), and nothing in the repository shows that Apple has approved the entitlements in §14, so the app has not gone to TestFlight. BETA.md says an iPhone goes out through TestFlight once both are done. Everything the app does is checked on the host and the Simulator in CI only (`ios` job, DEVELOPMENT.md "The iOS app").
**Replaced:** the roadmap line "a limited iOS client (Screen Time / content filter)" in [ARCHITECTURE.md §13](ARCHITECTURE.md#13-roadmap), and answers the "Mobile timing" open question (§14) for iOS.
**Changes a v1 non-goal, on iOS only:** content **blocking** ([ARCHITECTURE.md §1](ARCHITECTURE.md#non-goals-for-v1)). The Mac and Windows clients block websites too since the blocking epic ([BLOCKING.md](BLOCKING.md)), and Android is decided to ([ANDROID.md](ANDROID.md)). What the iPhone still lacks to be level with them is the numbered tasks in §16 (IOS-1 to IOS-5); the one table of what every platform should do is [PARITY.md](PARITY.md).
**Depends on:** enrollment and member approval (§3.8, §7), the hash chain and heartbeats ([PROTOCOL.md](PROTOCOL.md)), urgency flags and tamper-class alerts (§5.4), the signed data-bundle channel and the domain category bundle ([DEVELOPMENT.md](DEVELOPMENT.md#the-domain-category-bundle)).

---

## 1. Summary

Faro on a computer **watches**: it captures the screen, classifies frames on the device, and tells allies. iOS doesn't allow that. No app can capture the screen in the background (§2). So Faro on an iPhone does the next best thing for accountability: it **blocks** explicit content, and it is **tamper-evident about the blocking**. Allies are told when protection is turned off, loosened or removed, and they see how often it had to step in.

The recommended enforcement uses two independent layers, both of which work on an adult's own, unsupervised iPhone:

1. **Screen Time** (FamilyControls with `.individual` authorization plus ManagedSettings). Apple's own adult-website filter for all WebKit browsing, apps and app categories the member picks, and **Faro can't be deleted** while it is authorized.
2. **An on-device DNS filter** (a Network Extension packet tunnel that carries DNS only). Faro's signed domain list, matched on the phone, for every app and every browser engine. It is also the long-running process that sends heartbeats and watches layer 1.

Each layer watches the other, so turning off either one raises an urgent alert, and turning off both makes the phone go silent, which raises a missed check-in. Nothing about browsing leaves the phone except the encrypted report to allies.

A third layer, Apple's new **URL filter** (iOS 26+), would match full URLs system-wide. It needs a project-run lookup server, so it is left for a later phase and a decision (§8, §19).

---

## 2. What iOS allows, and what it doesn't

The constraints that shape this design:

| Constraint | Consequence for Faro |
|---|---|
| No background screen capture. ReplayKit broadcast extensions need the user to start each session from Control Center, show a recording indicator, and end when the user stops them. | No screenshots, no classifier and no blurred thumbnails on iOS. `faro-detect`'s image pipeline isn't used. |
| No privileged service, no launchd, no long-running daemons. Apps are suspended in the background. | The only reliably long-running Faro code is a Network Extension provider (§7). Screen Time extensions run only when the system calls them, and they are throttled (§10). |
| A full content filter (`NEFilterDataProvider`) is "supported on supervised devices only" (WWDC25, session 234). | Not available to an adult on their own phone. Rejected (§5). |
| One build for everyone, from the App Store. Entitlements and some server URLs are fixed in the signed app. | A self-hosted instance can't supply its own server-side filtering service to iOS (§8). Everything that blocks has to run on the phone. |
| Screen Time hands apps **opaque tokens**. The app can't learn which apps or sites the member picked. | Reports can count "opened a blocked app", but can't name the app (§11). Faro doesn't work around this. |
| The Family Controls distribution entitlement is approved **per bundle ID**, for the app and for each extension. | The app and its four extensions each need Apple's approval before TestFlight (§14). |
| App Store guideline 5.4: VPN apps may be offered only by developers enrolled as an organization. | The DNS filter is a packet tunnel, so the Apple Developer account must belong to an organization. This depends on the funding and stewardship question (ARCHITECTURE.md §14). |

---

## 3. Goals and non-goals

### Goals

1. **Block explicit content across the whole phone.** That means Safari, other browsers (including non-WebKit engines where the EU allows them), in-app browsers, and apps.
2. **Tamper-evident, not tamper-proof, as on desktop.** The member owns the phone and can always turn Faro off. Allies always find out, quickly.
3. **Nothing about browsing leaves the phone** except the end-to-end-encrypted report to allies. No remote DNS resolver, no cloud filter, no lookups to any server.
4. **Works on an ordinary iPhone.** No wipe, no supervision, no MDM, no Mac needed.
5. **Same instance, same allies.** An iPhone enrolls in the member's existing instance like a computer, and allies see it next to the member's computers.

### Non-goals

- **Screen capture or image classification on iOS** (§2).
- **Supervised or MDM-managed phones**, for now (§5). They need a wipe and an MDM server, and they would give whoever runs the MDM control of the device.
- **Minors and Family Sharing child accounts.** Faro is for adults (ARCHITECTURE.md §12). That rules out `.child` authorization, even though it is harder to remove.
- **iPadOS and visionOS** in the first release. The same code should run on iPadOS later with little change. The app does install on an iPad, with the iPhone's screens, and they turn with it; nothing else is done for an iPad and nothing there is tested.
- **Blocking on the desktop clients.** Out of scope here.
- **Android.** That needs a spec of its own.

---

## 4. Principles (invariants)

These add to the invariants in [DEVELOPMENT.md](DEVELOPMENT.md#invariants-every-change-must-keep) (there are seven there: six for every change and one for groups). They are checked in review with those, not listed there.

1. **Filtering never leaves the phone.** Every block decision is made on the device from a project-signed list. No DNS query, URL or hostname is sent to the instance, the project or a third party in order to decide whether to block it.
2. **Every protection layer is watched by another.** A layer that can be switched off has at least one other Faro component that notices and raises an urgent tamper event. When nothing is left to notice, the heartbeats stop.
3. **Loosening is never silent.** Any change that blocks less (a category, an app, a layer turned off) is a `settings_change` that allies see. Turning a layer off is tamper-class.
4. **Faro doesn't defeat Apple's privacy boundaries.** No reading app identities out of Screen Time tokens, no capturing traffic other than DNS, no private APIs.
5. **The member chooses what is blocked.** Allies and instance admins can't change it (ARCHITECTURE.md §12).

---

## 5. The options, and which ones Faro uses

Every mechanism iOS offers for blocking, checked against the constraint that matters most: it must work on an adult's unsupervised phone.

| Mechanism | Works for an adult, unsupervised? | Covers | Can the member turn it off? | Verdict |
|---|---|---|---|---|
| **Screen Time**: FamilyControls `.individual` + ManagedSettings (iOS 16+) | Yes | WebKit browsing (Apple's adult filter), chosen apps and categories, Faro's own deletion | Yes, in Settings → Screen Time, after authenticating as the phone's owner | **Layer 1** (§6) |
| **On-device DNS filter**: `NEPacketTunnelProvider` carrying only DNS | Yes | Every DNS lookup from every app and engine | Yes: VPN switch, Control Center, another VPN app, or deleting the profile | **Layer 2** (§7) |
| **URL filter**: `NEURLFilterManager` (iOS 26+) | Yes ("managed and unmanaged devices") | Full URLs over WebKit and URLSession, system-wide; other engines only if they opt in | Yes, as a Settings switch (spike S7) | **Later, if decided** (§8) |
| Content filter: `NEFilterDataProvider` | **No**: supervised only | All flows | n/a | Rejected |
| Encrypted DNS settings (`NEDNSSettingsManager`) pointing at a filtering resolver | Yes | DNS | Yes | Rejected: every lookup goes to a server, which breaks principle 1, and a self-hosted resolver would show the operator the member's browsing |
| DNS proxy provider (`NEDNSProxyProvider`) | **No**: supervised only | DNS | n/a | Rejected |
| Safari content blocker extension | Yes | Safari only | Yes, silently, in Settings | Rejected: layer 1 already covers Safari, and nothing is notified when it is turned off |
| Supervision via Apple Configurator, plus MDM | Needs a wipe and a Mac | Everything, including filters that can't be removed | Only by wiping | Rejected for now: a heavy setup, and MDM gives the instance power over the device, which is the stalkerware risk §12 forbids |
| ReplayKit screen capture | Only while the user keeps a broadcast running | Screen | Yes, any time | Rejected (§2) |
| An ally holds the **Screen Time passcode** | Yes | Makes Screen Time settings harder to change | Only with the passcode | Not built into Faro. Documented as an optional practice (§12) |

**Why two layers and not one.** Neither is enough on its own:

- **Screen Time** uses Apple's classifier for adult sites, which is better than any domain list. It can stop Faro being deleted, and it can block apps, which DNS can't do reliably. But Faro can't see when its web filter steps in, its extensions are throttled and memory-starved (6 MB), and its callbacks are known to be dropped (§10). So it can't carry liveness.
- **The DNS filter** covers every browser engine and app, runs continuously, and can count what it blocks. But it only sees hostnames, apps with their own encrypted DNS can get around it (§7.4), and it takes the phone's single VPN slot.

Together they cover each other's gaps, and each notices when the other is turned off.

---

## 6. Layer 1: Screen Time

### 6.1 Authorization

At setup the app calls `AuthorizationCenter.shared.requestAuthorization(for: .individual)`. The member confirms with Face ID or their passcode. Faro then appears under Settings → Screen Time as an app with Screen Time access. Revoking that access clears every ManagedSettings store Faro wrote (spike S1 confirms this, and whether revoking needs authentication).

### 6.2 Settings Faro applies

Faro writes these to a single named `ManagedSettingsStore` ("faro"):

| Setting | Value | Why |
|---|---|---|
| `webContent.blockedByFilter` | `.auto(extra, except: allowed)` | Apple's adult-content filter, the same one as Content Restrictions → Limit Adult Websites, for all WebKit content: Safari, in-app browsers and web views. `extra` is a short member-chosen list. Apple caps hand-listed domains, so the full Faro list lives in layer 2 (spike S2). |
| `application.denyAppRemoval` | `true` | Faro can't be deleted, and neither can any other app, while authorization stands. To remove Faro, the member has to revoke Screen Time access first, and layer 2 reports that (§10). The member is told about the side effect at setup (spike S3: does this also block offloading?). |
| `shield.applications` / `shield.applicationCategories` | The member's picks from `FamilyActivityPicker` | Optional blocking of chosen apps or whole categories. Faro only sees opaque tokens. |
| `shield.webDomains` / `shield.webDomainCategories` | The member's picks | Optional. |
| `media.denyExplicitContent` | `true` (default, member can turn off) | Explicit music, podcasts, books and TV in Apple's stores and apps. |
| `dateAndTime.requireAutomaticDateAndTime` | `true` | Removes the easiest way to confuse liveness and chain timestamps. |
| `appStore.maximumRating` | Off by default; member's choice | Some members want it, most won't. |

Faro doesn't touch account, passcode, cellular, Siri or Game Center settings. They don't block content, and locking them would feel like a parental control rather than accountability.

### 6.3 Re-applying

A `DeviceActivityMonitor` extension runs on a 15-minute interval, the shortest Apple allows. A schedule repeats daily at the same times, so the 15 minutes are a chain: each window runs from now to 15 minutes on, and the extension starts the next one when it ends. One dropped callback would stop the chain, so under it runs a backbone of 18 daily-repeating windows of 80 minutes, end to end around the clock, whose starts and ends also run the checks and restart the chain: a dropped callback costs at most one backbone window. That is 19 monitored activities, inside Apple's limit of about 20. On each callback the extension re-writes the "faro" store from the settings file in the app group, in case anything was cleared. The app does the same each time it comes to the foreground. The monitor extension also does the cross-checks in §10.2. Its 6 MB memory limit means it does nothing else: no Rust core, no crypto, just file reads and ManagedSettings writes.

### 6.4 Shields

A `ShieldConfigurationDataSource` gives the block screen Faro's look and wording: "Blocked by Faro. You chose to block this." with one button, **Close**. A `ShieldActionDelegate` handles that button. Each one adds to a counter in the app group (`shield_shown`, `shield_closed`), which feeds the report (§11). Neither one records which app it was.

**The member's words** ([BLOCKING.md §9.1](BLOCKING.md#91-words-and-art-the-member-chose)). *Built 2026-12-14; the Rust is tested, the Swift is not compiled or run on a device.* When the member chose words for their block screen, the shield's subtitle carries them under its own line: "You chose to block this.", a blank line, the passage, and the reference and source on a line of their own (`Be still, and know.` / `Psalm 46:10 · BSB`). A shield takes only a title, a subtitle, an icon and button labels, so there is no picture, and Apple doesn't say how much a subtitle shows: it is laid out in a fixed area and cut off, so the passage and its attribution are shown only when together they are at most 160 characters (`SHIELD_WORDS_MAX_CHARS`, about five lines on the smallest iPhone). A longer passage shows its reference alone (`1 Corinthians 10:13`), and longer words of the member's own, with no reference, show nothing more than today's subtitle: the member's words are never cut short. The extension can't link the core, so the words reach it as the web list's other parts reach their readers: the core keeps them with the web list in its database and checks them (`faro_core::blocklist`), the app (after each web list step) and the tunnel (after `sync_web_list` and `web_list_tick`) ask `FaroCore::shield_words` and leave its `text` in the app group (`shield_words.txt`, `ShieldWordsFile`, removed when there are none), and the shield reads it each time it is shown.

**Where the words appear on an iPhone.** On the shield only, which covers the apps, app categories and sites the member picked in Apple's picker (§6.2). Not for a site on the web list or the DNS filter's categories: the tunnel stops those with `NXDOMAIN`, so the browser shows its own "can't find the server" page, which Faro can't draw on. And not for adult sites Apple's own filter stops in Safari (`webContent.blockedByFilter`), whose page is Apple's.

---

## 7. Layer 2: the on-device DNS filter

### 7.1 Shape

A `NEPacketTunnelProvider` that is a VPN in name only:

- **Tunnel network settings:** a private address for the tunnel interface, and DNS servers set to one tunnel-local address (`198.18.0.53` and `2001:2::53`, in the benchmarking ranges no real network uses) with `matchDomains = [""]`, so every lookup goes to it.
- **Included routes:** only that address, plus the known DNS-over-HTTPS and DNS-over-TLS resolver addresses (§7.4). **No other traffic enters the tunnel**, so Faro never sees page contents, connections or anything beyond DNS, and battery and latency costs stay small.
- **Resolution:** queries for allowed names are forwarded to the resolver the phone would otherwise use (read from the system before the tunnel's DNS settings apply, and again when the network changes) over a socket the provider opens outside the tunnel. There is no fallback: if no resolver can be found, allowed names fail at once (`SERVFAIL`) until one is, and blocked names are still blocked. Responses go back unchanged, unless they alias the name to a blocked one (`innocent.example CNAME blocked.example`, or a DNAME, SVCB or HTTPS target), which gets `NXDOMAIN` like the blocked name itself. A truncated response is fetched again over TCP by the provider, so clients never need DNS over TCP to the tunnel.
- **Blocking:** a blocked name gets a well-formed `NXDOMAIN` response. Safari's Screen Time page usually wins first for adult sites. Other browsers show their own "can't find the server" page.
- **On-demand:** an `NEOnDemandRuleConnect` for every interface, so iOS reconnects the tunnel after reboots, network changes and crashes without the app running.

### 7.2 What it matches against

The **domain category bundle** that the desktop clients already ship ([DEVELOPMENT.md](DEVELOPMENT.md#the-domain-category-bundle)): a project-signed FST of about 540 KB, loaded with `faro_detect::load_domains`, with the same licence and attribution checks. A name is blocked if it or any parent domain is in a category the member blocks (`adult` is always on, `gambling` is opt-in, more categories as the bundle gains them). Matching is a few FST lookups per query, well inside the packet tunnel's memory limit (spike S4).

The bundle ships in the app and updates through the instance's update mirror as a data bundle, verified against the project root shipped in the app, exactly as on desktop (§3.8). App Store updates replace the packaged copy. Updates delivered through the channel don't need an app update.

### 7.3 Always blocked, whatever the member picks

- **Encrypted-DNS bootstrap names** (for example `dns.google`, `cloudflare-dns.com`, `mozilla.cloudflare-dns.com`, `dns.quad9.net`). This pushes apps and browsers with their own DoH back to system DNS.
- **iCloud Private Relay** (`mask.icloud.com`, `mask-h2.icloud.com`). Returning `NXDOMAIN` for these is Apple's documented way for a network to turn Private Relay off. iOS then tells the member that Private Relay is off for the network. Without this, Private Relay would resolve Safari's lookups away from the filter (spike S5).

### 7.4 What gets around it, and what Faro does

| Bypass | Response |
|---|---|
| An app or browser using DoH or DoT to a hard-coded IP address | The known resolver addresses are routed into the tunnel and dropped, so clients fall back to system DNS. Unknown resolvers get through. Allies are told this is a limit of DNS filtering (§11). |
| Another VPN app (iOS runs one VPN at a time) | The Faro tunnel goes down. That is detected and reported (§10). Members who need a work VPN are told at setup that the two can't run together. |
| Turning the VPN off, or Connect On Demand off, in Settings | Detected and reported (§10). |
| IP-literal URLs, or sites on brand-new domains | Not covered by DNS. Layer 1 still covers them in WebKit. |
| Cached DNS answers from before the filter started | They expire within minutes. The tunnel starts at boot through on-demand. |
| Lookups while the tunnel re-reads the network's resolvers after a network change | iOS only reports the network's resolvers while the tunnel's own DNS settings are off, so the tunnel lifts them for a moment (well under a second) on each network change and puts them back. Lookups in that moment are not filtered. Layer 1 still covers WebKit. |

### 7.5 Recording what it blocks

The provider counts blocked lookups per category, and per host for adult and gambling, in 10-minute buckets in the app group. It never writes allowed lookups anywhere. Every few minutes it turns the counts into chain events (§11) through the Rust core.

Each bucket becomes one `blocked_summary` event when it has ended, and only once: the core remembers which bucket starts it has reported, so a flush repeated, run from the app as well as the tunnel, or offered again after the tunnel died before saving its counters, never counts a lookup twice. Buckets go by the wall clock, which can move, and no lookup is lost to it: lookups made after the clock moved back into a bucket already reported, or counted while it was set ahead, are counted with the bucket open at the next flush. The shields' two counter files (shown and closed, never which app) become a `shield_summary` the same way: the core keeps the totals it last reported and records the difference. Both are `capture`-class events with header urgency `none`, so the instance learns nothing it didn't know.

---

## 8. Later: Apple's URL filter (iOS 26+)

`NEURLFilterManager` checks every HTTP and HTTPS request made through WebKit or URLSession against a developer's list, by full URL, system-wide, on unmanaged phones. It is privacy-preserving by design: a Bloom filter on the device, then a Private Information Retrieval (PIR) query, sent through Apple's Oblivious HTTP relay, to a server the developer runs. The app "does not execute in the filtering path and has no access to traffic."

It would add full-URL matching (`reddit.com/r/…`, not just `reddit.com`), which DNS can't do. But:

- **The server is fixed in the app.** The PIR service and Privacy Pass issuer URLs go in the app's Info.plist (enforced from iOS 27.3), are tied to the bundle ID by a DNS TXT record, and are validated by Apple before release. A self-hosted instance can't plug in its own, so **the Faro project would have to run one PIR service for every Faro user.** It would learn nothing about the queries (PIR plus OHTTP), but it would still be the first project-run service a client depends on, which ARCHITECTURE.md §1 says the project doesn't operate.
- It needs Apple's capability approval for the OHTTP relay and a separate `url-filter-provider` entitlement.
- Engines that don't use WebKit or URLSession are covered only if they opt in.

**Recommendation:** ship Phase A and B without it. Decide in §19 whether a content-blind, project-run PIR service is acceptable. If it is, add it as layer 3 in Phase C, watched by layer 2 like the others.

---

## 9. Choosing what is blocked

- **At setup**, the defaults are: adult (both layers), Faro protected from deletion, explicit media blocked, automatic time. Setup doesn't ask about the optional extras. They are on the **Choices** screen, one tap from the status screen: gambling, chosen apps or categories, chosen sites, App Store rating.
- **Tightening** takes effect at once and is a normal-urgency `settings_change`. Allies can switch these notifications off.
- **Loosening** (removing a category, app or site, or switching a default off) takes effect **after a delay**, 24 hours by default. Allies are told when it is asked for and again when it takes effect, and the member can cancel in between. The delay is the member's own setting (24 to 72 hours; settings saved when 0 was allowed read as 24). Changing it is itself a loosening when it gets shorter. Computers have the same rule ([BLOCKING.md §7](BLOCKING.md#7-applying-a-list-on-the-device)), in shared Rust (`faro_core::loosening`), and the iPhone now runs it too, through `faro-mobile` (IOS-1, IOS-3; §9, "The web list joins the Choices"). On a phone, a short pause between the urge and the setting is most of what makes blocking work.
- **How it is kept.** A loosening is stored as pending with its `takes_effect_at`, in the app group. Whichever of the app, the monitor and the tunnel runs first after that time applies it. The monitor can't link the core, so it leaves a request that the app or the tunnel turns into the `settings_change` event. Waiting loosenings are applied to the settings as they are by then, and asking for something else on the same setting cancels the waiting one (with an event). A cancel that comes after the time is too late. Setting the clock back keeps a loosening waiting. Setting it forward is for the automatic date and time requirement (§6.2) and the instance's clock-skew alert to catch.
- **The tunnel's copy.** The choices are also written into the tunnel's `providerConfiguration`, which it can read before the first unlock, so an opted-in gambling block holds from the first lookup. A copy only changes when the app runs, so each carries a generation number and the tunnel takes the newer one (the configuration when they tie).
- **Allies can't change anything** (§4 principle 5). They can only see it.

### The web list joins the Choices

**Decided 2026-12-12. The Rust is built and tested (IOS-1, IOS-2); the Swift is written (IOS-3, IOS-4) but not compiled or run on a device yet:** [#323](https://github.com/faro-project/faro/issues/323), [BLOCKING.md §15](BLOCKING.md#15-rollout) phase C. Before this a member with computers had two lists: the web one ([BLOCKING.md §6](BLOCKING.md#6-the-block-list-document)), which the iPhone ignored, and the Choices screen, which computers can't see. Each bullet says what is built.

- **A union, not one list. Built (IOS-2 in Rust, IOS-4 in Swift).** The phone makes an inbox key (its X25519 secret is one more `KeyStore` item in the Keychain, `device-inbox-key`, next to `DEVICE_KEY`; deleted at enrollment and with the other keys), signs it with the device key and publishes it (`PUT /v1/devices/self/inbox-key`), and fetches and checks the web list through `faro-mobile` (`crates/faro-mobile/src/block.rs`), with the code computers use: `faro_client::block` to fetch, `faro_core::blocklist::BlockState` to open it with the inbox key, verify the signature under the member key pinned at enrollment and judge the version against the checkpoint (a rollback, an equivocation or a fork is refused and the list in force kept). Nothing in `faro-mobile` checks a list itself. The app syncs at launch with `force` (the key published again and the list fetched, as a computer does at start), and the tunnel after every heartbeat, which names the latest version (`FaroCore::sync_web_list`); the tunnel steps the waiting unblocks every minute (`web_list_tick`). Heartbeats carry `block_list_applied`. The tunnel's filter takes the union (`union_filter_config`): blocked sites are the web list's sites and the phone's chosen sites (the web list's first, so a phone list at the filter's 10,000 limit can't push them out), categories are both lists' categories, and allowed sites are the web list's only (the phone's own `allowedDomains`, which no screen sets, no longer reach the filter; Screen Time still gets them). The order of checks is the filter's own ([BLOCKING.md §5](BLOCKING.md#5-what-a-member-can-block)). The phone's half reaches the tunnel as before (`filter.json` and `providerConfiguration` with a generation number). The web list's half is read from the core's database whenever the tunnel can open it (`FaroCore::web_filter`, no key needed), and before the first unlock from a copy the app writes into `providerConfiguration` with its version (`webFilter`, `webListVersion`). A refused list, or an inbox key the instance won't take, is a warning on the Choices and status screens, not an alert, as on a computer. A saved state that was removed (next to a signed inbox key), edited or can't be read starts over and is recorded once as an `integrity_failure` (`block list state: …`, the desktop's components).
- **What stays on the phone.** Everything Screen Time holds: chosen apps, app categories, web domains and their categories (all opaque tokens the web app can't name), explicit media, protection from deletion, automatic time and the App Store rating.
- **The Choices screen stays. Written (IOS-4).** Its rows keep working and say they are for this iPhone. It gains a read-only section, **From your web list**: the version this phone has, how many sites and which categories, the list's delay, each unblock that waits with its changes and an estimated time ("Unblocks around …", or paused after a restart until the instance is reached), any warning, and a link to the web app's Blocking page (`WebListStatus::web_page_url`). Changing the web list happens there, never here. The status screen says how many web list unblocks wait, and the problem report counts them (never a site).
- **Two delays, and the longer one wins for a site on both lists.** The phone's own delay (`ios.delay_hours`) governs the phone's own choices, on the wall clock. The web list's delay (`delay_secs` in the list, 24 to 72 hours; a shorter one in a saved list is read as 24) governs the web list, on the boot clock as on a computer: `faro_core::loosening::DelayClock` over `faro_platform::apple_boot_clock` (`mach_continuous_time`, which counts sleep, and `kern.bootsessionuuid` as the boot id), so setting the date changes nothing, and after a restart of the phone the wait pauses until the instance's time is seen again and is credited only as far as the wall clock and the instance agree. Whether the iPhone sandbox lets the tunnel read `kern.bootsessionuuid` is **not confirmed**; if it doesn't, every reading counts as a restart and the wait is credited only through the instance's times (slower, never sooner). A site named on both lists stays blocked until it has left both, so it waits for the longer one. BLOCKING.md P4 says one delay is shared by all of a member's devices. That is how the web page shows it, and the phone's own delay is the one thing the web page doesn't set. Whether the phone's own delay should follow the web's is the first open question in §19.
- **The state machine moves to Rust. Built (IOS-1, IOS-3); the Swift is not compiled or run on a device yet.** `faro-mobile`'s `loosening` module runs `faro_core::loosening` with the `ios.*` rules, pure over the saved text (`ios_submit`, `ios_apply_due`, `ios_cancel`, `ios_waiting`, `ios_claim_events`, `ios_complete_events`, `ios_release_events`, `ios_diff`), and `FaroKit`'s `ChoicesStore` keeps the files and the lock and calls it through a `LooseningEngine` (`Shared/LooseningLink.swift`), because FaroKit can't link the core. `PendingState`, `ChoiceDiff` and `SettingOp` are gone. Allowed sites are still not compared (the one thing of the next bullet not built). Below is the design as decided. `PendingState`, `ChoiceDiff` and `SettingOp` go. `faro_core::loosening` replaces them through `faro-mobile`, with the `ios.*` rules for the phone's choices (the core already holds them, under the same keys the phone sends now, so the web app's `ios-settings.ts` and the feed change nothing) and the `block.*` rules for the web list. The Rust side is pure: it takes the saved state and the time and returns the new state and the events to send. **The store and its `flock` stay in Swift** (`ChoicesStore`), so the app, the tunnel and the monitor still share it as they do now. The clock for the phone's own choices stays the wall clock, as above: a change keeps the clock it was asked for under. The web list's waits use the boot clock (the bullet above).
- **Two behaviours change.** Allowed sites become a loosening (`ChoiceDiff` skips them today, [BLOCKING.md §5](BLOCKING.md#5-what-a-member-can-block)). And the monitor extension no longer applies a due change, because it can't link the Rust core (it has 6 MB). The app or the tunnel applies it, and the monitor re-applies the Screen Time store from the settings file as it does now. How soon the Screen Time store follows a due change when the app isn't opened is **not confirmed**.
- **Delays already waiting on a phone. Built (IOS-1, IOS-3).** Any step reads an old `pending.json` (`ios_pending_is_old_format`), converts it in memory and the store keeps the old file as `pending.json.v1`; what can't be converted is cancelled with an event and the Choices screen says so (`migration-notice.json`). Tested with `crates/faro-mobile/tests/fixtures/pending-v1.json`, written by hand in `JSONEncoder`'s form, not by a real build. The design: the first start of the new build, in the app or the tunnel, whichever runs first, under the same lock: read `pending.json` and `settings.json` once; turn each waiting change, and each `settings_change` request not yet sent, into the Rust state, keeping its `requested_at`, `takes_effect_at`, `delay_secs` and changes; write the new state; keep the old file as `pending.json.v1` until the next release. A change already due applies at the first check, as it would have. A change that can't be converted is **cancelled, with a `cancelled` event**, so a failure blocks and never unblocks; the Choices screen tells the member it has to be asked for again. A request waiting to be sent stays queued, so allies still hear of it. The tests use a file written by the Swift code. The old format and the Rust one have the same shape (`version`, `items`, `events`) but are not confirmed to be the same bytes, so nothing reads one as the other.
- **The urgency** of an unblock request is already urgent on the phone (`faro-mobile`'s `settings_change_urgency`, BLOCKING.md P1).
- **Needs Xcode** for the Swift parts. The Rust parts don't.

---

## 10. Tamper evidence

### 10.1 Liveness without push

The instance's liveness monitor is the backstop, exactly as on desktop. iOS heartbeats come from the **packet tunnel provider**, the one process that runs continuously:

- every 5 minutes while the phone is awake, using the existing `Heartbeat` message, signed under `faro/heartbeat/v1`;
- `state: sleeping` from the provider's `sleep` callback, and a fresh heartbeat on `wake`;
- from the app too, whenever it runs (foreground, or the `BGAppRefreshTask` `org.faro-project.ios.heartbeat-upload`, which iOS runs when it chooses, at best every 15 minutes), so a phone whose tunnel is off still checks in and the tamper event from §10.2 gets uploaded.

Events are uploaded where they are recorded, not left for a later tamper: the provider ends each round of its timers (the minute, the heartbeat, the 10-minute flush, `wake`, `sleep`, `start`, `stop`; `TunnelRounds` in `FaroKitApp`) by uploading whenever the outbox holds an event or a report, so an upload that failed is tried again the next minute. The app uploads after saving or cancelling a choice, and its screens say "your allies will be told" rather than "were told" while the outbox still holds the event. The core runs one upload at a time per process.

**No push notifications.** APNs needs a key tied to the app's bundle ID, which only the project holds, so a self-hosted instance couldn't send them without a project relay. Nothing in this design needs the instance to wake the phone.

### 10.2 Signals

| Signal | Detected by | Urgency | Ally sees |
|---|---|---|---|
| No heartbeat for longer than the grace period | Instance | urgent | "iPhone-X hasn't checked in for 3h", with the last state |
| Screen Time access revoked (`authorizationStatus` no longer `.approved`) | Tunnel provider on each wake and every minute; the monitor extension on each callback; the app on launch (spike S6: readable from the tunnel?) | urgent | "Screen Time protection is off on iPhone-X". Faro can now be deleted |
| DNS filter off: the VPN switched off, On Demand off, another VPN connected, or the profile deleted | The tunnel, when it is stopped: the stop reason gives the cause. Monitor extension: the tunnel's "alive" timestamp in the app group is older than 20 min while the phone is in use (`unknown`). The app: `NEVPNManager` status on launch | urgent | "Faro's web filter is off on iPhone-X" |
| The "faro" ManagedSettings store found cleared or changed while authorization stands | Monitor extension or app, when re-applying | urgent | "Faro's Screen Time settings were changed" |
| Protection loosened through Faro (§9) | App | normal (when asked for and when applied) | "Gambling sites will be unblocked on iPhone-X tomorrow at 21:04" |
| Leaving Faro on purpose (§12) | App | urgent (`goodbye`) | "Faro was removed from iPhone-X" |
| Chain gap, invalid signature, upload stall | Instance | urgent | As on desktop |
| Clock changed | Core, against the instance's clock only: each heartbeat's answer and the `Date` header of uploads. The desktop service also compares its own wall and monotonic clocks, which the phone doesn't | urgent | As on desktop. Rare with automatic time required |
| Restored from a backup onto another phone | Nothing in the app group is backed up (the core's database, the counters, the tamper book and the settings are all marked excluded), and the keys are `ThisDeviceOnly`, so the new phone has neither and enrolls as a new device. A database that does come back without its device key (an older build's backup) is cleared when the app or the tunnel first opens it, so the phone can enroll again; the setup screen says why it is starting over. The old phone goes silent. A phone put back to an older copy of its own state (a same-phone restore with the keys) keeps its keys, and moves its chain past the instance's head with a declared gap (PROTOCOL.md §3.2). | urgent (old device's missed check-in); member approval for the new one | "iPhone-X hasn't checked in"; "New device iPhone-Y is waiting for approval" |
| DoH resolver connections dropped, unknown VPNs, a jailbroken phone | Tunnel provider / app | none (context) | Listed in the report |

Each layer is watched by another (§4 principle 2): the tunnel watches Screen Time, the monitor extension and the app watch the tunnel, and the instance watches the phone as a whole. **Deleting Faro** takes revoking Screen Time first (because of `denyAppRemoval`), which the tunnel reports before it disappears with the app.

How the watchers work together:

- **One book.** The monitor extension can't link the Rust core, so no watcher records an event itself. Each one writes what it saw to a small file in the app group (`tamper.json`, FaroKit's `TamperLedger`, changed under a `flock`), and the app or the tunnel, the two that link the core, turn the queued requests into urgent `tamper` events and upload them. Before the first unlock, or before approval, the requests wait in the file.
- **One cause, one signal** (ARCHITECTURE.md §3.7). A layer reported off is not reported again, whatever the cause seen later, until a watcher has seen it on again: the tunnel running, Screen Time read as approved, the store read back intact.
- **Screen Time readings.** A reading of "not approved" is believed only after a second one a few seconds later (a process that has just started can read a status that hasn't loaded yet), and only from a process that has read it approved before. If the tunnel can't read the status at all (spike S6), it reads "not determined" from the start and never reports; the monitor extension and the app, which can, report instead.
- **The tunnel's markers.** The tunnel touches `tunnel_alive` every minute while the phone is awake and its DNS settings apply, and `tunnel_resting` when the phone goes to sleep or the tunnel stops for a reason that isn't the member's (no network, an app update). A quiet `tunnel_alive` after `tunnel_resting` isn't the filter being off, for up to 12 hours: a tunnel resting longer than that is judged off (`unknown`). The 20-minute threshold is against the marker, which is written every minute, so it doesn't depend on how often the monitor runs; what a dropped monitor callback changes is how late the check runs, at most one backbone window (§6.3). The app, which runs in front of the member, doesn't take "enabled with On Demand but not connected" as waiting once `tunnel_alive` is over 20 minutes old and the phone has a network: that is `unknown` too.
- **Causes.** A stop the tunnel sees gives the cause directly: switched off in Settings is `vpn_disconnected`, another VPN taking over is `other_vpn`, the configuration deleted is `profile_removed`. The app reads Faro's VPN configuration on launch: missing is `profile_removed`, another VPN connected is `other_vpn`, disabled is `vpn_disconnected`, Connect On Demand off is `on_demand_off`. Enabled with On Demand but not connected is a phone waiting for a network, not tamper. The monitor extension can't see the configuration and says `unknown`.
- **Context.** `doh_dropped` (the tunnel counts packets to the known encrypted-DNS resolvers that it drops), `other_vpn` (from the interfaces the system's proxy settings list) and `jailbreak_suspected` (well-known files, and whether the app can write outside its sandbox) are recorded for the daily report, at most once an hour each. They are never alerts.
- **Clock.** The core compares the phone's clock with the instance's on each heartbeat and with the `Date` header of its uploads, as the desktop service does (ARCHITECTURE.md §3.6), and records one `clock_manipulation` per skew.

### 10.3 Known gaps

- **Throttled Screen Time callbacks.** Monitor callbacks can be late or dropped. The backbone (§6.3) means a dropped callback delays the checks by at most one 80-minute window, and the instance's heartbeat check doesn't depend on them.
- **A tunnel that dies asleep.** If the tunnel is killed while the phone sleeps and On Demand doesn't bring it back, its last marker says "resting", so the monitor reports it only once that is 12 hours old. The app does on its next launch (20 minutes after the last `tunnel_alive`, with a network), and the tunnel's heartbeats stop, so the instance reports a missed check-in.
- **Revoking and deleting while offline.** If the member goes offline (airplane mode), revokes Screen Time, then deletes Faro, the tamper event never leaves the phone. Allies get a missed check-in after the grace period instead. Same as unplugging a laptop's network on desktop.
- **Power.** A switched-off phone looks like a silent one, with the last state attached.

---

## 11. What allies see

An iPhone appears in the member's reports next to their computers, marked as blocking rather than watching:

- **Protection status timeline:** when each layer was on, and every loosening and tamper event.
- **Blocked lookups by category per day**, from layer 2. Adult and gambling hosts are listed (only the host, like desktop's `scheme://host/`), grouped and counted.
- **Blocked apps opened:** a count from the shields, with no app names (§2).
- **Flags.** One blocked lookup isn't intent: link previews, ads and prefetching make lookups the member never saw. A **burst** is, so `blocked_burst` becomes a `flag` event with explainable reasons (`dns:adult ×6, 4 hosts, 3 min, screen on`), rated `medium`, which maps to `urgent` by default (ARCHITECTURE.md §14). The thresholds go next to the desktop ones and follow the same "lower only" rule for development builds.
  - **Screen on** comes from the tunnel's view of the device: it is true from `wake` and false from `sleep`, the only two things a packet tunnel is told. A phone that is awake counts as having its screen on, so lookups made while it sleeps (background refreshes) never count toward a burst. The label says "screen on" because of that.
  - **Development builds** can lower the thresholds (6 lookups, 3 domains, a 10 minute cooldown) with a `dev_thresholds.json`: each value must be at least 1 and at most its default, and the window can't be touched. A release build ignores the file, and a refused file changes nothing (docs/DEVELOPMENT.md).
  - **The reason holds counts only**, never a host. Hosts are in the blocked summaries.
- **The daily report** has an iPhone section built on the device from the same facts: when each layer was on (Screen Time can be `unknown` when the tunnel can't read it), blocked lookups per day with the adult and gambling hosts, shield counts per day, and loosenings asked for, applied or cancelled. There is no activity timeline and no screen checks, and bursts appear as flagged moments.
- **Limits, stated plainly in the report:** "Faro on iPhone blocks; it doesn't see the screen. It can't block sites reached through some private DNS services or apps."
- **No thumbnails, ever.** There are none to send.

The instance's view is unchanged: ciphertext, signed headers with urgency, and heartbeats. The new event bodies are encrypted like the rest.

### Reach out

The status screen has a **Struggling?** section at the top, shown once the phone is enrolled and approved (and not leaving). **Reach out** tells the member's allies, in one tap, that they are reaching out: `FaroCore::reach_out` sends `POST /v1/devices/self/reach-out` (PROTOCOL.md §11.5), the content-free reach out the web app sends without keys, with the same 3-an-hour limit.

- **A confirmation first.** An urgent alert must not go out on a stray tap: "Reach out to your allies?", with **Reach out**, **Choose who, or write a message** and **Cancel**. The middle one opens the web app's Reach out dialog (`{instance}/?reach-out`, `CoreStatus.reach_out_web_url`) and sends nothing.
- **Once, never retried.** One tap is one request. If the answer is lost the core reports `Unreachable` ("Nothing was sent. Try again…"), and the member decides whether to tap again, so a lost answer can't alert everyone twice.
- **Off the main thread.** `AppModel.reachOut` calls the core on a detached task, with the button disabled and a progress indicator meanwhile.
- **The result** appears under the button and is announced for VoiceOver: sent (with how many allies were told), no allies, too many in the last hour, not approved, not allowed, or unreachable. The words live in `FaroKitApp/ReachOutText.swift`, with unit tests.

### Problem report

**Decided 2026-12-12. The code is written (RPT-3, RPT-5) but the Swift has not been compiled or run on a device.** **Settings → Report a problem** lists what a report holds, shows it in full on request, and only then writes a zip and opens the share sheet. Faro sends nothing itself. The same design serves Android: [PARITY.md §6](PARITY.md#6-the-problem-report-on-phones) says what it contains, what it never contains and how it leaves the phone. On the iPhone the report reads the app group's markers and counts (never the Choices lists or Screen Time selections) and the core's log: each of the app and the tunnel writes its own rotating `info` file in the app group (`core/processes/<app or tunnel>/logs/faro-core.log`, `faro-mobile`'s `logging`, started by `CoreLink.open`), and the report holds both. `FaroCore.problemReport` builds the report; `Faro/ReportView.swift` shows the summary and, on request, everything, and shares the zip with `ShareLink`, which writes it to the temporary directory only then. The facts' text is `FaroKitApp/ProblemReportText.swift`. The file is deleted when the screen closes and at the next start if it is over an hour old. Not yet in the report: when the phone last uploaded and last sent a heartbeat (the core doesn't keep either). The iPhone parts are RPT-3 and RPT-5. [BETA.md §4.6](BETA.md#46-on-an-iphone) has a `[TO FILL IN]` for it.

---

## 12. Consent and never invisible

- **Visible on the phone:** the VPN indicator in the status bar while the filter runs, Faro under Settings → Screen Time, and Faro's shield wording on every block.
- **The monthly notice** (ARCHITECTURE.md §12) is a local notification that opens a screen listing the allies and the instance. iOS has one user per phone, so there are no other accounts to tell.
- **Setup explains the cost** in plain words: other apps can't be deleted while Faro is protecting itself, the phone can't run another VPN at the same time, Private Relay is turned off.
- **Leaving is allowed and never silent.** Settings → **Leave Faro** sends `goodbye` (urgent, tamper-class), lifts `denyAppRemoval`, clears the store, removes the VPN profile and tells the member they can now delete the app. Revoking Screen Time in Settings works too, and gets reported (§10). The order keeps it visible: the app first checks that the instance can be reached, and if it can't (offline), nothing changes and the member is told so and can try again. Once the goodbye is written, the phone records and sends nothing else (a heartbeat after a goodbye would tell the instance the phone is back), and only when the instance has acknowledged it does the app lift anything. The device keys are deleted from the Keychain at that point.
- **Who Faro reports to.** The notice screen lists the allies from the recipient manifest the member signed, so the instance can't add anyone to it. Each ally is shown by the name the member signed into the manifest (PROTOCOL.md §5.1), so the instance can't change what an ally is called either, and by the safety code of the member's signing key and theirs: the same code the web app's Allies page shows under **Safety code** beside the ally's name, before and after the approval. An ally who accepted with the member's private link may have been approved without comparing it (PROTOCOL.md §5.3); the two can compare it at any time, from this list or from that page. A manifest signed before names were added (format 1) holds keys only: those allies are shown as "Ally 1", "Ally 2" and so on, with their codes, until the member's next change to their allies. If the phone refused a manifest (a rollback, a fork, a bad signature) or couldn't fetch one, the status screen and this list say so and tell the member to check their allies in the web app (PROTOCOL.md §5.1); the phone keeps using the last list it accepted. The monthly notification itself says how many allies and which instance, not their names, because it can show on the lock screen.
- **Optional: an ally holds the Screen Time passcode.** Some allies do this. It makes Screen Time settings changes need the ally, and it may make revoking Faro's access need the ally too (spike S1). Faro doesn't set it up, ask for it or rely on it. It conflicts with "members can always leave", so it stays the member's and ally's own arrangement, and the ally guide describes it with that caveat.

---

## 13. Code layout

```
apps/ios/                  the Xcode project's sources (SwiftUI), generated into Faro.xcodeproj by XcodeGen (project.yml)
  Faro/                    the app: enrollment, setup, settings, status, Leave Faro
  FaroTunnel/              NEPacketTunnelProvider: DNS filter, heartbeats, Screen Time watch
  FaroMonitor/             DeviceActivityMonitor: re-apply settings, watch the tunnel (6 MB)
  FaroShield/              ShieldConfigurationDataSource
  FaroShieldAction/        ShieldActionDelegate
  FaroKit/                 a Swift package: FaroKit (Foundation only, so the 6 MB extensions can use it: the app group's layout, the settings file, counters, markers and ledgers)
                           and FaroKitApp (the rest: Leave Faro, setup, enrollment, VPN and context checks; only the app
                           and the tunnel link it), with the XCTests
  ScreenTime/, Shared/     code shared by the app and its extensions (the enforcer, the core link, the tamper link)
  build-rust.sh, build-domains.sh, build-notices.sh, build-update-root.sh   the build steps CI runs
crates/faro-mobile/        UniFFI bindings over the Rust core, built as an XCFramework (block.rs: the web list; loosening.rs: the phone's own delay)
crates/faro-dnsfilter/     the DNS filter engine the tunnel links (shared with computers and Android)
```

- **Rust reused through `faro-mobile`:** `faro-proto` and `faro-crypto` unchanged; `faro-core`'s writer, hash chain, outbox, urgency and report builder; `faro-client`'s instance client, enrollment, uploads and heartbeats, which the desktop service uses too; `faro-update` for data bundles; `faro-detect`'s `domains` module only, behind a feature that leaves out the image pipeline and ONNX; `faro-dnsfilter` for the filter engine. `faro-platform` gets an iOS implementation of only the traits that make sense (clock, device identity, and the boot clock, `apple_boot_clock`, shared with the Mac's `faro-platform-macos`). The capture traits stay unimplemented. `faro-core`'s `blocklist` and `faro-client`'s `block` fetch, open and check the web list, as on a computer.
- **TLS.** `faro-client` verifies the instance's certificate through the Security framework (`SecTrust`, via `rustls-platform-verifier`), so the phone trusts what iOS trusts: the system roots, and a root the member installed in a configuration profile and turned on under Settings → General → About → Certificate Trust Settings (an instance on a private CA). The OS-store lookup the computers use finds no certificates on iOS (docs/DEVELOPMENT.md, "HTTP and TLS"). A certificate that doesn't verify is `FaroError.Certificate`, not a network error.
- **One chain, several processes.** The tunnel, the app and (indirectly) the extensions all produce events. The outbox and chain live in one SQLite database in the app group container. Each append is an exclusive transaction, so `seq` and `prev_hash` stay strict across processes. The 6 MB extensions never link Rust. They write counters and requests to small files, and the tunnel or app turns those into events.
- **No backups.** Everything in the app group (the database, the counters of blocked hosts, the tamper book, the settings) is marked excluded from iCloud and computer backups, so none of it leaves the phone that way (§3 goal 3).
- **Keys** (the device key, the device token and the inbox key the web list is sealed to) live in the Keychain under a shared access group, `kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly`. The Secure Enclave can't hold Ed25519, so the keys are software keys, as on macOS today. Before the first unlock after a reboot the tunnel filters but can't sign, and it sends its first heartbeat after unlock.
- **Swift does the iOS parts:** FamilyControls, ManagedSettings, DeviceActivity, NetworkExtension, the UI, and DNS packet parsing in the tunnel (or in Rust, behind the same FFI, whichever spike S4 says is cheaper).

---

## 14. Enrollment, distribution and updates

- **Enrollment** uses the same link and QR code as desktop (`faro://enroll?i=…&c=…&m=…&s=…`). The app registers the `faro` URL scheme. A universal link isn't possible, since every instance has its own domain. The app fetches `/.well-known/faro`, shows the instance name, pins its key, and the member approves the new device as on desktop: with no comparison when the link carried its secret `s` and the web app accepts the proof (PROTOCOL.md §5.3), else after comparing the fingerprint. A refused code says that someone else may have used it, and to remove any device the member doesn't recognise. The waiting screen's words follow which it was (`FaroKitApp/ApprovalText.swift`; written, not yet compiled or run on a phone). Setup then walks through Screen Time authorization and the VPN permission prompt.
- **Distribution:** App Store and TestFlight only. One build for every instance (§3.8). The project's Apple Developer account must be an organization (§2).
- **Entitlements to request before the beta** (status: none is known to be approved; see the top of this page): Family Controls distribution for the app and each of the four extensions, Network Extension `packet-tunnel-provider`, and App Groups. The App Review notes explain the self-hosted model and include a test instance.
- **Updates:** the App Store updates the app. The domain bundle updates through the instance mirror with project-signed metadata (§7.2), so invariant 5 holds: the instance can delay a list but can't forge one.

---

## 15. Server, protocol and web app changes

Small, and none of them gives the instance new visibility:

- **Device platform `ios`** in enrollment and the device list, with its own name pattern ("iPhone-X") and the "blocks, doesn't watch" label.
- **New tamper reasons**, all tamper-class (`notify::policy::is_tamper_class`, ARCHITECTURE.md §5.4): `screen_time_revoked`, `filter_off`, `settings_cleared`. They are `TamperSignal` variants inside the encrypted body of an ordinary `tamper` event, so `EventKind::min_urgency()` already floors them at `urgent` and the instance can't tell them apart. Its alert emails stay content-free, as for every tamper event. The iPhone wording in §10.2 ("Ally sees") is rendered by the web app after decryption. Documented in PROTOCOL.md §3.4.
- **New encrypted body types:** `blocked_summary` (category and host counts per bucket) and `shield_summary` (counts). They are ordinary `capture`-class events, so the header urgency is `none`.
- **`blocked_burst` flags** use the existing `flag` kind and urgency mapping.
- **`settings_change` bodies** gain the pending-loosening fields (requested, takes effect, cancelled).
- **Web app:** the iOS device card, the report sections in §11, and the iPhone wording for each tamper signal ("Faro's web filter is off on iPhone-X"), shown in alerts and reports after decryption, never in emails.
- **Liveness:** the grace period per device stays the instance's setting. Phase A measures real phones to see whether iOS needs its own default (§19).

---

## 16. Rollout

| Phase | Contents | Exit |
|---|---|---|
| **Where it stands (2026-11-29)** | The code for phases A and B is in the tree (the chosen apps, categories and sites, the loosening delay, blocked counts and `blocked_burst` flags, and domain bundle updates are all built). Phase 0 is not done, and neither is any App Store or TestFlight release | |
| **0: Spikes** | S1 to S8 (§17), on real phones (the Simulator can't run Screen Time authorization or the monitor extension) | Every spike answered and this doc updated to v0.2 |
| **A: Beta** | Layer 1 defaults, layer 2 with the packaged list, heartbeats, the tamper signals in §10.2, enrollment, Leave Faro, the status timeline in reports | TestFlight with the pilot instances (BETA.md) |
| **B** | Chosen apps, categories and sites; the loosening delay; blocked counts and `blocked_burst` flags; domain bundle updates over the channel; App Store release | Public release |
| **C** | The web list and the shared loosening (IOS-1 to IOS-4, below); the problem report (RPT-5); layer 3 (URL filter) if §19 approves it; iPadOS | One list for every device |

### Phase C tasks

Decided 2026-12-12. Each is sized for one agent in one session. **Model:** Opus for blocking, keys and anything security-sensitive, Sonnet for screens and glue, Haiku for guides. Task IDs are used in [PARITY.md](PARITY.md#83-index-of-every-task). Issue [#323](https://github.com/faro-project/faro/issues/323) holds IOS-1 to IOS-4 as one issue, to be split. Its rule stays: the work goes into the `blocking` integration branch, and the Swift parts need Xcode. The design is §9, "The web list joins the Choices".

**IOS-1: The shared loosening through `faro-mobile` (Rust only). Built 2026-12-12** (`crates/faro-mobile/src/loosening.rs`, tests in `crates/faro-mobile/tests/loosening.rs`; the fixture is hand-written, so a file from a real old build is still to try).
- *Do:* UniFFI functions over `faro_core::loosening` with the `ios.*` rules: submit a draft, apply what is due, cancel, claim and settle events, all pure over the saved state as a string. A function that imports the Swift `pending.json` and `settings.json` (§9, "Delays already waiting"). The ported Swift tests (`ChoicesTests`, `PendingChanges` cases) must pass in Rust, plus one that reads a fixture file the Swift code wrote.
- *Depends on:* #312. *Files:* `crates/faro-mobile/src/loosening.rs` (new), `lib.rs`, `types.rs`, `crates/faro-mobile/tests/`. *Model:* Opus.
- *A person confirms:* nothing on a device. IOS-3 does.

**IOS-2: The inbox key and the web list in `faro-mobile` (Rust only). Built 2026-12-12** (`crates/faro-mobile/src/block.rs`, unit tests in `src/block/tests.rs`, tests against the real instance in `tests/web_list.rs`; the boot clock moved to `faro-platform`'s `apple_boot_clock` so the Mac and the iPhone share it).
- *Do:* make and keep the inbox key (a `KeyStore` item), publish it, fetch the sealed list, open and check it against the pinned member key and its checkpoint, and keep the applied version for the heartbeat (`block_list_applied`). A function that builds the tunnel's `FilterConfig` as the union of the web list and the phone's choices, with tests for the order of checks (allowed sites, categories, a site on both lists).
- *Depends on:* #316. *Files:* `crates/faro-mobile/src/{block,keys,dnsfilter}.rs`, tests. *Model:* Opus.
- *A person confirms:* nothing on a device. IOS-4 does.

**IOS-3: The Choices on the shared loosening, with the migration (Swift). Written 2026-12-12, not compiled:** no Xcode on the machine it was written on. Needs a build, `swift test` and the device check below.
- *Do:* `FaroKit`'s `PendingChanges.swift` and `Choices.swift` keep the store and its lock and call IOS-1 for every step; delete `PendingState`, `ChoiceDiff` and `SettingOp`. The monitor stops applying due changes (`apps/ios/ScreenTime/ScreenTimeEnforcer.swift` calls `applyDue` today). The migration runs at the first start. The XCTests are ported or deleted with the code they tested.
- *Depends on:* IOS-1. Needs Xcode. *Files:* `apps/ios/FaroKit/Sources/FaroKit/{PendingChanges,Choices,FaroSettings}.swift`, `apps/ios/ScreenTime/ScreenTimeEnforcer.swift`, `apps/ios/FaroKit/Tests/`, `apps/ios/Faro/ChoicesView.swift`. *Model:* Opus.
- *A person confirms:* on a real iPhone, with a loosening left waiting by the **old** build: install the new build; it still waits, applies at its time and not before, and allies get the same events. Cancelling still works. Setting the clock back keeps it waiting. After a due change, the Screen Time store follows without the app being opened, and how soon.

**IOS-4: The tunnel takes the union, and the Choices screen shows the web list (Swift). Written 2026-12-12, not compiled:** no Xcode on the machine it was written on. Needs a build, `swift test` and the device check below. The tunnel (`PacketTunnelProvider`: `syncWebList` after each heartbeat, `webListTick` every minute, `TunnelRounds`), the app (`AppModel`: sync with `force` at launch, the web list in the VPN configuration's copy), `TunnelConfig`, `ChoicesView`, the status screen, `WebListText`, `ChoiceText` and the problem report.
- *Do:* the tunnel and the app use IOS-2's `FilterConfig`; the app fetches the list at launch, and the tunnel on its heartbeat; the **From your web list** section; the heartbeat carries `block_list_applied` so the web app shows a lag.
- *Depends on:* IOS-2, IOS-3. Needs Xcode. *Files:* `apps/ios/FaroTunnel/`, `apps/ios/Faro/ChoicesView.swift`, `apps/ios/FaroKit/Sources/FaroKitApp/ChoiceText.swift`, `apps/ios/Shared/`. *Model:* Sonnet.
- *A person confirms:* with one site on the web list, a real iPhone refuses it in Safari and in another app within a few minutes; removing it waits the web list's delay; the web app shows the phone's list version; a site on both lists stays blocked after leaving one; before the first unlock after a reboot the tunnel still blocks what the last list said.

**IOS-5: The docs. Done 2026-12-12** for what IOS-1 to IOS-4 built: §9, §13, PROTOCOL.md (§12.3, the iPhone's inbox key, `block_list_applied` and the pending fields) and BLOCKING.md §2 and §15. What a device shows may still change them.
- *Do:* revise §9 and §13 to what was built, PROTOCOL.md (the iPhone's pending fields and the inbox key), and BLOCKING.md §2 and §15.
- *Depends on:* IOS-3, IOS-4. *Files:* `docs/IOS.md`, `docs/PROTOCOL.md`, `docs/BLOCKING.md`. *Model:* Haiku.

**The problem report** is RPT-1 to RPT-3 and RPT-5 in [PARITY.md §8.1](PARITY.md#81-the-phone-problem-report), and RPT-5 is the iPhone screen. The design is [PARITY.md §6](PARITY.md#6-the-problem-report-on-phones).

---

## 17. Spikes: what to confirm on a device first

These are facts the design depends on that Apple's documentation doesn't settle. Each must be checked on a physical phone running the current iOS release before Phase A starts.

| # | Question | If the answer is bad |
|---|---|---|
| S1 | Revoking `.individual` authorization: does it need Face ID or the passcode, is it covered by a Screen Time passcode if one is set, and does it clear every store at once? | Adjust §6.1 and §12. The tamper signal still holds. |
| S2 | `webContent.blockedByFilter`: the cap on hand-listed domains in `.auto` and `.specific`, and whether it applies to non-WebKit engines in the EU and to in-app browsers. Does Limit Adult Websites still turn off Safari Private Browsing? | Layer 2 already covers these. Correct §6.2 and §11. |
| S3 | Does `denyAppRemoval` also stop offloading (Settings → General → iPhone Storage) and automatic offload? | If not, report an offload as `filter_off` (the tunnel goes with the app's binary). |
| S4 | Packet tunnel memory limit and steady-state use with the FST loaded. Battery cost of DNS-only routing over a day. | Shrink the bundle per platform, or parse DNS in Swift. |
| S5 | With Private Relay on, do the `mask.icloud.com` answers reliably turn it off for Safari lookups while the tunnel runs? | Ask the member to turn Private Relay off at setup and report it as context. |
| S6 | Can the tunnel extension read `AuthorizationCenter.shared.authorizationStatus` and the "faro" store? | Fall back to the app on launch plus a monitor-extension marker file. Detection gets slower. |
| S7 | `NEURLFilter`: can the member switch it off, and is that visible to the app? | Only matters for Phase C. |
| S8 | How reliably does the 15-minute DeviceActivity schedule fire on iOS 27 under normal use? Does the 80-minute backbone (§6.3) fire when the chain doesn't? | Shorten the backbone windows, or lengthen the staleness threshold in §10.2. |

---

## 18. Considered and left out

- **A filtering DNS resolver on the instance.** Simple, and it works on every device, but the operator would see every hostname the member looks up. That breaks the core promise.
- **Requiring supervision for "maximum mode".** It needs a wipe and an MDM server, and the MDM operator controls the phone. It might come back as an expert option, without the instance as MDM, if members ask for it.
- **A Safari content blocker as a third layer.** It adds nothing over layer 1 and can be switched off without anyone knowing.
- **Silent pushes from the instance to wake the phone.** They need the project's APNs key, which means a project relay, and the tunnel's heartbeats already do the job.
- **Naming blocked apps in reports** by reading `localizedDisplayName` in the shield extension and passing it on. Possible, perhaps, but it works around Apple's privacy design (§4 principle 4).

---

## 19. Decisions and open questions

### Decisions (2026-11-26)

- **Two layers, Screen Time plus an on-device DNS filter**, with the URL filter deferred.
- **Adults only, `.individual` authorization.** No child accounts, no supervision.
- **No server-side filtering of any kind**, and no APNs.
- **Loosening waits 24 hours by default.** The member can set it from 24 to 72 hours, and allies see the setting.
- **Faro doesn't set up or rely on an ally-held Screen Time passcode.**
- **Setup can't be finished without both layers.** There is no skip for Screen Time access or the VPN configuration: a phone with only one layer would be enrolled and look protected while half of §5's design is missing. Turning a layer off later is allowed and reported (§10.2).
- **Optional extras live on the Choices screen, not in setup** (§9), so setup stays short.
- **The resolver-reading gap is accepted.** On each network change the tunnel turns its DNS settings off for well under a second to read the network's resolvers (§7.4). Layer 1 still covers WebKit during that moment.
- **No resolver means `SERVFAIL`, never a public one.** Allowed names fail at once until the network's resolvers are found again. No lookup goes to a third party.
- **Leave Faro needs the instance to confirm the goodbye.** There is no silent way out inside Faro. A member whose instance is gone for good leaves by revoking Screen Time access in Settings and deleting the app, and the member guide says so.
- **Allies are named on the phone from the member-signed list.** The member's client puts each ally's display name inside the recipient manifest it signs (PROTOCOL.md §5.1), so the instance can't change the names shown in the monthly notice (§12).
- **The web app signs format 4 only (PROTOCOL.md §5.1):** each ally with their signing key and name, and a link to the previous version. A phone refuses formats 1 to 3, and protocol version 2 has no upgrade from version 1, so every phone is enrolled again.
- **Names are checked leniently.** Verifiers refuse only names over 256 bytes, and devices sanitize again before showing a name, so a name can never make a valid list invalid.
- **The desktop login notice keeps the ally count.** Everyone who signs in to the computer sees it, so it doesn't name the allies.

### Decided 2026-12-09 (the maintainer)

- **Parity** means every feature on every platform the system allows, with the closest substitute elsewhere, in one table: [PARITY.md](PARITY.md). The iPhone's "no" cells there are the limits of §2 (no screen capture, no model, no app names or URLs), which stay.
- **A pause control, member settings screens, false-positive marking, a browser extension and so incognito detection, and hardware-held keys on desktop** exist on no platform and are out of scope.

### Decided 2026-12-12 (the maintainer)

- **The phone's own delay and the web list's stay separate** (§9), because the web page doesn't set the phone's own choices.
- **The web list joins the Choices as a union** (§9), the phone problem report and tasks IOS-1 to IOS-5 (§16) are signed off. None is built.
- **The monthly notice on computers and Android keeps a count** ([PARITY.md §7.2](PARITY.md#72-the-monthly-notice-on-desktop-dsk-2)). The iPhone's screen still names the allies (§12): one person uses a phone.

### Open

- **A project-run, content-blind PIR service for the URL filter (§8):** acceptable as an exception to "no central service", or not?
- **The Apple Developer organization** that will own the app and its VPN entitlement (ties to ARCHITECTURE.md §14 "Funding and stewardship").
- **The iOS grace period:** the same as computers, or longer, once Phase A shows how long real phones sleep without a wake.
- **Bursts:** the `blocked_burst` thresholds, set from beta data. They start conservative to avoid flagging prefetch noise.
