# Faro: Architecture

**Status:** Draft v0.2, revised 2026-11-29 for `0.1.1-beta.1`. This is the design. What is built today, what is partly built and what is only planned is in [STATUS.md](STATUS.md); items marked *planned* below are not built. The wire formats are specified in [PROTOCOL.md](PROTOCOL.md), which is the reference where the two differ.
**Scope:** A free, open-source, **self-hosted** screen-accountability service, comparable to Covenant Eyes. The first release covers computers (macOS and Windows built; on Linux the monitoring is built, run only on desktops without a screen, and not released) and phones: an iPhone blocks ([IOS.md](IOS.md)) and an Android phone watches ([ANDROID.md](ANDROID.md)). Which of these is in the beta, and which is built but not yet tried on real devices, is in [BETA.md](BETA.md) and [STATUS.md](STATUS.md).
**License:** AGPL-3.0-or-later (client, server, web app and tooling); contributions under the [CLA](../CLA.md).

---

## 1. What we are building

Faro is an **accountability** tool, not a parental-control or surveillance tool. A person (the **member**) chooses to install Faro on their own computers and invites one or more trusted people (**allies**). Faro watches what is on the member's screen, detects explicit or otherwise flagged content *on the device*, and sends allies an end-to-end-encrypted report: a summary, a timeline and blurred thumbnails of flagged moments. Allies are also told when monitoring stops, gets tampered with or has its settings changed.

There is **no central Faro service.** A church, a college, a ministry, a small group or one individual runs their own **Faro instance**. The Faro project publishes the software (client apps, server and ally web app) and signed releases, and nothing else.

### Goals

1. **Easy to self-host.** One container or binary, a SQLite default, built-in HTTPS, and an admin who isn't an engineer can get it running in under 30 minutes. It should run on a $5 VPS or a Raspberry Pi.
2. **Private by construction, even from the instance operator.** The server, and so the church or college IT person running it, only ever sees ciphertext and minimal metadata. Running an instance must not give anyone the ability to look at members' screens.
3. **Tamper-evident, not tamper-proof.** Someone with admin rights on their own machine can always defeat local software. What we can promise is that **allies find out** when that happens.
4. **Cross-platform from one core.** A single Rust core with thin per-OS layers.
5. **Consent-forward and abuse-resistant.** It must be hard to use Faro as stalkerware (see §12), which matters even more when institutions run instances.
6. **Prompt alerts.** Urgent events (high-severity flags, tamper) reach allies within about a minute, through **urgency flags** the server can see and act on (§5.4).

### Non-goals for v1

- A **phone is no longer a non-goal**, but it is not like a computer. The iPhone client ([IOS.md](IOS.md)) blocks and reports; it cannot watch the screen. The Android client ([ANDROID.md](ANDROID.md)) watches like a computer. Both are in the tree and are marked in STATUS.md, IOS.md and ANDROID.md with what has been run on real devices.
- Content **blocking** or filtering, except that a member may block websites for themselves. iOS blocks: an iPhone's client is one exception, and [IOS.md](IOS.md#1-summary) (§1) says what it does. A member's Mac and Windows computers block the websites the member chose, in two layers ([BLOCKING.md](BLOCKING.md), §1). Android will too, once its client is built (BLOCKING.md §10). Nothing else is blocked: not apps on computers, and never anything an ally or admin chooses.
- Live viewing of the screen. That will never be built.
- Any ML on the server.
- **Storing unblurred images anywhere.** That includes the member's own device (§3.5).
- Federation between instances (§14).

---

## 2. System overview

```
 ┌──────────────────────── Member's computer ────────────────────────┐
 │  ┌──────────────┐  frames/   ┌──────────────────────────────────┐   │
 │  │ Session Agent │──signals──▶│        Faro Service (privileged) │   │
 │  │ (per user,    │  local IPC │  scheduler · classifier (ONNX)   │   │
 │  │  unprivileged)│◀──control──│  policy engine · report builder  │   │
 │  │ capture, title│            │  crypto · hash-chained event log │   │
 │  │ URL, idle     │            │  encrypted outbox · uploader     │   │
 │  └──────┬────────┘            │  watchdog · updater              │   │
 │  ┌──────▼────────┐            └───────────────┬──────────────────┘   │
 │  │ Tray (planned) │                            │                     │
 │  └───────────────┘   ┌──────────────┐          │                     │
 │                      │ Browser ext. │──▶ Agent │  (planned)          │
 │                      └──────────────┘          │ HTTPS               │
 └────────────────────────────────────────────────┼─────────────────────┘
                                                  │ ciphertext + signed headers
                                                  │ + urgency flag
                                                  ▼
 ┌────────── Faro Instance (self-hosted: church / college / person) ──────┐
 │  faro-server (single binary or container)                               │
 │   ├─ API + ally web app (static, embedded) + admin console              │
 │   ├─ DB: SQLite (default); Postgres is experimental, unsupported        │
 │   ├─ Blob store: local disk; S3-compatible storage is planned           │
 │   ├─ Liveness monitor → missed check-in alerts                          │
 │   ├─ Notifier → SMTP email (Web Push planned), timed by urgency         │
 │   ├─ Built-in HTTPS (ACME / Let's Encrypt) or behind a reverse proxy    │
 │   └─ Update mirror (caches signed releases, models, blocklists)         │
 └───────────────────────────────┬────────────────────────────────────────┘
                                 ▼
 ┌──────────── Ally's browser / ally desktop app ─────────────┐
 │  Fetches ciphertext → decrypts locally with ally's key      │
 └─────────────────────────────────────────────────────────────┘

 ┌──── Faro project (upstream, not a service) ─────┐
 │  GitHub Releases: signed clients, server images, │
 │  model + blocklist bundles, TUF-style metadata   │
 └──────────────────────────────────────────────────┘
```

The guiding principle: **intelligence lives on the edges** (the member's device and the ally's browser). **The instance is a dumb encrypted mailbox plus a liveness monitor and notifier**, so it is cheap to run and safe to hand to a volunteer administrator.

---

## 3. Desktop client

### 3.1 Process model

Every OS runs the same three processes.

| Process | Privilege | Lifetime | Responsibilities |
|---|---|---|---|
| **Faro Service** | root / SYSTEM | Boot to shutdown | Owns state, keys, the classifier, the event log, the outbox, uploads and updates. Watches over the agent. Sends heartbeats. |
| **Session Agent** | Logged-in user | One per interactive session, for **every** OS account | Screen capture, active window and app info, idle and lock state, browser-extension bridge (*planned*). Shows the tray icon and the login notice (§12). Holds as little state as possible. |
| **Tray UI** (Tauri, *planned*) | Logged-in user | Optional | Status, pausing (which allies are told about), ally management, viewing your own reports. *Status ([#89](https://github.com/faro-project/faro/issues/89)): on macOS the status part lives in the session agent's menu-bar menu, not a separate app: what Faro is doing ("Monitoring", "Paused until …", "Not enrolled", "Waiting for approval in the web app", or a problem such as "Screen Recording is off" or "Can't reach *instance*") and what to do, with an item that opens the fix, plus "Open Faro", "Reach out to my allies…" (tells the member's allies they're struggling, after confirming; GROUPS.md §8.3) and "About Faro…". On Windows, the same menu is in the agent's tray icon (the notification area). Apart from reaching out it only shows state: nothing on it stops, pauses or hides monitoring. Pausing, ally management and reports stay in the web app. Nothing can start a pause yet: the service handles a pause request and sends the `paused` and `resumed` events, but no control sends one ([STATUS.md](STATUS.md)).* |

**Why split it:** screen capture *has* to happen inside the user's graphical session. Keys, the queue of unsent events and the classifier live in the privileged service, which a standard user cannot touch. If the agent is killed, the service relaunches it and logs `agent_restarted`. If the service is killed, the instance sees heartbeats stop.

**Every OS account is monitored.** An installation covers the whole computer, not one account. The agent runs in every interactive session of every OS account: existing accounts, accounts created later, guest sessions and remote sessions. Otherwise, switching to (or creating) another account would be a way around Faro. The service supervises one agent per session and follows session changes (fast user switching, Windows multi-session, Linux logind seats). There is no per-account opt-out, because an exemption is itself a way around monitoring. Everyone who uses the computer is told (§12). *Status ([#9](https://github.com/faro-project/faro/issues/9)): implemented for macOS, Windows and Linux, where the service starts an agent in each graphical logind session (§3.3; run only on desktops without a screen, LINUX.md §19). The service serves one agent per session on per-account sockets, sends captures to the session at the screen and to every other session in use (#210: a session whose agent reports input within two minutes, an unlocked screen and an awake display; a second account over Screen Sharing or Remote Desktop, say), raises tamper for any session without an agent, labels events with the account and sends every session the login notice. *Capturing every session in use (#210), built, never run on a Mac:* the IPC source keeps each agent's latest foreground, idle, lock and display state, and when the core asks for a capture it asks every session in use as well, answering the core with `SourceEvent::SessionFrames` (the frames, that session's account and its last foreground). The core rates them like the target's, with that session's foreground, and a flag carries that session's account; they don't feed the schedule, which follows the capture target, and a failed capture of such a session is dropped, not counted (a Windows session left running in the background has an agent and no screen). The target is the session at the screen, unless it says it is not in use while another session says it is (a locked console and a session in use over Screen Sharing), then that one. This differs from the first design, which gave the core a record per session; it needs less of the core and keeps each agent's state where it already was. Not done: the detector's unchanged-frame cache is cleared whenever the account changes, so two sessions in use rate every frame; and a new app or URL in a session other than the target does not bring a capture forward. Heartbeats say `active` while any session is. Whether macOS lists a Screen Sharing session as not on the console, and whether ScreenCaptureKit captures in it, needs a second Mac to check. On macOS the installer (`installers/macos`) puts the agent in a global LaunchAgent, so it starts in every account's session, including accounts created later. On macOS the agent also shows the tray icon and the notice (`faro_platform_macos::ui`). On Windows, the service starts the agent in every signed-in session of every account (console, fast user switching, Remote Desktop) and restarts it if it is killed. The agent connects over a per-account named pipe (`\\.\pipe\faro\agent.<SID>`), and shows the tray icon and the notice (`faro-platform-windows`). Not done yet: the notice and the icon on Linux.*

**Who decides that an agent left on purpose:** the service, by watching the OS session, never the agent. An agent's `Goodbye` counts as expected only when its session actually ends (logout or user switch). If someone is logged in and no agent is connected for that session for 90 s, the service raises an urgent tamper event (§3.7). The 90 s are *awake* time (time the machine sleeps doesn't count). They count during a member pause too: the agent stays connected while capture is paused. A pause starts only once its `paused` event is committed, always ends (after at most 24 hours), and ends at a restart. Absences also add up: 3 minutes without an agent within an hour raise the same event, however short each absence was, so an agent that leaves for just under 90 s again and again is caught too. While an absence lasts, the event is raised again every hour of awake time. Heartbeats meanwhile say `idle` (the protocol has no "unmonitored" state).

**Recommendation:** members run as a standard (non-admin) user day to day and an ally keeps the admin password. Onboarding should suggest this.

**Local IPC**
- macOS and Linux: Unix domain sockets in a root-owned directory, one per account (`agent.<uid>.sock`, owned by that account, mode 0600), with peer-credential checks and verification of the connecting binary's code signature (on macOS also the hardened runtime, and nothing that lets other code into it; Linux has no such signature, so there the service accepts only the processes it started, LINUX.md §5.3). The signature is checked once, when the agent connects, against the process the kernel then reports for the socket: it raises the bar for posing as the agent, but does not bind the connection to that process, which is why the service also treats what an admitted agent says as its word (below). The agent's `Hello` names its session, which must be one the OS lists for that account.
- Windows: a named pipe with a DACL, plus an Authenticode check on the client's image. *Status: implemented. Per-account pipes `\\.\pipe\faro\agent.<SID>`, per-account enroll pipes `\\.\pipe\faro\enroll.<SID>`, and the admin approval pipe `\\.\pipe\faro\enroll.S-1-5-32-544`.*
- Protocol: length-prefixed, versioned `serde` messages using `postcard`. A connection's first message, the agent's `Hello`, is capped at 4 KiB from its header, at most 4 connections per socket wait for theirs at once, its session id holds only `[A-Za-z0-9:_-]`, and refused connections are logged at most 10 a minute. Every message to an agent must be written within 10 s, or the connection ends.
- Status: the service sends each agent `ServiceMsg::Status`, a view of its status scoped to that agent's session and the computer (`faro_ipc::MemberStatus::for_session`), for the status menu. It never names another account or session, and nothing the agent sends changes it. Before the agent's socket exists (not enrolled, or waiting for approval), the agent asks the enroll socket's `Status` instead.
- Reach out: the status menu's "Reach out to my allies…" (or the block screen's button of the same name, which asks the same question) sends `AgentMsg::ReachOut` after the person confirms; the service sends it to the instance once with the device key (`POST /v1/devices/self/reach-out`, never retried) and answers that connection with `ServiceMsg::ReachOutResult` (GROUPS.md §8.3).
- Block screen: the service decides from each `AgentMsg::Browser` host (`runtime::screen`, with the block list and domain bundle in force) and sends `ServiceMsg::Blocked { host, category }` to that agent only, `Unblocked` when it no longer applies, and nothing for an allowed host. The agent draws the block screen (`faro_platform::BlockScreen`) and reports `BlockScreenShown` and `BlockScreenWentBack`, which are counted into `block_screen_summary` (BLOCKING.md §9). `ServiceMsg::BlockWords { passage, reference, source, art }` hands the agent the words and art set the member chose for their own block screen (BLOCKING.md §9.1), which it keeps for the connection and shows only there.
- Frame transfer: the agent downscales to a longest side of 768 px and sends **raw pixels**, so the service never decodes image formats it didn't produce.
- Captures on time: the agent stamps each capture with the monotonic clock the service reads too, before it captures. The service accepts an answer only if it arrives within 15 s of the `CaptureNow` and the capture started no earlier than the request and at most 5 s after it. A capture stamped before the request answers an earlier one and is dropped; one that started later is a failed capture, which counts towards `capture_failing` (§3.7). Normally a capture starts within milliseconds: the request only waits for the agent's platform worker, which may be finishing one state poll (well under a second on macOS). One capture carries at most 16 displays' frames. A ping must be answered within 10 s, checked every second.
- What an agent says is its word, even once admitted. The service cuts every string an agent sends to fixed limits on arrival (`faro_ipc::limits`: titles 4 KiB, app ids and names 512 bytes, URLs 8 KiB), so no app's window title can make a `flag` too large for the instance; the agents also cut titles themselves (1024 UTF-16 units on Windows, 1024 characters on macOS). Of the tamper signals (§3.7), it takes from an agent only those an agent observes: `permission_revoked` for `screen_recording` or `accessibility`, `capture_failing` (the macOS and Windows agents' check for a display that keeps failing while the others capture), `window_hidden_from_capture`, `wayland_token_lost` and the context signals, with free text stripped of control characters and cut to 256 bytes, at most 10 at once and one more every 6 s per connection. `agent_killed_repeatedly`, `integrity_failure`, `clock_manipulation` and `unmonitored_user_session` are the service's alone: an agent that sends one is reported once per connection as `integrity_failure` (`crates/faro-service/src/source/agent_tamper.rs`).

### 3.2 Code layout: one Rust core plus platform crates

```
faro/
├── crates/
│   ├── faro-proto/         # wire types and canonical signing encodings, shared with the server and
│   │                       # the web app (the web app's TypeScript types are hand-written)
│   ├── faro-crypto/        # X25519, Ed25519 (strict), XChaCha20-Poly1305, Argon2id
│   ├── faro-core/          # scheduler, policy, event model, hash chain, report builder, outbox,
│   │                       # the unblock delay and the block list's checkpoint
│   ├── faro-detect/        # ONNX Runtime (`ort`) inference, signal fusion, domain categories
│   ├── faro-dnsfilter/     # the on-device DNS filter engine (iPhone, Android and computers)
│   ├── faro-ipc/           # agent<->service protocol
│   ├── faro-platform/      # trait definitions (Capture, ActiveWindow, Idle, ...), the zeroizing Frame
│   ├── faro-platform-macos/
│   ├── faro-platform-windows/
│   ├── faro-platform-linux/
│   ├── faro-update/        # TUF-style signed update verification (shared w/ server mirror)
│   ├── faro-client/        # the device side of the instance API, shared by every client platform
│   ├── faro-service/       # bin: privileged service (its runtime is also Android's)
│   ├── faro-agent/         # bin: session agent
│   ├── faro-mobile/        # the iOS core, behind UniFFI
│   └── faro-android/       # the Android core, behind UniFFI
├── apps/
│   ├── android/            # the Android app (Kotlin shell around faro-android)
│   └── ios/                # the iPhone app and its extensions (Swift, XcodeGen)
├── server/                 # faro-server: axum API, workers, admin console, embedded web app
├── web/                    # Ally, member and admin web app (SvelteKit, adapter-static)
├── deploy/                 # Dockerfile, docker-compose.yml, systemd unit
├── installers/             # macos (pkg, notarization), windows (MSI/WiX), linux (deb, rpm, Arch, the GNOME extension)
├── release/                # the release and re-signing scripts
└── docs/
```

There is no separate desktop tray app and no browser extension in the tree: they are planned (§13). The crate dependencies are in [DEVELOPMENT.md](DEVELOPMENT.md#crate-map).

**Why Rust:** one language across the service, the agent, Tauri and the server. Memory safety matters in a privileged process. It produces small binaries, which also matters for self-hosters on small hardware.

**Platform traits** that every OS crate implements:

```rust
trait ScreenCapture   { fn capture_all_displays(&mut self) -> Result<Vec<Frame>>; fn permission_state(&self) -> PermissionState; }
trait ForegroundInfo  { fn active_app(&self) -> Option<AppInfo>; fn window_title(&self) -> Option<String>; }
trait SessionState    { fn idle_secs(&self) -> u64; fn is_locked(&self) -> bool; fn on_session_change(&self, cb: ...); }
trait ServiceHost     { fn install(), fn spawn_agent_in_session(session_id), fn list_sessions() }
trait TamperSignals   { fn poll(&self) -> Vec<TamperSignal>; }
```

### 3.3 Per-platform details

#### macOS (13+)

| Concern | Approach |
|---|---|
| Capture | **ScreenCaptureKit** `SCScreenshotManager` on 14+; on 13, `CGDisplayCreateImage` (still supported there, deprecated from 14, and resolved at run time), drawn down to 768 px in memory. All displays. |
| Permission | Needs Screen Recording (TCC). The agent checks `CGPreflightScreenCaptureAccess()` on every tick, and revocation sends an urgent `permission_revoked` event. |
| ⚠ Risk | Recent macOS versions periodically ask users to re-confirm screen-capture access. How often, and whether the grant survives it, hasn't been confirmed on a long-running install. If the member declines the prompt, the service reports the revoked permission as tamper (§3.7), as it should. |
| Service | A **LaunchDaemon** plus a **global LaunchAgent** in `/Library/LaunchAgents`, so the agent starts in every account's session, including accounts created after install. `KeepAlive` on both. The package installs both plists and starts them with `launchctl bootstrap`; registering through `SMAppService` (`MacServiceHost::install`) is implemented but not used. |
| Active window | The frontmost app is the owner of the frontmost normal window in the window list (`CGWindowListCopyWindowInfo`) that a freshly created `NSRunningApplication` says is active, not `NSWorkspace.frontmostApplication`, which goes stale off the main run loop. Window titles go through `AXUIElement` (Accessibility permission, optional; revoking it is reported). |
| Browser URL | The browser extension is planned and isn't built; today the URL comes from Accessibility for Safari, Chrome, Edge, Brave, Arc, Firefox, LibreWolf, Waterfox and Zen (the page's `AXURL`, else the address field; Firefox's is the field with the DOM id `urlbar-input`, and Firefox builds nothing for Accessibility until it is asked for the application's role, which the reader does: checked with LibreWolf; a page too busy to answer in time doesn't lose the tab), with the same permission as window titles. Not AppleScript, which needs an Automation permission for each browser. Only `scheme://host/` leaves the agent, since domain categorization and the report use only the host. Private windows can't be told apart this way, so `incognito` is false until the extension reports it. |
| Network signals (planned) | A Network Extension DNS proxy as a System Extension. Not built on desktop. |
| Distribution | A Developer ID signed + notarized `.pkg`, built and signed **once by the Faro project**. The installer is the same for every instance (§3.8). It installs `/Library/Faro/bin/faro-uninstall`, which sends the `goodbye` (§3.7) before removing anything. |

#### Windows (10 22H2+, 11)

| Concern | Approach |
|---|---|
| Capture | **DXGI Desktop Duplication** (no capture border, multiple monitors), falling back to GDI. DRM content shows up black. |
| Service | A **LocalSystem** service that starts automatically. It launches the agent into every interactive session of every account, console and remote (`WTSQueryUserToken` + `CreateProcessAsUser`), and follows session changes. |
| Self-protection | The service DACL lets only SYSTEM and Administrators stop, change or delete it (an ally keeps the admin password, §3.1), and any failure restarts it after 10 s. State lives in `%ProgramData%\Faro`, which only SYSTEM and Administrators can access. |
| Active window | `GetForegroundWindow`, `GetWindowText` and `QueryFullProcessImageName`. |
| Browser URL | UI Automation today. The browser extension is planned and isn't built. |
| Network signals (planned) | **ETW** `Microsoft-Windows-DNS-Client`, which needs no kernel driver. |
| Distribution | MSI (WiX 5), signed by the project through the **SignPath Foundation** (free for OSS) or Azure Trusted Signing. |

*Status (Windows, `0.1.0-beta.1`): implemented for x64 only (arm64 later), on Windows 10 22H2 (build 19045) and Windows 11. Capture is DXGI Desktop Duplication, with GDI as the fallback (for example in some Remote Desktop sessions and VMs). Browser addresses come from UI Automation in Edge, Chrome, Brave, Firefox, LibreWolf, Waterfox, Zen and Floorp, since the browser extension isn't built yet. The service is a LocalSystem service (`FaroService`) that starts automatically and restarts 10 s after a failure, whether it crashed or stopped with an error. Standard users can't stop, change or delete it. State lives in `%ProgramData%\Faro`, which only SYSTEM and Administrators can access. The MSI is per-machine and built with WiX 5.0.2. No Windows release is published yet, because the signing provider (SignPath Foundation or Azure Trusted Signing) isn't chosen.*

#### Linux (Ubuntu 22.04+, supported Fedora releases, Arch; GNOME and KDE on Wayland, X11; sway and others best effort): monitoring built, not released

*Status: the monitoring is built (`crates/faro-platform-linux`, `installers/linux`) and was run on desktops without a screen, never on one a person uses; website blocking, the block screen and Faro's own windows are not built, and no package is released ([STATUS.md](STATUS.md)). The design, with the questions still open and the spikes on real desktops, is [LINUX.md](LINUX.md); the table is its short form.*

| Concern | Approach (LINUX.md, signed off 2026-12-12) |
|---|---|
| Capture | X11: `xcb` + MIT-SHM. GNOME: the **xdg-desktop-portal ScreenCast** with `persist_mode=2` and a restore token, so the member consents once; losing it is `wayland_token_lost` (LINUX.md §6.5). KDE: KWin's `ScreenShot2` for programs its desktop file names, the portal as fallback. sway and other Wayland desktops, best effort: `ext-image-copy-capture-v1` or `wlr-screencopy`, else the portal. |
| ⚠ Risk | Every desktop differs, and part of the capture path (the portal, PipeWire, the X server's clients) runs as the member, who can interfere with it without root (LINUX.md §5.4, §16). |
| Service | A systemd system unit. **The service starts an agent in every graphical logind session itself** and accepts only the processes it started, in place of a code signature (LINUX.md §5); not a systemd user unit, which the user controls. |
| Active window | X11 `_NET_ACTIVE_WINDOW`. GNOME: a Faro GNOME Shell extension. KDE: a KWin script. sway and others: `wlr-foreign-toplevel-management`, and the process from sway itself. Browser addresses through AT-SPI. |
| Distribution | `.deb`, `.rpm` and Arch packages, updated through Faro's own signed path from the instance's mirror, with no apt, dnf or pacman repository (LINUX.md §12, §13). |

### 3.4 Capture scheduling

- **Randomized interval**: exponential distribution with a mean of about 60 s, clamped to `[max(15 s, mean/4), min(3 × mean, 900 s)]`: 15–180 s at the default mean, 75–900 s at a mean of 300 s (`faro_core::scheduler::interval_bounds_ms`). The mean is configurable per member (30–300 s), and changing it notifies allies. *Status: today it is set in the service's `service.toml`; no web or menu control exists yet.*
- **Burst mode**: after a borderline or flagged result, sample every 5–10 s for 2 minutes.
- **Skip unchanged frames**: if the perceptual hash (dHash, 64 bits) is within 2 bits of the last *classified* frame on that display, reuse that classification, re-fused with the current context. A result is reused at most 5 times in a row, so the sixth capture is classified again however still the screen is (a change too small to move the hash is picked up within about 6 minutes at the default interval). The cache is cleared when the model or the captured account changes.
- **Pause** while the screen is locked or the display is asleep, and record these states so gaps in the timeline are explained.
- **Input-idle is not a pause.** A video or slideshow keeps the display on with no input, so while the display is awake and unlocked capture continues. After 5 minutes without input (the scheduler's `idle_threshold_secs`) each regular interval is multiplied by `idle_interval_factor` (default 3, capped at `idle_interval_max_ms`, 15 minutes), and the unchanged-frame skip avoids repeated work on a still screen. Burst mode is unaffected, and the first input restores the normal rate. The timeline calls this "idle" (display on, no input), distinct from locked, asleep and paused. On Android the idle time reported is 0 whenever the screen is on and unlocked.
- **Event triggers**: a foreground-app change, a new URL or a watch-listed DNS domain causes a capture 1–3 s later. *Status: the DNS trigger is mapped in the scheduler and never raised on desktop (the DNS and network signals are planned).*
- **Budget**: under 1% average CPU, under 150 MB RSS including the model.

### 3.5 Detection pipeline (on-device)

```
frame ─▶ dHash dedupe ─▶ preprocess
      ─▶ [A] image classifier (ONNX, int8)   → p(explicit), p(suggestive), ...
      ─▶ [B] context signals                  → domain category, title keywords,
                                                app category, incognito
      ─▶ fusion/policy engine ─▶ rating {clean, low, medium, high} + reasons
      ─▶ if rating ≥ threshold: produce BLURRED thumbnail in memory
      ─▶ zeroize the original frame buffer
      ─▶ append to hash-chained event log ─▶ report builder / urgent alert
```

**No unblurred images are kept, by anyone.** The full-resolution frame lives only in memory long enough to classify it and produce the blurred thumbnail. Then the buffer is zeroized (`zeroize` crate) and freed. Frames are never written to disk, and the outbox only ever holds the blurred, already-encrypted thumbnail. Nothing in the protocol or UI can request or show an unblurred image, and there is **no setting to turn this on**, for members, allies or instance admins. This also limits Faro's exposure if the classifier ever captures illegal content (§12).

**Thumbnail.** About 320 px wide with a strong Gaussian blur (σ≈12) followed by pixelation. It shows the gist ("a video player with a person") without explicit detail. The blur is applied before any encryption or persistence, so the output can't be reversed.

**Models.** Swappable, versioned and signed by the project, and distributed through the update channel (§3.8). The beta's model ships in the macOS package and the Windows MSI instead, built from the upstream's own files at package build time ([DEVELOPMENT.md "The image model"](DEVELOPMENT.md#the-image-model)); the Windows release job takes the macOS job's build, and the service loads it with Microsoft's `onnxruntime.dll`, installed next to it. Every model's manifest carries the attribution and licence text its licence asks for.
- **Weights must be permissively licensed** (§11): no GPL, AGPL or non-commercial weights. The candidates and their licences are compared in [research/model-licenses.md](research/model-licenses.md).
- **Training data:** no model trained on a dataset with documented child sexual abuse material. Today that means NudeNet's dataset and LAION-5B, and the list grows with any later finding. A model's training data must be disclosed well enough to check this.
- Baseline for the beta: **OpenNSFW** (Yahoo, BSD-2-Clause), converted by the project from Yahoo's original weights to ONNX and quantized to int8. It is ImageNet-pretrained, which is allowed for this baseline only. NudeNet is excluded: it is GPL or AGPL, and its dataset contained CSAM.
- Long term: **a permissively licensed OpenCLIP image encoder that isn't ImageNet-based, with Faro's own linear heads** for each category (explicit, suggestive, gambling, violence). Adding a category only means shipping a new head. MobileCLIP no longer qualifies: Apple relicensed its weights as research-only in 2025.
- Runtime: `ort`, with CPU execution only today; CoreML and DirectML providers are planned. Target under 80 ms per frame on CPU.
- **Screenshot domain gap**: a screenshot-specific eval set, curated by the maintainer and kept outside the repository because it contains explicit imagery. `models/eval-baseline.json` holds its metrics (never images), and CI fails on regressions (DEVELOPMENT.md "Model benchmark").
- Later: on-device OCR (Apple Vision, `Windows.Media.Ocr`) combined with keyword lists.

**Context signals.** Domain categorization uses open blocklists (check licenses: StevenBlack/hosts is MIT; review OISD and UT1 terms) compiled into an FST or Bloom filter and shipped as a signed bundle. One category, `workarounds` (web archives and proxies, BLOCKING.md §5.1), is in the bundle for blocking only and is never a context signal: a page seen through an archive says nothing about the page. The browser extension (*planned*) will report `{url, title, incognito}` over native messaging; today the agent reads the URL from Accessibility or UI Automation. A browser in use without the extension is reported as context.

**Fusion and policy.** An explainable rules engine. Every event carries its **reasons** (`image:explicit 0.93`, `domain:adult`). Members can mark a flag as a false positive in their own view, and allies see that note. *Status: partly built. The report has the field and allies' view shows it, but nothing sets it: the report builder always writes none, and no control marks a flag.*

### 3.6 Event model and the tamper-evident log

Every event is a signed header plus an encrypted body. The header's fields, the ten event kinds, the canonical bytes that are signed and hashed, the chain hash and the genesis hash are specified in [PROTOCOL.md §3.1](PROTOCOL.md#31-header); this document does not repeat them, so they can't drift. In short: the header carries `seq`, `prev_hash`, a Unix-millisecond timestamp, a monotonic reading, the boot id, the `kind`, the plaintext signed `urgency` that drives notification timing (§5.4) and a `body_hash`; the body is encrypted (§5). The chain hash is over the header alone, which commits to the body through `body_hash`, so the chain stays checkable after the instance has deleted the ciphertext (retention, §8). A heartbeat is not an event: it is a separate signed message (PROTOCOL.md §7).

- **Hash chain**: if events are deleted or reordered locally, the chain breaks. The instance checks continuity on headers only and raises an urgent `chain_gap` alert (the outcomes are in PROTOCOL.md §3.2). A device whose state is put back to an older copy (a backup, a VM snapshot, a restored phone) or whose outbox is lost doesn't resign what the instance already holds: it moves its chain past the instance's head and records an urgent `integrity_failure` saying so, which the instance stores as a visible gap (PROTOCOL.md §3.2, `faro_core::Outbox::skip_past`).
- **Device signing**: Ed25519 over every header (so `urgency` can't be forged or downgraded in transit). Keys live in the Keychain / Secure Enclave on macOS, TPM via CNG on Windows, and a root-only file or TPM2 on Linux. *Status: Keychain, Secure Enclave, TPM and CNG keys are planned for desktop and Android. On macOS, Windows and Linux the key is a file in the protected state directory (`device.key`). Only the iOS app uses the Keychain.*
- **Outbox**: SQLite in the service's protected directory. It only holds encrypted bodies. While offline it drops clean (`none`) events after about 30 days by an age clock that never goes back; flags, settings changes, pauses and tamper events are never dropped for age, only oldest-first by class (`none`, then `normal`, then `urgent`) when the outbox passes 256 MB, and the newest 60 queued reports are kept. The member controls the wall clock, so setting it ahead must not erase anything allies are waiting for (`faro_core::Outbox::prune`).
- **Clock tampering**: wall-clock and monotonic deltas are compared with each other and with the server's `Date` header.
- **Which OS account**: flag and tamper bodies record the OS account the event came from, as a short local label (the account's short name). It lives inside the encrypted body only, so the instance never sees it, while allies and the member can tell accounts apart. Reports group the timeline by account.

### 3.7 Tamper detection

| Signal | Detected by | Urgency | Ally sees |
|---|---|---|---|
| No heartbeat for longer than the grace period | Instance liveness monitor | urgent (after the grace period) | "Laptop-X hasn't checked in for 3h" plus the last known state (asleep or shut down) |
| Screen-recording / portal permission revoked | Agent / service (`permission_revoked`) | urgent | Immediate alert: "Screen Recording is off on Laptop-X", with the steps that turn it back on |
| Captures keep failing because Screen Recording is off, but the service never saw it granted to this account on this enrollment (a new install, or a reinstall that dropped the grant) | Service (`permission_revoked`, `never_granted`) | urgent | "Screen Recording is off on Laptop-X": Faro doesn't have the permission, so it can't see the screen; with the same steps |
| Captures keep failing for any other reason (5 of the last 10 attempts by default, however they are spread), including captures taken more than 5 s after the request (§3.1). On Linux, not for the ten minutes a member has to approve the screen share again after the desktop changed (LINUX.md §6.5), and not for up to three minutes on a desktop that offers no way to capture it, which the agent reports itself (`unsupported_desktop`, LINUX.md §8.3) | Service (`capture_failing`) | urgent | "Faro couldn't see the screen 5 times in a row" |
| One display fails 3 captures in a row while the others capture (each such capture still counts as a success, with the other displays' frames) | Agent (`capture_failing` with `one_display`), once until that display captures again or is known to be gone, which is reported too | urgent | "Faro couldn't see one of the monitors 3 times in a row. It saw the others." |
| Agent repeatedly killed | Service | urgent | Alert with a count |
| An interactive session (any OS account) with no connected agent for 90 s, or for 3 minutes in all within an hour (awake time, a member pause included; raised again every hour while it lasts) | Service | urgent | "Faro isn't running in the account *alex* on Laptop-X" |
| The session at the screen has its agent connected, nothing pauses capture, and no capture is attempted for a few capture intervals (5 min at the default mean) | Service (`capture_failing`) | urgent | "Faro couldn't see the screen 5 times in a row", for that account |
| A large on-screen window is hidden from capture (macOS `NSWindow.sharingType = .none`, Windows `WDA_EXCLUDEFROMCAPTURE` or `WDA_MONITOR`), so captures show what is behind it | Agent (`window_hidden_from_capture`, with the app's name) | urgent | "A window was hidden from Faro on Laptop-X": "*Viewer* kept a window out of Faro's screen captures" (on macOS the name says who signed the app: "*Viewer (signed by Example Inc.)*") |
| Chain gap or invalid signature | Instance | urgent | Alert |
| Heartbeats claim events the instance never received, or stop naming the head the instance holds, for longer than the grace period | Instance (`upload_stalled`) | urgent | "Laptop-X isn't sending what it records" |
| The device keeps checking in, but no daily report arrives for a day plus the grace period | Instance (`upload_stalled`, `reports_lapsed`) | urgent | "Laptop-X isn't sending its reports" |
| An active computer removed by its member | Instance (`device_removed`) | urgent | "Laptop-X was removed" |
| Uninstall (`goodbye`) | Uninstaller | urgent | "Faro was uninstalled from Laptop-X" |
| Binary or model integrity failure (*partly built*: both desktops check every minute who may write the program files, as `program files: <path> can be changed by other accounts`; macOS also checks every hour that the service and the agent app still match their code signature, as `program files: <path> does not match its signature`, reported only when two checks a minute apart agree, and not in a development build, which has no signer to check against. Nothing yet checks what the package receipt lists, PARITY.md §7.1 check 3. Linux also reports missing files and a changed unit, and the programs of the session that the screen is seen through: LINUX.md §5.4, §8.1) | Service | urgent | Alert |
| The image model fails on 5 frames in a row (they are rated from the context signals meanwhile, and count as captures), or the detector panics (it goes on from context until the service restarts) | Service (`integrity_failure`: `image model (failing)`, `image model (panicked)`) | urgent | Alert |
| The service's capture side ends (it never does while the service runs) | Service (`integrity_failure`: `capture driver (stopped)`); the service then stops with an error, and launchd or the Service Control Manager starts it again | urgent | Alert |
| The event log (`outbox.sqlite3`) is gone from a computer that was approved: the service starts a new one at seq 0, which the instance's head then moves on | Service at start (`integrity_failure`: `event log (missing)`), and the upload when the chain moves past (PROTOCOL.md §3.2) | urgent | Alert |
| The update root of trust (`update-root.json`) doesn't load: updates are off, the service runs | Service at start (`integrity_failure`: `update root of trust (cannot load)`) | urgent | Alert |
| The device's state was put back to an older copy (a backup, a snapshot, a restored phone), and it moved its chain past the instance's head | Device (`integrity_failure`: the event log was put back to an older copy) and the instance's `chain_gap` | urgent | Alert |
| Clock manipulation | Service | urgent | Alert |
| Settings change, ally removed, pause (a pause can't be started yet) | Service / instance | normal | Notification. **Removing an ally notifies that ally** |
| Device moved to a different instance | Old instance (`goodbye` + reason) | urgent | Alert to the old instance's allies |
| Screen Time access revoked, web filter off or Screen Time settings cleared (iPhone: `screen_time_revoked`, `filter_off`, `settings_cleared`; docs/IOS.md §10.2) | iPhone app and tunnel | urgent | "Screen Time protection is off on iPhone-X", "Faro's web filter is off on iPhone-X", "Faro's Screen Time settings were changed" |
| Accessibility service turned off, a `FLAG_SECURE` window kept in front, or Device Admin deactivation requested (Android: `permission_revoked` for `accessibility_service` and `device_admin`, `window_hidden_from_capture`; docs/ANDROID.md §8) | Android app | urgent | "Accessibility is off on Phone-X", "A window was hidden from Faro on Phone-X", "Faro's uninstall protection is being turned off on Phone-X" |
| Browser without extension, VPN, VM, RDP | Agent / service | none (context) | Listed in the report |

Every urgent signal in this table, and removing an ally, reaches people as a tamper-class alert: it can be moved to the digest but not switched off (§5.4). Settings changes and pauses can be switched off.

**What the agent says about the session is bounded.** The agent reports sleep and the lock state, and capture pauses on its word. A sleep claim is believed for 10 minutes of awake time in all, until the machine is seen to really sleep (the service doesn't run for 30 s or more); claiming wake and sleep again doesn't renew it. A lock is believed without limit while the idle time keeps pace with it, as it does when nobody touches the computer. Locked time that no report of the agent's covers in that way is believed for 11 minutes in all (twice the idle threshold and a minute, `faro-service/src/runtime/lock_claim.rs`), then capture resumes. An unlock doesn't renew it, nor does an agent that starts again or a switch to another session and back: unlocked, awake time forgives a quarter of its length, and real idle time (5 minutes) all of it. Once the 11 minutes are used up, a report that shows a lock untouched since it began is still believed until the next one, a minute later; when that belief has been wrong for 5 minutes in all, only real idle time or an account paid off in full helps. So of the time someone types or moves the mouse, a false lock hides about 17 minutes once and then a quarter as long as the session is unlocked, a fifth of the time in the long run; each real pause of 5 minutes allows it about 17 minutes more. Time with no input at all is not bounded: someone who only watches can't be told from nobody. Where the agent knows the idle time, an ordinary lock is not disbelieved unless false ones came before it, and then until the next report that is at least 15 seconds into it (about a minute and a quarter at most), or, after many false ones, until nobody has touched anything for 5 minutes. The service tells the agent it captures from whether its locks are believed (`ServiceMsg::LockBelieved`, Linux only), because the agent there names no app behind a lock and must do so again with the pictures of one that isn't (LINUX.md §7.1).

**Unmonitored time survives a crash.** The report timeline, where unmonitored stretches are recorded, is saved to the state directory (`timeline.json`: states and account labels only) at every change and every minute. After a crash or power cut the next start puts it back: the same report day continues with the stopped time as `off`, and an earlier day is sealed as its own report up to the last save. The counts from before the crash are lost; flags and tamper events were delivered as events.

**One cause, one signal.** A run of failed captures is reported once. When Screen Recording is off (the agent reports it denied, or a capture fails with `permission denied: screen_recording`), it is `permission_revoked` rather than `capture_failing`: sent at once when the service sees it go from granted to off, or at the failure threshold otherwise, and never followed by `capture_failing` for the same run. The person at the screen is told too: the agent shows "Faro can't see the screen" with a button that opens System Settings → Privacy & Security → Screen & System Audio Recording, once per agent run and again after a capture has worked in between.

**Back on.** When the service sees a condition it reported end (Screen Recording or Android's accessibility service granted again, captures working again, the web filter on again on a computer or an Android phone), or an agent sees one of its own end that was reported for that account (GNOME's extension on again, every monitor seen again, a lost screen share open again), it records a `restored` event: `resumed`-kind, normal urgency, not tamper-class (PROTOCOL.md §3.7). The alert itself is unchanged and keeps its urgency; the feed adds a **Now:** line under it, worked out in the reader's page from later events, an iPhone's daily report and the instance's check-in alerts (`web/src/lib/feed/now.ts`), so the instance learns nothing it didn't already see. A device that went quiet is never taken as back on.

**Windows hidden from capture (macOS).** An app can keep a window out of screenshots and screen recordings, Faro's included, which then show whatever is behind it. While it has Screen Recording, the agent reads every on-screen window's `kCGWindowSharingState` (`CGWindowListCopyWindowInfo`) on each poll: never a title or anything drawn. An app is reported when its hidden windows add up to 200 × 200 points for two polls in a row, on any window layer. Fully transparent windows don't count, and thin strips (under 64 points: toolbars, call controls, the four sides of a screen-sharing border) count only once an app has five or more of them, so a viewer cut into strips is still caught. An app is reported again every hour while it goes on, and after five minutes without a hidden window it is forgotten and reported as new. Apps are told apart by their code signature (Team ID and signing identifier, or Apple's), else by executable path, never by bundle id, and the report names who signed the app next to its own name: "*Viewer (signed by Example Inc.)*" from a Developer ID certificate's organization, "*Viewer (team ABCDE12345)*" for other certificates (the Mac App Store), "*Viewer (signed by Apple)*" or "*Viewer (unsigned)*". An app chooses its own name, so it can call itself another product, but it can't sign as that product's developer or share that product's report. The person at the screen sees a notice naming the app, as their allies do. Allowed: a short list of macOS's own programs, each an exact executable path (the lock screen `loginwindow`, `SecurityAgent`, the Touch ID prompt's `LocalAuthenticationRemoteService`, the screenshot toolbar `screencaptureui`, Stage Manager and window tiling `WindowManager`) and only while the running process is an Apple platform binary (`CS_PLATFORM_BINARY` plus an `anchor apple` and signing-identifier check against the live process). A path prefix such as `/System/…` is not enough, since Apple ships interpreters there that run the member's own code (the Ruby, Tcl and Tk frameworks, `osascript`, Script Editor, Shortcuts) and any of them can hide a window. The list is minimal and was found by inspection, not by observing a locked or prompting Mac; a program missing from it is reported by name. No third-party app is allowed: password managers, DRM video players and screen-sharing tools are reported by name for allies to judge, since a bundle id can be copied and an allowlist would need code-signature checks. Without Screen Recording every other app's window reads "not shared", so nothing is read then. A poll in which normal windows of two or more other apps all read "not shared" is skipped as unreliable (a permission granted to a running agent can read that way until it restarts), but once every poll has read that way for five minutes while the permission says granted, the readings are believed and the apps reported. Details: `faro-platform-macos`'s `hidden_windows` module; the counting and timing rules are shared with Windows in `faro_platform::hidden_windows`.

**Windows hidden from capture (Windows).** `SetWindowDisplayAffinity` with `WDA_EXCLUDEFROMCAPTURE` removes a window from every capture, and `WDA_MONITOR` blacks it out; either keeps its content from Faro. On each poll the agent lists the top-level windows (`EnumWindows`) and reads each visible one's display affinity, owner and size: never a title or anything drawn. Minimized and cloaked windows (another virtual desktop, a suspended Store app) don't count. The rules are the macOS ones (`faro_platform::hidden_windows`), in pixels: hidden windows adding up to 200 × 200 for two polls in a row, thin strips (under 64 pixels) counting only once an app has five or more, reported again every hour while it goes on and as new after five minutes without one. Apps are told apart by the subject of a valid embedded Authenticode signature together with the executable's file name, else by executable path, and the report says who signed the app: "*Viewer (signed by Example Inc.)*" or "*Viewer (unsigned)*". Allowed: executables directly in `System32` (not a subfolder: several are writable by standard users) or directly in one package folder of `SystemApps` (`SystemApps\<package>\x.exe`) under the Windows folder from `GetSystemWindowsDirectoryW` (not the environment), whose file and folder are owned by a trusted owner such as TrustedInstaller and not writable by others (`acl::writable_by_others`). They use it for some of their own UI (credential prompts). Excluded even there: hosts that run the member's own code (`rundll32`, `mshta`, script hosts, PowerShell, `cmd`, `conhost`, `dllhost`, `regsvr32`). No third-party app is allowed. Unlike macOS, reading another process's affinity needs no permission, so there is no unreliable reading. Details: `faro-platform-windows`'s `tamper` module.

*Status (Windows): implemented for a stopped service (its heartbeats stop, so the instance raises a missed check-in alert), a killed agent, a clock change (Windows tells the service), and program files made writable by a non-administrator (`IntegrityFailure`). A VPN and a virtual machine are context only, as on a Mac (the "Browser without extension, VPN, VM, RDP" row in the table above).*

**Instance downtime vs. device tamper.** On a self-hosted instance, the server itself can go down (a power cut, a Pi reboot). The liveness monitor records its own uptime (`instance_uptime`). After an instance restart it waits for the grace period, counted from when the current run started, before judging any device, so a gap that overlaps its own downtime is not taken as device silence. That start is held in memory: the judging itself does not read the `instance_uptime` table. Devices queue events offline and upload them later, and the hash chain shows whether anything is missing.

### 3.8 Distribution and updates in a self-hosted world

- **One build for all instances.** The Faro project builds, signs and notarizes the installers. Instances do **not** rebuild or re-sign clients, because macOS notarization and Windows signing would be out of reach for most self-hosters.
- **Binding to an instance happens at enrollment, not at build time.** The installer is generic. The member enrolls with a link or QR code (`faro://enroll?i=https://faro.example.org&c=XXXX-XXXX`, with the member key's fingerprint `m` and a link secret `s`, which the instance is never sent: §5.2 step 4) or by pasting the instance URL and a code. The client fetches `/.well-known/faro` (the instance's ID, its identity public key and version), shows the instance name for confirmation and records the instance ID and identity public key, which later checks compare. The instance signs nothing with that key, so the comparison notices an instance that was reinstalled or replaced, not one that serves a copy of the old document; the device relies on the member's signatures, not on the instance, for what it trusts. On macOS the link opens the agent, which asks the root service to enroll; the service does so only after an administrator approves in the system's own password dialog (Authorization Services, right `org.faro-project.enroll`; DEVELOPMENT.md, "Enrolling from the agent").
- **Updates go through the instance.** The service asks *its instance* for update metadata, and the instance mirrors and caches signed releases from upstream. The **client verifies the project's signatures** (TUF-style: an offline root key, plus targets and timestamp keys) itself, so a compromised or malicious instance can delay updates but can't push code. Instance admins can **pin a version channel** (`stable`, `stable-1`) for managed fleets, such as a college lab. Air-gapped instances can load release bundles by hand.
- **Models and blocklists use the same signed channel.** Each is one target, a *data bundle* (a manifest and the file it describes, PROTOCOL.md §8.1), with its own version, platform and arch `any`, and an optional `min_client`. The service installs one only if it is newer than the copy the package ships and than any it installed before, and only after the same checks the packaged copy passes (licence allowlist, attribution, BLAKE3, §11). It switches the detector to it between two captures, without a restart and without touching a frame (§3.5). The packaged copy stays as the fallback, and the attribution is written next to the packaged notices.
- *Status: `faro-update` verifies the metadata, and `faro-server` has the mirror (`server/src/updates`, PROTOCOL.md §8). It verifies against the project root before storing anything, prefetches what the instance's channel selects, fetches other listed artifacts on demand, and has an air-gapped `updates import`, bounds its on-demand fetches and keeps the older roots a client with an older root needs (PROTOCOL.md §8.3). On macOS the service updates itself (`crates/faro-service/src/update`). Every few hours it checks its instance's mirror and verifies the release against the root shipped in the package (`/Library/Faro/update-root.json`). It never goes below its own version, downloads with streaming verification, checks the package's own Developer ID signature and notarization (a rejected package is reported as an integrity failure, §3.7), and installs through a one-shot launchd job (`org.faro-project.update`). That job also restarts the service and agents if an install fails. A package that fails three times is skipped. Releases are built, signed and published by `.github/workflows/release.yml` to `https://updates.faro-project.org/`, and `update-timestamp.yml` re-signs the timestamp every 8 hours (DEVELOPMENT.md, "Releasing"). A desktop service that has had nothing from its instance for 7 days past the expiry of the last metadata it verified reports its update check as failing in its status, so a held-back instance shows (PROTOCOL.md §8.2). Models and blocklists come through the same channel (`crates/faro-service/src/update/artifacts.rs`): the release lists the packaged image model and the packaged domain list (`/Library/Faro/domains`), and a service with ONNX Runtime installs a newer model; any service installs a newer domain list, and the packaged copies stay as the fallback. Windows: the service installs the MSI itself, with `msiexec`, started detached so that it outlives the service that the MSI stops. Before it does, the update metadata is verified against the project's signatures, as on a Mac (a target's `min_os` is read as `10.0.<build>`), and it checks the Authenticode signer, Faro's UpgradeCode and the version inside the MSI (`crates/faro-service/src/update/msi.rs`). No Windows package is published until one is signed. Not done yet: the project's own root keys (the key ceremony, KEY-CEREMONY.md). Linux is proposed to update the same way, from the instance's mirror, rather than from a package repository ([LINUX.md §12](LINUX.md#12-updates)).*

---

## 4. Faro Instance (`faro-server`)

### 4.1 Responsibilities, kept deliberately small

1. Accounts and auth for members, allies and instance admins.
2. The public-key directory: each account's one key set (a signing key and a bound encryption key), device signing keys counter-signed by members, and the signed records of who checked whose keys, served to their signer only.
3. **Encrypted mailbox**: accept signed and encrypted events and reports, and store the blobs.
4. **Liveness monitor**: heartbeats → missed-check-in alerts.
5. **Notifier**: email (Web Push is planned), timed by urgency. Notifications carry no content. If the operator turns it on, it also wakes Faro Ally on a phone through the push relay (§4.6), for the urgencies each person chose (§5.4).
6. Invites, relationships and instance administration.
7. Update mirror.

It does **not** run ML, decrypt anything, build reports or hold any unblurred image.

### 4.2 Packaging: optimized for non-expert admins

| Concern | Default | Scales to | Status |
|---|---|---|---|
| Delivery | A `faro-server` binary and an official **container image** (multi-arch: amd64, arm64) | Helm chart | Binary and image built. The binary is glibc-linked, not static (`deploy/Dockerfile`). Helm chart planned. |
| Database | **SQLite** (WAL, `sqlx`), a single file | **Postgres** for colleges or large ministries (same code via `sqlx`, chosen by `FARO_DATABASE_URL`) | SQLite built. Postgres is experimental and unsupported in the beta: every write transaction takes one advisory lock first (`Db::begin_write`), which gives it SQLite's one-writer behaviour, but that path has not been run against a real server. |
| Blob storage | **Local disk** directory | Any S3-compatible store (MinIO, R2, B2, AWS) | Local disk built. S3 planned (`server/src/blob.rs`). |
| HTTPS | **Built-in ACME** (`rustls-acme`) when given a domain | Behind an existing reverse proxy (Caddy, nginx, Traefik) with `--behind-proxy` | Built. |
| Email | Any **SMTP** server (church Google Workspace / Microsoft 365, Mailgun, SES) | n/a | Built. |
| Push | **Web Push (VAPID)**, keys generated on first run | n/a | Planned. Only a CHECK constraint in `0001_init.sql` mentions it. |
| Web app | Ally, member and admin UIs **embedded in the binary** and served from the same origin | n/a | Built. The bundle isn't signed and has no Subresource Integrity (§5.3). |
| Jobs | In-process workers (liveness, notifier, retention, update mirror) | Separate `faro-server worker` processes on Postgres | In-process built; each worker's status shows in the admin overview and in `faro-server doctor` (`worker_status`). The `worker` subcommand is planned. |
| Backups | `faro-server backup` writes a consistent snapshot (DB + blobs) to a tarball or S3 | n/a | Tarball built. S3 planned. |
| Config | A single `faro.toml` plus env-var overrides. A first-run web setup wizard creates the admin account and tests SMTP | n/a | Built. |

**Hosting options, documented for each kind of host:**
- **Individual / small group**: a $5 VPS, a Raspberry Pi 4/5 at home, or a home server. For a home server without a public IP, use **Cloudflare Tunnel or Tailscale Funnel**. Devices need to reach the instance from anywhere, so a LAN-only instance isn't supported.
- **Church / ministry**: a VPS or existing church IT server via `docker compose up -d`.
- **College**: their own infrastructure, with Postgres and S3 (both planned), an internal SMTP relay and optional SSO (§4.5).

**Resource guide** (estimated; confirm with the pilots):

| Instance size | Active devices | Hardware | Storage (30-day retention) |
|---|---|---|---|
| Individual / small group | ≤ 50 | Raspberry Pi 4 or a 1 vCPU / 1 GB VPS | ~1 GB |
| Church | ≤ 1,000 | 2 vCPU / 2 GB | ~10 GB |
| College | ≤ 10,000 | 4 vCPU / 8 GB + Postgres | ~100 GB (S3 recommended) |

Per device: about 288 heartbeats a day (~90 KB) plus a 20–200 KB daily report, so roughly 0.3 MB/day.

### 4.3 Roles within an instance

| Role | Can | Cannot |
|---|---|---|
| **Instance admin** | Configure the instance (SMTP, domain, retention, registration mode, update channel), invite people, disable or re-enable accounts, grant or revoke the admin role, ask for an account to be deleted (§12), see **operational metadata** (device counts, last-seen, storage use, delivery failures) | Read any report, thumbnail, URL or rating. Enroll devices for someone else. Add themselves as anyone's ally. Disable or delete an account or change a role silently, or do any of these to their own through the console |
| **Member** | Enroll their own devices, invite and approve allies, see everything their allies see, delete their account (§12) | Hide events from allies, delete sent reports early (retention is the same for everyone, and a deleted account's data stays for a 7-day hold) |
| **Ally** | Read reports and alerts for members who approved them, set notification preferences, delete their account (§12) | Change a member's settings or devices |

**Roles are not key kinds.** Every account has one key set, made once in the browser (PROTOCOL.md §4.3), whatever its roles. Member, ally, participant and facilitator are relationships between accounts, recorded in signed lists that name those keys. An account without keys can still sign in, and an admin can still administer; anything that needs keys answers `409 keys_required` until it has them.

**Admins are users.** The admin role is an extra on an ordinary account, not a separate kind of account: an admin can be a member or an ally like anyone else, and one admin can disable another admin's account. Nobody can disable their own account, and the last enabled admin can't be disabled.

**Granting the admin role.** An admin can make another account an admin, or take the role away, under Admin → People (`PUT /admin/api/users/{id}/admin`). The rules match disabling: nobody changes their own role, and the instance keeps at least one enabled admin who isn't being deleted. A disabled account can't be granted the role, and an account being deleted can't be changed. Every change is written to the admin log (`admin_log`, shown on the People page) and emailed to the person and every other enabled admin, the one who made it included. These notices name who did it, are always sent at once, and aren't alerts: no member's feed shows them and no ally hears of them. They aren't tamper-class either, since the role changes nothing about monitoring. If nobody can sign in as an admin, an operator with access to the server runs `faro-server admin grant --email …`, which follows the same rules and sends the same notices ("someone with access to the server"). With `--create` (and an optional `--name`), it first creates the account if no account has that address: a member with no keys, as at setup, who signs in with an email link and sets up keys like anyone else, and is emailed how to sign in (`account_created` in the admin log). The admin log is kept: retention never prunes it, and an account's purge only takes the account's id out of its entries. The role still gives no access to content: the admin routes return configuration and account metadata only.

**Disabling or deleting an account is never silent.** Deleting is in §12. A disabled account can't sign in and its sessions end. Faro always tells, by email, the person themself and everyone allied with them: their allies (`account_disabled`), and each member they are an ally for, with that member's other allies (`ally_disabled`). These alerts are urgent and tamper-class, so they can't be switched off, only moved to the digest. Disabling stops sign-in, not monitoring: the account's devices keep reporting and alerting its allies. Re-enabling tells the same people (`account_enabled`, `ally_enabled`, normal urgency). Both are also written to the admin log (`account_disabled`, `account_enabled`: which account, which admin, from the console, and when) and emailed at once to every other enabled admin. The admin who did it isn't emailed, and neither is the person, who has the notice above. Like role changes, these log emails aren't alerts and aren't tamper-class: the tamper-class part is the notice to the person and their allies. Disabling and re-enabling are only done in the console; there is no command-line path.

**Registration modes** (admin setting): `invite-only` (default), `open` with an email-domain allowlist (for example `@college.edu`), or `closed`.

**Groups** are a place for people doing this together, such as "Men's group, Tuesday", run by one or more facilitators who invite and look after it. Being in a group, or facilitating one, gives no access to content: only an approved ally link does that. Groups can propose alliances, but a link becomes active only when the member approves it. See [GROUPS.md](GROUPS.md).

### 4.4 Tables

The schema is `server/migrations` (`0001_init.sql` to `0034_ally_link_proof.sql`, run in order at start-up); that is the reference, and this section is only a map. The 59 tables below were listed by running every migration against an empty SQLite database and reading the table names back. A database made by protocol version 1 is refused, not migrated (PROTOCOL.md §15.11). Timestamps are Unix milliseconds in `BIGINT` columns, and only `BIGINT` and `TEXT` are used, so the same files run on SQLite and Postgres.

| Area | Tables |
|---|---|
| Instance and accounts | `instance`, `users` (`is_admin`, `is_member`, `is_ally`, `disabled`: roles are flags, not a list), `sessions`, `push_registrations`, `magic_links`, `setup_tokens`, `admin_log`, `branding` |
| Keys and trust | `account_keys` (one live row for each account: the two public keys, the signed binding and the wrapped copies of the seed; a replacement revokes the row and keeps its public keys), `person_endorsements` (who checked whose keys, by a safety code or a private link, PROTOCOL.md §5.2, §5.3), `key_transfers` (a seed sealed for another of the person's devices, kept five minutes, §4.4), `member_manifests` (the signed recipient lists, PROTOCOL.md §5.1), `ally_links` (state `pending`, `active` or `removed`; `endorsement_json` holds the member's signed `PersonEndorsement` of the ally; `rekeyed_at` marks a link that began again after keys were replaced; `link_proof_json` holds the ally's link proof while the link waits, PROTOCOL.md §5.3), `invites` |
| Devices | `devices` (status `pending_endorsement`, `active` or `removed`; the member-signed endorsement is in `member_sig`; head, liveness and `last_report_at`; `link_proof` is the proof the device sent when it enrolled, if any, dropped once the device is approved or removed, PROTOCOL.md §5.3), `enroll_codes`, `deleted_device_tokens`, `device_inbox_keys` and `block_lists` (website blocking, PROTOCOL.md §12) |
| Ciphertext and its metadata | `events` (the signed header verbatim, and the effective urgency), `event_recipients`, `reports`, `report_recipients` (one wrapped key for each recipient), `blobs`, `feed_resolved` and `feed_notes` (the items a member resolved, and their explanations, signed and sealed to their allies, PROTOCOL.md §11.6) |
| Alerts and notifications | `alerts` (with `repeat_count` for coalesced repeats), `notifications` (with `push_due_at` for a push still owed), `notification_defaults` and `notification_exceptions` (email mode and push switch per urgency), `notification_quiet_hours` (one set per person, with its time zone) |
| Liveness and operations | `instance_uptime`, `liveness_episodes`, `retention_overrides`, `worker_status` (one row for each background worker) |
| Groups | `accountability_groups`, `group_participants`, `group_history`, `group_invites`, `group_notices`, `group_join_requests`, `group_meeting_prefs`, `alliance_proposals`, `proposal_blocks`, `pairing_suggestions` |
| Group keys and messages | `group_roster_log`, `group_roster_snapshots`, `group_roster_members`, `group_epochs`, `group_epoch_keys`, `group_messages`, `group_message_recipients`, `group_posts`, `group_post_recipients`, `reach_outs`, `reach_out_recipients`, `reach_out_dismissals`, `reach_out_prefs`, `quiet_hours_bypass` |

There is no `envelopes` table: a wrapped key is stored with the item it opens, in `event_recipients`, `report_recipients` and the group message and block-list tables. An account's purge removes every row that names the person (§12, and DEVELOPMENT.md invariant 6).

### 4.5 API surface (v1)

The route table is `server/src/router.rs` (120 route registrations at the time of writing), and each area's handlers are in `server/src/api`. This section lists the areas; it does not repeat the table. Handler errors, limits and the body shapes are in the handlers and in the types of `faro-proto`'s `api` module. The paths of the update mirror, the well-known document and three device routes are constants in `faro_proto::api`. The groups routes are listed in [GROUPS.md §16](GROUPS.md#16-api).

| Area | Routes | Notes |
|---|---|---|
| Discovery | `GET /.well-known/faro` | Instance id, name, identity public key, server version and the oldest client version it accepts |
| First-run setup | `GET`, `POST /v1/setup` | One setup token; creates the first admin |
| Browser sign-in | `POST /v1/auth/magic-link`, `/v1/auth/magic-link/verify`, `/v1/auth/logout` | Email link only today; passkeys (WebAuthn) are planned, and SSO later |
| The signed-in person | `GET`, `PATCH`, `DELETE /v1/me`, `POST /v1/me/deletion/cancel`, `GET`, `PUT /v1/me/notification-prefs`, `GET`, `PUT /v1/me/retention`, `GET /v1/privacy-notice`, `GET /v1/branding`, `GET /v1/branding/logo/{file}` | Deleting an account is asked for and held for 7 days (§12). `PATCH /v1/me` also sets the person's time zone (empty follows the instance's): their computers' report days and the web's times follow it |
| Account keys and the recipient list | `GET`, `PUT /v1/me/keys`, `PUT /v1/me/keys/wrapped` (a `KeyRewrap` signed by the account), `POST /v1/me/keys/replace`, `GET /v1/members/{id}/keys`, `PUT /v1/me/recipient-manifest`, `GET /v1/members/{id}/recipient-manifest` | PROTOCOL.md §4.3 and §5.1. Replacing keys needs a sign-in within 10 minutes and is refused for 24 hours after the last time |
| Comparing safety codes and moving keys | `GET /v1/me/endorsements`, `PUT`, `DELETE /v1/me/endorsements/{user_id}`, `GET`, `PUT /v1/me/key-transfers/{id}` | A person's own records, served to them alone (PROTOCOL.md §5.2). A key transfer is a sealed box the instance can't open, served once to the account's own session (§4.4) |
| Devices | `POST /v1/me/enroll-codes`, `GET /v1/me/devices`, `DELETE /v1/me/devices/{id}`, `PUT /v1/me/devices/{id}/name`, `POST /v1/devices/enroll`, `GET /v1/devices/self`, `POST /v1/devices/{id}/endorse` | Device requests carry a token and a signature (below). `POST /v1/devices/enroll` takes an optional `link_proof`, which `GET /v1/me/devices` serves to the device's owner only (PROTOCOL.md §5.3) |
| Device uploads | `POST /v1/events:batch`, `POST /v1/heartbeat`, `POST /v1/reports`, `POST /v1/devices/self/reach-out` | Signed headers plus ciphertext; the reach out is a content-free tap (PROTOCOL.md §11.5) |
| Live hints | `GET /v1/live` (a person), `GET /v1/devices/self/live` (a device) | WebSockets that say what changed, never what it is (PROTOCOL.md §9) |
| Website blocking | `PUT /v1/devices/self/inbox-key`, `GET /v1/devices/self/block-list`, `GET`, `PUT /v1/me/block-list` | A member-signed list sealed to each computer (PROTOCOL.md §12, BLOCKING.md §6) |
| Allies | `POST /v1/me/invites`, `GET /v1/invites/{token}`, `POST /v1/invites/{token}/accept`, `POST /v1/invites/{token}/join` (member invitation, signed in), `GET /v1/me/allies`, `DELETE /v1/me/allies/{ally_id}`, **`POST /v1/me/allies/{ally_id}/approve`**, `GET /v1/ally/members`, `DELETE /v1/ally/members/{member_id}`, `PUT /v1/ally/members/{member_id}/link-proof` | `approve` is the only route that activates a link (§4.3, DEVELOPMENT.md invariant 7). `POST /v1/me/invites` with `send_email: false` emails nothing, for a link the member sends themself. The instance can't check a link proof, and storing one activates nothing (PROTOCOL.md §5.3) |
| Feed and ciphertext | `GET /v1/ally/feed`, `GET /v1/ally/chain`, `GET /v1/blobs/{id}`, `PUT /v1/me/feed-notes` | The feed takes `order=asc` (the default, oldest first, for polling) or `order=desc` (newest first, each page before the cursor, so a long window shows the newest items); `GET /v1/ally/chain` serves one device's stored headers (PROTOCOL.md §3.5). A member resolves or explains their own items with `PUT /v1/me/feed-notes`: resolved is theirs alone, an explanation is signed and sealed to their allies (PROTOCOL.md §11.6). Blobs are served directly; presigned S3 URLs are planned |
| Groups, proposals, messages | About 50 routes under `/v1/groups`, `/v1/group-directory`, `/v1/group-invites`, `/v1/me/group-invites`, `/v1/proposals`, `/v1/me/proposals`, `/v1/me/proposal-blocks`, `/v1/join-requests`, `/v1/me/join-requests`, `/v1/reach-outs`, `/v1/me/reach-outs`, `/v1/me/message-recipients`, `/v1/me/reach-out-settings`, `/v1/me/reach-out-prefs`, `/v1/me/quiet-hours-bypass`, `/v1/group-messages` | Listed in GROUPS.md §16. None activates an alliance but `approve` |
| Update mirror | `GET /v1/updates`, `/v1/updates/timestamp.json`, `/v1/updates/targets.json`, `/v1/updates/roots/{file}`, `/v1/updates/targets/{name}` | Public, project-signed (PROTOCOL.md §8) |
| Admin console | `/admin/api/overview`, `users` (list, disable, enable, delete, cancel a deletion, grant or revoke the admin role), `log`, `groups` (paged by `limit` and `offset`; close; list or unlist), `settings`, `branding`, `branding/logo`, `smtp-test`, `invites` | Admins only; configuration and aggregate metadata, never content. The overview includes the workers' status |

Everything else falls through to the embedded web app (`server/src/web.rs`); API paths it doesn't know keep the JSON 404.

Device auth uses a device token **plus** an Ed25519 signature on every request, over the method, the path relative to the instance's base URL, the device, a timestamp and a hash of the body (PROTOCOL.md §6). Browser routes use the session cookie, which the CSRF middleware checks (§9). Behind a reverse proxy (`--behind-proxy`) the per-address rate limits read `X-Forwarded-For`, and only from a loopback or private peer; `faro-server doctor --behind-proxy` checks a configuration as that mode runs it (SELF-HOSTING.md).

### 4.6 Faro Ally and the push relay (in development)

**Faro Ally** is an app for allies, for macOS, Windows, iPhone and Android. It is in development and not released. It is a Tauri shell (`apps/ally`) around a second build of the web app, and all its network traffic goes through a Rust core (`crates/faro-ally`): the pages never reach the network themselves. It signs in with an emailed link and holds an app session (`Authorization: Bearer`, ending 90 days after last use, never an admin session). It polls `GET /v1/ally/summary` and shows notifications in the same words as the email. The design is [ALLY-APP.md](ALLY-APP.md), and [ALLY-APP-PLAN.md](ALLY-APP-PLAN.md) says what changed from it.

**The push relay** (`relay/`, binary `faro-push-relay`) is the one service the Faro project is meant to run, because only an app's publisher can send to Apple's and Google's push services. It keeps no database. It is off unless the operator sets `push.relay_url` and the ally turns push on in the app. A push shows one of two fixed sentences and names no one. The relay, and Apple or Google, can still learn that a phone has Faro Ally, which instance woke it (by its public key and address), when, and whether it was urgent ([ALLY-APP-PLAN.md §1](ALLY-APP-PLAN.md#what-the-relay-costs-plainly)). A test relay has answered at `push.faro-project.org` since 2026-12-13, for Android only; no push has reached a real phone through it.

---

## 5. Cryptography, trust and urgency

### 5.1 Primitives

- Device signing: **Ed25519**. Account signing keys: **Ed25519**. Account encryption keys: **X25519**. Both account keys come from one seed (PROTOCOL.md §4.3).
- Content: **XChaCha20-Poly1305** with a random per-item content key (CK).
- Key wrap: `crypto_box_seal(CK, pubkey)` for each active ally **and for the member's own key** (transparency).
- Passphrase and recovery-code wrapping: **Argon2id**. A passkey copy uses the WebAuthn `prf` secret instead (PROTOCOL.md §4.3).

### 5.2 Key lifecycle

1. **Every account makes its keys once,** in the browser, before the first thing that needs them (PROTOCOL.md §4.3). The browser makes a 32-byte seed, derives the signing and encryption keys from it, signs the binding of the second to the first, and uploads the public keys with the seed wrapped under a **recovery code** and, optionally, a passphrase. A browser can also keep a copy under a passkey, and in the Faro Ally app, on a device with a fingerprint or face check, a copy only that check opens (ALLY-APP.md §9.3). A passphrase is optional wherever one of those exists; the recovery code is the one copy every account has. A device that is already unlocked can hand the seed to another of the person's devices (PROTOCOL.md §4.4).
2. **Two people check each other's keys,** in one of two ways. **By a private link** (PROTOCOL.md §5.3): the member's browser puts a secret made from their seed, and their signing key, into an invitation link that the member sends themself. The secret is tied to the invited address. The ally's browser stops and takes the acceptance back if the instance serves another key for the member, and otherwise uses the secret to prove its own key. The ally says whether the member sent the link themself, and a yes takes the place of the comparison for them; the proof takes its place for the member. **By a safety code,** when the instance emailed the invitation, when the ally isn't sure where the link came from, when the proof is more than 7 days past the link's expiry, when two waiting people claim one link, when the member's last signed list names the ally with another key, when either of them replaced their keys, or when the two met in a group. The member can see the code beside every ally, approved ones included, and compare it at any time. The code is over the two signing keys: one code for a pair of people, the same on both screens. Either way each signs a `PersonEndorsement` of the other's signing key, kept by the instance and served to its signer only (PROTOCOL.md §5.2). A person is *verified* for you while your endorsement names the key the instance serves for them now.
3. **The member approves the ally,** always by a click of their own. The member signs an endorsement of the ally's signing key and the next recipient list, with the ally's keys in it, and the instance stores both in one transaction (`POST /v1/me/allies/{ally_id}/approve`). Devices only encrypt to keys in a member-signed list, so neither the instance operator nor someone who breaks into the server can add an eavesdropping key. The list carries each ally's display name too (PROTOCOL.md §5.1), so a device names allies without trusting the instance, and each ally's signing key, so it shows the same safety code the two people can compare.
4. **Device enrollment:** the member's signing key signs the device's public key. First the member's browser checks that the key is the device's, and not one the instance put in its place. The enrollment link carries a secret made from the member's seed, which the instance is never sent, and the device uses it to prove its key (PROTOCOL.md §5.3). A proof from a link made on the page that is still open is approved by the page itself, once for each link, until 2 minutes after the link expired, and only if the recipient list to sign is exactly the one the page showed beside the link; the member is told. Any other valid proof takes a click, until 24 hours after the expiry. Without a valid proof (a code typed by hand, a command from the page's terminal section, whose link leaves the secret out, an older client, an expired proof), or when two waiting devices claim one link, the member compares the key fingerprint the device shows.
5. **An account that loses every way to open its keys replaces them** (`POST /v1/me/keys/replace`, PROTOCOL.md §4.3). Nothing carries over, because everything other people trusted was a statement about the old signing key. Every active ally link, in either direction, ends the way an ally leaving ends it and starts again as waiting, with an alert that can't be switched off (`ally_removed`, detail `rekeyed:`). Every device of the account is removed (`device_removed`, detail `keys_replaced`): each pinned the old key and has to be enrolled again. The account's recipient lists, block lists and endorsements are deleted, and in a group the roster's entry changes by a key change a facilitator signs. Then each pair compares the new code and the member signs a list again (steps 2 and 3). What was sealed to the old key stays closed. It needs a sign-in within the last 10 minutes, emails the person and everyone whose link ended, and is refused for 24 hours after the last time.

### 5.3 Trusting the instance operator

Self-hosting means many operators with varying security skills. The design assumes **the instance can be curious or compromised** and limits the damage:

| Operator / attacker could… | Mitigation |
|---|---|
| Read reports | E2EE. Only ciphertext is stored |
| Insert their own key as someone's ally | A device encrypts only to keys in the member's signed list, and the member's client signs a key into it only after endorsing that signing key, which it does only after the member compares the safety code, or after the ally's link proof shows that their key came from someone who held the member's private link, and the member approves (PROTOCOL.md §5.3). Limit: the proof is as good as the link's secrecy. An operator who can read the link on its way, in a mailbox they run for example, can prove a key of their own, so the page tells the member not to email it, and an invitation the instance emails carries no secret and needs the safety code. A comparison also shows that the person on the call is the right one, now; a proof doesn't (§9) |
| Put a device key of its own in place of the member's device | The member's browser signs a device key only when the device proved it held the enrollment link's secret, which goes from that browser straight to the device, or after the member compared the fingerprint the device shows. Limit: whoever gets the link or its QR code and uses it before the member's device is approved without a comparison. A comparison would have shown that; a proof can't tell. The code works once and for 10 minutes, the page names each device it added, a device refused with a used code says to look for one the member doesn't recognise, and the member removes it |
| Forge, replace or suppress events and reports | Headers are device-signed and device keys member-endorsed. The feed carries each signed header and endorsement, and every reader's browser checks them against the member's key (their own, or one an ally checked by safety code or private link), the ciphertext against the signed `body_hash`, and each device's hash chain (PROTOCOL.md §3.5). A forged or replaced item is marked unverified and its details hidden; a dropped event shows as a gap. Limits: a gap can't say whether the device or the instance lost it, and the newest events can be withheld until a later event or daily report shows the gap |
| Push a malicious client update | Clients verify **project** signatures, not instance signatures |
| **Serve malicious web-app JavaScript to steal keys** | The hardest risk, common to all web E2EE. With one key set for each account, a stolen seed also signs as that person: their recipient list, device approvals, block lists and messages (PROTOCOL.md §15.10). Mitigations: (a) *planned, not built:* the embedded web app is a **project-signed, versioned bundle**, and the server refuses to start with an unsigned bundle unless run in `--dev` (today the server serves whatever bundle it was built with); (b) *planned:* a **Faro Ally desktop app** (Tauri, project-signed) gives security-sensitive allies a client that doesn't load code from the instance; (c) a strict CSP (built), plus Subresource Integrity (*planned*, not built); (d) document honestly that an ally using the web app trusts the instance operator not to modify the code |
| Make a page look like a Faro security message (instance branding) | Branding is plain text, one short line, labelled as the instance admins', and shown only in page chrome (header, footer, sign-in and setup pages), never in alerts, feeds, reports, safety codes, fingerprints, tamper warnings, enrollment or emails. The logo is decoded and re-encoded to PNG by the server (SVG refused) and always sits next to Faro's, never in place of it |
| See metadata | Accepted: who is linked to whom, device counts, timing, event kinds and **urgency levels** (§5.4). Documented in the operator privacy notice |

### 5.4 Urgency flags

Every event carries a **plaintext, device-signed `urgency`** so the instance can decide *when* and *how* to notify without decrypting anything.

| Urgency | Produced by | Default delivery |
|---|---|---|
| `urgent` | `high` rating flag, `medium` rating flag (by default), every tamper event, uninstall, chain gap, invalid signature, missed check-in past grace, upload stall, a computer removed by its member, an account disabled by an admin, a member asking for their account to be deleted | **Immediate** email, and a push to Faro Ally on a phone where push is on |
| `normal` | `medium` flag (if the member chooses), settings change, ally added or removed, pause or resume, an account re-enabled, an ally deleting their account, a deletion cancelled | Bundled into the **next hourly digest** |
| `none` | Clean captures, heartbeats, low-rated flags, context signals | Only in the daily report |

- Server-generated alerts (missed check-in, chain gap) set their own urgency.
- **Each person chooses how they hear about people** on the Notifications page (`GET|PUT /v1/me/notification-settings`, `server/src/api/prefs.rs`). A **default** applies to everyone they hear about: themself and each member they are an ally for. For each urgency it has an email mode (immediate, digest or off) and a **push switch**, two separate choices, so a push can come without an email. An **exception** for any one of those people replaces the default whole for alerts about them. Built in, when nothing is stored: urgent → immediate email and push, normal → digest, none → off, with no push for either. There is **one set of quiet hours** per person, and it holds emails and pushes alike. The exception is **tamper-class alerts** (listed below): they **can't be turned off, only moved to the digest**, so tamper can't be silenced quietly. Push never takes the place of that email.
- **What a push choice does** (`notify::policy::delivery`). With push on and an immediate email, the phone is woken when the email goes, so the email's merge window and interval limit those pushes too. With push on and the digest or no email, the phone is woken on its own, after quiet hours (`notify::send_pushes`), at most once per person every two minutes (`PUSH_MIN_INTERVAL_MS`, counting every push the person was sent); what comes due meanwhile goes as one push when the two minutes end. With push off, no phone is woken for that alert, whatever the email does. A push is best effort: it never delays or fails an email, and it carries no words (§11 of ALLY-APP.md). An instance without a push relay owes nobody a push. Notices that are not alerts keep their own rules: reach outs and other group notices, and admin log notices, wake a phone exactly when they are emailed right away.
- **Tamper-class alerts** are the ones `notify::policy::is_tamper_class` picks out. If the email choice that applies to a recipient (their exception for the member, else their default) is off for the alert's urgency, the server sends it in the hourly digest instead (`notify::policy::effective_mode`), whatever the push switch says. Any other choice is kept. Quiet hours still hold them back, but for at most 12 hours from when they were queued (`notify::policy::hold_until`), however long the quiet hours are and even when a retry lands back inside them; the feed shows them at once. Ending an alliance doesn't stop them either: a tamper-class alert raised while someone was an ally still reaches them if the link ends before it is delivered, including in the seconds before it is fanned out, and its email says they can no longer view it. This applies to every recipient: the member and each ally. The list is:

  | Kind | Source | Urgency | Why it can't be switched off |
  |---|---|---|---|
  | `tamper` | device | urgent (floor) | Something interfered with Faro: a permission revoked, the agent killed repeatedly, an integrity failure, the clock changed, an account in use with no agent, a window hidden from capture, an iPhone's Screen Time access revoked, its web filter turned off or its Screen Time settings cleared, and the other §3.7 signals. Context-only signals (VPN, VM, remote desktop, browser without the extension) never become `tamper` events. |
  | `goodbye` | device | urgent (floor) | Faro was uninstalled or moved to another instance. |
  | `chain_gap` | server | urgent | Events are missing, were rewritten, or the device's history forked (§3.6, PROTOCOL.md §7). |
  | `invalid_signature` | server | urgent | An event or report arrived that the device's key didn't sign. |
  | `missed_checkin` | server | urgent only | The device went silent past the grace period. The normal-urgency "back online" alert of the same kind is not tamper-class. |
  | `upload_stalled` | server | urgent | The device is alive but not uploading what it records, or not sending its daily reports (PROTOCOL.md §7). |
  | `alerts_coalesced` | server | urgent | A device or member exceeded the alert rate limit; the alerts beyond it are counted on this one (`folded=N`) instead of each paging allies. The events themselves are stored and visible. |
  | `storage_quota` | server | urgent | A device is over its storage quota: new event bodies are not stored (headers are) and new reports are refused. |
  | `device_removed` | server | urgent | The member removed an active computer, which stops its monitoring, or replaced their keys, which removes every computer (detail `keys_replaced`). |
  | `ally_removed` | server | normal | The member removed an ally, an ally left, or one of the two replaced their keys (detail `rekeyed:`, and the link starts again as waiting). That is the most direct way to stop being watched. A removed ally is told too. A member who replaces their keys gets one entry in their feed for all of their allies, and each ally is told on their own. |
  | `account_disabled` | server | urgent | An admin disabled the account (§4.3). The person is told even though their account is disabled. |
  | `ally_disabled` | server | urgent | An admin disabled the account of one of the member's allies (§4.3). |
  | `account_deleted` | server | urgent | The member, or an admin, asked for the member's account to be deleted (§12). Sent to the member and their allies, and to a disabled member too. |
  | `ally_deleted` | server | normal | One of the member's allies asked for their account to be deleted, or an admin did (§12). |
  | `account_deletion_cancelled` | server | normal | A deletion was cancelled during its hold (§12). Sent to everyone who was told about it. |

  In the table, "urgent (floor)" means the instance raises the event to urgent with `EventKind::min_urgency()`, whatever the device signed. The source is the alert's source: a device kind never counts as a server kind, or the other way round. Everything else can be switched off, including flags of any rating, `settings_change`, `paused`, `resumed`, `agent_restarted`, `ally_added`, `member_settings_changed`, `account_enabled` and `ally_enabled`.
- The member chooses the threshold mapping within per-rating floors. The default and the floor are not always the same:

  | Rating | Default | Floor (lowest the member may choose) |
  |---|---|---|
  | `low` | `none` | `none` |
  | `medium` | `urgent` | `normal` |
  | `high` | `urgent` | `urgent` |

  Changing the mapping in either direction, including lowering `medium` flags to `normal`, is itself a `normal` event that allies are told about. The floors are enforced on the device: the instance can't see a flag's rating, so its own floor (`EventKind::min_urgency`) applies to event kinds, not ratings.
- A device keeps the mapping it last announced to allies. Devices that started before `medium` defaulted to `urgent` stay at `normal` until the member changes it; only new devices start at the new default, so allies never see a mapping change the member didn't make.
- **Group notices are not tamper-class.** Joins, leaves, removals, archiving, proposals and meeting reminders ([GROUPS.md §14](GROUPS.md#14-notifications)) are normal urgency, and the recipient's email choice for normal alerts about themself applies (their exception for themself, else their default). Existing kinds still fire for links formed in groups: removing an ally sends `ally_removed` whether the link began in a group or not. Leaving or being removed from a group ends no link.
- Notification text is content-free: *"Urgent: new alert for Sam on Laptop-X. Open Faro to view."* Details only appear after decryption in the app.
- **Privacy trade-off, accepted:** the operator can see *that* an urgent event happened and when, but not what it was. The operator privacy notice states this.

---

## 6. Reports and the ally experience

- **Daily reports are built on the device** (daily only today; weekly reports are planned). Each contains an activity timeline, counts by rating, flagged moments with reasons and blurred thumbnails, optional top domains and apps (off by default; turned on in `service.toml` today, with no web or menu control), and a tamper and health summary.
- **Urgent and normal items** go out as small encrypted events and trigger notifications according to §5.4.
- **Ally web app** (served by the instance; planned desktop app): unlock with a passphrase, a recovery code or a passkey (WebAuthn `prf`), or in Faro Ally with the device's fingerprint or face, and decrypt locally. Feed per member, urgency badges, device health, and conversation prompts. The product's real goal is honest conversation, not policing. *Status: the web app has the member and ally pages. Keys unlock with a passphrase, a recovery code, a passkey copy (built and unit-tested, never run in a browser: STATUS.md) or a transfer from another device; the crypto is a pure-JS TypeScript port of `faro-crypto`, since the page CSP rules out WebAssembly, checked against shared test vectors.*
- **Member view**: exactly what allies see, plus the false-positive note.
- **An ally of members on several instances** has one account per instance in v1. The planned ally desktop app can hold several instance accounts in one place.

---

## 7. Onboarding flows

**Instance admin**
1. `docker compose up -d` (or run the binary), point DNS at it, open `https://faro.example.org/setup`.
2. The setup wizard asks for the instance name, the admin account (signed in by an emailed link; passkeys are planned), SMTP settings (with a test email), the registration mode and the retention period.
3. The admin invites members, or shares the signup link.

**Member**
1. Accepts the invite, creates an account and its keys (a recovery code, and a passphrase or a passkey).
2. Downloads the official installer (the web app's computers page doesn't link to it yet), installs it and grants OS permissions with guided screens. The installer says plainly that **every account on this computer will be monitored** and suggests disabling the guest account. Enrolling the device (step 3) lists the existing accounts and warns if the guest account is on, before monitoring starts.
3. Chooses **Add a device** on the Computers page, which shows a code, a QR code and a link at once. Opens the link or scans the QR code on the device and confirms the instance name; on a computer an administrator approves. The member's browser then signs the device key: by itself if the page that made the link is still open, or with one click later (up to 24 hours after the link expired). A code typed by hand, a terminal command, or an older client needs the fingerprint compared first (§5.2 step 4).
4. Invites allies, who might be on the same instance or people who only ever use that instance's ally login. By default the member sends each a private link themself, by text, messenger or QR code, and approves them with one click once they accept. If the instance emails the invitation instead, the two compare a safety code first (§5.2 step 2).
5. Optional: browser extension (*planned*), a standard user account, and an ally who holds the admin password.

---

## 8. Data retention

- Configurable per instance by the admin, at least 7 days for each window when set in the console (the same floor members have). A shorter window applies only to data received after the change; older data keeps the window it arrived under. Members can choose **shorter** retention, never longer.
- Changing instance settings is never silent: every change goes in the admin log and is emailed to the other admins, and a longer liveness grace period or a shorter retention window also raises a `member_settings_changed` alert (`instance_weakened:…`) for every member, so each member's allies hear of it.
- Defaults: event headers 90 days, report and thumbnail blobs 30 days, alerts 90 days.
- A retention worker hard-deletes expired rows and blobs. Backups follow the same windows (the docs explain backup rotation).
- Deleting an account (§12) removes everything about the person through the same code path, after a 7-day hold. **Older backups still hold it until they are rotated out**, and restoring a backup taken before a deletion brings that account back, including its computers' tokens (SELF-HOSTING.md §9).
- Unblurred frames are never stored anywhere (§3.5), so retention only ever applies to ciphertext and metadata.

---

## 9. Security considerations

- **Threat model, in priority order**:
  1. The member evading monitoring on their own machine. Handled by the privilege split, the hash chain, heartbeats, permission monitoring and urgent tamper alerts. A determined admin can evade capture, **but not silently**.
  2. A curious or compromised instance operator (§5.3). Two of the defences rest on something the instance must not see: a device or an ally approved without a comparison was approved on a link proof, which is as good as the secrecy of the link the member passed on. A comparison gave more: it showed a stolen link, and it was made with the person, live. A proof verifies for whoever used the link first (PROTOCOL.md §5.3).
  3. A network attacker. TLS 1.3 everywhere and signed requests. The instance identity key recorded at enrollment is compared, not proven (§3.8), so it doesn't stop an attacker who controls the instance's name and certificate; member-signed keys and lists (§5.2) do.
  4. A malicious update. Project-signed, TUF-style updates verified on the client.
- The service never decodes image formats from the network or from the agent; it gets raw pixels only.
- `cargo fuzz` covers the parsers that read untrusted input: the IPC messages, the wire types (events, reports, the API, group messages and the roster log), update metadata and the whole update check, the domain bundle, and the DNS filter's packets and answers (DEVELOPMENT.md, "Fuzzing").
- Reproducible builds for the client and server (*planned*, not built).
- **Secure defaults for operators**: invite-only registration, automatic HTTPS (an admin passkey is planned), security headers, rate limiting, and a `faro-server doctor` command that checks the configuration (TLS, SMTP, backups, disk space, update freshness).
- **Every account is as strong as its mailbox.** Sign-in is by an emailed link only, because passkeys aren't built. Anyone who controls an account's mailbox can sign in as that person, whether member, ally or admin, so operators and users should protect mailboxes with two-factor sign-in. Report contents stay protected by the keys, which the server never sees: they open only with the recovery code, a passphrase, a passkey or a device copy.
- **Cross-site requests**: the session cookie is `HttpOnly` and `SameSite=Strict`; JSON endpoints also require `Content-Type: application/json`; and a middleware (`faro_server::csrf`) refuses any cookie-bearing request other than `GET`/`HEAD`/`OPTIONS` unless `Sec-Fetch-Site` is `same-origin` (or, when that header is absent, `Origin` is the instance's public origin). A request with neither header is a non-browser client and is allowed. Device routes use signatures, not the cookie, and are not checked.
- A third-party audit of the crypto and update design before 1.0.

---

## 10. Testing strategy

How to run each of these is in [DEVELOPMENT.md](DEVELOPMENT.md).

**What runs today**

- Unit and property tests in every crate. `cargo test --workspace` runs in CI on GitHub's hosted runners: macOS on Apple Silicon and on Intel, Windows (x64) and Linux (x64), with clippy and rustfmt (DEVELOPMENT.md, "CI runners"). The Linux job tests everything that isn't specific to macOS or Windows (the server, the shared core, the wire and crypto crates), and the Linux client against stand-ins, Xvfb and a private PipeWire. More jobs run it on headless desktops and under systemd (LINUX.md §17); they don't fail the run yet, and not all have passed on GitHub (LINUX.md §19). Extra jobs run the detector and the service with ONNX Runtime, and `faro-service` with its `dev` feature.
- **The Rust and web crypto agree.** `crates/faro-crypto/tests/data/web-vectors.json` is checked by `cargo test` and by the web app's `npm test`, in both directions (PROTOCOL.md).
- **A test that no unblurred frame is kept.** `crates/faro-detect/src/privacy_tests.rs` runs the pipeline under an instrumented global allocator: every watched buffer is all zeroes when freed, none is moved by `realloc`, and no frame-sized allocation is still alive when processing returns.
- **End to end, on SQLite.** `crates/faro-service/tests/e2e.rs`, `blocking_e2e.rs` and the server's integration tests (`server/tests`) run the real instance in-process, the real service with a synthetic screen (`faro_platform::synthetic`) and the member's and ally's browsers played with `faro-crypto`: onboarding, flags, urgency routing and notification timing, revoked permissions, uninstall and other tamper cases, retention and account deletion. The instance's workers are driven explicitly, so tests need no waiting.
- **Fuzzing.** `.github/workflows/fuzz.yml` runs every target nightly (DEVELOPMENT.md, "Fuzzing").
- **Web app.** Lint, type check, tests and a build run in CI, and the server's web-serving tests then run against the real bundle.
- **Release scripts.** `release/test-release.sh` runs the whole release flow with throwaway keys, and `installers/macos/check-pkg.sh` checks a built package.
- **iPhone and Android.** The Rust cores' tests run on the host. CI builds the iPhone app for the Simulator and a device and runs the FaroKit tests (`ios`), and builds the Android core and a debug APK and runs the app's unit tests (`android.yml`). Nothing runs on a real phone in CI.
- **The model gate.** `model-eval` compares a model with a baseline on the maintainer's screenshot set, which can't be in a public repository. It runs only on a runner that has the set. No baseline is committed yet, so until one is, the job warns and passes (DEVELOPMENT.md, "Model benchmark").

**Planned**

- Linux tests of Faro's windows, when it has any there.
- Playwright driving the ally web app, to check decryption, urgency routing and digest timing in a browser. Today the suite plays the browser with `faro-crypto`.
- The end-to-end suite against Postgres, which is unsupported in the beta.
- Reproducible builds (§9).
- Tests on real hardware in CI: real Screen Recording and Accessibility permissions, a real Windows service as SYSTEM, a real iPhone or Android phone. These are done by hand, and `STATUS.md` and `BETA.md` list what hasn't been.

---

## 11. Licensing

- All Faro code is **AGPL-3.0-or-later**: client, server, web app and installers. Anyone may use, modify and redistribute it. Whoever distributes a modified version, or runs one that people use over a network, must offer those people its source. For a monitoring tool this is the point: a fork can't quietly weaken the privacy guarantees (§3.5, §5.3) and keep the change hidden from the people it monitors.
- **Contributions** come in under the [Contributor License Agreement](../CLA.md). Contributors keep their copyright and grant the maintainer a license that includes distributing their work under other terms: an app-store build (app-store terms conflict with the GPL family, which matters for the iPhone client), or a commercial edition. The CLA also promises that every contribution stays publicly available under the AGPL or another OSI-approved license, and lets these rights pass to a future steward such as a nonprofit (§14, question 1).
- **Trademark**: the license doesn't grant trademark rights. Keep the "Faro" name and logo for official builds so that users can tell which installers are signed by the project. Forks distribute under their own name.
- **Third-party components must be permissive** (Apache-2.0, MIT, BSD, ISC, CC0 and similar; MPL-2.0 only as an unmodified dependency), so that every edition of Faro can include them. That rules out GPL or AGPL dependencies, non-commercial model weights and blocklists that don't allow redistribution. CI runs `cargo-deny` to enforce this for Rust dependencies, and `faro_detect::load_model` checks each model manifest's license.

---

## 12. Ethics, consent and abuse resistance

Institutions running instances (churches, colleges) make consent even more important. The architecture enforces it:

- **Never invisible**: a persistent tray icon that can't be hidden, plus a monthly on-device notice (built on computers and Android, [STATUS.md](STATUS.md)) saying how many allies the member has and the instance name and operator. On a computer and on Android it names no ally, as the sign-in notice doesn't, because everyone who uses the computer sees it (decided 2026-12-12, [PARITY.md §7.2](PARITY.md#72-the-monthly-notice-on-desktop-dsk-2)); the web app lists them. The iPhone's notice lists the allies by the names the member signed (PROTOCOL.md §5.1). The icon and the notices belong to the session agent, not the optional tray app, because the agent is the process that is always running in every session (§3.1): if it is killed, launchd restarts it and the service raises tamper. *Status (macOS): a menu-bar icon with no Quit item that can't be dragged out of the menu bar. macOS 26 and later let the user turn menu-bar items off in System Settings, and the agent doesn't detect that yet.* *Status (Windows): a tray icon with no Exit item. The monitoring notice at sign-in is a window, not a notification, because Focus Assist and full-screen apps silently drop notifications. Hiding the icon in the notification area's overflow isn't detected: it is a display preference, and the agent and monitoring keep running.*
- **Everyone who uses the computer is told.** Monitoring covers every OS account (§3.1), so the tray icon and a login notice appear in every account's session: "This computer is monitored by Faro for *member*. Screenshots are blurred and shared with *allies*." Faro is meant for a computer the member controls. On a shared computer, everyone is monitored and everyone is told; the installer warns about this up front.
- **The monitored person holds the account and keys.** Instance admins **cannot** enroll devices for someone else, become someone's ally on their own, or read content. A college or church can host the service but can't use it to monitor people who haven't opted in themselves.
- **Full transparency**: the member sees everything allies see.
- **Members can always leave**: uninstalling is allowed but never silent. Members and allies can also delete their account, and that is never silent either:
  - **Asking.** Settings → "Delete your account" needs a sign-in within the last 10 minutes and the account's address typed out (`DELETE /v1/me`). The passphrase isn't used: the server can't check it, allies and admins may have none, and a forgotten passphrase must not stop anyone leaving. The instance's only admin can't delete their account.
  - **Telling.** At once, by email, with alerts that can't be switched off: the person and their allies (`account_deleted`), and each member they are an ally for, with that member's other allies (`ally_deleted`). The emails give the date.
  - **A 7-day hold, for every account.** Nothing else changes: their computers keep reporting and alerting allies, allies can still open what was sent, and the person can still sign in. Only what the purge would have to undo is refused: inviting allies, adding computers, approving new ones. Every page offers **Cancel deletion**. Cancelling tells the same people (`account_deletion_cancelled`, with both times), and a later request starts a new hold.
  - **The purge.** After the hold, and only once every notice has been delivered (an email outage makes it wait; the admin is told after a week), the instance stops accepting the person's computers (`403 account_deleted`; the uninstaller's `goodbye` then goes ahead, since allies were told), ends their links (members re-sign their ally list, as after a leave), and deletes their ciphertext, rows and keys through the retention code path, then the account.
  - **An admin can ask too**, under Admin → People (`DELETE /admin/api/users/{id}`): for an erasure request from someone who can no longer sign in, or to remove a disabled account. It is the same request, hold, notices and purge, with the same confirmation (a sign-in within 10 minutes, the account's address typed out). The notices say the account is "being deleted by the instance administrator", without naming the admin, and a disabled person is emailed too. The person keeps their sessions and the banner says who asked. During the hold the person or any admin can cancel, and a cancel tells the same people. A deletion the person asked for is theirs alone to cancel. The request and any cancel are written to the admin log and emailed to every admin. Admins can't delete their own account this way (they use Settings), and nobody can delete the last enabled admin. A disabled account stays disabled during the hold: re-enabling it means cancelling the deletion first.
  - **What remains** after a purge: the person's opaque user id and public keys inside *other* members' signed event headers and recipient-manifest history (signed data can't be edited), alert detail codes on other members' alerts that name the id (for example `ally=usr_…`), the person's id and public keys in a group's signed roster log, its snapshots and the roster mirror kept in step with it (`group_roster_log.signer_id`, `group_roster_snapshots.signer_id`, `group_roster_members`; the mirror row is needed to check the facilitator's signed removal that follows, and none of it holds a name), the keyed hashes of their computers' tokens for 365 days (so the computers get a clear refusal), server log lines with the id, and older backups until they are rotated out.
- **No unblurred images anywhere**, which limits harm if devices, outboxes or instances are compromised.
- **Operator privacy notice**: the setup wizard generates a plain-language notice of what the operator can and cannot see, and members are shown it at signup. *Status: partly built. The dashboard links to the notice and `/privacy` shows it; nothing shows it at signup.*
- **Minors**: out of scope for v1, and the docs say colleges should not enroll minors without a separate design and legal review.
- **Legal**: each operator is the data controller for their instance. The project ships template privacy text (GDPR/FERPA considerations for colleges) but gives no legal advice. Because images are always blurred and E2EE, operators can't see content. The guidance for what to do if an ally reports seeing apparently illegal material is [operators/ILLEGAL-MATERIAL.md](operators/ILLEGAL-MATERIAL.md), linked from SELF-HOSTING.md and the ally guide.

---

## 13. Roadmap

What is built, what is in the beta, and what comes next. The dated, item-by-item list is [STATUS.md](STATUS.md), and what the pilots are told is [BETA.md](BETA.md); where they differ from this section, they are right for today.

**Done (built, and in the tree)**

- The core: service and agent, scheduler, the classifier (OpenNSFW, int8) with in-memory blur and zeroizing, the hash chain, the outbox, end-to-end encryption, urgency flags, the notifier (SMTP, immediate and hourly digest), and a liveness monitor that knows about the instance's own downtime.
- `faro-server`: SQLite and local-disk blobs, built-in ACME, the setup wizard, the admin console, backup (with a documented restore), `faro-server doctor`, and the update mirror.
- The ally and member web app, with the TypeScript crypto port checked against shared vectors.
- macOS and Windows clients (Windows x64 only), project-signed updates and the release pipeline (a published Windows installer waits on a signing provider).
- Accountability groups: Phases A to C, including the signed roster log and epoch keys ([GROUPS.md §20](GROUPS.md#20-rollout)).
- Website blocking on Mac and Windows computers, with the unblock delay ([BLOCKING.md](BLOCKING.md)).
- The iPhone client ([IOS.md](IOS.md)) and the Android client ([ANDROID.md](ANDROID.md)): both are in the tree. What has and hasn't been run on real phones is in their own status sections.

**In the beta (`0.1.x-beta`)**

- Closed pilots with a few instances (an individual, a church, a college), on Macs and, once its installer is signed, Windows PCs. The iPhone app goes out through TestFlight once Apple has approved each part of it and the device checks in [IOS.md §17](IOS.md#17-spikes-what-to-confirm-on-a-device-first) are answered. Android and the iPhone sharing the computers' block list are not part of it. [BETA.md](BETA.md) is the list.

**Next, in no fixed order**

- Linux client: capture on X11 and Wayland and the packages are built and not released; blocking and Faro's windows are to build. The spikes on real desktops are still open ([LINUX.md](LINUX.md)).
- Browser extension, DNS and ETW signals, a full tamper table, a CLIP-head model, OCR.
- Web Push, passkeys, signed web bundles and Subresource Integrity, OIDC and SAML sign-in. The Faro Ally app is in development (§4.6) and is not released.
- Postgres and S3 support in earnest, `faro-server worker`, a Helm chart, reproducible builds, a third-party audit of the crypto and update design.
- A tray app for pausing and ally management, if the agent's menu isn't enough.
- Blocking on Android, and the iPhone taking the shared list ([BLOCKING.md §15](BLOCKING.md#15-rollout)).
- ChromeOS, and possibly federation between instances (§14), and an opt-in public list of instances for people who don't want to host their own.

---

## 14. Open questions and decisions

### Open

- **Funding and stewardship of the project**: signing certificates, the Apple Developer account and the release infrastructure have small fixed costs and need a responsible owner (a nonprofit? fiscal sponsorship?).
- **Mobile timing**: many users' main risk is the phone, so mobile shouldn't slip so far that the product isn't useful. See docs/IOS.md and docs/ANDROID.md.

### Decisions

- **Cross-instance allies: one account per instance is enough for v1.** An ally who supports members on two instances has an account on each. Lightweight federation (an ally on instance A following a member on instance B) stays out of v1 (§1) and is at most a later possibility (§13).
- **Capture frequency default: a 60 s mean** (§3.4), `MEAN_DEFAULT_SECS` in `faro-core`'s scheduler. Members can still choose 30–300 s, and allies are told when they do.
- **Default urgency mapping: `medium` flags are `urgent` by default.** The floor stays `normal`, so a member may lower them, and allies are told when they do (§5.4). Devices that started before this default keep the mapping they already announced; only new devices start at `urgent`.
- **Instance discovery: yes, an opt-in public list of instances, later.** It helps people who don't want to host their own (for example a ministry offering a free shared instance). It isn't needed for the beta and is on the roadmap (§13).
