# Faro Ally: the app for allies

**Status:** Design, v0.3 (2026-12-09). In development, not released; [ALLY-APP-PLAN.md](ALLY-APP-PLAN.md) says what is built (§11) and splits the rest into work packages (§9).

> **v0.3 (2026-12-09).** Faro Ally is to ship on macOS, Windows, Linux, iPhone and Android with the same features wherever the system allows (plan D9 to D12). v0.3 adds the design for what is missing on each: the table of platforms (§1.1), each platform's shell (§6.4), where secrets are kept (§9.6), Windows Hello and Android's biometric prompt (§9.3), why Linux has neither (§9.3, §9.4), a notification click opening the member's feed (§11, §12), packages and self-update on each computer (§13), and what a person must confirm on each kind of device (§17.1). **Everything v0.3 adds is design.** Little of it is built: since it was written, the Android project was generated and run in an emulator (§6.4.3, plan §11 row 10). Nothing in it has been tried on a Windows PC, a Linux desktop, an iPhone or an Android phone. The maintainer decided the targets on 2026-12-09 and signed off v0.3's proposals (P9 to P21) on 2026-12-12 (§19); "to confirm" is a spike (§17).
>
> **v0.2 (2026-12-07).** The implementation plan, [ALLY-APP-PLAN.md](ALLY-APP-PLAN.md), changes three things from this design. Where the two differ, the plan is newer. (1) **Phones are in scope:** Faro Ally also ships for iPhone and Android (D1). (2) **Push exists,** through an opt-in relay the project runs, off unless the operator and the ally both turn it on, and it carries no words (D2 to D4). (3) **The app has one account active per window** at a time, not several at once (D5). The rest of this document is as written in v0.1, so some sections (the phrases about a desktop-only app, polling only, and "several accounts" in one window) are older than the plan.
**Replaces:** "Faro Ally desktop app" in [ARCHITECTURE.md §13](ARCHITECTURE.md#13-roadmap) Phase 2, and fills in mitigation (b) of [§5.3](ARCHITECTURE.md#53-trusting-the-instance-operator) and the multi-instance note in [§6](ARCHITECTURE.md#6-reports-and-the-ally-experience).
**Builds on:** the web app (`web/`, [DEVELOPMENT.md](DEVELOPMENT.md#the-web-app)), which it ships unchanged in meaning; the signed update channel ([PROTOCOL.md §8](PROTOCOL.md#8-updates)); email sign-in links (`server/src/api/auth.rs`).
**Waits on:** the key ceremony ([KEY-CEREMONY.md](KEY-CEREMONY.md)) and Apple signing in CI ([DEVELOPMENT.md](DEVELOPMENT.md#what-to-set-up-before-the-first-real-release)). Neither is done, and an app that isn't project-signed gives none of what this document promises. Each platform has more (a Windows signing provider, store accounts, a key for iPhones at the relay, the relay's published note): the plan's §10 lists them with what each blocks. A Firebase project and a test relay for Android exist since 2026-12-13.

---

## 1. Summary

An ally reads reports in the web app, which is JavaScript their instance serves. Whoever runs the instance can change that JavaScript and take the ally's keys, and nothing built today stops it ([STATUS.md](STATUS.md#what-this-means-for-security)).

**Faro Ally** is the same web app, packaged as an app that the project signs, for computers and phones. The pages come from inside the app, never from the instance. The instance supplies data only: ciphertext, signed headers and metadata, which the pages already treat as untrusted.

It is a second app, not a new part of the Faro client, and it lives in this repository (§5). It adds three things the web app can't offer:

1. **Code the operator can't change.** The pages and the crypto are in a project-signed bundle, updated through the project-signed update channel.
2. **Several instances in one place.** An ally with accounts on two instances can switch between them in one app. (The plan, D5, keeps one account active per window at a time.)
3. **Alerts on the desktop** while the app is running, with the same content-free words as the emails. Email stays as it is.

The web app stays, and stays complete. Nobody has to install Faro Ally to be an ally.

### 1.1 Five platforms

Faro Ally ships on macOS, Windows, Linux, iPhone and Android, with the same features wherever the system allows (decided, plan D9). This table is the **target**, not what is built: the plan's §11 says what is built, and on most rows of the Windows and Linux columns the answer today is nothing. The Android app has run in an emulator only.

| Feature | macOS | Windows | Linux | iPhone | Android |
|---|---|---|---|---|---|
| **Package** (§13.1) | `.dmg`, Developer ID, notarized | Installer for one user, Authenticode-signed (§6.4.1) | `.deb`, `.rpm`, and an Arch package (§6.4.2) | App Store, TestFlight first | Google Play, and a project-signed APK (§6.4.3) |
| **Supported systems** | macOS 13 or later | Windows 10 22H2 and 11, x64 | Ubuntu 22.04+, supported Fedora releases, Arch; GNOME and KDE, Wayland and X11; x86_64 (decided, D10 and O7) | iOS 16 or later | Android 11 (API 30) or later (decided; today's build still allows Android 7, API 24) |
| **Web view** | WKWebView | WebView2 | WebKitGTK, the distribution's (`webkit2gtk-4.1`) | WKWebView | Android System WebView |
| **Sign in by emailed link**, the button and a pasted link (§8, D6) | Available | Available | Available | Available | Available |
| **Invitation links** (§12: the app takes them, but nothing makes them yet) | Available | Available | Available | Available | Available |
| **Where the session token is kept** (§9.6) | Keychain | Credential Manager | Secret Service (GNOME Keyring, KWallet). **Difference:** a file only the user can read when no Secret Service runs, and the app says so | Keychain | A file encrypted with a key in the Android Keystore |
| **Unlock with passphrase or recovery code** | Available | Available | Available | Available | Available |
| **Unlock with fingerprint or face** (§9.3) | Touch ID | **Difference:** Windows Hello, which always also accepts the Hello PIN | **Not available** (decided, D11): nothing on Linux releases a key only after a fingerprint match in hardware the app can't talk past | Face ID, Touch ID | A Class 3 ("strong") fingerprint or face sensor. **Difference:** turning it on asks once |
| **Keys with no passphrase** (§9.4) | Available | Available, opened by Windows Hello (so by the Hello PIN too) | **Not available:** it needs the unlock above | Available | Available |
| **Send or receive keys from another device** (§9.1) | Available | Available | Available | Available | Available |
| **Keys stay unlocked until I quit** (§9.5) | Available | Available | Available | **Difference:** the system may end the app in the background, which forgets the keys | The same as iPhone |
| **Alerts** (§11) | Desktop notifications while the app runs, also with its window closed | Desktop notifications while the app runs; closing the window quits | As Windows | Push through the opt-in relay (plan §4) | Push through the opt-in relay. **Difference:** only on phones with Google Play services |
| **A click on an alert opens the member's feed** (§11, §12) | Available | Available, also after the app has quit | Available while the app runs | **Difference:** opens the app. A push carries no member (D3) | The same as iPhone |
| **Open at login** | Available | Available | Available | Not applicable | Not applicable |
| **Updates** (§13.2) | The app updates itself, or opens the new `.dmg` when it can't write its own folder | The app runs the new signed installer | **Difference:** the app checks, verifies and downloads; the person's package manager installs | App Store | Play. **Difference:** the APK checks and tells the person; they install |
| **Several accounts, one active per window** (D5) | Available | Available | Available | Available | Available |
| **Admin console, first-run setup** | Open on the web | Open on the web | Open on the web | Open on the web | Open on the web |

**Out of scope** (decided): Windows on ARM; features that exist on no platform; the member's own pages in the app (§10, Phase C), which this work doesn't commit to.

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
| An app shell | None. `apps/` holds `ios` and `android`, the member's apps; the tray app in ARCHITECTURE.md §3.1 was never built | New: `apps/ally` (§6), one Tauri project for the five platforms (§6.4) |
| Project-signed releases | The pipeline exists (`release.yml`); no real signed release has been published | The same pipeline, with new targets for three computers (§13); the stores for phones (plan D7) |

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

- **Replacing the web app.** It stays the way most allies start, and the only way on a computer or phone the app doesn't support (Windows on ARM, an older system).
- **Phones, in v0.1.** v0.1 left them out (§17, §18 O4). The plan (D1) puts iPhone and Android in, from the same Tauri project and Rust core, and v0.3 designs both (§6.4).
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

A [Tauri 2](https://v2.tauri.app/) app: a Rust process and one window that shows the system's web view (WKWebView on a Mac and an iPhone, WebView2 on Windows, WebKitGTK on Linux, the Android System WebView on Android). Each is updated by the system, not by the app (§18, "Electron"); on Linux that is the distribution's package manager. Tauri is MIT or Apache-2.0, which `deny.toml` allows. Use 2.11.1 or later: an origin-confusion flaw on Windows and Android (CVE-2026-42184) is fixed there.

| Part | Runs | Holds |
|---|---|---|
| **The pages** | In the window | The SvelteKit build of `web/` for the app (§6.3). Unlocked keys, in memory, as in a browser tab |
| **The core** (`crates/faro-ally`) | In the Rust process | The account list, session tokens (in the system's secret store, §9.6), every network request, the poller, the update check, the local store |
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

**Motion is shared too.** Both builds animate the same way, from `web/src/app.css` and the root layout: a change of page is a view transition (`lib/nav-motion.ts` picks a cross-fade, or on a narrow screen a slide when the new page is a level below or above the old one, or a step through history), the narrow-screen menu and dialogs animate in CSS, and all of it is off under `prefers-reduced-motion`. A web view older than the View Transitions API (Chrome 111, Safari 18) changes page at once. Only what makes the pages an app's is in `platform/app.css`: the safe areas, labels that can't be selected by a long press, no link preview.

### 6.4 Each platform

One Tauri project (`apps/ally/src-tauri`) builds all five. What differs is below; the topics every platform shares are in their own sections, with a part for each platform: secrets (§9.6), fingerprint and face (§9.3), notifications (§11), links (§12), packages and updates (§13). Everything in §6.4 is design unless it says built.

**Two gaps in the shell as built,** both cheap to close without a device (plan WP12):

- **A link that starts the app.** The shell listens for links while it runs (`on_open_url` in `src/lib.rs`) and never asks for the link it was started with. On a phone and on Windows and Linux, the link that launches the app can be lost. The shell asks once at start (`get_current`) and hands that link to the core like any other (to confirm on each platform: §17.1).
- **`bio_enable` runs on the window's thread.** *Done:* every `bio_*` command runs off it. Sealing asks the person on Windows and Android (§9.3), and on Android even `bio_status` and `bio_disable` go through a plugin whose answer comes on Android's UI thread, which is the thread a command that isn't `async` runs on: it would wait for itself.

#### 6.4.1 Windows

**The installer (decided, P9).** An NSIS installer made by Tauri's bundler, installing for the current user only (`bundle.windows.nsis.installMode: "currentUser"`): into the user's local app data, with no administrator prompt, x64 only. It registers `faro-ally://` for that user (§12), adds a Start menu shortcut that carries the app's AppUserModelID (`org.faro-project.ally`, which Windows needs to show the app's name on its notifications), and an uninstaller in Settings → Apps. Windows 11 has WebView2; on Windows 10 the installer fetches it with the small bootstrapper Tauri embeds.

- *Rejected:* **an MSI.** The member's client is an MSI because it installs a service for the whole computer, which needs an administrator anyway. An ally installs an app for themself; Tauri's WiX build is meant for a machine-wide install (to confirm, W1), and per-user MSIs are awkward to update without one. *Rejected:* **MSIX.** A packaged app has an identity Windows can scope keys and data to, which would help Windows Hello (W7), but it needs the Store or a certificate the PC already trusts, and Tauri doesn't build it. Revisit if W7 goes badly. *Rejected:* **the offline WebView2 installer** inside ours: about 127 MB more, for Windows 10 PCs that are offline while installing.

**Signing.** The app's `.exe` and the installer are Authenticode-signed by the provider the client uses (`installers/windows/sign.ps1`, chosen by `FARO_WINDOWS_SIGNING`), through Tauri's `bundle.windows.signCommand`, so the program inside the installer is signed before it is packed. The update check (§13.2) holds the same signer requirement as the client (`FARO_WINDOWS_SIGNER`). Until a provider is chosen, CI builds an unsigned installer that is never published (DEVELOPMENT.md, "The Windows installer").

**Where its files are.** Tauri's data directory on Windows is in the *roaming* profile, which a domain can copy to every PC the person signs in to. The app keeps its accounts and stores in the local profile instead (`app_local_data_dir`), and its secrets in Credential Manager with local-only persistence (§9.6), so nothing of an ally's sessions travels to another PC. No released build used the roaming folder, so nothing moves.

**The rest.** Closing the window quits the app, as now (§11). **Open at login** is the current user's `Run` key (Tauri's autostart plugin), and a start at login opens the window minimised. Windows Hello: §9.3. Links: §12. Toasts: §11.

#### 6.4.2 Linux

**Targets** (decided, D10): Ubuntu 22.04 and later, the Fedora releases the Fedora project still supports (decided 2026-12-12; it was "Fedora 39 and later"), and Arch Linux; GNOME and KDE Plasma on Wayland first, then X11; x86_64.

**The web view.** Tauri 2 uses WebKitGTK's 4.1 API, which each target has as a package (`libwebkit2gtk-4.1-0` on Ubuntu, `webkit2gtk4.1` on Fedora, `webkit2gtk-4.1` on Arch). The app uses the distribution's copy, so its security updates come from the distribution, and its version differs between people: the pages must work on the oldest WebKitGTK a supported release ships (L1 to L3).

**The baseline, plainly.** A Fedora release past its end of life gets no WebKitGTK updates, which is why the Fedora target is the supported releases (Fedora 39, the first floor named, reached its end in November 2024). Ubuntu 22.04's standard support ends in April 2027. The packages are built so that they install on older releases too, but the app's checks are only as sound as the web view running them, so the guide tells people to use a supported release (O7).

**Packages** (decided, P11).

- **`.deb` and `.rpm`,** from Tauri's bundler, depending on the distribution's WebKitGTK, built in an Ubuntu 22.04 container on GitHub's `ubuntu-24.04` runner. The oldest base is what makes one build install everywhere (Tauri's own advice), and GitHub's `ubuntu-22.04` runner image is due to be removed by April 2027, so the container, not the runner, pins it.
- **Arch:** a `PKGBUILD` in this repository (`faro-ally-bin`) that repacks the release's `.deb` and pins its SHA-256, published to the AUR by the project. CI runs `makepkg` and `namcap` in an Arch container.
- **Not GPG-signed** in the first release. What is installed is checked against the project-signed update metadata when the app downloads it (§13.2), and the GitHub Release has `SHA256SUMS`. A signed apt and dnf repository is O8.
- *Rejected:* **AppImage.** It carries its own WebKitGTK, so the web view would no longer be patched by the system, which is the objection to Electron (§18); it needs FUSE 2, which current Ubuntu doesn't install; and links need it to register itself at run time. *Rejected for now:* **Flatpak.** Flathub builds and signs what it ships, not the project (§4 principle 5), and the sandbox changes secrets, links and autostart (portals). A project-run Flatpak repository is possible later (O12). *Rejected:* **Snap,** the same signing objection, and Ubuntu-only in practice. *Rejected:* **an AUR package that builds from source,** because then what runs is what the person's machine built, not what the project signed.

**No fingerprint unlock, and no keys without a passphrase** (decided, D11): §9.3 and §9.4 say why, and the pages say so where the choice would be.

**Secrets:** the Secret Service, with a stated fallback (§9.6). **Links:** the package's `.desktop` file declares `MimeType=x-scheme-handler/faro-ally;`, and a second copy started by a link hands it to the first over D-Bus (Tauri's single-instance plugin) (§12). **Notifications:** the freedesktop notification service, with the click as its default action (§11). **Open at login:** an XDG autostart file in `~/.config/autostart`, which GNOME and KDE both read. Closing the window quits, as on Windows: GNOME has no tray without an extension, and the app has no tray anywhere.

**GNOME and KDE.**

| | GNOME | KDE Plasma |
|---|---|---|
| Secret Service | GNOME Keyring, usually unlocked at login by PAM | KWallet's Secret Service interface (`ksecretd` in Plasma 6), which on some installations has to be turned on in System Settings, and may ask to create a wallet the first time (L5) |
| A notification's default action | Supported while the app runs; after it quits, the notification stays in the list and clicking it does nothing | Supported while the app runs |
| Bringing the window forward when a link arrives | Wayland's focus rules may refuse it and show "Faro Ally is ready" instead (L4) | Similar rules; KDE usually flashes the task bar entry (L4) |
| Open at login | XDG autostart | XDG autostart (Plasma also restores sessions; the app must not start twice) |

**A known WebKitGTK problem.** Some graphics drivers show a blank window with WebKitGTK's DMA-BUF renderer; Tauri apps commonly work around it with `WEBKIT_DISABLE_DMABUF_RENDERER=1`. L1 decides whether the app sets it itself, and on which drivers.

#### 6.4.3 Android

**The project.** `tauri android init` wrote a Gradle project to `apps/ally/src-tauri/gen/android`. It is checked in, as `gen/apple` is, because its manifest and Gradle files are edited after generation; regenerating it is a deliberate change, reviewed as a diff. *Built (#386):* the project builds as a debug and a release APK for `aarch64` and `x86_64`, and a development build ran in an Android 16 emulator. Only a release dry run builds it in CI (`release.yml`, `ally-android`, with a throwaway signing key); a job in `ally.yml` on `ubuntu-24.04`, as `android.yml` builds the member's app, is still to add (plan WP26).

**The application id** is `org.faro_project.ally`: Android ids can't contain a hyphen. Tauri takes the Android package from `identifier`. As built, `tauri android init` turned the `-` in `org.faro-project.ally` into an underscore itself, so there is no `tauri.android.conf.json`. Underscores are escaped in JNI names, which Tauri's runtime handles: the app starts and runs in the emulator (a real phone is N1).

**The address the pages have (decided 2026-12-12).** The pages are served inside the app from `https://ally.faro-project.org` (`app.androidTauriProtocolHostname` in `tauri.conf.json`): the app's id, `org.faro-project.ally`, written as a host name. Without it they are served from `tauri.localhost`, and a password manager offers to save a passphrase for "tauri.localhost", a name every Tauri app shares. The id itself can't be the address: `.ally` is another company's top-level domain, and the address has to be one the project controls. Nothing is fetched from that address; the app answers for it itself. *Not built yet, and needed before a release:* the real `ally.faro-project.org` must serve `/.well-known/assetlinks.json` naming `org.faro_project.ally` and the SHA-256 of the release signing certificate, so that a password manager ties what it saved to this app, and must answer every other request with an empty 404, because a WebSocket or a redirected request to that host reaches the real server. The signing certificate comes from the key ceremony. Until the file is there a password manager shows the new address but can't confirm the app owns it. Changing the address changes the pages' origin, so anything a test install kept in web storage is gone; nothing has been released.

**The window behind the pages.** A web view is white until its page has drawn, at every start and each time the pages load afresh, which opening an account does (D5). So `MainActivity` makes the web view transparent (`onWebViewCreate`), `themes.xml` gives the window the pages' own background (`@color/page_background`, by day and in `values-night`), and the pages fade in over it (`.app-root` in `platform/app.css`). `scripts/check-android.sh` fails when the two colours differ from the first two `--bg` values in `web/src/app.css`. The system's back button and gesture go back one page (Tauri maps them to the web view's history), which the pages animate as going back (§6.3). The navigation rule (`is_app_page` in the shell: the window only ever shows the app's own pages) allows `https://ally.faro-project.org` on Android only: elsewhere that name is the real host. *Not compiled or run here:* the Kotlin and the resources are built by the `android` CI job; nobody has watched a start, a reload or the back gesture on a phone (N10).

**Minimum and target.** `minSdk` 30 (Android 11), as the member's app, which also gives the biometric key API §9.3 uses (decided, P13). `targetSdk` is what Play requires on the day of submission (for new apps, API 36 since August 2026; to confirm then). *As built:* `minSdk` is still 24 (Android 7), `targetSdk` is 35 as in the member's app, it compiles against API 36 because Tauri's libraries ask for it, and the manifest doesn't turn backups off yet. Raising `minSdk` to 30 and turning backups off are part of WP26.

**Separate from the member's app.** The member's app is `apps/android`, `org.faro_project.android`: Kotlin around its own Rust core (`crates/faro-android`), with an accessibility service and a device admin. Faro Ally shares nothing with it: not a process, a user id, storage, a Firebase app or (decided) a signing key. Android's sandbox keeps either from reading the other's data. Someone who is both installs both, as on a computer (§5.1). They are named "Faro" and "Faro Ally" on the home screen.

**Sign-in and links.** The one activity gets an intent filter for the `faro-ally` scheme (`VIEW`, `BROWSABLE`, `DEFAULT`) and `launchMode="singleTask"`, so a link reaches the running app instead of starting a second activity; the link that starts the app is read at start. The **Open Faro Ally** button on `/auth/verify`, in Chrome or in the Custom Tab a mail app opens, is a tap, which Chrome requires before it opens a custom scheme. A pasted link works anyway (D6). *Rejected:* verified App Links (`https`), which need each instance to serve a file vouching for the app (as passkeys would, O6).

**The biometric copy:** the Android Keystore, through a small Kotlin plugin (`apps/ally/plugins/keystore`), §9.3. *Written, compiled only in CI, never run on a phone.* **The token:** the same plugin's Keystore-encrypted file is design (§9.6); today a file only the app can read.

**Push through FCM** (decided, P14). The Kotlin half of `apps/ally/plugins/push` (`android/`), called by the core through `PushTokens` and never by the pages. It has the iOS half's command, `token { prompt }` → `{ token, environment }` (`environment` is always `production` for FCM), and two that only Android needs: `forget`, which deletes the token, and `watch`, which gives the plugin the channel it tells the core on. *Written on 2026-12-13. It compiles in CI (`ally.yml`'s `android` job, with Firebase's options from the repository's variables), where its Kotlin unit tests pass. None of it has run in an emulator or on a phone (N6). The core's side is tested (`crates/faro-ally/tests/whats_new.rs`), and `scripts/check-android.sh` checks the manifest and the channel ids.*

- **Permission.** With `prompt`, it asks for `POST_NOTIFICATIONS` (Android 13 and later; before that there is nothing to ask), then for the FCM registration token. Without it, it answers only if notifications are already allowed, as on iOS. Someone who turned the app's notifications off in Android's settings is told the same as someone who said no.
- **Firebase stays quiet until push is on.** Auto-init is off (`firebase_messaging_auto_init_enabled` false in the manifest) and there is no `google-services.json`, so the app has no Firebase app at all, and contacts Firebase for nothing, until the plugin starts one: when the person turns push on, and after that when the core asks for the push address or a push arrives. When the last account turns push off the core calls `PushTokens::forget` and the plugin calls `deleteToken()`. The core says so again at every refresh while no account uses push, so a deletion that failed is tried again; the plugin remembers whether there is anything to delete and otherwise does nothing. Firebase is initialised in code from four options given at build time (`FARO_ALLY_FCM_PROJECT_ID`, `_APP_ID`, `_API_KEY` and `_SENDER_ID`, as `FARO_ALLY_RELAY_URL` is; `apps/ally/README.md`), not from a committed `google-services.json`. A build without them offers no push: the shell gives the core no `PushTokens`. A build with only some of them stops with an error.
- **The system shows the push.** The relay sends FCM *notification* messages today (`relay/src/fcm.rs`), so Android shows the relay's sentence without running any of the app's code, as iOS does. With the app in front, Android doesn't show it; the plugin's `onMessageReceived` then tells the core over the `watch` channel, the core polls, and the window shows the counts. `onNewToken` does the same: the poll is also what registers a changed address, which the core notices by its hash. A tap on a push opens the app, which polls as it comes to the front.
- **Channels.** The app creates two notification channels at start, "Urgent alerts" (id `urgent`) and "Other news" (id `other`), so a person can silence one; a build without Firebase's options creates none. The relay names the channel in each send, and tags it with the send's `id` so a replayed send replaces the shown notification (P15, built; Android's `collapse_key` only collapses messages not yet delivered). `check-android.sh` fails when the app's ids and the relay's differ.
- **Without Google Play services** (some phones, de-Googled systems) there is no FCM token, and email works as always. *As written:* the switch is still shown, and turning it on says the phone has no Google Play services (`no_play_services`). Hiding the switch, as designed, would need the core to ask the plugin before it lists the accounts.
- *Rejected:* **data messages,** where the app builds the notification itself: more of the app's code runs on every wake-up, and Android may hold back high-priority messages that show nothing. *Rejected for now:* **UnifiedPush,** where the phone names its own push server: the relay would then send to any address a phone gives it (O10).
- **What the relay already has:** an FCM HTTP v1 sender, its service-account sign-in, the mapping of `UNREGISTERED` to "gone", token checks for FCM, and P15; tested against a fake Google only. A Firebase project exists, and the test relay at `push.faro-project.org` has its service account (`relay/README.md`). **What it lacks:** a send that reached the real FCM.

**Distribution** (decided, P16). **Google Play** as an Android App Bundle (Play re-signs it with the app signing key Play holds: Play App Signing), and a **project-signed APK** on the GitHub Release, both `aarch64`. Two builds by a feature flag: `play` (no update check: Play updates it) and `direct` (checks the update channel and tells the person, §13.2). Not on F-Droid: Firebase isn't free software. Google's developer verification, as announced, makes an APK installable on certified phones only when its developer is verified and the app registered (enforced in four countries from September 2026, everywhere in 2027): so the APK needs that registration too (to confirm when the account is made). Whether Play and the APK share one signing key is O9.

**No background work.** No polling in the background (no `WorkManager`): a push is the only thing that reaches the app while it isn't open, as on the iPhone (plan §7).

#### 6.4.4 iPhone: what is left

Built: the app builds for the Simulator with the push plugin, starts there, its first page renders, and iOS offers `faro-ally://` links to it. Between that and a working app:

1. **A team.** The Apple Developer account's team id in `tauri.conf.json` (`bundle.iOS.developmentTeam`), the App ID `org.faro-project.ally` with Push Notifications, and development and distribution provisioning profiles.
2. **The launch link** (above): read the link that started the app.
3. **Keychain items outlive the app.** On an iPhone (and a Mac), deleting the app leaves its keychain items. On a first start with no `accounts.json`, the app deletes every item under its service, so a reinstalled app never finds an old session or an old copy of keys.
4. **A test instance a phone can reach,** over `https` with a real certificate and working email. A development build allows `http` only to `localhost`, which on a phone is the phone.
5. **On a device:** sign-in from Mail through Safari and the button, with the app running and not running; a pasted link.
6. **Push, for the first time anywhere:** a relay with an APNs key, the app built with `FARO_ALLY_RELAY_URL`, an instance naming the same relay; the plugin's two delegate methods (added at run time, only compiled so far) must receive the token; an urgent alert must reach a locked phone; a tap opens the app; with the app open, no banner, and the counts refresh.
7. **Face ID:** turning it on, unlocking, cancelling, and enrolling a new face, which must make the copy unusable.
8. **CI:** a Simulator build of the app in `ally.yml` on the `xcode-27` runner the member's iOS app uses.
9. **Release:** `aps-environment` set to `production` for release builds, a TestFlight build, App Store review notes with a test instance and account, the export-compliance answer (the app uses encryption beyond HTTPS), and the privacy label.

§17.1 lists these as checks for a person (I1 to I8).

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

v0.3 designs the same for Windows (Windows Hello) and Android (the biometric prompt), and says why Linux has none. The Apple part is built and was tried on a Mac. Windows Hello and Android's prompt are written: their envelopes and everything about them that isn't Windows or Android are in the core and tested with fakes, but the Windows code and the Kotlin have only been compiled in CI, and neither has run on a PC or a phone. Each platform keeps its own envelope, made and opened by the shell's `Biometrics` implementation (`crates/faro-ally/src/types.rs`); the core keeps it in the secret store (§9.6) and never looks inside. The rules after "What the pages check" are the same on every platform.

#### On Apple devices (built)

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

#### On Windows: Windows Hello (decided P10; written, not yet run on a PC)

**What is kept.** The same 32-byte seed, in an envelope the shell makes in Rust:

```text
"FAW1" | challenge (32 random bytes) | nonce (12 bytes) | ChaCha20-Poly1305 box
```

The box's key is HKDF-SHA256 with the Hello key's signature as input, the challenge as salt, and the context (the instance id, the app's account and the person's user id, as on Apple devices) in its info. The context is also the box's associated data. The signature is over `"faro-ally windows-hello v1" | challenge`. The envelope is kept in Credential Manager with the session token (§9.6).

**The Hello key.** One RSA 2048 key per account, made with `KeyCredentialManager.RequestCreateAsync` (`Windows.Security.Credentials`) under the name `org.faro-project.ally/<account>`, and kept by Windows Hello: in the TPM where the PC has one.

**Why a signature.** A Hello key signs, and does nothing else: it neither decrypts nor agrees a key. An RSA PKCS#1 v1.5 signature is deterministic (the same key over the same bytes gives the same signature), so the signature over the envelope's challenge is a secret only that key can make, and only after Windows Hello has checked the person. KeePassXC's Windows Hello unlock is built the same way. Two things must be true, and W4 confirms both on a real PC before any of this ships: the signature is deterministic, and the key is in hardware (Hello's attestation says so). If the signature isn't deterministic, there is no Windows Hello unlock.

**What protects it, and how it differs from Apple's.**

- Every signature asks Windows Hello: a face, a fingerprint **or the Hello PIN**. The app can't ask for the face or fingerprint alone; Windows always offers the PIN. So on Windows, "fingerprint or face" means Windows Hello, and anyone who knows the PC's Hello PIN, at the unlocked PC, can open the copy. The PIN belongs to that PC, and with a TPM the number of guesses is limited by the TPM. The app's words say "Windows Hello", not "fingerprint or face".
- **Enrolling another finger or face doesn't make the key useless,** unlike Apple's `.biometryCurrentSet`. Removing Windows Hello, a PIN reset that deletes the Hello container, or clearing the TPM does: the key is then gone, opening fails with "not found", the app deletes the envelope and asks for the passphrase, or the recovery code if there is no passphrase (the same rule as on Apple devices).
- **Turning it on asks.** Sealing needs a signature, and making the key shows Hello's prompt too: the person sees it once or twice when they turn it on (W4). The shell does this off the window's thread.
- **Only with a TPM** (decided; O13 asks whether to allow a PC without one). Without a TPM, Hello keeps the key in software, where someone with the disk could try PINs without a limit.

**Security.** *Software running as the person* can read the envelope from Credential Manager, as it can read the token (§9.6). Whether it can also ask the same Hello key to sign depends on whether Windows keeps the keys of programs that aren't packaged apart from each other, which is to confirm (W7). If it can, Windows shows its own Hello prompt, which may not name the program asking, and a person who answers it opens the copy for that program. On a Mac the prompt names the program. *Someone with the disk* has an envelope useless without that PC's TPM-held key and a Hello check. *An administrator* can't take a key out of the TPM, but can read the app's memory while the keys are unlocked, as on every platform.

*Rejected:* **`UserConsentVerifier`,** Windows Hello's yes-or-no question. The answer arrives in the app's own code, so a patched app or other software skips it; the `Biometrics` contract needs hardware that releases a secret only after the check. *Rejected:* the Microsoft Passport key storage provider through NCrypt directly: undocumented for this use.

#### On Android (decided P13; written, not yet run on a phone)

**What is kept.** The seed, in an envelope:

```text
"FAN1" | IV (12 bytes) | AES-256-GCM box
```

The associated data is the same context as on the other platforms. The Kotlin plugin (`apps/ally/plugins/keystore`) does only what needs Android: it makes the key, shows the prompt and encrypts or decrypts, answering the IV the Keystore chose and the box. The core puts the envelope together and takes it apart (`crates/faro-ally/src/android_bio.rs`), as it does Windows Hello's, so its format, the prompt's words and what each of the plugin's answers means are tested where Kotlin can't run. The envelope is kept in the secret store with the token (§9.6): today a file only the app can read, in time the Keystore-encrypted file. The copy's safety is the key, not the file, so unlike on a Mac a development build offers it too, which is how it is tried in an emulator.

**The key.** One AES-256 key per account in the Android Keystore, alias `bio.<account>`, made with `setUserAuthenticationRequired(true)`, `setUserAuthenticationParameters(0, AUTH_BIOMETRIC_STRONG)` (every use needs its own check, with no screen-lock PIN instead) and `setInvalidatedByBiometricEnrollment(true)`, in StrongBox where the phone has one and in the TEE otherwise. It never leaves them.

**Opening** shows `BiometricPrompt` with a `CryptoObject` holding the cipher: the Keystore decrypts only after the sensor's match, checked in the TEE. Only Class 3 ("strong") sensors count; on many phones face unlock is Class 2, and those phones offer the fingerprint only. A key that is gone or invalidated is found when the cipher is set up, before the prompt, so the person isn't asked for nothing. The prompt is Android's own (`android.hardware.biometrics`, API 30), as in the member's app, with one **Cancel** button: with a strong biometric only, Android offers no PIN. A cancelled prompt, or one Android cancels because the app left the front, keeps the copy; a lockout after too many tries says it can't be used right now and keeps it too.

**How it differs from Apple's.**

- **Turning it on asks once:** encrypting with a key that needs a check needs a check too.
- **Adding a fingerprint, removing all of them, or removing the screen lock** makes the key useless for good (`KeyPermanentlyInvalidatedException`): the app deletes the envelope and asks for the passphrase or the recovery code, as on Apple devices.
- **The key is the app's own.** No other app can use a Keystore key of Faro Ally's, which is more than a Mac or Windows gives.

**Security.** *Other apps* can't read the file or use the key. *Someone with the phone's storage,* or a backup, has an envelope useless without that phone's TEE and a match (backups are off for the app's secrets anyway, §9.6). *Root* can use the app's keys that need no check (so it can read the session token) and can read the app's memory while the keys are unlocked, but can't make the TEE release this key without a match.

*Rejected:* **an EC key and ECDH, as on Apple devices,** which would seal with the public key and ask nothing when turned on: `BiometricPrompt` can authorise a single key agreement only on the newest Android versions (a `KeyAgreement` crypto object, API 36.1). Revisit when the minimum allows it. *Rejected:* **RSA-OAEP with the public key,** for the same reason: it works on older versions, but the Keystore's OAEP accepts only SHA-1 in its mask function, and it saves one prompt. *Rejected:* **Tauri's biometric plugin.** Its `authenticate` answers yes or no in the app's code (the objection to `UserConsentVerifier`), and its newer cipher commands would be a plugin's commands in the window's reach, which the capability file allows none of (§6.2).

#### Not on Linux (decided, D11)

Linux has fingerprint readers (`fprintd`), but `fprintd` answers yes or no over D-Bus to whoever asks: no key is released by the match in hardware the app can't talk past, which is what this section needs. A TPM-sealed key with a PIN would be a second passphrase, not a fingerprint. So on Linux the keys open with the passphrase or the recovery code, the core gets no `Biometrics`, and the pages never offer the choice. Settings says, where the choice would be: "Unlocking with a fingerprint isn't available on Linux."

#### On every platform

**What the pages check.** What comes out of the envelope becomes the unlocked keys only if it is a seed whose keys are the ones the instance has for the person, by the same check any unlock passes (`fromSeed` in `web/src/lib/keys/unlock.ts`, called by `keysFromCopy` in `device-copy.ts`). A copy of keys that were since replaced is refused and deleted.

**When the copy is deleted.** When the person turns it off (Settings); on sign-out; when the account is removed; when the app learns its session was ended elsewhere; when someone else signs in to that account in the app; when the enclave key no longer opens it; and when it isn't of the person's current keys, which is what replacing the keys does to it. Signing in again as the same person (**Confirm it's you**) keeps it.

**What stays as it was.** Changing the passphrase doesn't touch the copy: the keys are the same keys. Someone who fears their passphrase is known and changes it has not thereby turned fingerprint or face unlock off, and doesn't need to: the copy never depended on the passphrase.

**What it costs,** which the app says where the person turns it on:

- "Private keys are in memory only" is no longer true on that device. What is on disk is ciphertext that only that device's secure hardware opens (the Secure Enclave, the TPM through Windows Hello, Android's TEE or StrongBox), and only after its check; a copy of the disk, a backup or the secret store's contents is useless elsewhere.
- Someone at the unlocked device needs an enrolled finger or face where they needed the passphrase, or on Windows the Hello PIN. A finger can be forced or borrowed in ways a passphrase can't.
- Software running as the person on that device could already read the keys from the app's memory while they were unlocked. With a copy kept, software that gets the envelope out of the secret store can also ask the hardware to open it, at any time, on a Mac and (unless W7 says otherwise) on Windows. The hardware still demands the check, with the system's own prompt (on a Mac it names the program that asked; on Windows it may not). On Android no other app can use the key.
- On its way between the pages and the core the copy is, for a moment, a string in the window's memory that can't be wiped (a command's arguments are JSON), as a typed passphrase is.

**The commands.** The pages reach the copy through four commands of the core, each naming the account and nothing else about which keys: `bio_status {account}`, `bio_enable {account, secret}`, `bio_unlock {account}`, which answers `{secret}`, and `bio_disable {account}`. The secret is the seed in base64. `bio_status` names the method: `touch_id`, `face_id` or `optic_id` today, and `windows_hello` and `android_biometric` with v0.3, so the pages can use the system's own words.

**The contract changes with v0.3** (done). `Biometrics::seal` may ask: it never does on Apple devices, and does on Windows and Android, where a "no" is `bio_cancelled` and nothing is kept. Every `bio_*` command runs off the window's thread (§6.4).

**Where it isn't.** Built and tried on Apple devices; written for Windows and Android (above), not yet run on either; and Linux won't have it (decided). Where the core gets no `Biometrics`, the pages never offer it. A browser never offers it.

The code: `apps/ally/src-tauri/swift/` (the envelope and the enclave, with its tests), `apps/ally/src-tauri/src/biometric.rs`, the `bio_*` methods in `crates/faro-ally/src/core.rs`, and `web/src/lib/keys/device-copy.ts` and `biometric.svelte.ts`. Windows: `crates/faro-ally/src/envelope.rs` and `apps/ally/src-tauri/src/hello.rs`. Android: `crates/faro-ally/src/android_bio.rs` and `apps/ally/plugins/keystore`. The pages name each system's check and where it keeps the copy in its own words (`bioName`, `bioPlace`).

### 9.4 Keys with no passphrase

A passphrase is optional wherever the person has another way to open their keys on that device: the device copy of §9.3 here, or a passkey copy in a browser (PROTOCOL.md §4.3). On a device where §9.3 is available, the form that makes keys offers it first (the first sign-in, accepting an invitation or a proposal, opening a group, replacing lost keys), with **Use a passphrase instead** beside it. The person then has two ways to open the keys and no third:

- **Touch ID or Face ID on this device,** through the copy of §9.3, kept as soon as the instance has stored the keys (stored first, kept second, so the device never holds a copy of keys the instance doesn't have).
- **The recovery code,** shown once when the keys are made. It is the only way in from a browser, or from another device that holds no copy, and on this device once the copy stops working, which it does by design when a fingerprint or face is added or removed (§9.3). Another device that is unlocked can also hand the keys over (§9.1).

What the instance stores is the seed under the recovery code only (PROTOCOL.md §4.3); there is no passphrase copy for anyone to guess at. The unlock form asks for the recovery code and never a passphrase, and doesn't suggest setting one afterwards.

**Moving between the two.** In Settings keys with no passphrase can be given one (**Add a passphrase…**). Keys with a passphrase can stop having it (**Remove my passphrase…**), in the app only while the fingerprint or face already opens them on the device, and in a browser only while a passkey copy exists; that makes a new recovery code, shown once, because the code is about to matter more. Both are the ordinary change of copies, signed with the account's key (PROTOCOL.md §4.3).

**What it costs.** The recovery code stops being a spare and becomes the only thing between the person and lost keys. Someone who loses it, and then changes a fingerprint, gets a new Mac or loses the phone, can't open the keys again, and neither can anyone else, unless another device is still unlocked. The way out is to replace the keys (PROTOCOL.md §4.3; **Replace lost keys** in Settings), which every person linked with the account approves again after comparing a new safety code, and which removes the account's enrolled devices, so they have to be enrolled again. The form says so where the choice is made and the recovery-code screen says so again. A passphrase can also be forgotten; this trades one thing to remember for one thing to keep.

If the device can't keep its copy after the keys were stored, the keys are still good: they are unlocked, the recovery-code screen says what happened, and the person turns the fingerprint or face on in Settings or adds a passphrase before locking.

**On Windows** (design) keys with no passphrase are opened by Windows Hello, so by the Hello PIN as well as a face or fingerprint (§9.3). The form says "Windows Hello on this PC". A Hello reset that deletes the key leaves only the recovery code, as a new fingerprint does on a Mac.

**On Linux, keys with no passphrase are not available** (decided, D11). There is no fingerprint or face unlock on Linux (§9.3), so nothing on the device could open keys that have no passphrase but the recovery code:

- The form that makes keys always asks for a passphrase, and offers no **Use a passphrase instead**: there is nothing else to choose.
- **Remove my passphrase…** is not offered.
- Keys made without a passphrase on another device still open on Linux, with the recovery code, every time. Unlike on other devices, the unlock form then offers **Add a passphrase…** once the keys are open (decided), because typing the recovery code at every unlock means keeping it at hand, where a spare shouldn't be.

The code: `web/src/lib/ui/MakeKeys.svelte`, `keepNewKeys` in `biometric.svelte.ts`, `hasPassphrase` in `web/src/lib/crypto/wrapped.ts`, and `ChangePassphrase.svelte`. The core needed no change except the commands above.

### 9.5 How long keys stay unlocked

Unlocked keys are forgotten when the person chooses **Lock**, signs out, or closes the tab or quits the app. They are also forgotten after a time without use, which the person picks in Settings (**Lock my keys again**): 30 minutes (the default), 2 hours or 8 hours, and in the app also **Only when I lock them or quit the app**. The choice is kept on that browser or device.

"Until I quit" is offered only in the app. A browser tab is easy to leave open on a shared computer and loads its code from the instance each time (§3), so there the longest choice is 8 hours. On a Mac, closing Faro Ally's window hides it and the app keeps running (§10), so with that choice the keys stay unlocked until **Lock** or Quit. Putting the Mac to sleep or locking its screen doesn't lock them. Someone who picks it is relying on the device's own lock. On Windows and Linux closing the window quits the app, which forgets them. On a phone the system can end the app in the background at any time, which forgets them too, so there it means "until I quit or the system ends the app".

The code: `web/src/lib/keys/idle-lock.ts` and `keyring.svelte.ts`.

### 9.6 Where secrets are kept on each platform

The core keeps three kinds of secret, each under its own key in a `SecretStore` (`crates/faro-ally/src/secrets.rs`): an account's session token (`token:acct_…`), the verifier of a sign-in in progress, and the envelope of §9.3 (`bio:acct_…`). They are never in `accounts.json`, never logged and never handed to the pages. The accounts list and each account's store (§9.2) are ordinary files in the app's data folder, readable only by the user; they hold nothing that signs anyone in.

| | Store | Built? |
|---|---|---|
| macOS, iPhone | The keychain (`KeychainSecrets`), service `org.faro-project.ally` | Built |
| Windows | Credential Manager | Design (P9). Today a file (`FileSecrets`) |
| Linux | The Secret Service; a file when none runs | Design (P12). Today a file |
| Android | A file encrypted with a key in the Android Keystore | Design (P13). Today a file |
| A development build, anywhere | A file only the user can read (`FileSecrets`) | Built |

No released build has used the file on Windows, Linux or Android, so nothing needs moving.

**Windows: Credential Manager** (decided, P9). One generic credential per secret (`CredWriteW`, `CRED_TYPE_GENERIC`), named `org.faro-project.ally/<key>`, persisted `CRED_PERSIST_LOCAL_MACHINE` so it never roams with a roaming profile. A credential holds up to 2,560 bytes, far more than a token or an envelope. The person can see and delete them in Control Panel → Credential Manager. *Rejected:* a DPAPI-encrypted file (`CryptProtectData`): the same protection, since Credential Manager is DPAPI underneath, but a file format of our own, and in the roaming folder it would roam. *Rejected:* the file used today: readable from the disk by anyone who can read the disk.

**Linux: the Secret Service** (decided, P12). The freedesktop Secret Service over D-Bus (GNOME Keyring; KWallet's interface on KDE), through a pure-Rust client chosen by `cargo deny` and size. One item per secret in the default collection, with the attributes `application = org.faro-project.ally` and `key = <key>`, labelled "Faro Ally". The fallback, stated:

- **No Secret Service at all** (the name isn't on the session bus and can't be started, as on a minimal desktop): the app keeps its secrets in the file it uses today, `0600` in its data folder, and **says so**: on the sign-in screen before it keeps the first token ("No keyring is running, so Faro Ally keeps your sign-in in a file only your account can read"), and in Settings.
- **A Secret Service that is locked,** whose unlock prompt the person dismisses: the app does **not** fall back to the file. The account shows as waiting for the keyring, and the app asks again when the person opens it.
- **The choice is recorded** once, in `accounts.json`, and never changes silently. A keyring that appears later is offered in Settings (**Keep my sign-ins in the keyring**), which moves them and deletes the file. A keyring that disappears makes the accounts ask to sign in again, rather than writing to the file.

*Rejected:* keeping the session in memory only when no keyring runs (signing in by email at every start, which pushes people back to the web app); refusing to run without a keyring (shuts out minimal desktops); a passphrase of the app's own to encrypt the file (a third thing to remember).

**Android: a file the Keystore encrypts** (decided, P13). The Kotlin plugin keeps one AES-256-GCM key in the Android Keystore, alias `secrets`, that needs no check from the person, and encrypts the whole secrets file with it; the file is in the app's no-backup folder (`noBackupFilesDir`), and the manifest turns backups off for the app (`allowBackup="false"`, and data-extraction rules that exclude everything). The core reads the file once per run through the plugin (`CachedSecrets`, as on a Mac). *Rejected:* Jetpack's `EncryptedSharedPreferences`, which Google deprecated in 2025; the plain file used today, which the app's sandbox protects but a backup or a rooted copy of the storage could carry off.

**Security, plainly.** What each store gives against three people: someone running software as the ally (in their session), someone with the disk (a stolen powered-off computer, a backup, a copy of the phone's storage), and someone with root or administrator rights.

| Store | Software in the session | Someone with the disk | Root or administrator |
|---|---|---|---|
| Keychain (Mac) | Must get past the keychain's per-app access: another program reading the item makes macOS ask the person. A signed Faro Ally isn't asked | Useless without the login password (the login keychain is encrypted with it) | Can read it with the person's password, or from the app's memory |
| Keychain (iPhone) | Another app can't | Encrypted with the passcode-derived keys of the phone | A jailbroken phone's root can read it |
| Credential Manager | **Gets it:** any program running as the person can read any of their credentials. No better than the file here | Useless without the person's Windows password (DPAPI) | Gets it, by running as the person or with their password |
| Secret Service | **Gets it** while the collection is unlocked: any program on the person's session bus can read any item. No better than the file here | Useless without the login password, *if* the keyring has one (a keyring with an empty password, which automatic login often sets up, is a plain file) | Gets it |
| The file (Linux fallback, development builds) | Gets it | Gets it, unless the disk is encrypted | Gets it |
| Keystore-encrypted file (Android) | Other apps can't (the sandbox) | Useless without that phone's Keystore | Root can use the app's key (it needs no check) and read it |

So on Windows and Linux the gain is against the disk, not against software the person runs, and the app doesn't claim more. A session token signs in as the ally until it is revoked; it opens no keys (§9.1), and **Where you're signed in** ends it from any other device (§8.2).

---

## 10. What the app shows

| Pages | Phase | Notes |
|---|---|---|
| Sign-in, accounts | A | New (§7, §8) |
| `/supporting`, `/supporting/member` | A | The feed, reports, notifications tab, safety code, leaving |
| `/invite` (ally invitations) | A | Makes or unlocks the account's keys and accepts. Opened by a link (§12), which nothing makes yet |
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
- **Clicking** opens the member's feed, which asks for the passphrase if the account is locked. *Not built:* today a click only brings the app forward. The design (decided, P17): each notification carries the link `faro-ally://open?i=<instance>&member=<id>&n=<nonce>` (§12), and a click hands it to the core like any link, so there is one path, whatever started it:
  - **macOS:** the shell posts the notification itself through `UNUserNotificationCenter`, in the Swift library it already builds (`apps/ally/src-tauri/swift`), with the link in its user info; the delegate's "did receive" hands it to Rust. Tauri's notification plugin reports no click on a computer, so it stays only for asking permission, or goes.
  - **Windows:** a toast whose launch argument is the link, with protocol activation. A click starts the link through Windows' handler for `faro-ally://`, which reaches the running app through the single-instance plugin, or starts it; so a toast clicked in the notification centre after the app quit still opens the feed (W8).
  - **Linux:** a freedesktop notification with a `default` action; the shell listens for `ActionInvoked` while it runs. After the app quits, the notification may stay in the list, and clicking it does nothing (GNOME and KDE both, L6).
  - **Phones:** a push carries nothing about the member (D3), so a tap opens the app at its accounts page, where the counts say which member has something new.
- **Quiet hours**, the person's one set on the instance, are respected, with the reach-out exception the person chose (GROUPS.md §8.3).
- **Running in the background.** There is no menu-bar or tray item. On a Mac, closing the window leaves the app running in the Dock, as Mac apps do: clicking it there opens the window again, and **Quit** quits. On Windows and Linux, closing the window quits the app, so notifications need the window open or minimized (O11 asks whether to change that). **Open at login** is offered on first run and off by default; a start at login opens the window minimised on Windows and Linux, and hidden on a Mac. If the app isn't running there are no desktop notifications, and the first-run screen says so.
- **Turning them off** is a setting in the app, per account. It changes nothing on the instance (§4 principle 7).
- **Push is offered once on a phone.** The switch is on the accounts page, where few people look, and without push a phone hears of nothing while the app is closed. So Home offers it once for each account (`PushOffer.svelte`, through `platform.push`), with the accounts page's own words about what the relay learns, and **Turn on notifications** and **Not now**. Either answer is kept in the account's store on the phone (`faro.pushOffer.<user id>`, `web/src/lib/push.ts`), so the offer is not made again there. Nothing is turned on without the tap: push stays a choice because it goes through the project's relay.
- **What a push is sent for** is the person's choice on the instance, on the Notifications page (`/notifications`), apart from email: for each urgency, in their default and in any exception for one person, an email mode and a push switch (ARCHITECTURE.md §5.4; built in: push for urgent only). A push can come without an email, and a burst of alerts is one push, then at most one every two minutes. The page lists the person's phones with push on and, in the app on a phone, has this phone's switch too, the same command as the accounts page's (`platform.push`). The accounts page's push row links to it. Turning push on or off for a phone stays in that phone's app: one session can't register another.
- **Pull down to refresh.** A phone's app has no live hints, and a web view has no refresh of its own as a browser has. Dragging down from the top of a page brings a ring down, and letting go past the mark draws the page again, so it loads what it shows again, and asks the instance for the session again (`PullRefresh.svelte`, in the layout, app build only). The window is not reloaded, so unlocked keys stay unlocked. It does nothing while a dialog is open or a field has the keyboard, and not on the pages that are one step of signing in, which would spend their link or code twice.

---

## 12. Links

The app registers `faro-ally://`. The Faro client keeps `faro://`.

| Link | From | Does |
|---|---|---|
| `faro-ally://signin?i=<instance>#t=<token>` | The **Open Faro Ally** button on `/auth/verify` | Finishes a sign-in this app started (§8.1) |
| `faro-ally://invite?i=<instance>#token=<token>[&s=<secret>&m=<key>]` | Nothing yet: an **Open in Faro Ally** link on the web invitation page is planned, not built | Opens the invitation in the app, adding the instance first (§7). `s` and `m` are the member's part of a private link (PROTOCOL.md §5.3) |
| `faro-ally://open?i=<instance>&member=<id>[&n=<nonce>]` | A click on a desktop notification (§11). Design, decided P17 | Opens a member's feed. Emails keep their `https` links |

**Invitations today.** The app understands `faro-ally://invite`, private links included, but nothing makes such a link. An invitation, emailed or sent by the member themself, is an `https` link to the instance, so it opens in a browser, and the app doesn't take it pasted either. Someone who uses the app accepts in the browser and then sees the member in the app.

Every link is parsed in the core by one strict parser, as `faro-client`'s `link.rs` parses `faro://enroll`, and fuzzed as the wire and IPC parsers are: `https` instance URLs only, no credentials in the URL, known parameters once each. Secrets ride in the fragment, as the sign-in link's do today. A link never does anything without a screen the person confirms, and a link naming an instance the app doesn't know always shows the instance's name and address first.

**`faro-ally://open`** (design). Any web page or program can open a `faro-ally://` link, and opening another account's feed locks the keys of the one that is open (D5), so a page that fired the link over and over could keep locking them. So:

- `member` is a user id (`usr_…`); `i` must be an instance the app already has. An unknown instance or member is ignored with a log line, and never adds anything.
- `n` is a random value the core makes once per run and puts in the links of its own notifications. A link with this run's `n`, for the account that is open, opens the feed at once; any other (another account, no `n`, a stale `n`, as after a quit on Windows) shows "Open Sam's alerts on *instance*?" first, and says that switching locks the keys of the account that is open.
- It carries no secret, so nothing rides in the fragment.

**Registering the scheme, on each platform** (all through `tauri-plugin-deep-link`):

| | How the system learns `faro-ally://` | A second copy |
|---|---|---|
| macOS | `CFBundleURLTypes` in the app's `Info.plist` | macOS hands the link to the running app |
| Windows | The installer writes the handler under the user's `HKCU\Software\Classes\faro-ally` | Started with the link; the single-instance plugin passes it to the first copy and exits |
| Linux | The package's `.desktop` file (`MimeType=x-scheme-handler/faro-ally;`), and `update-desktop-database` after install | Started with the link; the single-instance plugin passes it over D-Bus and exits |
| iPhone | `CFBundleURLTypes` (built) | iOS hands it to the running app |
| Android | An intent filter on the one activity, `launchMode="singleTask"` | Android delivers it to the running activity (`onNewIntent`) |

**The link that starts the app** is read once at start on every platform (§6.4); today only links that arrive while the app runs are handled.

---

## 13. Distribution and updates

### 13.1 Packages

| | Mac | Windows | Linux | iPhone | Android |
|---|---|---|---|---|---|
| Package | A universal `.app` in a `.dmg`, hardened runtime, Developer ID, notarized and stapled | An NSIS installer for one user, x64, Authenticode-signed (§6.4.1) | `.deb` and `.rpm`, x86_64; `faro-ally-bin` in the AUR (§6.4.2) | The App Store, TestFlight first | An App Bundle on Google Play; an `aarch64` APK signed by the project on the GitHub Release (§6.4.3) |
| Needs | macOS 13 or later, as the client | Windows 10 22H2 or 11, and the WebView2 runtime (part of Windows 11; the installer adds it on 10) | WebKitGTK 4.1 and GTK 3 from the distribution | iOS 16 or later | Android 11 or later; Google Play services for push only |
| Privileges | None. No service, no helper, no system permission prompts | The same | Installing a package needs an administrator, as every `.deb` and `.rpm` does; running it needs nothing | None | None |
| Waits on | Apple signing in CI, not working yet | A Windows signing provider. No signed Windows client is published yet either | Nothing outside the project; an AUR account for Arch | An Apple Developer account, App Store review | A Play developer account, Google's developer verification, Play review |

The app carries its third-party notices, generated at build time like every other artifact (DEVELOPMENT.md, "Third-party notices"), and shows them under **Licences**. Neither the app nor the relay has a notices component yet (plan §11).

`tauri.conf.json` today says macOS 12.0 (`minimumSystemVersion`), and this table says 13, as the client: the two are made to agree before a release.

### 13.2 Updates

The app verifies updates itself with `faro-update`, against root 1 shipped inside it, by the client's rules (PROTOCOL.md §8.2 steps 1 to 4). Tauri's own updater isn't used: it would be a second signing key and a second root of trust.

- **Where from.** The update mirror of an instance the app has an account on (`/v1/updates`, public), trying each in turn. Every mirror serves the same project-signed bytes, so which one answers doesn't matter. Whether the app may also ask the project's site directly is §18 O5.
- **Which channel.** `stable`, or `beta` if the person picks it in the app (§18 P6). An instance's channel pin is for the member clients it manages. It doesn't hold an ally's own app back.
- **The second layer.** Before installing, the app checks the package's own signature against the identity it was built with (the Team ID on a Mac, the signer requirement on Windows), and that the version inside the signed package equals the target's and is above its own. This is steps 5 and 6, and the code in `crates/faro-service/src/update` moves somewhere both can use.
- **Never silent.** The app downloads and verifies, then asks to restart. It installs nothing while a window is in use without asking.

*Not built:* the desktop app doesn't update itself yet. `faro-update` already knows the kind `ally` and skips kinds it doesn't know (plan WP5). What follows is the design (decided, P18 and P19).

**The check, on every computer.** The core holds root 1 inside the app, compiled in at build time as the client's is (`FARO_UPDATE_ROOT`), and a trust state of its own (`update-trust.json` in its data folder). Once a day while running, and at start, it asks the update mirror of each instance it has an account on in turn (`GET /v1/updates` and the mirror's files, with no session: they are public; the transport's allowlist still refuses `/v1/updates` from the pages), walks root rotations, verifies the timestamp and the targets, and selects `kind: ally` for its platform and arch in the person's channel, never older than or equal to itself. It downloads the package with streaming verification against the signed length and BLAKE3, as `faro-service` does. Failed and rejected installs are recorded and not retried in a loop, by the client's rules (`crates/faro-service/src/update`). The second layer then depends on the platform.

| Platform (target) | The second layer | Installing |
|---|---|---|
| **macOS** (`ally/macos/…dmg`, `ally:macos:any:13`) | Mounts the `.dmg` read-only (`hdiutil attach -nobrowse -readonly`), then checks the `.app` inside: `codesign --verify --deep --strict`, the Team ID in its designated requirement, `spctl --assess --type execute` (notarized), and that `CFBundleShortVersionString` is the target's version and above its own | If the person can write the folder the app is in (an app they dragged into `/Applications` is theirs): copies the new `.app` beside the old one, swaps them by rename, and restarts. If not (an administrator installed it): opens the verified `.dmg` for the person to drag across, with a line saying why. The `.dmg` is the one people download, so a release has one Mac artifact and one notarization |
| **Windows** (`ally/windows/Faro-Ally-<version>-x64-setup.exe`, `ally:windows:x86_64:10.0.19045`) | The installer's Authenticode signer against the requirement compiled in (`FARO_WINDOWS_SIGNER`, the client's), and the version in its version resource (W10) | After the person says yes, starts the installer detached, silently, for the current user, and quits; the installer replaces the app and starts it again (the exact switches are W10) |
| **Linux, `.deb` and `.rpm`** (`ally:linux-deb:x86_64`, `ally:linux-rpm:x86_64`) | None beyond the signed metadata: the packages aren't GPG-signed (§6.4.2). If the member client's Linux package key is signed off ([LINUX.md §12.2](LINUX.md#122-the-second-layer-a-project-package-key), its P4), Faro Ally's packages get the same detached signature and the shared checks (plan WP20) verify it here | **Never installs.** Installing a package needs an administrator, and an app that runs the package manager as root is a bigger thing than an update check. It tells the person, saves the verified package in their Downloads folder, and shows the one command to install it (`sudo apt install ./…deb`, `sudo dnf install ./…rpm`), with a button that opens it in the software centre where the desktop has one (L8) |
| **Linux, Arch** | | Tells only: "Faro Ally *version* is out. Update it with your package manager." The AUR package follows the release |
| **Android, the `direct` APK** (`ally:android:aarch64`) | None: it downloads nothing. Android itself refuses an update signed by another key | Tells, and opens the release page. Installing an APK needs the person's go-ahead in Android's own installer, and asking for the right to install packages would cost Play's review more than it saves |
| **Play, App Store** | | No check (plan D7) |

The build says which of these it is (a build-time setting: `dmg`, `nsis`, `deb`, `rpm`, `arch`, `apk`, `store`), so a `.deb` install never selects an `.rpm`.

**With a repository** (O8). If the project runs a signed apt and dnf repository, the system's updater installs Faro Ally with everything else, and the app only tells. The check stays: it is project-signed, it doesn't depend on the repository being reachable or current, and an instance can't hold it back.

**Where the second layer lives.** The client's package checks (`pkgutil` and `spctl` on a `.pkg`, the MSI's facts, Authenticode through `faro-platform-windows`) and the new ones (a `.app` bundle, an NSIS `.exe`) move into one crate both use (plan WP20), so the app doesn't depend on the client's service or its capture code.

**The platform names.** Linux has two package formats for one platform. `platform` is 1 to 32 characters of `[a-z0-9_-]` and selection matches it exactly, so `linux-deb` and `linux-rpm` keep them apart (decided, P19). The hyphen had to be allowed in `faro-update` first (built 2026-12-29). *Rejected:* a new `format` field in `custom`: a change to the signed metadata's reading, for the same effect.

**A new kind of target needs a fix first.** `TargetKind` is a closed enum and `targets.json` is parsed whole. One entry with a kind a client doesn't know makes that client fail to read the file, and a client that can't read it can't update to one that can. No release has been published, so nothing installed has this problem yet. Before the first real release, clients and the mirror learn to skip a target whose kind they don't know (a change in `faro-update`, pinned by a test; built, plan WP5). Faro Ally's packages are then `kind: ally`, with the platforms `macos`, `windows`, `linux-deb`, `linux-rpm` and `android`.

If a release goes out before that change, the app's packages are `kind: client` with the platforms `macos-ally` and `windows-ally` instead. Selection matches `platform` exactly, so clients that allow a hyphen in it (built since 2026-12-29) would skip them.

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
| `web/` | The transport and store behind `lib/platform`; the `app` build; **Open Faro Ally** on `/auth/verify`; **Open in Faro Ally** on `/invite` (not built); **Where you're signed in** in Settings |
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
| `.github/workflows/ally.yml` | Path-filtered: the core's tests run with the workspace; this builds the shell on a Mac and on Windows, and runs `cargo-deny` on its lock file. v0.3 adds Linux (in an Ubuntu 22.04 container), the Arch package, the Windows installer, the iPhone Simulator build and the Android build |
| `release/`, `release.yml` | Build, sign, notarize and list the app's targets |
| `apps/ally/src-tauri/gen/android`, `tauri.android.conf.json` (v0.3, design) | The generated Android project, checked in, and the Android identifier (§6.4.3) |
| `apps/ally/plugins/push/android` (v0.3, design) | The FCM half of the push plugin |
| `apps/ally/plugins/keystore` (v0.3, design) | Android only: the Keystore-encrypted secrets file and the biometric copy (§9.3, §9.6) |
| `apps/ally/src-tauri/src/hello.rs` (v0.3, design) | Windows Hello for §9.3 |
| `apps/ally/linux/` (v0.3, design) | The Arch `PKGBUILD` and anything the `.deb` and `.rpm` need beyond Tauri's defaults |

**Tests.** The core's sign-in, transport and poller run against the real instance in-process, with the harness in `server/tests/common` that `faro-mobile` and `faro-service` already reuse. The allowlist and the link parser get unit tests and a fuzz target. `npm test` covers both builds. Driving the real window (WebDriver) waits for the Playwright work the web app is also waiting for (ARCHITECTURE.md §10).

---

## 16. Rollout

| Phase | Contents | Exit |
|---|---|---|
| **0: Spikes** | A1 to A7 (§17), and the device checks of §17.1 as each platform gets there | Every spike answered |
| **A: Mac** | §6 to §12 for the ally pages, on a Mac; the server changes in §14; updates (§13.2) | Beta with the pilot instances' allies ([BETA.md](BETA.md)), from a real signed release |
| **B: Windows** | The same app on Windows, with Credential Manager, Windows Hello and the installer | When a Windows signing provider exists and W1 to W10 pass |
| **B2: Linux** | The same app on Linux: `.deb`, `.rpm`, the Arch package, the Secret Service | L1 to L8 pass on the target distributions and desktops |
| **P: Phones** | iPhone (§6.4.4), then Android (§6.4.3), with push through a hosted relay | The App Store and Play accept them; I1 to I8 and N1 to N9 pass |
| **C: The member's pages** | `/keys`, `/allies`, `/computers`, `/activity`, `/blocking` in the app | O1 decided. Not part of the five-platform work (§1.1) |

Phase A's server changes can ship first, on their own: the session list is useful to the web app without the app. B, B2 and P don't wait for each other: most of their work needs no device and no account (the plan's §9 puts that work first).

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

v0.3 asks A1 to A4 and A7 of WebKitGTK and the Android System WebView too: they are L2, L3, L4, N1 and N2 below, and the Linux and Android builds' `cargo deny`. On a Mac, A1, A2 and A7 were settled when the shell was built (the single-page build, the refusals tried by hand, `cargo deny`: plan §6 and §11); on Windows, Linux and the phones they are still open.

### 17.1 What a person must confirm on each device

Nobody writing the code can run it on a real Windows PC, Linux desktop, iPhone or Android phone, and CI has only GitHub's hosted macOS, Windows and Ubuntu runners, with no person at the keyboard, no fingerprint, no TPM-backed Windows Hello and no phone. So each of these is done once by a person, with the result recorded in the plan's §11. Until it is done, the feature is "built, not verified", and STATUS.md says so.

**macOS** (a signed build, on a Mac with Touch ID)

- M1. The signed app reads and writes its keychain items without the "wants to use your confidential information" prompt the unsigned build raises.
- M2. Touch ID unlock with the signed build: turn on, unlock, cancel, add a fingerprint (the copy must become useless and be deleted).
- M3. A notification click, with the window open, hidden, and the app in the Dock, opens the member's feed (§11); a link from another account asks first (§12).
- M4. Self-update: an app the person dragged into `/Applications` replaces itself and restarts; one an administrator installed opens the `.dmg` instead (A5).
- M5. A `faro-ally://` link that starts the app is handled; **Open at login** starts it hidden.

**Windows** (Windows 10 22H2 and 11, x64; one PC with a TPM and a Hello fingerprint or face, one without)

- W1. The installer installs for the current user without an administrator prompt, on Windows 10 (fetching WebView2) and 11; SmartScreen's verdict with a signed installer; uninstalling leaves no program files and asks about the accounts. Confirm that Tauri's MSI would need an administrator (§6.4.1).
- W2. `faro-ally://` from Edge, Chrome and Firefox reaches the running app, and starts it when it isn't running (A4); the launch link is handled.
- W3. Credential Manager: tokens survive a restart and a sign-out of Windows, are deleted on sign-out of the app, and don't appear on a second PC with the same Microsoft account.
- W4. Windows Hello: making the key shows Hello's prompt; two signatures of the same challenge are byte-for-byte the same; the key's attestation says it is in the TPM; unlock by face, by fingerprint and by PIN; cancel. How many prompts turning it on shows.
- W5. Removing Windows Hello and resetting the PIN make the copy fail as "invalidated" and the app delete it; adding a fingerprint doesn't (§9.3 says so).
- W6. Hello's prompt comes to the front over the app's window, not behind it.
- W7. Can another program of the same user, not packaged, sign with the Hello key Faro Ally made, by its name? And does the prompt name the program? (It decides §9.3's security note on Windows, and whether MSIX is worth it.)
- W8. Toasts show with Faro Ally's name and icon; a click opens the member's feed while the app runs, and after it quit (protocol activation).
- W9. **Open at login** starts the app minimised.
- W10. Self-update: the app starts the signed installer silently for the current user, quits, and comes back at the new version; the version resource of the installer carries the version; an installer signed by someone else is refused.
- W11. A3 on WebView2: how long an Argon2id unlock takes on an old laptop.

**Linux** (each of Ubuntu 22.04, Ubuntu 24.04, current Fedora and Arch; GNOME and KDE; Wayland and X11; one PC with an NVIDIA card)

- L1. Each package installs with the distribution's dependencies, the window renders, and nothing is blank (the DMA-BUF renderer, §6.4.2).
- L2. A1 and A2 on WebKitGTK: the build loads under the CSP, and IPC works with every remote origin refused.
- L3. A3 on WebKitGTK, on the oldest WebKitGTK Ubuntu 22.04 ships.
- L4. `faro-ally://` from Firefox and Chrome reaches the running app and starts it when it isn't running; a second copy hands the link over and exits; whether the window comes forward on Wayland under GNOME and KDE.
- L5. The Secret Service: GNOME Keyring unlocked at login; KDE with KWallet's Secret Service interface turned on and turned off; no Secret Service at all (the file, and the app saying so); a locked keyring whose prompt is dismissed (no fallback).
- L6. Notifications on GNOME and KDE: they show, a click opens the member's feed while the app runs, and what a click does after it quit.
- L7. **Open at login** on GNOME and KDE, without two copies after Plasma restores a session.
- L8. An update is found, verified and saved, and the "open in the software centre" button works on Ubuntu (App Center), Fedora (GNOME Software) and KDE (Discover).

**iPhone** (a real iPhone with Face ID, and one with Touch ID if at hand)

- I1. A development build installs and starts on the phone with the team's profile.
- I2. Sign-in: the link from Mail, through Safari and **Open Faro Ally**, past iOS's own "Open in…?" question, with the app running and with it not running; a pasted link.
- I3. The push plugin's first run: permission, the token through the two delegate methods it adds at run time, the registration with the relay and the instance.
- I4. Push end to end with APNs: an urgent alert reaches a locked phone and one with the app in the background; a tap opens the app; with the app in front, no banner, and the counts refresh.
- I5. Face ID: turn on, unlock, cancel, enrol a new face (the copy must become useless); the same with Touch ID.
- I6. Keychain: the token survives a restart of the phone; a reinstalled app finds no old session (§6.4.4).
- I7. A TestFlight build gets production push addresses, and the relay sends to them.
- I8. The pages on the smallest and largest supported screens, and with the largest text size.

**Android** (one phone with Android 11 or 12, one current; a Class 3 fingerprint; one phone without Google Play services)

- N1. `tauri android init` and the build accept `org.faro_project.ally` end to end (the underscore in JNI names); the debug APK installs and the first page renders in the System WebView; A1 and A2 there.
- N2. A3 on a low-end phone's WebView.
- N3. `faro-ally://` from Chrome and from the Custom Tab a mail app opens reaches the running app and starts it when it isn't running, with one activity; a pasted link.
- N4. The Keystore secrets file: the token survives a restart and an app update; it's gone after uninstalling; nothing of it is in a backup (`adb shell bmgr`).
- N5. Biometric unlock: turning it on asks once; unlock; cancel; adding a fingerprint makes the copy useless and the app deletes it; a phone whose face unlock is Class 2 offers the fingerprint only; whether the key is in StrongBox.
- N6. FCM: permission on Android 13 and later, the token, push with the app closed, in the background and in front; in Doze; a tap opens the app; the two channels.
- N7. A phone without Google Play services shows push as unavailable, and says why.
- N8. The Play build and the APK both install beside the member's app, and share nothing.
- N9. Google's developer verification: the registered APK installs on a certified phone in a country where it is enforced (or after the global start).
- N10. How it feels: no white flash at start or when opening an account, by day and by night; opening an account and a link from a notification work at all (the navigation rule, §6.4.3); page transitions and the bottom sheets are smooth on a low-end phone's WebView and absent with animations turned off in the system's settings; the back gesture goes back one page and leaves the app from the first one; no page zooms when a field is tapped.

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
| **AppImage, Snap, Flatpak on Flathub** (Linux) | §6.4.2: the first carries its own web view; the other two are signed by someone other than the project. A project-run Flatpak repository is O12 |
| **An MSI or MSIX** (Windows) | §6.4.1: an administrator install, or a package identity that needs the Store or a trusted certificate |
| **A yes-or-no biometric check** (`UserConsentVerifier`, `fprintd`, Tauri's biometric plugin's `authenticate`) | §9.3: the answer arrives in the app's own code, which can be skipped. The copy must be released by hardware, only after the match |
| **A fingerprint on Linux** | §9.3, decided (D11): nothing on Linux releases a key only after a match |
| **FCM data messages, UnifiedPush** (Android) | §6.4.3: more code running on every wake-up; a relay that sends wherever a phone says (O10) |
| **Installing Linux packages from the app** | §13.2: it would run the package manager as root for an update check |

---

## 19. Decisions and open questions

### Proposals

P1 to P8 are v0.1's and still wait for the maintainer's sign-off. P9 to P21 have it.

- **P1.** Faro Ally is a separate app from the Faro client (§5.1).
- **P2.** It lives in this repository, as `apps/ally` and `crates/faro-ally` (§5.2).
- **P3.** It is the web app's pages in a Tauri shell, with every network request made by the Rust core (§6).
- **P4.** App sessions last 90 days from last use, and every session is listed and revocable in Settings (§8.2).
- **P5.** App sessions can't use the admin console (§8.2).
- **P6.** The app follows `stable` or `beta` by the person's choice, not an instance's pin (§13.2).
- **P7.** Clients and mirrors learn to skip unknown target kinds before the first real release, and the app's updates are `kind: ally` (§13.2).
- **P8.** Desktop notifications are for urgent items and reach outs, and say only what the email says (§11).

Added with v0.3 (2026-12-09), for the five platforms, and **signed off by the maintainer on 2026-12-12:**

- **P9. Windows:** an NSIS installer for the current user, signed by the client's provider; the app's files in the local profile; tokens and envelopes in Credential Manager, persisted on this PC only (§6.4.1, §9.6).
- **P10. Windows Hello** unlocks keys through a signature-derived key, only where the Hello key is in a TPM and its signature is deterministic (W4), with the app saying that the Hello PIN opens it too; keys with no passphrase are then available on Windows (§9.3, §9.4).
- **P11. Linux packages:** `.deb` and `.rpm` built on an Ubuntu 22.04 base, and `faro-ally-bin` in the AUR repacking the `.deb`; no AppImage, Snap or Flathub; not GPG-signed until there is a repository (§6.4.2).
- **P12. Linux secrets:** the Secret Service; the file only when no Secret Service exists, said plainly to the person and recorded; never a silent fallback when the keyring is locked (§9.6).
- **P13. Android keys and secrets:** `minSdk` 30; an AES key in the Keystore with a check for every use by a Class 3 sensor, made useless by a new enrolment, for the biometric copy; a Keystore-encrypted secrets file with backups off (§9.3, §9.6).
- **P14. Android push:** FCM notification messages shown by the system; Firebase off until the person turns push on, and configured at build time rather than from a committed file (§6.4.3).
- **P15. The relay names Android's channel** (urgent or other) and tags each notification with the send's `id`, from fixed values the relay holds, so nothing new comes from an instance (§6.4.3).
- **P16. Android distribution:** Google Play and a project-signed APK, as two builds (`play`, `direct`); not F-Droid (§6.4.3).
- **P17. A click on a desktop notification opens the member's feed** through `faro-ally://open`, with a nonce per run; any other open link asks first (§11, §12).
- **P18. Self-update on computers:** on a Mac, swap the `.app` when its folder is the person's, otherwise open the `.dmg`; on Windows, run the signed installer silently after asking; on Linux, never run the package manager: tell, verify, save and show the command; the Android APK only tells (§13.2).
- **P19. Update targets** `ally:macos:any:13`, `ally:windows:x86_64:10.0.19045`, `ally:linux-deb:x86_64`, `ally:linux-rpm:x86_64`, `ally:android:aarch64`, with platform names rather than a new field (§13.2).
- **P20. The package checks** of `faro-service` and the app move into one crate both depend on (§13.2).
- **P21. On Linux, keys without a passphrase** offer **Add a passphrase…** after each recovery-code unlock (§9.4).

### Open

- **O1. The member's pages, and the name.** Phase C puts the member's key pages in an app called Faro Ally. Keep the name and explain it, rename the app (for example to plain "Faro" for the desktop reader, which collides with the client), or ship the same shell twice under two names?
- **O2. Signing in when the email is on another device.** A short code shown on the web page and typed into the app would cover it. It also lets someone who started a sign-in ask the person to read them the code. Today's link has no such weakness, because the browser that opens it is the one signed in.
- **O3. Unlocking with Touch ID or Windows Hello.** *(Decided: yes, as the person's choice, and built for Touch ID and Face ID: §9.3.)* It needs a copy of the key on the device. More convenient, and more people would keep the app locked when away. It ends "private keys are held in memory only" for whoever turns it on. Windows Hello and Android are designed (§9.3, P10, P13) and not built; Linux won't have it (decided, D11).
- **O4. Phones.** *(Answered by the plan, D1 and D2: yes, with an opt-in relay. The text below is v0.1's question.)* Tauri builds for iOS and Android, so the shell would carry over. Without push, a phone app adds little over the web app and email. With push, the project runs a relay that learns which device belongs to which account on which instance, and when it is alerted. Is that acceptable for content-free wake-ups, and who runs it?
- **O5. Asking the project for updates directly.** If every instance the app knows is unreachable or serves no updates, may the app fetch from `updates.faro-project.org`? It tells the project's host the ally's address and that they run Faro Ally.
- **O6. Passkeys in the app.** A passkey belongs to the instance's domain, and an app can use it only if that domain vouches for the app. A self-hosted instance could serve the file that does. Decide with the passkey work, not here.
- **O7. Linux releases past their end.** *(Decided 2026-12-12 for Fedora: the target is the releases the Fedora project still supports. Ubuntu stays "22.04 and later". The text below is the question as asked.)* The decision said Fedora 39 and later, and Fedora 39 has had no updates, WebKitGTK included, since November 2024; Ubuntu 22.04's standard support ends in April 2027. Keep building for them (the packages install there) while the guide says "a supported release", or name the floor as "releases the distribution still supports" and test only those?
- **O8. A package repository for Linux.** A signed apt and dnf repository lets the system's updater update Faro Ally. It needs a repository signing key (a new key, kept like the release keys), hosting, and a page saying how to add it. Now, later, or never?
- **O9. One Android signing key or two.** The same key for Play (uploaded to Play App Signing) and the APK lets a person move between the two without uninstalling, but Google then holds a copy of the key that signs the APK. Two keys keep them apart, and moving between them means uninstalling (and signing in again).
- **O10. Push without Google Play services.** UnifiedPush would reach de-Googled phones, but the relay would send to any address a phone names, which turns it into a sender for anyone's URLs unless it keeps a list of allowed distributors. Later, or never?
- **O11. Running on with the window closed, on Windows and Linux.** Today closing the window quits, so desktop notifications need the window open or minimised. A tray icon would keep it running, but GNOME shows none without an extension, and the design chose no tray (§11). Keep it?
- **O12. Flatpak.** A Flatpak from a repository the project runs and signs would cover every distribution with the runtime's up-to-date WebKitGTK, at the cost of a second Linux package and the portals' differences (secrets, links, autostart). Later?
- **O13. Windows Hello without a TPM.** *(Decided 2026-12-12 with P10: not offered without a TPM.)* Without a TPM, Hello keeps its key in software, where someone with the disk can try PINs without a limit. Offer it there anyway (with a warning), or not at all (P10)?
