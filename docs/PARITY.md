# Faro: the parity target

**Status:** Target, 2026-12-09; the proposals were signed off on 2026-12-12. This page says what every platform should do when epic [#383](https://github.com/faro-project/faro/issues/383) is done. It does **not** say what is built today: [STATUS.md](STATUS.md) records that, and the platform pages ([IOS.md](IOS.md), [ANDROID.md](ANDROID.md), [BLOCKING.md](BLOCKING.md)) say how each part works. The maintainer signed off this page's proposals on 2026-12-12; section 9 lists the answers and the two questions still open. Nothing here is built because of that: the tables say what is.
**Decided by the maintainer, 2026-12-09:** parity means every feature on every platform the operating system allows, with the closest substitute elsewhere, written down in one table (section 2). Linux targets Ubuntu 22.04 and later, the Fedora releases the Fedora project still supports (decided 2026-12-12, replacing "Fedora 39 and later") and Arch, with GNOME and KDE on Wayland first and X11 too.
**Not written here:** the Linux client ([LINUX.md](LINUX.md)) and Faro Ally's design ([ALLY-APP.md](ALLY-APP.md), [ALLY-APP-PLAN.md](ALLY-APP-PLAN.md)). The Linux cells say what is written, and how far it was run; what each Linux desktop can and can't do is the table in [LINUX.md §2](LINUX.md#2-what-the-client-can-and-cannot-do-on-each-desktop).

---

## 1. How to read the tables

| Cell | Means |
|---|---|
| **built** | The code is in the tree and passes its automated tests. It says nothing about a real device. Much of it has never run on a real Mac, Windows PC, iPhone or Android phone ([STATUS.md](STATUS.md), [BETA.md §4](BETA.md#4-known-limitations-and-false-alarms)). |
| **to build: ID** | Not built. `ID` is a task in section 8 or in [ANDROID.md §16](ANDROID.md#16-rollout) or [IOS.md §16](IOS.md#16-rollout). |
| **to build (LINUX.md)** | Not built. The Linux design is in [LINUX.md](LINUX.md). |
| **code written** (Linux) | In the tree and tested, run at most on desktops without a screen; no package is released (a dry run of the release workflow makes development packages for testers) and no person has used it. "To build (LINUX.md): code written …" says the same. |
| **no: why. Instead: what** | The system doesn't allow it. The reason, and the closest substitute that is built or planned. |

The columns are **macOS**, **Windows** (x64), **Linux**, **iPhone** and **Android**. "Faro" is the member's client. "Faro Ally" is the app for allies.

---

## 2. The target: Faro, the member's client

### 2.1 Enrolling and approving

| Feature | macOS | Windows | Linux | iPhone | Android |
|---|---|---|---|---|---|
| Enroll with a `faro://enroll` link (opened or pasted) | built | built | to build (LINUX.md): a link opens nothing. The command in a terminal takes one: `sudo faro-service enroll --link` | built | built |
| Enroll by typing the instance address and the code | built (menu **Enroll this computer…**) | built (tray menu) | code written: in a terminal only, `sudo faro-service enroll` (LINUX.md §10.3); no window | built by pasting the link; typing the address and code is not confirmed | built |
| Enroll by scanning a QR code | no: a computer has no need to scan a code shown on its own screen. Instead: the link or the code | no: same. Instead: the link or the code | no: same. Instead: the link or the code | built (`QRScanner.swift`) | built, not run on a phone: AND-5 (`QrScanner.kt`) |
| Device approval: the device shows its key fingerprint and the member key's fingerprint or safety code, for the member to compare in the web app when there is no link proof (next row) | built | built | code written: the terminal shows both fingerprints; no window (LINUX.md §19 status) | built | built (both fingerprints; the safety code is not shown) |
| Device approval without a comparison: the device proves it had the enrollment link's secret ([PROTOCOL.md §5.3](PROTOCOL.md#53-link-proofs)), and its screen says so | built, not run on a Mac | built, not run on a PC | to build (LINUX.md): needs a link that opens. The command on the Computers page leaves the secret out | written: the core is tested, the changed screen not yet compiled | written: the core is tested, the changed screen not yet compiled |

### 2.2 Watching

| Feature | macOS | Windows | Linux | iPhone | Android |
|---|---|---|---|---|---|
| Screen capture on the random schedule | built | built | to build (LINUX.md): code written for T9, X11 sessions only: each monitor through shared memory (run on Xvfb, never on a desktop; LINUX.md §19 status). Wayland sessions: code written for T11a, T11b and T12, through the desktop's screen share and PipeWire, with the restore token kept by the service (run as an ordinary user against a headless GNOME Shell 46, never on a desktop), and for T13 on KDE, through KWin (run on a headless KWin 5.27, never on a desktop), and for T28 on sway and any other Wayland desktop, best effort and not supported (run on a headless sway 1.9 and labwc 0.7.1; LINUX.md §6.4) | no: iOS lets no app capture the screen in the background (IOS.md §2). Instead: blocking and counts | built |
| On-device image model, blurred thumbnails, flags | built | built | code written: shared with the Mac and Windows. A flag from a title and from a website, up to the ally, with the installed service in headless sessions; no package with the image model had been made by 2026-12-29 (LINUX.md §19 status, T20) | no: there is nothing to classify (IOS.md §2). Instead: `blocked_burst` flags from the DNS filter | built |
| Context: foreground app and window title | built (titles need Accessibility) | built | to build (LINUX.md): code written for T9, X11 sessions (run on Xvfb, never on a desktop), and for T14 on GNOME's Wayland session, through Faro's GNOME Shell extension (run as an ordinary user on a headless GNOME Shell 46, 50 and 51 only; the packages install it), and for T13 on KDE's, through a script the agent has KWin run (run on a headless KWin 5.27 only), and for T28 on sway and others (best effort; run headless); an app has the same id and name in all of them but on wlroots desktops other than sway, where it is what the app calls itself (LINUX.md §7.1, §19 status) | no: Screen Time hands apps opaque tokens (IOS.md §2). Instead: a count of blocked apps opened | built (app label, no title) |
| Context: browser address, host only | built: Safari, Chrome, Edge, Brave, Arc, Firefox, LibreWolf, Waterfox, Zen (of the Firefox family, LibreWolf is the one checked on a Mac: DSK-3) | built: Edge, Chrome, Brave, Firefox, LibreWolf, Waterfox, Zen, Floorp | to build (LINUX.md): code written for T15, on X11, GNOME, KDE and sway, through the accessibility bus. Run with Chromium 158, Firefox 136 and GNOME Web 46 on headless desktops (GNOME Web on GNOME's could be read in two of seven runs); Chrome, Brave, Edge, Vivaldi, Opera, LibreWolf, Waterfox, Zen and Floorp by name only; no Snap or Flatpak (LINUX.md §7.2, §19 status) | no: the phone can't see URLs (IOS.md §2). Instead: blocked host names for adult and gambling | built: the Chromium family, the Firefox family, Samsung Internet, Opera, DuckDuckGo (`BrowserAddressBars.kt`) |
| Capture from every account or session in use | built (DSK-4a and 4b: the target and every other session in use; never run on two Macs; #210) | built for the session at the screen, and now for any other session whose agent reports input (DSK-4a) | code written: an agent in each session; two X11 accounts on one seat under systemd 255 (LINUX.md §19 status) | no: one person per phone. Instead: nothing needed | no: Faro covers the Android user it is installed in (ANDROID.md §13). Instead: documented limit |
| Daily reports, built on the device | built | built | code written: shared, with the kind of session (LINUX.md §8.4); seen by the ally in headless runs (LINUX.md §19 status) | built (an iPhone section: protection timeline, blocked lookups, shield counts) | built |
| Status shown to the person at the device | built (menu bar, with the system's own menu and alerts; Faro's look is DSK-6) | built (tray; the panel and dialogs are in Faro's look) | to build (LINUX.md): no icon. `sudo faro-service status` in a terminal | built (status screen) | built (status screen and notification) |

### 2.3 Tamper signals

| Feature | macOS | Windows | Linux | iPhone | Android |
|---|---|---|---|---|---|
| Liveness: heartbeats, and the missed check-in alert | built | built | code written: shared; run with a real instance in headless sessions (LINUX.md §19 status) | built (from the tunnel) | built |
| Capture permission revoked or never granted | built (Screen Recording) | no: Windows has no such permission. Instead: capture failing | code written: `screen_cast`, and `wayland_token_lost` when the desktop forgot it (GNOME on Wayland; X11 and KDE need no permission). Run on a headless GNOME Shell 46 (LINUX.md §8.1, LINUX.md §19 status) | built as `screen_time_revoked` | built (`accessibility_service`) |
| Captures keep failing, of the whole screen or of one monitor | built | built | to build (LINUX.md): code written: `capture_failing` for both, and `unsupported_desktop` where a desktop offers no way to capture it, each with its end (`restored`). A KDE permission the member took away is `permission_revoked`. Run headless, with the installed service, on X11, GNOME and a desktop that can't be captured (LINUX.md §8.1, §8.3, §19 status) | no: no captures. Instead: filter off | built |
| A window hidden from capture | built | built | code written, KDE only: from Plasma 6.6 a member can hide any window, and it is reported as on a Mac and Windows (LINUX.md §8.1, spike L18); run on a headless KWin 6.7. No other Linux desktop is known to have this | no: no captures. Instead: nothing | built (`FLAG_SECURE`) |
| No agent in an account or session | built | built | to build (LINUX.md): code written for T2 to T4: an agent per logind session, the service's peer check. The list of sessions is run against a stand-in logind, a desktop started from a text console included; root's desktop gets no agent and is reported. The installed service is run with the real agent and instance in headless X11, KWin and GNOME sessions, up to what an ally hears when no agent can run (stand-ins for logind and systemd; the package also with the real ones; LINUX.md §9, §19 status) | no: one process. Instead: tunnel and monitor watch each other | no: one process. Instead: accessibility service watch |
| Clock changed | built | built | to build (LINUX.md): code written for T5: a `timerfd` cancelled when the clock is set (tried by setting it, as root; LINUX.md §19 status) | built against the instance's clock only (IOS.md §10.2) | built (runtime) |
| Web filter off, bypassed or other VPN | built | built | to build (LINUX.md) | built (`filter_off`) | built, not run on a phone: AND-4 (`filter_off` with its cause; `filter_bypassed` from the block screen) |
| Uninstall made loud | built (`goodbye` from the uninstaller) | built (`goodbye` from the MSI) | to build (LINUX.md): code written for T21: `faro-uninstall` and the package's removal script send the goodbye (run in containers, never on a real computer; LINUX.md §19 status) | built (Screen Time must be revoked first, and that is reported) | built (Device Admin warns first) |
| Binary integrity check | built (who may write, and the code signature; never run on a Mac: DSK-1. The receipt check, DSK-1b, is to build) | built (program-file ACLs only) | to build (LINUX.md): code written for T5 and T18: who can change the program files, missing ones, and the unit, checked every minute; also the programs a session is seen through (LINUX.md §5.4). Run as root, and under systemd 255 for a file that others may write | no: the OS owns the app's files and checks its signature. Instead: the App Store's signature | no: Android checks the package signature on update. Instead: the packaged model and domain list are checked against their manifests (built) |
| Model and domain-list integrity | built | built | code written: shared; the domain list used in headless runs (LINUX.md §19 status) | no model. The domain list arrives over the signed channel | built (`integrity_failure`) |

### 2.4 Blocking

| Feature | macOS | Windows | Linux | iPhone | Android |
|---|---|---|---|---|---|
| DNS filter (layer 1) | built | built | to build (LINUX.md); of it the encrypted-DNS firewall and DNS through systemd-resolved, NetworkManager and a plain `resolv.conf` are written and tried, not switched on (LINUX.md §19, T7a, T7b, T8) | built (packet tunnel) | built, not run on a phone: AND-2 (a DNS-only VPN over the same `faro-dnsfilter`) |
| Block screen (layer 2), in Faro's look, with **Reach out to my allies…** | built (never seen on a Mac) | built | to build (LINUX.md) | no: iOS has no window over other apps. Instead: Screen Time shields (built) | built, not run on a phone: AND-3 (an accessibility overlay, with the same reach out button) |
| The shared block list from the web app | built | built | to build (LINUX.md) | built in Rust (IOS-2: the inbox key published, the list fetched after each heartbeat, checked against the pinned member key and the checkpoint, applied, `block_list_applied` in heartbeats; tests against the real instance); the tunnel's union with the phone's choices and the **From your web list** section are written in Swift, not compiled or run on a device (IOS-4) | the runtime fetches and applies it, and `faro-android`'s test drives a real instance through it; Kotlin can read the filter (AND-1). Nothing enforces it until AND-2 |
| The unblock delay on the shared `faro_core::loosening` | built | built | to build (LINUX.md) | built in Rust and in Swift, not yet compiled or run on a device: IOS-1, IOS-3 (the old Swift state machine is gone) | the runtime runs it, on Kotlin's boot clock (AND-1, built; not run on a phone) |
| The delay runs on a clock the member can't set | built (`mach_continuous_time`) | built (`QueryInterruptTime`; a service restart counts as a restart, section 7.5) | to build (LINUX.md): code written for T1: `CLOCK_BOOTTIME` and `boot_id` (run on Linux, never through a suspend; blocking, which uses it, isn't built there; LINUX.md §19 status) | the web list's waits: built in Rust (`mach_continuous_time` and `kern.bootsessionuuid`, `faro_platform::apple_boot_clock`, shared with the Mac), not confirmed readable in the tunnel (IOS-2). The phone's own choices: no, the wall clock with the clock-skew checks (BLOCKING.md §7, section 9) | built, not run on a phone: AND-1 (`SystemClock.elapsedRealtime`, `BOOT_COUNT`) |
| Apps blocked (Screen Time) | no: BLOCKING.md §3 (websites only). Instead: nothing | no: same | no: same | built | no: same |

### 2.5 Reaching allies, and notices

| Feature | macOS | Windows | Linux | iPhone | Android |
|---|---|---|---|---|---|
| Reach out | built | built | to build (LINUX.md) | built | built |
| Notice at sign-in | built (window) | built (dialog) | to build (LINUX.md) | no: one person per phone. Instead: the monthly notice, the VPN indicator | built (full-screen notice and notification) |
| Monthly notice | built (how many allies and the instance, as at sign-in; never seen on a Mac) | built (the same) | to build (LINUX.md): the same | built (`MonthlyNotice.swift`). Its screen names the allies with their safety codes: one person uses a phone | built (the shared runtime's text: a count; not confirmed on a phone) |
| Leaving Faro, and what allies see | built (`faro-uninstall`: "Faro was uninstalled from X") | built (MSI: the same) | to build (LINUX.md) | built (**Leave Faro**: "Faro was removed from X") | built (**Leave Faro**, the same) |

### 2.6 Support, updates and keys

| Feature | macOS | Windows | Linux | iPhone | Android |
|---|---|---|---|---|---|
| Problem report | built (`faro-service diagnose`) | built | to build (LINUX.md): code written for T22: `sudo faro-service diagnose` (run in tests and by hand on Linux; LINUX.md §19 status) | built in code, not yet on a device: RPT-3, RPT-5 (the Swift is not compiled yet; §6.6) | built, not run on a phone (RPT-4; section 6.6 is still to confirm) |
| Updates of the program | built (signed updates; no release is published) | built (the same) | to build (LINUX.md): code written for T19: signed packages, installed with apt, dnf or pacman (tested without installing one; LINUX.md §19 status) | no: Apple allows the App Store only. Instead: the App Store | to build: AND-7, AND-8 (a TUF-verified APK) |
| Updates of the domain list | built (data bundle) | built (data bundle) | code written: shared, never fetched on a Linux computer from a published channel (none is published) | built (`DomainUpdates.swift`) | to build: AND-9 |
| Device key storage | built (a file in the protected state directory) | built (the same) | code written (a file in the protected state directory; its mode checked under systemd 255) | built (Keychain; the Secure Enclave can't hold Ed25519) | built, not run on a phone: AND-6 (Keystore wraps the files) |

---

## 3. The target: Faro Ally

Feature names only. The design, with what differs on each platform, is the table in [ALLY-APP.md §1.1](ALLY-APP.md#11-five-platforms), and what is built is the status table in [ALLY-APP-PLAN.md §11](ALLY-APP-PLAN.md). Where the two tables differ, ALLY-APP.md §1.1 is the one to follow. Every cell says "to build" or "in development", because nothing of Faro Ally is released. Where the plan says a platform's shell is not built, the cell says so. The Android app is built and was run in an emulator only (plan §11, row 10): signing in with a pasted link and the signed-in pages worked there, and nothing was tried on a real phone.

| Feature | macOS | Windows | Linux | iPhone | Android |
|---|---|---|---|---|---|
| Sign-in by emailed link, or a pasted link; app sessions and **Where you're signed in** | in development | in development (never run) | to build (ALLY-APP.md) | in development (Simulator only) | in development (emulator only, with a pasted link) |
| Accounts, one active in a window at a time | in development | in development | to build (ALLY-APP.md) | in development | in development (emulator only) |
| Making and unlocking the account's keys: passphrase, recovery code | in development | in development | to build (ALLY-APP.md) | in development | in development (the shared pages; not confirmed on Android) |
| Unlocking keys with a fingerprint or face | in development (Touch ID, tried by hand on one Mac) | in development (Windows Hello, which also accepts the Hello PIN; written, not yet run on a PC with Hello) | no: out of scope, decided 2026-12-09. Instead: the passphrase or the recovery code | in development (Face ID and Touch ID; never run on a phone) | to build (ALLY-APP.md) |
| Keys with no passphrase | in development | to build (ALLY-APP.md): it needs Windows Hello | no: it needs the unlock above (decided 2026-12-09). Instead: a passphrase is always asked for; keys made without one elsewhere open with the recovery code | in development | to build (ALLY-APP.md): it needs the fingerprint or face unlock |
| Choosing how long keys stay unlocked | in development | in development | to build (ALLY-APP.md) | in development | in development (the shared pages; not confirmed on Android) |
| Sending keys to another device; replacing lost keys | in development | in development | to build (ALLY-APP.md) | in development | in development (the shared pages; not confirmed on Android) |
| The feed, reports, safety code, notifications settings | in development | in development | to build (ALLY-APP.md) | in development | in development (emulator only) |
| Alerts while the app runs, with quiet hours | in development | in development | to build (ALLY-APP.md) | not applicable: phones use push | not applicable: phones use push |
| Push, off unless the operator and the ally turn it on | no: desktop polls. Instead: the poll | no: same | no: same | in development (no real APNs yet) | written and compiled, never run on a phone (ALLY-APP.md §6.4.3) |
| Invitations, groups, reach outs and check-ins | in development | in development | to build (ALLY-APP.md) | in development | in development (the shared pages; not confirmed on Android) |
| `faro-ally://` links | in development | in development | to build (ALLY-APP.md) | in development | in development (Android offers the link to the app; a link from outside the app was not tried) |
| A click on an alert opens the member's feed | to build (ALLY-APP.md) | to build (ALLY-APP.md) | to build (ALLY-APP.md): while the app runs | no: a push carries no member. Instead: it opens the app | no: same. Instead: it opens the app |
| Updates | to build (ALLY-APP.md): the app updates itself | to build (ALLY-APP.md): the app runs the new signed installer | to build (ALLY-APP.md): the app checks, verifies and downloads; the person's package manager installs | no: Apple allows the App Store only. Instead: the App Store | to build (ALLY-APP.md): Google Play; the project's APK checks and tells the person |

---

## 4. Out of scope, and why

**Decided 2026-12-09.** These are not part of parity. Each exists on no platform, or is a platform choice.

| Item | Why it is out |
|---|---|
| A pause control | The service handles a pause request, but nothing can start one on any platform (STATUS.md "Pausing"). |
| Member settings screens (capture mean, urgency mapping, top domains, which reports are shared) | Settings live in `service.toml` only. No platform has a screen. |
| False-positive marking | The report field exists. Nothing sets it. |
| A browser extension, and so incognito detection | No extension is built. `incognito` is always false on desktop and the phones see no private window. |
| Hardware-held device keys on desktop (TPM, CNG, Keychain, Secure Enclave) | The key is a file in the protected directory on every desktop. |
| Fingerprint unlock in Faro Ally on Linux, and so keys with no passphrase there | Decided out. Nothing on Linux releases a key only after a fingerprint match (ALLY-APP.md §9.3). |
| The member's own pages inside Faro Ally (keys, allies, computers, activity, blocking) | No platform has them: they are a later phase of ALLY-APP.md §10. The web app has them. |
| Windows on ARM | Windows is x64 only. |

---

## 5. The limits that stay

- **The iPhone can't capture the screen, run the model, or see app names or URLs** ([IOS.md §2](IOS.md#2-what-ios-allows-and-what-it-doesnt)). It blocks, and it is tamper-evident about the blocking. Nothing in this page changes that, and the iPhone cells above that say "no" are these limits.
- **Faro for Android can't go on Google Play** ([ANDROID.md §2](ANDROID.md#2-what-android-allows-and-what-it-doesnt)): the Accessibility policy is likely to refuse a screen monitor. It ships as a project-signed APK, which is why the update path (AND-7, AND-8) is Faro's own.
- **Faro is tamper-evident, not tamper-proof.** A member who owns the device can always get around it, and allies are told.

---

## 6. The problem report on phones

One design for both phones. It matches what the computer's report does ([DEVELOPMENT.md "Problem reports"](DEVELOPMENT.md#problem-reports), `crates/faro-service/src/diagnose/`) and what [BETA.md §5](BETA.md#5-reporting-problems) tells members.

**Status: decided 2026-12-12. Android is written (RPT-4) and not yet run on a phone; the iPhone's is not built.** BETA.md §4.6 has a `[TO FILL IN]` for it, which this design answers.

### 6.1 What the member does

**Settings → Report a problem.** No password and no computer.

1. The screen lists every file the report will hold, with its size and what it is, and says what was taken out. Nothing is written yet. This is the computer's `diagnose` prompt.
2. **Show everything** prints every file in full, so the member reads what will be sent.
3. **Save and share** writes the zip and opens the phone's share sheet. Anything else writes nothing.

The file is `faro-report-YYYYMMDD-HHMMSSZ.zip` (UTC), the same name and the same folder layout as the computer's.

### 6.2 What it holds

Plain-text files, each made through the redactor (section 6.4) and shown to the member exactly as written:

| File | What it holds |
|---|---|
| `README.txt` | What the report is, when it was made, what was taken out |
| `status.txt` | What the status screen shows: enrolled, approved or pending, when the phone last uploaded and last sent a heartbeat, the chain's `seq`, how many events and reports wait to be sent, the versions of the app, the Rust core, the domain list and the update root |
| `permissions.txt` | Android: accessibility service, device admin, battery optimisation, notification permission, USB debugging, Private DNS mode, VPN state. iPhone: Screen Time authorization, the VPN configuration and On Demand, the ages of the tunnel's and monitor's markers, notification permission |
| `system.txt` | The OS version and, on Android, the API level; the phone's model identifier (not its name); free storage; low power mode or battery saver; whether the network is Wi-Fi, mobile or none |
| `tamper.txt` | The kind and time of each queued or recent tamper signal. Not the app named in a hidden-window signal |
| `blocking.txt` (once blocking is on the phone) | The block list version applied, how many sites and categories, how many unblocks wait and when each is due. Never a site |
| `logs/faro-core.log` | The last 2,000 lines of the core's own log, from the phone's private storage |

### 6.3 What it must never hold

Keys of any kind (the device seed, the inbox key, an account key, Keychain or Keystore items); the enrollment record, tokens, links and codes; the outbox, events, reports and thumbnails; the block list, the iPhone's Choices lists and Screen Time selections; the member's, allies' and device's names and email addresses; the list of installed apps, the foreground app, window titles, URLs and host names (the instance's own address stays, minus its query); the phone's name, Wi-Fi name, carrier, IP address and location; contacts, clipboard and advertising id; other apps' logs (Android's `READ_LOGS` is never asked for, and no iOS sysdiagnose is read).

### 6.4 How it is made

- **One redactor.** `faro-service`'s `diagnose::Redactor` (URLs, emails, host names, IPv4 addresses, device and account names, values of fields named with `PRIVATE_LOG_WORDS`, other libraries' debug lines) and its zip writer move to `faro-platform` (`redact` and `zipw`), so `faro-mobile` and `faro-android` use the same code. The computer's tests move with it and must pass unchanged (RPT-1).
- **One builder.** A function in `faro-platform` takes the facts the app gathers (each file's text) and the log files, runs every file through the redactor, and returns the file list and the zip. `ReportFile` has no other constructor, as on the computer, so nothing reaches the zip unredacted (RPT-2). Kotlin and Swift supply only text they have read from the system.
- **A log file.** Neither phone keeps one today. Android's core logs to Logcat (`crates/faro-android/src/logging.rs`). The iPhone's core has no `tracing` subscriber. Both get a rotating file in private storage written at `info`, through `faro_platform::logfile::RotatingFile`: Android in `noBackupFilesDir`, the iPhone in the app group (excluded from backup), with one file per process because the tunnel and the app both write (RPT-3). `crates/faro-platform/tests/log_privacy.rs` is extended to `faro-mobile` and `faro-android`.
- **Limits.** At most 8 MiB read from any file. The zip is built in memory or in private temporary storage, never beside the app's database.

### 6.5 How it leaves the phone

Faro never sends it. After **Save and share**, the app writes the zip to private cache and hands it to the system share sheet:

- **Android:** a `FileProvider` content URI in an `ACTION_SEND` chooser with a read grant for that one file. The app has no new permission.
- **iPhone:** `ShareLink`, or `UIActivityViewController`, with the file in the temporary directory.

The member chooses where it goes (a mail app, a message, Files). The address to send it to is the same as for computers ([BETA.md §5](BETA.md#5-reporting-problems), still `[TO FILL IN]`). The file is deleted when the share sheet closes and again at the next start if it is more than an hour old. The instance gets nothing: it holds ciphertext, and a report isn't something it should be handed.

### 6.6 To be confirmed by a person

On a real Android phone and a real iPhone: that the share sheet opens and a mail app receives the zip; that the zip opens on a computer; that reading it shows none of section 6.3 (use a phone with a planted test site and a test ally name); that the file is gone afterwards.

---

## 7. Evening out the Mac and Windows

For each piece: what the code does today, the design, and where the work is. Task numbers are in section 8.

### 7.1 A binary integrity check on macOS (DSK-1)

**Today.** On Windows, the service checks every 60 seconds (`INTEGRITY_EVERY`, `crates/faro-service/src/cli.rs`) that nothing under `C:\Program Files\Faro` can be written by anyone but SYSTEM, Administrators and TrustedInstaller. It looks three folders deep and at most 500 entries, and reports each path once per process as `IntegrityFailure { component: "program files: <path> can be changed by other accounts" }`. It checks **who may write**. It does not read the files, so it does not notice a changed binary. The Windows installed service is the only caller: `is_system()` and an existing folder gate it. macOS has no check ([STATUS.md](STATUS.md) "Binary integrity check").

**Design (decided 2026-12-12).** Three checks, each reporting the same `IntegrityFailure` and the same urgent tamper alert:

1. **Who may write (the Windows rule).** Every 60 seconds, on the installed service only (root, `/Library/Faro` exists): the tree under `/Library/Faro` (including `Faro Agent.app`), the two launchd plists and every parent up to `/Library` must be owned by root, with no write bit for group or other, no extra access-control entry that lets another account write, and no symbolic link in the path. The wording is the Windows one: `program files: <path> can be changed by other accounts`.
2. **What the files are (the macOS addition).** At start and every hour, a static code-signature check (`SecStaticCodeCheckValidity`) of `faro-service`, the agent app and the other signed programs against the same requirement that guards the agent connection (`ipc.agent_requirement`, `crates/faro-platform-macos/src/codesign.rs`). A signed program whose contents changed fails. Reported as `program files: <path> does not match its signature`. A build with no signer compiled in (a development build) is not checked this way, and the status says so rather than looking healthy.
3. **What should be there (the receipt), optional.** `pkgutil --files org.faro-project.pkg` lists what the package installed. A file under `/Library/Faro/bin` or inside the agent app that the receipt doesn't list is reported as `program files: <path> is not in the package`. This needs a spike first: how an update (the update job installs a package) leaves the receipt is not confirmed, and a false alarm here is an urgent alert. It is task DSK-1b and can wait.

**What it is for, and what it is not.** Faro assumes an ally holds the administrator password. Checks 1 and 2 catch a program file that was made writable, replaced, or edited. A member who is an administrator can also stop the service and says so in no signal. Allies then see a missed check-in. This is the same as on Windows.

**Built (DSK-1, checks 1 and 2).** `crates/faro-platform-macos/src/integrity.rs` does the looking; the schedule and the reporting are in `crates/faro-service/src/program_files.rs`, which Windows uses too. A signature failure is reported only when two looks a minute apart find it (an update installs over these files). `faro-service status` has a "Programs" line saying what is checked. The requirement is `ipc.agent_requirement` with the agent's identifier replaced by each program's own (`org.faro-project.service` for the service), because the text names only the agent's. Check 3 is not built.

**Where.** A new `crates/faro-platform-macos/src/integrity.rs`; the reporting loop in `crates/faro-service/src/cli.rs` is pulled out of the Windows-only module so both systems share it; ARCHITECTURE.md §3.7 row "Binary or model integrity failure" and STATUS.md change when it lands.

### 7.2 The monthly notice on desktop (DSK-2)

**What the iPhone does** (`MonthlyNotice.swift`, IOS.md §12). A local notification once a month, on the day of the month the phone was enrolled (days 29 to 31 become the 28th), at the hour it was enrolled, held to 09:00 to 20:59. It opens a screen listing the instance and each ally by the name the member signed into the recipient manifest (format 4), with the safety code of the member's key and theirs. A name that came out empty shows as "Ally 2". The notification text itself says how many allies and which instance, because it can show on a lock screen. If the phone refused the manifest, the screen says so.

**What the desktop does.** Only the sign-in notice (`login_notice`, `crates/faro-service/src/runtime/core.rs`). It says how many allies, never their names. The comment there says the manifest carries "ids and keys only". That is out of date: format 4 carries names, and `Core::recipients()` already holds the verified list with `ManifestAlly::display_name()`. **Decided (IOS.md §19): the sign-in notice keeps the count**, because everyone who signs in sees it.

**Design (decided 2026-12-12; built in `crates/faro-service/src/runtime/monthly_notice.rs`).** The service decides, in the runtime shared with Android:

- **When.** A session gets the monthly notice when 30 days have passed since it last got one (the first, 30 days after enrollment, since the sign-in notice covers day 0), and only while the person is at the screen: the agent's last input is recent (within two minutes) and the screen is not locked. The service looks once a minute. That makes the iPhone's "never in the small hours" rule unnecessary. It uses the wall clock, because a missed or early notice costs nothing. The time of the last notice for each account is kept in the protected state directory (`notices.json`, which a standard user can't edit), not in the member's home.
- **What it says.** The instance's name and address and how many allies the member has, as the sign-in notice does, and that the web app lists them with their safety codes. It names no ally. If the manifest was refused or can't be read, the notice says so and tells the member to check their allies in the web app, as the iPhone's does.
- **How it is shown.** The existing `ShowNotice` path: a window on macOS, a topmost dialog on Windows, `show_notice` on Android. The status menu's **Show the monitoring notice…** is the way to read it again (not confirmed that it shows the last notice, not only the sign-in one).
- **Who sees it.** Every account's session, like the sign-in notice. **Decided 2026-12-12: it keeps the sign-in notice's count,** because names would show anyone using a shared computer who the member's allies are. ARCHITECTURE.md §12 said the notice lists the allies by name, and is changed to match. The iPhone's screen keeps the names: one person uses a phone.

**Android** uses the same runtime code, so DSK-2 serves both and Android's notice carries the count too. AND-10 adds the phone's side (the full-screen notice already exists).

### 7.3 Firefox-family addresses on macOS (DSK-3, issue #81)

**Today.** `faro_platform_macos::browser` reads the active tab through Accessibility for Safari, Chrome, Edge, Brave and Arc, by bundle id (`Browser::from_bundle_id`). Windows reads Firefox, LibreWolf, Waterfox, Zen and Floorp through UI Automation (the field with automation id `urlbar-input`). #81 holds the design: find how Firefox exposes the web area and the address bar through Accessibility on macOS, add the four browsers by bundle id under the same limits (timeouts, element budget, autorelease pool, reduction to `scheme://host/`), extend `examples/browser_probe.rs`, update DEVELOPMENT.md and ARCHITECTURE.md §3.3.

**Built** in `browser.rs` (one `Browser::Firefox` for the four, plus Developer Edition and Nightly), and checked with LibreWolf 162 on macOS 27 (2026-12-13). What that found:

- **Bundle ids.** LibreWolf's is `net.librewolf.librewolf`; the first list had only the id of its older builds, so LibreWolf was never taken for a browser. Both are listed now, and so are the older ids of Waterfox and Zen (`org.waterfoxproject.waterfox`, `org.mozilla.com.zen.browser`), from their casks. Floorp isn't listed on a Mac: its id wasn't found.
- **Firefox builds nothing until asked.** Its window has no Accessibility children at all, so neither the page nor the address field can be read. A request for the application's own `AXRole` makes it build them (the read after that, 250 ms later in the check, had the page). The reader sends that request when a Firefox window shows no address field.
- **The address field** is an `AXComboBox` whose `AXDOMIdentifier` is `urlbar-input`; `AXIdentifier` is empty. The page is an `AXWebArea` under `tabbrowser-tabpanels`, reached from the focused element or by the walk, also while the address field has the focus.

**A decision to confirm.** This section said not to set `AXEnhancedUserInterface`, as the Chromium path decides, because it changes how the browser behaves and costs it memory and CPU. Nothing is set, but asking for the role has the same effect in Firefox: its accessibility engine runs until the browser quits. There is no other way to read Firefox on a Mac without an extension, and reading it on Windows does the same. `browser.rs` says so in its module docs.

**Still open.** Firefox itself, Waterfox and Zen have not been run (the same engine and interface, so the same ids are expected): run `browser_probe` with each. The block screen over a Firefox window, and its **Go back**, have not been seen by eye.

**One change to #81.** Its second item asks whether a private Firefox window can be told apart. The maintainer decided incognito detection is out of scope (section 4), and Windows reports `incognito: false` for the same reason. Drop the item and write down in the module doc that private windows are not told apart.

### 7.4 Capturing every session on macOS (DSK-4, issue #210)

**Today.** The service has one capture target. `sessions_from_records` (`crates/faro-platform-macos/src/service.rs`) marks active only the console user, and `IpcFrameSource::sync_target` takes the first active session with a connected agent. A Screen Sharing session ("log in as yourself", a virtual display) while another account is at the console is listed, has its agent, raises no tamper, and is never captured. ARCHITECTURE.md §3.1 already holds a design for capturing every session in use: a session counts as in use while its agent reports recent input, an unlocked screen and an awake display. The core then keeps per session what it keeps for its one target (lock, idle and sleep claims, permissions, foreground context, the capture in flight, failures, the stall count) and each scheduled capture goes to every session in use, with frames tagged by session so a flag carries that session's account and dedupe is per session and display.

**Windows is the same code.** Both desktops have one agent per session, but the service captures from one session at a time. On a Windows client the session at the screen is the only one `Active` (WTS), so nothing visible is missed. A Windows session left running in the background (switched away from, or a disconnected Remote Desktop) has an agent and cannot be captured, since it has no screen to capture. So DSK-4's core change gives Windows the same rule, and only macOS has a gap you can reach today.

**Built (DSK-4a, 4b), differently from the design below:** the core keeps no record per session. The IPC source already keeps each agent's last foreground and state, so it asks every session in use for a capture along with the target's and sends the core `SessionFrames` (frames, account, that session's foreground). See ARCHITECTURE.md §3.1 for what that leaves out. `sessions_from_records` needed no change: it lists every login session already, `active` stays the console's. Whether macOS reports a Screen Sharing session that way, and whether ScreenCaptureKit captures in it, still needs a second Mac.

**Design (decided 2026-12-12).** Two tasks. DSK-4a is the core change in ARCHITECTURE.md §3.1: a session id on `SourceCommand::CaptureNow`, `SourceEvent::Frames` and the capture-side events, and the IPC source forwarding every agent's state, not only the target's. DSK-4b is macOS's listing: a session counts as in use when its agent reports recent input, whether or not it is the console's; the console rule stays for `active` in heartbeats ("active while any session is"). Whether macOS lists a Screen Sharing session as not on the console, and whether ScreenCaptureKit captures in it, needs a second Mac (#210).

### 7.5 The boot id on Windows (DSK-5, optional)

**Today.** macOS reads `kern.bootsessionuuid`. Windows makes one per service process: `WinBootClock` (the delay clock) and `SystemClock` (the event headers' `boot_id`, `proc-<random>`) both do. So every Windows service start looks like a reboot.

**What it costs.** The delay clock treats a restart as a possible reboot, so it credits the time the service was off only as far as the wall clock and the instance's time agree, and only once the instance is reached. A service that restarts while offline makes an unblock wait **longer**, never shorter (BLOCKING.md §7). The event headers' `mono_ms` is only comparable within one `boot_id`, so the service's own wall-against-monotonic clock check starts over at each restart. Only an administrator can restart the service, and restarts within a boot are rare (updates, a crash, the 10-second restart).

**Verdict.** A small gap, and the safe direction. It is not worth a task now. The code lists why no better id exists: boot time moves with the wall clock; the `PrefetchParameters\BootId` counter is undocumented and Fast Startup may not count a boot; `SystemBootEnvironmentInformation` names the boot entry. DSK-5 is a spike to run only if the beta shows members waiting too long. It must not make a restart look like the same boot when it isn't.

### 7.6 The Mac's menu and alerts in Faro's look (DSK-6)

**Today.** On Windows the tray icon opens a panel drawn in Faro's design (the card, the colours, light or dark with the system), and the reach out, status, about, website approval and notice dialogs match it (#400). The block screen is in the same look on both systems (#391). The Mac still uses the system's menu and alerts for everything but the block screen. The first line of the menu and panel, "This computer is monitored by Faro (version)", is shared code and is the same on both.

**Design (decided 2026-12-12: Windows first, the Mac later).** A panel from the menu-bar icon and alert panels in the same look, with the same wording and the same rule that nothing is sent without a confirmation. Not designed further here. It needs a Mac to look at, which nobody writing this had.

---

## 8. Tasks

Each task is sized for one agent in one session. **Model:** Opus for blocking, key handling and anything security-sensitive; Sonnet for screens, CI and platform glue; Haiku for guides. "Confirm" is what a person must do on a real device afterwards, because nobody writing the code can. Nothing below is built.

[ANDROID.md §16](ANDROID.md#16-rollout) holds the Android tasks in full (AND-1 to AND-10) and [IOS.md §16](IOS.md#16-rollout) the iPhone's (IOS-1 to IOS-5). The phone problem report is RPT-4 (Android) and RPT-5 (iPhone), below. This section holds the rest and an index of all.

### 8.1 The phone problem report

| ID | Task | Depends on | Files | Model | Confirm |
|---|---|---|---|---|---|
| RPT-1 | Move `Redactor`, the word lists and the zip writer to `faro-platform` (`redact`, `zipw`); `faro-service` re-exports them | none | `crates/faro-service/src/diagnose/{redact,zipw,tests}.rs`, `crates/faro-platform/src/` | Sonnet (a move; the tests must pass unchanged) | nothing on a device; run `faro-service diagnose` once on a Mac |
| RPT-2 | The report builder: file list, consent text, redaction of every file, zip, with a test that plants keys, a URL, an email, an ally name, a site, a device name and finds none in the output | RPT-1 | `crates/faro-platform/src/report.rs` (new), tests | Opus (privacy rules) | nothing |
| RPT-3 | A rotating `info` log file in private storage on both phones; extend `log_privacy.rs` to `faro-mobile` and `faro-android` | RPT-1 | `crates/faro-android/src/logging.rs`, `crates/faro-mobile/src/`, `crates/faro-platform/tests/log_privacy.rs`, `apps/ios` (app group path) | Sonnet | a phone writes the file, rotates it, and leaves it out of backups |
| RPT-4 | Android: **Report a problem** screen, the facts (`permissions.txt`, `system.txt`), `FileProvider`, share, cleanup | RPT-2, RPT-3 | `apps/android/.../ui/SettingsScreen.kt`, `SettingsActivity.kt`, new `ReportActivity.kt`, `AndroidManifest.xml`, `res/xml/` | Sonnet | section 6.6 on a real phone |
| RPT-5 | iPhone: the same screen, `ShareLink`, the app group's facts | RPT-2, RPT-3. Needs Xcode | `apps/ios/Faro/`, `apps/ios/FaroKit/` | Sonnet | section 6.6 on a real iPhone |
| RPT-6 | Fill BETA.md §4.6 and §5, MEMBER-GUIDE.md's "Reporting a problem" for phones | RPT-4, RPT-5 | `docs/BETA.md`, `docs/MEMBER-GUIDE.md` | Haiku | a member follows the steps |

### 8.2 Mac and Windows

| ID | Task | Depends on | Files | Model | Confirm |
|---|---|---|---|---|---|
| DSK-1 | Binary integrity check on macOS: checks 1 and 2 of section 7.1; the shared reporting loop | none | `crates/faro-platform-macos/src/{integrity,lib}.rs` (new), `crates/faro-service/src/cli.rs`, ARCHITECTURE.md §3.7 | Opus | On a Mac with the signed package: no alert on a fresh install or after an update; `chmod g+w` on a program file raises the alert within a minute; editing a binary raises the signature alert; a development build says it isn't checked |
| DSK-1b | The receipt check (check 3). Spike first: what an update leaves in the receipt | DSK-1 | the same | Opus | A real update on a Mac: no false alert |
| DSK-2 | The monthly notice in the shared runtime (desktop and Android): schedule, `notices.json`, the count of allies and the instance, the manifest-refused wording; fix the stale comment in `login_notice` | none | `crates/faro-service/src/runtime/core.rs`, a new `runtime/monthly_notice.rs`, `crates/faro-core/src/recipients.rs` (read only), tests | Sonnet | Set the last-notice time back by hand: the window appears once on a Mac and a Windows PC, in every account's session, with the right names and codes, and not while the screen is locked |
| DSK-3 | Firefox-family addresses on macOS (#81), minus the private-window item | none | `crates/faro-platform-macos/src/browser.rs`, `examples/browser_probe.rs`, DEVELOPMENT.md, ARCHITECTURE.md §3.3 | Sonnet | The maintainer, with LibreWolf, Firefox, Zen and Waterfox: `browser_probe` prints the host; a real report names the site. LibreWolf: done 2026-12-13 (§7.3) |
| DSK-4a | The core keeps per-session state and captures from every session in use (ARCHITECTURE.md §3.1) | none | `crates/faro-service/src/runtime/core.rs`, `source/ipc.rs`, `crates/faro-ipc`, `faro-platform` | Opus | A Windows PC with Remote Desktop: the session at the screen still captures; a second Mac below |
| DSK-4b | macOS lists a Screen Sharing session as in use | DSK-4a | `crates/faro-platform-macos/src/service.rs`, `session.rs` | Sonnet | Two Macs: log in over Screen Sharing as a second account while another is at the console; both are captured and flags name the right account |
| DSK-5 | Windows boot id: spike only, if the beta shows members waiting too long | none | `crates/faro-platform-windows/src/boot_clock.rs`, `crates/faro-core/src/clock.rs` | Opus | A Windows PC through a service restart, a reboot, and Fast Startup |
| DSK-6 | The Mac's status menu and alerts in Faro's look, as on Windows (section 7.6) | none | `crates/faro-platform-macos/src/` (the menu and alert code), `crates/faro-platform/src/ui.rs` | Sonnet | On a Mac, light and dark: the panel opens from the menu-bar icon; each dialog reads the same as on Windows; reach out still asks before sending |

### 8.3 Index of every task

| ID | Title | Depends on | Model | Where |
|---|---|---|---|---|
| AND-1 | The shared list and delay clock on Android | #313, #316, #319, #326 | Opus | ANDROID.md §16 |
| AND-2 | The DNS-only VPN | AND-1 | Opus | ANDROID.md §16 |
| AND-3 | The block screen | AND-2 | Sonnet | ANDROID.md §16 |
| AND-4 | The blocking tamper rows and Always-on VPN | AND-2 | Opus | ANDROID.md §16 |
| AND-5 | QR enrollment | none | Sonnet | ANDROID.md §16 |
| AND-6 | Keystore wrapping of the device key | none | Opus | ANDROID.md §16 |
| AND-7 | The in-app APK update | AND-8's metadata format | Opus | ANDROID.md §16 |
| AND-8 | The APK release and the mirror | KEY-CEREMONY.md | Opus | ANDROID.md §16 |
| AND-9 | The domain list over the signed channel | none | Opus | ANDROID.md §16 |
| AND-10 | The monthly notice on Android | DSK-2 | Sonnet | ANDROID.md §16 |
| IOS-1 | The shared loosening through `faro-mobile` | #312 | Opus | IOS.md §16 |
| IOS-2 | The inbox key and the web list in `faro-mobile` | #316 | Opus | IOS.md §16 |
| IOS-3 | The Choices on the shared loosening, with migration | IOS-1. Xcode | Opus | IOS.md §16 |
| IOS-4 | The tunnel takes the union; the Choices screen shows the web list | IOS-2, IOS-3. Xcode | Sonnet | IOS.md §16 |
| IOS-5 | Docs: IOS.md §9 and §13, PROTOCOL.md, BLOCKING.md §2 and §15 | IOS-3, IOS-4 | Haiku | IOS.md §16 |
| RPT-1 to RPT-6 | The phone problem report | see 8.1 | see 8.1 | here |
| DSK-1 to DSK-6 | Mac and Windows | see 8.2 | see 8.2 | here |

---

## 9. The maintainer's answers, and what is still open

**Answered on 2026-12-12.** The maintainer agreed to this page's proposals, and gave two answers of their own (1 and the Fedora target at the top of this page).

1. **The monthly notice on a computer keeps a count.** It says how many allies and which instance, as the sign-in notice does, and names no one (section 7.2). ARCHITECTURE.md §12 is changed to match.
2. **Android's QR scanner library** is ZXing's `core` (Apache-2.0, no Google services) with CameraX, not ML Kit's bundled scanner. See AND-5.
3. **#81's private-window item** is dropped (section 7.3).
4. **#322 is split into four tasks** (AND-1 to AND-4), so each is one session.
5. **The iPhone's own delay and the web list's** stay two delays ([IOS.md §9](IOS.md#9-choosing-what-is-blocked)), because the web page doesn't set the phone's own choices.

**Still open.**

- **The iPhone's delay clock.** The web list's waits run on the boot clock, as on a Mac (IOS-2); whether the tunnel can read the boot id (`kern.bootsessionuuid`) is not confirmed, and if it can't, the wait is credited only through the instance's times (slower, never sooner). The phone's own choices stay on the wall clock (IOS-1); moving them is not designed.
- **Where problem reports are sent.** `[TO FILL IN]` in BETA.md §5, for computers and phones.

Lines of [STATUS.md](STATUS.md) that need changing when these land (not edited here): the Android row, "Binary integrity check", "Monthly on-device notice", "Capturing from more than one session on a Mac", the iPhone and Android blocking rows under "Planned".
