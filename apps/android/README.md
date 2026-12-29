# Faro for Android

The Android app: a Kotlin shell around the Rust core in `crates/faro-android` (UniFFI, package
`org.faro_project.core`). Design: `docs/ANDROID.md`, with `docs/ARCHITECTURE.md` section 3 (tamper
table) and section 12 (never invisible). **The project builds in CI:** `.github/workflows/android.yml`
builds a debug APK and runs the unit and screenshot tests on every pull request that touches it (see
"CI" below). **It has not been confirmed on a real phone**; `docs/ANDROID.md` section 15 lists what a
person must check first.

## What it does

- `FaroAccessibilityService` takes screenshots on request (`takeScreenshot`, Android 11+), reads
  which app is in front and the address bar of known browsers (reduced to `scheme://host/` by
  `OriginReducer` before it leaves Kotlin), and notes when the person last touched the screen.
- `MonitorService` is a foreground service with a persistent notification ("This device is monitored
  by Faro..."). It runs the Rust core, starts at boot and after an update, and tells the core when
  the screen locks or wakes. The notification has no stop or pause action.
- `FaroDeviceAdminReceiver` makes removing Faro never silent: asking to turn it off, and turning it
  off, tell the member's allies first. It asks for no device policies.
- `EnrollActivity` (a `faro://enroll?...` link, or an address and a code) and `SetupActivity`
  (notifications, Accessibility, device protection, battery) enroll the phone and switch on what it needs.
- `StatusActivity` shows state only, like the desktop status menu, plus a **Reach out** button for an
  enrolled, approved phone: after a confirmation it tells the member's allies (once, never retried;
  `ReachOutAnswer.kt` maps the core's answer to its text). `NoticeActivity` shows a notice
  from Faro as a full-screen window with an OK button.

Nothing in the app can stop, pause or hide monitoring. No screenshot, title or address is written to
disk or logged.

Built since, and not yet run on a phone (each a numbered task in `docs/ANDROID.md` section 16):
blocking websites with a DNS-only VPN and a block screen over blocked sites (AND-1 to AND-4), QR
enrollment (AND-5), Keystore wrapping of the device key and the inbox key (AND-6), and a problem
report made on the phone (RPT-4 in `docs/PARITY.md`).

Not done yet: the update path and a release signing setup (AND-7 to AND-9).

## Prerequisites

- JDK 17 or newer.
- Android SDK with `platforms;android-35` and build-tools (`ANDROID_HOME` set).
- Android NDK r30 (`ndk;30.0.16248370`). Recent command-line tools replace `sdkmanager` with `android sdk install ndk/30.0.16248370`; `build-android.sh` finds it under `ANDROID_HOME/ndk/` or through `ANDROID_NDK_HOME`.
- Rust with the Android targets: `rustup target add aarch64-linux-android x86_64-linux-android`.
- `cargo install cargo-ndk`.
- On Linux, PipeWire's headers and libclang: `apt install pkg-config libpipewire-0.3-dev libclang-dev`.
  `build-android.sh` builds the Kotlin bindings' generator for the computer it runs on, with
  `faro-service`'s Linux backend in it. The app itself has nothing of PipeWire.
- Nothing for Gradle: the committed wrapper (`./gradlew`) downloads Gradle 8.10.2 and checks its checksum.
- Git Bash on Windows. The Gradle build runs `crates/faro-android/build-android.sh` with Git Bash's `bash.exe` (not WSL's); `-Pfaro.bash=<path>` picks another shell.

## Build and install a debug APK

```sh
cd apps/android
./gradlew :app:testDebugUnitTest      # the pure-Kotlin tests (OriginReducer and friends)
./gradlew :app:assembleDebug          # builds the Rust core too
adb install -r app/build/outputs/apk/debug/app-debug.apk
```

The task `buildFaroCore` runs `crates/faro-android/build-android.sh build/generated/faro`. That
writes `jniLibs/<abi>/libfaro_android.so` and `kotlin/` (the UniFFI bindings); the build adds them as
the `jniLibs` and Kotlin source directories. To use a core somebody already built, pass
`-Pfaro.generatedDir=<dir>` (a directory with `jniLibs/` and `kotlin/`, relative to `apps/android`).

## The image model

The core classifies frames with the OpenNSFW model on ONNX Runtime. Both are in the APK, but only
the way you ask for them:

- **ONNX Runtime** is on by default. `build-android.sh` downloads Microsoft's `onnxruntime-android`
  1.22.0 AAR from Maven Central, or from Google's mirror of it when Maven Central refuses (checked against a pinned SHA-256 either way, cached in `FARO_ORT_CACHE`,
  default `%LOCALAPPDATA%\faro-onnxruntime` on Windows and `~/.cache/faro-onnxruntime` elsewhere) and
  ships its `libonnxruntime.so` next to `libfaro_android.so`. `-Pfaro.onnx=false` builds without it.
- **The model** is built on macOS only (`crates/faro-detect/models/opennsfw/build.sh <dir>`). Pass
  that directory with `-Pfaro.modelDir=<dir>` or `FARO_MODEL_DIR`:

  ```sh
  ./gradlew :app:assembleDebug -Pfaro.modelDir=/path/to/models
  ```

  Its `manifest.json` and `opennsfw-int8.onnx` go to the APK's `assets/model/opennsfw/`, and the
  licences (ONNX Runtime's and the model's) to `assets/notices/`; the About screen shows them.
  Without it the app has no model: it rates from context signals only, and raises nothing for it.

At startup the app copies the model to `noBackupFilesDir/faro/models/opennsfw/` (only what is missing
or different). An APK built with a model reports an urgent `integrity_failure` to the allies if that
copy goes missing, is changed or won't load.

## The domain list

The core names the category of the site a browser shows from the same domain list as the desktop
clients. `crates/faro-android/build-domains.sh <dir>` builds it from the pinned sources in
`crates/faro-detect/domains/sources.toml` (downloading them once into `target/domains/sources`);
pass that directory with `-Pfaro.domainsDir=<dir>` or `FARO_DOMAINS_DIR`. Its `domains.bin` and
`domains.manifest.json` go to `assets/domains/` and its notice to `assets/notices/domains.txt`. At
startup the app copies them to `noBackupFilesDir/faro/domains/`. An APK built with the list reports
an urgent `integrity_failure` (`domain list (missing)`, `(changed)` or `(cannot load)`) if that copy is missing or
doesn't load; one built without it rates addresses without categories and raises nothing.

**A release build needs both** (and ONNX Runtime, and no `-Pfaro.dev=true`): `assembleRelease` and
`bundleRelease` stop with an error that says what is missing, rather than ship an app that would
look healthy while it checks less.

## Setting up a phone

1. Install the APK and open Faro.
2. In your Faro web app open Computers, choose Add a device, and keep the page open. On the phone tap
   Open in Faro, or choose "Enroll this phone" in Faro and scan the QR code or paste the link (or the
   address and the code). Check the instance name, then confirm with your screen lock.
3. If the page you made the link on is still open, it approves the phone by itself. Otherwise open
   Computers in the web app and choose Approve. If you typed the address and the code, or the web app
   asks for it, compare the key fingerprint the phone shows with the one in the web app first.
4. Follow the setup steps:
   - Allow notifications (Android 13 and later).
   - Turn on Faro in Accessibility. Faro isn't from the Play Store, so on Android 13 and later the switch
     can be greyed out as a "restricted setting". Open Settings, Apps, Faro, tap the three-dot menu and
     choose **Allow restricted settings** (the menu appears after you have tried to switch it on once),
     then switch Faro on.
   - Turn on device protection (device administrator), so that removing Faro is never silent.
   - Stop battery saving for Faro.

## The look

The app looks like the web app and the iPhone app: the same tokens, type, pieces and words. It is
Jetpack Compose on Material 3, restyled rather than replaced: `ui/Theme.kt` maps the tokens onto
Material's colour scheme, type scale and shapes, and `ui/Components.kt` has the shared pieces. Fira
Code comes from `apps/ios/Faro/Fonts` and the brand mark and wordmark from `assets/brand`, converted
by the build (`prepareFaroRes`), so there is one copy of each.

| Token (`FaroColors`, `FaroDimens`, type) | Web (`web/src/app.css`) | iOS (`apps/ios/Faro/Theme.swift`) | Material 3 role |
|---|---|---|---|
| `bg` #F7F7F5 / #181818 | `--bg` | `Theme.bg` | `background` |
| `surface` #FFFFFF / #202020 | `--surface` | `Theme.surface` | `surface`, `surfaceContainer` |
| `surface2` #F2F1EE / #292929 | `--surface-2` | `Theme.surface2` | `surfaceVariant`, `surfaceContainerHigh` |
| `text` #1B1A18 / #ECECEC | `--text` | `Theme.text` | `onBackground`, `onSurface` |
| `muted` #5F5C56 / #A3A3A3 | `--muted` | `Theme.muted` | `onSurfaceVariant`, `secondary` |
| `border` #E5E3DE / #2F2F2F | `--border` | `Theme.border` | `outlineVariant` |
| `borderStrong` #CFCCC4 / #444444 | `--border-strong` | `Theme.borderStrong` | `outline` |
| `accent` #A14A0C / #F19E4B | `--accent` | `Theme.accent` | `primary` |
| `accentText` #FFFFFF / #1A1006 | `--accent-text` | `Theme.accentText` | `onPrimary` |
| `accentSoft` #FCF1E5 / #2D2218 | `--accent-soft` | (none) | `primaryContainer` |
| `brand` #F19E4B, `beam` #ED7043 | `--brand`, `--beam` | `Theme.brand` | `tertiary` (beam) |
| `ok`, `warn`, `danger` (and `…Bg`) | `--ok`, `--warn`, `--danger` | `Theme.ok`, `.warn`, `.danger` | `error` = danger |
| `focus` #C25A12 / #F6B779 | `--focus` | (none) | focused field border |
| `radius` 6 dp, `radiusSmall` 4 dp | `--radius`, `--radius-sm` | `Theme.radius`, `.radiusSmall` | `shapes` medium+ / small |
| `FiraCode` (titles, labels, buttons, codes) | `--mono` | `Font.mono` | `headline`, `title`, `label` styles |
| `Sans` (prose) | `--font` | system font | `body` styles |

| Piece (`ui/Components.kt`) | Web | iOS |
|---|---|---|
| `FaroPage`, `PageTitle`, `Subheading`, `Prose` | `.page-head h1`, `h2`, `p` | `StepPage`, `Subheading`, `Prose` |
| `Eyebrow` | `.eyebrow` | `Eyebrow` |
| `FaroCard`, `RowDivider` | `.card`, `.rows > li` | `Card`, list sections |
| `Notice` (info, ok, warn, error; same icons) | `.notice` | `Notice` |
| `CodeBox` | `.code-display` | `CodeBox` |
| `StatusRow` | a row with a status dot | `StatusView.row` |
| `Fact` | (none) | `LabeledContent` `.fact` |
| `FaroButton` primary, secondary, danger; `LinkButton` | `button.primary`, `.secondary`, `.danger`, `a` | `.faroPrimary`, `.faroSecondary`, `.faroDanger`, `.faroLink` |
| `FaroTextField` | `input` | `.faro` text field |
| `StepProgress` | (none) | `SetupProgress` |

The screens and their names follow the iPhone app: the status screen ("This phone", "Protection",
"Struggling?"), "Add this phone" (link, "Is this your instance?", "Waiting for you to approve"),
setup, and Settings with **Leave Faro** and the licences.

**Screenshots.** `ScreensTest` renders every screen in light and dark with Paparazzi, on the JVM.
`./gradlew :app:recordPaparazziDebug` writes them to `app/src/test/snapshots/images/` (ignored by
git); `:app:testDebugUnitTest` writes them, unnamed, under `app/build/reports/paparazzi/`. In CI,
download the `faro-android-screens-<commit>` artifact from the `Android` run.

## Tests

`app/src/test` has JVM unit tests for the logic with no Android dependency: `OriginReducer`,
`BrowserAddressBars`, `FrameMath`, `TamperQueue`, `SetupSteps`, `EnrollLink`, and `ScreensTest` (the
screenshots, above).
They need the generated Kotlin to compile (the whole module builds together), so they run after the
core is built: `./gradlew :app:testDebugUnitTest`.

## CI

`.github/workflows/android.yml` runs on GitHub's hosted runners, never a self-hosted one (it builds
pull-request code). It runs on pushes to `main`, on manual dispatch and on pull requests that touch
`apps/android/**`, any crate `faro-android` depends on (transitively) or the workspace manifests.

- `model` (`macos-15`) builds the image model, because its pinned Python wheels are macOS only, and
  passes it on as an artifact.
- `android` (`ubuntu-24.04`) sets up JDK 17, the Android SDK (`platforms;android-35`, build-tools
  35.0.0) and the NDK `ndk;30.0.16248370` with `android-actions/setup-android`, installs Rust,
  cargo-ndk and PipeWire's headers, runs `cargo test -p faro-android`, builds the domain list, then Gradle's unit tests
  (`:app:recordPaparazziDebug`, which runs them all and records the screenshots) and
  `:app:assembleDebug` with the model and the list. It keeps the debug APK
  (`faro-android-debug-<commit>`) and the screenshots (`faro-android-screens-<commit>`) for 14
  days.

**Status:** the workflow builds a debug APK on every pull request and push to `main` that touches
the app or its crates. To try a branch on a phone, open its latest `Android` run in the Actions tab,
download `faro-android-debug-<commit>`, unzip it and install `app-debug.apk` (allow installs from
your browser or file manager once). A debug build is signed with the runner's debug key, so remove
an earlier Faro signed with another key first.
