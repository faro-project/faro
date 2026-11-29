# Faro for Android

The Android app: a Kotlin shell around the Rust core in `crates/faro-android` (UniFFI, package
`org.faro.core`). Design: `docs/ARCHITECTURE.md` section 3 (process model, tamper table) and
section 12 (never invisible). **This project has not been built yet**: it was written without a
Gradle, NDK or cargo-ndk on the machine. The first build may need small fixes.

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

Not done yet: QR scanning for enrollment (paste the link), Android Keystore wrapping of the device
key (keys are files in `noBackupFilesDir/faro`), a release signing setup.

## Prerequisites

- JDK 17 or newer.
- Android SDK with `platforms;android-35` and build-tools (`ANDROID_HOME` set).
- Android NDK r30 (`ndk;30.0.16248370`). Recent command-line tools replace `sdkmanager` with `android sdk install ndk/30.0.16248370`; `build-android.sh` finds it under `ANDROID_HOME/ndk/` or through `ANDROID_NDK_HOME`.
- Rust with the Android targets: `rustup target add aarch64-linux-android x86_64-linux-android`.
- `cargo install cargo-ndk`.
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
  1.22.0 AAR from Maven Central (checked against a pinned SHA-256, cached in `FARO_ORT_CACHE`,
  default `%LOCALAPPDATA%aro-onnxruntime` on Windows and `~/.cache/faro-onnxruntime` elsewhere) and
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
an urgent `integrity_failure` (`domain list (missing)` or `(changed)`) if that copy is missing or
doesn't load; one built without it rates addresses without categories and raises nothing.

**A release build needs both** (and ONNX Runtime, and no `-Pfaro.dev=true`): `assembleRelease` and
`bundleRelease` stop with an error that says what is missing, rather than ship an app that would
look healthy while it checks less.

## Setting up a phone

1. Install the APK and open Faro.
2. In your Faro web app open Computers, add a device and copy the link. In Faro choose
   "Enroll this phone", paste the link (or the address and the code), and check the instance name.
3. Compare the code Faro shows with the one in the web app, and approve the device there.
4. Follow the setup steps:
   - Allow notifications (Android 13 and later).
   - Turn on Faro in Accessibility. Faro isn't from the Play Store, so on Android 13 and later the switch
     can be greyed out as a "restricted setting". Open Settings, Apps, Faro, tap the three-dot menu and
     choose **Allow restricted settings** (the menu appears after you have tried to switch it on once),
     then switch Faro on.
   - Turn on device protection (device administrator), so that removing Faro is never silent.
   - Stop battery saving for Faro.

## Tests

`app/src/test` has JVM unit tests for the logic with no Android dependency: `OriginReducer`,
`BrowserAddressBars`, `FrameMath`, `TamperQueue`, `SetupSteps`, `EnrollLink`.
They need the generated Kotlin to compile (the whole module builds together), so they run after the
core is built: `./gradlew :app:testDebugUnitTest`.

## CI

`.github/workflows/android.yml` runs on GitHub's hosted runners, never a self-hosted one (it builds
pull-request code). It runs on pushes to `main`, on manual dispatch and on pull requests that touch
`apps/android/**`, any crate `faro-android` depends on (transitively) or the workspace manifests.

- `model` (`macos-15`) builds the image model, because its pinned Python wheels are macOS only, and
  passes it on as an artifact.
- `android` (`ubuntu-24.04`) sets up JDK 17, the Android SDK (`platforms;android-35`, build-tools
  35.0.0) and the NDK `ndk;30.0.16248370` with `android-actions/setup-android`, installs Rust and
  cargo-ndk, runs `cargo test -p faro-android`, builds the domain list, then Gradle's
  `:app:testDebugUnitTest` and `:app:assembleDebug` with the model and the list, and keeps the
  debug APK for 14 days.

**Status:** this workflow has never completed. Hosted runners have been blocked by billing since
2026-11-25 ([CI status](../../docs/DEVELOPMENT.md#ci-runners)), so the Gradle build in CI is untried
and may need small fixes on its first run.
