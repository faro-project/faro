# Faro Ally

The app for allies: the web app's pages in a project-signed shell, for Mac, Windows, iPhone and Android. The design is [docs/ALLY-APP.md](../../docs/ALLY-APP.md) and the build plan is [docs/ALLY-APP-PLAN.md](../../docs/ALLY-APP-PLAN.md).

**Not released.** Nothing here is signed or published, and push has never reached a real phone. The plan's §11 says what is built and what has only been run on a simulator.

| Where | What |
|---|---|
| `src-tauri/` | The Tauri shell. Its own Cargo lock file, outside the workspace |
| `src-tauri/gen/apple/` | The Xcode project `tauri ios init` wrote, checked in for its entitlements (`aps-environment`) |
| `src-tauri/gen/android/` | The Gradle project `tauri android init` wrote, checked in for its SDK levels (compile against 36, target 35, Android 11 or later) and its manifest. The deep-link plugin adds the `faro-ally` link filter to the manifest when it builds |
| `src-tauri/swift/` | The Swift half of unlocking with Touch ID or Face ID: the Secure Enclave has no C API. `build.rs` compiles it with `swiftc` for a Mac or an iPhone; `swift test` there tests it |
| `plugins/push/` | The plugin that gets the phone's push address: Swift for an iPhone (`ios/`), Kotlin for Android (`android/`, compiled in CI, never run on a phone) |
| `plugins/keystore/` | Android only: the Keystore key and `BiometricPrompt` that unlock an account's keys with a fingerprint or face (Kotlin in `android/`, not yet compiled or run; the envelope is `faro_ally::android_bio`) |
| `../../crates/faro-ally` | The core: everything that needs no window |
| `../../web` (`FARO_TARGET=app`) | The pages, built into `web/build-app` |

## Building

```sh
cd web && npm ci && npm run build:app                 # the pages, into web/build-app
cd apps/ally && npm ci                                # the Tauri CLI
npm run tauri build -- --bundles app                  # Faro Ally.app (unsigned)
npm run tauri ios build -- --target aarch64-sim --debug --features dev
npm run tauri android build -- --apk --target x86_64 --debug --features dev   # for an emulator
npm run tauri build -- --bundles nsis                 # Windows: the installer (WP17; the signing step needs the project's certificate)
npm run tauri build -- --bundles deb,rpm             # Linux: the packages (WP15; see linux/arch for the Arch package)
```

On Windows and Linux the build is the same one with different bundle settings (`tauri.windows.conf.json`, `tauri.linux.conf.json`). A Linux build needs the WebKitGTK 4.1, GTK 3, libsoup 3 and D-Bus development packages (the `linux` job in `.github/workflows/ally.yml` lists them). On Windows a build needs the WebView2 loader and, for the installer, NSIS. `scripts/check-*.sh` and `check-windows-installer.ps1` check what a build made.  A non-`dev` Windows build keeps tokens in Credential Manager and offers Windows Hello (it needs a TPM 2.0 chip); on Linux it uses the Secret Service and falls back to a file only when no keyring runs. A `dev` build uses a file everywhere. The iPhone project needs `DEVELOPMENT_TEAM` (your Apple team id) passed to `xcodebuild`; it is not committed. The Android project is minSdk 30 with backups off, and its window has the pages' background colour (`scripts/check-android.sh`).

The shell is outside the Cargo workspace and has its own lock file, so `cargo` at the root doesn't build or test it. In `src-tauri`: `cargo test`, `cargo clippy --all-targets -- -D warnings`, `cargo fmt --check`. In `src-tauri/swift`: `swift test`. A Mac or iPhone build needs Xcode's `swiftc` (the command line tools are enough for a Mac).

- **`--features dev`** makes a development build: it may talk to an instance on `http://localhost`, and it keeps the session tokens in a file in the app's data folder, so a rebuilt binary doesn't raise a keychain prompt. A build without it is `https` only and uses the keychain on a Mac and an iPhone. An unsigned build is a different app to macOS after every rebuild, so the first keychain read after one asks "Faro Ally wants to use your confidential information…". The core reads each secret once per run (`CachedSecrets`), so **Allow** lasts until the app quits and **Always Allow** until the next rebuild. A build signed with the project's Developer ID isn't asked. A development build also offers no Touch ID or Face ID unlock: the copy that makes is only ever kept in the keychain.
- **`FARO_ALLY_RELAY_URL`**, set when building, is the push relay the app uses. Without it the app never offers push. An instance must name the same relay. The project's is `https://push.faro-project.org` (a test service, Android only: `relay/README.md`).
- **`FARO_ALLY_FCM_PROJECT_ID`, `FARO_ALLY_FCM_APP_ID`, `FARO_ALLY_FCM_API_KEY` and `FARO_ALLY_FCM_SENDER_ID`**, set when building for Android, are Firebase's client options for the app `org.faro_project.ally`. In the `google-services.json` the Firebase console gives you they are `project_info.project_id`, `client[].client_info.mobilesdk_app_id`, `client[].api_key[].current_key` and `project_info.project_number`. That file is never committed (`scripts/check-android.sh` refuses one). All four, or none: without them the Android app offers no push and never starts Firebase, and with only some the build stops. They are not secret (every copy of the app carries them), and they must be from the Firebase project whose service account the relay has. In CI they come from repository variables of the same names (`ally.yml`'s `android` job and `release.yml`'s `ally-android`); a fork without them builds an app with no push.
- **iPhone builds** need Xcode, `xcodegen`, CocoaPods and the Rust iOS targets from `rustup`. With Homebrew's Rust also installed, put `rustup`'s first: `PATH="$(brew --prefix rustup)/bin:$PATH"`. The Tauri CLI installs `libimobiledevice` with Homebrew by itself the first time.
- **Android builds** need the Android SDK with platform 36 and NDK r30 (`ANDROID_HOME`, and `NDK_HOME` pointing at the NDK), Java 17 or later, and the Rust Android targets. A release build (no `--debug`) is unsigned, and Android installs nothing unsigned: sign it with `apksigner` (release.yml's `ally-android` job uses a throwaway key). Push on Android (`plugins/push/android`) compiles in CI, where its Kotlin unit tests pass, and has never run on a phone or in an emulator. Its Kotlin tests are `./gradlew :faro-ally-push:testDebugUnitTest` in `src-tauri/gen/android`, after a build has written the Gradle settings. A push needs Google Play services, so an emulator needs a Google Play image. Every Android build, `dev` too, offers unlocking keys with a fingerprint or face (`plugins/keystore`); in an emulator, enrol a fingerprint in its settings and touch it with `adb -e emu finger touch 1`. In an emulator, `adb reverse tcp:<port> tcp:<port>` lets a `dev` build reach an instance on the computer's `http://127.0.0.1:<port>`.
- **To try it by hand:** `cargo run -p faro-server -- serve --dev` prints its emails, sign-in links included; add `http://127.0.0.1:8080` in a `dev` build and paste the link.

## What the window may do

The window's Content Security Policy (`src-tauri/tauri.conf.json`) lets the pages load only the app's own files and talk only to the app's commands: no request to any site, no `eval`, no frame of another site. The capability file (`src-tauri/capabilities/default.json`) allows the commands below and listening to events, and no command of any plugin. The window never navigates to another site (`is_app_page` in `src/lib.rs`): only to the app's own pages, which on Android are at `https://ally.faro-project.org` (`app.androidTauriProtocolHostname`; a test keeps the two the same).

Tauri's notification plugin adds a script to every page that asks whether notifications are permitted. The capability file refuses it, as it refuses every plugin command, so each page load logs one refused `notification.is_permission_granted`. That is expected.

## Commands

The pages call the core through Tauri commands and nothing else. They make no network request of their own: the window's Content Security Policy allows none.

Every command answers with JSON in `snake_case`. A command that fails rejects with `{ "code": string, "message": string }`.

### Types

```ts
interface AppInfo {
	version: string;
	platform: 'macos' | 'windows' | 'linux' | 'ios' | 'android';
	mobile: boolean;
	/** A development build: `http://localhost` instances are allowed. */
	dev: boolean;
}

interface AppAccount {
	/** Local to this app: `acct_` and 16 hex characters. */
	id: string;
	/** `https://faro.example.org`, with any path, without a trailing slash. */
	instance_url: string;
	/** The instance's own name, as it last said it. Operator text: show it as text. */
	instance_name: string;
	instance_id: string;
	/** A short fingerprint of the pinned identity key, for display. */
	identity_key_id: string;
	signed_in: boolean;
	/** Who signed in, as the instance last said. */
	user: { id: string; email: string; display_name: string } | null;
	/**
	 * `identity_changed`: the instance's id or key is no longer the pinned one, and
	 * the core refuses every request for this account. `instance_too_old`: no app sign-in.
	 */
	problem: null | 'identity_changed' | 'instance_too_old';
	/** Desktop notifications from the poll, for this account. */
	notifications: boolean;
	/** `unavailable`: not a phone, or the instance has no relay or names another one. */
	push: 'unavailable' | 'off' | 'on';
}

interface AccountList {
	accounts: AppAccount[];
	/** The account the window is showing, if any. */
	active: string | null;
}

interface InstanceProbe {
	instance_url: string;
	instance_name: string;
	instance_id: string;
	identity_key_id: string;
	server_version: string;
	/** The instance offers app sign-in (`ally_app` in `/.well-known/faro`). */
	supported: boolean;
	/** The instance uses this app's relay, so push can be turned on. */
	push_relay: boolean;
}

interface ApiResponse {
	status: number;
	retry_after_secs: number | null;
	/** The response body as text: JSON, or empty. */
	body: string;
}

interface ApiBytes {
	status: number;
	content_type: string | null;
	body_b64: string;
}

interface PendingSignIn {
	account: string;
	email: string;
	expires_at_ms: number;
}

interface AccountSummary {
	account: string;
	/** False if the last poll failed; the counts are then the previous ones. */
	ok: boolean;
	checked_at_ms: number;
	members: {
		member_id: string;
		display_name: string;
		is_self: boolean;
		/** Since the person last opened this account in the app. */
		urgent: number;
		normal: number;
		newest_ms: number | null;
	}[];
}

/** A link the app was opened with that the pages must handle. */
type PendingLink = {
	kind: 'invite';
	/** Null if the link's instance isn't in the app yet: the pages add it first. */
	account: string | null;
	/** Without a trailing slash. */
	instance_url: string;
	token: string;
	/** The member's key and link secret, if they sent the link themself (docs/PROTOCOL.md §5.3). */
	own: { s: string; m: string } | null;
};

/** Unlocking a key with the device's fingerprint or face check. */
interface BioStatus {
	/** `not_set_up`: a sensor with no fingerprint or face enrolled. */
	available: 'unavailable' | 'not_set_up' | 'ready';
	method: 'touch_id' | 'face_id' | 'optic_id' | null;
	/** A sealed copy of this key is kept on the device. */
	enabled: boolean;
}
```

### The list

| Command | Arguments | Answer | Notes |
|---|---|---|---|
| `app_info` | | `AppInfo` | |
| `accounts_list` | | `AccountList` | |
| `instance_probe` | `{ url }` | `InstanceProbe` | Fetches `/.well-known/faro`. Changes nothing. Errors: `invalid_url`, `not_https`, `unreachable`, `not_faro` |
| `account_add` | `{ url, instance_id }` | `AppAccount` | Fetches again and refuses (`instance_changed`) if the id isn't the one the person confirmed. Adding an instance already in the list answers with that account |
| `account_select` | `{ account }` | `null` | The pages then reload |
| `account_remove` | `{ account }` | `null` | Signs out on the instance if it can, then deletes the token and the account's store |
| `account_sign_out` | `{ account }` | `null` | Ends the session on the instance and deletes the token. The account stays in the list |
| `account_set_notifications` | `{ account, on }` | `AppAccount` | |
| `signin_start` | `{ account, email }` | `PendingSignIn` | Asks the instance to email a link. One pending sign-in per account. Also for an account that is signed in: that is "Confirm it's you" before deleting an account, and finishing it replaces the session (the old one is ended; the same person keeps their counts and push) |
| `signin_pending` | | `PendingSignIn[]` | |
| `signin_finish` | `{ link }` | `AppAccount` | A pasted link: `https://…/auth/verify#token=…` or `faro-ally://signin…`. Errors: `no_pending_sign_in`, `wrong_instance`, `invalid_or_expired_link`, `registration_closed` |
| `signin_cancel` | `{ account }` | `null` | |
| `api` | `{ account, method, path, body?, max_bytes? }` | `ApiResponse` | `body` is JSON text. The core adds the session token. Errors: `path_not_allowed`, `not_signed_in`, `identity_changed`, `network`, `too_large` |
| `api_bytes` | `{ account, path, max_bytes? }` | `ApiBytes` | `GET` only: the instance logo |
| `store_load` | `{ account }` | `Record<string, string>` | Everything the pages keep for this account |
| `store_set` | `{ account, key, value }` | `null` | `value: null` removes the key. Keys are at most 256 bytes and values 1 MiB |
| `summary` | | `AccountSummary[]` | The last poll's answer. No network |
| `summary_refresh` | | `AccountSummary[]` | Polls every account now |
| `summary_seen` | `{ account }` | `null` | The person looked: counts start again from now |
| `push_enable` | `{ account }` | `AppAccount` | Phones only. Asks the system for permission, the relay for a handle and the instance to keep it. Errors: `push_unavailable`, `permission_denied`, `relay_unreachable` |
| `push_disable` | `{ account }` | `AppAccount` | |
| `settings_get` | | `{ open_at_login: boolean \| null }` | `null` on a phone |
| `settings_set` | `{ open_at_login }` | same | |
| `open_external` | `{ url }` | `null` | `https:` and `mailto:`, in the system browser or mail app, and a `faro://enroll` link in exactly the form Computers makes, in Faro's client. Nothing else. Errors: `not_allowed`, `open_failed` (the system refused; on a computer it usually shows its own message instead when nothing opens the link) |
| `take_pending_link` | | `PendingLink \| null` | Returned once. An invitation to an instance the app doesn't have is returned once with `account: null`, and once more, with its account, after the instance is added (within 30 minutes) |
| `bio_status` | `{ account }` | `BioStatus` | `method` is `touch_id`, `face_id`, `optic_id`, `windows_hello` or `android_biometric`. Reads no secret and asks the person nothing. Like every `bio_*` command it runs off the window's thread: on Android the system answers on that thread |
| `bio_enable` | `{ account, secret }` | `BioStatus` | Keeps a copy of an unlocked key, sealed to the device's secure hardware (the Secure Enclave, the Windows Hello key, a Keystore key on Android), in the app's secret store. On Windows and Android it asks for the check. `secret` is the key's bytes in unpadded base64url, at most 256 bytes. Errors: `not_signed_in`, `invalid_key`, `bio_unavailable`, `bio_cancelled` (the person said no; nothing is kept), `bio_failed` |
| `bio_unlock` | `{ account }` | `{ secret }` | Asks for the fingerprint or face and answers with what `bio_enable` was given. Errors: `bio_not_enabled`, `bio_cancelled`, `bio_unavailable` (locked out for now), `bio_invalidated` (the copy can't be opened any more and was deleted), `bio_failed` |
| `bio_disable` | `{ account }` | `BioStatus` | Deletes the copy |
| `secrets_status` | | `{ place, keyring_offered }` | Where the secrets are kept: `keychain`, `credential_manager`, `keyring`, `file`. `keyring_offered`: on Linux, they are in a file and a keyring now runs |
| `secrets_move_to_keyring` | | `{ place, keyring_offered }` | Moves them from the file to the keyring, all or nothing. Errors: `keyring_locked`, `storage` |

### Events

| Event | Payload | When |
|---|---|---|
| `accounts-changed` | `AccountList` | An account was added, removed, signed in or out, or a setting of one changed |
| `summary-changed` | `AccountSummary[]` | A poll finished |
| `signin-finished` | `{ account }` | A sign-in link opened the app and the sign-in worked |
| `signin-failed` | `{ code, message }` | A sign-in link opened the app and it didn't |
| `link-received` | | An invitation link opened the app: call `take_pending_link` |
| `live-hint` | `{account, kind, member_id?}` | On a computer: something changed on the account's instance (`kind` is `feed` with the `member_id`, `inbox`, or `resync`); the page reloads it (PROTOCOL.md §9) |

### What `api` allows

`GET /.well-known/faro`, and under `/v1/`: `me`, `members`, `ally`, `blobs`, `invites`, `groups`, `group-invites`, `group-directory`, `group-messages`, `proposals`, `join-requests`, `reach-outs`, `privacy-notice`, `branding`. One more, by its whole path: `POST /v1/devices/{id}/endorse`, a member approving their own computer or phone.

Never: `/admin/api/`, `/v1/setup`, `/v1/auth/`, any other path under `/v1/devices` (those are a device's own), `/v1/updates`, `/v1/me/push-registration` (the core's own), and any path with `..`, an empty part, a backslash, or an encoded slash, dot or percent sign. `/.well-known/faro`, `/v1/branding` and `/v1/privacy-notice` can be read while signed out.

Other error codes a command can reject with: `no_such_account`, `instance_changed`, `instance_too_old`, `too_many_accounts`, `invalid_email`, `rate_limited`, `instance_refused`, `bad_response`, `invalid_key`, `store_full`, `storage`, `not_allowed`, `open_failed`, `settings`.
