// What differs between the web app in a browser and the same pages in the
// Faro Ally app (docs/ALLY-APP.md §6.3). Pages import `#platform`, which is
// `web.ts` in the browser build and `app.ts` in the app build (the alias is
// in vite.config.ts); both implement `Platform`.
//
// The app's types mirror the command contract in apps/ally/README.md, which
// the Rust core implements. Change both together.

import type { LiveHint } from '../live-hint.ts';

/** What a transport hands back: the answer, not yet read as the API's. */
export interface TransportResponse {
	status: number;
	/** The browser's status text, which the app's core doesn't pass on. */
	statusText?: string;
	/** `Retry-After` as a number, unchecked; null without one. */
	retryAfterSecs: number | null;
	/** The body as text: JSON, or empty. */
	text: string;
}

export interface RequestOptions {
	/** Refuse an answer larger than this (`too_large`), before it is parsed. */
	maxBytes?: number;
	/** A raw body with its own content type instead of JSON (an upload). */
	raw?: { data: Blob; contentType: string };
}

/**
 * One request to the instance's API. `body` is JSON text. Fails with an
 * `ApiError` only when there is no answer (`network`, `too_large`, or in the
 * app a refusal by the core); an HTTP error is an answer.
 */
export type Transport = (
	method: string,
	path: string,
	body?: string,
	opts?: RequestOptions
) => Promise<TransportResponse>;

/** What `redirect` reads of a page's URL (SvelteKit's `page.url` is read-only). */
export interface PageUrl {
	pathname: string;
	searchParams: { get(name: string): string | null };
}

/** Where a sign-in started from a page goes back to (return-to.ts). */
export type ReturnTo = 'delete-account' | 'admin-people' | 'replace-key';

/** The device's fingerprint or face check. */
export type BioMethod = 'touch_id' | 'face_id' | 'optic_id' | 'windows_hello' | 'android_biometric';

export interface BioStatus {
	/**
	 * `unavailable`: no sensor or secure hardware, or a build that can't use
	 * them. `not_set_up`: a sensor with no fingerprint or face enrolled.
	 */
	available: 'unavailable' | 'not_set_up' | 'ready';
	method: BioMethod | null;
	/** A sealed copy of the account's keys is kept on the device. */
	enabled: boolean;
}

/**
 * Unlocking keys with the device's fingerprint or face check, in Faro Ally
 * (docs/ALLY-APP.md §9.3). The app's core seals a copy of the unlocked keys
 * to the device's secure hardware (the Secure Enclave, Windows Hello's key,
 * or a key in Android's Keystore) and keeps it in the app's secret store;
 * the copy opens only on this device, after that check. An account has one
 * key set (PROTOCOL.md §4.3), so there is one copy for each account: the
 * 32-byte seed (device-copy.ts). Each fails with an `ApiError` whose `code`
 * is the core's (`bio_cancelled`, `bio_invalidated`, `bio_unavailable`,
 * `bio_not_enabled`, `bio_failed`).
 */
export interface Biometric {
	/** Asks the person nothing. */
	status(): Promise<BioStatus>;
	/**
	 * Keep a copy of the keys (`copy`: device-copy.ts). Asks nothing on Apple
	 * devices; on Windows and Android the system asks for the check, and a
	 * "no" fails with `bio_cancelled`.
	 */
	enable(copy: Uint8Array): Promise<BioStatus>;
	/** Ask for the fingerprint or face; answers with the copy. */
	unlock(): Promise<Uint8Array<ArrayBuffer>>;
	/** Delete the copy. */
	disable(): Promise<BioStatus>;
}

/**
 * Where the app keeps its secrets (docs/ALLY-APP.md §9.6): the system's
 * keychain, Credential Manager or keyring, or a file only the user can read.
 */
export type SecretPlace =
	'keychain' | 'credential_manager' | 'keyring' | 'file' | 'keystore' | 'memory';

export interface SecretsStatus {
	place: SecretPlace;
	/** On Linux: the secrets are in a file and a keyring is running now. */
	keyring_offered: boolean;
}

/** The app's secret store, on the platforms where there is a choice. */
export interface Secrets {
	status(): Promise<SecretsStatus>;
	/**
	 * Move the secrets from the file to the keyring. Fails with
	 * `keyring_locked` if the keyring was not unlocked.
	 */
	moveToKeyring(): Promise<SecretsStatus>;
}

/**
 * Push notifications for the account the window shows, in Faro Ally on a
 * phone (docs/ALLY-APP.md §11). They go through the project's relay, so
 * they are off until the person turns them on.
 */
export interface Push {
	readonly on: boolean;
	/**
	 * Turn them on. The phone asks to allow notifications if it hasn't yet.
	 * Fails with an `ApiError` whose code `PUSH_ERRORS` (push.ts) words.
	 */
	enable(): Promise<void>;
	/** Turn them off for this phone. */
	disable(): Promise<void>;
}

/** Pages that only the instance's own website has, never the app. */
export type WebOnlyPath = '/admin' | '/setup';

export interface Platform {
	readonly isApp: boolean;
	/**
	 * Resolves when pages may render and make requests. In the app: once the
	 * account the window shows is known and its store is loaded.
	 */
	ready(): Promise<void>;
	request: Transport;
	/** What pages remember between visits, or null where nothing can be kept. */
	store(): Storage | null;
	/** End this session on the instance. */
	signOut(): Promise<void>;
	/**
	 * Open a link outside the pages: `https:`, `mailto:`, and the
	 * `faro://enroll` link Computers makes (the app's core checks its form).
	 */
	openExternal(url: string): Promise<void>;
	/**
	 * Start a fresh sign-in for the person who is signed in: the server wants
	 * one before it deletes an account (reauth.ts). A browser is emailed a
	 * sign-in link that comes back to `to`. The app starts its own sign-in
	 * for the open account and shows its page, which comes back to `to`.
	 */
	confirmSignIn(email: string, to: ReturnTo): Promise<void>;
	/** Open a page only the instance's website has. */
	openOnWeb(path: WebOnlyPath): Promise<void>;
	/** A URL an `<img>` can show for an image under the API (the instance's logo). */
	imageUrl(path: string): Promise<string>;
	/** The instance's origin, for links that must name it (enrollment). */
	instanceOrigin(): string;
	/** Where to send the person instead of the page at `url`, or null to show it. */
	redirect(url: PageUrl): string | null;
	/** The account the window shows, for the header's switcher; null in a browser. */
	readonly account: { name: string; href: string } | null;
	/**
	 * Unlocking keys with a fingerprint or face. Null in a browser, which
	 * keeps keys in memory only and has nowhere safe to keep a copy.
	 */
	readonly biometric: Biometric | null;
	/** Where the app keeps its secrets. Null in a browser. */
	readonly secrets: Secrets | null;
	/**
	 * Push notifications for the open account. Null where they can't be
	 * turned on: a browser, a computer, an account that isn't signed in, or
	 * an instance that has no relay or names another one.
	 */
	readonly push: Push | null;
	/**
	 * Start handing live hints to `emit` (live.ts); returns what stops it. A
	 * browser opens `/v1/live` itself; the app's core keeps the connection
	 * and sends the window `live-hint` events.
	 */
	live(emit: (h: LiveHint) => void): () => void;
}

// ---- The app's commands (apps/ally/README.md) ----------------------------

export interface AppInfo {
	version: string;
	platform: 'macos' | 'windows' | 'linux' | 'ios' | 'android';
	mobile: boolean;
	/** A development build: `http://localhost` instances are allowed. */
	dev: boolean;
}

export type AccountProblem = 'identity_changed' | 'instance_too_old';

export interface AppAccount {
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
	problem: null | AccountProblem;
	/** Desktop notifications from the poll, for this account. */
	notifications: boolean;
	/** `unavailable`: not a phone, or the instance has no relay or names another one. */
	push: 'unavailable' | 'off' | 'on';
}

export interface AccountList {
	accounts: AppAccount[];
	/** The account the window is showing, if any. */
	active: string | null;
}

export interface InstanceProbe {
	instance_url: string;
	instance_name: string;
	instance_id: string;
	identity_key_id: string;
	server_version: string;
	/**
	 * `protocol` in `/.well-known/faro`, if the core passes it on. The pages
	 * refuse an instance whose number isn't `PROTOCOL_VERSION` (protocol.ts).
	 */
	protocol?: number;
	/** The instance offers app sign-in (`ally_app` in `/.well-known/faro`). */
	supported: boolean;
	/** The instance uses this app's relay, so push can be turned on. */
	push_relay: boolean;
}

export interface ApiResponse {
	status: number;
	retry_after_secs: number | null;
	/** The response body as text: JSON, or empty. */
	body: string;
}

export interface ApiBytes {
	status: number;
	content_type: string | null;
	body_b64: string;
}

export interface PendingSignIn {
	account: string;
	email: string;
	expires_at_ms: number;
}

export interface AccountSummary {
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
export type PendingLink =
	| {
			kind: 'invite';
			/** Null if the link's instance isn't in the app yet: add it first. */
			account: string | null;
			/** Without a trailing slash. */
			instance_url: string;
			token: string;
			/** The member's key and link secret, if they sent the link themself (PROTOCOL.md §5.3). */
			own: { s: string; m: string } | null;
	  }
	| {
			/** A click on a notification: open a member's feed. */
			kind: 'open';
			account: string;
			/** Without a trailing slash. */
			instance_url: string;
			/** The instance's own name for itself: text. */
			instance_name: string;
			member_id: string;
			/** The name the instance gives the member: text. */
			member_name: string;
			/**
			 * Ask the person first. False only for this run's own notification, for the
			 * account that is open.
			 */
			confirm: boolean;
	  };

/** How a command fails. */
export interface CommandError {
	code: string;
	message: string;
}

/** The events the shell sends the window, with their payloads. */
export interface AppEvents {
	'accounts-changed': AccountList;
	'summary-changed': AccountSummary[];
	'signin-finished': { account: string };
	'signin-failed': CommandError;
	'link-received': null;
	/** Something changed on an account's instance (`Event::Live` in the core). */
	'live-hint': { account: string; kind: 'feed' | 'inbox' | 'resync'; member_id?: string };
}
