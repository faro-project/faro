// Who this browser is signed in as, shared by the header and the pages.
//
// The session itself is an HttpOnly cookie the page cannot read; this only
// mirrors `GET /v1/me`. Pages that sign in or out update it so the header
// follows without a reload, and tell the browser's other tabs (#250): the
// cookie is shared, so a sign-out there ends the session here too, and this
// tab locks its keys at once rather than at its next request.

import { platform } from '#platform';
import { api, ApiError } from './api.ts';
import { setTimeZone } from './format.ts';
import { endorsements } from './keys/endorsements.svelte.ts';
import { keyring } from './keys/keyring.svelte.ts';
import type { DeletionCancelled, Me, PendingDeletion, User } from './types.ts';

class Session {
	/** The signed-in user, or null. */
	user = $state<User | null>(null);
	/** False until the first `/v1/me` answer. */
	loaded = $state(false);
	/** Whether the account has made its keys (`has_keys` in `/v1/me`, PROTOCOL.md §4.3). */
	hasKeys = $state(false);
	/** The display name is still the default one (`name_is_default`). */
	nameIsDefault = $state(false);
	/** The pending deletion of this account, if any (from `/v1/me`). */
	deletion = $state<PendingDeletion | null>(null);
	/** When this session signed in (from `/v1/me`; 0 until known). */
	startedAt = $state(0);
	/**
	 * The zone times are shown in (`time_zone` in `/v1/me`); '' until known.
	 * The layout redraws the page when it changes.
	 */
	timeZone = $state('');
	/** The zone the person picked, or null to follow the instance's. */
	ownTimeZone = $state<string | null>(null);
	/** The instance's zone. */
	instanceTimeZone = $state('UTC');
	/**
	 * The instance offers words and pictures for the member's own block
	 * screen (`block_screen_words` in `/v1/me`, docs/BLOCKING.md §9.1).
	 */
	blockScreenWords = $state(false);
	/**
	 * The instance offers a daily passage of Scripture on Home
	 * (`daily_passage` in `/v1/me`). Whether this person has it on is kept on
	 * the device (lib/daily/prefs.ts).
	 */
	dailyPassage = $state(false);

	private pending: Promise<User | null> | null = null;
	/** Bumped by sign-in and sign-out, so an older answer can't undo them. */
	private generation = 0;

	/** Ask the server who is signed in. Concurrent calls share one request. */
	refresh(): Promise<User | null> {
		this.pending ??= (async () => {
			const gen = this.generation;
			try {
				const me = await api.get<Me>('/v1/me');
				if (gen === this.generation) {
					if (me.user.id !== this.user?.id) forgetKeys();
					this.user = me.user;
					this.hasKeys = me.has_keys;
					this.nameIsDefault = me.name_is_default;
					this.deletion = me.deletion;
					this.startedAt = me.session_started_at_ms;
					this.blockScreenWords = me.block_screen_words === true;
					this.dailyPassage = me.daily_passage === true;
					this.zones(me);
				}
			} catch (e) {
				if (!(e instanceof ApiError && e.status === 401)) throw e;
				if (gen === this.generation) {
					this.user = null;
					this.deletion = null;
					forgetKeys();
				}
			} finally {
				this.loaded = true;
				this.pending = null;
			}
			return this.user;
		})();
		return this.pending;
	}

	/** Take the time zones from a `/v1/me` answer. */
	zones(me: Pick<Me, 'time_zone' | 'own_time_zone' | 'instance_time_zone'>) {
		// Older servers don't send them: keep the browser's zone.
		if (!me.time_zone) return;
		setTimeZone(me.time_zone);
		this.ownTimeZone = me.own_time_zone ?? null;
		this.instanceTimeZone = me.instance_time_zone ?? 'UTC';
		this.timeZone = me.time_zone;
	}

	/** After a sign-in or account creation answered with the user. */
	signedIn(user: User) {
		if (user.id !== this.user?.id) forgetKeys();
		channel?.postMessage({ type: 'signed-in', user_id: user.id });
		this.generation++;
		this.pending = null;
		this.user = user;
		this.loaded = true;
		// The sign-in answer doesn't say whether the account has keys.
		void this.refresh().catch(() => {});
	}

	/**
	 * End the session on the server; the cookie is cleared either way. (In
	 * Faro Ally the app's core ends it and forgets the token.)
	 */
	async signOut() {
		forgetKeys();
		await platform.signOut();
		channel?.postMessage({ type: 'signed-out' });
		this.forget();
	}

	/** Another tab signed out, or in as someone else: start over. */
	endedElsewhere() {
		forgetKeys();
		this.forget();
		this.pending = null;
		void this.refresh().catch(() => {});
	}

	private forget() {
		this.generation++;
		this.user = null;
		this.hasKeys = false;
		this.nameIsDefault = false;
		this.deletion = null;
		this.blockScreenWords = false;
		this.dailyPassage = false;
		setTimeZone(undefined);
		this.timeZone = '';
		this.ownTimeZone = null;
	}

	/** Cancel this account's pending deletion; the same people are told. */
	async cancelDeletion() {
		await api.post<DeletionCancelled>('/v1/me/deletion/cancel', {});
		this.deletion = null;
		await this.refresh();
	}
}

export const session = new Session();

/** Lock the keys and forget what was loaded for the account (its endorsements). */
function forgetKeys() {
	keyring.lock();
	endorsements.clear();
}

/** The browser's other tabs of this app (none while prerendering). */
const channel: BroadcastChannel | null =
	typeof window !== 'undefined' && 'BroadcastChannel' in window
		? new BroadcastChannel('faro.session')
		: null;

channel?.addEventListener('message', (e: MessageEvent) => {
	const m = e.data as { type?: unknown; user_id?: unknown } | null;
	if (m?.type === 'signed-out' || (m?.type === 'signed-in' && m.user_id !== session.user?.id)) {
		session.endedElsewhere();
	}
});
