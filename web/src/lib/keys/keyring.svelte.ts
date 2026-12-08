// The unlocked account keys, held in this tab's memory only.
//
// An account has one key set (docs/PROTOCOL.md §15.2): a seed, and the
// signing and encryption keys derived from it. They sign the account's
// recipient lists, endorsements, block lists, roster entries and messages,
// and open everything sealed to the account, whatever the person does on
// the instance.
//
// Nothing here is ever written to storage: reloading the page, signing out,
// "Lock" or 30 idle minutes forget the keys, and they must be opened again.
// (The 30 minutes is the default: Settings offers longer, and Faro Ally no
// timer at all: idle-lock.ts.) The one exception is the person's own
// choice, in Faro Ally on a device with a fingerprint or face check: a copy
// sealed to the device's secure hardware (biometric.svelte.ts and
// docs/ALLY-APP.md §9.3); this module never stores anything, and locks the
// same either way. Locking also forgets everything decrypted with the keys.
//
// Every way of opening the keys ends in `set`, with an `Unlocked` from
// unlock.ts: the keys were checked against the stored public keys, and the
// time they were opened is kept, because sending them to another device
// (keys/transfer.ts) needs them opened afresh.

import { place } from '#place';
import { wipeAccountKeys, type AccountKeys } from '../crypto/account.ts';
import { clearOpened } from '../feed/feed.ts';
import { idleLockMs, readIdleLock, saveIdleLock, type IdleLock } from './idle-lock.ts';
import type { Unlocked, UnlockWay } from './unlock.ts';

export type { AccountKeys, Unlocked, UnlockWay };

class Keyring {
	/** The unlocked keys, or null. */
	keys = $state.raw<AccountKeys | null>(null);
	/** How they were opened, and when (`Date.now()`). */
	how = $state<UnlockWay | null>(null);
	at = $state(0);

	/**
	 * How long unused keys stay unlocked (idle-lock.ts). Read where the pages
	 * keep things each time the timer starts, so this is only what Settings
	 * shows; `setIdleLock` changes it.
	 */
	idleLock = $state<IdleLock>(readIdleLock(place.isApp));

	private timer: ReturnType<typeof setTimeout> | null = null;

	get unlocked(): boolean {
		return this.keys !== null;
	}

	/** The keys were opened with the recovery code: time to offer a passphrase or a passkey. */
	get recovered(): boolean {
		return this.keys !== null && this.how === 'recovery';
	}

	/** Hold keys that were just opened (and forget any held before). */
	set(u: Unlocked) {
		if (u.keys !== this.keys) this.forget();
		this.keys = u.keys;
		this.how = u.how;
		this.at = u.at;
		this.touch();
	}

	/** The keys for `userId`, if unlocked (and restart the idle timer). */
	for(userId: string | undefined): AccountKeys | null {
		const k = this.keys;
		if (!k || k.userId !== userId) return null;
		this.touch();
		return k;
	}

	/** The keys with how and when they were opened, for `userId`, if unlocked. */
	unlockedFor(userId: string | undefined): Unlocked | null {
		const keys = this.for(userId);
		return keys && this.how ? { keys, how: this.how, at: this.at } : null;
	}

	/** Restart the idle timer. */
	touch() {
		if (this.timer) clearTimeout(this.timer);
		this.timer = null;
		// In the app the choice is the open account's, known once its store
		// is loaded: read it now, not when this module loaded.
		const idle = readIdleLock(place.isApp);
		if (idle !== this.idleLock) this.idleLock = idle;
		if (!this.unlocked) return;
		const ms = idleLockMs(idle);
		if (ms !== null) this.timer = setTimeout(() => this.lock(), ms);
	}

	/** Choose how long unused keys stay unlocked, from now on. */
	setIdleLock(v: IdleLock) {
		saveIdleLock(v);
		this.touch();
	}

	private forget() {
		wipeAccountKeys(this.keys);
		this.keys = null;
		this.how = null;
		this.at = 0;
	}

	lock() {
		clearOpened();
		this.forget();
		if (this.timer) clearTimeout(this.timer);
		this.timer = null;
	}
}

export const keyring = new Keyring();
