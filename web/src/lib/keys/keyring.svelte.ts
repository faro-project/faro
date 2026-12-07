// Unlocked private keys, held in this tab's memory only.
//
// Nothing here is ever written to storage: reloading the page, signing out,
// "Lock" or 30 idle minutes forget the keys, and the passphrase is needed
// again. (The 30 minutes is the default: Settings offers longer, and Faro
// Ally no timer at all: idle-lock.ts.) (The one exception is the person's own choice, in Faro Ally on a
// device with a fingerprint or face check: a copy sealed to the device's
// secure hardware, which unlocks them instead of the passphrase. That is
// biometric.svelte.ts and docs/ALLY-APP.md §9.3; this module never stores
// anything, and locks the same either way.) The member keys (signing seed and encryption secret) sign
// endorsements and recipient manifests and open the member's own items; the
// ally key opens what members share. Locking also forgets everything
// decrypted with them.

import { place } from '#place';
import { wipe, type Bytes } from '../crypto/bytes.ts';
import { clearOpened } from '../feed/feed.ts';
import { idleLockMs, readIdleLock, saveIdleLock, type IdleLock } from './idle-lock.ts';

export interface MemberKeys {
	userId: string;
	signSeed: Bytes;
	signPk: Bytes;
	encSecret: Bytes;
	encPk: Bytes;
}

export interface AllyKey {
	userId: string;
	encSecret: Bytes;
	encPk: Bytes;
}

class Keyring {
	member = $state.raw<MemberKeys | null>(null);
	ally = $state.raw<AllyKey | null>(null);
	/** The member keys were unlocked with the recovery code (time for a new passphrase). */
	memberRecovered = $state(false);
	/** The ally key was unlocked with the recovery code. */
	allyRecovered = $state(false);

	/**
	 * How long unused keys stay unlocked (idle-lock.ts). Read where the pages
	 * keep things each time the timer starts, so this is only what Settings
	 * shows; `setIdleLock` changes it.
	 */
	idleLock = $state<IdleLock>(readIdleLock(place.isApp));

	private timer: ReturnType<typeof setTimeout> | null = null;

	get unlocked(): boolean {
		return this.member !== null || this.ally !== null;
	}

	setMember(k: MemberKeys, recovered = false) {
		this.forgetMember();
		this.member = k;
		this.memberRecovered = recovered;
		this.touch();
	}

	setAlly(k: AllyKey, recovered = false) {
		this.forgetAlly();
		this.ally = k;
		this.allyRecovered = recovered;
		this.touch();
	}

	/** Member keys for `userId`, if unlocked (and restart the idle timer). */
	memberFor(userId: string | undefined): MemberKeys | null {
		const k = this.member;
		if (!k || k.userId !== userId) return null;
		this.touch();
		return k;
	}

	allyFor(userId: string | undefined): AllyKey | null {
		const k = this.ally;
		if (!k || k.userId !== userId) return null;
		this.touch();
		return k;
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

	private forgetMember() {
		if (this.member) wipe(this.member.signSeed, this.member.encSecret);
		this.member = null;
		this.memberRecovered = false;
	}

	private forgetAlly() {
		if (this.ally) wipe(this.ally.encSecret);
		this.ally = null;
		this.allyRecovered = false;
	}

	lock() {
		clearOpened();
		this.forgetMember();
		this.forgetAlly();
		if (this.timer) clearTimeout(this.timer);
		this.timer = null;
	}
}

export const keyring = new Keyring();
