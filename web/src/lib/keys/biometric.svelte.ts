// Whether each key can be unlocked with the device's fingerprint or face
// check, in Faro Ally (docs/ALLY-APP.md §9.3). Shared, so the unlock form
// and Settings agree without asking the app's core again. In a browser
// there is no such thing and nothing here ever says otherwise.

import { platform } from '#platform';
import { ApiError } from '../api-error.ts';
import { wipe, type Bytes } from '../crypto/bytes.ts';
import type { BioKind, BioStatus } from '../platform/types.ts';
import type { AllyKeyBlob, MemberKeysBlob } from '../types.ts';
import type { NewAllyKey } from './ally-new.ts';
import {
	allyKeyCopy,
	allyKeyFromCopy,
	bioName,
	memberKeysCopy,
	memberKeysFromCopy,
	StaleCopyError
} from './device-copy.ts';
import { keyring, type AllyKey, type MemberKeys } from './keyring.svelte.ts';
import { hasPassphraseCopy } from './unlock.ts';

/** How unlocking with the fingerprint or face ended, when not with the keys. */
export type BioOutcome =
	| 'unlocked'
	/** The person dismissed the question: nothing to say. */
	| 'cancelled'
	/** The copy is gone (fingerprints changed, or the keys were replaced). */
	| 'gone'
	/** The sensor can't be used right now. */
	| 'unavailable';

class BiometricUnlock {
	member = $state<BioStatus | null>(null);
	ally = $state<BioStatus | null>(null);

	status(kind: BioKind): BioStatus | null {
		return kind === 'member' ? this.member : this.ally;
	}

	private set(kind: BioKind, s: BioStatus | null) {
		if (kind === 'member') this.member = s;
		else this.ally = s;
	}

	/** The device can do it, whether or not it is turned on for this key. */
	ready(kind: BioKind): boolean {
		return this.status(kind)?.available === 'ready';
	}

	/** This key unlocks with it. */
	on(kind: BioKind): boolean {
		const s = this.status(kind);
		return s?.available === 'ready' && s.enabled;
	}

	/** "Touch ID", "Face ID". */
	name(kind: BioKind): string {
		return bioName(this.status(kind)?.method ?? null);
	}

	/** Ask the core. Never fails: without an answer, it isn't offered. */
	async refresh(kind: BioKind): Promise<void> {
		const b = platform.biometric;
		if (!b) return;
		try {
			this.set(kind, await b.status(kind));
		} catch {
			this.set(kind, null);
		}
	}

	/** Keep a copy of these unlocked keys on the device. */
	async enable(kind: 'member', keys: MemberKeys): Promise<void>;
	async enable(kind: 'ally', keys: AllyKey): Promise<void>;
	async enable(kind: BioKind, keys: MemberKeys | AllyKey): Promise<void> {
		const b = platform.biometric;
		if (!b) throw new ApiError(0, 'bio_unavailable', "This device can't do that.");
		const copy: Bytes =
			kind === 'member' ? memberKeysCopy(keys as MemberKeys) : allyKeyCopy(keys as AllyKey);
		try {
			this.set(kind, await b.enable(kind, copy));
		} finally {
			wipe(copy);
		}
	}

	/** Delete the copy. */
	async disable(kind: BioKind): Promise<void> {
		const b = platform.biometric;
		if (!b) return;
		this.set(kind, await b.disable(kind));
	}

	/**
	 * Ask for the fingerprint or face and unlock the keys `blob` names for
	 * `userId`. A copy that isn't of those keys is deleted and never used.
	 * Fails (with the core's `ApiError`) only for what none of the outcomes
	 * covers.
	 */
	async unlock(
		kind: BioKind,
		blob: MemberKeysBlob | AllyKeyBlob,
		userId: string
	): Promise<BioOutcome> {
		const b = platform.biometric;
		if (!b) return 'unavailable';
		let copy: Bytes;
		try {
			copy = await b.unlock(kind);
		} catch (e) {
			const code = e instanceof ApiError ? e.code : '';
			if (code === 'bio_cancelled') return 'cancelled';
			if (code === 'bio_unavailable') return 'unavailable';
			if (code === 'bio_invalidated' || code === 'bio_not_enabled') {
				// The core has already deleted it, or never had it.
				await this.refresh(kind);
				return 'gone';
			}
			throw e;
		}
		try {
			if (kind === 'member') {
				keyring.setMember(memberKeysFromCopy(blob as MemberKeysBlob, userId, copy));
			} else {
				keyring.setAlly(allyKeyFromCopy(blob as AllyKeyBlob, userId, copy));
			}
		} catch (e) {
			if (!(e instanceof StaleCopyError)) throw e;
			await this.disable(kind).catch(() => this.refresh(kind));
			return 'gone';
		}
		return 'unlocked';
	}
}

export const biometricUnlock = new BiometricUnlock();

/** How a newly stored ally key is opened from now on, for its recovery-code screen. */
export interface KeptAllyKey {
	/** The key has no passphrase: the recovery code is the only other way in. */
	noPassphrase: boolean;
	/** The fingerprint or face check that opens it on this device, if one does. */
	bio: string | null;
	/** Why the device couldn't keep its copy, when it was meant to. */
	problem: string;
}

/**
 * After the instance stored a key made with no passphrase
 * (NewAllyKeyLock.svelte): keep the device's copy of it, which is what
 * opens it day to day. Stored first and kept second, so the device never
 * holds a copy of a key the instance doesn't have. If the copy can't be
 * kept the key is still good: the recovery code opens it, and the copy can
 * be made in Settings while the key is unlocked. Never fails.
 */
export async function keepNewAllyKey(k: NewAllyKey): Promise<KeptAllyKey> {
	if (hasPassphraseCopy(k.wrapped)) return { noPassphrase: false, bio: null, problem: '' };
	const name = biometricUnlock.name('ally');
	try {
		await biometricUnlock.enable('ally', k.key);
		return { noPassphrase: true, bio: name, problem: '' };
	} catch (e) {
		const why = e instanceof Error ? e.message : '';
		return {
			noPassphrase: true,
			bio: null,
			problem: `${name} couldn't be turned on for this key${why ? ` (${why})` : ''}. Your key is safe and unlocked now. Before you lock it or quit, turn ${name} on in Settings, or add a passphrase there; otherwise only the recovery code below opens it.`
		};
	}
}
