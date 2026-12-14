// Whether the account's keys can be unlocked with the device's fingerprint
// or face check, in Faro Ally (docs/ALLY-APP.md §9.3). Shared, so the unlock
// form and Settings agree without asking the app's core again. An account
// has one key set (PROTOCOL.md §4.3), so there is one copy and one status.
// In a browser there is no such thing and nothing here ever says otherwise.

import { platform } from '#platform';
import { ApiError } from '../api-error.ts';
import { wipe, type Bytes } from '../crypto/bytes.ts';
import { hasPassphrase } from '../crypto/wrapped.ts';
import type { BioStatus } from '../platform/types.ts';
import type { MyKeys } from '../types.ts';
import {
	bioAsksToTurnOn,
	bioName,
	bioPlace,
	bioTitle,
	deviceCopy,
	keysFromCopy,
	StaleCopyError
} from './device-copy.ts';
import { keyring, type AccountKeys } from './keyring.svelte.ts';
import type { MadeKeys } from './wrapping.ts';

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
	status = $state<BioStatus | null>(null);

	/** The device can do it, whether or not it is turned on. */
	get ready(): boolean {
		return this.status?.available === 'ready';
	}

	/** The keys unlock with it on this device. */
	get on(): boolean {
		return this.status?.available === 'ready' && this.status.enabled;
	}

	/** "Touch ID", "Face ID", "Windows Hello", "your fingerprint or face". */
	get name(): string {
		return bioName(this.status?.method ?? null);
	}

	/** `name`, to start a sentence or a heading. */
	get title(): string {
		return bioTitle(this.status?.method ?? null);
	}

	/** Where the copy is kept: "this device's keychain". */
	get place(): string {
		return bioPlace(this.status?.method ?? null);
	}

	/** Turning it on shows the system's question (Windows, Android). */
	get asksToTurnOn(): boolean {
		return bioAsksToTurnOn(this.status?.method ?? null);
	}

	/** Ask the core. Never fails: without an answer, it isn't offered. */
	async refresh(): Promise<void> {
		const b = platform.biometric;
		if (!b) return;
		try {
			this.status = await b.status();
		} catch {
			this.status = null;
		}
	}

	/** Keep a copy of these unlocked keys on the device. */
	async enable(keys: AccountKeys): Promise<void> {
		const b = platform.biometric;
		if (!b) throw new ApiError(0, 'bio_unavailable', "This device can't do that.");
		const copy: Bytes = deviceCopy(keys);
		try {
			this.status = await b.enable(copy);
		} finally {
			wipe(copy);
		}
	}

	/** Delete the copy. */
	async disable(): Promise<void> {
		const b = platform.biometric;
		if (!b) return;
		this.status = await b.disable();
	}

	/**
	 * Ask for the fingerprint or face and unlock the keys `stored` names for
	 * `userId` (into the keyring, as opened just now). A copy that isn't of
	 * those keys is deleted and never used. Fails (with the core's
	 * `ApiError`, or an `AccountKeyError` when the stored keys don't check
	 * out) only for what none of the outcomes covers.
	 */
	async unlock(stored: MyKeys, instanceId: string, userId: string): Promise<BioOutcome> {
		const b = platform.biometric;
		if (!b) return 'unavailable';
		let copy: Bytes;
		try {
			copy = await b.unlock();
		} catch (e) {
			const code = e instanceof ApiError ? e.code : '';
			if (code === 'bio_cancelled') return 'cancelled';
			if (code === 'bio_unavailable') return 'unavailable';
			if (code === 'bio_invalidated' || code === 'bio_not_enabled') {
				// The core has already deleted it, or never had it.
				await this.refresh();
				return 'gone';
			}
			throw e;
		}
		try {
			keyring.set(keysFromCopy(stored, instanceId, userId, copy));
		} catch (e) {
			if (!(e instanceof StaleCopyError)) throw e;
			await this.disable().catch(() => this.refresh());
			return 'gone';
		}
		return 'unlocked';
	}
}

export const biometricUnlock = new BiometricUnlock();

/** How newly made keys are opened from now on, for their recovery-code screen. */
export interface KeptKeys {
	/** The keys have no passphrase: the recovery code is the only other way in. */
	noPassphrase: boolean;
	/** The fingerprint or face check that opens them on this device, if one does. */
	bio: string | null;
	/** Why the device couldn't keep its copy, when it was meant to. */
	problem: string;
}

/**
 * After the instance stored keys made with no passphrase (in Faro Ally):
 * keep the device's copy of them, which is what opens them day to day.
 * Stored first and kept second, so the device never holds a copy of keys
 * the instance doesn't have. If the copy can't be kept the keys are still
 * good: the recovery code opens them, and the copy can be made in Settings
 * while they are unlocked. Never fails.
 */
export async function keepNewKeys(made: MadeKeys): Promise<KeptKeys> {
	const w = made.upload.wrapped_keys as { passphrase?: unknown };
	if (hasPassphrase(w as Parameters<typeof hasPassphrase>[0])) {
		return { noPassphrase: false, bio: null, problem: '' };
	}
	const name = biometricUnlock.name;
	try {
		await biometricUnlock.enable(made.keys);
		return { noPassphrase: true, bio: biometricUnlock.title, problem: '' };
	} catch (e) {
		const why = e instanceof Error ? e.message : '';
		return {
			noPassphrase: true,
			bio: null,
			problem: `${biometricUnlock.title} couldn't be turned on for your keys${why ? ` (${why})` : ''}. Your keys are safe and unlocked now. Before you lock them or quit, turn ${name} on in Settings, or add a passphrase there; otherwise only the recovery code below opens them.`
		};
	}
}
