// The copy of the unlocked keys that Faro Ally can keep on the device, to
// unlock with a fingerprint or face instead of a passphrase
// (docs/ALLY-APP.md §9.3). The app's core seals it to the device's secure
// hardware and keeps it in the system's keychain; this is only what the
// copy holds and how it becomes the unlocked keys again.
//
// A copy is the account's 32-byte seed and nothing else (PROTOCOL.md
// §4.3). What it opens to is checked against the instance's stored public
// keys exactly as any unlock is (unlock.ts), so a copy of keys that have
// since been replaced, or anything else the device hands back, never
// becomes the unlocked keys. No platform or API calls here, so `npm test`
// can check that.

import { AccountKeyError, SEED_LEN, type AccountKeys } from '../crypto/account.ts';
import { wipe, type Bytes } from '../crypto/bytes.ts';
import type { BioMethod } from '../platform/types.ts';
import type { MyKeys } from '../types.ts';
import { fromSeed, type Unlocked } from './unlock.ts';

/** The copy isn't of the keys the instance has for this person now. */
export class StaleCopyError extends Error {
	constructor() {
		super('The copy on this device is not of your current keys.');
		this.name = 'StaleCopyError';
	}
}

/** What is kept of the keys: a copy of the seed, for the caller to wipe. */
export function deviceCopy(k: AccountKeys): Bytes {
	return k.seed.slice();
}

/**
 * The keys a copy holds. `copy` is wiped either way. Fails with
 * `StaleCopyError` unless they are the keys `stored` names for `userId`.
 */
export function keysFromCopy(
	stored: MyKeys,
	instanceId: string,
	userId: string,
	copy: Bytes,
	now = Date.now()
): Unlocked {
	try {
		if (copy.length !== SEED_LEN) throw new StaleCopyError();
		return fromSeed(stored, instanceId, userId, copy.slice(), 'device', now);
	} catch (e) {
		if (e instanceof AccountKeyError && e.reason === 'bad_keys') throw e;
		if (e instanceof StaleCopyError || e instanceof AccountKeyError) throw new StaleCopyError();
		throw e;
	} finally {
		wipe(copy);
	}
}

/** The system's name for its fingerprint or face check. */
export function bioName(method: BioMethod | null): string {
	switch (method) {
		case 'touch_id':
			return 'Touch ID';
		case 'face_id':
			return 'Face ID';
		case 'optic_id':
			return 'Optic ID';
		case 'windows_hello':
			return 'Windows Hello';
		case 'android_biometric':
			return 'your fingerprint or face';
		default:
			return 'your fingerprint or face';
	}
}
