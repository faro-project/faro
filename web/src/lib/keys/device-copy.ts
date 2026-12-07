// The copy of an unlocked key that Faro Ally can keep on the device, to
// unlock with a fingerprint or face instead of the passphrase
// (docs/ALLY-APP.md §9.3). The app's core seals it to the device's secure
// hardware and keeps it in the system's keychain; this is only what the
// copy holds and how it becomes the unlocked keys again.
//
// A copy is the key's secret bytes and nothing else. What it opens to is
// checked against the instance's stored public keys exactly as a passphrase
// unlock is (unlock.ts), so a copy of keys that have since been replaced,
// or anything else the device hands back, never becomes the unlocked keys.
// No platform or API calls here, so `npm test` can check that.

import { wipe, type Bytes } from '../crypto/bytes.ts';
import type { BioMethod } from '../platform/types.ts';
import type { AllyKeyBlob, MemberKeysBlob } from '../types.ts';
import type { AllyKey, MemberKeys } from './keyring.svelte.ts';
import { checkedAllyKey, checkedMemberKeys } from './unlock.ts';

/** The copy isn't of the keys the instance has for this person now. */
export class StaleCopyError extends Error {
	constructor() {
		super('The copy on this device is not of your current keys.');
		this.name = 'StaleCopyError';
	}
}

/** What is kept of the member keys: the signing seed, then the encryption secret. */
export function memberKeysCopy(k: MemberKeys): Bytes {
	const out = new Uint8Array(64);
	out.set(k.signSeed, 0);
	out.set(k.encSecret, 32);
	return out;
}

/** What is kept of the ally key: its secret. */
export function allyKeyCopy(k: AllyKey): Bytes {
	return k.encSecret.slice();
}

/**
 * The member keys a copy holds. `copy` is wiped either way. Fails with
 * `StaleCopyError` unless they are the keys `blob` names for `userId`.
 */
export function memberKeysFromCopy(blob: MemberKeysBlob, userId: string, copy: Bytes): MemberKeys {
	try {
		const keys =
			copy.length === 64
				? checkedMemberKeys(blob, userId, copy.slice(0, 32), copy.slice(32))
				: null;
		if (!keys) throw new StaleCopyError();
		return keys;
	} finally {
		wipe(copy);
	}
}

/** The ally key a copy holds; as `memberKeysFromCopy`. */
export function allyKeyFromCopy(blob: AllyKeyBlob, userId: string, copy: Bytes): AllyKey {
	try {
		const key = copy.length === 32 ? checkedAllyKey(blob, userId, copy.slice()) : null;
		if (!key) throw new StaleCopyError();
		return key;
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
		default:
			return 'your fingerprint or face';
	}
}
