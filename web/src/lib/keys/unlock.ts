// Opening the account keys (docs/PROTOCOL.md §15.3): with the recovery
// code, the passphrase, a passkey copy (§15.9), the copy a device keeps
// (device-copy.ts) or a seed another device sent (§15.8). Each way ends the
// same: the seed's keys are derived and checked against the keys the
// instance stores (`openAccountKeys`): the stored binding must verify, and
// both public keys must be the derived ones. So a changed copy, or a seed
// from anywhere else, never becomes the unlocked keys.
//
// No API calls here (keys/my-keys.ts fetches what the instance stores), so
// `npm test` can check what is refused.

import {
	AccountKeyError,
	openAccountKeys,
	type AccountKeys,
	type AccountPublicKeys
} from '../crypto/account.ts';
import { wipe, type Bytes } from '../crypto/bytes.ts';
import { UnwrapError, type Progress } from '../crypto/passphrase.ts';
import {
	openPasskeyCopy,
	openPassphraseCopy,
	openRecoveryCopy,
	readWrappedKeys,
	type WrappedKeys
} from '../crypto/wrapped.ts';
import type { MyKeys } from '../types.ts';

/**
 * How keys were opened. `device`: the copy Faro Ally keeps (fingerprint or
 * face). `transfer`: sent by another device (§15.8). `new`: just made.
 */
export type UnlockWay = 'recovery' | 'passphrase' | 'passkey' | 'device' | 'transfer' | 'new';

/** Keys that were opened and checked, with how and when (`Date.now()`). */
export interface Unlocked {
	keys: AccountKeys;
	how: UnlockWay;
	at: number;
}

/** The public half of what the instance stores: what every opened seed is checked against. */
export function storedPublic(stored: MyKeys): AccountPublicKeys {
	return {
		sign_pubkey: stored.sign_pubkey,
		enc_pubkey: stored.enc_pubkey,
		enc_binding: stored.enc_binding
	};
}

/**
 * The stored wrapped copies, read and checked (version 2, a recovery copy,
 * at most eight well-formed passkey copies). Throws `UnwrapError`.
 */
export function storedWrapped(stored: MyKeys): WrappedKeys {
	return readWrappedKeys(stored.wrapped_keys);
}

/** Check an opened seed against the stored keys; the seed is wiped either way. */
export function fromSeed(
	stored: MyKeys,
	instanceId: string,
	userId: string,
	seed: Bytes,
	how: UnlockWay,
	now = Date.now()
): Unlocked {
	try {
		return { keys: openAccountKeys(seed, instanceId, userId, storedPublic(stored)), how, at: now };
	} finally {
		wipe(seed);
	}
}

/** Open the keys with a recovery code, as typed (normalized as in §4.3). */
export async function unlockWithRecoveryCode(
	stored: MyKeys,
	instanceId: string,
	userId: string,
	typed: string,
	onProgress?: Progress
): Promise<Unlocked> {
	const seed = await openRecoveryCopy(storedWrapped(stored), typed, onProgress);
	return fromSeed(stored, instanceId, userId, seed, 'recovery');
}

/** Open the keys with the passphrase (its NFC form). */
export async function unlockWithPassphrase(
	stored: MyKeys,
	instanceId: string,
	userId: string,
	passphrase: string,
	onProgress?: Progress
): Promise<Unlocked> {
	const seed = await openPassphraseCopy(storedWrapped(stored), passphrase, onProgress);
	return fromSeed(stored, instanceId, userId, seed, 'passphrase');
}

/**
 * Open the keys with a passkey: `credentialId` (base64url) is the credential
 * that answered, and `prfOutput` its 32-byte `prf.results.first`
 * (keys/webauthn.ts). `prfOutput` is the caller's to wipe.
 */
export function unlockWithPasskey(
	stored: MyKeys,
	instanceId: string,
	userId: string,
	credentialId: string,
	prfOutput: Uint8Array
): Unlocked {
	const copy = (storedWrapped(stored).passkeys ?? []).find((c) => c.credential_id === credentialId);
	if (!copy) {
		throw new UnwrapError('unsupported', 'That passkey has no copy of your keys.');
	}
	const seed = openPasskeyCopy(copy, prfOutput, instanceId, userId);
	return fromSeed(stored, instanceId, userId, seed, 'passkey');
}

/** A sentence for why opening the keys failed. */
export function unlockErrorMessage(e: unknown, way: UnlockWay = 'passphrase'): string {
	if (e instanceof AccountKeyError) {
		return e.reason === 'bad_keys'
			? "The keys stored on the server don't check out, so they weren't used. Tell the person who runs this instance."
			: way === 'transfer' || way === 'device'
				? 'These are not the keys your account has now, so they were not used.'
				: "What opened isn't your account's keys, so it was not used. Tell the person who runs this instance.";
	}
	if (e instanceof UnwrapError) {
		if (e.reason === 'wrong_passphrase') {
			switch (way) {
				case 'recovery':
					return "That recovery code doesn't open your keys. Check it and try again.";
				case 'passkey':
					return "That passkey doesn't open your keys.";
				default:
					return "That passphrase doesn't open your keys. Check it and try again.";
			}
		}
		return e.message;
	}
	return e instanceof Error ? e.message : String(e);
}
