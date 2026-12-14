// Passkey copies end to end (docs/PROTOCOL.md §4.3): the WebAuthn requests
// (webauthn.ts), what is done with their answers (passkey.ts, unlock.ts)
// and the API (my-keys.ts). In a browser only: Faro Ally keeps its device
// copy instead (biometric.svelte.ts).

import { platform } from '#platform';
import { wipe } from '../crypto/bytes.ts';
import type { User } from '../types.ts';
import type { AccountKeys } from './keyring.svelte.ts';
import { getMyKeys, rewrapKeys } from './my-keys.ts';
import { makePasskeyCopy, newPrfSalt, passkeyAsk } from './passkey.ts';
import { storedWrapped, unlockWithPasskey, type Unlocked } from './unlock.ts';
import { makePasskeyWithPrf, PasskeyError, passkeyPrf, passkeysAvailable } from './webauthn.ts';

/** The relying party id: the instance's host (§4.3). */
export function passkeyRpId(): string {
	return new URL(platform.instanceOrigin()).hostname;
}

/** Whether passkey copies can be offered here: a browser that can make WebAuthn requests. */
export function canUsePasskeys(): boolean {
	return !platform.isApp && passkeysAvailable();
}

/**
 * Make a passkey and keep a copy of the unlocked keys under it: create the
 * credential, ask it for a PRF output with a fresh salt, lock the seed
 * under it and check it opens, then add it with one `KeyRewrap`. Throws
 * `PasskeyError`: the person cancelled, or the passkey was saved but can't
 * keep a copy (no PRF output, as with Bitwarden), which says where to
 * delete it. A passkey Faro surely doesn't keep is reported to the browser
 * as unknown.
 */
export async function addPasskeyCopy(
	keys: AccountKeys,
	instanceId: string,
	instanceName: string,
	user: Pick<User, 'id' | 'email' | 'display_name'>,
	label: string
): Promise<void> {
	const salt = newPrfSalt();
	const { credentialId, prfOutput, forget } = await makePasskeyWithPrf(
		passkeyRpId(),
		{ id: user.id, name: user.email, displayName: user.display_name || user.email },
		instanceName,
		salt
	);
	let copy;
	try {
		copy = makePasskeyCopy(keys, instanceId, credentialId, salt, prfOutput, label);
	} catch (e) {
		await forget();
		throw e;
	} finally {
		wipe(prfOutput);
	}
	// Not forgotten if this fails: the instance may have kept it all the same.
	await rewrapKeys(keys, instanceId, { addPasskey: copy });
}

/** Remove the passkey copy of credential `credentialId` (base64url). */
export async function removePasskeyCopy(
	keys: AccountKeys,
	instanceId: string,
	credentialId: string
): Promise<void> {
	await rewrapKeys(keys, instanceId, { removePasskey: credentialId });
}

/**
 * Open the keys with any of the account's passkeys (one request, every
 * copy's credential allowed, each with its own salt). Returns the keys,
 * checked against the stored ones; the caller puts them in the keyring.
 */
export async function unlockWithPasskeyCopy(instanceId: string, userId: string): Promise<Unlocked> {
	const stored = await getMyKeys();
	if (!stored) throw new Error('Your keys are not set up.');
	const ask = passkeyAsk(storedWrapped(stored));
	if (!ask) throw new PasskeyError('unsupported', 'Your keys have no passkey yet.');
	const { credentialId, prfOutput } = await passkeyPrf(passkeyRpId(), ask);
	try {
		return unlockWithPasskey(stored, instanceId, userId, credentialId, prfOutput);
	} finally {
		wipe(prfOutput);
	}
}
