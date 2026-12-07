// The ally's encryption key (ARCHITECTURE.md §5.2 step 1): one X25519 key
// per ally account, created in the browser when they accept their first
// invitation, and reused for every member they support.
//
// Stored as `wrapped_privkey`: a `WrappedSecret` under the passphrase, with
// a `recovery` field holding the same secret wrapped under the recovery
// code (PROTOCOL.md §4.3). Rust readers parse it as a plain WrappedSecret.
//
// A key can also have no passphrase: only the `recovery` field. That is for
// Faro Ally on a device with a fingerprint or face check, where a copy
// kept on the device opens the key day to day (docs/ALLY-APP.md §9.4) and
// the recovery code is the way in from anywhere else.

import { api, nullOn404 } from '../api.ts';
import { b64, equal, unb64, unb64Fixed, wipe, type Bytes } from '../crypto/bytes.ts';
import { UnwrapError, type Progress } from '../crypto/passphrase.ts';
import { proveAllyKeyRewrap } from '../crypto/proto.ts';
import { DecryptError, sealOpen } from '../crypto/seal.ts';
import type { AllyKeyBlob, AllyKeyChallenge, AllyKeyReplaced } from '../types.ts';
import type { NewAllyKey } from './ally-new.ts';
import type { AllyKey } from './keyring.svelte.ts';
import { hasPassphraseCopy } from './unlock.ts';
import { rewrapAllyWrapped, sameJson, type RewrapChoice } from './wrapping.ts';

export function getAllyKey(): Promise<AllyKeyBlob | null> {
	return nullOn404(api.get<AllyKeyBlob>('/v1/me/ally-key'));
}

export { newAllyKey, type NewAllyKey } from './ally-new.ts';
export { hasPassphraseCopy, unlockAllyKey } from './unlock.ts';

/** Whether the stored key opens with a passphrase (false: recovery code only). */
export function blobHasPassphrase(blob: AllyKeyBlob | null): boolean {
	return !!blob && hasPassphraseCopy(blob.wrapped_privkey);
}

/**
 * Replace a lost ally key with `k`, newly made (`POST
 * /v1/me/ally-key/replace`, PROTOCOL.md §4.3). Every member who approved
 * the old key is asked to approve this one, and until each does, nothing of
 * theirs can be seen. Needs a sign-in within the last ten minutes
 * (`reauth_required`).
 */
export function replaceAllyKey(k: NewAllyKey): Promise<AllyKeyReplaced> {
	return api.post<AllyKeyReplaced>('/v1/me/ally-key/replace', {
		enc_pubkey: b64(k.key.encPk),
		wrapped_privkey: k.wrapped
	});
}

/**
 * Re-wrap the unlocked ally key under a new passphrase and/or a new
 * recovery code (`PUT /v1/me/ally-key/wrapped`, PROTOCOL.md §4.3). The key
 * itself doesn't change, so members see no new safety code. An X25519 key
 * can't sign, so the request is proven with a challenge the instance seals
 * to the key: it is opened here and only a MAC keyed with it is sent back.
 * Returns the new recovery code, if one was made.
 */
export async function rewrapAllyKey(
	key: AllyKey,
	instanceId: string,
	choice: RewrapChoice,
	onProgress?: Progress
): Promise<string | null> {
	const current = await getAllyKey();
	if (!current || !equal(unb64Fixed(current.enc_pubkey, 32), key.encPk)) {
		throw new UnwrapError('unsupported', 'The key on the server is not the one you unlocked.');
	}
	const { wrapped, recoveryCode } = await rewrapAllyWrapped(
		key.encSecret,
		key.encPk,
		current.wrapped_privkey,
		choice,
		onProgress
	);
	const c = await api.post<AllyKeyChallenge>('/v1/me/ally-key/challenge');
	if (!equal(unb64Fixed(c.enc_pubkey, 32), key.encPk)) {
		throw new UnwrapError('unsupported', 'The server asked about a different key.');
	}
	let challenge: Bytes | null = null;
	try {
		challenge = sealOpen(unb64(c.sealed_challenge), key.encSecret);
		const body = proveAllyKeyRewrap(
			{
				instance_id: instanceId,
				ally_id: key.userId,
				enc_pubkey: b64(key.encPk),
				issued_at_ms: c.issued_at_ms,
				wrapped_privkey: wrapped
			},
			challenge
		);
		await api.put('/v1/me/ally-key/wrapped', body);
	} catch (e) {
		if (e instanceof DecryptError) {
			throw new UnwrapError('unsupported', "The server's challenge isn't for your key.");
		}
		// The answer may be lost after the new copy was stored: then the old
		// recovery code no longer works, so the new one must be shown.
		const now = await getAllyKey().catch(() => null);
		if (!now || !sameJson(now.wrapped_privkey, JSON.parse(wrapped))) throw e;
	} finally {
		wipe(challenge);
	}
	return recoveryCode;
}

export { b64 };
