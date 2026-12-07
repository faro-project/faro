// Making a new ally key (ally.ts says what it is and how it is stored). No
// API calls here, so `npm test` can run it.

import { wipe } from '../crypto/bytes.ts';
import { encPublicKey, newEncryptionSecret } from '../crypto/keys.ts';
import {
	DEFAULT_KDF,
	deriveWrapKey,
	generateRecoveryCode,
	wrapWithKey,
	type KdfParams,
	type Progress
} from '../crypto/passphrase.ts';
import type { AllyWrappedKey } from '../types.ts';
import type { AllyKey } from './keyring.svelte.ts';

export interface NewAllyKey {
	key: AllyKey;
	wrapped: AllyWrappedKey;
	recoveryCode: string;
}

/**
 * Generate and wrap a new ally key (not uploaded: accepting does that).
 * With no passphrase (null) it is wrapped under the recovery code alone.
 */
export async function newAllyKey(
	userId: string,
	passphrase: string | null,
	onProgress?: Progress,
	params: KdfParams = DEFAULT_KDF
): Promise<NewAllyKey> {
	const encSecret = newEncryptionSecret();
	const encPk = encPublicKey(encSecret);
	const recoveryCode = generateRecoveryCode();
	const share = passphrase === null ? 1 : 2;
	const pw =
		passphrase === null
			? null
			: await deriveWrapKey(passphrase, params, undefined, (f) => onProgress?.(f / share));
	let rc: Awaited<ReturnType<typeof deriveWrapKey>> | null = null;
	try {
		rc = await deriveWrapKey(recoveryCode, params, undefined, (f) =>
			onProgress?.((share - 1 + f) / share)
		);
		const recovery = wrapWithKey(encSecret, rc);
		const wrapped: AllyWrappedKey = pw ? { ...wrapWithKey(encSecret, pw), recovery } : { recovery };
		return { key: { userId, encSecret, encPk }, wrapped, recoveryCode };
	} catch (e) {
		wipe(encSecret);
		throw e;
	} finally {
		wipe(pw?.key, rc?.key);
	}
}
