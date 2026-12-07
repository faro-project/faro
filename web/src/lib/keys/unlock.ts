// Opening the member keys and the ally key with a passphrase or recovery
// code (PROTOCOL.md §4.3). No API calls here (`member.ts` and `ally.ts` fetch
// the blobs), so `npm test` can check what is refused: a copy that opens to
// a key other than the stored public one, an encryption key binding signed
// for someone else, and the wrong passphrase.

import { equal, unb64Fixed, wipe, type Bytes } from '../crypto/bytes.ts';
import { encPublicKey, signPublicKey } from '../crypto/keys.ts';
import {
	deriveFor,
	sameDerivation,
	unwrapWithKey,
	UnwrapError,
	type Progress
} from '../crypto/passphrase.ts';
import { memberBindingSigningBytes, verifySigned } from '../crypto/proto.ts';
import type { AllyKeyBlob, AllyWrappedKey, MemberKeysBlob, RecoveryWrapped } from '../types.ts';
import type { AllyKey, MemberKeys } from './keyring.svelte.ts';

/** Unlocked keys, and whether their wrapped copy should be made again. */
export interface Unlocked<K> {
	keys: K;
	/**
	 * The passphrase opened them only exactly as typed, not in its NFC form
	 * (`deriveFor`): the copy predates normalization (#228). Wrapping it again
	 * with the same passphrase (`rewrapMemberKeys`, `rewrapAllyKey`) fixes it.
	 */
	wrappedAsTyped: boolean;
}

/**
 * Open the member keys with the passphrase, or with the recovery code when
 * `recovery` is set (the code must already be normalized). Checks that the
 * secrets match the stored public keys and that the encryption key binding
 * is signed by the signing key, so a tampered blob can't slip in other keys.
 */
export async function unlockMemberKeys(
	blob: MemberKeysBlob,
	userId: string,
	secret: string,
	recovery: boolean,
	onProgress?: Progress
): Promise<Unlocked<MemberKeys>> {
	let wSign: unknown, wEnc: unknown;
	if (recovery) {
		const r = blob.recovery_wrapped as Partial<RecoveryWrapped> | null;
		if (!r?.sign || !r?.enc) {
			throw new UnwrapError('unsupported', 'These keys have no recovery copy in this format.');
		}
		wSign = r.sign;
		wEnc = r.enc;
	} else {
		wSign = blob.wrapped_sign_key;
		wEnc = blob.wrapped_enc_key;
	}
	const k = await deriveFor(wSign, secret, onProgress);
	let wrappedAsTyped = k.asTyped;
	let signSeed: Uint8Array | null = null;
	let encSecret: Uint8Array | null = null;
	try {
		signSeed = unwrapWithKey(wSign, k);
		if (sameDerivation(wEnc, k)) {
			encSecret = unwrapWithKey(wEnc, k);
		} else {
			const k2 = await deriveFor(wEnc, secret);
			wrappedAsTyped ||= k2.asTyped;
			try {
				encSecret = unwrapWithKey(wEnc, k2);
			} finally {
				wipe(k2.key);
			}
		}
	} catch (e) {
		wipe(signSeed, encSecret);
		throw e;
	} finally {
		wipe(k.key);
	}
	const keys = checkedMemberKeys(blob, userId, signSeed as Bytes, encSecret as Bytes);
	if (!keys) {
		throw new UnwrapError(
			'unsupported',
			'The keys stored on the server do not match their public halves.'
		);
	}
	return { keys, wrappedAsTyped };
}

/**
 * The member keys these two secrets are, if they are the ones `blob` names:
 * they match the stored public keys, and the encryption key binding is for
 * `userId` and signed by the signing key. Otherwise null, and the secrets
 * are wiped. However the secrets were come by (a passphrase, or the copy a
 * device keeps: device-copy.ts), nothing else becomes the unlocked keys.
 */
export function checkedMemberKeys(
	blob: MemberKeysBlob,
	userId: string,
	signSeed: Bytes,
	encSecret: Bytes
): MemberKeys | null {
	let keys: MemberKeys | null = null;
	try {
		if (signSeed.length === 32 && encSecret.length === 32) {
			const signPk = signPublicKey(signSeed);
			const encPk = encPublicKey(encSecret);
			const binding = blob.enc_binding;
			const ok =
				equal(signPk, unb64Fixed(blob.sign_pubkey, 32)) &&
				equal(encPk, unb64Fixed(binding.member_enc_pubkey, 32)) &&
				binding.member_id === userId &&
				verifySigned(signPk, binding, memberBindingSigningBytes);
			if (ok) keys = { userId, signSeed, signPk, encSecret, encPk };
		}
	} catch {
		// A blob that doesn't read is not one these keys match.
	}
	if (!keys) wipe(signSeed, encSecret);
	return keys;
}

/** The ally key this secret is, if it is the one `blob` names; else null, and it is wiped. */
export function checkedAllyKey(
	blob: AllyKeyBlob,
	userId: string,
	encSecret: Bytes
): AllyKey | null {
	let key: AllyKey | null = null;
	try {
		if (encSecret.length === 32) {
			const encPk = encPublicKey(encSecret);
			if (equal(encPk, unb64Fixed(blob.enc_pubkey, 32))) key = { userId, encSecret, encPk };
		}
	} catch {
		// As above.
	}
	if (!key) wipe(encSecret);
	return key;
}

/**
 * Whether an ally's `wrapped_privkey` holds a copy under a passphrase. One
 * made to be unlocked with a fingerprint or face has only the copy under
 * the recovery code (types.ts, `AllyWrappedKey`).
 */
export function hasPassphraseCopy(wrapped: unknown): boolean {
	return (
		!!wrapped &&
		typeof wrapped === 'object' &&
		typeof (wrapped as { ciphertext?: unknown }).ciphertext === 'string'
	);
}

/** Open the ally key with the passphrase or (normalized) recovery code. */
export async function unlockAllyKey(
	blob: AllyKeyBlob,
	userId: string,
	secret: string,
	recovery: boolean,
	onProgress?: Progress
): Promise<Unlocked<AllyKey>> {
	const w = blob.wrapped_privkey as AllyWrappedKey | null;
	if (!recovery && !hasPassphraseCopy(w)) {
		throw new UnwrapError(
			'unsupported',
			'This key has no passphrase. Unlock it with your recovery code.'
		);
	}
	const target = recovery ? w?.recovery : w;
	if (!target) {
		throw new UnwrapError('unsupported', 'This key has no recovery copy.');
	}
	const k = await deriveFor(target, secret, onProgress);
	let encSecret: Bytes;
	try {
		encSecret = unwrapWithKey(target, k);
	} finally {
		wipe(k.key);
	}
	const keys = checkedAllyKey(blob, userId, encSecret);
	if (!keys) {
		throw new UnwrapError(
			'unsupported',
			'The key stored on the server does not match its public half.'
		);
	}
	return { keys, wrappedAsTyped: k.asTyped };
}
