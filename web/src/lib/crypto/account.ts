// Account keys (docs/PROTOCOL.md §15.2, §15.4): one key set for each
// account, derived from one 32-byte seed, and the checks every client runs
// on the keys it is served. A port of `faro_crypto::account`.
//
// * The signing key is the Ed25519 key whose seed is
//   `BLAKE3-derive-key("faro account signing key v1", seed)`. It is the
//   account's identity: a safety code covers it, a device pins it, and it
//   signs manifests, block lists, roster entries, messages and endorsements.
// * The encryption key is the X25519 key whose secret is
//   `BLAKE3-derive-key("faro account encryption key v1", seed)`, bound to the
//   signing key by a `MemberEncKeyBinding`.
//
// The seed leaves the browser only wrapped (`wrapped.ts`) or sealed to
// another of the same person's devices (`transfer.ts`).

import { blake3 } from '@noble/hashes/blake3.js';
import { b64, equal, randomBytes, unb64Fixed, utf8, wipe, type Bytes } from './bytes.ts';
import { encPublicKey, isUsableSignKey, isWeakX25519, signPublicKey } from './keys.ts';
import {
	memberBindingSigningBytes,
	personEndorsementSigningBytes,
	signWith,
	validatePersonEndorsement,
	verifySigned,
	type MemberEncKeyBinding,
	type PersonEndorsement,
	type Signed
} from './proto.ts';

/** The `BLAKE3-derive-key` context of the account signing key. */
export const ACCOUNT_SIGN_KEY_CONTEXT = 'faro account signing key v1';
/** The `BLAKE3-derive-key` context of the account encryption key. */
export const ACCOUNT_ENC_KEY_CONTEXT = 'faro account encryption key v1';
/** An account seed is 32 bytes. */
export const SEED_LEN = 32;

/** `blake3::derive_key(context, material)`. */
export function deriveKey(context: string, material: Uint8Array): Bytes {
	return blake3(material, { context: utf8(context) }) as Bytes;
}

/** A fresh account seed from the browser's CSPRNG. */
export function newAccountSeed(): Bytes {
	return randomBytes(SEED_LEN);
}

/**
 * An account's unlocked keys: the seed and the two keys derived from it,
 * for the account `userId`. Every secret here is wiped on lock
 * (`wipeAccountKeys`).
 */
export interface AccountKeys {
	userId: string;
	/** The account seed. Only a rewrap, a key transfer or a device copy needs it. */
	seed: Bytes;
	/** The Ed25519 seed of the signing key. */
	signSeed: Bytes;
	signPk: Bytes;
	/** The X25519 secret of the encryption key. */
	encSecret: Bytes;
	encPk: Bytes;
}

/**
 * The keys a seed derives, for `userId` (unchecked: `openAccountKeys`
 * checks them against what the instance stores). The seed is copied, so
 * the caller may wipe its own.
 */
export function accountKeysFromSeed(userId: string, seed: Uint8Array): AccountKeys {
	if (seed.length !== SEED_LEN) throw new Error('an account seed is 32 bytes');
	const s = seed.slice();
	const signSeed = deriveKey(ACCOUNT_SIGN_KEY_CONTEXT, s);
	const encSecret = deriveKey(ACCOUNT_ENC_KEY_CONTEXT, s);
	return {
		userId,
		seed: s,
		signSeed,
		signPk: signPublicKey(signSeed),
		encSecret,
		encPk: encPublicKey(encSecret)
	};
}

/** Overwrite every secret in `k`. */
export function wipeAccountKeys(k: AccountKeys | null | undefined) {
	if (k) wipe(k.seed, k.signSeed, k.encSecret);
}

/**
 * One person's public account keys, as the instance serves them to anyone
 * else, always together (PROTOCOL.md §15.2). `enc_pubkey` is used only after
 * `verifyAccountKeys`; what `sign_pubkey` is worth is `personStatus`.
 */
export interface AccountPublicKeys {
	sign_pubkey: string;
	enc_pubkey: string;
	enc_binding: Signed<MemberEncKeyBinding>;
}

/** The binding of `k`'s encryption key to its signing key, signed. */
export function bindAccountKeys(
	k: AccountKeys,
	instanceId: string,
	endorsedAtMs = Date.now()
): Signed<MemberEncKeyBinding> {
	return signWith(
		k.signSeed,
		{
			instance_id: instanceId,
			member_id: k.userId,
			member_enc_pubkey: b64(k.encPk),
			endorsed_at_ms: endorsedAtMs
		},
		memberBindingSigningBytes
	);
}

/** The public keys of `k` as the instance stores and serves them, with a fresh binding. */
export function accountPublicKeys(
	k: AccountKeys,
	instanceId: string,
	endorsedAtMs = Date.now()
): AccountPublicKeys {
	return {
		sign_pubkey: b64(k.signPk),
		enc_pubkey: b64(k.encPk),
		enc_binding: bindAccountKeys(k, instanceId, endorsedAtMs)
	};
}

/**
 * `faro_crypto::verify_account_keys`: why one person's served keys can't be
 * used, or null. Both keys are usable (§4.2), the binding names this
 * instance, that person and exactly `enc_pubkey`, and it verifies under
 * `sign_pubkey`. Structure first, the signature last. This says nothing
 * about whether the signing key is really theirs: that is `personStatus`.
 */
export function verifyAccountKeys(
	instanceId: string,
	accountId: string,
	keys: AccountPublicKeys | null | undefined
): string | null {
	if (!keys || typeof keys !== 'object') return 'no keys';
	let signPk: Bytes;
	try {
		signPk = unb64Fixed(keys.sign_pubkey, 32, 'sign_pubkey');
		if (!isUsableSignKey(signPk)) return 'an unusable signing key';
		if (isWeakX25519(unb64Fixed(keys.enc_pubkey, 32, 'enc_pubkey'))) {
			return 'an unusable encryption key';
		}
	} catch {
		return 'a malformed key';
	}
	const b = keys.enc_binding;
	if (!b || typeof b !== 'object') return 'no binding';
	if (
		b.instance_id !== instanceId ||
		b.member_id !== accountId ||
		b.member_enc_pubkey !== keys.enc_pubkey
	) {
		return 'the binding names another instance, account or key';
	}
	if (!verifySigned(signPk, b, memberBindingSigningBytes)) return 'the binding does not verify';
	return null;
}

/** Whether `k` is the key set with public halves `signPk` and `encPk` (base64url). */
export function keysMatch(k: AccountKeys, signPk: string, encPk: string): boolean {
	try {
		return equal(k.signPk, unb64Fixed(signPk, 32)) && equal(k.encPk, unb64Fixed(encPk, 32));
	} catch {
		return false;
	}
}

/** An opened seed isn't the one the instance stores keys for, or the stored keys don't check out. */
export class AccountKeyError extends Error {
	readonly reason: 'mismatch' | 'bad_keys';

	constructor(reason: AccountKeyError['reason'], message: string) {
		super(message);
		this.name = 'AccountKeyError';
		this.reason = reason;
	}
}

/**
 * `AccountKeys::open`: derive the keys of an opened seed and check them
 * against the keys the instance stores for this account (PROTOCOL.md
 * §15.3): the stored keys and binding must verify (`verifyAccountKeys`),
 * and both public keys must be the derived ones. A changed copy can't put
 * other keys in their place. Call this after opening any copy, and after a
 * key transfer. `seed` is the caller's to wipe; on failure the derived keys
 * are wiped here.
 */
export function openAccountKeys(
	seed: Uint8Array,
	instanceId: string,
	accountId: string,
	stored: AccountPublicKeys
): AccountKeys {
	const bad = verifyAccountKeys(instanceId, accountId, stored);
	if (bad) {
		throw new AccountKeyError('bad_keys', `The keys stored on the server don't check out: ${bad}.`);
	}
	if (seed.length !== SEED_LEN) {
		throw new AccountKeyError('mismatch', 'What opened is not an account seed.');
	}
	const keys = accountKeysFromSeed(accountId, seed);
	if (!keysMatch(keys, stored.sign_pubkey, stored.enc_pubkey)) {
		wipeAccountKeys(keys);
		throw new AccountKeyError(
			'mismatch',
			'The keys stored on the server are not the ones this opens to.'
		);
	}
	return keys;
}

// ---- Verifying a person (PROTOCOL.md §15.4) ------------------------------------

/**
 * What the signed-in account may take another person's keys for
 * (`faro_crypto::PersonStatus`):
 *
 * * `verified`: rules 1 to 4 hold. Treat their keys as checked wherever
 *   they are met, and ask for no second comparison.
 * * `unverified`: no endorsement by this account of this person that
 *   verifies (rules 1 and 2). Show them as not yet verified.
 * * `keys_replaced`: this account endorsed them, but another signing key
 *   than the one served now (rule 3). Say so, show the new code, and treat
 *   them as unverified until it is compared.
 * * `bad_keys`: the served encryption key's binding doesn't verify under
 *   the served signing key (rule 4), or a key is unusable. Use neither.
 */
export type PersonStatus = 'verified' | 'unverified' | 'keys_replaced' | 'bad_keys';

/**
 * `faro_crypto::person_status`: whether `person` is verified for the
 * signed-in account `me`, whose own signing key (held unlocked) is
 * `mySignPk`. `served` is what the instance serves for that person now;
 * `endorsement` is the one this account holds of them, if any.
 *
 * Rule 4 is checked first: keys that fail it are `bad_keys` whatever the
 * endorsement says. Then rules 2 and 1 (structure before the signature),
 * then rule 3.
 */
export function personStatus(
	instanceId: string,
	me: string,
	mySignPk: Uint8Array,
	person: string,
	served: AccountPublicKeys | null | undefined,
	endorsement: Signed<PersonEndorsement> | null | undefined
): PersonStatus {
	if (verifyAccountKeys(instanceId, person, served) !== null) return 'bad_keys';
	if (!endorsement || typeof endorsement !== 'object') return 'unverified';
	if (
		validatePersonEndorsement(endorsement) !== null ||
		endorsement.instance_id !== instanceId ||
		endorsement.signer_id !== me ||
		endorsement.subject_id !== person ||
		!verifySigned(mySignPk, endorsement, personEndorsementSigningBytes)
	) {
		return 'unverified';
	}
	// Compared as keys, as Rust does, not as base64 text.
	try {
		const endorsed = unb64Fixed(endorsement.subject_sign_pubkey, 32);
		if (!equal(endorsed, unb64Fixed(served!.sign_pubkey, 32))) return 'keys_replaced';
	} catch {
		return 'unverified';
	}
	return 'verified';
}

/**
 * Sign this account's endorsement of `person`, whose signing key (as the
 * safety code covered it) is `subjectSignPk`, base64url.
 */
export function endorsePerson(
	keys: AccountKeys,
	instanceId: string,
	person: string,
	subjectSignPk: string,
	endorsedAtMs = Date.now()
): Signed<PersonEndorsement> {
	const body: PersonEndorsement = {
		instance_id: instanceId,
		signer_id: keys.userId,
		subject_id: person,
		subject_sign_pubkey: subjectSignPk,
		endorsed_at_ms: endorsedAtMs
	};
	const bad = validatePersonEndorsement(body);
	if (bad) throw new Error(`Can't endorse: ${bad}.`);
	unb64Fixed(subjectSignPk, 32, 'subject_sign_pubkey');
	return signWith(keys.signSeed, body, personEndorsementSigningBytes);
}
