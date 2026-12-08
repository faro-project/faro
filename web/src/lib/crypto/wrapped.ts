// Wrapped copies of an account seed (docs/PROTOCOL.md §15.3, §15.9): what the
// instance stores as `wrapped_keys`, opaque to it. A port of
// `faro_crypto::wrapped`.
//
//   { "v": 2,
//     "recovery":   WrappedSecret,
//     "passphrase": WrappedSecret,
//     "passkeys":   [ PasskeyCopy ] }
//
// Each `WrappedSecret` is §4.3's, unchanged, holding the 32-byte seed.
// `recovery` is always there; `passphrase` and `passkeys` are optional.
// Nothing here checks an opened seed against the stored public keys: the
// caller does that with `openAccountKeys` after opening any copy.

import { xchacha20poly1305 } from '@noble/ciphers/chacha.js';
import { b64, randomBytes, unb64, utf8, wipe, type Bytes } from './bytes.ts';
import { Canonical } from './canonical.ts';
import { deriveKey, SEED_LEN } from './account.ts';
import {
	DEFAULT_KDF,
	deriveWrapKey,
	normalizeRecoveryCode,
	unwrapNfc,
	UnwrapError,
	wrapWithKey,
	type KdfParams,
	type Progress,
	type WrappedSecret
} from './passphrase.ts';

/** `wrapped_keys.v`. */
export const WRAPPED_KEYS_VERSION = 2;
/** Most passkey copies one account keeps. */
export const MAX_PASSKEY_COPIES = 8;
/** Longest passkey copy label, in characters (Unicode scalar values). */
export const MAX_PASSKEY_LABEL_CHARS = 64;
/** Longest WebAuthn credential id (WebAuthn Level 3 §4: at most 1023 bytes). */
export const MAX_CREDENTIAL_ID_BYTES = 1023;
/** Largest `wrapped_keys` the instance stores, as JSON text (`MAX_WRAPPED_KEYS_BYTES`). */
export const MAX_WRAPPED_KEYS_BYTES = 16 * 1024;
/** The `BLAKE3-derive-key` context that turns a PRF output into a passkey copy's key. */
export const PASSKEY_COPY_KEY_CONTEXT = 'faro passkey copy v1';
/** A passkey copy's ciphertext: the 32-byte seed and a 16-byte tag. */
const PASSKEY_CIPHERTEXT_LEN = SEED_LEN + 16;

/**
 * A copy of the seed under a passkey's PRF output (PROTOCOL.md §15.9). The
 * browser makes the WebAuthn requests (`keys/webauthn.ts`); this is what it
 * does with the 32-byte `prf.results.first` (`out`):
 * `key = BLAKE3-derive-key("faro passkey copy v1", out)` and
 * `ciphertext = XChaCha20-Poly1305(key, nonce, seed, passkeyCopyAad(…))`.
 */
export interface PasskeyCopy {
	/** base64url WebAuthn credential id, 1 to 1023 bytes. */
	credential_id: string;
	/** base64url PRF salt (`prf.evalByCredential[id].first`), 32 bytes. */
	prf_salt: string;
	/** base64url, 24 bytes. */
	nonce: string;
	/** base64url, 48 bytes. */
	ciphertext: string;
	/** What the person called it, at most 64 characters. */
	label: string;
	added_at_ms: number;
}

/** An account's `wrapped_keys`: its seed, locked once for each way of opening it. */
export interface WrappedKeys {
	v: typeof WRAPPED_KEYS_VERSION;
	/** The seed under the recovery code, in its canonical form. Always there. */
	recovery: WrappedSecret;
	/** The seed under the passphrase (its NFC form), if there is one. */
	passphrase?: WrappedSecret;
	/** At most `MAX_PASSKEY_COPIES`; left out when empty. */
	passkeys?: PasskeyCopy[];
}

function b64Len(s: unknown, min: number, max: number): boolean {
	if (typeof s !== 'string') return false;
	try {
		const n = unb64(s).length;
		return n >= min && n <= max;
	} catch {
		return false;
	}
}

/** `PasskeyCopy::validate`: lengths and the label, before any key work. */
export function validatePasskeyCopy(c: PasskeyCopy): string | null {
	if (!c || typeof c !== 'object') return 'not a passkey copy';
	if (!b64Len(c.credential_id, 1, MAX_CREDENTIAL_ID_BYTES)) return 'passkey credential id length';
	if (!b64Len(c.prf_salt, 32, 32)) return 'a PRF salt is 32 bytes';
	if (!b64Len(c.nonce, 24, 24)) return 'a nonce is 24 bytes';
	if (!b64Len(c.ciphertext, PASSKEY_CIPHERTEXT_LEN, PASSKEY_CIPHERTEXT_LEN)) {
		return 'passkey copy length';
	}
	if (typeof c.label !== 'string' || [...c.label].length > MAX_PASSKEY_LABEL_CHARS) {
		return 'passkey copy label too long';
	}
	if (!Number.isSafeInteger(c.added_at_ms)) return 'malformed added_at_ms';
	return null;
}

const isObject = (v: unknown): v is Record<string, unknown> =>
	!!v && typeof v === 'object' && !Array.isArray(v);

/**
 * `WrappedKeys::validate`: what a reader checks before opening anything:
 * the version, a recovery copy, and at most eight well-formed passkey
 * copies. Returns the reason, or null.
 */
export function validateWrappedKeys(w: unknown): string | null {
	if (!isObject(w)) return 'not wrapped keys';
	if (w.v !== WRAPPED_KEYS_VERSION) return `wrapped keys v${String(w.v)}`;
	if (!isObject(w.recovery)) return 'no recovery copy';
	if (w.passphrase != null && !isObject(w.passphrase)) return 'a malformed passphrase copy';
	if (w.passkeys != null) {
		if (!Array.isArray(w.passkeys)) return 'malformed passkey copies';
		if (w.passkeys.length > MAX_PASSKEY_COPIES) {
			return `more than ${MAX_PASSKEY_COPIES} passkey copies`;
		}
		for (const c of w.passkeys) {
			const bad = validatePasskeyCopy(c as PasskeyCopy);
			if (bad) return bad;
		}
	}
	return null;
}

/** The known fields of `w`, as a reader keeps them: `null` reads as absent. */
function normalized(w: Record<string, unknown>): WrappedKeys {
	const out: WrappedKeys = { v: WRAPPED_KEYS_VERSION, recovery: w.recovery as WrappedSecret };
	if (w.passphrase != null) out.passphrase = w.passphrase as WrappedSecret;
	const pk = (w.passkeys ?? []) as PasskeyCopy[];
	if (pk.length) out.passkeys = pk.map((c) => ({ ...c }));
	return out;
}

/**
 * `WrappedKeys::parse`: read `wrapped_keys` from its JSON text, at most
 * `MAX_WRAPPED_KEYS_BYTES`, then validated. A client checks the exact text
 * it is about to sign into a `KeyRewrap` this way, and opens its copies
 * from what this returns. Throws `UnwrapError('unsupported')`.
 */
export function parseWrappedKeys(text: string): WrappedKeys {
	if (utf8(text).length > MAX_WRAPPED_KEYS_BYTES) {
		throw new UnwrapError('unsupported', 'The stored keys are too large to read.');
	}
	let v: unknown;
	try {
		v = JSON.parse(text);
	} catch {
		throw new UnwrapError('unsupported', 'The stored keys are not readable.');
	}
	return readWrappedKeys(v);
}

/** `parseWrappedKeys` for a value already parsed (as the API serves it). */
export function readWrappedKeys(v: unknown): WrappedKeys {
	const bad = validateWrappedKeys(v);
	if (bad) {
		throw new UnwrapError(
			'unsupported',
			bad === 'no recovery copy'
				? 'The stored keys have no recovery copy, so they are refused.'
				: `The stored keys are in a form this page can't read (${bad}).`
		);
	}
	return normalized(v as Record<string, unknown>);
}

/** The JSON text to upload (and sign, in a `KeyRewrap`): `WrappedKeys::to_json`. */
export function wrappedKeysJson(w: WrappedKeys): string {
	return JSON.stringify(normalized(w as unknown as Record<string, unknown>));
}

/** Whether `w` has a passphrase copy. */
export function hasPassphrase(w: WrappedKeys): boolean {
	return w.passphrase != null;
}

/**
 * `WrappedKeys::wrap`: wrap `seed` under a recovery code, which must be in
 * its canonical form (as `generateRecoveryCode` makes it), and under a
 * passphrase (its NFC form) if there is one. Each copy has its own salt and
 * nonce. Progress runs over both derivations.
 */
export async function wrapSeed(
	seed: Uint8Array,
	recoveryCode: string,
	passphrase: string | null,
	params: KdfParams = DEFAULT_KDF,
	onProgress?: Progress
): Promise<WrappedKeys> {
	if (seed.length !== SEED_LEN) throw new Error('an account seed is 32 bytes');
	if (normalizeRecoveryCode(recoveryCode) !== recoveryCode) {
		throw new Error('a recovery code is wrapped in its canonical form');
	}
	const steps = passphrase === null ? 1 : 2;
	const rc = await deriveWrapKey(recoveryCode, params, undefined, (f) => onProgress?.(f / steps));
	let pw: Awaited<ReturnType<typeof deriveWrapKey>> | null = null;
	try {
		if (passphrase !== null) {
			pw = await deriveWrapKey(passphrase, params, undefined, (f) => onProgress?.((1 + f) / 2));
		}
		const w: WrappedKeys = { v: WRAPPED_KEYS_VERSION, recovery: wrapWithKey(seed, rc) };
		if (pw) w.passphrase = wrapWithKey(seed, pw);
		return w;
	} finally {
		wipe(rc.key, pw?.key);
	}
}

/**
 * Open the recovery copy with a typed recovery code (normalized as in
 * PROTOCOL.md §4.3). The seed is not yet checked against the stored keys.
 */
export async function openRecoveryCopy(
	w: WrappedKeys,
	typed: string,
	onProgress?: Progress
): Promise<Bytes> {
	const code = normalizeRecoveryCode(typed);
	if (!code) throw new UnwrapError('wrong_passphrase', 'That is not a recovery code.');
	return seedOf(await unwrapNfc(w.recovery, code, onProgress));
}

/**
 * Open the passphrase copy (under the passphrase's NFC form; there is no
 * as-typed fallback in version 2). The seed is not yet checked.
 */
export async function openPassphraseCopy(
	w: WrappedKeys,
	passphrase: string,
	onProgress?: Progress
): Promise<Bytes> {
	if (!w.passphrase) {
		throw new UnwrapError(
			'unsupported',
			'Your keys have no passphrase. Unlock them another way, or with your recovery code.'
		);
	}
	return seedOf(await unwrapNfc(w.passphrase, passphrase, onProgress));
}

/** An opened copy must hold exactly a seed. */
function seedOf(b: Bytes): Bytes {
	if (b.length !== SEED_LEN) {
		wipe(b);
		throw new UnwrapError('unsupported', 'The stored copy does not hold an account seed.');
	}
	return b;
}

// ---- Passkey copies (PROTOCOL.md §15.9) ------------------------------------------

/**
 * `Canonical("faro/passkey-copy/v1").str(instance_id).str(account_id)
 * .bytes(credential_id)`: a copy opens only for its instance, account and
 * credential.
 */
export function passkeyCopyAad(
	instanceId: string,
	accountId: string,
	credentialId: Uint8Array
): Bytes {
	return new Canonical('faro/passkey-copy/v1')
		.str(instanceId)
		.str(accountId)
		.bytes(credentialId)
		.finish();
}

function passkeyKey(prfOutput: Uint8Array): Bytes {
	if (prfOutput.length !== 32) throw new Error('a PRF output is 32 bytes');
	return deriveKey(PASSKEY_COPY_KEY_CONTEXT, prfOutput);
}

/**
 * `PasskeyCopy::seal`: lock `seed` under a PRF output, with a random nonce.
 * `prfSalt` is the salt the PRF output was asked for with.
 */
export function sealPasskeyCopy(
	seed: Uint8Array,
	prfOutput: Uint8Array,
	instanceId: string,
	accountId: string,
	credentialId: Uint8Array,
	prfSalt: Uint8Array,
	label: string,
	addedAtMs: number
): PasskeyCopy {
	if (seed.length !== SEED_LEN) throw new Error('an account seed is 32 bytes');
	const nonce = randomBytes(24);
	const copy: PasskeyCopy = {
		credential_id: b64(credentialId),
		prf_salt: b64(prfSalt),
		nonce: b64(nonce),
		ciphertext: b64(new Uint8Array(PASSKEY_CIPHERTEXT_LEN)),
		label,
		added_at_ms: addedAtMs
	};
	const bad = validatePasskeyCopy(copy);
	if (bad) throw new Error(`Can't keep this passkey copy: ${bad}.`);
	const key = passkeyKey(prfOutput);
	try {
		const ct = xchacha20poly1305(
			key,
			nonce,
			passkeyCopyAad(instanceId, accountId, credentialId)
		).encrypt(seed);
		return { ...copy, ciphertext: b64(ct) };
	} finally {
		wipe(key);
	}
}

/**
 * `PasskeyCopy::open`: the seed in a copy, with the PRF output its
 * credential gave. Not yet checked against the stored keys. Throws
 * `UnwrapError('wrong_passphrase')` when it doesn't open.
 */
export function openPasskeyCopy(
	copy: PasskeyCopy,
	prfOutput: Uint8Array,
	instanceId: string,
	accountId: string
): Bytes {
	const bad = validatePasskeyCopy(copy);
	if (bad) throw new UnwrapError('unsupported', `This passkey copy can't be read (${bad}).`);
	const key = passkeyKey(prfOutput);
	try {
		const seed = xchacha20poly1305(
			key,
			unb64(copy.nonce),
			passkeyCopyAad(instanceId, accountId, unb64(copy.credential_id))
		).decrypt(unb64(copy.ciphertext)) as Bytes;
		return seedOf(seed);
	} catch (e) {
		if (e instanceof UnwrapError) throw e;
		throw new UnwrapError('wrong_passphrase', "This passkey doesn't open your keys.");
	} finally {
		wipe(key);
	}
}

/** The passkey copy for the credential an authenticator answered with (base64url id). */
export function findPasskeyCopy(w: WrappedKeys, credentialId: string): PasskeyCopy | null {
	return (w.passkeys ?? []).find((c) => c.credential_id === credentialId) ?? null;
}
