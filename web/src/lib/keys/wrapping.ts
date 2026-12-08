// Wrapped copies of the account seed (docs/PROTOCOL.md §15.3): for new keys
// (`makeAccountKeys`), and new copies of keys that are already unlocked
// (`planRewrap`): set, change or remove the passphrase, a new recovery
// code, add or remove a passkey copy. The keys themselves never change.
//
// The instance can't tell a good wrapped copy from a broken one, and a
// broken one would lock the person out of their keys. So every copy made
// here is opened again from the exact JSON text that will be uploaded, and
// what comes out must be the seed. Copies kept from before must be the
// stored ones, unchanged. A passkey copy can't be opened again without
// asking the person, so it is checked once, when it is made (passkey.ts).
// Only then is anything sent.
//
// No API calls here (keys/my-keys.ts makes them), so `npm test` can run it.

import {
	accountKeysFromSeed,
	accountPublicKeys,
	keysMatch,
	newAccountSeed,
	verifyAccountKeys,
	wipeAccountKeys,
	type AccountKeys
} from '../crypto/account.ts';
import { b64, equal, wipe, type Bytes } from '../crypto/bytes.ts';
import {
	DEFAULT_KDF,
	deriveWrapKey,
	generateRecoveryCode,
	sameDerivation,
	unwrapWithKey,
	UnwrapError,
	wrapWithKey,
	type KdfParams,
	type Progress,
	type WrapKey,
	type WrappedSecret
} from '../crypto/passphrase.ts';
import { keyRewrapSigningBytes, signWith, type KeyRewrap, type Signed } from '../crypto/proto.ts';
import {
	MAX_PASSKEY_COPIES,
	parseWrappedKeys,
	readWrappedKeys,
	validatePasskeyCopy,
	WRAPPED_KEYS_VERSION,
	wrappedKeysJson,
	type PasskeyCopy,
	type WrappedKeys
} from '../crypto/wrapped.ts';
import type { MyKeys } from '../types.ts';

export const MIN_PASSPHRASE = 10;

/** A short reason a passphrase is not acceptable, or null. */
export function passphraseProblem(p: string): string | null {
	if ([...p].length < MIN_PASSPHRASE) return `Use at least ${MIN_PASSPHRASE} characters.`;
	if (/^(.)\1+$/u.test(p)) return 'Use more than one repeated character.';
	return null;
}

const CHECK_FAILED =
	"The new copy of your keys didn't open to the same keys, so nothing was changed. Reload the page and try again.";

/**
 * Whether two JSON values are the same, whatever the order of their keys:
 * whether what the instance holds is what this page sent. Used when an
 * upload's answer was lost (#250): the request may still have been stored,
 * and then the new recovery code must be shown.
 */
export function sameJson(a: unknown, b: unknown): boolean {
	if (a === b) return true;
	if (typeof a !== 'object' || typeof b !== 'object' || a === null || b === null) return false;
	if (Array.isArray(a) !== Array.isArray(b)) return false;
	const ka = Object.keys(a);
	const kb = Object.keys(b);
	if (ka.length !== kb.length) return false;
	const ob = b as Record<string, unknown>;
	const oa = a as Record<string, unknown>;
	return ka.every((k) => Object.hasOwn(ob, k) && sameJson(oa[k], ob[k]));
}

/** Whether `w` (as read back from text) opens with `k` to `seed`. */
function opensTo(w: unknown, k: WrapKey, seed: Uint8Array): boolean {
	let got: Bytes | null = null;
	try {
		if (!sameDerivation(w, k)) return false;
		got = unwrapWithKey(w, k);
		return equal(got, seed);
	} catch {
		return false;
	} finally {
		wipe(got);
	}
}

/** Run the Argon2id derivations for the copies being made, reporting overall progress. */
async function deriveAll(
	secrets: (string | null)[],
	params: KdfParams,
	onProgress?: Progress
): Promise<(WrapKey | null)[]> {
	const steps = Math.max(1, secrets.filter((s) => s !== null).length);
	let done = 0;
	const out: (WrapKey | null)[] = [];
	try {
		for (const s of secrets) {
			if (s === null) {
				out.push(null);
				continue;
			}
			const from = done++ / steps;
			out.push(await deriveWrapKey(s, params, undefined, (f) => onProgress?.(from + f / steps)));
		}
		return out;
	} catch (e) {
		for (const k of out) wipe(k?.key);
		throw e;
	}
}

// ---- New keys -----------------------------------------------------------------

/** New keys, not yet uploaded: `PUT /v1/me/keys` or `POST /v1/me/keys/replace` takes `upload`. */
export interface MadeKeys {
	keys: AccountKeys;
	upload: MyKeys;
	/** Shown to the person once; it opens the keys from anywhere. */
	recoveryCode: string;
}

/**
 * Make an account's keys (§15.2): a new seed, its keys and binding, and its
 * copies under a new recovery code and, unless `passphrase` is null, a
 * passphrase. Leave the passphrase out only where another copy the person
 * can open on this device is kept right after: Faro Ally's device copy or
 * a passkey copy (§15.3). Each copy is opened again from the text to be
 * uploaded before this returns.
 */
export async function makeAccountKeys(
	userId: string,
	instanceId: string,
	passphrase: string | null,
	onProgress?: Progress,
	params: KdfParams = DEFAULT_KDF,
	now = Date.now()
): Promise<MadeKeys> {
	const recoveryCode = generateRecoveryCode();
	const seed = newAccountSeed();
	const keys = accountKeysFromSeed(userId, seed);
	wipe(seed);
	let rc: WrapKey | null = null;
	let pw: WrapKey | null = null;
	try {
		[rc, pw] = await deriveAll([recoveryCode, passphrase], params, onProgress);
		const w: WrappedKeys = { v: WRAPPED_KEYS_VERSION, recovery: wrapWithKey(keys.seed, rc!) };
		if (pw) w.passphrase = wrapWithKey(keys.seed, pw);
		const text = wrappedKeysJson(w);
		const back = parseWrappedKeys(text);
		if (
			!opensTo(back.recovery, rc!, keys.seed) ||
			(pw && !opensTo(back.passphrase, pw, keys.seed)) ||
			(!pw && back.passphrase)
		) {
			throw new UnwrapError('unsupported', CHECK_FAILED);
		}
		const upload: MyKeys = {
			...accountPublicKeys(keys, instanceId, now),
			wrapped_keys: JSON.parse(text)
		};
		if (verifyAccountKeys(instanceId, userId, upload) !== null) {
			throw new UnwrapError('unsupported', CHECK_FAILED);
		}
		return { keys, upload, recoveryCode };
	} catch (e) {
		wipeAccountKeys(keys);
		throw e;
	} finally {
		wipe(rc?.key, pw?.key);
	}
}

// ---- Changing the copies --------------------------------------------------------

/** What to change. At least one must be set. */
export interface RewrapChoice {
	/**
	 * A passphrase to set or change to; null removes it (only together with
	 * `newRecovery`); left out, the passphrase copy is kept as it is.
	 */
	passphrase?: string | null;
	/** Make a new recovery code (the old one stops working). */
	newRecovery?: boolean;
	/** A passkey copy made and checked with `makePasskeyCopy` (passkey.ts). */
	addPasskey?: PasskeyCopy;
	/** The credential id (base64url) of a passkey copy to remove. */
	removePasskey?: string;
}

/** Why `choice` can't be made of `current`, or null. */
export function rewrapProblem(current: WrappedKeys, choice: RewrapChoice): string | null {
	const changesPassphrase = choice.passphrase !== undefined;
	if (!changesPassphrase && !choice.newRecovery && !choice.addPasskey && !choice.removePasskey) {
		return 'Nothing to change.';
	}
	if (choice.passphrase === null) {
		if (!current.passphrase) return 'Your keys have no passphrase to remove.';
		if (!choice.newRecovery) {
			return 'A passphrase is removed only together with a new recovery code.';
		}
	}
	const passkeys = current.passkeys ?? [];
	if (choice.removePasskey && !passkeys.some((c) => c.credential_id === choice.removePasskey)) {
		return 'That passkey has no copy of your keys.';
	}
	if (choice.addPasskey) {
		const bad = validatePasskeyCopy(choice.addPasskey);
		if (bad) return `That passkey copy can't be kept (${bad}).`;
		const kept = passkeys.filter((c) => c.credential_id !== choice.removePasskey);
		if (kept.some((c) => c.credential_id === choice.addPasskey!.credential_id)) {
			return 'That passkey already has a copy of your keys.';
		}
		if (kept.length >= MAX_PASSKEY_COPIES) {
			return `Your keys can have at most ${MAX_PASSKEY_COPIES} passkeys. Remove one first.`;
		}
	}
	return null;
}

/** A signed `KeyRewrap` ready to upload (`PUT /v1/me/keys/wrapped`), and what it holds. */
export interface Rewrapped {
	body: Signed<KeyRewrap>;
	/** The new copies, as read back from `body.wrapped_keys`. */
	wrapped: WrappedKeys;
	/** The new recovery code, if one was made: show it once. */
	recoveryCode: string | null;
}

/**
 * New copies of the unlocked `keys`, with `choice` made of `stored` (what
 * `GET /v1/me/keys` served), signed into a `KeyRewrap` (§15.3). Whatever
 * `choice` doesn't change is kept exactly as stored. Throws `UnwrapError`
 * when the stored keys aren't `keys`, or a copy doesn't check out, and an
 * `Error` with `rewrapProblem`'s sentence for a choice that can't be made.
 */
export async function planRewrap(
	keys: AccountKeys,
	stored: MyKeys,
	instanceId: string,
	choice: RewrapChoice,
	onProgress?: Progress,
	params: KdfParams = DEFAULT_KDF,
	now = Date.now()
): Promise<Rewrapped> {
	if (
		verifyAccountKeys(instanceId, keys.userId, stored) !== null ||
		!keysMatch(keys, stored.sign_pubkey, stored.enc_pubkey)
	) {
		throw new UnwrapError('unsupported', 'The keys on the server are not the ones you unlocked.');
	}
	const current = readWrappedKeys(stored.wrapped_keys);
	const problem = rewrapProblem(current, choice);
	if (problem) throw new Error(problem);

	const recoveryCode = choice.newRecovery ? generateRecoveryCode() : null;
	const newPassphrase = typeof choice.passphrase === 'string' ? choice.passphrase : null;
	let rc: WrapKey | null = null;
	let pw: WrapKey | null = null;
	try {
		[rc, pw] = await deriveAll([recoveryCode, newPassphrase], params, onProgress);
		const next: WrappedKeys = {
			v: WRAPPED_KEYS_VERSION,
			recovery: rc ? wrapWithKey(keys.seed, rc) : current.recovery
		};
		const passphrase: WrappedSecret | undefined = pw
			? wrapWithKey(keys.seed, pw)
			: choice.passphrase === null
				? undefined
				: current.passphrase;
		if (passphrase) next.passphrase = passphrase;
		const passkeys = (current.passkeys ?? []).filter(
			(c) => c.credential_id !== choice.removePasskey
		);
		if (choice.addPasskey) passkeys.push(choice.addPasskey);
		if (passkeys.length) next.passkeys = passkeys;

		// Read back the exact text to be signed and sent, and check each copy.
		const text = wrappedKeysJson(next);
		const back = parseWrappedKeys(text);
		const ok =
			(rc ? opensTo(back.recovery, rc, keys.seed) : sameJson(back.recovery, current.recovery)) &&
			(pw
				? opensTo(back.passphrase, pw, keys.seed)
				: choice.passphrase === null
					? !back.passphrase
					: sameJson(back.passphrase ?? null, current.passphrase ?? null)) &&
			sameJson(back.passkeys ?? [], passkeys);
		if (!ok) throw new UnwrapError('unsupported', CHECK_FAILED);

		const body = signWith(
			keys.signSeed,
			{
				instance_id: instanceId,
				account_id: keys.userId,
				sign_pubkey: b64(keys.signPk),
				issued_at_ms: now,
				wrapped_keys: text
			},
			keyRewrapSigningBytes
		);
		return { body, wrapped: back, recoveryCode };
	} finally {
		wipe(rc?.key, pw?.key);
	}
}
