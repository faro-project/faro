// Passkey copies of the account seed (docs/PROTOCOL.md §15.9): the part
// that needs no browser. The WebAuthn requests are in keys/webauthn.ts,
// which nothing here imports, so `npm test` can run this. What the browser
// does with the 32-byte `prf.results.first` (`out`) is here: lock the seed
// under it, check the copy opens, and say what to ask the authenticator for.
//
// A copy is added to (or removed from) `wrapped_keys` by a `KeyRewrap`
// (wrapping.ts), so only someone holding the keys can add one. It unlocks
// keys for someone who is already signed in; it is not a way to sign in.

import type { AccountKeys } from '../crypto/account.ts';
import { b64, equal, randomBytes, unb64, wipe, type Bytes } from '../crypto/bytes.ts';
import { UnwrapError } from '../crypto/passphrase.ts';
import {
	MAX_PASSKEY_LABEL_CHARS,
	openPasskeyCopy,
	sealPasskeyCopy,
	type PasskeyCopy,
	type WrappedKeys
} from '../crypto/wrapped.ts';

/** A fresh PRF salt for a new copy: 32 random bytes (`prf.evalByCredential[id].first`). */
export function newPrfSalt(): Bytes {
	return randomBytes(32);
}

/** Why a label can't be used for a passkey copy, or null. */
export function passkeyLabelProblem(label: string): string | null {
	if ([...label].length > MAX_PASSKEY_LABEL_CHARS) {
		return `Use at most ${MAX_PASSKEY_LABEL_CHARS} characters.`;
	}
	return null;
}

/**
 * Lock the unlocked keys' seed under a passkey's PRF output, then open the
 * copy again with the same output and check it holds the seed (§15.3: it
 * can't be opened later without asking the person). `credentialId` is the
 * raw credential id, `prfSalt` the salt the output was asked for with.
 * `prfOutput` is the caller's to wipe.
 */
export function makePasskeyCopy(
	keys: AccountKeys,
	instanceId: string,
	credentialId: Uint8Array,
	prfSalt: Uint8Array,
	prfOutput: Uint8Array,
	label: string,
	now = Date.now()
): PasskeyCopy {
	const bad = passkeyLabelProblem(label);
	if (bad) throw new Error(bad);
	const copy = sealPasskeyCopy(
		keys.seed,
		prfOutput,
		instanceId,
		keys.userId,
		credentialId,
		prfSalt,
		label.trim(),
		now
	);
	let back: Bytes | null = null;
	try {
		back = openPasskeyCopy(copy, prfOutput, instanceId, keys.userId);
		if (!equal(back, keys.seed)) throw new Error('mismatch');
	} catch {
		throw new UnwrapError(
			'unsupported',
			"The passkey copy didn't open to your keys, so it was not kept. Try again."
		);
	} finally {
		wipe(back);
	}
	return copy;
}

/** What to ask the authenticators for to open one of `w`'s passkey copies. */
export interface PasskeyAsk {
	/** Raw credential ids, for `allowCredentials`. */
	credentialIds: Bytes[];
	/** For `prf.evalByCredential`: base64url credential id to `{ first: salt }`. */
	evalByCredential: Record<string, { first: Bytes }>;
}

/**
 * The request that opens any of `w`'s passkey copies (§15.9): every copy's
 * credential, each with its own salt. Null when there are none.
 */
export function passkeyAsk(w: WrappedKeys): PasskeyAsk | null {
	const copies = w.passkeys ?? [];
	if (copies.length === 0) return null;
	const ask: PasskeyAsk = { credentialIds: [], evalByCredential: {} };
	for (const c of copies) {
		const id = unb64(c.credential_id);
		ask.credentialIds.push(id);
		// Keyed by the canonical base64url of the id, as WebAuthn expects.
		ask.evalByCredential[b64(id)] = { first: unb64(c.prf_salt) };
	}
	return ask;
}

/** The passkey copies of `w`, for Settings: label, when added, and the id to remove one by. */
export function passkeyList(
	w: WrappedKeys
): { credentialId: string; label: string; addedAtMs: number }[] {
	return (w.passkeys ?? []).map((c) => ({
		credentialId: c.credential_id,
		label: c.label,
		addedAtMs: c.added_at_ms
	}));
}
