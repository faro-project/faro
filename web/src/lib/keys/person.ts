// Whether a person is verified for the signed-in account (docs/PROTOCOL.md
// §15.4), from the account's own endorsements. When two people compare
// their safety code (over their two signing keys, one code for the pair)
// and it matches, each signs a `PersonEndorsement` of the other's signing
// key. A person is verified when this account's endorsement of them
// verifies under its own key and names the signing key the instance serves
// for them now, and the encryption key served with it is bound to it.
//
// The record replaces version 1's note in one browser's localStorage
// (verified.ts): it is kept by the instance, signed, so every device of the
// person sees the same. No API calls here (endorsements.svelte.ts makes
// them), so `npm test` can run it.

import {
	endorsePerson,
	personStatus,
	verifyAccountKeys,
	type AccountKeys,
	type AccountPublicKeys,
	type PersonStatus
} from '../crypto/account.ts';
import { unb64 } from '../crypto/bytes.ts';
import { safetyCode } from '../crypto/keys.ts';
import {
	personEndorsementSigningBytes,
	validatePersonEndorsement,
	verifySigned,
	type PersonEndorsement,
	type Signed
} from '../crypto/proto.ts';

export type { PersonStatus };

/**
 * How a person's keys look to the pages: `verified`, `changed` (they
 * replaced their keys since this account compared: show the new code), or
 * `unverified` (never compared, or their keys don't check out).
 */
export type Verification = 'verified' | 'changed' | 'unverified';

export function verificationOf(s: PersonStatus | null): Verification {
	return s === 'verified' ? 'verified' : s === 'keys_replaced' ? 'changed' : 'unverified';
}

/**
 * This account's endorsement of `person` in `list`, if there is one: the
 * newest naming `me` as signer and `person` as subject. Nothing is checked
 * here; `personStatus` checks it.
 */
export function endorsementOf(
	list: readonly Signed<PersonEndorsement>[] | null | undefined,
	me: string,
	person: string
): Signed<PersonEndorsement> | null {
	let best: Signed<PersonEndorsement> | null = null;
	for (const e of list ?? []) {
		if (!e || typeof e !== 'object' || e.signer_id !== me || e.subject_id !== person) continue;
		if (!best || e.endorsed_at_ms > best.endorsed_at_ms) best = e;
	}
	return best;
}

/** `personStatus` for `person`, whose keys the instance serves as `served`. */
export function statusOf(
	instanceId: string,
	keys: AccountKeys,
	person: string,
	served: AccountPublicKeys | null | undefined,
	list: readonly Signed<PersonEndorsement>[] | null | undefined
): PersonStatus {
	return personStatus(
		instanceId,
		keys.userId,
		keys.signPk,
		person,
		served,
		endorsementOf(list, keys.userId, person)
	);
}

/**
 * The signing key (base64url) this account endorsed for `person`, from an
 * endorsement that verifies under its own key and names this instance, or
 * null. What a feed's items are checked against: the key compared, even
 * when the instance now serves another (feed/verify.ts, `allyMemberKey`).
 */
export function endorsedKey(
	instanceId: string,
	keys: AccountKeys,
	person: string,
	list: readonly Signed<PersonEndorsement>[] | null | undefined
): string | null {
	const e = endorsementOf(list, keys.userId, person);
	if (
		!e ||
		validatePersonEndorsement(e) !== null ||
		e.instance_id !== instanceId ||
		!verifySigned(keys.signPk, e, personEndorsementSigningBytes)
	) {
		return null;
	}
	return e.subject_sign_pubkey;
}

/**
 * The safety code this account and `person` compare: over the two signing
 * keys (§15.4). Null unless the keys served for them check out (the binding
 * verifies under the signing key), since a code over keys that don't is
 * nothing to compare.
 */
export function safetyCodeWith(
	keys: AccountKeys,
	instanceId: string,
	person: string,
	served: AccountPublicKeys | null | undefined
): string | null {
	if (!served || verifyAccountKeys(instanceId, person, served) !== null) return null;
	return safetyCode(keys.signPk, unb64(served.sign_pubkey));
}

/** A comparison that can't be recorded. */
export class CompareError extends Error {
	constructor(message: string) {
		super(message);
		this.name = 'CompareError';
	}
}

/**
 * Sign this account's endorsement of `person` once they said the codes
 * match. `shown` is the signing key whose code was on screen when they
 * said so (keys/compared.ts, `keyToApprove`); it must still be the one the
 * instance serves, with a binding that checks out.
 */
export function endorseCompared(
	keys: AccountKeys,
	instanceId: string,
	person: string,
	served: AccountPublicKeys | null | undefined,
	shown: string | null,
	now = Date.now()
): Signed<PersonEndorsement> {
	if (!served) throw new CompareError("They have no keys yet, so there's nothing to compare.");
	if (verifyAccountKeys(instanceId, person, served) !== null) {
		throw new CompareError(
			"Their keys don't check out, so they can't be verified. Tell the person who runs this instance."
		);
	}
	if (!shown || shown !== served.sign_pubkey) {
		throw new CompareError(
			'Their keys changed while you were comparing. Compare the new code before you confirm.'
		);
	}
	return endorsePerson(keys, instanceId, person, shown, now);
}
