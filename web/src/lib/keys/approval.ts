// What approving an ally signs (docs/PROTOCOL.md §15.5): the member's
// `PersonEndorsement` of the ally and the next recipient list with the ally
// added, with exactly the signing key endorsed and the encryption key bound
// to it. The ally must be verified first: either this account already
// endorsed the signing key the instance serves for them (§15.4), or the
// member has just compared the code for that key. No API calls here
// (approve.ts sends it), so `npm test` can run it.

import {
	personStatus,
	verifyAccountKeys,
	type AccountKeys,
	type AccountPublicKeys
} from '../crypto/account.ts';
import type { PersonEndorsement, RecipientManifest, Signed } from '../crypto/proto.ts';
import { planNext } from './manifest-trust.ts';
import { CompareError, endorseCompared, safetyCodeWith } from './person.ts';

/** The pending ally being approved: who, and the keys the instance serves for them. */
export interface ApprovalTarget {
	ally_id: string;
	/** Their account keys as served (`AllyLink.ally_keys`). */
	ally_keys: AccountPublicKeys | null;
	/** The ally's display name, signed into the list (PROTOCOL.md §5.1). */
	display_name?: string;
}

/** The safety code from the unlocked keys and the ally's served keys, or null. */
export function codeForAlly(
	keys: AccountKeys | null,
	instanceId: string,
	ally: ApprovalTarget
): string | null {
	if (!keys) return null;
	return safetyCodeWith(keys, instanceId, ally.ally_id, ally.ally_keys);
}

/**
 * The list approving `ally` signs: `base` (the checked latest list, from
 * `ensureManifest`) plus the ally, with their served signing key and the
 * encryption key bound to it, named as the member sees them now. The other
 * allies are named as `names` says, by default the names `base` signed
 * (`namesToSign`). The page shows this before the member approves.
 */
export function approvalManifest(
	base: RecipientManifest,
	instanceId: string,
	ally: ApprovalTarget,
	names?: ReadonlyMap<string, string>,
	now?: number
): RecipientManifest {
	const k = ally.ally_keys;
	if (!k) throw new CompareError('The ally has no keys yet.');
	if (verifyAccountKeys(instanceId, ally.ally_id, k) !== null) {
		throw new CompareError(
			"The ally's keys don't check out, so they can't be approved. Tell the person who runs this instance."
		);
	}
	return planNext(
		base,
		{
			kind: 'add',
			ally: {
				ally_id: ally.ally_id,
				sign_pubkey: k.sign_pubkey,
				enc_pubkey: k.enc_pubkey,
				name: ally.display_name ?? ''
			}
		},
		names,
		now
	);
}

/** What `POST /v1/me/allies/{ally_id}/approve` takes, before the list is signed. */
export interface PlannedApproval {
	endorsement: Signed<PersonEndorsement>;
	/** Unsigned: signed and sent by `signAndSend`. */
	manifest: RecipientManifest;
	/** The endorsement is new: the member compared the code just now. */
	compared: boolean;
}

/**
 * The endorsement and list approving `ally` signs. `existing` is this
 * account's endorsement of the ally, if any (endorsements.svelte.ts); when
 * it verifies for the keys served now it is used as it is. Otherwise
 * `shown` must be the signing key whose code the member just compared and
 * confirmed (compared.ts, `keyToApprove`), and a new endorsement is signed
 * for it. Throws `CompareError` if the ally isn't verified either way.
 */
export function planApproval(
	keys: AccountKeys,
	instanceId: string,
	ally: ApprovalTarget,
	base: RecipientManifest,
	existing: Signed<PersonEndorsement> | null,
	shown: string | null,
	names?: ReadonlyMap<string, string>,
	now = Date.now()
): PlannedApproval {
	const served = ally.ally_keys;
	const status = personStatus(instanceId, keys.userId, keys.signPk, ally.ally_id, served, existing);
	if (status === 'bad_keys') {
		throw new CompareError(
			"The ally's keys don't check out, so they can't be approved. Tell the person who runs this instance."
		);
	}
	let endorsement: Signed<PersonEndorsement>;
	let compared = false;
	if (status === 'verified' && existing) {
		endorsement = existing;
	} else if (shown) {
		endorsement = endorseCompared(keys, instanceId, ally.ally_id, served, shown, now);
		compared = true;
	} else {
		throw new CompareError(
			status === 'keys_replaced'
				? 'This ally replaced their keys since you compared. Compare the new safety code with them first.'
				: 'Compare the safety code with this ally first.'
		);
	}
	const manifest = approvalManifest(base, instanceId, ally, names, now);
	const added = manifest.allies.find((a) => a.ally_id === ally.ally_id);
	// Exactly the key endorsed goes into the list.
	if (!added || added.sign_pubkey !== endorsement.subject_sign_pubkey) {
		throw new CompareError("The ally's keys changed. Compare the new safety code with them.");
	}
	return { endorsement, manifest, compared };
}
