// What approving an ally signs (docs/PROTOCOL.md §5.1): the member's
// `PersonEndorsement` of the ally and the next recipient list with the ally
// added, with exactly the signing key endorsed and the encryption key bound
// to it. The ally must be verified first: either this account already
// endorsed the signing key the instance serves for them (§5.2), or the
// member has just compared the code for that key, or the ally proved that
// key with the private link the member sent (§5.3) and the member said to go
// ahead. No API calls here (approve.ts sends it), so `npm test` can run it.

import {
	personStatus,
	verifyAccountKeys,
	type AccountKeys,
	type AccountPublicKeys
} from '../crypto/account.ts';
import { sharedNonces, verifyInviteProof, type LinkProof } from '../crypto/link-proof.ts';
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
	/** Their address, as the instance serves it: the link must have been made for it. */
	email?: string;
	/** Their proof that they held the member's private link (`AllyLink.link_proof`). */
	link_proof?: LinkProof | null;
	/** Set when the link replaced one approved for other keys (`AllyLink.rekeyed_at_ms`). */
	rekeyed_at_ms?: number | null;
}

/**
 * How the member approves a waiting ally:
 *
 * * `link`: the ally proved the key served now with the private link the
 *   member sent, so there is no code to compare.
 * * `unlock`: there is a proof, and only the unlocked keys can check it.
 * * `compare`: compare the safety code. Also when a proof has expired or is
 *   wrong (a link made for another address, say), whenever the ally is known
 *   to have replaced their keys, and when someone else who waits has a proof
 *   from the same link.
 */
export type ApprovalWay = 'link' | 'unlock' | 'compare';

/** What else the page knows when it decides. */
export interface ApprovalContext {
	/**
	 * The member's latest signed list, once checked. If it names this ally
	 * with another signing key, the member approved that key once.
	 */
	base?: RecipientManifest | null;
	/** Everyone who waits, this ally included. */
	waiting?: readonly ApprovalTarget[];
}

/**
 * Whether someone else among `waiting` has a proof from the same link as
 * `ally`. One link admits one person, so an honest instance never lists
 * that: something is wrong, and neither is approved on their proof.
 */
export function linkShared(
	ally: Pick<ApprovalTarget, 'link_proof'>,
	waiting: readonly Pick<ApprovalTarget, 'link_proof'>[]
): boolean {
	return !!ally.link_proof && sharedNonces(waiting).has(ally.link_proof.nonce);
}

/** Whether `base` names this ally with another signing key than the one served now. */
export function listedWithOtherKey(
	ally: ApprovalTarget,
	base: RecipientManifest | null | undefined
): boolean {
	const listed = base?.allies.find((a) => a.ally_id === ally.ally_id);
	return !!listed && listed.sign_pubkey !== ally.ally_keys?.sign_pubkey;
}

/** `existing` is this account's endorsement of the ally, if any. */
export function approvalWay(
	keys: AccountKeys | null,
	instanceId: string | null | undefined,
	ally: ApprovalTarget,
	existing: Signed<PersonEndorsement> | null,
	context: ApprovalContext = {},
	now = Date.now()
): ApprovalWay {
	const served = ally.ally_keys;
	if (!ally.link_proof || !served || ally.rekeyed_at_ms) return 'compare';
	if (linkShared(ally, context.waiting ?? []) || listedWithOtherKey(ally, context.base)) {
		return 'compare';
	}
	if (!keys || !instanceId) return 'unlock';
	const status = personStatus(instanceId, keys.userId, keys.signPk, ally.ally_id, served, existing);
	// `bad_keys`: the encryption key isn't theirs. `keys_replaced`: the
	// member compared other keys once, so the page says so and shows the code.
	if (status === 'bad_keys' || status === 'keys_replaced') return 'compare';
	const proof = verifyInviteProof(
		keys,
		instanceId,
		ally.ally_id,
		ally.email ?? '',
		served.sign_pubkey,
		ally.link_proof,
		now
	);
	return proof === 'valid' ? 'link' : 'compare';
}

/**
 * What the member confirmed: the signing key whose code they compared
 * (compared.ts, `keyToApprove`), or `BY_LINK`, the private link alone.
 */
export type Confirmed = string | typeof BY_LINK;
export const BY_LINK = Symbol('approved by the private link');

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
	/** The endorsement is new, and the member compared the code just now. */
	compared: boolean;
}

/**
 * The endorsement and list approving `ally` signs. `existing` is this
 * account's endorsement of the ally, if any (endorsements.svelte.ts); when
 * it verifies for the keys served now it is used as it is. Otherwise
 * `shown` must be the signing key whose code the member just compared and
 * confirmed (compared.ts, `keyToApprove`), or `BY_LINK` when they approve on
 * the ally's link proof, which is checked again here against the very key
 * being signed. A new endorsement is signed for that key. Throws
 * `CompareError` if the ally isn't verified any of these ways.
 */
export function planApproval(
	keys: AccountKeys,
	instanceId: string,
	ally: ApprovalTarget,
	base: RecipientManifest,
	existing: Signed<PersonEndorsement> | null,
	shown: Confirmed | null,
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
	} else if (shown === BY_LINK) {
		if (!served || approvalWay(keys, instanceId, ally, existing, { base }, now) !== 'link') {
			throw new CompareError(
				"The private link doesn't prove this ally's keys any more. Compare the safety code with them instead."
			);
		}
		endorsement = endorseCompared(keys, instanceId, ally.ally_id, served, served.sign_pubkey, now);
	} else if (shown) {
		endorsement = endorseCompared(keys, instanceId, ally.ally_id, served, shown, now);
		compared = true;
	} else {
		throw new CompareError(
			status === 'keys_replaced'
				? 'This ally replaced their keys since you checked them. Compare the new safety code with them first.'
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
