// What the Computers page does with a device waiting for approval
// (docs/PROTOCOL.md §5.3, "What follows from it").
//
// A device that enrolled with a link this account made can prove it: its
// link proof names its signing key, and only the member's own keys can check
// that. A valid proof stands in for comparing the fingerprint. Whether the
// page may then approve without asking depends on one more thing, because
// the instance can show a proof again (a device the member has since
// removed, say): the link's nonce must be one this page made and has not
// used yet. The page keeps those nonces in memory and drops each one as soon
// as it acts on it, so one link approves at most one device by itself.

import { verifyEnrollProof } from '../crypto/link-proof.ts';
import type { AccountKeys } from '../crypto/account.ts';
import type { DeviceSummary } from '../types.ts';

/** What checking a proof needs of the unlocked keys. */
type Keys = Pick<AccountKeys, 'userId' | 'seed'>;
type Waiting = Pick<DeviceSummary, 'device_id' | 'sign_pubkey' | 'link_proof'>;

/**
 * * `auto`: the proof is right for the key listed now, and its link was made
 *   on this page and not used yet. The page approves it by itself.
 * * `one-click`: the proof is right, but the link is not one of this page's
 *   unused ones. The member is asked, with nothing to compare.
 * * `compare`: no proof, an expired one, or one that isn't right for this
 *   key. The member compares the fingerprint.
 * * `locked`: there is a proof, and the keys that check it are locked.
 */
export type EnrollVerdict = 'auto' | 'one-click' | 'compare' | 'locked';

export function enrollVerdict(
	d: Waiting,
	keys: Keys | null,
	instanceId: string,
	/** The nonces of the links this page made and has not used. */
	unused: ReadonlySet<string>,
	now: number
): EnrollVerdict {
	const proof = d.link_proof;
	if (!proof) return 'compare';
	if (!keys) return 'locked';
	if (verifyEnrollProof(keys, instanceId, d.sign_pubkey, proof, now) !== 'valid') return 'compare';
	return unused.has(proof.nonce) ? 'auto' : 'one-click';
}

/**
 * The key to sign for a device whose proof stood in for the comparison,
 * checked again at the moment of signing. `started` is the device as it was
 * when the approval began and `latest` as the newest list has it. The key
 * and the link must still be the same ones, and the proof must still be
 * right. Otherwise null, and nothing may be signed: the instance changed
 * something under the approval (#226).
 */
export function provenKey(
	started: Waiting,
	latest: Waiting | undefined,
	keys: Keys,
	instanceId: string,
	now: number
): string | null {
	if (
		!latest ||
		latest.device_id !== started.device_id ||
		latest.sign_pubkey !== started.sign_pubkey ||
		latest.link_proof?.nonce !== started.link_proof?.nonce
	) {
		return null;
	}
	const status = verifyEnrollProof(keys, instanceId, latest.sign_pubkey, latest.link_proof, now);
	return status === 'valid' ? latest.sign_pubkey : null;
}
