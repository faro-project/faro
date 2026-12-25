// What the Computers page does with a device waiting for approval
// (docs/PROTOCOL.md §5.3, "What follows from it").
//
// A device that enrolled with a link this account made can prove it: its
// link proof names its signing key, and only the member's own keys can check
// that. A valid proof stands in for comparing the fingerprint. Whether the
// page may then approve without asking depends on more, because the instance
// can show a proof again, or show an old recipient list:
//
// * the link must be one this page made and has not acted on;
// * it must not have expired longer ago than the page looks for the device;
// * the device's key must not be one the page already has an answer for: a
//   device that was approved, removed or called "Not mine", under this id or
//   another;
// * the list signed as the device's anchor must be exactly the one the page
//   showed beside the link (`mayApproveAlone`).
//
// The page keeps what it knows (`PageLinks`) in memory for its session, so
// after a reload the member is asked.

import type { AccountKeys } from '../crypto/account.ts';
import { sharedNonces, verifyEnrollProof } from '../crypto/link-proof.ts';
import { manifestRef, type ManifestRef, type RecipientManifest } from '../crypto/proto.ts';
import type { DeviceSummary } from '../types.ts';

/** What checking a proof needs of the unlocked keys. */
type Keys = Pick<AccountKeys, 'userId' | 'seed'>;
type Waiting = Pick<DeviceSummary, 'device_id' | 'sign_pubkey' | 'link_proof'>;
type Listed = Waiting & Pick<DeviceSummary, 'status'>;

/**
 * How long after its link expired a device is still approved without asking,
 * and how long the page goes on looking for one. A proof counts for longer
 * (`ENROLL_PROOF_GRACE_MS`), at a click.
 */
export const ALONE_GRACE_MS = 2 * 60 * 1000;

/** A link made on this page. */
export interface MadeLink {
	/** By this browser's clock. */
	expiresAtMs: number;
	/** The recipient list the page showed beside the link. */
	list: ManifestRef;
	/** Acted on: it approves nothing by itself any more. */
	spent: boolean;
}

/** What the page remembers. Never changed in place. */
export interface PageLinks {
	/** By nonce. */
	links: ReadonlyMap<string, MadeLink>;
	/** The keys (base64url) of devices the page already has an answer for. */
	answered: ReadonlySet<string>;
}

export const NO_LINKS: PageLinks = { links: new Map(), answered: new Set() };

/** A link was made, and `list` is shown beside it. */
export function linkMade(
	p: PageLinks,
	nonce: string,
	expiresAtMs: number,
	list: RecipientManifest
): PageLinks {
	const link = { expiresAtMs, list: manifestRef(list), spent: false };
	return { ...p, links: new Map(p.links).set(nonce, link) };
}

/** Never approve with this link by itself (again). */
export function spend(p: PageLinks, nonce: string | undefined): PageLinks {
	const link = nonce === undefined ? undefined : p.links.get(nonce);
	if (nonce === undefined || !link || link.spent) return p;
	return { ...p, links: new Map(p.links).set(nonce, { ...link, spent: true }) };
}

/**
 * The member or the page answered for this device: it was approved or
 * removed, or the member chose "Not mine". The link is spent, and the key is
 * never approved by itself again, whatever id the instance lists it under.
 */
export function answered(
	p: PageLinks,
	d: Pick<DeviceSummary, 'sign_pubkey' | 'link_proof'>
): PageLinks {
	const q = spend(p, d.link_proof?.nonce);
	if (q.answered.has(d.sign_pubkey)) return q;
	return { ...q, answered: new Set(q.answered).add(d.sign_pubkey) };
}

/** The instance's list came in: every device that isn't waiting is answered. */
export function listed(p: PageLinks, devices: readonly Listed[]): PageLinks {
	return devices.filter((d) => d.status !== 'pending_endorsement').reduce(answered, p);
}

/**
 * * `auto`: the proof is right for the key listed now, and its link was made
 *   on this page and not used yet. The page approves it by itself, if the
 *   list to sign is still the one it showed (`mayApproveAlone`).
 * * `one-click`: the proof is right, but the page may not act on it alone.
 *   The member is asked, with nothing to compare.
 * * `compare`: no proof, or one that doesn't count. The member compares the
 *   fingerprint.
 * * `locked`: there is a proof, and the keys that check it are locked.
 */
export type EnrollWay = 'auto' | 'one-click' | 'compare' | 'locked';

/**
 * Why a device that sent a proof is compared all the same:
 *
 * * `shared`: another waiting device has a proof with the same nonce. A code
 *   works once, so an honest instance never lists that.
 * * `swapped`: the nonce is of a link made on this page, and the proof isn't
 *   right for the key listed: the key, or the proof, was changed on the way.
 * * `expired`: right, but the link expired too long ago.
 * * `invalid`: wrong in some other way.
 */
export type CompareReason = 'shared' | 'swapped' | 'expired' | 'invalid';

export interface EnrollVerdict {
	way: EnrollWay;
	/** With `compare`, if the device sent a proof. */
	reason?: CompareReason;
	/** The page already had an answer for this key (`answered`). */
	again: boolean;
}

/** The verdict on each of `waiting`, by device id. */
export function enrollVerdicts(
	waiting: readonly Waiting[],
	keys: Keys | null,
	instanceId: string,
	page: PageLinks,
	now: number
): Map<string, EnrollVerdict> {
	const shared = sharedNonces(waiting);
	const verdict = (d: Waiting): Omit<EnrollVerdict, 'again'> => {
		const proof = d.link_proof;
		if (!proof) return { way: 'compare' };
		if (shared.has(proof.nonce)) return { way: 'compare', reason: 'shared' };
		if (!keys) return { way: 'locked' };
		const link = page.links.get(proof.nonce);
		const status = verifyEnrollProof(keys, instanceId, d.sign_pubkey, proof, now);
		if (status === 'expired') return { way: 'compare', reason: 'expired' };
		if (status !== 'valid') return { way: 'compare', reason: link ? 'swapped' : 'invalid' };
		const alone =
			!!link &&
			!link.spent &&
			now <= link.expiresAtMs + ALONE_GRACE_MS &&
			!page.answered.has(d.sign_pubkey);
		return { way: alone ? 'auto' : 'one-click' };
	};
	return new Map(
		waiting.map((d) => [
			d.device_id,
			{ ...verdict(d), again: page.answered.has(d.sign_pubkey) } as EnrollVerdict
		])
	);
}

/**
 * Whether the page may anchor the device that used `link` to `list` without
 * asking: only if `list` is exactly the one it showed beside the link. An
 * instance could otherwise serve an older list, one that still names an ally
 * the member removed, to a browser that never saw a newer one.
 */
export function mayApproveAlone(
	link: MadeLink | undefined,
	list: RecipientManifest,
	now: number
): boolean {
	if (!link || now > link.expiresAtMs + ALONE_GRACE_MS) return false;
	const got = manifestRef(list);
	return got.version === link.list.version && got.hash === link.list.hash;
}

/**
 * The key to sign for a device whose proof stood in for the comparison,
 * checked again at the moment of signing. `started` is the device as it was
 * when the approval began and `waiting` the devices that wait in the newest
 * list. The key and the link must still be the same ones, no other device may
 * have the same link, and the proof must still be right. Otherwise null, and
 * nothing may be signed: the instance changed something under the approval
 * (#226).
 */
export function provenKey(
	started: Waiting,
	waiting: readonly Waiting[],
	keys: Keys,
	instanceId: string,
	now: number
): string | null {
	const latest = waiting.find((d) => d.device_id === started.device_id);
	const nonce = started.link_proof?.nonce;
	if (
		!latest ||
		nonce === undefined ||
		latest.sign_pubkey !== started.sign_pubkey ||
		latest.link_proof?.nonce !== nonce ||
		sharedNonces(waiting).has(nonce)
	) {
		return null;
	}
	const status = verifyEnrollProof(keys, instanceId, latest.sign_pubkey, latest.link_proof, now);
	return status === 'valid' ? latest.sign_pubkey : null;
}
