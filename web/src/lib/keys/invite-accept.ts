// What an ally's client does with a private invitation link once the
// instance has stored the acceptance (docs/PROTOCOL.md §5.3). The link
// carried `m`, the member's signing key, and `s`, the link secret.
//
// 1. The key the instance serves for the member must be `m`. If it isn't,
//    the client stops (`checkInviter`) and takes the acceptance back
//    (`withdrawAcceptance`).
// 2. The client proves its own key to the member with `s`
//    (`makeInviteProof`).
// 3. It asks whether the member sent the link themself. That `m` matches
//    proves nothing by itself: an instance can send someone a link of its
//    own making, with its own key as `m`. Only a yes signs the ally's
//    endorsement of the member; anything else shows the safety code.
//
// No API calls here (the page makes them), so `npm test` can run it.

import { verifyAccountKeys, type AccountKeys, type AccountPublicKeys } from '../crypto/account.ts';
import { equal, unb64Fixed } from '../crypto/bytes.ts';
import { parseLinkSecret, type LinkProof } from '../crypto/link-proof.ts';
import type { InvitePrivate } from '../invite-link.ts';

/**
 * Whether the keys the instance serves for the member are the ones in the
 * link: the signing key byte for byte, with an encryption key bound to it.
 */
export function checkInviter(
	instanceId: string,
	memberId: string,
	own: InvitePrivate,
	served: AccountPublicKeys | null | undefined
): 'match' | 'mismatch' {
	try {
		if (!served || verifyAccountKeys(instanceId, memberId, served) !== null) return 'mismatch';
		return equal(unb64Fixed(served.sign_pubkey, 32), unb64Fixed(own.m, 32)) ? 'match' : 'mismatch';
	} catch {
		return 'mismatch';
	}
}

/** The ally's proof for the member, from the ally's own keys. */
export function makeInviteProof(
	keys: Pick<AccountKeys, 'userId' | 'signPk'>,
	instanceId: string,
	memberId: string,
	own: InvitePrivate
): LinkProof {
	const secret = parseLinkSecret(own.s);
	try {
		return secret.inviteProof(instanceId, memberId, keys.userId, keys.signPk);
	} finally {
		secret.forget();
	}
}

/**
 * Take back an acceptance after a mismatch, so that nothing goes on from it:
 * the member no longer sees this account waiting, and the ally's own pages
 * no longer offer a code to compare. `leave` is the request; best effort. A
 * link that is already gone counts as withdrawn.
 */
export async function withdrawAcceptance(
	leave: () => Promise<unknown>
): Promise<'withdrawn' | 'failed'> {
	try {
		await leave();
		return 'withdrawn';
	} catch (e) {
		return (e as { status?: unknown } | null)?.status === 404 ? 'withdrawn' : 'failed';
	}
}

/** What the page knows so far. */
export interface AcceptState {
	/** The link had `s` and `m`. */
	private: boolean;
	/** The member's served keys against the link; `failed`: they couldn't be fetched. */
	inviter: 'checking' | 'failed' | 'match' | 'mismatch';
	/** The proof on its way to the instance; `failed`: it isn't stored there. */
	proof: 'sending' | 'stored' | 'failed';
	/** This account already endorsed the member's served key. */
	verified: boolean;
	/** Whether the member sent the link themself, once answered. */
	answer: 'yes' | 'no' | 'unsure' | null;
}

/**
 * What the page shows after accepting:
 *
 * * `checking`: wait.
 * * `retry`: the member's keys couldn't be fetched; nothing is decided.
 * * `stop`: the link names another key. Nothing is sent or signed.
 * * `ask`: whether the member sent the link themself.
 * * `settled`: the ally has nothing to compare; the member approves next.
 * * `compare`: the safety code.
 */
export type AcceptStep = 'checking' | 'retry' | 'stop' | 'ask' | 'settled' | 'compare';

export function acceptStep(s: AcceptState): AcceptStep {
	if (!s.private) return 'compare';
	if (s.inviter === 'mismatch') return 'stop';
	if (s.inviter === 'failed') return 'retry';
	if (s.inviter === 'checking' || s.proof === 'sending') return 'checking';
	// Without the proof the member has to compare, so both do.
	if (s.proof === 'failed') return 'compare';
	if (s.verified) return 'settled';
	// A yes settles it only once the endorsement is signed (`verified`).
	return s.answer === null || s.answer === 'yes' ? 'ask' : 'compare';
}
