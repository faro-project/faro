// A member's notes on their own activity (`PUT /v1/me/feed-notes`):
// resolved, which only they see, and an explanation, a message signed with
// their account key and sealed to them and their allies, that every reader
// checks here before showing it. Kept free of the DOM so `npm test` covers it.

import { openGroupMessage, verifyGroupMessage, type SealedGroupMessage } from '../crypto/group.ts';
import type { KeyTrust, MemberKey } from './verify.ts';

/** An explanation as this reader may show it. */
export type Explained =
	| { status: 'ok'; text: string; trust: KeyTrust; at?: number }
	/** The reader's keys are locked. */
	| { status: 'locked'; trust: KeyTrust; at?: number }
	/** Not sealed to this reader (an ally since), or it won't open. */
	| { status: 'unreadable'; trust: KeyTrust; at?: number }
	/** No member key to check it against yet. */
	| { status: 'unchecked'; at?: number }
	/** It isn't what the member signed for this item. */
	| { status: 'invalid'; reason: string; at?: number };

/**
 * Check `sealed`, served as the explanation of item `itemKey` in the feed of
 * `memberId`, against the member key, then open it as `me` with `secret`.
 */
export function readExplanation(
	sealed: SealedGroupMessage,
	itemKey: string,
	memberId: string,
	instanceId: string | null,
	memberKey: MemberKey | null,
	me: string,
	secret: Uint8Array | null,
	at?: number
): Explained {
	if (!memberKey || !instanceId) return { status: 'unchecked', at };
	const invalid = (reason: string): Explained => ({ status: 'invalid', reason, at });
	const bad = verifyGroupMessage(memberKey.pk, sealed);
	if (bad) return invalid(bad);
	const m = sealed.message;
	if (m.kind !== 'explanation') return invalid('it is another kind of message');
	if (m.author_id !== memberId) return invalid('it is from someone else');
	if (m.parent_id !== itemKey) return invalid('it is about another item');
	if (m.instance_id !== instanceId) return invalid('it is for another instance');
	const trust = memberKey.trust;
	if (!secret) return { status: 'locked', trust, at };
	if (m.author_id !== me && !m.recipients.some((r) => r.user_id === me)) {
		return { status: 'unreadable', trust, at };
	}
	try {
		const text = openGroupMessage(sealed, me, secret);
		return text === null ? { status: 'unreadable', trust, at } : { status: 'ok', text, trust, at };
	} catch {
		return { status: 'unreadable', trust, at };
	}
}
