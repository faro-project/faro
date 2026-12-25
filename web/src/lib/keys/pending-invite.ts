// An invitation being accepted across a sign-in.
//
// Accepting an ally invitation needs a session for the invited address, and
// the sign-in link arrives by email, often opening in a new tab. So the
// invitation page keeps the token in localStorage, with the address it is
// for, until the invitation is accepted, found invalid, put off ("Not now")
// or a week old. Only a sign-in with that address is sent back to it, so an
// old invitation can't take over every later sign-in in the browser (#250).
// The token alone is not enough to accept: the server also requires a
// session for the invited address.
//
// A link the member sent themself also carries their key and the link secret
// (invite-link.ts, PROTOCOL.md §5.3). They are kept with the token, in the
// same entry, and go when it goes. They never leave this browser.
//
// Group invitations (GROUPS.md §8.7) are kept the same way, under their own
// key. Looking one up needs a session for the invited address, so the page
// saves it before it knows whose it is (`email` null). It records the address
// once the server has answered for it, and clears it when the server says it
// isn't there, so it isn't offered to a sign-in with another address after
// that.

import { invitePrivate, type InvitePrivate } from '../invite-link.ts';
import { localStore } from '../storage.ts';

export type InviteKind = 'ally' | 'group';

const KEYS: Record<InviteKind, string> = {
	ally: 'faro.pendingInvite',
	group: 'faro.pendingGroupInvite'
};
const MAX_AGE_MS = 7 * 24 * 3600 * 1000;

export interface PendingInvite {
	token: string;
	/** The invited address; null if saved by an older version of the page. */
	email: string | null;
	/** What the member's own link added to the token, if it was one. */
	own?: InvitePrivate | null;
}

export function savePendingInvite(
	token: string,
	email: string | null,
	kind: InviteKind = 'ally',
	own: InvitePrivate | null = null
) {
	try {
		localStore()?.setItem(
			KEYS[kind],
			JSON.stringify({ token, email, saved_at: Date.now(), ...(own && { s: own.s, m: own.m }) })
		);
	} catch {
		// No storage: the person opens the invitation link again after signing in.
	}
}

export function pendingInvite(kind: InviteKind = 'ally'): PendingInvite | null {
	try {
		const raw = localStore()?.getItem(KEYS[kind]);
		if (!raw) return null;
		const v = JSON.parse(raw) as Record<string, unknown>;
		if (typeof v.token !== 'string' || typeof v.saved_at !== 'number') return null;
		if (Date.now() - v.saved_at > MAX_AGE_MS) {
			clearPendingInvite(kind);
			return null;
		}
		return {
			token: v.token,
			email: typeof v.email === 'string' ? v.email : null,
			own: invitePrivate(v.s, v.m)
		};
	} catch {
		return null;
	}
}

/** Whether `p` is an invitation for the account signed in as `email`. */
export function inviteIsFor(p: PendingInvite | null, email: string | null | undefined): boolean {
	return !!p?.email && !!email && p.email.toLowerCase() === email.toLowerCase();
}

/**
 * Whether the page may offer `p` to the account signed in as `email`: an
 * invitation for that address, or a group invitation whose address isn't
 * known yet (the invitation page settles it).
 */
export function inviteMayBeFor(p: PendingInvite | null, email: string | null | undefined): boolean {
	return !!p && (p.email === null ? !!email : inviteIsFor(p, email));
}

export function clearPendingInvite(kind: InviteKind = 'ally') {
	try {
		localStore()?.removeItem(KEYS[kind]);
	} catch {
		// Nothing to clear.
	}
}
