// The private invitation link a member sends an ally themself
// (docs/PROTOCOL.md §5.3): `<instance>/invite#token=…&s=<secret>&m=<key>`.
//
// The instance makes the token. The member's own browser adds `s`, the link
// secret, and `m`, the member's whole signing key, and the instance must
// never be sent `s` or be able to choose either. So the final link is put
// together here, from the origin, path and token of the instance's
// `invite_url` after strict validation, and nothing in this file repeats a
// link or a secret in an error message.

import { unb64Fixed } from './crypto/bytes.ts';
import { parseLinkSecret } from './crypto/link-proof.ts';
import { isRandomToken, tokenFromHash } from './link-token.ts';

/** What the member's browser added to an invitation link, as text. */
export interface InvitePrivate {
	/** The link secret, `LINK_SECRET_TEXT_LEN` characters. */
	s: string;
	/** The member's 32-byte signing key, base64url. */
	m: string;
}

/** `s` and `m` if both have the right shape, otherwise null. */
export function invitePrivate(s: unknown, m: unknown): InvitePrivate | null {
	if (typeof s !== 'string' || typeof m !== 'string') return null;
	try {
		parseLinkSecret(s).forget();
		unb64Fixed(m, 32);
		return { s, m };
	} catch {
		return null;
	}
}

/** A path ending in `/invite`, plainly written, under any prefix the instance has. */
const INVITE_PATH = /^(?:\/[A-Za-z0-9._~-]+)*\/invite$/;

/**
 * Builds the private link from the instance's `invite_url`, the link secret
 * and the member's signing key (base64url). The instance's link is accepted
 * only if it is on this page's own origin, at `/invite`, with no query and
 * a fragment that is exactly one well-formed `token`: an `s` or an `m` it
 * supplies is refused. Throws an Error with a message for the member
 * otherwise.
 */
export function buildInviteLink(pageOrigin: string, inviteUrl: string, own: InvitePrivate): string {
	const bad = () => new Error('The server sent an unexpected invitation link.');
	if (!invitePrivate(own.s, own.m)) {
		throw new Error('Your part of the link is not in the expected form.');
	}
	const at = inviteUrl.indexOf('#');
	const fragment = at < 0 ? '' : inviteUrl.slice(at + 1);
	const token = fragment.startsWith('token=') ? fragment.slice('token='.length) : '';
	if (!isRandomToken(token)) throw bad();
	let url: URL;
	try {
		url = new URL(inviteUrl.slice(0, at));
	} catch {
		throw bad();
	}
	if (
		(url.protocol !== 'https:' && url.protocol !== 'http:') ||
		url.origin !== pageOrigin ||
		url.username ||
		url.password ||
		inviteUrl.includes('?') ||
		!INVITE_PATH.test(url.pathname)
	) {
		throw bad();
	}
	return `${url.origin}${url.pathname}#token=${token}&s=${own.s}&m=${own.m}`;
}

/** What an invitation link's fragment carries. */
export interface InviteFragment {
	/** `''` if there is none; not checked (`isRandomToken`). */
	token: string;
	/**
	 * The member's part. Null if the link has none, or if either half is
	 * missing, repeated or damaged: the two people then compare the safety
	 * code, as with an emailed invitation.
	 */
	own: InvitePrivate | null;
}

/** Read the fragment of an invitation link (`location.hash`). */
export function parseInviteFragment(hash: string): InviteFragment {
	const p = new URLSearchParams(hash.replace(/^#/, ''));
	const once = (k: string) => {
		const all = p.getAll(k);
		return all.length === 1 ? all[0] : null;
	};
	return { token: tokenFromHash(hash), own: invitePrivate(once('s'), once('m')) };
}
