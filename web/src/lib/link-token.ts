// The tokens emailed links and the setup log carry.

/** 32 random bytes, base64url without padding: what the server makes. */
const RANDOM_TOKEN = /^[A-Za-z0-9_-]{43}$/;

/**
 * Whether `t` has the shape of a token the server made (sign-in links, ally
 * invitations, the setup token): the same check as the server's
 * `tokens::is_token_shaped`. Group invitation links also accept a shorter
 * `invite_ref` (`isInviteToken` in `groups.ts`).
 */
export function isRandomToken(t: string): boolean {
	return RANDOM_TOKEN.test(t);
}

/** `#token=…` from a location hash, trimmed; `''` if there is none. */
export function tokenFromHash(hash: string): string {
	return (new URLSearchParams(hash.replace(/^#/, '')).get('token') ?? '').trim();
}
