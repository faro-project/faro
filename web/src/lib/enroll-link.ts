// Building the enrollment link the member hands to a new device.
//
// The link carries `m`, the fingerprint of the member's key, which the device
// checks the enrolling instance's member key against, and `s`, the link's
// secret (PROTOCOL.md §5.3), with which the device proves to the member's
// browser that it held the link. Both must come from the member's own browser
// alone: the server must not be able to choose or override either, and must
// never be sent `s`. So the final link is assembled here with `searchParams`; the
// server's `enroll_url` only supplies the instance URL (which may have a path
// prefix) and the code, after strict validation.

import { parseLinkSecret } from './crypto/link-proof.ts';

/** Crockford base32 one-time code, `XXXX-XXXX`. */
const CODE_RE = /^[0-9A-HJKMNP-TV-Z]{4}-[0-9A-HJKMNP-TV-Z]{4}$/;
const KEY_ID_RE = /^[0-9a-f]{16}$/;

/**
 * Builds `faro://enroll?i=<instance URL>&c=<code>&m=<member key id>&s=<secret>`
 * from the server's `enroll_url`, the member's key fingerprint and the link's
 * secret as text (`LinkSecret.toText`). With no secret (null) the link has no
 * `s`: for a command line, which other people on the computer can see. The server's link is
 * accepted only if it is a plain `faro://enroll` link with no fragment, no
 * `m` or `s`, one `i` and one `c`, and `i` is on this page's own origin. Throws an
 * Error with a message for the member otherwise.
 */
export function buildEnrollLink(
	pageOrigin: string,
	enrollUrl: string,
	memberKeyId: string,
	secret: string | null
): string {
	const bad = () => new Error('The server sent an unexpected enrollment link.');
	if (!KEY_ID_RE.test(memberKeyId)) {
		throw new Error('Your key fingerprint is not in the expected form.');
	}
	// Throws unless it is exactly what a device will read.
	if (secret !== null) parseLinkSecret(secret).forget();
	if (enrollUrl.includes('#')) throw bad();
	let src: URL;
	try {
		src = new URL(enrollUrl);
	} catch {
		throw bad();
	}
	if (src.protocol !== 'faro:' || src.hostname !== 'enroll') throw bad();
	const is = src.searchParams.getAll('i');
	const cs = src.searchParams.getAll('c');
	if (src.searchParams.has('m') || src.searchParams.has('s')) throw bad();
	if (is.length !== 1 || cs.length !== 1) throw bad();
	if (!CODE_RE.test(cs[0])) throw bad();
	let inst: URL;
	try {
		inst = new URL(is[0]);
	} catch {
		throw bad();
	}
	if (
		(inst.protocol !== 'https:' && inst.protocol !== 'http:') ||
		inst.origin !== pageOrigin ||
		inst.username ||
		inst.password ||
		is[0].includes('#') ||
		is[0].includes('?')
	) {
		throw bad();
	}
	const link = new URL('faro://enroll');
	link.searchParams.set('i', inst.href);
	link.searchParams.set('c', cs[0]);
	link.searchParams.set('m', memberKeyId);
	if (secret !== null) link.searchParams.set('s', secret);
	return link.toString();
}
