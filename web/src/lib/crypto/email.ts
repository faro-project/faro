// Email addresses in the one form the instance stores and compares: a port
// of `faro_proto::email::normalize_email`. The secret of an invitation link
// names the invited address in this form (docs/PROTOCOL.md §5.3), so the two
// have to agree: the shared vectors (`emails`) check it. Where a browser's
// Unicode tables differ from Rust's for an exotic address, the link's proof
// doesn't check out and the two people compare the safety code.

import { utf8 } from './bytes.ts';

/** Trimmed and lowercased, or null if the instance would refuse it. */
export function normalizeEmail(input: string): string | null {
	if (!input.isWellFormed()) return null;
	// Not `trim()`, whose idea of white space isn't Unicode's.
	const e = input.replace(/^\p{White_Space}+|\p{White_Space}+$/gu, '').toLowerCase();
	if (utf8(e).length > 254 || /[\p{White_Space}\p{Cc}]/u.test(e)) return null;
	const at = e.lastIndexOf('@');
	if (at < 1) return null;
	const local = e.slice(0, at);
	const domain = e.slice(at + 1);
	if (utf8(local).length > 64 || local.includes('@')) return null;
	if (domain.length < 3 || !domain.includes('.') || !/^[a-z0-9.-]+$/.test(domain)) return null;
	if (domain.startsWith('.') || domain.endsWith('.') || domain.includes('..')) return null;
	return e;
}
