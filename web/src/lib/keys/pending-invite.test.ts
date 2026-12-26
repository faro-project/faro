// A pending invitation sends back only a sign-in with the invited address
// (#250), and what a private link added to the token shares its fate. Run with `npm test`.

import assert from 'node:assert/strict';
import { test } from 'node:test';
import { accountKeysFromSeed } from '../crypto/account.ts';
import { b64 } from '../crypto/bytes.ts';
import { makeLinkSecret } from '../crypto/link-proof.ts';
import {
	clearPendingInvite,
	inviteIsFor,
	pendingInvite,
	savePendingInvite
} from './pending-invite.ts';

test('a pending invitation is only for its own address', () => {
	const p = { token: 't', email: 'Pat@Example.org' };
	assert.ok(inviteIsFor(p, 'pat@example.org'));
	assert.ok(!inviteIsFor(p, 'sam@example.org'));
	assert.ok(!inviteIsFor(p, null));
	assert.ok(!inviteIsFor(null, 'pat@example.org'));
	// Saved by an older page, with no address: never redirects a sign-in.
	assert.ok(!inviteIsFor({ token: 't', email: null }, 'pat@example.org'));
});

test("the member's part of a private link is kept and cleared with the token", () => {
	const kept = new Map<string, string>();
	const before = Object.getOwnPropertyDescriptor(globalThis, 'localStorage');
	Object.defineProperty(globalThis, 'localStorage', {
		configurable: true,
		value: {
			getItem: (k: string) => kept.get(k) ?? null,
			setItem: (k: string, v: string) => void kept.set(k, v),
			removeItem: (k: string) => void kept.delete(k)
		}
	});
	try {
		const keys = accountKeysFromSeed('usr_sam', new Uint8Array(32).fill(1));
		const own = {
			s: makeLinkSecret(keys, { invite: 'pat@example.org' }, 'inst_a', 2_000, 1_000).toText(),
			m: b64(keys.signPk)
		};
		savePendingInvite('t', 'pat@example.org', 'ally', own);
		assert.deepEqual(pendingInvite(), { token: 't', email: 'pat@example.org', own });
		// All in the one entry, so nothing outlives the token.
		assert.equal(kept.size, 1);
		clearPendingInvite();
		assert.equal(kept.size, 0);

		// Another link takes the place of all of it.
		savePendingInvite('t', null, 'ally', own);
		savePendingInvite('t2', null);
		assert.deepEqual(pendingInvite(), { token: 't2', email: null, own: null });

		// Damaged or half there: no private part. Too old: nothing.
		const put = (v: object) =>
			kept.set('faro.pendingInvite', JSON.stringify({ token: 't', email: null, ...v }));
		put({ saved_at: Date.now(), s: own.s });
		assert.equal(pendingInvite()?.own, null);
		put({ saved_at: Date.now(), s: own.s, m: 'x' });
		assert.equal(pendingInvite()?.own, null);
		put({ saved_at: Date.now() - 8 * 24 * 3600 * 1000, ...own });
		assert.equal(pendingInvite(), null);
		assert.equal(kept.size, 0);
	} finally {
		if (before) Object.defineProperty(globalThis, 'localStorage', before);
		else Reflect.deleteProperty(globalThis, 'localStorage');
	}
});
