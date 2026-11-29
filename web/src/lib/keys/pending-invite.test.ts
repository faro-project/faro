// A pending invitation sends back only a sign-in with the invited address
// (#250). Run with `npm test`.

import assert from 'node:assert/strict';
import { test } from 'node:test';
import { inviteIsFor } from './pending-invite.ts';

test('a pending invitation is only for its own address', () => {
	const p = { token: 't', email: 'Pat@Example.org' };
	assert.ok(inviteIsFor(p, 'pat@example.org'));
	assert.ok(!inviteIsFor(p, 'sam@example.org'));
	assert.ok(!inviteIsFor(p, null));
	assert.ok(!inviteIsFor(null, 'pat@example.org'));
	// Saved by an older page, with no address: never redirects a sign-in.
	assert.ok(!inviteIsFor({ token: 't', email: null }, 'pat@example.org'));
});
