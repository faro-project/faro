// Run with `npm test`.

import assert from 'node:assert/strict';
import { test } from 'node:test';
import { REAUTH_MS, signInIsFresh } from './reauth.ts';

test('a sign-in is fresh for 10 minutes, and never when its time is unknown', () => {
	const at = 1_700_000_000_000;
	assert.equal(signInIsFresh(at, at), true);
	assert.equal(signInIsFresh(at, at + REAUTH_MS - 1), true);
	assert.equal(signInIsFresh(at, at + REAUTH_MS), false);
	assert.equal(signInIsFresh(0, at), false);
	// A clock behind the server's: still fresh, the server decides.
	assert.equal(signInIsFresh(at, at - 5_000), true);
});
