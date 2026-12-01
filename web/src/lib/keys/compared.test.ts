// A tick on a fingerprint or safety code counts only for the key it was
// given for (#226). Run with `npm test`.

import assert from 'node:assert/strict';
import { test } from 'node:test';
import { beginReview, isTicked, keyChanged, keyToApprove, setTick } from './compared.ts';

const A = 'key-a';
const B = 'key-b';

test('a tick approves the key it was given for', () => {
	let r = beginReview('dev_1', A);
	assert.equal(keyToApprove(r, A), null, 'nothing before the tick');
	r = setTick(r, true, A);
	assert.ok(isTicked(r, A));
	assert.equal(keyToApprove(r, A), A);
	assert.equal(keyChanged(r, A), false);
	r = setTick(r, false, A);
	assert.equal(keyToApprove(r, A), null);
});

test('a key swapped after the tick clears it and is not approved', () => {
	// The member compared A and ticked; the next poll lists B.
	let r = setTick(beginReview('dev_1', A), true, A);
	assert.equal(isTicked(r, B), false, 'the box shows unticked for the new key');
	assert.equal(keyToApprove(r, B), null, 'neither A nor B is signed');
	assert.equal(keyChanged(r, B), true, 'and the page warns');
	// Comparing again and ticking for B approves B, still with the warning.
	r = setTick(r, true, B);
	assert.equal(keyToApprove(r, B), B);
	assert.equal(keyChanged(r, B), true);
});

test('a key swapped before the tick is warned about', () => {
	// Review started on A; the member sees and ticks B.
	const r = setTick(beginReview('dev_1', A), true, B);
	assert.equal(keyToApprove(r, B), B);
	assert.equal(keyChanged(r, B), true);
});

test('no key, no tick', () => {
	let r = beginReview('aly_1', null);
	r = setTick(r, true, null);
	assert.equal(isTicked(r, null), false);
	assert.equal(keyToApprove(r, null), null);
	assert.equal(keyChanged(r, null), false);
	assert.equal(keyToApprove(null, A), null);
	// A key that appears later (the ally accepted again) is a change.
	assert.equal(keyChanged(r, A), true);
});
