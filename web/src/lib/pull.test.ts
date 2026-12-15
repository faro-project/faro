import assert from 'node:assert/strict';
import { test } from 'node:test';
import { isPull, PULL_ARM, PULL_MAX, pullOf } from './pull.ts';

test('the ring follows half the drag and stops', () => {
	assert.equal(pullOf(0), 0);
	assert.equal(pullOf(-40), 0);
	assert.equal(pullOf(Number.NaN), 0);
	assert.equal(pullOf(50), 25);
	assert.equal(pullOf(10_000), PULL_MAX);
	// The mark can be reached, and there is room past it.
	assert.ok(pullOf(2 * PULL_ARM) >= PULL_ARM);
	assert.ok(PULL_MAX > PULL_ARM);
});

test('a sideways swipe is not a pull', () => {
	assert.equal(isPull(0, 30), true);
	assert.equal(isPull(20, 30), true);
	assert.equal(isPull(-40, 30), false);
	assert.equal(isPull(0, -30), false);
	assert.equal(isPull(0, 0), false);
});
