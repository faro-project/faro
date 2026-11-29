// Run with `npm test`.

import assert from 'node:assert/strict';
import { test } from 'node:test';
import { isRandomToken, tokenFromHash } from './link-token.ts';

test('a token has the shape the server makes', () => {
	const t = 'A'.repeat(21) + '_-' + 'z9'.repeat(10);
	assert.equal(t.length, 43);
	assert.ok(isRandomToken(t));
	assert.ok(!isRandomToken(t.slice(1)));
	assert.ok(!isRandomToken(t + 'a'));
	assert.ok(!isRandomToken(t.slice(1) + '='));
	assert.ok(!isRandomToken(t.slice(1) + '+'));
	assert.ok(!isRandomToken(''));
});

test('the token comes from the fragment', () => {
	assert.equal(tokenFromHash('#token=abc_DEF-123'), 'abc_DEF-123');
	assert.equal(tokenFromHash('token=abc'), 'abc');
	assert.equal(tokenFromHash('#a=1&token=%20abc%20'), 'abc');
	assert.equal(tokenFromHash('#other=1'), '');
	assert.equal(tokenFromHash(''), '');
});
