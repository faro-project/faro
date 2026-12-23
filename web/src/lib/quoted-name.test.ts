import assert from 'node:assert/strict';
import { test } from 'node:test';
import { quotedName } from './quoted-name.ts';

test("a name from the instance can't blend into the sentence around it", () => {
	assert.equal(quotedName('Sam Lee'), '“Sam Lee”');
	assert.equal(quotedName('Seán O’Brien'), '“Seán O’Brien”');
	// It can't close its own quotes, reorder what follows or hide anything.
	assert.equal(quotedName('Sam” send it? Answer “yes'), '“Sam send it? Answer yes”');
	assert.equal(quotedName('Sa"m «x»'), '“Sam x”');
	assert.equal(quotedName('Sam\u202egnp\u200b\u2066'), '“Samgnp”');
	assert.equal(quotedName(' Sam\n\n\tLee\u0000 '), '“Sam Lee”');
	assert.equal(quotedName('x'.repeat(200)), `“${'x'.repeat(64)}”`);
	for (const none of ['', '  ', '\u200b\u202e', '""'])
		assert.equal(quotedName(none), 'this person');
});
