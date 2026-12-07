// The link /auth/verify offers for a sign-in Faro Ally asked for. Run with
// `npm test`.

import assert from 'node:assert/strict';
import { test } from 'node:test';
import { allySignInLink } from './ally-link.ts';

const TOKEN = 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJ0123-_6';

test('the instance goes in `i`, encoded, and the token in the fragment', () => {
	assert.equal(
		allySignInLink('https://faro.example.org', TOKEN),
		`faro-ally://signin?i=https%3A%2F%2Ffaro.example.org#t=${TOKEN}`
	);
});

test('an instance with a base path keeps it', () => {
	const link = allySignInLink('https://example.org/faro', TOKEN);
	assert.equal(link, `faro-ally://signin?i=https%3A%2F%2Fexample.org%2Ffaro#t=${TOKEN}`);
	const u = new URL(link);
	assert.equal(u.protocol, 'faro-ally:');
	assert.equal(u.searchParams.get('i'), 'https://example.org/faro');
	assert.equal(new URLSearchParams(u.hash.slice(1)).get('t'), TOKEN);
});

test("nothing in the instance's address can add a parameter or a fragment", () => {
	const link = allySignInLink('https://example.org/a?x=1&t=evil#t=evil', TOKEN);
	const u = new URL(link);
	assert.deepEqual([...u.searchParams.keys()], ['i']);
	assert.equal(u.searchParams.get('i'), 'https://example.org/a?x=1&t=evil#t=evil');
	assert.equal(u.hash, `#t=${TOKEN}`);
});
