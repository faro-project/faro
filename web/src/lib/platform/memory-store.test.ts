// Faro Ally's store: read from memory, written through to the core, one
// account at a time. Run with `npm test`.

import assert from 'node:assert/strict';
import { test } from 'node:test';
import { MemoryStore } from './memory-store.ts';

type Write = [account: string, key: string, value: string | null];

function store() {
	const writes: Write[] = [];
	const s = new MemoryStore(async (account, key, value) => {
		writes.push([account, key, value]);
	});
	return { s, writes };
}

test('it reads what store_load answered, and nothing before', async () => {
	const { s, writes } = store();
	assert.equal(s.account, null);
	assert.equal(s.getItem('faro.verified.a.b'), null);
	s.setItem('ignored', 'x');
	await s.flush();
	assert.deepEqual(writes, [], 'nothing is written for no account');

	s.load('acct_a', { 'faro.verified.a.b': 'pk', odd: 42 });
	assert.equal(s.account, 'acct_a');
	assert.equal(s.getItem('faro.verified.a.b'), 'pk');
	assert.equal(s.getItem('odd'), null, 'a value that is not a string is dropped');
	assert.equal(s.length, 1);
	assert.equal(s.key(0), 'faro.verified.a.b');
	assert.equal(s.key(1), null);
});

test('writes are seen at once and reach the core in order', async () => {
	const { s, writes } = store();
	s.load('acct_a', {});
	s.setItem('k', '1');
	s.setItem('k', '2');
	assert.equal(s.getItem('k'), '2');
	await s.flush();
	assert.deepEqual(writes, [
		['acct_a', 'k', '1'],
		['acct_a', 'k', '2']
	]);
});

test('removing sends null, and only for a key that was there', async () => {
	const { s, writes } = store();
	s.load('acct_a', { k: 'v' });
	s.removeItem('k');
	s.removeItem('never');
	assert.equal(s.getItem('k'), null);
	s.load('acct_a', { a: '1', b: '2' });
	s.clear();
	assert.equal(s.length, 0);
	await s.flush();
	assert.deepEqual(writes, [
		['acct_a', 'k', null],
		['acct_a', 'a', null],
		['acct_a', 'b', null]
	]);
});

test("switching accounts shows only the new account's store, and writes go to it", async () => {
	const { s, writes } = store();
	s.load('acct_a', { 'faro.pendingInvite': 'a-invite' });
	s.setItem('only-a', 'x');
	s.load('acct_b', { 'faro.returnTo': 'b' });
	assert.equal(s.getItem('faro.pendingInvite'), null);
	assert.equal(s.getItem('only-a'), null);
	assert.equal(s.getItem('faro.returnTo'), 'b');
	s.setItem('only-b', 'y');
	await s.flush();
	assert.deepEqual(writes, [
		['acct_a', 'only-a', 'x'],
		['acct_b', 'only-b', 'y']
	]);
});

test('a failed write is logged, not thrown, and later writes still go', async () => {
	const writes: string[] = [];
	const errors: unknown[] = [];
	const log = console.error;
	console.error = (...a: unknown[]) => errors.push(a);
	try {
		const s = new MemoryStore(async (_account, key) => {
			if (key === 'bad') throw { code: 'too_large', message: 'value' };
			writes.push(key);
		});
		s.load('acct_a', {});
		s.setItem('bad', 'x');
		s.setItem('good', 'y');
		await s.flush();
		assert.deepEqual(writes, ['good']);
		assert.equal(errors.length, 1);
		assert.equal(s.getItem('bad'), 'x', 'this session still reads it');
	} finally {
		console.error = log;
	}
});
