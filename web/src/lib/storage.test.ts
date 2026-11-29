// Run with `npm test`.

import assert from 'node:assert/strict';
import { test } from 'node:test';
import { localStore } from './storage.ts';

function withLocalStorage(get: () => unknown, run: () => void) {
	const before = Object.getOwnPropertyDescriptor(globalThis, 'localStorage');
	Object.defineProperty(globalThis, 'localStorage', { configurable: true, get });
	try {
		run();
	} finally {
		if (before) Object.defineProperty(globalThis, 'localStorage', before);
		else delete (globalThis as { localStorage?: unknown }).localStorage;
	}
}

test('a store that is there is returned', () => {
	const fake = { getItem: () => null } as unknown as Storage;
	withLocalStorage(
		() => fake,
		() => assert.equal(localStore(), fake)
	);
});

test('no store, or one that throws, is null', () => {
	withLocalStorage(
		() => undefined,
		() => assert.equal(localStore(), null)
	);
	withLocalStorage(
		() => {
			throw new Error('SecurityError');
		},
		() => assert.equal(localStore(), null)
	);
});
