// How long keys stay unlocked (idle-lock.ts): the default, what each place
// offers, and that a stored value nobody offered is never used. Run with
// `npm test`.

import assert from 'node:assert/strict';
import { afterEach, test } from 'node:test';
import { installStore } from '../storage.ts';
import {
	DEFAULT_IDLE_LOCK,
	idleLockChoices,
	idleLockEnding,
	idleLockLabel,
	idleLockMs,
	parseIdleLock,
	readIdleLock,
	saveIdleLock
} from './idle-lock.ts';

/** A Storage with just what the module uses. */
function fakeStore(): Storage {
	const m = new Map<string, string>();
	return {
		getItem: (k: string) => m.get(k) ?? null,
		setItem: (k: string, v: string) => void m.set(k, v),
		removeItem: (k: string) => void m.delete(k),
		get length() {
			return m.size;
		}
	} as unknown as Storage;
}

afterEach(() => installStore(() => null));

test('thirty minutes unless something else was chosen', () => {
	assert.equal(DEFAULT_IDLE_LOCK, 30);
	for (const raw of [null, undefined, '', 'nonsense', '0', '-30', '31', '1e9', 'Infinity']) {
		assert.equal(parseIdleLock(raw, true), 30, String(raw));
		assert.equal(parseIdleLock(raw, false), 30, String(raw));
	}
	assert.equal(parseIdleLock('120', false), 120);
	assert.equal(parseIdleLock('480', true), 480);
});

test('only the app can do without a timer', () => {
	assert.deepEqual(idleLockChoices(false), [30, 120, 480]);
	assert.deepEqual(idleLockChoices(true), [30, 120, 480, 'quit']);
	assert.equal(parseIdleLock('quit', true), 'quit');
	// A browser that finds "quit" stored still has a timer.
	assert.equal(parseIdleLock('quit', false), 30);
	assert.equal(idleLockMs('quit'), null);
	assert.equal(idleLockMs(30), 30 * 60 * 1000);
	assert.equal(idleLockMs(480), 8 * 60 * 60 * 1000);
});

test('the choice is kept where the pages keep things', () => {
	// Nowhere to keep it: the default, and saving is not an error.
	saveIdleLock(120);
	assert.equal(readIdleLock(true), 30);

	const store = fakeStore();
	installStore(() => store);
	assert.equal(readIdleLock(true), 30);
	saveIdleLock('quit');
	assert.equal(store.getItem('faro.idleLock'), 'quit');
	assert.equal(readIdleLock(true), 'quit');
	assert.equal(readIdleLock(false), 30);
	saveIdleLock(120);
	assert.equal(readIdleLock(false), 120);
	// The default is the absence of a choice.
	saveIdleLock(30);
	assert.equal(store.getItem('faro.idleLock'), null);
});

test('the words', () => {
	assert.equal(idleLockLabel(30), 'After 30 minutes without use');
	assert.equal(idleLockLabel(120), 'After 2 hours without use');
	assert.equal(idleLockLabel('quit'), 'Only when I lock them or quit the app');
	assert.equal(idleLockEnding(30), 'leave them unused for 30 minutes');
	assert.equal(idleLockEnding(480), 'leave them unused for 8 hours');
	assert.equal(idleLockEnding('quit'), 'quit the app');
});
