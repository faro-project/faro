import assert from 'node:assert/strict';
import { afterEach, test } from 'node:test';
import { installStore } from '../storage.ts';
import { DEFAULT_PREFS, loadPrefs, prefsFrom, savePrefs, translationOf } from './prefs.ts';

function memory(): Storage {
	const m = new Map<string, string>();
	return {
		getItem: (k: string) => m.get(k) ?? null,
		setItem: (k: string, v: string) => void m.set(k, v),
		removeItem: (k: string) => void m.delete(k),
		clear: () => m.clear(),
		key: (i: number) => [...m.keys()][i] ?? null,
		get length() {
			return m.size;
		}
	};
}

afterEach(() => installStore(() => null));

test('nobody has it on until they say so', () => {
	installStore(() => null);
	assert.deepEqual(loadPrefs('u1'), DEFAULT_PREFS);
	assert.equal(DEFAULT_PREFS.on, null);
	// The pictures a person gets without choosing leave out depictions of Christ.
	assert.equal(DEFAULT_PREFS.art, 'engravings_no_christ');
});

test('a choice is kept on the device, for that account alone', () => {
	const store = memory();
	installStore(() => store);
	assert.ok(savePrefs('u1', { on: true, translation: 'KJV', art: 'none', season: false }));
	assert.deepEqual(loadPrefs('u1'), { on: true, translation: 'KJV', art: 'none', season: false });
	assert.deepEqual(loadPrefs('u2'), DEFAULT_PREFS);
	assert.equal(store.length, 1);
	assert.equal(store.key(0), 'faro.dailyPassage.u1');
});

test('where nothing can be kept, saving says so', () => {
	installStore(() => null);
	assert.equal(savePrefs('u1', { ...DEFAULT_PREFS, on: true }), false);
	installStore(() => {
		throw new Error('blocked');
	});
	assert.equal(savePrefs('u1', { ...DEFAULT_PREFS, on: true }), false);
	assert.deepEqual(loadPrefs('u1'), DEFAULT_PREFS);
});

test('an odd record reads as the default, part by part', () => {
	assert.deepEqual(prefsFrom('not json'), DEFAULT_PREFS);
	assert.deepEqual(prefsFrom('[]'), DEFAULT_PREFS);
	assert.deepEqual(prefsFrom('null'), DEFAULT_PREFS);
	assert.deepEqual(
		prefsFrom('{"on":"yes","translation":"../x","art":"photos","season":1}'),
		DEFAULT_PREFS
	);
	assert.deepEqual(prefsFrom('{"on":false,"art":"engravings"}'), {
		...DEFAULT_PREFS,
		on: false,
		art: 'engravings'
	});
});

test('a translation this build lacks falls back to the first on offer', () => {
	const offered = ['BSB', 'WEB', 'KJV', 'DRC'];
	assert.equal(translationOf({ ...DEFAULT_PREFS, translation: 'DRC' }, offered), 'DRC');
	assert.equal(translationOf({ ...DEFAULT_PREFS, translation: 'NIV' }, offered), 'BSB');
	assert.equal(translationOf({ ...DEFAULT_PREFS, translation: 'NIV' }, ['KJV']), 'KJV');
});
