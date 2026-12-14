// The copy of the keys that Faro Ally keeps for unlocking with a fingerprint
// or face (device-copy.ts): it restores the keys it was made from, and
// nothing that isn't the person's current keys. Run with `npm test`.

import assert from 'node:assert/strict';
import { test } from 'node:test';
import {
	AccountKeyError,
	accountKeysFromSeed,
	accountPublicKeys,
	type AccountKeys
} from '../crypto/account.ts';
import type { MyKeys } from '../types.ts';
import {
	bioAsksToTurnOn,
	bioName,
	bioPlace,
	bioTitle,
	deviceCopy,
	keysFromCopy,
	StaleCopyError
} from './device-copy.ts';

const INST = 'inst_0123456789abcdef';
const USER = 'usr_member01';

const keysOf = (n: number) => accountKeysFromSeed(USER, new Uint8Array(32).fill(n));

/** What the instance stores for these keys. The wrapped copies aren't read here. */
function stored(k: AccountKeys, instanceId = INST): MyKeys {
	return { ...accountPublicKeys(k, instanceId, 1), wrapped_keys: null };
}

const isStale = (e: unknown) => e instanceof StaleCopyError;
const isBadKeys = (e: unknown) => e instanceof AccountKeyError && e.reason === 'bad_keys';
const zeroed = (b: Uint8Array) => b.every((x) => x === 0);

test('a copy of the keys restores them', () => {
	const k = keysOf(0x11);
	const copy = deviceCopy(k);
	assert.equal(copy.length, 32);
	assert.notEqual(copy.buffer, k.seed.buffer);
	const back = keysFromCopy(stored(k), INST, USER, copy, 7);
	assert.deepEqual(back.keys, k);
	assert.deepEqual([back.how, back.at], ['device', 7]);
	// The keys in use are their own bytes, and the copy is wiped.
	assert.notEqual(back.keys.seed.buffer, k.seed.buffer);
	assert.ok(zeroed(copy));
	assert.ok(!zeroed(k.seed) && !zeroed(back.keys.seed));
});

test('a copy of keys that have since been replaced is refused', () => {
	const copy = deviceCopy(keysOf(0x11));
	assert.throws(() => keysFromCopy(stored(keysOf(0x33)), INST, USER, copy), isStale);
	assert.ok(zeroed(copy));
});

test('a copy cut about, or for keys that do not check out, is refused', () => {
	const k = keysOf(0x11);
	for (const len of [0, 31, 33, 64]) {
		const odd = new Uint8Array(len).fill(0x11);
		assert.throws(() => keysFromCopy(stored(k), INST, USER, odd), isStale, `${len}`);
		assert.ok(zeroed(odd));
	}
	// The instance's keys are bound to another instance, or don't read: that
	// is the instance's fault, not a stale copy, and it says so.
	assert.throws(() => keysFromCopy(stored(k, 'inst_other'), INST, USER, deviceCopy(k)), isBadKeys);
	const broken = { ...stored(k), sign_pubkey: 'not base64 !' };
	assert.throws(() => keysFromCopy(broken, INST, USER, deviceCopy(k)), isBadKeys);
	// Someone else's account.
	assert.throws(() => keysFromCopy(stored(k), INST, 'usr_other', deviceCopy(k)), isBadKeys);
});

test("the check is called by the system's name for it", () => {
	assert.equal(bioName('touch_id'), 'Touch ID');
	assert.equal(bioName('face_id'), 'Face ID');
	assert.equal(bioName('optic_id'), 'Optic ID');
	assert.equal(bioName('windows_hello'), 'Windows Hello');
	assert.equal(bioName('android_biometric'), 'your fingerprint or face');
	assert.equal(bioName(null), 'your fingerprint or face');
	// At the start of a sentence or a heading.
	assert.equal(bioTitle('android_biometric'), 'Your fingerprint or face');
	assert.equal(bioTitle('touch_id'), 'Touch ID');
	assert.equal(bioTitle('windows_hello'), 'Windows Hello');
});

test('the copy is said to be where each system keeps it', () => {
	assert.equal(bioPlace('touch_id'), "this device's keychain");
	assert.equal(bioPlace('face_id'), "this device's keychain");
	assert.equal(bioPlace('windows_hello'), "Windows' Credential Manager on this device");
	assert.equal(bioPlace('android_biometric'), "Faro Ally's own storage on this device");
});

test('turning it on asks on Windows and Android, not on Apple devices', () => {
	assert.equal(bioAsksToTurnOn('touch_id'), false);
	assert.equal(bioAsksToTurnOn('face_id'), false);
	assert.equal(bioAsksToTurnOn('windows_hello'), true);
	assert.equal(bioAsksToTurnOn('android_biometric'), true);
	assert.equal(bioAsksToTurnOn(null), false);
});
