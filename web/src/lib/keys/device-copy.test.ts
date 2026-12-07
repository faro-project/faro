// The copy of a key that Faro Ally keeps for unlocking with a fingerprint
// or face (device-copy.ts): it restores the keys it was made from, and
// nothing that isn't the person's current keys. Run with `npm test`.

import assert from 'node:assert/strict';
import { test } from 'node:test';
import { b64, type Bytes } from '../crypto/bytes.ts';
import { encPublicKey, signPublicKey } from '../crypto/keys.ts';
import { memberBindingSigningBytes, signWith } from '../crypto/proto.ts';
import type { AllyKeyBlob, MemberKeysBlob } from '../types.ts';
import {
	allyKeyCopy,
	allyKeyFromCopy,
	bioName,
	memberKeysCopy,
	memberKeysFromCopy,
	StaleCopyError
} from './device-copy.ts';
import type { AllyKey, MemberKeys } from './keyring.svelte.ts';

const USER = 'usr_member01';

function memberKeys(seed: number): MemberKeys {
	const signSeed = new Uint8Array(32).fill(seed) as Bytes;
	const encSecret = new Uint8Array(32).fill(seed + 1) as Bytes;
	return {
		userId: USER,
		signSeed,
		signPk: signPublicKey(signSeed),
		encSecret,
		encPk: encPublicKey(encSecret)
	};
}

/** What the instance stores for these keys. The wrapped copies aren't read here. */
function memberBlob(k: MemberKeys, memberId = USER): MemberKeysBlob {
	return {
		sign_pubkey: b64(k.signPk),
		enc_binding: signWith(
			k.signSeed,
			{
				instance_id: 'inst_0123456789abcdef',
				member_id: memberId,
				member_enc_pubkey: b64(k.encPk),
				endorsed_at_ms: 1
			},
			memberBindingSigningBytes
		),
		wrapped_sign_key: null,
		wrapped_enc_key: null,
		recovery_wrapped: null,
		created_at_ms: 1
	} as unknown as MemberKeysBlob;
}

function allyKey(seed: number): AllyKey {
	const encSecret = new Uint8Array(32).fill(seed) as Bytes;
	return { userId: 'usr_ally', encSecret, encPk: encPublicKey(encSecret) };
}

function allyBlob(k: AllyKey): AllyKeyBlob {
	return { enc_pubkey: b64(k.encPk), key_id: '', wrapped_privkey: null, created_at_ms: 1 };
}

const isStale = (e: unknown) => e instanceof StaleCopyError;
const zeroed = (b: Uint8Array) => b.every((x) => x === 0);

test('a copy of the member keys restores them', () => {
	const k = memberKeys(0x11);
	const copy = memberKeysCopy(k);
	assert.equal(copy.length, 64);
	const back = memberKeysFromCopy(memberBlob(k), USER, copy);
	assert.deepEqual(back, k);
	// The keys in use are their own bytes, and the copy is wiped.
	assert.notEqual(back.signSeed.buffer, k.signSeed.buffer);
	assert.ok(zeroed(copy));
	assert.ok(!zeroed(k.signSeed) && !zeroed(back.signSeed));
});

test('a copy of member keys that have since been replaced is refused', () => {
	const old = memberKeys(0x11);
	const now = memberKeys(0x33);
	const copy = memberKeysCopy(old);
	assert.throws(() => memberKeysFromCopy(memberBlob(now), USER, copy), isStale);
	assert.ok(zeroed(copy));
});

test('a member copy for another person, or cut about, is refused', () => {
	const k = memberKeys(0x11);
	// The instance's blob binds the key to someone else.
	assert.throws(
		() => memberKeysFromCopy(memberBlob(k, 'usr_other'), USER, memberKeysCopy(k)),
		isStale
	);
	// The two halves the other way round.
	const swapped = new Uint8Array(64) as Bytes;
	swapped.set(k.encSecret, 0);
	swapped.set(k.signSeed, 32);
	assert.throws(() => memberKeysFromCopy(memberBlob(k), USER, swapped), isStale);
	for (const len of [0, 32, 63, 65, 96]) {
		const short = new Uint8Array(len).fill(0x11) as Bytes;
		assert.throws(() => memberKeysFromCopy(memberBlob(k), USER, short), isStale, `${len}`);
		assert.ok(zeroed(short));
	}
	// A blob that doesn't read matches nothing.
	const broken = { ...memberBlob(k), sign_pubkey: 'not base64 !' };
	assert.throws(() => memberKeysFromCopy(broken, USER, memberKeysCopy(k)), isStale);
});

test('a copy of the ally key restores it, and only the current one', () => {
	const k = allyKey(0x22);
	const copy = allyKeyCopy(k);
	assert.equal(copy.length, 32);
	assert.notEqual(copy.buffer, k.encSecret.buffer);
	const back = allyKeyFromCopy(allyBlob(k), 'usr_ally', copy);
	assert.deepEqual(back, k);
	assert.ok(zeroed(copy));

	const stale = allyKeyCopy(k);
	assert.throws(() => allyKeyFromCopy(allyBlob(allyKey(0x44)), 'usr_ally', stale), isStale);
	assert.ok(zeroed(stale));
	// The member copy is not an ally key.
	assert.throws(
		() => allyKeyFromCopy(allyBlob(k), 'usr_ally', memberKeysCopy(memberKeys(0x22))),
		isStale
	);
	assert.ok(!zeroed(k.encSecret));
});

test("the check is called by the system's name for it", () => {
	assert.equal(bioName('touch_id'), 'Touch ID');
	assert.equal(bioName('face_id'), 'Face ID');
	assert.equal(bioName('optic_id'), 'Optic ID');
	assert.equal(bioName(null), 'your fingerprint or face');
});
