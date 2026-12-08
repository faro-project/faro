// Making the account keys and changing their copies (wrapping.ts): every
// new copy opens to the same seed, whatever isn't changed is kept exactly,
// the KeyRewrap is signed by the account, and a choice that would lock the
// person out is refused. Run with `npm test`.

import assert from 'node:assert/strict';
import { test } from 'node:test';
import { verifyAccountKeys } from '../crypto/account.ts';
import { b64, equal, unb64 } from '../crypto/bytes.ts';
import { type KdfParams, UnwrapError } from '../crypto/passphrase.ts';
import { keyRewrapSigningBytes, verifySigned } from '../crypto/proto.ts';
import {
	MAX_PASSKEY_COPIES,
	openPassphraseCopy,
	openRecoveryCopy,
	readWrappedKeys,
	type WrappedKeys
} from '../crypto/wrapped.ts';
import type { MyKeys } from '../types.ts';
import { makePasskeyCopy } from './passkey.ts';
import {
	makeAccountKeys,
	passphraseProblem,
	planRewrap,
	rewrapProblem,
	sameJson,
	type MadeKeys,
	type Rewrapped
} from './wrapping.ts';

/** Cheap enough for a test, still a real Argon2id run. */
const cheap: KdfParams = { m_cost_kib: 256, t_cost: 2, p_cost: 1 };
const INST = 'inst_test';
const USER = 'usr_member01';
const PASS = 'old passphrase';

const make = (passphrase: string | null = PASS): Promise<MadeKeys> =>
	makeAccountKeys(USER, INST, passphrase, undefined, cheap, 1000);
const wrappedOf = (s: MyKeys): WrappedKeys => readWrappedKeys(s.wrapped_keys);
/** What the instance stores after a rewrap. */
const after = (s: MyKeys, r: Rewrapped): MyKeys => ({
	...s,
	wrapped_keys: JSON.parse(r.body.wrapped_keys)
});

async function opens(
	how: 'recovery' | 'passphrase',
	w: WrappedKeys,
	secret: string,
	seed: Uint8Array
): Promise<boolean> {
	try {
		const got =
			how === 'recovery' ? await openRecoveryCopy(w, secret) : await openPassphraseCopy(w, secret);
		return equal(got, seed);
	} catch {
		return false;
	}
}

function passkey(m: MadeKeys, n: number) {
	return makePasskeyCopy(
		m.keys,
		INST,
		new Uint8Array(16).fill(n),
		new Uint8Array(32).fill(n + 1),
		new Uint8Array(32).fill(n + 2),
		`Key ${n}`,
		2000
	);
}

test('new keys: bound, and each copy opens to the seed', async () => {
	const steps: number[] = [];
	const m = await makeAccountKeys(USER, INST, PASS, (f) => steps.push(f), cheap, 1000);
	assert.equal(verifyAccountKeys(INST, USER, m.upload), null);
	assert.equal(m.upload.sign_pubkey, b64(m.keys.signPk));
	assert.equal(m.upload.enc_pubkey, b64(m.keys.encPk));
	assert.equal(m.upload.enc_binding.endorsed_at_ms, 1000);
	const w = wrappedOf(m.upload);
	assert.equal(w.v, 2);
	assert.ok(await opens('recovery', w, m.recoveryCode, m.keys.seed));
	assert.ok(await opens('recovery', w, m.recoveryCode.toLowerCase(), m.keys.seed));
	assert.ok(await opens('passphrase', w, PASS, m.keys.seed));
	assert.ok(!(await opens('passphrase', w, 'not the passphrase', m.keys.seed)));
	assert.ok(steps.length > 0 && steps.every((f) => f >= 0 && f <= 1));
	// Without a passphrase, only the recovery copy (Faro Ally or a passkey keeps another).
	const bare = await make(null);
	assert.equal(wrappedOf(bare.upload).passphrase, undefined);
	assert.ok(await opens('recovery', wrappedOf(bare.upload), bare.recoveryCode, bare.keys.seed));
	// Two accounts never share keys.
	assert.ok(!equal(m.keys.seed, bare.keys.seed));
});

test('a new passphrase keeps the recovery copy exactly, and the rewrap is signed', async () => {
	const m = await make();
	const r = await planRewrap(
		m.keys,
		m.upload,
		INST,
		{ passphrase: 'new passphrase' },
		undefined,
		cheap,
		3000
	);
	assert.equal(r.recoveryCode, null);
	assert.deepEqual(
		{ ...r.body, sig: '', wrapped_keys: '' },
		{
			instance_id: INST,
			account_id: USER,
			sign_pubkey: m.upload.sign_pubkey,
			issued_at_ms: 3000,
			wrapped_keys: '',
			sig: ''
		}
	);
	assert.ok(verifySigned(m.keys.signPk, r.body, keyRewrapSigningBytes));
	assert.ok(!verifySigned(m.keys.signPk, { ...r.body, issued_at_ms: 3001 }, keyRewrapSigningBytes));
	const w = wrappedOf(after(m.upload, r));
	assert.deepEqual(w, r.wrapped);
	assert.ok(await opens('passphrase', w, 'new passphrase', m.keys.seed));
	assert.ok(!(await opens('passphrase', w, PASS, m.keys.seed)));
	assert.deepEqual(w.recovery, wrappedOf(m.upload).recovery);
	assert.ok(await opens('recovery', w, m.recoveryCode, m.keys.seed));
});

test('a new recovery code keeps the passphrase copy, and the old code stops working', async () => {
	const m = await make();
	const r = await planRewrap(m.keys, m.upload, INST, { newRecovery: true }, undefined, cheap);
	assert.ok(r.recoveryCode && r.recoveryCode !== m.recoveryCode);
	const w = r.wrapped;
	assert.ok(await opens('recovery', w, r.recoveryCode!, m.keys.seed));
	assert.ok(!(await opens('recovery', w, m.recoveryCode, m.keys.seed)));
	assert.deepEqual(w.passphrase, wrappedOf(m.upload).passphrase);
});

test('the passphrase is removed only together with a new recovery code', async () => {
	const m = await make();
	await assert.rejects(
		planRewrap(m.keys, m.upload, INST, { passphrase: null }, undefined, cheap),
		/only together with a new recovery code/
	);
	const r = await planRewrap(
		m.keys,
		m.upload,
		INST,
		{ passphrase: null, newRecovery: true },
		undefined,
		cheap
	);
	assert.equal(r.wrapped.passphrase, undefined);
	assert.ok(await opens('recovery', r.wrapped, r.recoveryCode!, m.keys.seed));
	// And set again later, keeping the new code.
	const s = after(m.upload, r);
	const again = await planRewrap(
		m.keys,
		s,
		INST,
		{ passphrase: 'third passphrase' },
		undefined,
		cheap
	);
	assert.ok(await opens('passphrase', again.wrapped, 'third passphrase', m.keys.seed));
	assert.deepEqual(again.wrapped.recovery, r.wrapped.recovery);
});

test('passkey copies are added and removed, the other copies kept', async () => {
	const m = await make();
	const pk = passkey(m, 1);
	const added = await planRewrap(m.keys, m.upload, INST, { addPasskey: pk }, undefined, cheap);
	assert.deepEqual(added.wrapped.passkeys, [pk]);
	assert.deepEqual(added.wrapped.recovery, wrappedOf(m.upload).recovery);
	assert.deepEqual(added.wrapped.passphrase, wrappedOf(m.upload).passphrase);
	const s = after(m.upload, added);
	const second = passkey(m, 5);
	const both = await planRewrap(m.keys, s, INST, { addPasskey: second }, undefined, cheap);
	assert.deepEqual(both.wrapped.passkeys, [pk, second]);
	const removed = await planRewrap(
		m.keys,
		after(s, both),
		INST,
		{ removePasskey: pk.credential_id },
		undefined,
		cheap
	);
	assert.deepEqual(removed.wrapped.passkeys, [second]);
	// The last one removed: no passkeys field at all.
	const none = await planRewrap(
		m.keys,
		s,
		INST,
		{ removePasskey: pk.credential_id },
		undefined,
		cheap
	);
	assert.equal(none.wrapped.passkeys, undefined);
});

test('choices that change nothing or would break the copies are refused', async () => {
	const m = await make(null);
	const w = wrappedOf(m.upload);
	assert.match(rewrapProblem(w, {}) ?? '', /Nothing/);
	assert.match(rewrapProblem(w, { passphrase: null, newRecovery: true }) ?? '', /no passphrase/);
	assert.match(rewrapProblem(w, { removePasskey: b64(new Uint8Array(16)) }) ?? '', /no copy/);
	const pk = passkey(m, 1);
	const one: WrappedKeys = { ...w, passkeys: [pk] };
	assert.match(rewrapProblem(one, { addPasskey: pk }) ?? '', /already/);
	// Replacing a copy of the same credential in one go is fine.
	assert.equal(rewrapProblem(one, { addPasskey: pk, removePasskey: pk.credential_id }), null);
	const full: WrappedKeys = {
		...w,
		passkeys: Array.from({ length: MAX_PASSKEY_COPIES }, (_, i) => passkey(m, 10 + i * 3))
	};
	assert.match(rewrapProblem(full, { addPasskey: pk }) ?? '', /at most 8/);
	assert.match(
		rewrapProblem(w, { addPasskey: { ...pk, label: 'x'.repeat(65) } }) ?? '',
		/can't be kept/
	);
	assert.equal(rewrapProblem(w, { passphrase: 'a passphrase' }), null);
	assert.equal(rewrapProblem(w, { newRecovery: true }), null);
});

test('a rewrap of keys the server no longer has is refused', async () => {
	const m = await make();
	const other = await make();
	await assert.rejects(
		planRewrap(m.keys, other.upload, INST, { newRecovery: true }, undefined, cheap),
		(e: unknown) => e instanceof UnwrapError && /not the ones you unlocked/.test(e.message)
	);
	// Stored keys whose binding doesn't verify.
	const unbound = { ...m.upload, enc_binding: other.upload.enc_binding };
	await assert.rejects(
		planRewrap(m.keys, unbound, INST, { newRecovery: true }, undefined, cheap),
		UnwrapError
	);
	// Another instance's.
	await assert.rejects(
		planRewrap(m.keys, m.upload, 'inst_other', { newRecovery: true }, undefined, cheap),
		UnwrapError
	);
	// Unknown fields in the stored copies are dropped, as faro-crypto does.
	const extra = { ...m.upload, wrapped_keys: { ...wrappedOf(m.upload), note: 'x' } };
	const r = await planRewrap(
		m.keys,
		extra,
		INST,
		{ passphrase: 'new passphrase' },
		undefined,
		cheap
	);
	assert.ok(!('note' in JSON.parse(r.body.wrapped_keys)));
	assert.ok(unb64(r.body.sig).length === 64);
});

test('passphrases and JSON comparison', () => {
	assert.match(passphraseProblem('short') ?? '', /at least 10/);
	assert.match(passphraseProblem('aaaaaaaaaaaa') ?? '', /repeated/);
	assert.equal(passphraseProblem('a fine passphrase'), null);
	assert.ok(sameJson({ a: 1, b: [1, { c: 2 }] }, { b: [1, { c: 2 }], a: 1 }));
	assert.ok(!sameJson({ a: 1 }, { a: 1, b: undefined }));
	assert.ok(!sameJson([1, 2], { 0: 1, 1: 2 }));
	assert.ok(!sameJson({ a: '1' }, { a: 1 }));
});
