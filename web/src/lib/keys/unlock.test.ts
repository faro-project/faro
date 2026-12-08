// Opening the account keys (unlock.ts): each way opens to keys that are
// checked against what the instance stores, a copy of other keys or keys
// that don't check out are refused, and the passphrase is its NFC form.
// Run with `npm test`.

import assert from 'node:assert/strict';
import { test } from 'node:test';
import { AccountKeyError } from '../crypto/account.ts';
import { b64, equal } from '../crypto/bytes.ts';
import { UnwrapError, type KdfParams } from '../crypto/passphrase.ts';
import { readWrappedKeys, wrappedKeysJson } from '../crypto/wrapped.ts';
import type { MyKeys } from '../types.ts';
import { makePasskeyCopy } from './passkey.ts';
import {
	fromSeed,
	storedPublic,
	unlockErrorMessage,
	unlockWithPasskey,
	unlockWithPassphrase,
	unlockWithRecoveryCode
} from './unlock.ts';
import { makeAccountKeys, planRewrap } from './wrapping.ts';

const cheap: KdfParams = { m_cost_kib: 256, t_cost: 2, p_cost: 1 };
const INST = 'inst_test';
const USER = 'usr_member01';
const NFC = 'Tiếng Việt passphrase'.normalize('NFC');
/** The same typed decomposed, as some platforms send it. */
const NFD = NFC.normalize('NFD');
assert.notEqual(NFC, NFD);

const made = await makeAccountKeys(USER, INST, NFC, undefined, cheap, 1000);
const stored = made.upload;
const other = await makeAccountKeys(USER, INST, NFC, undefined, cheap, 1000);

/** `stored` with another account's copies: they open, to keys that aren't these. */
const swapped: MyKeys = { ...stored, wrapped_keys: other.upload.wrapped_keys };

const same = (a: { keys: { signPk: Uint8Array } }) => equal(a.keys.signPk, made.keys.signPk);

test('the recovery code opens the keys, however it is typed', async () => {
	const u = await unlockWithRecoveryCode(stored, INST, USER, made.recoveryCode);
	assert.ok(same(u));
	assert.equal(u.how, 'recovery');
	assert.ok(equal(u.keys.encPk, made.keys.encPk));
	const loose = ` ${made.recoveryCode.toLowerCase().replaceAll('-', ' ')} `;
	assert.ok(same(await unlockWithRecoveryCode(stored, INST, USER, loose)));
	await assert.rejects(
		unlockWithRecoveryCode(stored, INST, USER, 'not a code'),
		(e: unknown) => e instanceof UnwrapError && e.reason === 'wrong_passphrase'
	);
	await assert.rejects(
		unlockWithRecoveryCode(stored, INST, USER, other.recoveryCode),
		(e: unknown) => e instanceof UnwrapError && e.reason === 'wrong_passphrase'
	);
});

test('the passphrase opens the keys in either Unicode form', async () => {
	for (const p of [NFC, NFD]) {
		const u = await unlockWithPassphrase(stored, INST, USER, p);
		assert.ok(same(u));
		assert.equal(u.how, 'passphrase');
	}
	await assert.rejects(
		unlockWithPassphrase(stored, INST, USER, 'wrong passphrase'),
		(e: unknown) => e instanceof UnwrapError && e.reason === 'wrong_passphrase'
	);
	// Keys with no passphrase copy say so.
	const bare = await makeAccountKeys(USER, INST, null, undefined, cheap);
	await assert.rejects(unlockWithPassphrase(bare.upload, INST, USER, NFC), /no passphrase/);
});

test('copies of other keys, or stored keys that do not check out, are refused', async () => {
	// The instance serves another account's copies with these public keys.
	await assert.rejects(
		unlockWithRecoveryCode(swapped, INST, USER, other.recoveryCode),
		(e: unknown) => e instanceof AccountKeyError && e.reason === 'mismatch'
	);
	await assert.rejects(
		unlockWithPassphrase(swapped, INST, USER, NFC),
		(e: unknown) => e instanceof AccountKeyError && e.reason === 'mismatch'
	);
	// The binding doesn't verify, or names another account or instance.
	for (const [s, inst, user] of [
		[{ ...stored, enc_binding: other.upload.enc_binding }, INST, USER],
		[stored, 'inst_other', USER],
		[stored, INST, 'usr_other']
	] as const) {
		await assert.rejects(
			unlockWithPassphrase(s, inst, user, NFC),
			(e: unknown) => e instanceof AccountKeyError && e.reason === 'bad_keys'
		);
	}
	// Copies that aren't version 2, or have no recovery copy.
	const w = readWrappedKeys(stored.wrapped_keys);
	await assert.rejects(
		unlockWithPassphrase({ ...stored, wrapped_keys: { ...w, v: 1 } }, INST, USER, NFC),
		UnwrapError
	);
	const { recovery: _r, ...noRecovery } = w;
	await assert.rejects(
		unlockWithPassphrase({ ...stored, wrapped_keys: noRecovery }, INST, USER, NFC),
		UnwrapError
	);
	assert.ok(wrappedKeysJson(w).length > 0);
});

test('a seed from a device copy or a transfer is checked the same way, and wiped', () => {
	const seed = made.keys.seed.slice();
	const u = fromSeed(stored, INST, USER, seed, 'transfer', 5);
	assert.ok(same(u));
	assert.deepEqual([u.how, u.at], ['transfer', 5]);
	assert.ok(
		seed.every((b) => b === 0),
		'the seed is wiped'
	);
	const wrong = other.keys.seed.slice();
	assert.throws(
		() => fromSeed(stored, INST, USER, wrong, 'transfer'),
		(e: unknown) => e instanceof AccountKeyError && e.reason === 'mismatch'
	);
	assert.ok(wrong.every((b) => b === 0));
	assert.deepEqual(Object.keys(storedPublic(stored)).sort(), [
		'enc_binding',
		'enc_pubkey',
		'sign_pubkey'
	]);
});

test('a passkey copy opens with its own credential and PRF output only', async () => {
	const cred = new Uint8Array(16).fill(4);
	const prf = new Uint8Array(32).fill(5);
	const copy = makePasskeyCopy(made.keys, INST, cred, new Uint8Array(32).fill(6), prf, 'Laptop');
	const r = await planRewrap(made.keys, stored, INST, { addPasskey: copy }, undefined, cheap);
	const s: MyKeys = { ...stored, wrapped_keys: JSON.parse(r.body.wrapped_keys) };
	const u = unlockWithPasskey(s, INST, USER, b64(cred), prf);
	assert.ok(same(u));
	assert.equal(u.how, 'passkey');
	assert.throws(
		() => unlockWithPasskey(s, INST, USER, b64(cred), new Uint8Array(32).fill(7)),
		(e: unknown) => e instanceof UnwrapError && e.reason === 'wrong_passphrase'
	);
	assert.throws(
		() => unlockWithPasskey(s, INST, USER, b64(new Uint8Array(16).fill(8)), prf),
		/no copy/
	);
	assert.throws(() => unlockWithPasskey(stored, INST, USER, b64(cred), prf), /no copy/);
	// Bound to the account: the same copy under another account id doesn't open.
	assert.throws(() => unlockWithPasskey(s, INST, 'usr_other', b64(cred), prf), UnwrapError);
});

test('each failure has a sentence', () => {
	const wrong = new UnwrapError('wrong_passphrase', 'x');
	assert.match(unlockErrorMessage(wrong, 'recovery'), /recovery code/);
	assert.match(unlockErrorMessage(wrong, 'passphrase'), /passphrase/);
	assert.match(unlockErrorMessage(wrong, 'passkey'), /passkey/);
	assert.match(
		unlockErrorMessage(new AccountKeyError('bad_keys', 'x')),
		/don't check out.*Tell the person/
	);
	assert.match(
		unlockErrorMessage(new AccountKeyError('mismatch', 'x'), 'transfer'),
		/not the keys your account has now/
	);
	assert.equal(unlockErrorMessage(new Error('plain')), 'plain');
});
