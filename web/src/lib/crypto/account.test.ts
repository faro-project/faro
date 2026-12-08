// Account keys, their wrapped copies, passkey copies and key transfers
// (docs/PROTOCOL.md §15): round trips, tampering and each refusal. The
// Rust vectors for the same structures are checked in vectors.test.ts.

import assert from 'node:assert/strict';
import { test } from 'node:test';
import { b64, concat, randomBytes, unb64, utf8 } from './bytes.ts';
import { Canonical } from './canonical.ts';
import { encPublicKey, newEncryptionSecret } from './keys.ts';
import {
	AccountKeyError,
	accountKeysFromSeed,
	accountPublicKeys,
	endorsePerson,
	keysMatch,
	newAccountSeed,
	openAccountKeys,
	personStatus,
	verifyAccountKeys,
	wipeAccountKeys
} from './account.ts';
import { generateRecoveryCode, UnwrapError, type KdfParams } from './passphrase.ts';
import { DecryptError, sealTo } from './seal.ts';
import {
	CHECK_DIGITS_LEN,
	checkDigitsMatch,
	generateCheckDigits,
	isKeyTransferId,
	KeyTransferError,
	keyTransferId,
	MAX_KEY_TRANSFER_BYTES,
	openKeyTransfer,
	sealKeyTransfer
} from './transfer.ts';
import {
	findPasskeyCopy,
	hasPassphrase,
	MAX_PASSKEY_COPIES,
	MAX_WRAPPED_KEYS_BYTES,
	openPasskeyCopy,
	openPassphraseCopy,
	openRecoveryCopy,
	parseWrappedKeys,
	readWrappedKeys,
	sealPasskeyCopy,
	validateWrappedKeys,
	wrappedKeysJson,
	wrapSeed,
	type WrappedKeys
} from './wrapped.ts';

const INST = 'inst_0123456789abcdef';
const ME = 'usr_member01';
const YOU = 'usr_ally_a';
const CHEAP: KdfParams = { m_cost_kib: 256, t_cost: 2, p_cost: 1 };

const isUnwrap = (reason: UnwrapError['reason']) => (e: unknown) =>
	e instanceof UnwrapError && e.reason === reason;
const isAccount = (reason: AccountKeyError['reason']) => (e: unknown) =>
	e instanceof AccountKeyError && e.reason === reason;

test('fresh account keys bind and open to themselves only', () => {
	const seed = newAccountSeed();
	assert.equal(seed.length, 32);
	const k = accountKeysFromSeed(ME, seed);
	const pub = accountPublicKeys(k, INST, 1);
	assert.equal(verifyAccountKeys(INST, ME, pub), null);
	assert.ok(keysMatch(k, pub.sign_pubkey, pub.enc_pubkey));
	assert.ok(!keysMatch(k, pub.enc_pubkey, pub.sign_pubkey));
	assert.ok(!keysMatch(k, 'short', pub.enc_pubkey));

	const opened = openAccountKeys(seed, INST, ME, pub);
	assert.equal(b64(opened.signPk), pub.sign_pubkey);
	// The keys hold their own copy of the seed.
	seed.fill(0);
	assert.ok(opened.seed.some((b) => b !== 0));

	// Served keys that don't check out are refused, whatever the seed.
	const other = accountKeysFromSeed(YOU, newAccountSeed());
	const otherPub = accountPublicKeys(other, INST, 1);
	const bad: [string, unknown][] = [
		['for another account', pub],
		['another key set', otherPub],
		['a swapped encryption key', { ...pub, enc_pubkey: otherPub.enc_pubkey }],
		[
			'a binding by another key',
			{ ...pub, enc_binding: { ...otherPub.enc_binding, member_id: ME } }
		],
		['a binding for another instance', accountPublicKeys(k, 'inst_other', 1)],
		['a small-order encryption key', { ...pub, enc_pubkey: b64(new Uint8Array(32)) }],
		['no binding', { ...pub, enc_binding: null }]
	];
	for (const [what, stored] of bad) {
		const acct = what === 'for another account' ? YOU : ME;
		const seedNow = opened.seed;
		assert.throws(
			() => openAccountKeys(seedNow, INST, acct, stored as typeof pub),
			isAccount('bad_keys'),
			what
		);
	}
	// Keys that check out but aren't this seed's.
	assert.throws(() => openAccountKeys(opened.seed, INST, YOU, otherPub), isAccount('mismatch'));
	assert.throws(() => openAccountKeys(new Uint8Array(31), INST, ME, pub), isAccount('mismatch'));
	assert.equal(verifyAccountKeys(INST, ME, null), 'no keys');

	wipeAccountKeys(opened);
	wipeAccountKeys(null);
	assert.ok(opened.encSecret.every((b) => b === 0));
});

test('a person is verified until their signing key changes', () => {
	const me = accountKeysFromSeed(ME, newAccountSeed());
	const you = accountKeysFromSeed(YOU, newAccountSeed());
	const served = accountPublicKeys(you, INST, 1);
	const e = endorsePerson(me, INST, YOU, served.sign_pubkey, 2);
	const status = (s: typeof served, end = e as typeof e | null) =>
		personStatus(INST, ME, me.signPk, YOU, s, end);
	assert.equal(status(served), 'verified');
	assert.equal(status(served, null), 'unverified');
	// They replaced their keys: the endorsement names the old signing key.
	const replaced = accountPublicKeys(accountKeysFromSeed(YOU, newAccountSeed()), INST, 3);
	assert.equal(status(replaced), 'keys_replaced');
	// A subject key that is not plain base64url is not taken for a key.
	assert.equal(
		status(served, { ...e, subject_sign_pubkey: e.subject_sign_pubkey + '=' }),
		'unverified'
	);
	// Another endorser's view isn't mine.
	const theirs = endorsePerson(
		accountKeysFromSeed('usr_third', newAccountSeed()),
		INST,
		YOU,
		served.sign_pubkey
	);
	assert.equal(status(served, theirs), 'unverified');
	// Their encryption key swapped by the server: bad keys, endorsed or not.
	const swapped = { ...served, enc_pubkey: accountPublicKeys(me, INST).enc_pubkey };
	assert.equal(status(swapped), 'bad_keys');
	assert.equal(status(swapped, null), 'bad_keys');
	// Nobody endorses themselves.
	assert.throws(() => endorsePerson(me, INST, ME, b64(me.signPk)));
	assert.throws(() => endorsePerson(me, INST, YOU, 'not a key'));
});

test('wrapped keys round trip under the recovery code and the passphrase', async () => {
	const seed = newAccountSeed();
	const code = generateRecoveryCode();
	const steps: number[] = [];
	const w = await wrapSeed(seed, code, 'Tiếng Việt', CHEAP, (f) => steps.push(f));
	assert.ok(steps.length > 0 && steps.every((f) => f >= 0 && f <= 1));
	assert.equal(validateWrappedKeys(w), null);
	assert.ok(hasPassphrase(w));
	// It travels as JSON text and reads back the same.
	const back = parseWrappedKeys(wrappedKeysJson(w));
	assert.deepEqual(back, w);
	assert.deepEqual(await openRecoveryCopy(back, code.toLowerCase().replaceAll('-', '')), seed);
	assert.deepEqual(await openPassphraseCopy(back, 'Tiếng Việt'.normalize('NFD')), seed);
	await assert.rejects(openPassphraseCopy(back, 'Tieng Viet'), isUnwrap('wrong_passphrase'));
	await assert.rejects(
		openRecoveryCopy(back, generateRecoveryCode()),
		isUnwrap('wrong_passphrase')
	);
	// The two copies are separate: swapping them opens neither.
	const swapped = { ...back, recovery: back.passphrase!, passphrase: back.recovery };
	await assert.rejects(openRecoveryCopy(swapped, code), isUnwrap('wrong_passphrase'));

	// Without a passphrase there is only the recovery copy.
	const plain = await wrapSeed(seed, code, null, CHEAP);
	assert.ok(!hasPassphrase(plain));
	assert.ok(!('passphrase' in JSON.parse(wrappedKeysJson(plain))));
	await assert.rejects(openPassphraseCopy(plain, 'anything'), isUnwrap('unsupported'));

	// A code not in its canonical form, or a seed of the wrong length, isn't wrapped.
	await assert.rejects(wrapSeed(seed, code.toLowerCase(), null, CHEAP));
	await assert.rejects(wrapSeed(new Uint8Array(31), code, null, CHEAP));
});

test('wrapped keys without a recovery copy, or malformed, are refused', async () => {
	const w = await wrapSeed(newAccountSeed(), generateRecoveryCode(), null, CHEAP);
	const json = JSON.parse(wrappedKeysJson(w));
	const refused: [string, unknown][] = [
		['no recovery copy', { v: 2, passphrase: json.recovery }],
		['version 1', { ...json, v: 1 }],
		['no version', { recovery: json.recovery }],
		['an array', [json]],
		['passkeys not a list', { ...json, passkeys: {} }],
		['a malformed passphrase copy', { ...json, passphrase: 'x' }]
	];
	for (const [what, v] of refused) {
		assert.notEqual(validateWrappedKeys(v), null, what);
		assert.throws(() => readWrappedKeys(v), isUnwrap('unsupported'), what);
	}
	assert.match(validateWrappedKeys({ v: 2 }) ?? '', /no recovery copy/);
	assert.throws(() => parseWrappedKeys('{'), isUnwrap('unsupported'));
	assert.throws(
		() => parseWrappedKeys(JSON.stringify({ ...json, pad: 'x'.repeat(MAX_WRAPPED_KEYS_BYTES) })),
		isUnwrap('unsupported')
	);
	// Unknown fields and nulls are dropped, as Rust reads them.
	const read = readWrappedKeys({ ...json, passphrase: null, passkeys: null, extra: 1 });
	assert.deepEqual(Object.keys(read).sort(), ['recovery', 'v']);
});

test('passkey copies round trip, and open for their own credential only', async () => {
	const seed = newAccountSeed();
	const prf = randomBytes(32);
	const credId = utf8('credential-1');
	const salt = randomBytes(32);
	const copy = sealPasskeyCopy(seed, prf, INST, ME, credId, salt, 'Phone ✓', 5);
	assert.equal(copy.credential_id, b64(credId));
	assert.equal(copy.prf_salt, b64(salt));
	assert.deepEqual(openPasskeyCopy(copy, prf, INST, ME), seed);
	// Each seal has its own nonce.
	const again = sealPasskeyCopy(seed, prf, INST, ME, credId, salt, 'Phone ✓', 5);
	assert.notEqual(again.nonce, copy.nonce);

	for (const [what, c, out, inst, acct] of [
		['another PRF output', copy, randomBytes(32), INST, ME],
		['another instance', copy, prf, 'inst_other', ME],
		['another account', copy, prf, INST, YOU],
		['another credential', { ...copy, credential_id: b64(utf8('credential-2')) }, prf, INST, ME],
		[
			'a changed ciphertext',
			{ ...copy, ciphertext: b64(unb64(copy.ciphertext).map((b, i) => (i ? b : b ^ 1))) },
			prf,
			INST,
			ME
		]
	] as const) {
		assert.throws(() => openPasskeyCopy(c, out, inst, acct), isUnwrap('wrong_passphrase'), what);
	}
	// Malformed copies are refused before any key work.
	for (const bad of [
		{ ...copy, nonce: b64(new Uint8Array(23)) },
		{ ...copy, prf_salt: b64(new Uint8Array(31)) },
		{ ...copy, ciphertext: b64(new Uint8Array(47)) },
		{ ...copy, credential_id: '' },
		{ ...copy, credential_id: b64(new Uint8Array(1024)) },
		{ ...copy, label: 'x'.repeat(65) }
	]) {
		assert.throws(() => openPasskeyCopy(bad, prf, INST, ME), isUnwrap('unsupported'));
	}
	assert.throws(() => sealPasskeyCopy(seed, prf, INST, ME, credId, salt, '😀'.repeat(65), 5));
	assert.throws(() => sealPasskeyCopy(seed, new Uint8Array(31), INST, ME, credId, salt, '', 5));
	// 64 characters is fine even when it is more than 64 UTF-16 units.
	sealPasskeyCopy(seed, prf, INST, ME, credId, salt, '😀'.repeat(64), 5);

	// In wrapped keys: at most eight, found by credential id.
	const w: WrappedKeys = await wrapSeed(seed, generateRecoveryCode(), null, CHEAP);
	w.passkeys = [copy];
	assert.equal(validateWrappedKeys(w), null);
	assert.deepEqual(findPasskeyCopy(parseWrappedKeys(wrappedKeysJson(w)), copy.credential_id), copy);
	assert.equal(findPasskeyCopy(w, b64(utf8('nope'))), null);
	w.passkeys = Array.from({ length: MAX_PASSKEY_COPIES + 1 }, () => copy);
	assert.match(validateWrappedKeys(w) ?? '', /more than 8/);
});

test('check digits are six digits, compared ignoring spaces', () => {
	const seen = new Set<string>();
	for (let i = 0; i < 200; i++) {
		const d = generateCheckDigits();
		assert.match(d, /^[0-9]{6}$/);
		seen.add(d);
	}
	assert.ok(seen.size > 190);
	assert.equal(CHECK_DIGITS_LEN, 6);
	assert.ok(checkDigitsMatch('042917', '042917'));
	assert.ok(checkDigitsMatch('042917', ' 042 917\t\r\n'));
	assert.ok(!checkDigitsMatch('042917', '42917'));
	assert.ok(!checkDigitsMatch('042917', '0429170'));
	assert.ok(!checkDigitsMatch('042917', '042918'));
	assert.ok(!checkDigitsMatch('042917', '０42917'));
	assert.ok(!checkDigitsMatch('042917', '042 917'));
	assert.ok(!checkDigitsMatch('04291', '04291'));
	assert.ok(!checkDigitsMatch('abcdef', 'abcdef'));
});

test('key transfers round trip, and open for their own device, instance and account only', () => {
	const tSecret = newEncryptionSecret();
	const tPk = encPublicKey(tSecret);
	const id = keyTransferId(tPk);
	assert.ok(isKeyTransferId(id));
	assert.ok(!isKeyTransferId(id.toUpperCase()));
	assert.ok(!isKeyTransferId(id + '0'));
	const seed = newAccountSeed();
	const check = generateCheckDigits();
	const sealed = sealKeyTransfer(INST, ME, tPk, check, seed);
	assert.ok(sealed.length <= MAX_KEY_TRANSFER_BYTES);

	const opened = openKeyTransfer(tSecret, sealed, INST, ME);
	for (let i = 0; i < 3; i++)
		assert.equal(opened.confirm(check === '000000' ? '111111' : '000000'), null);
	const got = opened.confirm(check);
	assert.deepEqual(got, seed);
	// What confirm returns is a copy: wiping it leaves the transfer's own.
	got!.fill(0);
	assert.deepEqual(opened.confirm(check), seed);
	opened.forget();
	assert.equal(opened.confirm(check), null);

	assert.throws(() => openKeyTransfer(tSecret, sealed, 'inst_other', ME), KeyTransferError);
	assert.throws(() => openKeyTransfer(tSecret, sealed, INST, YOU), KeyTransferError);
	assert.throws(() => openKeyTransfer(newEncryptionSecret(), sealed, INST, ME), DecryptError);
	assert.throws(
		() => openKeyTransfer(tSecret, new Uint8Array(MAX_KEY_TRANSFER_BYTES + 1), INST, ME),
		KeyTransferError
	);
	// Sealing refuses what it would never send.
	assert.throws(() => sealKeyTransfer(INST, ME, tPk, '12345', seed));
	assert.throws(() => sealKeyTransfer(INST, ME, new Uint8Array(32), check, seed));
	assert.throws(() => sealKeyTransfer(INST, ME, tPk, check, new Uint8Array(31)));
});

test('key transfers that say the wrong thing are refused after they open', () => {
	const tSecret = newEncryptionSecret();
	const tPk = encPublicKey(tSecret);
	const seed = new Uint8Array(32).fill(9);
	const payload = (o: { tag?: string; tPk?: Uint8Array; check?: string; tail?: Uint8Array }) =>
		sealTo(
			tPk,
			concat(
				new Canonical(o.tag ?? 'faro/key-transfer/v1')
					.str(INST)
					.str(ME)
					.fixed(o.tPk ?? tPk)
					.str(o.check ?? '123456')
					.finish(),
				o.tail ?? seed
			)
		);
	// The by-hand payload opens, so each case below changes one thing.
	assert.deepEqual(openKeyTransfer(tSecret, payload({}), INST, ME).confirm('123456'), seed);
	const cases: [string, Uint8Array][] = [
		['another tag', payload({ tag: 'faro/key-transfer/v2' })],
		["another device's key", payload({ tPk: encPublicKey(newEncryptionSecret()) })],
		['five digits', payload({ check: '12345' })],
		['letters', payload({ check: '12345a' })],
		['a short seed', payload({ tail: seed.subarray(0, 31) })],
		['trailing bytes', payload({ tail: concat(seed, new Uint8Array(1)) })]
	];
	for (const [what, sealed] of cases) {
		assert.throws(() => openKeyTransfer(tSecret, sealed, INST, ME), KeyTransferError, what);
	}
});
