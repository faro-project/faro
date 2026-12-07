// Opening member and ally keys (unlock.ts): the right passphrase or recovery
// code opens them, a tampered blob is refused, and a copy wrapped before
// passphrases were normalized (#228) still opens and asks to be wrapped
// again. Run with `npm test`.

import assert from 'node:assert/strict';
import { test } from 'node:test';
import { xchacha20poly1305 } from '@noble/ciphers/chacha.js';
import { argon2idAsync } from '@noble/hashes/argon2.js';
import { b64, randomBytes, utf8, type Bytes } from '../crypto/bytes.ts';
import { encPublicKey, signPublicKey } from '../crypto/keys.ts';
import {
	deriveWrapKey,
	normalizeRecoveryCode,
	UnwrapError,
	wrapWithKey,
	type KdfParams,
	type WrappedSecret
} from '../crypto/passphrase.ts';
import { memberBindingSigningBytes, signWith } from '../crypto/proto.ts';
import type { AllyKeyBlob, MemberKeysBlob } from '../types.ts';
import { newAllyKey } from './ally-new.ts';
import { hasPassphraseCopy, unlockAllyKey, unlockMemberKeys } from './unlock.ts';

const cheap: KdfParams = { m_cost_kib: 256, t_cost: 1, p_cost: 1 };
const USER = 'usr_member01';
const signSeed = new Uint8Array(32).fill(0x11) as Bytes;
const encSecret = new Uint8Array(32).fill(0x22) as Bytes;
const signPk = signPublicKey(signSeed);
const encPk = encPublicKey(encSecret);
/** "Tiếng Việt" typed decomposed, as some platforms send it. */
const NFD = 'Tiếng Việt passphrase';
const NFC = NFD.normalize('NFC');

/** A copy wrapped the way the web app did before #228: the bytes as typed. */
async function legacyWrap(secret: Bytes, passphrase: string): Promise<WrappedSecret> {
	const salt = randomBytes(16);
	const nonce = randomBytes(24);
	const key = await argon2idAsync(utf8(passphrase), salt, { t: 1, m: 256, p: 1, dkLen: 32 });
	const ct = xchacha20poly1305(key, nonce, utf8('faro/wrapped-secret/v1')).encrypt(secret);
	return {
		v: 1,
		kdf: 'argon2id13',
		params: { ...cheap },
		salt: b64(salt),
		nonce: b64(nonce),
		ciphertext: b64(ct)
	};
}

async function memberBlob(opts: { legacy?: boolean; bindingFor?: string } = {}) {
	let sign: WrappedSecret, enc: WrappedSecret;
	if (opts.legacy) {
		sign = await legacyWrap(signSeed, NFD);
		enc = await legacyWrap(encSecret, NFD);
	} else {
		const k = await deriveWrapKey(NFD, cheap);
		sign = wrapWithKey(signSeed, k);
		enc = wrapWithKey(encSecret, k);
	}
	const rc = await deriveWrapKey('ABCD-EFGH-JKMN-PQRS-TVWX-YZ01-2345-6789', cheap);
	const blob: MemberKeysBlob = {
		sign_pubkey: b64(signPk),
		enc_binding: signWith(
			signSeed,
			{
				instance_id: 'inst_0123456789abcdef',
				member_id: opts.bindingFor ?? USER,
				member_enc_pubkey: b64(encPk),
				endorsed_at_ms: 1
			},
			memberBindingSigningBytes
		),
		wrapped_sign_key: sign,
		wrapped_enc_key: enc,
		recovery_wrapped: { sign: wrapWithKey(signSeed, rc), enc: wrapWithKey(encSecret, rc) },
		created_at_ms: 1
	};
	return blob;
}

const isWrong = (e: unknown) => e instanceof UnwrapError && e.reason === 'wrong_passphrase';
const isRefused = (e: unknown) => e instanceof UnwrapError && e.reason === 'unsupported';

test('member keys open with the passphrase however it is typed', async () => {
	const blob = await memberBlob();
	for (const typed of [NFD, NFC]) {
		const u = await unlockMemberKeys(blob, USER, typed, false);
		assert.deepEqual(u.keys.signPk, signPk);
		assert.deepEqual(u.keys.encPk, encPk);
		assert.equal(u.wrappedAsTyped, false);
	}
	const r = await unlockMemberKeys(blob, USER, 'ABCD-EFGH-JKMN-PQRS-TVWX-YZ01-2345-6789', true);
	assert.deepEqual(r.keys.signPk, signPk);
	await assert.rejects(unlockMemberKeys(blob, USER, 'not it', false), isWrong);
});

test('member keys wrapped before normalization open and ask to be wrapped again', async () => {
	const blob = await memberBlob({ legacy: true });
	const u = await unlockMemberKeys(blob, USER, NFD, false);
	assert.deepEqual(u.keys.signPk, signPk);
	assert.equal(u.wrappedAsTyped, true);
	// Typed in the other form, the old copy can't open: re-wrapping fixes that.
	await assert.rejects(unlockMemberKeys(blob, USER, NFC, false), isWrong);
});

test('a blob whose keys are not its public halves, or bound for someone else, is refused', async () => {
	const other = await memberBlob();
	other.sign_pubkey = b64(signPublicKey(new Uint8Array(32).fill(0x99)));
	await assert.rejects(unlockMemberKeys(other, USER, NFD, false), isRefused);
	const forOther = await memberBlob({ bindingFor: 'usr_someone' });
	await assert.rejects(unlockMemberKeys(forOther, USER, NFD, false), isRefused);
	const swapped = await memberBlob();
	swapped.enc_binding = { ...swapped.enc_binding, member_enc_pubkey: b64(signPk) };
	await assert.rejects(unlockMemberKeys(swapped, USER, NFD, false), isRefused);
});

test('an ally key opens, and a legacy copy asks to be wrapped again', async () => {
	const k = await deriveWrapKey(NFD, cheap);
	const blob: AllyKeyBlob = {
		enc_pubkey: b64(encPk),
		key_id: '',
		wrapped_privkey: wrapWithKey(encSecret, k),
		created_at_ms: 1
	};
	const u = await unlockAllyKey(blob, 'usr_ally', NFC, false);
	assert.deepEqual(u.keys.encPk, encPk);
	assert.equal(u.wrappedAsTyped, false);
	const legacy = { ...blob, wrapped_privkey: await legacyWrap(encSecret, NFD) };
	assert.equal((await unlockAllyKey(legacy, 'usr_ally', NFD, false)).wrappedAsTyped, true);
	const wrongKey = { ...blob, enc_pubkey: b64(signPk) };
	await assert.rejects(unlockAllyKey(wrongKey, 'usr_ally', NFD, false), isRefused);
	await assert.rejects(unlockAllyKey(blob, 'usr_ally', NFD, true), isRefused, 'no recovery copy');
});

test('a key with no passphrase opens with its recovery code only', async () => {
	const made = await newAllyKey('usr_ally', null, undefined, cheap);
	const w = made.wrapped as Record<string, unknown>;
	assert.deepEqual(Object.keys(w), ['recovery'], 'nothing is wrapped under a passphrase');
	assert.equal(hasPassphraseCopy(w), false);
	const blob: AllyKeyBlob = {
		enc_pubkey: b64(made.key.encPk),
		key_id: '',
		wrapped_privkey: JSON.parse(JSON.stringify(w)),
		created_at_ms: 1
	};
	const code = normalizeRecoveryCode(made.recoveryCode);
	assert.ok(code);
	const u = await unlockAllyKey(blob, 'usr_ally', code, true);
	assert.deepEqual(u.keys.encSecret, made.key.encSecret);
	// Whatever is typed as a passphrase, it is "can't", never "wrong": there
	// is nothing to guess at.
	for (const typed of ['', 'anything', made.recoveryCode]) {
		await assert.rejects(unlockAllyKey(blob, 'usr_ally', typed, false), isRefused);
	}
	await assert.rejects(
		unlockAllyKey(blob, 'usr_ally', 'AAAA-AAAA-AAAA-AAAA-AAAA-AAAA-AAAA-AAAA', true),
		(e: unknown) => e instanceof UnwrapError && e.reason === 'wrong_passphrase'
	);
});

test('a key made with a passphrase has both copies', async () => {
	const made = await newAllyKey('usr_ally', NFD, undefined, cheap);
	assert.equal(hasPassphraseCopy(made.wrapped), true);
	const blob: AllyKeyBlob = {
		enc_pubkey: b64(made.key.encPk),
		key_id: '',
		wrapped_privkey: made.wrapped,
		created_at_ms: 1
	};
	assert.deepEqual((await unlockAllyKey(blob, 'usr_ally', NFC, false)).keys.encPk, made.key.encPk);
	const code = normalizeRecoveryCode(made.recoveryCode);
	assert.ok(code);
	assert.deepEqual((await unlockAllyKey(blob, 'usr_ally', code, true)).keys.encPk, made.key.encPk);
	assert.equal(hasPassphraseCopy(null), false);
	assert.equal(hasPassphraseCopy({}), false);
	assert.equal(hasPassphraseCopy('ciphertext'), false);
});
