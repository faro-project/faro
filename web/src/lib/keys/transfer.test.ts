// Adding a device from one that is unlocked (transfer.ts, PROTOCOL.md
// §15.8): the link holds a key for this instance only, the keys are used
// only after the six digits match and they are the account's stored keys,
// three wrong entries forget them, and the sender needs its keys opened
// afresh after confirming. Run with `npm test`.

import assert from 'node:assert/strict';
import { test } from 'node:test';
import { accountKeysFromSeed, accountPublicKeys, type AccountKeys } from '../crypto/account.ts';
import { b64, equal, unb64 } from '../crypto/bytes.ts';
import { encPublicKey } from '../crypto/keys.ts';
import { keyTransferId } from '../crypto/transfer.ts';
import type { MyKeys } from '../types.ts';
import {
	DIGIT_ATTEMPTS,
	KeyTransferReceiver,
	KeyTransferSender,
	parseTransferLink,
	SendError,
	TransferLinkError,
	transferLink
} from './transfer.ts';
import type { Unlocked, UnlockWay } from './unlock.ts';

const ORIGIN = 'https://faro.example';
const INST = 'inst_test';
const USER = 'usr_member01';
const keys = accountKeysFromSeed(USER, new Uint8Array(32).fill(0x21));
const stored = (k: AccountKeys, instanceId = INST): MyKeys => ({
	...accountPublicKeys(k, instanceId, 1),
	wrapped_keys: null
});
const unlocked = (how: UnlockWay, at: number, k = keys): Unlocked => ({ keys: k, how, at });

/** Run the sender's side for `r`'s link; returns the body and the digits. */
function send(r: KeyTransferReceiver, u = unlocked('passphrase', 20), instanceId = INST) {
	const s = new KeyTransferSender(r.link, ORIGIN);
	assert.equal(s.id, r.id);
	s.confirm(10);
	const body = s.seal(u, instanceId);
	assert.equal(s.digits, null, 'not shown before the instance has it');
	s.sent();
	assert.match(s.digits ?? '', /^[0-9]{6}$/);
	return { body, digits: s.digits!, sealed: unb64(body.sealed) };
}

const wrongDigits = (d: string) => String((Number(d) + 1) % 1_000_000).padStart(6, '0');

test('the link holds a key for this instance and its send page only', () => {
	const pk = encPublicKey(new Uint8Array(32).fill(3));
	const link = transferLink(ORIGIN + '/', pk);
	assert.equal(link, `${ORIGIN}/keys/send#k=${b64(pk)}`);
	assert.ok(equal(parseTransferLink(link, ORIGIN), pk));
	assert.ok(equal(parseTransferLink(`  ${link}\n`, ORIGIN), pk));
	assert.ok(equal(parseTransferLink(b64(pk), ORIGIN), pk), 'the bare key');
	// An instance under a path.
	const sub = transferLink(`${ORIGIN}/faro`, pk);
	assert.ok(equal(parseTransferLink(sub, `${ORIGIN}/faro/`), pk));
	const bad = (text: string, re: RegExp) =>
		assert.throws(
			() => parseTransferLink(text, ORIGIN),
			(e: unknown) => e instanceof TransferLinkError && re.test(e.message)
		);
	bad(`https://evil.example/keys/send#k=${b64(pk)}`, /another server/);
	bad(`${ORIGIN}/other#k=${b64(pk)}`, /isn't a link/);
	bad(`${ORIGIN}/keys/send#x=${b64(pk)}`, /doesn't hold a key/);
	bad(`${ORIGIN}/keys/send#k=${b64(pk).slice(1)}`, /doesn't hold a key/);
	bad('not a link', /isn't a link/);
	bad(transferLink(ORIGIN, new Uint8Array(32)), /can't be used/);
	// Each receiver has its own key and id.
	const a = new KeyTransferReceiver(ORIGIN, INST, USER);
	const b = new KeyTransferReceiver(ORIGIN, INST, USER);
	assert.notEqual(a.id, b.id);
	assert.equal(a.id, keyTransferId(a.tPk));
	assert.ok(equal(parseTransferLink(a.link, ORIGIN), a.tPk));
});

test('the keys arrive, and are used once the digits match', () => {
	const r = new KeyTransferReceiver(ORIGIN, INST, USER);
	const { sealed, digits } = send(r);
	assert.deepEqual(r.receive(sealed, stored(keys)), {
		step: 'digits',
		attemptsLeft: DIGIT_ATTEMPTS
	});
	// Spaces don't matter.
	const u = r.enterDigits(` ${digits.slice(0, 3)} ${digits.slice(3)} `, stored(keys), 30);
	assert.ok(u);
	assert.deepEqual([u.how, u.at], ['transfer', 30]);
	assert.ok(equal(u.keys.signPk, keys.signPk) && equal(u.keys.seed, keys.seed));
	assert.deepEqual(r.state, { step: 'done' });
	// Nothing more happens.
	assert.equal(r.enterDigits(digits, stored(keys)), null);
	assert.deepEqual(r.receive(sealed, stored(keys)), { step: 'done' });
});

test('three wrong entries forget what arrived', () => {
	const r = new KeyTransferReceiver(ORIGIN, INST, USER);
	const { sealed, digits } = send(r);
	r.receive(sealed, stored(keys));
	for (let left = DIGIT_ATTEMPTS - 1; left > 0; left--) {
		assert.equal(r.enterDigits(wrongDigits(digits), stored(keys)), null);
		assert.deepEqual(r.state, { step: 'digits', attemptsLeft: left });
	}
	assert.equal(r.enterDigits(wrongDigits(digits), stored(keys)), null);
	assert.equal(r.state.step, 'failed');
	assert.equal(r.state.step === 'failed' && r.state.why, 'too_many');
	// The right digits now open nothing.
	assert.equal(r.enterDigits(digits, stored(keys)), null);
});

test('a transfer for another account or instance, or of other keys, is refused', () => {
	const why = (r: KeyTransferReceiver) => (r.state.step === 'failed' ? r.state.why : null);
	// Sealed for another account (the sender is signed in as someone else).
	const other = accountKeysFromSeed('usr_other', new Uint8Array(32).fill(0x22));
	const r1 = new KeyTransferReceiver(ORIGIN, INST, USER);
	r1.receive(send(r1, unlocked('passphrase', 20, other)).sealed, stored(keys));
	assert.equal(why(r1), 'refused');
	// For another instance.
	const r2 = new KeyTransferReceiver(ORIGIN, INST, USER);
	r2.receive(send(r2, undefined, 'inst_other').sealed, stored(keys));
	assert.equal(why(r2), 'refused');
	// Sealed to another device's key, or not a transfer at all.
	const r3 = new KeyTransferReceiver(ORIGIN, INST, USER);
	r3.receive(send(new KeyTransferReceiver(ORIGIN, INST, USER)).sealed, stored(keys));
	assert.equal(why(r3), 'refused');
	const r4 = new KeyTransferReceiver(ORIGIN, INST, USER);
	r4.receive(new Uint8Array(100), stored(keys));
	assert.equal(why(r4), 'refused');
	// The account's keys are other keys now (replaced since).
	const now = accountKeysFromSeed(USER, new Uint8Array(32).fill(0x23));
	const r5 = new KeyTransferReceiver(ORIGIN, INST, USER);
	r5.receive(send(r5).sealed, stored(now));
	assert.equal(why(r5), 'mismatch');
	// The stored keys don't check out.
	const r6 = new KeyTransferReceiver(ORIGIN, INST, USER);
	r6.receive(send(r6).sealed, stored(keys, 'inst_other'));
	assert.equal(why(r6), 'bad_keys');
	// Replaced between arriving and the digits: checked again.
	const r7 = new KeyTransferReceiver(ORIGIN, INST, USER);
	const t7 = send(r7);
	r7.receive(t7.sealed, stored(keys));
	assert.equal(r7.enterDigits(t7.digits, stored(now)), null);
	assert.equal(why(r7), 'mismatch');
	for (const r of [r1, r2, r3, r4, r5, r6, r7]) {
		assert.ok(r.state.step === 'failed' && r.state.message.length > 20);
	}
});

test('the sender needs a confirmation, then keys opened afresh after it', () => {
	const r = new KeyTransferReceiver(ORIGIN, INST, USER);
	const s = new KeyTransferSender(r.link, ORIGIN);
	assert.throws(() => s.seal(unlocked('passphrase', 20), INST), SendError);
	s.confirm(10);
	assert.equal(s.step, 'unlock');
	// Still unlocked from before, or unlocked by a transfer or by making keys.
	for (const u of [
		null,
		unlocked('passphrase', 9),
		unlocked('transfer', 20),
		unlocked('new', 20)
	]) {
		assert.equal(s.isFresh(u), false);
		assert.throws(() => s.seal(u, INST), /Open your keys again/);
	}
	for (const how of ['recovery', 'passphrase', 'passkey', 'device'] as const) {
		assert.ok(s.isFresh(unlocked(how, 10)), how);
	}
	assert.equal(s.digits, null);
	s.sent();
	assert.equal(s.step, 'unlock', 'nothing was sealed yet');
	s.seal(unlocked('device', 11), INST);
	s.sent();
	assert.equal(s.step, 'sent');
	assert.match(s.digits ?? '', /^[0-9]{6}$/);
	s.dismiss();
	assert.equal(s.digits, null);
	assert.equal(s.step, 'dismissed');
	assert.throws(() => s.seal(unlocked('device', 12), INST), SendError);
	// A link for another server never gets as far.
	assert.throws(() => new KeyTransferSender(r.link, 'https://other.example'), TransferLinkError);
});
