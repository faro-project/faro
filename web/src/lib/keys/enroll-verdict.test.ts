// When a waiting device may be approved without a comparison, and when
// without asking (PROTOCOL.md §5.3). Run with `npm test`.

import assert from 'node:assert/strict';
import { test } from 'node:test';
import { b64, randomBytes } from '../crypto/bytes.ts';
import { ENROLL_PROOF_GRACE_MS, makeLinkSecret } from '../crypto/link-proof.ts';
import { enrollVerdict, provenKey } from './enroll-verdict.ts';

const INST = 'inst_test';
const NOW = 1_700_000_000_000;
const EXPIRES = NOW + 600_000;
const keys = { userId: 'usr_sam', seed: randomBytes(32) };
const none = new Set<string>();

function device(id: string, secret = makeLinkSecret(keys, 'enroll', INST, EXPIRES, NOW)) {
	const pk = randomBytes(32);
	return {
		device_id: id,
		sign_pubkey: b64(pk),
		link_proof: secret.enrollProof(INST, pk)
	};
}

test('a proof from an unused link of this page approves by itself', () => {
	const d = device('dev_1');
	const unused = new Set([d.link_proof.nonce]);
	assert.equal(enrollVerdict(d, keys, INST, unused, NOW), 'auto');
	// A link made elsewhere, or before the page was reloaded.
	assert.equal(enrollVerdict(d, keys, INST, none, NOW), 'one-click');
	assert.equal(enrollVerdict(d, keys, INST, new Set(['another']), NOW), 'one-click');
});

test('one link approves one device: a second one with its nonce is asked about', () => {
	const secret = makeLinkSecret(keys, 'enroll', INST, EXPIRES, NOW);
	const [first, second] = [device('dev_1', secret), device('dev_2', secret)];
	const unused = new Set([secret.nonce]);
	assert.equal(enrollVerdict(first, keys, INST, unused, NOW), 'auto');
	unused.delete(secret.nonce);
	assert.equal(enrollVerdict(second, keys, INST, unused, NOW), 'one-click');
	// The same device shown as waiting again: a replayed proof.
	assert.equal(enrollVerdict(first, keys, INST, unused, NOW), 'one-click');
});

test('without a proof, the fingerprint is compared, locked or not', () => {
	const d = { device_id: 'dev_1', sign_pubkey: b64(randomBytes(32)) };
	assert.equal(enrollVerdict(d, keys, INST, none, NOW), 'compare');
	assert.equal(enrollVerdict(d, null, INST, none, NOW), 'compare');
});

test('locked keys decide nothing about a proof', () => {
	const d = device('dev_1');
	assert.equal(enrollVerdict(d, null, INST, new Set([d.link_proof.nonce]), NOW), 'locked');
	// Keys wiped by a lock while something still held them: never valid.
	const wiped = { userId: keys.userId, seed: new Uint8Array(32) };
	assert.equal(enrollVerdict(d, wiped, INST, new Set([d.link_proof.nonce]), NOW), 'compare');
});

test('a proof for another key, account or instance, or a malformed one, is compared', () => {
	const d = device('dev_1');
	const unused = new Set([d.link_proof.nonce]);
	const swapped = { ...d, sign_pubkey: b64(randomBytes(32)) };
	assert.equal(enrollVerdict(swapped, keys, INST, unused, NOW), 'compare');
	const other = { userId: 'usr_pat', seed: randomBytes(32) };
	assert.equal(enrollVerdict(d, other, INST, unused, NOW), 'compare');
	assert.equal(enrollVerdict(d, keys, 'inst_other', unused, NOW), 'compare');
	for (const link_proof of [
		{ ...d.link_proof, tag: b64(randomBytes(32)) },
		{ ...d.link_proof, tag: 'x' },
		// The instance can't lengthen the window.
		{ ...d.link_proof, expires_at_ms: EXPIRES + 1 }
	]) {
		assert.equal(enrollVerdict({ ...d, link_proof }, keys, INST, unused, NOW), 'compare');
	}
});

test('a proof counts for a day after its link expired, then is compared', () => {
	const d = device('dev_1');
	const unused = new Set([d.link_proof.nonce]);
	const last = EXPIRES + ENROLL_PROOF_GRACE_MS;
	assert.equal(enrollVerdict(d, keys, INST, unused, last), 'auto');
	assert.equal(enrollVerdict(d, keys, INST, unused, last + 1), 'compare');
	assert.equal(enrollVerdict(d, keys, INST, none, last + 1), 'compare');
});

test('the key signed is the one the proof is right for at that moment', () => {
	const d = device('dev_1');
	assert.equal(provenKey(d, { ...d }, keys, INST, NOW), d.sign_pubkey);
	// Gone from the list, or the key swapped with the old proof kept.
	assert.equal(provenKey(d, undefined, keys, INST, NOW), null);
	const swapped = { ...d, sign_pubkey: b64(randomBytes(32)) };
	assert.equal(provenKey(d, swapped, keys, INST, NOW), null);
	// Swapped for another key with a right proof of its own: from another
	// link, or from the same one.
	assert.equal(provenKey(d, device('dev_1'), keys, INST, NOW), null);
	const secret = makeLinkSecret(keys, 'enroll', INST, EXPIRES, NOW);
	assert.equal(provenKey(device('dev_1', secret), device('dev_1', secret), keys, INST, NOW), null);
	assert.equal(provenKey(d, { ...d, link_proof: undefined }, keys, INST, NOW), null);
	assert.equal(provenKey(d, { ...d, device_id: 'dev_2' }, keys, INST, NOW), null);
	// Expired, or the keys locked, in the meantime.
	assert.equal(provenKey(d, d, keys, INST, EXPIRES + ENROLL_PROOF_GRACE_MS + 1), null);
	const wiped = { userId: keys.userId, seed: new Uint8Array(32) };
	assert.equal(provenKey(d, d, wiped, INST, NOW), null);
});
