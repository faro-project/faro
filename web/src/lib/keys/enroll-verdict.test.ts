// When a waiting device may be approved without a comparison, and when
// without asking (PROTOCOL.md §5.3). Run with `npm test`.

import assert from 'node:assert/strict';
import { test } from 'node:test';
import { accountKeysFromSeed } from '../crypto/account.ts';
import { b64, randomBytes } from '../crypto/bytes.ts';
import { ENROLL_PROOF_GRACE_MS, makeLinkSecret } from '../crypto/link-proof.ts';
import {
	ALONE_GRACE_MS,
	answered,
	enrollVerdicts,
	linkMade,
	listed,
	mayApproveAlone,
	NO_LINKS,
	provenKey,
	spend,
	type PageLinks
} from './enroll-verdict.ts';
import { firstManifest, planNext } from './manifest-trust.ts';

const INST = 'inst_test';
const NOW = 1_700_000_000_000;
const EXPIRES = NOW + 600_000;
const keys = accountKeysFromSeed('usr_sam', randomBytes(32));
const list = firstManifest(keys, INST, NOW);

const newSecret = () => makeLinkSecret(keys, 'enroll', INST, EXPIRES, NOW);
function device(id: string, secret = newSecret()) {
	const pk = randomBytes(32);
	return {
		device_id: id,
		sign_pubkey: b64(pk),
		link_proof: secret.enrollProof(INST, pk)
	};
}
type Device = ReturnType<typeof device>;
/** A page that made the link `d` used. */
const pageOf = (d: Device) => linkMade(NO_LINKS, d.link_proof.nonce, EXPIRES, list);
/** The verdict on the first of `ds`, listed together. */
function verdict(
	ds: Partial<Device> | Partial<Device>[],
	page: PageLinks,
	now = NOW,
	k: Parameters<typeof enrollVerdicts>[1] = keys,
	inst = INST
) {
	const all = (Array.isArray(ds) ? ds : [ds]) as Device[];
	return enrollVerdicts(all, k, inst, page, now).get(all[0].device_id)!;
}
const way = (...a: Parameters<typeof verdict>) => verdict(...a).way;
const reason = (...a: Parameters<typeof verdict>) => verdict(...a).reason;

test('a proof from an unused link of this page approves by itself', () => {
	const d = device('dev_1');
	assert.deepEqual(verdict(d, pageOf(d)), { way: 'auto', again: false });
	// A link made elsewhere, or before the page was reloaded.
	assert.equal(way(d, NO_LINKS), 'one-click');
	assert.equal(way(d, pageOf(device('dev_2'))), 'one-click');
});

test('one link approves one device: it is spent once acted on', () => {
	const secret = newSecret();
	const [first, second] = [device('dev_1', secret), device('dev_2', secret)];
	const page = pageOf(first);
	assert.equal(way(first, page), 'auto');
	const after = spend(page, secret.nonce);
	assert.equal(way(second, after), 'one-click');
	assert.equal(way(first, after), 'one-click');
	// Nothing else is spent with it, and the page's own record isn't touched.
	assert.equal(spend(page, 'another'), page);
	assert.equal(spend(page, undefined), page);
	assert.equal(way(first, page), 'auto');
});

// The instance withholds the proof, the member compares and approves by
// hand, removes the device later, and the instance lists it again with its
// genuine proof.
test('a device that was approved by hand and removed is not approved by itself', () => {
	const d = device('dev_1');
	const withheld = { ...d, link_proof: undefined };
	const approved = answered(pageOf(d), withheld);
	const removed = answered(approved, withheld);
	for (const page of [approved, removed]) {
		assert.deepEqual(verdict(d, page), { way: 'one-click', again: true });
		// The same key under another id.
		assert.deepEqual(verdict({ ...d, device_id: 'dev_9' }, page), {
			way: 'one-click',
			again: true
		});
	}
});

test('an answer spends the link too', () => {
	const secret = newSecret();
	const page = answered(pageOf(device('dev_1', secret)), device('dev_1', secret));
	// Another key, with the same link.
	assert.deepEqual(verdict(device('dev_2', secret), page), { way: 'one-click', again: false });
});

test('a device the list shows as not waiting is answered', () => {
	const secret = newSecret();
	const d = device('dev_1', secret);
	const page = listed(pageOf(d), [
		{ ...d, status: 'active' },
		{ ...device('dev_2'), status: 'pending_endorsement' }
	]);
	assert.deepEqual(verdict(d, page), { way: 'one-click', again: true });
	assert.equal(way(device('dev_3', secret), page), 'one-click');
	assert.equal(way(d, listed(pageOf(d), [{ ...d, status: 'pending_endorsement' }])), 'auto');
});

test('without a proof, the fingerprint is compared, locked or not', () => {
	const d = { device_id: 'dev_1', sign_pubkey: b64(randomBytes(32)) };
	assert.deepEqual(verdict(d, NO_LINKS), { way: 'compare', again: false });
	assert.equal(way(d, NO_LINKS, NOW, null), 'compare');
});

test('locked keys decide nothing about a proof', () => {
	const d = device('dev_1');
	assert.equal(way(d, pageOf(d), NOW, null), 'locked');
	// Keys wiped by a lock while something still held them: never valid.
	const wiped = { userId: keys.userId, seed: new Uint8Array(32) };
	assert.equal(way(d, pageOf(d), NOW, wiped), 'compare');
});

test('a proof that is not right for the key is compared, with the reason', () => {
	const d = device('dev_1');
	const page = pageOf(d);
	const swapped = { ...d, sign_pubkey: b64(randomBytes(32)) };
	// This page's link: the key was changed. Also once the link is spent.
	assert.deepEqual(verdict(swapped, page), { way: 'compare', reason: 'swapped', again: false });
	assert.equal(reason(swapped, spend(page, d.link_proof.nonce)), 'swapped');
	assert.equal(reason(swapped, NO_LINKS), 'invalid');
	for (const link_proof of [
		{ ...d.link_proof, tag: b64(randomBytes(32)) },
		{ ...d.link_proof, tag: 'x' },
		// The instance can't lengthen the window.
		{ ...d.link_proof, expires_at_ms: EXPIRES + 1 }
	]) {
		assert.equal(way({ ...d, link_proof }, page), 'compare');
		assert.equal(reason({ ...d, link_proof }, page), 'swapped');
		assert.equal(reason({ ...d, link_proof }, NO_LINKS), 'invalid');
	}
	const other = { userId: 'usr_pat', seed: randomBytes(32) };
	assert.equal(way(d, page, NOW, other), 'compare');
	assert.equal(way(d, page, NOW, keys, 'inst_other'), 'compare');
});

test('two waiting devices with the same link are both compared', () => {
	const secret = newSecret();
	const [a, b] = [device('dev_1', secret), device('dev_2', secret)];
	const page = pageOf(a);
	const forged = { ...b, link_proof: { ...b.link_proof, tag: 'x' } };
	const want = { way: 'compare', reason: 'shared', again: false };
	for (const pair of [
		[a, b],
		[b, a],
		[a, forged],
		[forged, a]
	]) {
		assert.deepEqual(verdict(pair, page), want);
		assert.deepEqual(verdict(pair, page, NOW, null), want);
	}
	assert.equal(way([a, device('dev_3')], page), 'auto');
});

test('by itself until shortly after the link expired, a click for a day, then compared', () => {
	const d = device('dev_1');
	const page = pageOf(d);
	assert.equal(way(d, page, EXPIRES + ALONE_GRACE_MS), 'auto');
	assert.equal(way(d, page, EXPIRES + ALONE_GRACE_MS + 1), 'one-click');
	const last = EXPIRES + ENROLL_PROOF_GRACE_MS;
	assert.equal(way(d, page, last), 'one-click');
	assert.deepEqual(verdict(d, page, last + 1), {
		way: 'compare',
		reason: 'expired',
		again: false
	});
});

test('by itself only for exactly the list shown beside the link', () => {
	const d = device('dev_1');
	const link = pageOf(d).links.get(d.link_proof.nonce);
	assert.equal(mayApproveAlone(link, list, NOW), true);
	assert.equal(mayApproveAlone(link, { ...list }, EXPIRES + ALONE_GRACE_MS), true);
	assert.equal(mayApproveAlone(link, list, EXPIRES + ALONE_GRACE_MS + 1), false);
	assert.equal(mayApproveAlone(undefined, list, NOW), false);
	// A newer one, or another one with the same version.
	assert.equal(mayApproveAlone(link, planNext(list, { kind: 'same' }), NOW), false);
	assert.equal(mayApproveAlone(link, firstManifest(keys, INST, NOW + 1), NOW), false);
});

test('the key signed is the one the proof is right for at that moment', () => {
	const d = device('dev_1');
	const key = (latest: Partial<Device>[], started = d, k = keys, now = NOW) =>
		provenKey(started, latest as Device[], k, INST, now);
	assert.equal(key([{ ...d }, device('dev_2')]), d.sign_pubkey);
	// Gone from the list, or the key swapped with the old proof kept.
	assert.equal(key([]), null);
	assert.equal(key([{ ...d, sign_pubkey: b64(randomBytes(32)) }]), null);
	// Swapped for another key with a right proof of its own: from another
	// link, or from the same one.
	assert.equal(key([device('dev_1')]), null);
	const secret = newSecret();
	assert.equal(key([device('dev_1', secret)], device('dev_1', secret)), null);
	assert.equal(key([{ ...d, link_proof: undefined }]), null);
	assert.equal(key([{ ...d, device_id: 'dev_2' }]), null);
	// Another device turned up with the same link.
	const [a, b] = [device('dev_1', secret), device('dev_2', secret)];
	assert.equal(key([a, b], a), null);
	// Expired, or the keys locked, in the meantime.
	assert.equal(key([d], d, keys, EXPIRES + ENROLL_PROOF_GRACE_MS + 1), null);
	assert.equal(key([d], d, { ...keys, seed: new Uint8Array(32) }), null);
});
