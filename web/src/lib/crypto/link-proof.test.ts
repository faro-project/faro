// Link proofs (docs/PROTOCOL.md §5.3): round trips, each thing a proof is
// bound to, the freshness window and malformed links. The Rust vectors for
// the same structures are checked in vectors.test.ts.

import assert from 'node:assert/strict';
import { test } from 'node:test';
import { inspect } from 'node:util';
import { accountKeysFromSeed, wipeAccountKeys } from './account.ts';
import { b64, unb64 } from './bytes.ts';
import { normalizeEmail } from './email.ts';
import {
	ENROLL_PROOF_GRACE_MS,
	INVITE_PROOF_GRACE_MS,
	LINK_SECRET_LEN,
	LINK_SECRET_TEXT_LEN,
	makeLinkSecret,
	parseLinkSecret,
	sharedNonces,
	verifyEnrollProof,
	verifyInviteProof,
	type LinkProof,
	type LinkPurpose
} from './link-proof.ts';

const NOW = 1_790_000_000_000;
const EXPIRES = NOW + 600_000;
const INST = 'inst_a';
const ALLY = 'usr_b';
const BOB = 'bob@example.org';
const INVITE = { invite: BOB };
const me = accountKeysFromSeed('usr_a', new Uint8Array(32).fill(7));
const sameIdOtherSeed = accountKeysFromSeed('usr_a', new Uint8Array(32).fill(6));
const sameSeedOtherId = accountKeysFromSeed('usr_c', new Uint8Array(32).fill(7));
const pk = new Uint8Array(32).fill(8);
const PK = b64(pk);
const pk2 = new Uint8Array(32).fill(9);

/** A new link's secret, read back from its text as the holder gets it. */
function link(purpose: LinkPurpose) {
	const made = makeLinkSecret(me, purpose, INST, EXPIRES, NOW);
	const read = parseLinkSecret(made.toText());
	assert.equal(read.toText(), made.toText());
	assert.equal(read.nonce, made.nonce);
	assert.equal(read.expiresAtMs, EXPIRES);
	return read;
}

test('proofs verify until the grace ends', () => {
	assert.equal(ENROLL_PROOF_GRACE_MS, 86_400_000);
	assert.equal(INVITE_PROOF_GRACE_MS, 604_800_000);
	const l = link('enroll');
	const e = l.enrollProof(INST, pk);
	assert.equal(e.nonce, l.nonce);
	assert.equal(e.expires_at_ms, EXPIRES);
	const enroll = (now: number) => verifyEnrollProof(me, INST, PK, e, now);
	assert.equal(enroll(NOW), 'valid');
	assert.equal(enroll(EXPIRES + ENROLL_PROOF_GRACE_MS), 'valid');
	assert.equal(enroll(EXPIRES + ENROLL_PROOF_GRACE_MS + 1), 'expired');

	const i = link(INVITE).inviteProof(INST, me.userId, ALLY, pk);
	const invite = (now: number) => verifyInviteProof(me, INST, ALLY, BOB, PK, i, now);
	assert.equal(invite(NOW), 'valid');
	assert.equal(invite(EXPIRES + INVITE_PROOF_GRACE_MS), 'valid');
	assert.equal(invite(EXPIRES + INVITE_PROOF_GRACE_MS + 1), 'expired');
});

test('an enroll proof is for one account, instance and key', () => {
	const p = link('enroll').enrollProof(INST, pk);
	assert.equal(verifyEnrollProof(me, INST, PK, p, NOW), 'valid');
	assert.equal(verifyEnrollProof(me, INST, b64(pk2), p, NOW), 'invalid');
	assert.equal(verifyEnrollProof(me, 'inst_b', PK, p, NOW), 'invalid');
	assert.equal(verifyEnrollProof(sameIdOtherSeed, INST, PK, p, NOW), 'invalid');
	assert.equal(verifyEnrollProof(sameSeedOtherId, INST, PK, p, NOW), 'invalid');
	// The holder named another instance.
	const other = link('enroll').enrollProof('inst_b', pk);
	assert.equal(verifyEnrollProof(me, INST, PK, other, NOW), 'invalid');
});

test('an invite proof is for one account, instance, ally and key', () => {
	const l = link(INVITE);
	const p = l.inviteProof(INST, me.userId, ALLY, pk);
	assert.equal(verifyInviteProof(me, INST, ALLY, BOB, PK, p, NOW), 'valid');
	assert.equal(verifyInviteProof(me, INST, ALLY, BOB, b64(pk2), p, NOW), 'invalid');
	assert.equal(verifyInviteProof(me, INST, 'usr_d', BOB, PK, p, NOW), 'invalid');
	assert.equal(verifyInviteProof(me, 'inst_b', ALLY, BOB, PK, p, NOW), 'invalid');
	assert.equal(verifyInviteProof(sameIdOtherSeed, INST, ALLY, BOB, PK, p, NOW), 'invalid');
	assert.equal(verifyInviteProof(sameSeedOtherId, INST, ALLY, BOB, PK, p, NOW), 'invalid');
	// The holder named another instance, member, ally or key.
	for (const q of [
		l.inviteProof('inst_b', me.userId, ALLY, pk),
		l.inviteProof(INST, 'usr_c', ALLY, pk),
		l.inviteProof(INST, me.userId, 'usr_d', pk),
		l.inviteProof(INST, me.userId, ALLY, pk2)
	]) {
		assert.equal(verifyInviteProof(me, INST, ALLY, BOB, PK, q, NOW), 'invalid');
	}
});

// Two people are invited, and the first makes a proof that names the
// second's account with a key of her own.
test('a link sent to one person proves nothing for another', () => {
	const check = (email: string, p: LinkProof) =>
		verifyInviteProof(me, INST, ALLY, email, PK, p, NOW);
	const olga = link({ invite: 'olga@example.org' }).inviteProof(INST, me.userId, ALLY, pk);
	assert.equal(check(BOB, olga), 'invalid');
	assert.equal(check('olga@example.org', olga), 'valid');
	// However it was typed.
	const bob = link({ invite: '  Bob@Example.ORG ' }).inviteProof(INST, me.userId, ALLY, pk);
	assert.equal(check(BOB, bob), 'valid');
	for (const bad of ['', 'bob', 'bob@example.org x', undefined as unknown as string]) {
		assert.equal(check(bad, bob), 'invalid');
		assert.throws(() => makeLinkSecret(me, { invite: bad }, INST, EXPIRES, NOW));
	}
	assert.equal(normalizeEmail('a\ud800@example.org'), null);
});

test('a nonce that two of those waiting carry is found', () => {
	const at = (nonce: unknown) => ({
		link_proof: { nonce, expires_at_ms: 1, tag: '' } as LinkProof
	});
	assert.deepEqual([...sharedNonces([])], []);
	assert.deepEqual([...sharedNonces([at('a'), at('b'), {}, { link_proof: null }, {}])], []);
	assert.deepEqual([...sharedNonces([at('a'), at('b'), at('a'), at('a')])], ['a']);
	assert.deepEqual([...sharedNonces([at(undefined), at(undefined)])], []);
});

test('a link of one purpose proves nothing for the other', () => {
	const e = link(INVITE).enrollProof(INST, pk);
	assert.equal(verifyEnrollProof(me, INST, PK, e, NOW), 'invalid');
	const i = link('enroll').inviteProof(INST, me.userId, ALLY, pk);
	assert.equal(verifyInviteProof(me, INST, ALLY, BOB, PK, i, NOW), 'invalid');
});

test('a changed or malformed proof is invalid, even when it is late', () => {
	const good = link('enroll').enrollProof(INST, pk);
	const late = EXPIRES + 2 * ENROLL_PROOF_GRACE_MS;
	const at = (p: unknown) => verifyEnrollProof(me, INST, PK, p as LinkProof, late);
	assert.equal(at(good), 'expired');
	for (const bad of [
		null,
		undefined,
		'x',
		{},
		{ ...good, expires_at_ms: good.expires_at_ms + 2 * ENROLL_PROOF_GRACE_MS },
		{ ...good, expires_at_ms: String(good.expires_at_ms) },
		{ ...good, expires_at_ms: 2 ** 53 },
		{ ...good, expires_at_ms: NaN },
		{ ...good, nonce: b64(new Uint8Array(16)) },
		{ ...good, nonce: b64(new Uint8Array(15)) },
		{ ...good, tag: b64(new Uint8Array(32)) },
		{ ...good, tag: '' },
		{ ...good, tag: 5 }
	]) {
		assert.equal(at(bad), 'invalid', JSON.stringify(bad));
	}
	for (const key of ['', 'x', b64(new Uint8Array(31))]) {
		assert.equal(verifyEnrollProof(me, INST, key, good, NOW), 'invalid');
	}
	assert.throws(() => link('enroll').enrollProof(INST, new Uint8Array(31)));
});

test('a new link expires in the future and has its own nonce', () => {
	for (const e of [NOW - 1, NOW, 0, -1, NOW + 0.5, NaN, 2 ** 53]) {
		assert.throws(() => makeLinkSecret(me, 'enroll', INST, e, NOW), /future/);
	}
	assert.throws(() => makeLinkSecret(me, 'enroll', INST, EXPIRES, NaN), /future/);
	assert.notEqual(link('enroll').nonce, link('enroll').nonce);
});

test('keys that were locked make and accept nothing', () => {
	const k = accountKeysFromSeed('usr_a', new Uint8Array(32).fill(7));
	wipeAccountKeys(k);
	assert.throws(() => makeLinkSecret(k, 'enroll', INST, EXPIRES, NOW), /locked/);
	const p = link('enroll').enrollProof(INST, pk);
	assert.equal(verifyEnrollProof(k, INST, PK, p, NOW), 'invalid');
});

test('link text is exact, and the secret is never printed', () => {
	const l = link('enroll');
	const text = l.toText();
	assert.equal(text.length, LINK_SECRET_TEXT_LEN);
	assert.equal(unb64(text).length, LINK_SECRET_LEN);
	const key = b64(unb64(text).subarray(24));
	for (const shown of [inspect(l), JSON.stringify(l), String(l)]) {
		assert.ok(!shown.includes(text) && !shown.includes(key));
	}
	const withExpiry = (e: bigint) => {
		const b = unb64(text);
		new DataView(b.buffer).setBigInt64(16, e);
		return b64(b);
	};
	assert.equal(parseLinkSecret(withExpiry((1n << 53n) - 1n)).expiresAtMs, 2 ** 53 - 1);
	for (const bad of [
		'',
		text.slice(0, 74),
		text + 'A',
		text + '=',
		text.slice(0, 74) + '=',
		'+' + text.slice(1),
		' ' + text.slice(1),
		'é' + text.slice(1),
		// The last character carries two bits that must be zero.
		text.slice(0, 74) + 'B',
		b64(new Uint8Array(55).fill(1)),
		b64(new Uint8Array(57).fill(1)),
		withExpiry(0n),
		withExpiry(-1n),
		withExpiry(1n << 53n)
	]) {
		assert.throws(() => parseLinkSecret(bad), { message: 'malformed link secret' });
	}
	l.forget();
	assert.throws(() => l.toText(), /forgotten/);
	assert.throws(() => l.enrollProof(INST, pk), /forgotten/);
});
