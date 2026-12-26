// What an ally's client makes of a private invitation link (invite-accept.ts,
// PROTOCOL.md §5.3): it stops at a member key the link doesn't name, proves
// its own key only for the member who made the link, and lets nothing but a
// yes take the place of the safety code. Run with `npm test`.

import assert from 'node:assert/strict';
import { test } from 'node:test';
import { accountKeysFromSeed, accountPublicKeys, type AccountKeys } from '../crypto/account.ts';
import { b64 } from '../crypto/bytes.ts';
import { makeLinkSecret, verifyInviteProof } from '../crypto/link-proof.ts';
import {
	acceptStep,
	checkInviter,
	makeInviteProof,
	withdrawAcceptance,
	type AcceptState
} from './invite-accept.ts';

const INST = 'inst_test';
const keysOf = (id: string, n: number) => accountKeysFromSeed(id, new Uint8Array(32).fill(n));
const sam = keysOf('usr_sam', 1);
/** The same account with keys an instance made up. */
const fake = keysOf('usr_sam', 9);
const pat = keysOf('usr_pat', 2);
const pub = (k: AccountKeys) => accountPublicKeys(k, INST, 1000);
const PAT = 'pat@example.org';
const own = {
	s: makeLinkSecret(sam, { invite: PAT }, INST, 2_000, 1_000).toText(),
	m: b64(sam.signPk)
};

test('the served key must be the one in the link, with a binding that checks out', () => {
	assert.equal(checkInviter(INST, 'usr_sam', own, pub(sam)), 'match');
	assert.equal(checkInviter(INST, 'usr_sam', own, pub(fake)), 'mismatch');
	// The right signing key with someone else's encryption key.
	const mixed = { ...pub(sam), enc_pubkey: pub(fake).enc_pubkey };
	assert.equal(checkInviter(INST, 'usr_sam', own, mixed), 'mismatch');
	assert.equal(checkInviter(INST, 'usr_other', own, pub(sam)), 'mismatch');
	assert.equal(checkInviter('inst_other', 'usr_sam', own, pub(sam)), 'mismatch');
	assert.equal(checkInviter(INST, 'usr_sam', own, null), 'mismatch');
	assert.equal(checkInviter(INST, 'usr_sam', { ...own, m: 'x' }, pub(sam)), 'mismatch');
});

test('the proof is for this account and this member', () => {
	const proof = makeInviteProof(pat, INST, 'usr_sam', own);
	assert.equal(
		verifyInviteProof(sam, INST, 'usr_pat', PAT, b64(pat.signPk), proof, 1_500),
		'valid'
	);
	assert.equal(
		verifyInviteProof(sam, INST, 'usr_pat', PAT, b64(fake.signPk), proof, 1_500),
		'invalid'
	);
	assert.ok(!JSON.stringify(proof).includes(own.s.slice(-40)), 'the secret stays here');
});

test('an acceptance is taken back, and one that is gone counts as taken back', async () => {
	let asked = 0;
	assert.equal(await withdrawAcceptance(async () => asked++), 'withdrawn');
	assert.equal(asked, 1);
	const fails = (e: unknown) => withdrawAcceptance(() => Promise.reject(e));
	assert.equal(await fails({ status: 404 }), 'withdrawn');
	assert.equal(await fails({ status: 500 }), 'failed');
	assert.equal(await fails(new TypeError('offline')), 'failed');
	assert.equal(await fails(null), 'failed');
});

test('what the page shows after accepting', () => {
	const s: AcceptState = {
		private: true,
		inviter: 'match',
		proof: 'stored',
		verified: false,
		answer: null
	};
	const step = (o: Partial<AcceptState>) => acceptStep({ ...s, ...o });
	// An emailed invitation: always the safety code.
	assert.equal(step({ private: false, inviter: 'mismatch', verified: true }), 'compare');
	// Another key stops it, whatever else is known.
	for (const answer of ['yes', 'no', 'unsure', null] as const) {
		for (const proof of ['sending', 'stored', 'failed'] as const) {
			for (const verified of [true, false]) {
				assert.equal(step({ inviter: 'mismatch', answer, proof, verified }), 'stop');
			}
		}
	}
	assert.equal(step({ inviter: 'checking', proof: 'sending' }), 'checking');
	assert.equal(step({ proof: 'sending' }), 'checking');
	assert.equal(step({ inviter: 'failed', proof: 'sending' }), 'retry');
	// The question, until it is answered. A yes counts once it is signed.
	assert.equal(step({}), 'ask');
	assert.equal(step({ answer: 'yes' }), 'ask');
	assert.equal(step({ answer: 'yes', verified: true }), 'settled');
	// Anything but a yes: the code.
	assert.equal(step({ answer: 'no' }), 'compare');
	assert.equal(step({ answer: 'unsure' }), 'compare');
	// The proof isn't there, so the member has to compare: so do both.
	assert.equal(step({ proof: 'failed' }), 'compare');
	assert.equal(step({ proof: 'failed', verified: true }), 'compare');
	// Checked before, as a partner the other way round.
	assert.equal(step({ verified: true }), 'settled');
});
