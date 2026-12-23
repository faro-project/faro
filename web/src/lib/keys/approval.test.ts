// Approving an ally on their link proof (approval.ts, PROTOCOL.md §5.3): only
// a proof that is valid for exactly the key served now takes the place of
// the comparison, and it is checked again for the key that is signed. Run
// with `npm test`.

import assert from 'node:assert/strict';
import { test } from 'node:test';
import {
	accountKeysFromSeed,
	accountPublicKeys,
	endorsePerson,
	type AccountKeys
} from '../crypto/account.ts';
import { b64 } from '../crypto/bytes.ts';
import { INVITE_PROOF_GRACE_MS, makeLinkSecret } from '../crypto/link-proof.ts';
import { personEndorsementSigningBytes, verifySigned } from '../crypto/proto.ts';
import { approvalWay, BY_LINK, planApproval, type ApprovalTarget } from './approval.ts';
import { firstManifest } from './manifest-trust.ts';
import { CompareError } from './person.ts';

const INST = 'inst_test';
const keysOf = (id: string, n: number) => accountKeysFromSeed(id, new Uint8Array(32).fill(n));
const me = keysOf('usr_member', 1);
const jo = keysOf('usr_jo', 2);
/** Jo's account with other keys: replaced by Jo, or made up by the instance. */
const jo2 = keysOf('usr_jo', 3);
const pub = (k: AccountKeys) => accountPublicKeys(k, INST, 1000);

const EXPIRES = 10_000;
const NOW = 5_000;
const secret = makeLinkSecret(me, 'invite', INST, EXPIRES, 1_000);
const proof = secret.inviteProof(INST, me.userId, jo.userId, jo.signPk);
const ally: ApprovalTarget = {
	ally_id: 'usr_jo',
	ally_keys: pub(jo),
	display_name: 'Jo',
	link_proof: proof
};
const way = (o: Partial<ApprovalTarget> = {}, now = NOW) =>
	approvalWay(me, INST, { ...ally, ...o }, null, now);

test('only a proof valid for the served key takes the place of the comparison', () => {
	assert.equal(way(), 'link');
	assert.equal(way({ link_proof: null }), 'compare');
	assert.equal(way({ link_proof: undefined }), 'compare');
	assert.equal(way({ ally_keys: null }), 'compare');
	// The instance serves another key, or the ally replaced theirs.
	assert.equal(way({ ally_keys: pub(jo2) }), 'compare');
	assert.equal(way({ rekeyed_at_ms: 4_000 }), 'compare');
	// Another account with that key, or an encryption key that isn't bound.
	assert.equal(way({ ally_id: 'usr_al' }), 'compare');
	assert.equal(way({ ally_keys: { ...pub(jo), enc_pubkey: pub(jo2).enc_pubkey } }), 'compare');
	// Tampered with, or of another member's link.
	assert.equal(way({ link_proof: { ...proof, expires_at_ms: EXPIRES * 1000 } }), 'compare');
	const other = makeLinkSecret(jo2, 'invite', INST, EXPIRES, 1_000);
	assert.equal(
		way({ link_proof: other.inviteProof(INST, me.userId, jo.userId, jo.signPk) }),
		'compare'
	);
	// Until the window ends.
	assert.equal(way({}, EXPIRES + INVITE_PROOF_GRACE_MS), 'link');
	assert.equal(way({}, EXPIRES + INVITE_PROOF_GRACE_MS + 1), 'compare');
});

test("a member who compared other keys of theirs is shown the code, not a link's word", () => {
	const old = endorsePerson(me, INST, 'usr_jo', b64(jo2.signPk), 1);
	assert.equal(approvalWay(me, INST, ally, old, NOW), 'compare');
	const same = endorsePerson(me, INST, 'usr_jo', b64(jo.signPk), 1);
	assert.equal(approvalWay(me, INST, ally, same, NOW), 'link');
});

test('with the keys locked the page only knows whether there is a proof to check', () => {
	assert.equal(approvalWay(null, INST, ally, null, NOW), 'unlock');
	assert.equal(approvalWay(me, null, ally, null, NOW), 'unlock');
	assert.equal(approvalWay(null, INST, { ...ally, link_proof: null }, null, NOW), 'compare');
	assert.equal(approvalWay(null, INST, { ...ally, rekeyed_at_ms: 1 }, null, NOW), 'compare');
});

test('approving by the link signs exactly the key the proof names', () => {
	const base = firstManifest(me, INST, 1000);
	const p = planApproval(me, INST, ally, base, null, BY_LINK, undefined, NOW);
	assert.ok(verifySigned(me.signPk, p.endorsement, personEndorsementSigningBytes));
	assert.equal(p.endorsement.subject_sign_pubkey, b64(jo.signPk));
	assert.equal(p.manifest.allies[0].sign_pubkey, b64(jo.signPk));
	assert.equal(p.compared, false);

	// The key changed since the page looked, the proof went, or it ran out.
	const refused = (e: unknown) => e instanceof CompareError && /private link/.test(e.message);
	for (const [a, now] of [
		[{ ...ally, ally_keys: pub(jo2) }, NOW],
		[{ ...ally, link_proof: null }, NOW],
		[{ ...ally, rekeyed_at_ms: 1 }, NOW],
		[ally, EXPIRES + INVITE_PROOF_GRACE_MS + 1]
	] as const) {
		assert.throws(() => planApproval(me, INST, a, base, null, BY_LINK, undefined, now), refused);
	}
	// A proof is never used unless the member approved on it.
	assert.throws(
		() => planApproval(me, INST, ally, base, null, null, undefined, NOW),
		(e) => e instanceof CompareError && /Compare the safety code/.test(e.message)
	);
});
