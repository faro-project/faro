// Verifying a person and approving an ally (person.ts, approval.ts,
// PROTOCOL.md §15.4, §15.5): an endorsement counts only for the signing key
// it names and only under this account's own key, a comparison is recorded
// only for the key on screen, and the list approving an ally holds exactly
// the key endorsed. Run with `npm test`.

import assert from 'node:assert/strict';
import { test } from 'node:test';
import {
	accountKeysFromSeed,
	accountPublicKeys,
	endorsePerson,
	type AccountKeys
} from '../crypto/account.ts';
import { b64 } from '../crypto/bytes.ts';
import { safetyCode } from '../crypto/keys.ts';
import {
	checkManifest,
	manifestSigningBytes,
	personEndorsementSigningBytes,
	signWith,
	verifySigned
} from '../crypto/proto.ts';
import { approvalManifest, codeForAlly, planApproval, type ApprovalTarget } from './approval.ts';
import { firstManifest } from './manifest-trust.ts';
import {
	CompareError,
	endorseCompared,
	endorsedKey,
	endorsementOf,
	safetyCodeWith,
	statusOf,
	verificationOf
} from './person.ts';

const INST = 'inst_test';
const keysOf = (id: string, n: number) => accountKeysFromSeed(id, new Uint8Array(32).fill(n));
const me = keysOf('usr_member', 1);
const jo = keysOf('usr_jo', 2);
/** Jo after replacing their keys (§15.7). */
const jo2 = keysOf('usr_jo', 3);
const pub = (k: AccountKeys) => accountPublicKeys(k, INST, 1000);
const isCompare = (re: RegExp) => (e: unknown) => e instanceof CompareError && re.test(e.message);

test('an endorsement verifies a person for the signing key it names', () => {
	const served = pub(jo);
	assert.equal(statusOf(INST, me, 'usr_jo', served, []), 'unverified');
	const e = endorseCompared(me, INST, 'usr_jo', served, served.sign_pubkey, 5);
	assert.ok(verifySigned(me.signPk, e, personEndorsementSigningBytes));
	assert.deepEqual([e.signer_id, e.subject_id, e.endorsed_at_ms], [me.userId, 'usr_jo', 5]);
	assert.equal(statusOf(INST, me, 'usr_jo', served, [e]), 'verified');
	assert.equal(verificationOf('verified'), 'verified');
	// They replaced their keys: the endorsement names the old one.
	assert.equal(statusOf(INST, me, 'usr_jo', pub(jo2), [e]), 'keys_replaced');
	assert.equal(verificationOf('keys_replaced'), 'changed');
	// Keys whose binding doesn't verify, whatever the endorsement says.
	const unbound = { ...served, enc_pubkey: pub(jo2).enc_pubkey };
	assert.equal(statusOf(INST, me, 'usr_jo', unbound, [e]), 'bad_keys');
	assert.equal(verificationOf('bad_keys'), 'unverified');
	assert.equal(verificationOf(null), 'unverified');
	// Someone else's endorsement, or one forged in this account's name.
	const theirs = endorsePerson(keysOf('usr_al', 4), INST, 'usr_jo', served.sign_pubkey, 6);
	assert.equal(statusOf(INST, me, 'usr_jo', served, [theirs]), 'unverified');
	assert.equal(
		statusOf(INST, me, 'usr_jo', served, [{ ...theirs, signer_id: me.userId }]),
		'unverified'
	);
});

test('the newest endorsement of the person counts, and only this account signs the key used', () => {
	const old = endorsePerson(me, INST, 'usr_jo', b64(jo.signPk), 1);
	const now = endorsePerson(me, INST, 'usr_jo', b64(jo2.signPk), 2);
	const other = endorsePerson(me, INST, 'usr_al', b64(jo.signPk), 3);
	assert.equal(endorsementOf([old, now, other], me.userId, 'usr_jo'), now);
	assert.equal(endorsementOf([now, old], me.userId, 'usr_jo'), now);
	assert.equal(endorsementOf(null, me.userId, 'usr_jo'), null);
	assert.equal(endorsementOf([old], 'usr_someone', 'usr_jo'), null);
	// The key a feed is checked against: the one this account endorsed.
	assert.equal(endorsedKey(INST, me, 'usr_jo', [old, now]), b64(jo2.signPk));
	assert.equal(endorsedKey('inst_other', me, 'usr_jo', [old]), null);
	const forged = { ...endorsePerson(jo, INST, 'usr_al', b64(jo.signPk), 9), signer_id: me.userId };
	assert.equal(endorsedKey(INST, me, 'usr_al', [forged]), null);
	assert.equal(endorsedKey(INST, me, 'usr_jo', []), null);
});

test('a comparison is recorded only for the key on screen, with keys that check out', () => {
	const served = pub(jo);
	assert.equal(safetyCodeWith(me, INST, 'usr_jo', served), safetyCode(me.signPk, jo.signPk));
	assert.equal(safetyCodeWith(me, INST, 'usr_jo', null), null);
	assert.equal(safetyCodeWith(me, INST, 'usr_other', served), null, 'bound to someone else');
	// The keys changed while comparing.
	assert.throws(
		() => endorseCompared(me, INST, 'usr_jo', pub(jo2), served.sign_pubkey),
		isCompare(/changed while you were comparing/)
	);
	assert.throws(() => endorseCompared(me, INST, 'usr_jo', served, null), isCompare(/changed/));
	assert.throws(() => endorseCompared(me, INST, 'usr_jo', null, 'x'), isCompare(/no keys/));
	const unbound = { ...served, enc_binding: pub(jo2).enc_binding };
	assert.throws(
		() => endorseCompared(me, INST, 'usr_jo', unbound, served.sign_pubkey),
		isCompare(/don't check out/)
	);
});

test('approving an ally signs exactly the key endorsed into the next list', () => {
	const base = firstManifest(me, INST, 1000);
	const ally: ApprovalTarget = { ally_id: 'usr_jo', ally_keys: pub(jo), display_name: 'Jo' };
	assert.equal(codeForAlly(me, INST, ally), safetyCode(me.signPk, jo.signPk));
	assert.equal(codeForAlly(null, INST, ally), null);

	// Compared just now: a new endorsement.
	const p = planApproval(me, INST, ally, base, null, ally.ally_keys!.sign_pubkey, undefined, 2000);
	assert.equal(p.compared, true);
	assert.equal(p.endorsement.subject_sign_pubkey, b64(jo.signPk));
	assert.equal(p.manifest.version, 2);
	assert.deepEqual(p.manifest.allies, [
		{ ally_id: 'usr_jo', sign_pubkey: b64(jo.signPk), enc_pubkey: b64(jo.encPk), name: 'Jo' }
	]);
	const signed = signWith(me.signSeed, p.manifest, manifestSigningBytes);
	assert.equal(checkManifest(signed, me.signPk, INST, me.userId), null);

	// Verified before (say, in a group): no second comparison.
	const again = planApproval(me, INST, ally, base, p.endorsement, null, undefined, 3000);
	assert.equal(again.compared, false);
	assert.equal(again.endorsement, p.endorsement);

	// Not compared, or compared for keys since replaced.
	assert.throws(
		() => planApproval(me, INST, ally, base, null, null),
		isCompare(/Compare the safety code/)
	);
	const replaced: ApprovalTarget = { ...ally, ally_keys: pub(jo2) };
	assert.throws(
		() => planApproval(me, INST, replaced, base, p.endorsement, null),
		isCompare(/replaced their keys/)
	);
	// The code on screen was for other keys than the ones served now.
	assert.throws(
		() => planApproval(me, INST, replaced, base, null, b64(jo.signPk)),
		isCompare(/changed/)
	);
	// Keys that don't check out, or none.
	const unbound = { ...ally, ally_keys: { ...pub(jo), enc_pubkey: pub(jo2).enc_pubkey } };
	assert.throws(
		() => planApproval(me, INST, unbound, base, p.endorsement, b64(jo.signPk)),
		isCompare(/don't check out/)
	);
	assert.throws(
		() => approvalManifest(base, INST, { ...ally, ally_keys: null }),
		isCompare(/no keys/)
	);
});
