// Composing and reading reach outs and notes. Run with `npm test`.

import assert from 'node:assert/strict';
import { test } from 'node:test';
import {
	accountKeysFromSeed,
	accountPublicKeys,
	endorsePerson,
	type AccountKeys,
	type AccountPublicKeys
} from './crypto/account.ts';
import { b64 } from './crypto/bytes.ts';
import { groupMessageSigningBytes } from './crypto/group.ts';
import { encPublicKey, signPublicKey } from './crypto/keys.ts';
import { signWith } from './crypto/proto.ts';
import type { RosterState } from './crypto/roster.ts';
import {
	checkRecipients,
	composeMessage,
	loadDismissed,
	noteLength,
	NOT_IN_ROSTER,
	othersLine,
	readMessage,
	reachOutErrorMessage,
	REACH_OUT_SHOWN_MS,
	RecipientError,
	saveDismissed,
	shownOnHome,
	unverifiedLine,
	type CheckedRecipients,
	type Chosen,
	type MessageView,
	type RecipientKey,
	type Recipients,
	type Trusted
} from './reach-out.ts';

const INST = 'inst_0123456789abcdef';
const keysOf = (id: string, n: number) => accountKeysFromSeed(id, new Uint8Array(32).fill(n));
const pub = (k: AccountKeys): AccountPublicKeys => accountPublicKeys(k, INST, 1000);

const member = keysOf('usr_member01', 0xa1);
const allyA = keysOf('usr_ally_a', 0xa2);
const allyB = keysOf('usr_ally_b', 0xa3);
const fac = keysOf('usr_facilitator', 0xa4);

const served: Recipients = {
	instance_id: INST,
	can_sign: true,
	recipients: [
		{ user_id: allyB.userId, display_name: 'Bea', keys: pub(allyB), sender_ally: true },
		{ user_id: allyA.userId, display_name: 'Al', keys: pub(allyA), sender_ally: true },
		{ user_id: 'usr_nokey', display_name: 'No key', keys: null, sender_ally: false }
	]
};

/** The sender's allies, from their own signed recipient manifest. */
const MY_ALLIES = [allyA, allyB].map((k) => ({
	ally_id: k.userId,
	sign_pubkey: b64(k.signPk),
	enc_pubkey: b64(k.encPk)
}));
const recipients = checkRecipients(
	served,
	member,
	null,
	{ audience: 'people', userIds: [allyA.userId, allyB.userId, 'usr_nokey'] },
	{ allies: MY_ALLIES, endorsements: [], roster: null }
);

function view(text: string | null, kind: MessageView['kind'] = 'reach_out'): MessageView {
	const s = composeMessage(member, recipients, kind, null, text);
	return {
		...s,
		id: s.message.item_id,
		kind,
		author: { user_id: member.userId, display_name: 'Sam', keys: pub(member) },
		created_at_ms: 1
	};
}

test('a composed message reads for each recipient and the author', () => {
	const v = view('Rough night. Can someone call?');
	assert.deepEqual(
		v.message.recipients.map((r) => r.user_id),
		[allyA.userId, allyB.userId],
		'sorted, and only people with keys'
	);
	for (const k of [allyA, allyB, member]) {
		const r = readMessage(v, k.userId, { keys: k }, INST);
		assert.equal(r.status, 'ok', k.userId);
		assert.equal(r.text, 'Rough night. Can someone call?');
	}
	// Your own message is verified: it is signed with your own key.
	assert.equal(readMessage(v, member.userId, { keys: member }).verified, 'verified');
	assert.equal(readMessage(v, allyA.userId, {}).status, 'locked');
	// Keys of someone else than the reader don't open it.
	assert.equal(readMessage(v, allyA.userId, { keys: allyB }).status, 'locked');
	// The page expected someone else to have written it.
	assert.equal(readMessage(v, allyA.userId, { keys: allyA }, INST, member.userId).status, 'ok');
	assert.equal(
		readMessage(v, allyA.userId, { keys: allyA }, INST, 'usr_someone_else').status,
		'invalid'
	);
	assert.equal(
		readMessage(v, allyA.userId, { keys: { ...allyA, encSecret: allyB.encSecret } }).status,
		'unreadable'
	);
	const quiet = view(null);
	assert.equal(quiet.body, null);
	assert.deepEqual(readMessage(quiet, allyA.userId, {}).status, 'ok');
});

test("the reader's endorsements say whether the author is verified", () => {
	const v = view('hello');
	const read = (endorsements: Parameters<typeof readMessage>[2]['endorsements']) =>
		readMessage(v, allyA.userId, { keys: allyA, endorsements }).verified;
	assert.equal(read(null), 'unverified');
	const e = endorsePerson(allyA, INST, member.userId, b64(member.signPk), 2000);
	assert.equal(read([e]), 'verified');
	// Someone else's endorsement, or one signed by another key, counts for nothing.
	const theirs = endorsePerson(allyB, INST, member.userId, b64(member.signPk), 2000);
	assert.equal(read([theirs]), 'unverified');
	assert.equal(read([{ ...theirs, signer_id: allyA.userId }]), 'unverified');
	// They replaced their keys since: the endorsement names the old signing key.
	const old = endorsePerson(allyA, INST, member.userId, b64(fac.signPk), 2000);
	assert.equal(read([old]), 'changed');
});

test('forged, wrongly signed or swapped messages are refused', () => {
	const v = view('hello');
	const ally = { keys: allyA };
	const me = allyA.userId;
	// Signed by another key: what an operator holding only public keys could make.
	const { sig: _sig, ...header } = v.message;
	const forged = {
		...v,
		message: signWith(new Uint8Array(32).fill(9), header, groupMessageSigningBytes)
	};
	assert.equal(readMessage(forged, me, ally).status, 'invalid');
	assert.equal(readMessage(forged, me, ally).text, null);
	// The server hands out another key as the author's.
	const otherKey = { ...v, author: { ...v.author, keys: pub(keysOf(member.userId, 9)) } };
	assert.equal(readMessage(otherKey, me, ally).status, 'invalid');
	assert.equal(
		readMessage({ ...v, author: { ...v.author, keys: null } }, me, {}).status,
		'invalid'
	);
	// A real message served under another id, author, kind or instance.
	assert.equal(
		readMessage({ ...v, id: 'ffffffffffffffffffffffffffffffff' }, me, ally).status,
		'invalid'
	);
	assert.equal(
		readMessage({ ...v, author: { ...v.author, user_id: allyB.userId } }, me, ally).status,
		'invalid'
	);
	assert.equal(readMessage({ ...v, kind: 'proposal_note' }, me, ally).status, 'invalid');
	assert.equal(readMessage(v, me, ally, 'inst_other').status, 'invalid');
	// Someone it isn't addressed to.
	assert.equal(readMessage(v, 'usr_stranger', ally).status, 'invalid');
	// An edited text body.
	const other = view('something else');
	assert.equal(readMessage({ ...v, body: other.body }, me, ally).status, 'invalid');
	assert.ok(signPublicKey(member.signSeed));
});

test('composing needs someone with a key', () => {
	assert.throws(
		() =>
			composeMessage(
				member,
				{ ...recipients, recipients: [recipients.recipients[2]] } as CheckedRecipients,
				'reach_out',
				null,
				'hi'
			),
		/Nobody/
	);
	assert.throws(() => view('x'.repeat(501)), /characters/);
	assert.equal(noteLength('é✓'), 2);
});

test('wording', () => {
	assert.equal(othersLine({ call: 0, here: 0 }), null);
	assert.equal(othersLine({ call: 1, here: 0 }), "Someone answered: 1 person said they'll call.");
	assert.match(
		othersLine({ call: 2, here: 1 }) ?? '',
		/2 people said they'll call, and 1 person is there/
	);
	assert.match(reachOutErrorMessage('rate_limited', 429) ?? '', /3 times an hour/);
	assert.match(reachOutErrorMessage('keys_required', 403) ?? '', /keys/);
	assert.equal(reachOutErrorMessage('unknown', 400), null);
});

test('a reach out leaves the home page after a week, or when dismissed', () => {
	const now = 1_800_000_000_000;
	const r = { id: 'r1', created_at_ms: now - 3600_000 };
	assert.equal(shownOnHome(r, now, new Set()), true);
	assert.equal(shownOnHome(r, now, new Set(['other'])), true);
	assert.equal(shownOnHome(r, now, new Set(['r1'])), false, 'dismissed');
	const old = { id: 'r2', created_at_ms: now - REACH_OUT_SHOWN_MS };
	assert.equal(shownOnHome(old, now, new Set()), false, 'a week old');
	assert.equal(shownOnHome({ ...old, created_at_ms: old.created_at_ms + 1 }, now, new Set()), true);
});

test('what was dismissed is kept per person, only while it is served, and survives no storage', () => {
	const map = new Map<string, string>();
	const store = {
		getItem: (k: string) => map.get(k) ?? null,
		setItem: (k: string, v: string) => void map.set(k, v)
	} as Storage;
	assert.deepEqual([...loadDismissed('u', store)], []);
	saveDismissed('u', new Set(['a', 'b', 'gone']), ['a', 'b', 'c'], store);
	assert.deepEqual([...loadDismissed('u', store)].sort(), ['a', 'b']);
	assert.deepEqual([...loadDismissed('other', store)], []);
	map.set('faro.reach-outs-dismissed.v1.u', 'not json');
	assert.deepEqual([...loadDismissed('u', store)], []);
	map.set('faro.reach-outs-dismissed.v1.u', '["a", 5, null, {"id": "b"}]');
	assert.deepEqual([...loadDismissed('u', store)], ['a']);
	map.set('faro.reach-outs-dismissed.v1.u', '{"a": true}');
	assert.deepEqual([...loadDismissed('u', store)], []);
	const broken = {
		getItem: () => {
			throw new Error('off');
		},
		setItem: () => {
			throw new Error('off');
		}
	} as unknown as Storage;
	assert.deepEqual([...loadDismissed('u', broken)], []);
	saveDismissed('u', new Set(['a']), ['a'], broken);
});

// ---- A hostile instance's recipient lists -------------------------------------

const GROUP = 'fedcba9876543210fedcba9876543210';
/** Keys whose secrets the instance holds, bound properly for whoever it names. */
const serverKeys = (id: string) => pub(keysOf(id, 7));
const FAC = fac.userId;
const STRANGER = 'usr_stranger';
const stranger = keysOf(STRANGER, 0xa5);

const entry = (
	user_id: string,
	display_name: string,
	keys: AccountPublicKeys | null,
	sender_ally = false
): RecipientKey => ({ user_id, display_name, keys, sender_ally });
const list = (...people: RecipientKey[]): Recipients => ({
	instance_id: INST,
	can_sign: true,
	recipients: people
});
const rosterMember = (k: AccountKeys, role: 'participant' | 'facilitator') => ({
	user_id: k.userId,
	role,
	enc_pubkey: b64(k.encPk),
	sign_pubkey: b64(k.signPk)
});

/** The group's roster as the sender's browser verified it. */
const ROSTER: RosterState = {
	instance_id: INST,
	group_id: GROUP,
	next_seq: 4,
	head: 'b3:' + '1'.repeat(64),
	epoch: 2,
	epoch_key_check: 'b3:' + '2'.repeat(64),
	members: {
		[member.userId]: rosterMember(member, 'participant'),
		[allyA.userId]: rosterMember(allyA, 'participant'),
		[FAC]: rosterMember(fac, 'facilitator')
	},
	epoch_checks: {}
};
const trusted: Trusted = { allies: MY_ALLIES, endorsements: [], roster: ROSTER };
const check = (r: Recipients, groupId: string | null, chosen: Chosen, t: Trusted = trusted) =>
	checkRecipients(r, member, groupId, chosen, t);
const allies: Chosen = { audience: 'allies' };
const facilitators: Chosen = { audience: 'facilitators' };

test('every key the server serves must be bound to the signing key served with it', () => {
	const people: Chosen = { audience: 'people', userIds: [STRANGER] };
	// The instance's own encryption key, with the person's real signing key and binding.
	const swapped = { ...pub(stranger), enc_pubkey: b64(encPublicKey(new Uint8Array(32).fill(7))) };
	const unbound = { ...pub(stranger), enc_binding: serverKeys(STRANGER).enc_binding };
	const elsewhere = accountPublicKeys(stranger, 'inst_other', 1000);
	for (const keys of [swapped, unbound, elsewhere]) {
		assert.throws(() => check(list(entry(STRANGER, 'Jo', keys)), null, people), /don't check out/);
	}
	// Even for someone you'd take as unverified.
	assert.equal(
		check(list(entry(STRANGER, 'Jo', pub(stranger))), null, people).recipients[0].trust,
		'unverified'
	);
});

test('your allies: keys come from your own manifest, not from the server', () => {
	const ok = check(
		list(entry(allyA.userId, 'Al', pub(allyA)), entry(allyB.userId, 'Bea', pub(allyB))),
		null,
		allies
	);
	assert.deepEqual(
		ok.recipients.map((p) => [p.trust, p.sender_ally]),
		[
			['ally', true],
			['ally', true]
		],
		'sender_ally is worked out here, whatever the server said'
	);
	assert.equal(unverifiedLine(ok), null);
	// The real allies plus one extra entry holding the instance's own keys.
	assert.throws(
		() =>
			check(
				list(
					entry(allyA.userId, 'Al', pub(allyA), true),
					entry(STRANGER, 'Helper', serverKeys(STRANGER), true)
				),
				null,
				allies
			),
		(e: unknown) =>
			e instanceof RecipientError && /Helper, who isn't someone you chose/.test(e.message)
	);
	// A real ally with keys swapped, and sender_ally set to look trusted.
	assert.throws(
		() => check(list(entry(allyA.userId, 'Al', serverKeys(allyA.userId), true)), null, allies),
		/aren't the ones in your ally list/
	);
	// A malformed key is never "the same".
	assert.throws(
		() =>
			check(
				list(entry(allyA.userId, 'Al', { ...pub(allyA), enc_pubkey: 'not a key' }, true)),
				null,
				allies
			),
		/don't check out/
	);
	// Someone listed twice (with two keys).
	assert.throws(
		() =>
			check(
				list(
					entry(allyA.userId, 'Al', pub(allyA)),
					entry(allyA.userId, 'Al', serverKeys(allyA.userId))
				),
				null,
				allies
			),
		/twice/
	);
	// No manifest yet: nobody is your ally.
	assert.throws(
		() =>
			check(list(entry(allyA.userId, 'Al', pub(allyA))), null, allies, {
				allies: [],
				endorsements: [],
				roster: null
			}),
		/isn't someone you chose/
	);
	// People without keys are listed (they are told), but nothing is sealed to them.
	const nokey = check(list(entry(allyA.userId, 'Al', null)), null, allies);
	assert.equal(nokey.recipients[0].trust, null);
});

test('people you verified: your endorsement must name the signing key served now', () => {
	const people: Chosen = { audience: 'people', userIds: [STRANGER] };
	const e = endorsePerson(member, INST, STRANGER, b64(stranger.signPk), 2000);
	const t: Trusted = { ...trusted, endorsements: [e] };
	assert.equal(
		check(list(entry(STRANGER, 'Jo', pub(stranger))), null, people, t).recipients[0].trust,
		'verified'
	);
	// In a group too, where an unchecked key is refused.
	assert.equal(
		check(list(entry(STRANGER, 'Jo', pub(stranger))), GROUP, people, t).recipients[0].trust,
		'verified'
	);
	// The instance serves its own keys for them: not verified, so in a group refused.
	assert.equal(
		check(list(entry(STRANGER, 'Jo', serverKeys(STRANGER))), null, people, t).recipients[0].trust,
		'unverified'
	);
	assert.throws(
		() => check(list(entry(STRANGER, 'Jo', serverKeys(STRANGER))), GROUP, people, t),
		/isn't in this group's member list yet/
	);
	// One by someone else, or theirs passed off as yours.
	const byOther = endorsePerson(allyA, INST, STRANGER, b64(stranger.signPk), 2000);
	const forged = { ...byOther, signer_id: member.userId };
	for (const bad of [forged, byOther]) {
		assert.equal(
			check(list(entry(STRANGER, 'Jo', pub(stranger))), null, people, {
				...trusted,
				endorsements: [bad]
			}).recipients[0].trust,
			'unverified'
		);
	}
	// Your own manifest comes first: an ally is `ally`, endorsed or not.
	const a = endorsePerson(member, INST, allyA.userId, b64(allyA.signPk), 2000);
	assert.equal(
		check(list(entry(allyA.userId, 'Al', pub(allyA))), null, allies, {
			...trusted,
			endorsements: [a]
		}).recipients[0].trust,
		'ally'
	);
});

test('in a group: keys come from the roster this browser verified', () => {
	const ok = check(list(entry(FAC, 'Fran', pub(fac))), GROUP, facilitators);
	assert.equal(ok.recipients[0].trust, 'roster');
	assert.equal(ok.group_id, GROUP);
	// A participant passed off as a facilitator.
	assert.throws(
		() =>
			check(
				list(entry(FAC, 'Fran', pub(fac)), entry(allyA.userId, 'Al', pub(allyA))),
				GROUP,
				facilitators
			),
		/Al, who isn't someone you chose/
	);
	// A facilitator's keys swapped for the instance's.
	assert.throws(
		() => check(list(entry(FAC, 'Fran', serverKeys(FAC))), GROUP, facilitators),
		/aren't the ones in this group's member list/
	);
	// Named people: only the ones you named, each with their roster (or ally) keys.
	const named = check(
		list(entry(FAC, 'Fran', pub(fac)), entry(allyA.userId, 'Al', pub(allyA))),
		GROUP,
		{ audience: 'people', userIds: [FAC, allyA.userId] }
	);
	assert.deepEqual(
		named.recipients.map((p) => p.trust),
		['roster', 'ally']
	);
	assert.throws(
		() =>
			check(
				list(entry(FAC, 'Fran', pub(fac)), entry(STRANGER, 'Extra', serverKeys(STRANGER))),
				GROUP,
				{ audience: 'people', userIds: [FAC] }
			),
		/Extra, who isn't someone you chose/
	);
	// Someone you named who isn't in the verified roster: in a group, no unchecked key.
	assert.throws(
		() =>
			check(list(entry(STRANGER, 'New', serverKeys(STRANGER))), GROUP, {
				audience: 'people',
				userIds: [STRANGER]
			}),
		/isn't in this group's member list yet/
	);
	// "My allies in this group": your allies who are in the roster.
	assert.throws(
		() => check(list(entry(allyB.userId, 'Bea', pub(allyB))), GROUP, allies),
		/isn't someone you chose/
	);
	assert.equal(
		check(list(entry(allyA.userId, 'Al', pub(allyA))), GROUP, allies).recipients[0].trust,
		'ally'
	);
	// No verified roster, one with no entries, another group's, another instance's.
	const one = list(entry(FAC, 'Fran', pub(fac)));
	const without = (roster: RosterState | null): Trusted => ({ ...trusted, roster });
	assert.throws(() => check(one, GROUP, facilitators, without(null)), /signed yet/);
	assert.throws(
		() => check(one, GROUP, facilitators, without({ ...ROSTER, next_seq: 0 })),
		/signed yet/
	);
	assert.throws(
		() => check(one, GROUP, facilitators, without({ ...ROSTER, group_id: 'other' })),
		/member list/
	);
	assert.throws(
		() => check({ ...one, instance_id: 'inst_other' }, GROUP, facilitators),
		/member list/
	);
});

test('outside a group, a link who is not your ally is accepted, marked not yet verified', () => {
	const r = check(
		list(entry(STRANGER, 'Jo', pub(stranger)), entry(allyA.userId, 'Al', pub(allyA))),
		null,
		{ audience: 'people', userIds: [STRANGER, allyA.userId] }
	);
	assert.deepEqual(
		r.recipients.map((p) => p.trust),
		['unverified', 'ally']
	);
	assert.match(unverifiedLine(r) ?? '', /The keys of Jo aren't .*not yet verified/);
	// Never for one of your allies: their keys must be the ones you signed.
	assert.throws(
		() =>
			check(list(entry(allyA.userId, 'Al', serverKeys(allyA.userId))), null, {
				audience: 'people',
				userIds: [allyA.userId]
			}),
		/ally list/
	);
	// A join request's note: the facilitators of a group you aren't in yet.
	const jr = check(list(entry(FAC, 'Fran', serverKeys(FAC))), GROUP, {
		audience: 'join_request'
	});
	assert.equal(jr.recipients[0].trust, 'unverified');
	assert.throws(
		() =>
			check(list(entry(allyA.userId, 'Al', serverKeys(allyA.userId))), GROUP, {
				audience: 'join_request'
			}),
		/ally list/
	);
});

test('nothing is sealed to an unchecked list, or to one checked for another group', () => {
	assert.throws(
		() => composeMessage(member, served as unknown as CheckedRecipients, 'reach_out', null, 'hi'),
		RecipientError
	);
	assert.throws(() => composeMessage(member, recipients, 'reach_out', GROUP, 'hi'), RecipientError);
	const to = check(list(entry(FAC, 'Fran', pub(fac))), GROUP, facilitators);
	const s = composeMessage(member, to, 'reach_out', GROUP, 'hi');
	assert.deepEqual(
		s.message.recipients.map((p) => [p.user_id, p.enc_pubkey]),
		[[FAC, b64(fac.encPk)]]
	);
});

test("a group message's signing key must be its author's in the verified roster", () => {
	const to = check(list(entry(allyA.userId, 'Al', pub(allyA))), GROUP, {
		audience: 'people',
		userIds: [allyA.userId]
	});
	const s = composeMessage(member, to, 'proposal_note', GROUP, 'hello');
	const v: MessageView = {
		...s,
		id: s.message.item_id,
		kind: 'proposal_note',
		author: { user_id: member.userId, display_name: 'Sam', keys: pub(member) },
		created_at_ms: 1
	};
	const read = (x: MessageView, roster: RosterState | null) =>
		readMessage(x, allyA.userId, { keys: allyA }, INST, null, GROUP, roster);
	assert.equal(read(v, ROSTER).status, 'ok');
	assert.equal(read(v, ROSTER).text, 'hello');
	// The instance signs a note in Sam's name with its own key, and serves that key as Sam's.
	const evil = keysOf(member.userId, 9);
	const { sig: _sig, ...header } = v.message;
	const forged: MessageView = {
		...v,
		message: signWith(evil.signSeed, header, groupMessageSigningBytes),
		author: { ...v.author, keys: pub(evil) }
	};
	assert.equal(
		read(forged, null).status,
		'ok',
		'without the roster, only the served key is checked'
	);
	assert.equal(read(forged, null).verified, 'unverified');
	assert.equal(read(forged, ROSTER).status, 'invalid');
	// An author who isn't in the roster at all.
	const gone = { ...ROSTER, members: { [allyA.userId]: ROSTER.members[allyA.userId] } };
	assert.equal(read(v, gone).reason, NOT_IN_ROSTER);
	// A roster with no entries yet has nothing to check against.
	assert.equal(read(v, { ...gone, next_seq: 0 }).status, 'ok');
	// Another group's roster is refused.
	assert.equal(read(v, { ...ROSTER, group_id: 'other' }).status, 'invalid');
	// A join request's note is from someone not in the group yet.
	const jr = composeMessage(
		member,
		check(list(entry(allyA.userId, 'Al', pub(allyA))), GROUP, { audience: 'join_request' }),
		'join_request_note',
		GROUP,
		'let me in'
	);
	const jv: MessageView = { ...v, ...jr, id: jr.message.item_id, kind: 'join_request_note' };
	assert.equal(read(jv, gone).status, 'ok');
});
