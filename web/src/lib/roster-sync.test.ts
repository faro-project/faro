// The client's checkpoint rules against a hostile instance (GROUPS.md §19,
// Phase C): a persisted (seq, hash), and a fork, a rollback, a withheld
// entry or a forged entry refused while the last accepted roster is kept.

import assert from 'node:assert/strict';
import { test } from 'node:test';
import { b64 } from './crypto/bytes.ts';
import { accountKeysFromSeed, accountPublicKeys, endorsePerson } from './crypto/account.ts';
import { encPublicKey, signPublicKey } from './crypto/keys.ts';
import type { Signed } from './crypto/proto.ts';
import {
	checkpointOf,
	emptyRoster,
	prepareEntries,
	signSnapshot,
	type RosterChange,
	type RosterEntry,
	type RosterMember,
	type RosterSnapshot,
	type RosterState
} from './crypto/roster.ts';
import {
	memoryStore,
	changeKey,
	checkPendingKeys,
	refuseUnbound,
	splitPending,
	syncRoster,
	type RosterPage,
	type RosterSource
} from './roster-sync.ts';

const INST = 'inst_test';
const G = 'grp1';
const fSeed = new Uint8Array(32).fill(1);
const F = 'usr_f';

function joinOf(id: string, n: number, sign?: Uint8Array): RosterChange {
	return {
		kind: 'join',
		user_id: id,
		role: sign ? 'facilitator' : 'participant',
		enc_pubkey: b64(encPublicKey(new Uint8Array(32).fill(n))),
		// Everyone has a signing key (PROTOCOL.md §15.6); a facilitator's signs.
		sign_pubkey: b64(signPublicKey(sign ?? new Uint8Array(32).fill(n + 100)))
	};
}

function memberOf(c: RosterChange): RosterMember {
	if (c.kind !== 'join') throw new Error('not a join');
	const { user_id, role, enc_pubkey, sign_pubkey } = c;
	return { user_id, role, enc_pubkey, sign_pubkey };
}

/** A log of `n` entries: the facilitator, then one join per entry. */
function makeLog(n: number, seed = fSeed): { log: Signed<RosterEntry>[]; states: RosterState[] } {
	let s = emptyRoster(INST, G);
	const log: Signed<RosterEntry>[] = [];
	const states: RosterState[] = [];
	for (let i = 0; i < n; i++) {
		const change = i === 0 ? joinOf(F, 50, seed) : joinOf(`usr_p${i}`, 50 + i);
		const r = prepareEntries(s, [change], F, seed, { now: 1000 + i });
		s = r.state;
		log.push(r.entries[0].entry);
		states.push(s);
	}
	return { log, states };
}

/** An instance serving `log` (and `snapshots`), 2 entries per page. */
function source(
	log: Signed<RosterEntry>[],
	snapshots: Signed<RosterSnapshot>[] = [],
	head = log.length ? { seq: log.length - 1, hash: '' } : null
): RosterSource {
	return {
		async page(after): Promise<RosterPage> {
			const from = after === null ? 0 : after + 1;
			const rest = log.filter((e) => e.seq >= from);
			const last = log[log.length - 1];
			return {
				head: head && last ? { seq: head.seq, hash: head.hash || hashOf(last) } : null,
				epoch: 0,
				latest_snapshot_seq: snapshots.length ? snapshots[snapshots.length - 1].seq : null,
				entries: structuredClone(rest.slice(0, 2)),
				more: rest.length > 2
			};
		},
		async snapshot(max) {
			const ok = snapshots.filter((s) => max === null || s.seq <= max);
			return ok.length ? structuredClone(ok[ok.length - 1]) : null;
		}
	};
}

const hashes = new Map<Signed<RosterEntry>, string>();
function hashOf(e: Signed<RosterEntry>): string {
	return hashes.get(e) ?? '';
}

function remember(log: Signed<RosterEntry>[], states: RosterState[]) {
	log.forEach((e, i) => hashes.set(e, states[i].head));
}

test('a first sync accepts the log and persists the checkpoint', async () => {
	const { log, states } = makeLog(5);
	remember(log, states);
	const store = memoryStore();
	const r = await syncRoster(source(log), store, INST, G);
	assert.equal(r.problem, null, r.warning ?? '');
	assert.deepEqual(checkpointOf(r.state), checkpointOf(states[4]));
	assert.deepEqual(store.stored?.head, checkpointOf(states[4]));
	// A second sync with nothing new is quiet.
	const again = await syncRoster(source(log), store, INST, G);
	assert.equal(again.problem, null);
});

test('a rollback is refused and the newer roster kept', async () => {
	const { log, states } = makeLog(5);
	remember(log, states);
	const store = memoryStore();
	await syncRoster(source(log), store, INST, G);
	const r = await syncRoster(source(log.slice(0, 3)), store, INST, G);
	assert.equal(r.problem, 'rollback');
	assert.deepEqual(checkpointOf(r.state), checkpointOf(states[4]));
	assert.deepEqual(store.stored?.head, checkpointOf(states[4]));
	// An instance that pretends the log is empty, too.
	const empty = await syncRoster(source([]), store, INST, G);
	assert.equal(empty.problem, 'rollback');
});

test('a fork is refused, whether at the head or later', async () => {
	const { log, states } = makeLog(4);
	remember(log, states);
	const store = memoryStore();
	await syncRoster(source(log.slice(0, 3)), store, INST, G);
	// Another history from seq 2 on, signed by the same facilitator.
	let s = states[1];
	const alt: Signed<RosterEntry>[] = log.slice(0, 2);
	const altStates = states.slice(0, 2);
	for (let i = 2; i < 4; i++) {
		const r = prepareEntries(s, [joinOf(`usr_q${i}`, 90 + i)], F, fSeed, { now: 5000 + i });
		s = r.state;
		alt.push(r.entries[0].entry);
		altStates.push(s);
	}
	remember(alt, altStates);
	const r = await syncRoster(source(alt), store, INST, G);
	assert.equal(r.problem, 'fork');
	assert.deepEqual(checkpointOf(r.state), checkpointOf(states[2]));
});

test('withheld entries: a gap is refused, a short log is reported incomplete', async () => {
	const { log, states } = makeLog(5);
	remember(log, states);
	const store = memoryStore();
	await syncRoster(source(log.slice(0, 2)), store, INST, G);
	const gap = await syncRoster(source([...log.slice(0, 2), ...log.slice(3)]), store, INST, G);
	assert.equal(gap.problem, 'gap');
	assert.deepEqual(checkpointOf(gap.state), checkpointOf(states[1]));
	// The instance claims seq 4 but serves only up to 3.
	const short = await syncRoster(
		source(log.slice(0, 4), [], { seq: 4, hash: states[4].head }),
		store,
		INST,
		G
	);
	assert.equal(short.problem, 'incomplete');
	assert.deepEqual(checkpointOf(short.state), checkpointOf(states[3]));
});

test('a forged entry is refused, and everything before it kept', async () => {
	const { log, states } = makeLog(4);
	remember(log, states);
	const forged = structuredClone(log);
	// The instance changes an entry the facilitator signed (here its time;
	// any field, such as a join's key, fails the same way).
	forged[3] = { ...forged[3], at_ms: forged[3].at_ms + 1 };
	const store = memoryStore();
	const r = await syncRoster(source(forged), store, INST, G);
	assert.equal(r.problem, 'bad_signature');
	assert.deepEqual(checkpointOf(r.state), checkpointOf(states[2]));
	assert.deepEqual(store.stored?.head, checkpointOf(states[2]));
});

test('with only a head stored (an older checkpoint), the roster is replayed from the first entry', async () => {
	const { log, states } = makeLog(6);
	remember(log, states);
	const snaps = [signSnapshot(states[2], F, fSeed, 7000)];
	const store = memoryStore();
	store.stored = { head: checkpointOf(states[3])! };
	const r = await syncRoster(source(log, snaps), store, INST, G);
	assert.equal(r.problem, null, r.warning ?? '');
	assert.deepEqual(checkpointOf(r.state), checkpointOf(states[5]));
	// With a head that isn't in the instance's log: a fork.
	const store2 = memoryStore();
	store2.stored = { head: { seq: 3, hash: states[2].head } };
	const bad = await syncRoster(source(log, snaps), store2, INST, G);
	assert.equal(bad.problem, 'fork');
});

test('with only the head and digest stored, a forged snapshot at the head is refused', async () => {
	const { log, states } = makeLog(6);
	remember(log, states);
	// What the store keeps when the roster doesn't fit.
	const full = memoryStore();
	full.save(states[3]);
	const headOnly = { head: full.stored!.head, digest: full.stored!.digest };
	assert.ok(headOnly.digest);

	// The instance's own key as the only facilitator, at the real head's seq
	// and hash, with a member nobody let in. It verifies by itself, and
	// replaying nothing on top of it reaches the head exactly.
	const eSeed = new Uint8Array(32).fill(9);
	const forgedState: RosterState = {
		...states[3],
		members: {
			usr_evil: memberOf(joinOf('usr_evil', 99, eSeed)),
			usr_spy: memberOf(joinOf('usr_spy', 98))
		}
	};
	const forged = signSnapshot(forgedState, 'usr_evil', eSeed, 7000);

	const store = memoryStore();
	store.stored = structuredClone(headOnly);
	const r = await syncRoster(source(log, [forged]), store, INST, G);
	assert.equal(r.problem, 'fork');
	assert.deepEqual(store.stored, headOnly, 'the checkpoint is kept');
	assert.ok(!('usr_spy' in r.state.members));

	// A genuine snapshot below the head rebuilds the same roster and syncs on.
	const good = memoryStore();
	good.stored = structuredClone(headOnly);
	const ok = await syncRoster(
		source(log, [signSnapshot(states[2], F, fSeed, 7000)]),
		good,
		INST,
		G
	);
	assert.equal(ok.problem, null, ok.warning ?? '');
	assert.deepEqual(checkpointOf(ok.state), checkpointOf(states[5]));

	// A checkpoint saved before digests existed never uses a snapshot: it
	// replays from the first entry, which the head pins.
	const legacy = memoryStore();
	legacy.stored = { head: headOnly.head };
	const old = await syncRoster(source(log, [forged]), legacy, INST, G);
	assert.equal(old.problem, null, old.warning ?? '');
	assert.deepEqual(Object.keys(old.state.members).sort(), Object.keys(states[5].members).sort());
	assert.ok(legacy.stored?.digest, 'the next save adds the digest');
});

test('a new browser starts from the latest snapshot', async () => {
	const { log, states } = makeLog(6);
	remember(log, states);
	const snaps = [signSnapshot(states[3], F, fSeed, 7000)];
	const pages: (number | null)[] = [];
	const src = source(log, snaps);
	const spy: RosterSource = {
		page: (a) => {
			pages.push(a);
			return src.page(a);
		},
		snapshot: src.snapshot
	};
	const r = await syncRoster(spy, memoryStore(), INST, G);
	assert.equal(r.problem, null, r.warning ?? '');
	assert.deepEqual(checkpointOf(r.state), checkpointOf(states[5]));
	// It asked for the entries after the snapshot, not the whole log.
	assert.deepEqual(pages, [null, 3]);
	// A snapshot for another group is refused.
	const other = signSnapshot({ ...states[3], group_id: 'grp2' }, F, fSeed, 7000);
	const r2 = await syncRoster(source(log, [other]), memoryStore(), INST, G);
	assert.equal(r2.problem, 'wrong_group');
});

test('pending work: removals are signed automatically, new keys and roles need approval', () => {
	const me = { userId: F, encPk: 'E', signPk: 'S' };
	const r = splitPending(
		[
			{ kind: 'join', user_id: 'usr_a', role: 'participant', enc_pubkey: 'x', sign_pubkey: 'xs' },
			{ kind: 'leave', user_id: 'usr_b' },
			{ kind: 'remove', user_id: 'usr_c' },
			{ kind: 'role', user_id: 'usr_d', role: 'facilitator' },
			{ kind: 'keys', user_id: 'usr_e', enc_pubkey: 'y', sign_pubkey: 'ys' },
			{ kind: 'join', user_id: F, role: 'facilitator', enc_pubkey: 'E', sign_pubkey: 'S' },
			{ kind: 'join', user_id: 'usr_k', role: 'participant', enc_pubkey: 'z', sign_pubkey: null }
		],
		me
	);
	assert.deepEqual(
		r.auto.map((c) => c.user_id),
		['usr_b', 'usr_c', F]
	);
	// Someone without a signing key can't be on the roster (§15.6).
	assert.deepEqual(
		r.refused.map((c) => c.user_id),
		['usr_k']
	);
	// A role change decides who signs the member list: the instance proposing
	// one isn't enough.
	assert.deepEqual(
		r.approve.map((c) => c.user_id),
		['usr_a', 'usr_d', 'usr_e']
	);
	// Nor is it enough for the facilitator's own removal.
	const self = splitPending([{ kind: 'remove', user_id: F }], me);
	assert.deepEqual(self.approve.length, 1);
	// An approval is for that exact change, not for the next one about the same person.
	const join = r.approve[0];
	assert.notEqual(
		changeKey(join),
		changeKey({ ...join, enc_pubkey: 'other' } as typeof join),
		'another key is another change'
	);
	assert.notEqual(
		changeKey({ kind: 'role', user_id: 'usr_d', role: 'facilitator' }),
		changeKey({ kind: 'role', user_id: 'usr_d', role: 'participant' })
	);
	// The instance offering the facilitator's own keys with one of its own.
	const evil = splitPending(
		[{ kind: 'keys', user_id: F, enc_pubkey: 'E', sign_pubkey: 'EVIL' }],
		me
	);
	assert.equal(evil.refused.length, 1);
	assert.equal(evil.auto.length + evil.approve.length, 0);
});

test('a join is approved only with keys whose binding verifies, and says if they are verified', () => {
	const me = accountKeysFromSeed(F, new Uint8Array(32).fill(0x31));
	const jo = accountKeysFromSeed('usr_jo', new Uint8Array(32).fill(0x32));
	const pub = accountPublicKeys(jo, INST, 1000);
	const join: RosterChange = {
		kind: 'join',
		user_id: 'usr_jo',
		role: 'participant',
		enc_pubkey: pub.enc_pubkey,
		sign_pubkey: pub.sign_pubkey
	};
	const bindings = { usr_jo: pub.enc_binding };
	assert.deepEqual(checkPendingKeys(INST, join, bindings, me, []), {
		ok: true,
		status: 'unverified'
	});
	const e = endorsePerson(me, INST, 'usr_jo', pub.sign_pubkey, 2000);
	assert.deepEqual(checkPendingKeys(INST, join, bindings, me, [e]), {
		ok: true,
		status: 'verified'
	});
	// A role change names no keys.
	assert.equal(
		checkPendingKeys(
			INST,
			{ kind: 'role', user_id: 'usr_jo', role: 'facilitator' },
			bindings,
			me,
			[]
		),
		null
	);

	// No binding, one for another key, or the instance's own encryption key.
	const other = accountPublicKeys(accountKeysFromSeed('usr_jo', new Uint8Array(32).fill(9)), INST);
	const swapped: RosterChange = { ...join, enc_pubkey: other.enc_pubkey };
	for (const [c, b] of [
		[join, undefined],
		[join, {}],
		[join, { usr_jo: other.enc_binding }],
		[swapped, bindings],
		[{ ...join, sign_pubkey: null }, bindings]
	] as const) {
		const k = checkPendingKeys(INST, c, b, me, [e]);
		assert.equal(k?.ok, false);
	}

	const split = refuseUnbound(
		splitPending([join, swapped, { kind: 'leave', user_id: 'usr_b' }], {
			userId: F,
			encPk: b64(me.encPk),
			signPk: b64(me.signPk)
		}),
		INST,
		bindings,
		me
	);
	assert.deepEqual(split.approve, [join]);
	assert.deepEqual(split.refused, [swapped]);
	assert.equal(split.auto.length, 1);
});
