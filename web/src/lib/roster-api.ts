// A group's roster log and epoch keys, against the instance's API
// (docs/PROTOCOL.md §10, GROUPS.md §10.3 and §10.5). The rules are in
// `roster-sync.ts` and `crypto/roster.ts`; this file fetches, persists and
// uploads.
//
// What later group features (check-ins sealed with epoch keys, the group
// safety code) build on:
//
// * `loadRoster(groupId, userId)`: the verified roster, with any warning.
// * `currentEpochKey(groupId, state, encSecret)`: the current epoch key,
//   opened and checked against the signed roster.
// * `rosterPending(groupId)`: `posting_paused` says whether whole-group
//   posting must wait ("Waiting for a facilitator to update the group").
// * `groupSafetyCode` in `crypto/roster.ts`, from `checkpointOf(state)`.

import { api, nullOn404, seg } from './api.ts';
import type { AccountKeys } from './crypto/account.ts';
import { b64, wipe, type Bytes } from './crypto/bytes.ts';
import { signPublicKey } from './crypto/keys.ts';
import {
	checkpointOf,
	listsKeys,
	MAX_ROSTER_PAGE_BYTES,
	MAX_ROSTER_SNAPSHOT_BYTES,
	openEpochKey,
	prepareEntries,
	signSnapshot,
	type RosterChange,
	type RosterSnapshot,
	type RosterState
} from './crypto/roster.ts';
import type { Signed } from './crypto/proto.ts';
import { instance } from './instance.svelte.ts';
import {
	changeKey,
	refuseUnbound,
	splitPending,
	storageStore,
	syncRoster,
	type OwnKeys,
	type RosterPage,
	type RosterPending,
	type RosterSource,
	type SyncResult
} from './roster-sync.ts';
import { localStore } from './storage.ts';

export function apiSource(groupId: string): RosterSource {
	const base = `/v1/groups/${seg(groupId)}/roster`;
	return {
		page: (after) =>
			api.getCapped<RosterPage>(
				after === null ? base : `${base}?after_seq=${after}`,
				MAX_ROSTER_PAGE_BYTES
			),
		snapshot: (max) =>
			nullOn404(
				api.getCapped<Signed<RosterSnapshot>>(
					max === null ? `${base}/snapshot` : `${base}/snapshot?max_seq=${max}`,
					MAX_ROSTER_SNAPSHOT_BYTES
				)
			)
	};
}

/** The roster as this browser has verified it, brought up to date. */
export async function loadRoster(groupId: string, userId: string): Promise<SyncResult> {
	const inst = await instance.load();
	return syncRoster(
		apiSource(groupId),
		storageStore(localStore(), userId, groupId),
		inst.instance_id,
		groupId
	);
}

export function rosterPending(groupId: string): Promise<RosterPending> {
	return api.get<RosterPending>(`/v1/groups/${seg(groupId)}/roster/pending`);
}

// ---- Epoch keys -------------------------------------------------------------

interface EpochKeyView {
	epoch: number;
	seq: number;
	key_check: string;
	sealed_key: string;
}

/**
 * The current epoch key (or `epoch`), opened with the X25519 `encSecret`
 * and checked against the commitment this browser verified in the roster.
 * Null if the caller has no copy (not added yet, or joined later).
 */
export async function currentEpochKey(
	groupId: string,
	state: RosterState,
	encSecret: Uint8Array,
	epoch?: number
): Promise<{ epoch: number; key: Bytes } | null> {
	const q = epoch === undefined ? '' : `?epoch=${epoch}`;
	const v = await nullOn404(api.get<EpochKeyView>(`/v1/groups/${seg(groupId)}/epoch-key${q}`));
	if (v === null) return null;
	const expected = state.epoch_checks[String(v.epoch)];
	if (!expected) return null; // not an epoch this browser has verified
	const key = openEpochKey(
		v.sealed_key,
		encSecret,
		state.instance_id,
		state.group_id,
		v.epoch,
		expected
	);
	return { epoch: v.epoch, key };
}

// ---- Facilitators: signing pending work ---------------------------------------
//
// Everyone signs with their account keys (PROTOCOL.md §15.6): there is no
// group signing key, and anyone with unlocked keys can sign roster entries
// once the roster lists them as a facilitator.

export interface Signer {
	userId: string;
	seed: Uint8Array;
	encPk: Uint8Array;
}

/** The unlocked account keys as a roster signer. */
export function signerOf(keys: AccountKeys): Signer {
	return { userId: keys.userId, seed: keys.signSeed, encPk: keys.encPk };
}

export interface WorkResult {
	state: RosterState;
	pending: RosterPending;
	/** Entries signed and uploaded. */
	signed: number;
	/** Waiting for the facilitator's approval (joins, others' key changes, role changes). */
	needsApproval: RosterChange[];
	/**
	 * Changes never signed: about this facilitator with keys that aren't
	 * theirs, or naming keys whose binding doesn't verify (§15.6).
	 */
	refused: RosterChange[];
}

/**
 * What a facilitator's client does when it opens a group: sign and upload
 * everything pending that it may sign on its own, plus `approved` (changes
 * the facilitator approved, by `changeKey`), rotating the epoch as each entry
 * requires, and a snapshot when one is due. Every change is checked against
 * the roster this browser verified (`state`) before it is signed.
 */
export async function signPendingWork(
	groupId: string,
	state: RosterState,
	signer: Signer,
	approved: Set<string> = new Set()
): Promise<WorkResult> {
	const signPk = signPublicKey(signer.seed);
	const me: OwnKeys = { userId: signer.userId, encPk: b64(signer.encPk), signPk: b64(signPk) };
	// Joins and key changes whose binding doesn't verify are never signed.
	const splitOf = (p: RosterPending) =>
		refuseUnbound(splitPending(p.changes, me), state.instance_id, p.bindings, {
			userId: signer.userId,
			signPk
		});
	let signed = 0;
	let pending = await rosterPending(groupId);
	let split = splitOf(pending);
	for (let round = 0; round < 6; round++) {
		const head = checkpointOf(state);
		if ((pending.head?.seq ?? -1) !== (head?.seq ?? -1) || pending.head?.hash !== head?.hash) {
			// The instance's head isn't ours: someone else signed. Sync first.
			throw new Error('The group changed while you were updating it. Reload the page.');
		}
		const todo = [...split.auto, ...split.approve.filter((c) => approved.has(changeKey(c)))];
		// The facilitator needs to be in the roster (and able to sign) first.
		if (todo.length === 0) break;
		const r = prepareEntries(state, todo, signer.userId, signer.seed);
		for (const p of r.entries) {
			await api.post(`/v1/groups/${seg(groupId)}/roster`, {
				entry: p.entry,
				epoch_keys: p.epochKeys
			});
			wipe(p.epochKey);
			signed++;
		}
		state = r.state;
		storageStore(localStore(), signer.userId, groupId).save(state);
		pending = await rosterPending(groupId);
		split = splitOf(pending);
	}
	if (pending.snapshot_due && checkpointOf(state)) {
		await api.post(
			`/v1/groups/${seg(groupId)}/roster/snapshot`,
			signSnapshot(state, signer.userId, signer.seed)
		);
	}
	return { state, pending, signed, needsApproval: split.approve, refused: split.refused };
}

/** Whether `state` lists the signer as a facilitator with this signing key. */
export function canSign(state: RosterState, signer: Signer): boolean {
	if (state.next_seq === 0) return true; // the first entry is theirs to sign
	const m = state.members[signer.userId];
	return (
		m?.role === 'facilitator' &&
		listsKeys(state, signer.userId, signer.encPk, signPublicKey(signer.seed))
	);
}
