// The Blocking page's and the approval's talk with the instance: read the
// member's latest block list and open it with their key, sign and seal the
// next version, re-issue it to a new device (docs/BLOCKING.md §6.2, §6.4).
// The instance stores the sealed list and never sees what is in it.

import { api, ApiError, nullOn404 } from './api.ts';
import {
	blockListRef,
	openBlockListWithScreen,
	type BlockChoice,
	type BlockList,
	type BlockScreen,
	type DeviceEndorsement,
	type SealedBlockList,
	type Signed
} from './crypto/proto.ts';
import { loadFeed, openEntry, type Loaded } from './feed/feed.ts';
import { checkEntry, deviceKeys, passed } from './feed/verify.ts';
import {
	choiceOf,
	issueBlockList,
	missingFrom,
	sealTargets,
	type DeviceReach,
	type ScreenChoice,
	type SealTargets,
	type SettingEvent
} from './blocking.ts';
import type { AccountKeys } from './keys/keyring.svelte.ts';
import type { DeviceSummary } from './types.ts';

/** Another tab or window saved a list first: reload, show it, ask again. */
export class ListConflict extends Error {
	constructor() {
		super(
			'Your list was changed somewhere else (another tab or window) while you were editing. The newer list is shown. Make your change again.'
		);
		this.name = 'ListConflict';
	}
}

export function fetchDevices(): Promise<DeviceSummary[]> {
	return api.get<DeviceSummary[]>('/v1/me/devices');
}

export interface Latest {
	list: Signed<BlockList>;
	/**
	 * The block screen the member chose, read back from their own envelope
	 * (PROTOCOL.md §12.6); null without one, or if it didn't check out.
	 */
	screen: Signed<BlockScreen> | null;
	sealed: SealedBlockList;
}

/**
 * The member's latest list, opened with their key and checked (signature,
 * ids, the version and hash the instance labelled it with), and the block
 * screen that came with it. Null before the first save. `latestKnown` is
 * the version the device list says exists: a lower one served here is an
 * instance showing an old list.
 */
export async function fetchLatest(
	keys: AccountKeys,
	instanceId: string,
	latestKnown?: number
): Promise<Latest | null> {
	const sealed = await nullOn404(api.get<SealedBlockList>('/v1/me/block-list'));
	if (sealed === null) return null;
	let list: Signed<BlockList>;
	let screen: Signed<BlockScreen> | null;
	try {
		({ list, screen } = openBlockListWithScreen(
			sealed,
			instanceId,
			keys.userId,
			keys.signPk,
			keys.userId,
			keys.encSecret
		));
	} catch (e) {
		throw new Error(
			`Your block list could not be opened: ${e instanceof Error ? e.message : 'unknown'}. It is not shown.`
		);
	}
	if (latestKnown !== undefined && list.version < latestKnown) {
		throw new Error(
			`The server showed block list ${list.version}, but it says there is ${latestKnown}. It is not shown; try again.`
		);
	}
	return { list, screen, sealed };
}

/** Everything a save needs from the instance: devices, their endorsements, the latest list. */
export interface Snapshot {
	devices: DeviceSummary[];
	latest: Latest | null;
	/** The member-signed endorsements the feed carries, for checking inbox keys. */
	endorsements: Record<string, Signed<DeviceEndorsement>>;
	/** The feed those came from, for the waiting unblocks. */
	feed: Loaded | null;
}

/** How far back the feed is read for device endorsements (only devices that reported appear). */
export const ENDORSEMENT_WINDOW_MS = 30 * 86400_000;

export async function loadSnapshot(
	keys: AccountKeys,
	instanceId: string,
	extra: Record<string, Signed<DeviceEndorsement>> = {}
): Promise<Snapshot> {
	const [devices, feed] = await Promise.all([
		fetchDevices(),
		loadFeed(keys.userId, Date.now() - ENDORSEMENT_WINDOW_MS)
	]);
	const known = devices.find((d) => d.block_list_version !== undefined)?.block_list_version;
	const latest = await fetchLatest(keys, instanceId, known);
	return { devices, latest, endorsements: { ...feed.endorsements, ...extra }, feed };
}

export interface Saved {
	version: number;
	hash: string;
	list: Signed<BlockList>;
	screen: Signed<BlockScreen> | null;
	targets: SealTargets;
}

/**
 * Sign and seal version `latest + 1` with `choice` and upload it, through
 * `issueBlockList`. `screen` is the member's block screen for it: left out,
 * the latest list's is carried forward; null removes it. Throws
 * `ListConflict` if another save got there first.
 */
export async function saveChoice(
	keys: AccountKeys,
	instanceId: string,
	snap: Snapshot,
	choice: BlockChoice,
	screen?: ScreenChoice | null
): Promise<Saved> {
	const targets = sealTargets(keys.signPk, snap.devices, snap.endorsements);
	const issued = issueBlockList({
		keys,
		instanceId,
		prev: snap.latest,
		contents: choice,
		screen,
		devices: targets.recipients
	});
	const { list, sealed } = issued;
	try {
		await api.put('/v1/me/block-list', sealed);
	} catch (e) {
		if (
			e instanceof ApiError &&
			e.status === 409 &&
			(e.code === 'block_list_version_mismatch' || e.code === 'block_list_prev_mismatch')
		) {
			throw new ListConflict();
		}
		throw e;
	}
	return {
		version: list.version,
		hash: blockListRef(list).hash,
		list,
		screen: issued.screen,
		targets
	};
}

export type Reissued =
	/** The member has no list, so there is nothing to give the device. */
	| { kind: 'none' }
	/** Every device that can have it already does. */
	| { kind: 'current'; reach: Record<string, DeviceReach> }
	| { kind: 'issued'; version: number; reach: Record<string, DeviceReach> };

/**
 * Re-issue the latest list with the same contents as the next version,
 * sealed to every device that can have it, if any of them is missing from
 * the latest one (BLOCKING.md §6.4). The member's block screen goes with
 * it, signed again for the new version. `extra` holds endorsements this
 * browser has just signed, which the feed may not carry yet.
 */
export async function reissueIfNeeded(
	keys: AccountKeys,
	instanceId: string,
	extra: Record<string, Signed<DeviceEndorsement>> = {},
	snapshot?: Snapshot
): Promise<Reissued> {
	const snap = snapshot ?? (await loadSnapshot(keys, instanceId, extra));
	if (!snap.latest) return { kind: 'none' };
	const targets = sealTargets(keys.signPk, snap.devices, snap.endorsements);
	if (missingFrom(snap.latest.sealed, targets).length === 0) {
		return { kind: 'current', reach: targets.reach };
	}
	const saved = await saveChoice(keys, instanceId, snap, choiceOf(snap.latest.list));
	return { kind: 'issued', version: saved.version, reach: saved.targets.reach };
}

/** Requests older than this are not shown as waiting: the longest wait is 72 hours. */
const WAITING_WINDOW_MS = 5 * 86400_000;

/**
 * The `settings_change` events of the member's devices that passed the
 * feed's checks (the device's signature against its endorsement, which is
 * checked against the member's own key), opened with their key. The waiting
 * unblocks are rebuilt from these, never from the list the member saved.
 */
export async function loadSettingEvents(
	keys: AccountKeys,
	instanceId: string,
	feed: Loaded,
	devices: DeviceSummary[],
	now = Date.now()
): Promise<SettingEvent[]> {
	const me = { pk: keys.signPk, trust: 'own' as const };
	const deviceKey = deviceKeys(me, instanceId, keys.userId, feed.endorsements);
	const names = new Map(devices.map((d) => [d.device_id, d.name]));
	const out: SettingEvent[] = [];
	for (const e of feed.items) {
		if (e.type !== 'event' || e.kind !== 'settings_change' || !e.blob_id) continue;
		if (e.ts_ms < now - WAITING_WINDOW_MS) continue;
		if (!passed(checkEntry(e, me, deviceKey, instanceId, keys.userId))) continue;
		try {
			const o = await openEntry(e, instanceId, keys.userId, keys.encSecret);
			if (o.kind === 'event' && o.body.type === 'settings_change') {
				out.push({
					device_id: e.device_id,
					device_name: names.get(e.device_id) ?? 'A computer',
					seq: e.seq,
					ts_ms: e.ts_ms,
					body: o.body
				});
			}
		} catch {
			// Expired, not sealed to us or damaged: it can't say anything.
		}
	}
	return out;
}
