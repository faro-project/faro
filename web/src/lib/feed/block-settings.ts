// Wording for the `block.*` setting keys of a computer's or Android phone's
// settings_change (docs/BLOCKING.md §7, docs/PROTOCOL.md §12.5), and for the
// block list lag warning (§6.3). The devices write these keys
// (`faro_proto::block::setting`); a key or a value format changes there and
// here together.
//
//   block.site               old is the domain when it was unblocked, new when it was blocked
//   block.allowed            new is the domain when it was allowed, old when it no longer is
//   block.category.<name>    blocked | allowed
//   block.delay_hours        the delay, 0 to 72 (a whole number from the web app, else a decimal)

import { BLOCK_SETTING } from '../crypto/proto.ts';
import type { BlockListStatus, EventBody } from '../types.ts';
import { hours, moved, state, type SettingChangeEntry, type Tense } from './ios-settings.ts';

const CATEGORY_NAME: Record<string, string> = {
	adult: 'Adult sites',
	gambling: 'Gambling sites',
	proxy_vpn: 'Proxy and VPN sites',
	workarounds: 'Archive and proxy sites'
};

export function isBlockKey(key: string): boolean {
	return key.startsWith('block.');
}

/** The name of a bundle category, as the page words it. */
export function categoryName(name: string): string {
	return CATEGORY_NAME[name] ?? `${name.replaceAll('_', ' ')} sites`;
}

/** A site being allowed, or no longer allowed, in the tense that fits. */
function allowed(site: string, device: string, on: boolean, t: Tense): string {
	switch (t.when) {
		case 'done':
			return on
				? `${site} is now allowed on ${device}, even if a blocked category lists it.`
				: `${site} is no longer allowed on ${device}.`;
		case 'future':
			return on
				? `${site} will be allowed on ${device} ${t.at}, even if a blocked category lists it.`
				: `${site} will no longer be allowed on ${device} ${t.at}.`;
		case 'past':
			return on
				? `${site} was allowed on ${device} ${t.at}, even if a blocked category lists it.`
				: `${site} was no longer allowed on ${device} ${t.at}.`;
		case 'cancelled':
			return on
				? `${site} stays blocked by its category on ${device}.`
				: `${site} stays allowed on ${device}.`;
	}
}

/**
 * One `block.*` setting change in words, such as "example.com will be
 * unblocked on Mac-X tomorrow at 21:04.", or `undefined` for a key that isn't
 * in the vocabulary (the caller falls back to the plain key and values).
 */
export function describeBlockSetting(
	c: SettingChangeEntry,
	device: string,
	t: Tense = { when: 'done' }
): string | undefined {
	if (c.key.startsWith(BLOCK_SETTING.categoryPrefix)) {
		const name = c.key.slice(BLOCK_SETTING.categoryPrefix.length);
		if (!name) return undefined;
		return state(
			categoryName(name),
			true,
			device,
			c.new === 'blocked',
			{ blocked: 'blocked', unblocked: 'unblocked' },
			t
		);
	}
	if (c.key === BLOCK_SETTING.site) {
		const site = c.new ?? c.old;
		if (!site) return undefined;
		return state(
			site,
			false,
			device,
			c.new !== undefined,
			{ blocked: 'blocked', unblocked: 'unblocked' },
			t
		);
	}
	if (c.key === BLOCK_SETTING.allowed) {
		const site = c.new ?? c.old;
		if (!site) return undefined;
		return allowed(site, device, c.new !== undefined, t);
	}
	if (c.key === BLOCK_SETTING.delayHours)
		return moved('The wait before unblocking', device, hours(c.old), hours(c.new), t);
	return undefined;
}

/** The sites a `settings_change` asks to unblock (the member removed them from the list). */
export function unblockedSites(b: EventBody): string[] {
	if (b.type !== 'settings_change') return [];
	return b.changes
		.filter((c) => c.key === BLOCK_SETTING.site && c.old && !c.new)
		.map((c) => c.old as string);
}

/**
 * The title of a request to unblock sites (docs/BLOCKING.md §12): "The
 * member asked to unblock example.com on Mac-X", or `undefined` when the
 * change is not one (it is not pending, it was cancelled, or it unblocks no
 * site).
 */
export function unblockTitle(b: EventBody, device: string): string | undefined {
	if (b.type !== 'settings_change' || b.requested_at === undefined || b.cancelled_at !== undefined)
		return undefined;
	const sites = unblockedSites(b);
	if (sites.length === 0) return undefined;
	const what = sites.length === 1 ? sites[0] : `${sites.length} sites`;
	return `The member asked to unblock ${what} on ${device}`;
}

// ---- The lag warning (docs/BLOCKING.md §6.3) -------------------------------

/**
 * "New-Mac has block list 4; the latest is 5." for a device behind the
 * latest list, or `null` when it is up to date. A device that has not
 * reported one yet says so.
 */
export function lagText(name: string, applied: number | undefined, latest: number): string | null {
	if (applied !== undefined && applied >= latest) return null;
	return applied === undefined
		? `${name} has not reported a block list yet; the latest is ${latest}.`
		: `${name} has block list ${applied}; the latest is ${latest}.`;
}

/**
 * How soon a device of this platform takes up a list it hasn't got yet
 * (docs/BLOCKING.md §6.3), for the lag warning: a computer on its live
 * connection, an Android phone while its screen is on, an iPhone after its
 * heartbeat.
 */
export function takeUpText(platform: string): string {
	switch (platform) {
		case 'android':
			return 'An Android phone takes up a new list within seconds while its screen is on, otherwise when the screen next comes on or within 5 minutes.';
		case 'ios':
			return 'An iPhone takes up a new list within 5 minutes while it is awake, and when it wakes.';
		default:
			return 'A computer takes up a new list within seconds while it is online, or within 5 minutes if its connection to the server is limited.';
	}
}

/**
 * Whether any of these devices takes the web list and hasn't reported the
 * latest version: then the member's browser checks whether a device's key
 * appeared after the list was saved, and re-issues it if so (BLOCKING.md
 * §6.4). An iPhone keeps its own list until #323.
 */
export function anyBehind(
	devices: {
		status: string;
		platform: string;
		block_list_applied?: number;
		block_list_version?: number;
	}[]
): boolean {
	return devices.some(
		(d) =>
			d.status === 'active' &&
			d.platform !== 'ios' &&
			d.block_list_version !== undefined &&
			(d.block_list_applied === undefined || d.block_list_applied < d.block_list_version)
	);
}

/** The lag warnings for a member's devices. Empty when there is no list. */
export function lagWarnings(status: BlockListStatus | undefined): string[] {
	if (!status) return [];
	return status.devices
		.map((d) => lagText(d.name, d.applied_version, status.latest_version))
		.filter((t): t is string => t !== null);
}
