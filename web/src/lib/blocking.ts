// The Blocking page's logic, with no network and no DOM so `npm test` can
// check it (docs/BLOCKING.md §5, §6 and §13):
//
// * what the member typed, as a host (`checkHostInput`);
// * what a new list would loosen (`loosenings`);
// * which devices a list may be sealed to (`sealTargets`: an inbox key is
//   used only if it verifies against that device's member-signed
//   endorsement) and issuing the next version (`issueBlockList`: every
//   list is signed and sealed there, with the member's block screen carried
//   forward or changed, PROTOCOL.md §12.6);
// * the waiting unblocks, rebuilt from the devices' own settings_change
//   events (`waitingChanges`), and what "Keep it blocked" saves.
//
// The crypto itself is in `crypto/proto.ts` (ported from `faro_crypto`).

import { unb64Fixed } from './crypto/bytes.ts';
import {
	ART_NONE,
	BLOCK_SETTING,
	blockListRef,
	blockListSigningBytes,
	blockScreenSigningBytes,
	checkInboxKey,
	DEFAULT_BLOCK_DELAY_SECS,
	MAX_ALLOWED_SITES,
	MAX_BLOCK_DELAY_SECS,
	MAX_BLOCK_SITES,
	MIN_BLOCK_DELAY_SECS,
	nextBlockList,
	normalizeHost,
	sealBlockListWithScreen,
	signWith,
	validateBlockList,
	validateBlockScreen,
	type BlockChoice,
	type BlockList,
	type BlockScreen,
	type DeviceEndorsement,
	type SealedBlockList,
	type Signed
} from './crypto/proto.ts';
import type { SealRecipient } from './crypto/seal.ts';
import { categoryName } from './feed/block-settings.ts';
import type { DeviceSummary, EventBody } from './types.ts';

// ---- What the member types -------------------------------------------------

export type HostCheck = { ok: true; host: string } | { ok: false; message: string };

/**
 * A site the member typed or pasted, as the host a list carries
 * (`normalizeHost`: a pasted link becomes its host, lower-cased, IDNA
 * A-labels), refusing what blocking can't do: an IP address (a name is what
 * gets looked up) and a bare top-level name such as `com`, which would block
 * a whole ending. The device checks it again.
 */
export function checkHostInput(input: string): HostCheck {
	const typed = input.trim();
	if (typed === '') return { ok: false, message: 'Type a website, such as example.com.' };
	// `mailto:a@b.com` and the like are not sites (`example.com:8080` is).
	if (/^[a-z][a-z0-9+.-]*:(?![/\d])/i.test(typed)) {
		return {
			ok: false,
			message: 'That is not a website name. Type a name like example.com, or paste a link.'
		};
	}
	// An IPv6 address in a link, or on its own.
	if (/^([a-z][a-z0-9+.-]*:\/\/)?\[[0-9a-f:.]*\](:\d+)?(\/|$)/i.test(typed)) {
		return { ok: false, message: 'That is an IP address. Block a website by its name instead.' };
	}
	const host = normalizeHost(typed);
	if (host === null) {
		return {
			ok: false,
			message: 'That is not a website name. Type a name like example.com, or paste a link.'
		};
	}
	// `URL` writes 1.2.3.4, 0x7f.1 and 2130706433 as dotted decimal.
	const labels = host.split('.');
	if (/^\d+$/.test(labels[labels.length - 1])) {
		return { ok: false, message: 'That is an IP address. Block a website by its name instead.' };
	}
	if (labels.length < 2) {
		return {
			ok: false,
			message: `“${host}” is only an ending, so it would block no particular site. Use a full name like example.com.`
		};
	}
	return { ok: true, host };
}

// ---- The choice ------------------------------------------------------------

/**
 * The categories the page offers: the ones the domain bundle lists with hosts
 * (`crates/faro-detect/domains/sources.toml`). `hint` says what one blocks
 * and what the member loses, where the label alone doesn't.
 */
export const OFFERED_CATEGORIES: {
	name: string;
	label: string;
	recommended?: boolean;
	hint?: string;
}[] = [
	{ name: 'adult', label: 'Adult websites', recommended: true },
	{ name: 'gambling', label: 'Gambling websites' },
	{
		name: 'workarounds',
		label: 'Archive and proxy sites',
		hint: 'Sites that show you other sites, so a site you block can still be seen through them: web archives such as the Wayback Machine and archive.today, web proxies, and whole pages translated through Google or Bing Translate. You lose the Wayback Machine for research and old links, and translating whole web pages; translating typed text still works, and the rest of archive.org (books, audio, video) stays open.'
	}
];

/**
 * What the page edits, from a list; nothing blocked and a 24 hour delay
 * without one. A list saved with less than the minimum wait (0 was allowed
 * once) reads as the minimum, which is what its devices wait.
 */
export function choiceOf(list: BlockList | null): BlockChoice {
	return list
		? {
				delay_secs: Math.max(MIN_BLOCK_DELAY_SECS, list.delay_secs),
				categories: [...list.categories],
				sites: [...list.sites],
				allowed: [...list.allowed]
			}
		: { delay_secs: DEFAULT_BLOCK_DELAY_SECS, categories: [], sites: [], allowed: [] };
}

export function sameChoice(a: BlockChoice, b: BlockChoice): boolean {
	const set = (xs: string[]) => [...new Set(xs)].sort().join('\n');
	return (
		a.delay_secs === b.delay_secs &&
		set(a.categories) === set(b.categories) &&
		set(a.sites) === set(b.sites) &&
		set(a.allowed) === set(b.allowed)
	);
}

/** Why a choice can't be saved, or null. */
export function choiceProblem(c: BlockChoice): string | null {
	// Whole hours only: that is all the web app signs (PROTOCOL.md §12.5).
	if (
		!Number.isInteger(c.delay_secs) ||
		c.delay_secs % 3600 !== 0 ||
		c.delay_secs < MIN_BLOCK_DELAY_SECS ||
		c.delay_secs > MAX_BLOCK_DELAY_SECS
	) {
		return 'The wait must be a whole number of hours from 24 to 72.';
	}
	if (new Set(c.sites).size > MAX_BLOCK_SITES)
		return `You can block at most ${MAX_BLOCK_SITES} sites.`;
	if (new Set(c.allowed).size > MAX_ALLOWED_SITES) {
		return `You can allow at most ${MAX_ALLOWED_SITES} sites.`;
	}
	return null;
}

/**
 * What saving `next` over `prev` would unblock (BLOCKING.md §5): a site
 * removed, a category turned off, an allowed site added, a shorter wait.
 * Each takes effect only after the wait that was in force before the save.
 */
export function loosenings(prev: BlockChoice, next: BlockChoice): string[] {
	const out: string[] = [];
	for (const s of prev.sites) if (!next.sites.includes(s)) out.push(`Unblock ${s}`);
	for (const c of prev.categories)
		if (!next.categories.includes(c)) out.push(`Stop blocking ${categoryName(c).toLowerCase()}`);
	for (const s of next.allowed) if (!prev.allowed.includes(s)) out.push(`Allow ${s}`);
	if (next.delay_secs < prev.delay_secs) out.push('Shorten the wait');
	return out;
}

// ---- Sealing -----------------------------------------------------------------

/** The member's keys as sealing needs them (an `AccountKeys` fits). */
export interface SigningKeys {
	userId: string;
	signSeed: Uint8Array;
	signPk: Uint8Array;
	encPk: Uint8Array;
}

export type DeviceReach = { ok: true } | { ok: false; reason: string };

export interface SealTargets {
	/** The devices the list can be sealed to, as `SealRecipient`s (recipient id: the device id). */
	recipients: SealRecipient[];
	/** For each device a list could go to, whether it does and why not. */
	reach: Record<string, DeviceReach>;
}

/** Devices a block list applies to: active ones, except the iPhone, which blocks by itself. */
export function listDevices(devices: DeviceSummary[]): DeviceSummary[] {
	return devices.filter((d) => d.status === 'active' && d.platform !== 'ios');
}

/**
 * Which devices a list may be sealed to. A device gets it only if it has
 * published an inbox key and that key verifies (`checkInboxKey`) against the
 * device's endorsement, which must itself verify under the member's key.
 * The instance can't make either, so it can't add a key of its own.
 */
export function sealTargets(
	memberSignPk: Uint8Array,
	devices: DeviceSummary[],
	endorsements: Record<string, Signed<DeviceEndorsement>>
): SealTargets {
	const recipients: SealRecipient[] = [];
	const reach: Record<string, DeviceReach> = {};
	for (const d of listDevices(devices)) {
		const key = d.inbox_key;
		if (!key) {
			reach[d.device_id] = {
				ok: false,
				reason:
					'It has not made its list key yet. That happens the first time it runs a version with blocking.'
			};
			continue;
		}
		const endorsement = endorsements[d.device_id];
		if (!endorsement || endorsement.device_id !== d.device_id) {
			reach[d.device_id] = {
				ok: false,
				reason: 'Its approval has not shown up in your activity yet, so its key cannot be checked.'
			};
			continue;
		}
		const bad = checkInboxKey(memberSignPk, endorsement, key);
		if (bad) {
			reach[d.device_id] = { ok: false, reason: `Its list key did not check out: ${bad}.` };
			continue;
		}
		try {
			recipients.push({ user_id: d.device_id, pubkey: unb64Fixed(key.inbox_pubkey, 32, 'key') });
			reach[d.device_id] = { ok: true };
		} catch {
			reach[d.device_id] = { ok: false, reason: 'Its list key is malformed.' };
		}
	}
	return { recipients, reach };
}

// ---- The block screen -----------------------------------------------------------

/**
 * What the member chose for their own block screen (BLOCKING.md §9.1),
 * without what ties it to one list: `issueBlockList` signs it anew for each
 * version.
 */
export type ScreenChoice = Pick<BlockScreen, 'passage' | 'reference' | 'source' | 'art'>;

/** The choice a signed screen carries, or null without one. */
export function screenChoiceOf(screen: BlockScreen | null | undefined): ScreenChoice | null {
	return screen
		? {
				passage: screen.passage,
				reference: screen.reference,
				source: screen.source,
				art: screen.art
			}
		: null;
}

/**
 * The choice as it is signed: null when it shows nothing (no words and no
 * picture), so a member who clears both has no screen at all. A set this
 * build doesn't know is kept: a newer web app may have chosen it.
 */
export function normalScreen(c: ScreenChoice | null | undefined): ScreenChoice | null {
	if (!c) return null;
	return c.passage === '' && c.art === ART_NONE ? null : c;
}

export function sameScreen(
	a: ScreenChoice | null | undefined,
	b: ScreenChoice | null | undefined
): boolean {
	const x = normalScreen(a);
	const y = normalScreen(b);
	if (x === null || y === null) return x === y;
	return (
		x.passage === y.passage &&
		x.reference === y.reference &&
		x.source === y.source &&
		x.art === y.art
	);
}

// ---- Issuing a list ------------------------------------------------------------

/** The latest list and the screen that came with it, as `issueBlockList` builds on them. */
export interface Issued {
	list: Signed<BlockList>;
	screen: Signed<BlockScreen> | null;
	sealed: SealedBlockList;
}

/**
 * Issue version `prev + 1` (or 1): the one place a list is signed and
 * sealed, whether the Blocking page saves it or approving a device
 * re-issues it (BLOCKING.md §6.4, PROTOCOL.md §12.6).
 *
 * * `contents`: what the list blocks.
 * * `screen`: the member's block screen for the new version. Left out, the
 *   screen of `prev` is carried forward, signed again for the new version,
 *   so re-issuing a list never drops the member's words. Null removes it.
 *
 * Both are checked before anything is signed, and the screen is signed
 * for exactly this list. With no screen the plaintext has no `screen`
 * member, as before screens existed. Sealed to the member's own key and
 * `devices`. Throws with the reason if either is not valid.
 */
export function issueBlockList(a: {
	keys: SigningKeys;
	instanceId: string;
	prev: { list: BlockList; screen: BlockScreen | null } | null;
	contents: BlockChoice;
	screen?: ScreenChoice | null;
	devices: SealRecipient[];
	now?: number;
}): Issued {
	const body = nextBlockList(
		a.prev?.list ?? null,
		a.contents,
		{ instance_id: a.instanceId, member_id: a.keys.userId },
		a.now
	);
	const bad = validateBlockList(body);
	if (bad) throw new Error(`That list can't be saved: ${bad}.`);
	const choice = normalScreen(a.screen === undefined ? screenChoiceOf(a.prev?.screen) : a.screen);
	let screenBody: BlockScreen | null = null;
	if (choice) {
		screenBody = {
			instance_id: body.instance_id,
			member_id: body.member_id,
			list_version: body.version,
			list_hash: blockListRef(body).hash,
			passage: choice.passage,
			reference: choice.reference,
			source: choice.source,
			art: choice.art
		};
		const badScreen = validateBlockScreen(screenBody);
		if (badScreen) throw new Error(`Those words can't be saved: ${badScreen}.`);
	}
	const list = signWith(a.keys.signSeed, body, blockListSigningBytes);
	const screen = screenBody && signWith(a.keys.signSeed, screenBody, blockScreenSigningBytes);
	const sealed = sealBlockListWithScreen(list, screen, [
		{ user_id: a.keys.userId, pubkey: a.keys.encPk },
		...a.devices
	]);
	return { list, screen, sealed };
}

/** The devices that can be sealed to but are not among a sealed list's envelopes. */
export function missingFrom(sealed: SealedBlockList, targets: SealTargets): string[] {
	const have = new Set(sealed.item.envelopes.map((e) => e.recipient));
	return targets.recipients.map((r) => r.user_id).filter((id) => !have.has(id));
}

// ---- Waiting unblocks ----------------------------------------------------------

/** A `settings_change` event of a device, checked and opened. */
export interface SettingEvent {
	device_id: string;
	device_name: string;
	seq: number;
	ts_ms: number;
	body: Extract<EventBody, { type: 'settings_change' }>;
}

export interface Waiting {
	/** Stable across reloads: device, key and the change. */
	id: string;
	device_id: string;
	device_name: string;
	key: string;
	old?: string;
	new?: string;
	requested_at?: number;
	takes_effect_at: number;
	/** `takes_effect_at` has passed, but the device has not said it applied the change. */
	overdue: boolean;
}

/** The device sends the applied event at (about) the time it took effect; this is the slack. */
const APPLIED_SLACK_MS = 60_000;

function loosening(key: string, old?: string, nw?: string): boolean {
	if (key === BLOCK_SETTING.site) return old !== undefined && nw === undefined;
	if (key === BLOCK_SETTING.allowed) return nw !== undefined;
	if (key.startsWith(BLOCK_SETTING.categoryPrefix)) return nw === 'allowed';
	if (key === BLOCK_SETTING.delayHours) return Number(nw) < Number(old);
	return false;
}

/**
 * The block changes still waiting, from the devices' own events (the device
 * is the clock, BLOCKING.md §4). A request opens one, a cancellation or the
 * event that applies it (the same change again, at the time it took effect)
 * closes it. Only what the devices said counts, never the list the member
 * saved: `events` are the ones that passed the feed's checks.
 */
export function waitingChanges(events: SettingEvent[], now: number): Waiting[] {
	const open = new Map<string, Waiting>();
	const ordered = [...events].sort(
		(a, b) => a.device_id.localeCompare(b.device_id) || a.seq - b.seq
	);
	for (const ev of ordered) {
		const b = ev.body;
		for (const c of b.changes) {
			if (!c.key.startsWith('block.') || !loosening(c.key, c.old, c.new)) continue;
			const id = `${ev.device_id}|${c.key}|${c.old ?? ''}|${c.new ?? ''}`;
			if (b.cancelled_at !== undefined) {
				open.delete(id);
			} else if (open.has(id)) {
				open.delete(id);
			} else if (
				b.takes_effect_at !== undefined &&
				ev.ts_ms < b.takes_effect_at - APPLIED_SLACK_MS
			) {
				open.set(id, {
					id,
					device_id: ev.device_id,
					device_name: ev.device_name,
					key: c.key,
					old: c.old,
					new: c.new,
					requested_at: b.requested_at,
					takes_effect_at: b.takes_effect_at,
					overdue: false
				});
			}
		}
	}
	return [...open.values()]
		.map((w) => ({ ...w, overdue: w.takes_effect_at <= now }))
		.sort((a, b) => a.takes_effect_at - b.takes_effect_at);
}

/** What a waiting change is about, as a short name: the site, the category, the wait. */
export function waitingSubject(w: Waiting): string {
	if (w.key === BLOCK_SETTING.site) return w.old ?? '';
	if (w.key === BLOCK_SETTING.allowed) return `${w.new ?? w.old ?? ''} (allowed)`;
	if (w.key.startsWith(BLOCK_SETTING.categoryPrefix))
		return categoryName(w.key.slice(BLOCK_SETTING.categoryPrefix.length));
	return 'The wait before unblocking';
}

/** The choice that puts a waiting change back: **Keep it blocked**. */
export function keepBlocked(choice: BlockChoice, w: Waiting): BlockChoice {
	const c: BlockChoice = {
		delay_secs: choice.delay_secs,
		categories: [...choice.categories],
		sites: [...choice.sites],
		allowed: [...choice.allowed]
	};
	if (w.key === BLOCK_SETTING.site && w.old) c.sites = [...new Set([...c.sites, w.old])];
	else if (w.key === BLOCK_SETTING.allowed && w.new)
		c.allowed = c.allowed.filter((s) => s !== w.new);
	else if (w.key.startsWith(BLOCK_SETTING.categoryPrefix)) {
		const name = w.key.slice(BLOCK_SETTING.categoryPrefix.length);
		c.categories = [...new Set([...c.categories, name])];
	} else if (w.key === BLOCK_SETTING.delayHours && w.old !== undefined) {
		const secs = Math.round(Number(w.old) * 3600);
		if (Number.isFinite(secs))
			c.delay_secs = Math.min(MAX_BLOCK_DELAY_SECS, Math.max(MIN_BLOCK_DELAY_SECS, secs));
	}
	return c;
}

/** Whether the saved list already puts a waiting change back (the device cancels it on its next list). */
export function alreadyKept(choice: BlockChoice, w: Waiting): boolean {
	return sameChoice(choice, keepBlocked(choice, w));
}
