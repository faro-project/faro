// How things stand now, for an alert that says part of monitoring is off.
//
// An alert is a moment: "Screen Recording is off on Laptop-X" stays true of
// that moment however long ago it was. Next to it the feed says what is
// true now, worked out here, in the reader's page, from what the page has
// already decrypted and checked: a later `restored` event from the same
// device (PROTOCOL.md §3.7), a later alert of the same kind, an iPhone's
// daily report, and the instance's own check-in alerts. The instance learns
// nothing from it.
//
// It never says "back on" because a device went quiet: only the device's
// own word does that. When the device has stopped checking in since, it
// says how things stand is unknown.

import type { DailyReport, EventBody, FeedEntry } from '../types.ts';
import { whenText } from './describe.ts';

/** One thing that can be off, on one device (and in one OS account). */
export interface Aspect {
	/**
	 * `permission:<name>`, `capture` (the whole screen), `capture:display` (one
	 * monitor), `screen_share`, `desktop`, `filter`, `screen_time` or `checkin`.
	 */
	key: string;
	account?: string;
}

/** What a decrypted body says went off, if it is such an alert. */
export function offAspect(b: EventBody): Aspect | undefined {
	if (b.type !== 'tamper') return undefined;
	const s = b.signal;
	switch (s.signal) {
		case 'permission_revoked':
			return withAccount(`permission:${s.permission}`, b.account);
		case 'capture_failing':
			return withAccount(captureKey(s.one_display), b.account);
		case 'wayland_token_lost':
			return withAccount('screen_share', b.account);
		case 'unsupported_desktop':
			return withAccount('desktop', b.account);
		case 'filter_off':
			return { key: 'filter' };
		case 'screen_time_revoked':
			return { key: 'screen_time' };
	}
	return undefined;
}

/**
 * One monitor and the whole screen are two things: the screen seen again says
 * nothing of a monitor that is still missing, nor the other way round.
 */
function captureKey(oneDisplay: boolean | undefined): string {
	return oneDisplay ? 'capture:display' : 'capture';
}

/** What a decrypted `restored` body says is back. */
export function onAspect(b: EventBody): Aspect | undefined {
	if (b.type !== 'restored') return undefined;
	switch (b.signal) {
		case 'permission_revoked':
			return b.permission ? withAccount(`permission:${b.permission}`, b.account) : undefined;
		case 'capture_failing':
			return withAccount(captureKey(b.one_display), b.account);
		case 'wayland_token_lost':
			return withAccount('screen_share', b.account);
		case 'unsupported_desktop':
			return withAccount('desktop', b.account);
		case 'filter_off':
			return { key: 'filter' };
		case 'screen_time_revoked':
			return { key: 'screen_time' };
	}
	return undefined;
}

function withAccount(key: string, account: string | undefined): Aspect {
	return account ? { key, account } : { key };
}

export function sameAspect(a: Aspect, b: Aspect): boolean {
	return a.key === b.key && (a.account ?? '') === (b.account ?? '');
}

/** Something known about one device, at a time (ms since the epoch). */
export type Fact =
	/** The device said `aspect` went off or came back. `seq` for an event. */
	| { type: 'state'; at: number; seq?: number; aspect: Aspect; on: boolean }
	/** The instance: the device stopped checking in. */
	| { type: 'silent'; at: number }
	/** The instance: it is checking in again. */
	| { type: 'online'; at: number }
	/** It was uninstalled or removed: it reports no more. */
	| { type: 'gone'; at: number };

/** The alert to say "now" for: when, its `seq` if it is an event, and what. */
export interface OffAlert {
	at: number;
	seq?: number;
	aspect: Aspect;
}

export type Now =
	/** Back on since `since`; `silentSince` if the device went quiet after. */
	| { state: 'on'; since: number; silentSince?: number }
	/** Back on at `onAt`, then off again at `offAt` (a later alert). */
	| { state: 'off_again'; onAt: number; offAt: number }
	/** The device keeps checking in and hasn't said it is back. */
	| { state: 'not_reported' }
	/** Nothing said it is back, and the device stopped checking in. */
	| { state: 'silent'; since: number }
	| { state: 'gone'; at: number };

function after(f: { at: number; seq?: number }, ref: { at: number; seq?: number }): boolean {
	// Within one device's chain, its order; otherwise time.
	if (f.seq !== undefined && ref.seq !== undefined) return f.seq > ref.seq;
	return f.at > ref.at;
}

function byTime(a: Fact, b: Fact): number {
	if (a.at !== b.at) return a.at - b.at;
	const sa = a.type === 'state' ? a.seq : undefined;
	const sb = b.type === 'state' ? b.seq : undefined;
	return (sa ?? 0) - (sb ?? 0);
}

/**
 * How `alert`'s aspect stands now, from `facts` about the same device in
 * any order. Pure: the page passes what it has decrypted and checked.
 */
export function currentState(alert: OffAlert, facts: Fact[]): Now {
	const checkin = alert.aspect.key === 'checkin';
	const states: Extract<Fact, { type: 'state' }>[] = [];
	const liveness: Fact[] = [];
	for (const f of facts) {
		if (checkin && (f.type === 'silent' || f.type === 'online')) {
			states.push({ type: 'state', at: f.at, aspect: alert.aspect, on: f.type === 'online' });
		} else if (f.type === 'state') {
			if (sameAspect(f.aspect, alert.aspect)) states.push(f);
		} else {
			liveness.push(f);
		}
	}
	states.sort(byTime);
	let on: number | undefined;
	let onAt: number | undefined;
	let offAt: number | undefined;
	for (const f of states) {
		if (!after(f, alert)) continue;
		if (f.on && on === undefined) {
			on = f.at;
			offAt = undefined;
		} else if (!f.on && on !== undefined) {
			onAt = on;
			offAt = f.at;
			on = undefined;
		}
	}
	// The latest word about the device as a whole after `ref`.
	const lastLive = (ref: number) =>
		liveness
			.filter((f) => f.at > ref)
			.sort(byTime)
			.at(-1);
	if (on !== undefined) {
		const l = checkin ? undefined : lastLive(on);
		if (l?.type === 'gone') return { state: 'gone', at: l.at };
		return l?.type === 'silent'
			? { state: 'on', since: on, silentSince: l.at }
			: { state: 'on', since: on };
	}
	if (onAt !== undefined && offAt !== undefined) return { state: 'off_again', onAt, offAt };
	if (checkin) return { state: 'not_reported' };
	const l = lastLive(alert.at);
	if (l?.type === 'gone') return { state: 'gone', at: l.at };
	if (l?.type === 'silent') return { state: 'silent', since: l.at };
	return { state: 'not_reported' };
}

function kv(detail: string | null): Record<string, string> {
	const out: Record<string, string> = {};
	for (const part of (detail ?? '').split(';')) {
		const i = part.indexOf('=');
		if (i > 0) out[part.slice(0, i)] = part.slice(i + 1);
		else if (part) out[part] = '';
	}
	return out;
}

/** An instance alert's facts about its device. */
function alertFact(e: Extract<FeedEntry, { type: 'alert' }>): Fact | undefined {
	if (e.kind === 'missed_checkin')
		return 'back_online' in kv(e.detail)
			? { type: 'online', at: e.ts_ms }
			: { type: 'silent', at: e.ts_ms };
	if (e.kind === 'device_removed') return { type: 'gone', at: e.ts_ms };
	return undefined;
}

/** What an opened item is, as far as this needs. */
export type OpenedItem =
	{ kind: 'event'; body: EventBody } | { kind: 'report'; report: DailyReport };

/**
 * The facts about `deviceId` in a feed. `opened` is an item's decrypted
 * content, only for items that passed their checks (PROTOCOL.md §3.5):
 * nothing unverified says something is back.
 */
export function factsOf(
	deviceId: string,
	entries: FeedEntry[],
	opened: (e: FeedEntry) => OpenedItem | undefined
): Fact[] {
	const out: Fact[] = [];
	for (const e of entries) {
		if (e.device_id !== deviceId) continue;
		if (e.type === 'alert') {
			const f = alertFact(e);
			if (f) out.push(f);
			continue;
		}
		const o = opened(e);
		if (!o) continue;
		if (o.kind === 'event' && e.type === 'event') {
			const b = o.body;
			const off = offAspect(b);
			if (off) out.push({ type: 'state', at: e.ts_ms, seq: e.seq, aspect: off, on: false });
			const on = onAspect(b);
			if (on) out.push({ type: 'state', at: e.ts_ms, seq: e.seq, aspect: on, on: true });
			if (b.type === 'goodbye') out.push({ type: 'gone', at: e.ts_ms });
		} else if (o.kind === 'report') {
			// An iPhone's report says when each layer was on (docs/IOS.md §11).
			for (const s of o.report.ios?.protection ?? []) {
				out.push({ type: 'state', at: s.start_ms, aspect: { key: 'filter' }, on: s.filter });
				if (s.screen_time !== null)
					out.push({
						type: 'state',
						at: s.start_ms,
						aspect: { key: 'screen_time' },
						on: s.screen_time
					});
			}
		}
	}
	return out;
}

/** The alert a feed entry is, if it says part of monitoring is off. */
export function offAlertOf(e: FeedEntry, body: EventBody | undefined): OffAlert | undefined {
	if (e.type === 'alert') {
		if (e.kind === 'missed_checkin' && e.urgency === 'urgent' && !('back_online' in kv(e.detail)))
			return { at: e.ts_ms, aspect: { key: 'checkin' } };
		return undefined;
	}
	if (e.type !== 'event' || !body) return undefined;
	const aspect = offAspect(body);
	return aspect ? { at: e.ts_ms, seq: e.seq, aspect } : undefined;
}

/** For what is about seeing: what Faro sees again. */
const SEES: Record<string, string> = {
	capture: 'the screen',
	'capture:display': 'every monitor',
	screen_share: 'the screen',
	desktop: 'the screen'
};

/** What is back, in words: the start of "… has been back on since". */
function thing(a: Aspect): string {
	if (a.key === 'filter') return "Faro's web filter";
	if (a.key === 'screen_time') return 'Screen Time protection';
	const p = a.key.startsWith('permission:') ? a.key.slice('permission:'.length) : '';
	if (p === 'screen_recording') return 'Screen Recording';
	if (p === 'accessibility_service') return "Faro's accessibility service";
	if (p === 'screen_cast') return 'Screen sharing';
	if (p === 'gnome_shell_extension' || p === 'gnome_shell_extension_unavailable')
		return "Faro's GNOME Shell extension";
	if (p === 'kwin_script') return "Faro's script in KDE";
	if (p === 'kwin_screenshot') return "KDE's permission for Faro to see the screen";
	if (p === 'accessibility') return 'Accessibility';
	if (p === 'device_admin') return "Faro's uninstall protection";
	return p ? `The permission (${p.replaceAll('_', ' ')})` : 'It';
}

/**
 * One sentence for `n`, with times in the reader's time zone
 * (`whenText`). `tone` is `good` only when it is back on and the device
 * hasn't gone quiet since.
 */
export function nowText(
	n: Now,
	a: Aspect,
	device: string,
	now = Date.now()
): { text: string; tone: 'good' | 'warn' } {
	const at = (ms: number) => whenText(ms, now);
	const sees = SEES[a.key];
	const quiet = (ms: number) =>
		`${device} stopped checking in ${at(ms)}, so how it is now isn't known.`;
	switch (n.state) {
		case 'on': {
			if (n.silentSince !== undefined) {
				const was =
					sees !== undefined
						? `Faro could see ${sees} again ${at(n.since)}`
						: a.key === 'checkin'
							? `${device} checked in again ${at(n.since)}`
							: `${thing(a)} was back on ${at(n.since)}`;
				return { text: `${was}, but ${quiet(n.silentSince)}`, tone: 'warn' };
			}
			const text =
				sees !== undefined
					? `Faro has seen ${sees} since ${at(n.since)}.`
					: a.key === 'checkin'
						? `${device} has been checking in again since ${at(n.since)}.`
						: `${thing(a)} has been back on since ${at(n.since)}.`;
			return { text, tone: 'good' };
		}
		case 'off_again': {
			const text =
				sees !== undefined
					? `Faro saw ${sees} again ${at(n.onAt)}, then failed again ${at(n.offAt)}.`
					: a.key === 'checkin'
						? `${device} checked in again ${at(n.onAt)}, then stopped again ${at(n.offAt)}.`
						: `${thing(a)} was back on ${at(n.onAt)}, then off again ${at(n.offAt)}.`;
			return { text: `${text} See the later alert.`, tone: 'warn' };
		}
		case 'not_reported':
			return {
				text:
					a.key === 'checkin'
						? `${device} hasn't checked in since.`
						: sees !== undefined
							? `${device} hasn't said that Faro can see ${sees} again.`
							: `${device} hasn't said ${thing(a) === 'It' ? 'it' : thing(a)} is back on.`,
				tone: 'warn'
			};
		case 'silent':
			return { text: `Not known: ${quiet(n.since)}`, tone: 'warn' };
		case 'gone':
			return { text: `${device} no longer reports, since ${at(n.at)}.`, tone: 'warn' };
	}
}
