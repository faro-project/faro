// Quiet hours in the person's time zone (#250): the one their Faro settings
// name, else the browser's.
//
// The instance keeps quiet hours as minutes after midnight in an IANA time
// zone (`time_zone`, for example `America/Chicago`), which it applies with its
// own time-zone database, so a daylight-saving change needs nothing from the
// browser. Saving sends the browser's zone, plus the current fixed offset
// (`tz_offset_min`, minutes east of UTC) as the fallback.
//
// Hours saved before the instance stored zones have only the offset, the one
// the browser had then. After a daylight-saving change the browser's offset is
// different, but the person still means the same wall-clock hours: shifting
// the times by the difference would move them by an hour, and saving would
// keep them moved. So when the saved offset is one this time zone uses at
// some point in the year, the saved times are shown as they are, flagged as
// applied an hour off until saved again, and saving stores them with the
// zone. Only an offset this zone never uses (the person moved, or saved them
// elsewhere) shifts the times. Hours saved in a named zone other than the
// browser's are shifted by the difference between the two zones now.

import { timeZone } from './format.ts';
import type { QuietHours } from './types.ts';

const DAY = 1440;

/**
 * The offset east of UTC, in minutes, at `ms`, of the zone the person lives
 * by ([`browserZone`]).
 */
export function offsetAt(ms: number): number {
	const z = timeZone();
	const named = z === undefined ? undefined : zoneOffsetAt(z, ms);
	return named ?? -new Date(ms).getTimezoneOffset();
}

/**
 * The IANA time zone the person lives by: the one their Faro settings name
 * (`format.ts` `timeZone`), else the browser's, if it says one.
 */
export function browserZone(): string | undefined {
	const z = timeZone();
	if (z) return z;
	try {
		return new Intl.DateTimeFormat().resolvedOptions().timeZone || undefined;
	} catch {
		return undefined;
	}
}

/** Minutes east of UTC that the IANA zone `name` is at, at `ms`; undefined if unknown. */
export function zoneOffsetAt(name: string, ms: number): number | undefined {
	try {
		const part = new Intl.DateTimeFormat('en-US', { timeZone: name, timeZoneName: 'longOffset' })
			.formatToParts(new Date(ms))
			.find((p) => p.type === 'timeZoneName')?.value;
		if (part === 'GMT') return 0;
		const m = /^GMT([+-])(\d{1,2})(?::(\d{2}))?$/.exec(part ?? '');
		if (!m) return undefined;
		const min = Number(m[2]) * 60 + Number(m[3] ?? 0);
		return m[1] === '-' ? -min : min;
	} catch {
		return undefined;
	}
}

/** The offsets this browser's time zone uses in the year around `now`. */
export function zoneOffsets(now = Date.now()): number[] {
	const y = new Date(now).getFullYear();
	return [...new Set([0, 3, 6, 9].map((m) => offsetAt(new Date(y, m, 1).getTime())))];
}

export interface ShownQuietHours {
	start_min: number;
	end_min: number;
	/**
	 * Saved under this zone's other daylight-saving offset: the instance is
	 * applying them an hour off until they are saved again.
	 */
	offsetStale: boolean;
}

/** The browser's zone name, and the offset of any named zone now. */
export interface Zones {
	here: string | undefined;
	offsetOf: (name: string) => number | undefined;
}

/**
 * `q` as wall-clock minutes for a browser at offset `now` in a zone using
 * `offsets`. With `zones`, hours saved in a named zone are exact: as saved in
 * the browser's own zone, and shifted by the two zones' difference now in
 * another.
 */
export function showQuietHours(
	q: QuietHours,
	now: number,
	offsets: number[],
	zones?: Zones
): ShownQuietHours {
	if (q.time_zone && zones) {
		if (q.time_zone === zones.here)
			return { start_min: q.start_min, end_min: q.end_min, offsetStale: false };
		const saved = zones.offsetOf(q.time_zone);
		if (saved !== undefined) {
			const shift = now - saved;
			const at = (m: number) => (((m + shift) % DAY) + DAY) % DAY;
			return { start_min: at(q.start_min), end_min: at(q.end_min), offsetStale: false };
		}
	}
	if (q.tz_offset_min === now)
		return { start_min: q.start_min, end_min: q.end_min, offsetStale: false };
	if (offsets.includes(q.tz_offset_min)) {
		return { start_min: q.start_min, end_min: q.end_min, offsetStale: true };
	}
	const shift = now - q.tz_offset_min;
	const at = (m: number) => (((m + shift) % DAY) + DAY) % DAY;
	return { start_min: at(q.start_min), end_min: at(q.end_min), offsetStale: false };
}
