// Quiet hours in the browser's time zone (#250).
//
// The instance keeps quiet hours as minutes after midnight with a fixed UTC
// offset (`tz_offset_min`, minutes east of UTC), the offset of the browser
// that saved them. After a daylight-saving change the browser's offset is
// different, but the person still means the same wall-clock hours: shifting
// the times by the difference would move them by an hour, and saving would
// keep them moved. So when the saved offset is one this time zone uses at
// some point in the year, the saved times are shown as they are, and saving
// stores them with the current offset. Only an offset this zone never uses
// (the person moved, or saved them elsewhere) shifts the times.

import type { QuietHours } from './types.ts';

const DAY = 1440;

/** The browser's offset east of UTC, in minutes, at `ms`. */
export function offsetAt(ms: number): number {
	return -new Date(ms).getTimezoneOffset();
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

/** `q` as wall-clock minutes for a browser at offset `now` in a zone using `offsets`. */
export function showQuietHours(q: QuietHours, now: number, offsets: number[]): ShownQuietHours {
	if (q.tz_offset_min === now)
		return { start_min: q.start_min, end_min: q.end_min, offsetStale: false };
	if (offsets.includes(q.tz_offset_min)) {
		return { start_min: q.start_min, end_min: q.end_min, offsetStale: true };
	}
	const shift = now - q.tz_offset_min;
	const at = (m: number) => (((m + shift) % DAY) + DAY) % DAY;
	return { start_min: at(q.start_min), end_min: at(q.end_min), offsetStale: false };
}
