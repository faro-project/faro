// Which passage Home shows on a day, and how its words are set out
// (docs/DEVELOPMENT.md, "The daily passage on Home"). The passages are in
// `assets/scripture/daily.json`; the words come from the Scripture library.
//
// The choice depends on the date and nothing else: nothing about the person,
// their devices or their reports can change it, so it is never Faro's
// comment on anyone. Everyone on a calendar day gets the same reference.
//
// Pure: `today.ts` gives it the real pack and the real library.

import { churchDay, type ChurchDay, type Day, type Feast, type Season } from './church-year.ts';

/** One passage of the pack. */
export interface DailyEntry {
	/** The reference as the Berean, World English and King James Bibles number it. */
	ref: string;
	theme: string;
	/** The same words in the Douay-Rheims, where its numbering differs. */
	drc?: string;
	/** A psalm title at the start of that Douay-Rheims verse, left off. */
	drc_without?: string;
}

/** `assets/scripture/daily.json`. */
export type DailyPack = { about: string; themes: string[] } & Record<Season, DailyEntry[]> & {
		days: Partial<Record<Feast, DailyEntry>>;
	};

/** The translation whose numbering `drc` is for. */
export const DOUAY_RHEIMS = 'DRC';

/**
 * The day's passage: a feast's own, or the next of its season's list. A
 * season's list goes round by the day of the season, the rest of the year's
 * by the day number, so no day is without one.
 */
export function entryFor(
	pack: DailyPack,
	day: Day,
	church: ChurchDay = churchDay(day)
): DailyEntry {
	const own = church.feast ? pack.days[church.feast] : undefined;
	if (own) return own;
	const list = pack[church.season].length ? pack[church.season] : pack.ordinary;
	return list[church.dayOfSeason % list.length] as DailyEntry;
}

/** The reference to look up in a translation. */
export function referenceIn(entry: DailyEntry, translation: string): string {
	return translation === DOUAY_RHEIMS && entry.drc ? entry.drc : entry.ref;
}

/** The words as looked up, without a psalm title the pack says to leave off. */
export function withoutTitle(entry: DailyEntry, translation: string, text: string): string {
	const title = translation === DOUAY_RHEIMS ? entry.drc_without : undefined;
	return title && text.startsWith(title) ? text.slice(title.length) : text;
}

/**
 * The words set out as an excerpt. A passage cut from a longer sentence or
 * speech can start mid-sentence, stop at a comma, or hold half a pair of
 * quotation marks. The words themselves are never changed:
 *
 * - a start in lower case gets `…` before it;
 * - a comma, semicolon, colon or dash at the very end gives way to `…`;
 * - a double quotation mark whose partner fell outside the passage gets one.
 */
export function excerpt(text: string): string {
	let s = text.trim();
	if (s === '') return s;
	if (/^\p{Ll}/u.test(s)) s = `…${s}`;
	if (/[,;:—–-]$/.test(s)) s = `${s.slice(0, -1).trimEnd()}…`;
	let open = 0;
	let missing = 0;
	for (const c of s) {
		if (c === '“') open++;
		else if (c === '”') {
			if (open > 0) open--;
			else missing++;
		}
	}
	return '“'.repeat(missing) + s + '”'.repeat(open);
}

const WEEKDAYS = ['Sunday', 'Monday', 'Tuesday', 'Wednesday', 'Thursday', 'Friday', 'Saturday'];
const MONTHS = [
	'January',
	'February',
	'March',
	'April',
	'May',
	'June',
	'July',
	'August',
	'September',
	'October',
	'November',
	'December'
];

/** `Monday 14 December`: the day as the band names it. */
export function dayName(d: Day): string {
	const weekday = new Date(Date.UTC(d.year, d.month - 1, d.day)).getUTCDay();
	return `${WEEKDAYS[weekday]} ${d.day} ${MONTHS[d.month - 1]}`;
}
