// The church year, worked out from the date alone (nothing is fetched): which
// season a day is in and what to call it, for the daily passage on Home
// (docs/DEVELOPMENT.md, "The daily passage on Home").
//
// The Western calendar: Easter by the Gregorian reckoning, Advent from the
// fourth Sunday before Christmas, Christmas for twelve days, Lent from Ash
// Wednesday. The Eastern churches keep other dates; Faro doesn't work those
// out. A day outside these seasons has no label.
//
// Pure, with no clock of its own: the caller says which day it is.

/** A calendar date as the person's own clock shows it. `month` is 1 to 12. */
export interface Day {
	year: number;
	month: number;
	day: number;
}

export type Season = 'advent' | 'christmas' | 'lent' | 'holy_week' | 'easter' | 'ordinary';

/** A day the pack can give words of its own (`assets/scripture/daily.json`, `days`). */
export type Feast =
	| 'christmas_eve'
	| 'christmas_day'
	| 'epiphany'
	| 'ash_wednesday'
	| 'palm_sunday'
	| 'maundy_thursday'
	| 'good_friday'
	| 'holy_saturday'
	| 'easter_day'
	| 'ascension_day'
	| 'pentecost';

export interface ChurchDay {
	season: Season;
	/** Which day of its season this is, from 0. For `ordinary`, the day number. */
	dayOfSeason: number;
	/** The day's own name, where it has one. */
	feast: Feast | null;
	/** What to call the day: `Third week of Advent`. `null` outside the seasons. */
	label: string | null;
}

const DAY_MS = 86_400_000;

/**
 * Whole days from 1 January 1970 to a calendar date. The date is read as a
 * date and nothing more, so a time zone or a clock change can't move it.
 */
export function dayNumber(d: Day): number {
	return Math.round(Date.UTC(d.year, d.month - 1, d.day) / DAY_MS);
}

/** The calendar date a `Date` shows on this device's own clock. */
export function localDay(now: Date): Day {
	return { year: now.getFullYear(), month: now.getMonth() + 1, day: now.getDate() };
}

/** 0 for Sunday to 6 for Saturday. */
function weekday(n: number): number {
	// 1 January 1970 was a Thursday.
	return (((n + 4) % 7) + 7) % 7;
}

/**
 * Easter Day in the Gregorian calendar (the "anonymous Gregorian" reckoning,
 * as printed in Butcher's Ecclesiastical Calendar, 1876).
 */
export function easter(year: number): Day {
	const a = year % 19;
	const b = Math.floor(year / 100);
	const c = year % 100;
	const d = Math.floor(b / 4);
	const e = b % 4;
	const f = Math.floor((b + 8) / 25);
	const g = Math.floor((b - f + 1) / 3);
	const h = (19 * a + b - d - g + 15) % 30;
	const i = Math.floor(c / 4);
	const k = c % 4;
	const l = (32 + 2 * e + 2 * i - h - k) % 7;
	const m = Math.floor((a + 11 * h + 22 * l) / 451);
	const month = Math.floor((h + l - 7 * m + 114) / 31);
	const day = ((h + l - 7 * m + 114) % 31) + 1;
	return { year, month, day };
}

/** The first Sunday of Advent: the Sunday from 27 November to 3 December. */
export function adventSunday(year: number): Day {
	const first = dayNumber({ year, month: 11, day: 27 });
	const n = first + ((7 - weekday(first)) % 7);
	const d = new Date(n * DAY_MS);
	return { year, month: d.getUTCMonth() + 1, day: d.getUTCDate() };
}

const ORDINALS = ['First', 'Second', 'Third', 'Fourth', 'Fifth', 'Sixth', 'Seventh'];

function week(n: number, of: string): string {
	return `${ORDINALS[Math.min(n, ORDINALS.length - 1)]} week of ${of}`;
}

/** Where a day falls in the church year. */
export function churchDay(d: Day): ChurchDay {
	const n = dayNumber(d);

	// Christmas: 25 December to 5 January, then Epiphany on the 6th.
	if (d.month === 12 && d.day >= 25) {
		return {
			season: 'christmas',
			dayOfSeason: d.day - 25,
			feast: d.day === 25 ? 'christmas_day' : null,
			label: d.day === 25 ? 'Christmas Day' : 'Christmas'
		};
	}
	if (d.month === 1 && d.day <= 6) {
		return {
			season: 'christmas',
			dayOfSeason: d.day + 6,
			feast: d.day === 6 ? 'epiphany' : null,
			label: d.day === 6 ? 'Epiphany' : 'Christmas'
		};
	}

	// Advent: from its first Sunday to Christmas Eve.
	const advent = dayNumber(adventSunday(d.year));
	if (n >= advent) {
		const eve = d.month === 12 && d.day === 24;
		return {
			season: 'advent',
			dayOfSeason: n - advent,
			feast: eve ? 'christmas_eve' : null,
			label: eve ? 'Christmas Eve' : week(Math.floor((n - advent) / 7), 'Advent')
		};
	}

	// Everything else hangs on Easter.
	const e = n - dayNumber(easter(d.year));
	if (e >= -46 && e < -7) {
		// Ash Wednesday, three days, then the weeks from the first Sunday.
		const day = e + 46;
		let label = 'Lent';
		if (day === 0) label = 'Ash Wednesday';
		else if (day >= 4) label = week(Math.floor((day - 4) / 7), 'Lent');
		return {
			season: 'lent',
			dayOfSeason: day,
			feast: day === 0 ? 'ash_wednesday' : null,
			label
		};
	}
	if (e >= -7 && e < 0) {
		const names: Record<number, [Feast, string]> = {
			[-7]: ['palm_sunday', 'Palm Sunday'],
			[-3]: ['maundy_thursday', 'Maundy Thursday'],
			[-2]: ['good_friday', 'Good Friday'],
			[-1]: ['holy_saturday', 'Holy Saturday']
		};
		const named = names[e];
		return {
			season: 'holy_week',
			dayOfSeason: e + 7,
			feast: named?.[0] ?? null,
			label: named?.[1] ?? 'Holy Week'
		};
	}
	if (e >= 0 && e <= 49) {
		let feast: Feast | null = null;
		let label = e < 7 ? 'Easter week' : week(Math.floor(e / 7), 'Easter');
		if (e === 0) [feast, label] = ['easter_day', 'Easter Day'];
		if (e === 39) [feast, label] = ['ascension_day', 'Ascension Day'];
		if (e === 49) [feast, label] = ['pentecost', 'Pentecost'];
		return { season: 'easter', dayOfSeason: e, feast, label };
	}

	return { season: 'ordinary', dayOfSeason: n, feast: null, label: null };
}
