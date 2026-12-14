// The daily passage with the app's own files: the pack in
// `assets/scripture/daily.json`, the words from the Scripture library and
// the picture from the engravings, all served by the app itself
// (docs/DEVELOPMENT.md, "The daily passage on Home"). The logic is in
// `passages.ts`, `church-year.ts` and `prefs.ts`, which tests run.

import pack from '$scripture/daily.json';
import { workForDay, type Work } from '../art/engravings.ts';
import { found, lookup, translations } from '../scripture/load.ts';
import { churchDay, dayNumber, type Day } from './church-year.ts';
import { entryFor, excerpt, referenceIn, withoutTitle, type DailyPack } from './passages.ts';
import { translationOf, type DailyPrefs } from './prefs.ts';

export interface Today {
	/** The reference as the translation numbers it: `John 1:5`. */
	reference: string;
	/** The translation's id: `BSB`. */
	source: string;
	/** The words, set out as an excerpt. Empty if they couldn't be loaded. */
	text: string;
	/** `Third week of Advent`, or `null` outside the seasons. */
	season: string | null;
}

/** The translations on offer, for the settings. */
export { translations };

/** The day's passage in the person's translation. Never throws. */
export async function passageOf(day: Day, prefs: DailyPrefs): Promise<Today> {
	const church = churchDay(day);
	const entry = entryFor(pack as DailyPack, day, church);
	const source = translationOf(
		prefs,
		translations().map((t) => t.id)
	);
	const reference = referenceIn(entry, source);
	try {
		const r = await lookup(source, reference);
		if (found(r)) {
			return {
				reference: r.reference,
				source,
				text: excerpt(withoutTitle(entry, source, r.text)),
				season: church.label
			};
		}
	} catch {
		// The book couldn't be fetched: the reference alone is shown.
	}
	return { reference, source, text: '', season: church.label };
}

/**
 * The day's picture in the person's set, or `null` for none. It goes by the
 * same calendar day as the passage, so the two change together at midnight.
 */
export function pictureOf(day: Day, prefs: DailyPrefs): Work | null {
	return workForDay(prefs.art, dayNumber(day));
}
