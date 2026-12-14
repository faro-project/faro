// What a person chose about the daily passage on Home: whether to see it,
// in which translation, with which pictures, and whether the church season
// is named (docs/DEVELOPMENT.md, "The daily passage on Home").
//
// Kept where the page keeps things on this device (`localStore()`), one
// record per account, and never sent anywhere: the account on the server
// holds nothing that says who reads Scripture here.

import {
	ART_ENGRAVINGS,
	ART_ENGRAVINGS_NO_CHRIST,
	ART_NONE,
	type ArtSet
} from '../art/catalogue.ts';
import { localStore } from '../storage.ts';

export interface DailyPrefs {
	/** Whether Home shows the passage. `null` until the person has answered. */
	on: boolean | null;
	/** A translation's id: `BSB`. */
	translation: string;
	art: ArtSet;
	/** Whether the church season is named beside the date. */
	season: boolean;
}

/** The translation offered first. */
export const FIRST_TRANSLATION = 'BSB';

/**
 * What a person who has chosen nothing gets once they turn it on: the
 * pictures no tradition objects to, which they can widen or turn off.
 */
export const DEFAULT_PREFS: DailyPrefs = {
	on: null,
	translation: FIRST_TRANSLATION,
	art: ART_ENGRAVINGS_NO_CHRIST,
	season: true
};

const key = (userId: string) => `faro.dailyPassage.${userId}`;

const ART: string[] = [ART_NONE, ART_ENGRAVINGS, ART_ENGRAVINGS_NO_CHRIST];

/** A stored record made safe to use: anything odd reads as the default. */
export function prefsFrom(raw: string | null | undefined): DailyPrefs {
	if (!raw) return { ...DEFAULT_PREFS };
	let v: Record<string, unknown>;
	try {
		const parsed: unknown = JSON.parse(raw);
		if (typeof parsed !== 'object' || parsed === null) return { ...DEFAULT_PREFS };
		v = parsed as Record<string, unknown>;
	} catch {
		return { ...DEFAULT_PREFS };
	}
	return {
		on: typeof v.on === 'boolean' ? v.on : null,
		translation:
			typeof v.translation === 'string' && /^[A-Z0-9]{2,8}$/.test(v.translation)
				? v.translation
				: DEFAULT_PREFS.translation,
		art: typeof v.art === 'string' && ART.includes(v.art) ? (v.art as ArtSet) : DEFAULT_PREFS.art,
		season: typeof v.season === 'boolean' ? v.season : DEFAULT_PREFS.season
	};
}

/** The choices of the account signed in on this device. */
export function loadPrefs(userId: string): DailyPrefs {
	try {
		return prefsFrom(localStore()?.getItem(key(userId)));
	} catch {
		return { ...DEFAULT_PREFS };
	}
}

/** Keeps them. `false` where nothing can be kept (a private window that blocks storage). */
export function savePrefs(userId: string, prefs: DailyPrefs): boolean {
	try {
		const store = localStore();
		if (!store) return false;
		store.setItem(key(userId), JSON.stringify(prefs));
		return true;
	} catch {
		return false;
	}
}

/**
 * The translation to read from: the one chosen, or the first on offer if
 * this build doesn't have it.
 */
export function translationOf(prefs: DailyPrefs, offered: string[]): string {
	if (offered.includes(prefs.translation)) return prefs.translation;
	return offered.includes(FIRST_TRANSLATION)
		? FIRST_TRANSLATION
		: (offered[0] ?? FIRST_TRANSLATION);
}
