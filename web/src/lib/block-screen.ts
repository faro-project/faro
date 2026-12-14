// The Blocking page's "Words for your block screen" card, with no network
// and no DOM so `npm test` can check it (docs/BLOCKING.md §9.1, PROTOCOL.md
// §12.6): what the member is editing (`ScreenDraft`), what it signs
// (`screenFromDraft`), and what the card and its preview show.
//
// The Scripture lookup and the pictures need Vite (`scripture/load.ts`,
// `art/engravings.ts`), so the card passes their results in.

import { normalScreen, type ScreenChoice } from './blocking.ts';
import { ART_ENGRAVINGS, ART_ENGRAVINGS_NO_CHRIST, ART_NONE } from './art/catalogue.ts';
import type { Found } from './scripture/library.ts';
import {
	charCount,
	cleanOwnWords,
	isPlainLine,
	MAX_PASSAGE_CHARS,
	MAX_REFERENCE_CHARS
} from './scripture/passage.ts';

/** Where the words come from. */
export type WordsKind = 'scripture' | 'own' | 'none';

/** The card as the member edits it. */
export interface ScreenDraft {
	/** Off: no block screen of their own at all (no `screen` member is signed). */
	on: boolean;
	words: WordsKind;
	/** The translation picked: `BSB`, `WEB`, `KJV`, `DRC`. */
	translation: string;
	/** The reference as typed. */
	referenceInput: string;
	/** What the last lookup of `referenceInput` in `translation` found, or null. */
	found: Found | null;
	/** Own words, as typed. */
	ownWords: string;
	/** "Where it's from", as typed: shown as the reference. */
	ownFrom: string;
	art: string;
}

/** The translation offered first. */
export const FIRST_TRANSLATION = 'BSB';

/** The translation whose Psalms are numbered differently. */
export const DOUAY_RHEIMS = 'DRC';

/** The picture choices, in the order offered. */
export const ART_CHOICES: { art: string; label: string; hint?: string }[] = [
	{ art: ART_NONE, label: 'No picture' },
	{ art: ART_ENGRAVINGS, label: 'Engravings by Dürer and Rembrandt' },
	{
		art: ART_ENGRAVINGS_NO_CHRIST,
		label: 'The same, without depictions of Christ',
		hint: 'For those who prefer no images of Christ: twelve of the twenty-four.'
	}
];

/**
 * The draft for what the member's latest list carries. Words whose source is
 * one of `translations` read as Scripture (looked up already: the signed
 * words are shown as they are); any other words as their own.
 */
export function draftOf(screen: ScreenChoice | null, translations: string[]): ScreenDraft {
	const base: ScreenDraft = {
		on: false,
		words: 'scripture',
		translation: translations.includes(FIRST_TRANSLATION)
			? FIRST_TRANSLATION
			: (translations[0] ?? FIRST_TRANSLATION),
		referenceInput: '',
		found: null,
		ownWords: '',
		ownFrom: '',
		art: ART_NONE
	};
	const s = normalScreen(screen);
	if (!s) return base;
	const d: ScreenDraft = { ...base, on: true, art: s.art };
	if (s.passage === '') return { ...d, words: 'none' };
	if (translations.includes(s.source)) {
		return {
			...d,
			words: 'scripture',
			translation: s.source,
			referenceInput: s.reference,
			found: { reference: s.reference, source: s.source, text: s.passage }
		};
	}
	return { ...d, words: 'own', ownWords: s.passage, ownFrom: s.reference };
}

export type DraftResult =
	{ ok: true; screen: ScreenChoice | null } | { ok: false; message: string };

/**
 * What saving the draft signs: null when it is off (no `screen` member at
 * all), else the words and the picture. The texts are checked here with
 * the device's rules, so the member reads why before anything is signed.
 */
export function screenFromDraft(d: ScreenDraft): DraftResult {
	if (!d.on) return { ok: true, screen: null };
	let passage = '';
	let reference = '';
	let source = '';
	if (d.words === 'scripture') {
		const f = d.found;
		if (!f || f.source !== d.translation) {
			return { ok: false, message: 'Look up a passage first, or choose other words.' };
		}
		({ text: passage, reference, source } = f);
	} else if (d.words === 'own') {
		passage = cleanOwnWords(d.ownWords);
		reference = cleanOwnWords(d.ownFrom);
		if (passage === '') return { ok: false, message: 'Type the words you want to see.' };
		const n = charCount(passage);
		if (n > MAX_PASSAGE_CHARS) {
			return {
				ok: false,
				message: `Your words are ${n} characters, and the block screen shows ${MAX_PASSAGE_CHARS} at most.`
			};
		}
		if (charCount(reference) > MAX_REFERENCE_CHARS) {
			return {
				ok: false,
				message: `“Where it's from” can be ${MAX_REFERENCE_CHARS} characters at most.`
			};
		}
	}
	if (passage === '' && d.art === ART_NONE) {
		return { ok: false, message: 'Choose words or a picture, or turn this off.' };
	}
	for (const t of [passage, reference, source]) {
		if (!isPlainLine(t)) {
			return { ok: false, message: 'Those words have characters the block screen can’t show.' };
		}
	}
	return { ok: true, screen: { passage, reference, source, art: d.art } };
}

/** How many characters the member's own words have once cleaned, for the live count. */
export function ownWordsCount(d: Pick<ScreenDraft, 'ownWords'>): number {
	return charCount(cleanOwnWords(d.ownWords));
}

/** The line under the passage: reference and source joined by " · ", or '' with neither. */
export function attribution(reference: string, source: string): string {
	return [reference, source].filter((s) => s !== '').join(' · ');
}

/**
 * Whether the page shows the card: when the instance offers it, or when the
 * member's list already carries a screen, so they can always see and
 * remove it.
 */
export function cardShown(offered: boolean, current: ScreenChoice | null): boolean {
	return offered || normalScreen(current) !== null;
}
