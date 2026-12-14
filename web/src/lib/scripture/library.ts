// Looking a passage up (docs/BLOCKING.md §9.1): read the reference, load the
// book, check it against the translation and cut out the words. The files
// themselves come from an injected `fetchBook`, so this runs under Node's
// test runner; `load.ts` gives it the app's own files.

import { passageText, type PassageProblem } from './passage.ts';
import {
	formatReference,
	isProblem,
	parseReference,
	resolvePassage,
	type ReferenceProblem,
	type ScriptureIndex,
	type TranslationInfo
} from './reference.ts';

/** What a lookup finds: exactly the three texts of a `BlockScreen`. */
export interface Found {
	/** The reference, in its canonical form: `1 Corinthians 10:13`. */
	reference: string;
	/** The translation's id: `BSB`. */
	source: string;
	/** The words, one line of plain text. */
	text: string;
}

export interface LookupProblem {
	error: 'unknown_translation' | 'load_failed';
	message: string;
}

export type LookupResult = Found | ReferenceProblem | PassageProblem | LookupProblem;

/** Whether a lookup found the words. */
export function found(r: LookupResult): r is Found {
	return !isProblem(r);
}

/** Fetches one book of one translation: a list of chapters of verse texts. */
export type FetchBook = (translation: string, book: string) => Promise<unknown>;

/** The shape of a book file, checked before it is trusted. */
export function checkBook(data: unknown): string[][] {
	if (
		!Array.isArray(data) ||
		!data.every((ch) => Array.isArray(ch) && ch.every((v) => typeof v === 'string'))
	) {
		throw new Error('not a book of chapters of verses');
	}
	return data as string[][];
}

export interface Scripture {
	translations(): TranslationInfo[];
	/** One book, loaded once and kept. */
	loadBook(translation: string, book: string): Promise<string[][]>;
	lookup(translation: string, input: string): Promise<LookupResult>;
}

export function createScripture(index: ScriptureIndex, fetchBook: FetchBook): Scripture {
	const cache = new Map<string, Promise<string[][]>>();

	function loadBook(translation: string, book: string): Promise<string[][]> {
		const key = `${translation}/${book}`;
		let pending = cache.get(key);
		if (!pending) {
			pending = fetchBook(translation, book).then(checkBook);
			cache.set(key, pending);
			// A failure is not kept: the next try asks again.
			pending.catch(() => cache.delete(key));
		}
		return pending;
	}

	async function lookup(translationId: string, input: string): Promise<LookupResult> {
		const translation = index.translations.find((t) => t.id === translationId);
		if (!translation) {
			return { error: 'unknown_translation', message: 'Choose a translation.' };
		}
		const parsed = parseReference(input, index);
		if (isProblem(parsed)) return parsed;
		// A translation without the book: say so before loading anything.
		if (translation.chapters[parsed.book] === undefined) {
			const checked = resolvePassage(parsed, translation, [], index);
			if (isProblem(checked)) return checked;
		}
		let chapters: string[][];
		try {
			chapters = await loadBook(translation.id, parsed.book);
		} catch {
			return {
				error: 'load_failed',
				message: 'The words could not be loaded. Check your connection and try again.'
			};
		}
		const ref = resolvePassage(parsed, translation, chapters, index);
		if (isProblem(ref)) return ref;
		const words = passageText(chapters, ref);
		if ('error' in words) return words;
		return {
			reference: formatReference(ref, index),
			source: translation.id,
			text: words.text
		};
	}

	return { translations: () => index.translations, loadBook, lookup };
}
