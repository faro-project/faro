// The Scripture library of the web app: the texts in `assets/scripture`,
// served by the app itself, one book at a time (docs/BLOCKING.md §9.1).
//
// The index is small and is in the bundle. The 270 book files are not: Vite
// emits each as a separate, hashed file under `_app/immutable/assets/`
// (`?url`), and a book is fetched from the same origin the first time it is
// asked for (the site's Content-Security-Policy allows nothing else). The
// logic is in `library.ts`, which tests run with a fake fetcher.

import index from '$scripture/index.json';
import { createScripture, type FetchBook, type Scripture } from './library.ts';
import type { ScriptureIndex } from './reference.ts';

export type { Found, LookupResult, Scripture } from './library.ts';
export { found } from './library.ts';

/** Each book file's path to a function giving the URL of its emitted file. */
const files = import.meta.glob('$scripture/*/*.json', {
	query: '?url',
	import: 'default'
}) as Record<string, () => Promise<string>>;

// Vite names each file by a path relative to the project, which isn't ours to
// rely on: find a file by its last two parts, `BSB/1CO.json`.
const urlOf = new Map(
	Object.entries(files).map(([path, url]) => [path.split('/').slice(-2).join('/'), url])
);

const fetchBook: FetchBook = async (translation, book) => {
	const url = await urlOf.get(`${translation}/${book}.json`)?.();
	if (!url) throw new Error(`no such book: ${translation}/${book}`);
	const r = await fetch(url);
	if (!r.ok) throw new Error(`${r.status}`);
	return r.json();
};

const library: Scripture = createScripture(index as ScriptureIndex, fetchBook);

/** The translations on offer: id, name and licence note. */
export const translations = library.translations;
/** One book of one translation as chapters of verse texts, kept once loaded. */
export const loadBook = library.loadBook;
/** Reads a reference, loads its book and returns the words, or why not. */
export const lookup = library.lookup;
