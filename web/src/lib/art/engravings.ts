// The twenty-four engravings in `assets/art/engravings`, served by the app itself
// as hashed files (the pictures are opaque JPEGs made for a graphite #181818
// plate, in a light theme too). The logic, which mirrors `faro_art`, is in
// `catalogue.ts`, which tests run against the real manifest.
//
// Each file is a few hundred kilobytes, so Vite emits them as separate assets
// (never inlined into the JavaScript) and the browser loads only the one it
// shows.

import manifest from '$art/engravings/manifest.json';
import { createCatalogue, type Manifest } from './catalogue.ts';

export {
	ART_ENGRAVINGS,
	ART_ENGRAVINGS_NO_CHRIST,
	ART_NONE,
	ART_SETS,
	artSetFromName,
	caption,
	dayOf,
	type ArtSet,
	type Work
} from './catalogue.ts';

const urls = import.meta.glob('$art/engravings/*.jpg', {
	query: '?url',
	import: 'default',
	eager: true
}) as Record<string, string>;

// Vite names each file by a path relative to the project, which isn't ours to
// rely on: find a file by its own name.
const urlByFile = new Map(
	Object.entries(urls).map(([path, url]) => [path.slice(path.lastIndexOf('/') + 1), url])
);

const catalogue = createCatalogue(manifest as Manifest, (file) => {
	const url = urlByFile.get(file);
	if (!url) throw new Error(`no picture file ${file}`);
	return url;
});

/** Every picture, in manifest order. */
export const works = catalogue.works;
/** The pictures of a set (`none`, `engravings`, `engravings_no_christ`), in manifest order. */
export const worksOf = catalogue.worksOf;
/** The picture a set shows on a day (`dayOf(Date.now())`), or `null` for none. */
export const workForDay = catalogue.workForDay;
/** The manifest's licence note, for the credits. */
export const licenceNote: string = (manifest as Manifest).licence_note;
