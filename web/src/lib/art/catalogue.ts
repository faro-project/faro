// The pictures a member can choose for their block screen
// (docs/BLOCKING.md §9.1, assets/art/README.md) and which one a day shows.
// Mirrors `faro_art` (crates/faro-art/src/lib.rs): the same sets, the same
// order, the same day arithmetic, so the web app's preview shows the picture
// a device will. Pure; `engravings.ts` gives it the real manifest and files.

/** `art` names, as `faro_proto::screen::ART_*`. */
export const ART_NONE = 'none';
export const ART_ENGRAVINGS = 'engravings';
export const ART_ENGRAVINGS_NO_CHRIST = 'engravings_no_christ';

export type ArtSet = typeof ART_NONE | typeof ART_ENGRAVINGS | typeof ART_ENGRAVINGS_NO_CHRIST;

/** The art sets, in the order to offer them. */
export const ART_SETS: ArtSet[] = [ART_NONE, ART_ENGRAVINGS, ART_ENGRAVINGS_NO_CHRIST];

/** The set `name` means, or `none` for one this build doesn't know. */
export function artSetFromName(name: string): ArtSet {
	return name === ART_ENGRAVINGS || name === ART_ENGRAVINGS_NO_CHRIST ? name : ART_NONE;
}

/** One work, as `assets/art/engravings/manifest.json` lists it. */
export interface ManifestWork {
	id: string;
	file: string;
	title: string;
	artist: string;
	date: string;
	medium: string;
	collection: string;
	accession: string;
	credit_line: string;
	source: string;
	depicts_christ: boolean;
	alt: string;
}

export interface Manifest {
	licence: string;
	licence_note: string;
	width: number;
	height: number;
	works: ManifestWork[];
}

/** A picture, with what a caption and a screen reader say about it. */
export interface Work {
	id: string;
	title: string;
	artist: string;
	/** As a label prints it: `1513`, `about 1496`. */
	date: string;
	medium: string;
	collection: string;
	accession: string;
	creditLine: string;
	/** The museum's page for it. */
	source: string;
	/** Whether it depicts Christ, God the Father or the Holy Spirit, however small. */
	depictsChrist: boolean;
	/** What is in the picture, for someone who can't see it. */
	alt: string;
	/** The picture's URL: an opaque JPEG, amber on graphite (#181818). */
	url: string;
}

export interface Catalogue {
	/** Every picture, in manifest order. */
	works(): Work[];
	/** The pictures of a set, in manifest order. `none` has none. */
	worksOf(set: string): Work[];
	/** The picture `set` shows on `day`, or `null` for no pictures. */
	workForDay(set: string, day: number): Work | null;
}

/** The caption under a picture: `Knight, Death, and the Devil · Albrecht Dürer, 1513`. */
export function caption(work: Pick<Work, 'title' | 'artist' | 'date'>): string {
	return `${work.title} · ${work.artist}, ${work.date}`;
}

const DAY_MS = 86_400_000;

/**
 * The day number of a time: whole days since 1 January 1970, UTC. A time
 * before then is day 0.
 */
export function dayOf(unixMs: number): number {
	if (!Number.isFinite(unixMs)) return 0;
	return Math.max(0, Math.floor(unixMs / DAY_MS));
}

export function createCatalogue(manifest: Manifest, urlOf: (file: string) => string): Catalogue {
	const all: Work[] = manifest.works.map((w) => ({
		id: w.id,
		title: w.title,
		artist: w.artist,
		date: w.date,
		medium: w.medium,
		collection: w.collection,
		accession: w.accession,
		creditLine: w.credit_line,
		source: w.source,
		depictsChrist: w.depicts_christ,
		alt: w.alt,
		url: urlOf(w.file)
	}));

	function worksOf(set: string): Work[] {
		switch (artSetFromName(set)) {
			case ART_ENGRAVINGS:
				return all.slice();
			case ART_ENGRAVINGS_NO_CHRIST:
				return all.filter((w) => !w.depictsChrist);
			default:
				return [];
		}
	}

	/**
	 * The day number modulo the number of pictures in the set, in manifest
	 * order: the same on every device, with nothing to keep or agree on.
	 */
	function workForDay(set: string, day: number): Work | null {
		const works = worksOf(set);
		if (works.length === 0) return null;
		const d = Number.isFinite(day) ? Math.max(0, Math.floor(day)) : 0;
		return works[d % works.length] ?? null;
	}

	return { works: () => all.slice(), worksOf, workForDay };
}
