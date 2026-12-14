// Reading and writing a Scripture reference (docs/BLOCKING.md §9.1): what a
// member types ("1 cor 10.13", "Ps 23:1–3", "Jude 24") as a book, a chapter
// and a run of verses in that chapter, and the canonical form it is shown in
// ("1 Corinthians 10:13").
//
// Pure: no browser API, no files. The chapter and verse limits are each
// translation's own (the Douay-Rheims numbers the Psalms as the Vulgate
// does), so the work is in two steps:
//
// 1. `parseReference` reads the syntax and finds the book. It needs only the
//    list of books (`assets/scripture/index.json`).
// 2. `resolvePassage` checks the chapter and verses against one translation,
//    once its book is loaded.

/** A book, as `assets/scripture/index.json` lists it. */
export interface BookInfo {
	/** USFM code: `1CO`, `JHN`, `PSA`. */
	code: string;
	name: string;
}

/** A translation, as `assets/scripture/index.json` lists it. */
export interface TranslationInfo {
	/** `BSB`, `WEB`, `KJV`, `DRC`. */
	id: string;
	name: string;
	/** The licence note. */
	licence: string;
	/** How many chapters each of its books has (a book it lacks is not here). */
	chapters: Record<string, number>;
}

export interface ScriptureIndex {
	books: BookInfo[];
	translations: TranslationInfo[];
}

/** One chapter's run of verses: always inside one chapter. */
export interface ParsedReference {
	/** USFM code. */
	book: string;
	chapter: number;
	verseStart: number;
	/** Equal to `verseStart` for a single verse. */
	verseEnd: number;
}

export type ReferenceProblemKind =
	| 'unreadable'
	| 'unknown_book'
	| 'needs_verse'
	| 'chapter_out_of_range'
	| 'verse_out_of_range'
	| 'backwards'
	| 'book_missing';

/**
 * Why a reference can't be used. `message` is for the person, in plain words.
 * (Not called `ReferenceError`: that is a JavaScript global.)
 */
export interface ReferenceProblem {
	error: ReferenceProblemKind;
	message: string;
}

/** Whether a result is a problem rather than the thing asked for. */
export function isProblem(r: object): r is { error: string; message: string } {
	return 'error' in r && 'message' in r;
}

// ---- The books' names -------------------------------------------------------

/** Books of one chapter: a lone number after the name is the verse. */
const SINGLE_CHAPTER = new Set(['OBA', 'PHM', '2JN', '3JN', 'JUD']);

/**
 * Whether a book has a single chapter. The same in every translation here.
 */
export function isSingleChapter(book: string): boolean {
	return SINGLE_CHAPTER.has(book);
}

/** `1 Samuel`, `1 Sam`, `1 Sm` for the first, second or third of a name. */
function numbered(n: number, ...names: string[]): string[] {
	return names.map((name) => `${n} ${name}`);
}

/**
 * Every book's common names and abbreviations, by USFM code. Matching
 * ignores case, full stops and spaces, and reads `I`, `II`, `III`, `First`,
 * `1st` and the like as numbers (`normalizeName`), so write each name once.
 * The book's name in index.json always matches too. The USFM code does not
 * (`Jud` would be Jude).
 *
 * An abbreviation must name exactly one book. These are left out on purpose:
 * `Jo` (John, Job, Joel, Jonah, Joshua), `Jud` (Judges, Jude, Judith), `Ph`
 * (Philippians, Philemon), `Ez` (Ezra, Ezekiel), `Ma` (Maccabees, Malachi,
 * Matthew), `Es` (Esther, Ephesians), `Mac`. A test checks that no name here
 * is another book's.
 */
export const BOOK_NAMES: Record<string, string[]> = {
	GEN: ['Genesis', 'Gen', 'Ge', 'Gn'],
	EXO: ['Exodus', 'Exod', 'Exo', 'Ex'],
	LEV: ['Leviticus', 'Lev', 'Le', 'Lv'],
	NUM: ['Numbers', 'Num', 'Nu', 'Nm', 'Nb'],
	DEU: ['Deuteronomy', 'Deut', 'Deu', 'Dt'],
	JOS: ['Joshua', 'Josh', 'Jos', 'Jsh'],
	JDG: ['Judges', 'Judg', 'Jdg', 'Jdgs', 'Jg'],
	RUT: ['Ruth', 'Rut', 'Ru', 'Rth'],
	'1SA': numbered(1, 'Samuel', 'Sam', 'Sa', 'Sm'),
	'2SA': numbered(2, 'Samuel', 'Sam', 'Sa', 'Sm'),
	'1KI': numbered(1, 'Kings', 'Kgs', 'Ki', 'Kin'),
	'2KI': numbered(2, 'Kings', 'Kgs', 'Ki', 'Kin'),
	'1CH': numbered(1, 'Chronicles', 'Chron', 'Chr', 'Ch'),
	'2CH': numbered(2, 'Chronicles', 'Chron', 'Chr', 'Ch'),
	EZR: ['Ezra', 'Ezr'],
	NEH: ['Nehemiah', 'Neh', 'Ne'],
	EST: ['Esther', 'Esth', 'Est'],
	JOB: ['Job', 'Jb'],
	PSA: ['Psalms', 'Psalm', 'Psa', 'Pss', 'Ps', 'Psm', 'Pslm'],
	PRO: ['Proverbs', 'Prov', 'Pro', 'Pr', 'Prv'],
	ECC: ['Ecclesiastes', 'Eccles', 'Eccl', 'Ecc', 'Ec', 'Qoheleth', 'Qoh'],
	SNG: [
		'Song of Solomon',
		'Song of Songs',
		'Song of Sol',
		'Songs of Solomon',
		'Song',
		'SOS',
		'SS',
		'Canticles',
		'Canticle of Canticles',
		'Cant',
		'Sng'
	],
	ISA: ['Isaiah', 'Isa', 'Is'],
	JER: ['Jeremiah', 'Jer', 'Jr'],
	LAM: ['Lamentations', 'Lam', 'La'],
	EZK: ['Ezekiel', 'Ezek', 'Eze', 'Ezk'],
	DAN: ['Daniel', 'Dan', 'Da', 'Dn'],
	HOS: ['Hosea', 'Hos', 'Ho'],
	JOL: ['Joel', 'Jl'],
	AMO: ['Amos', 'Am'],
	OBA: ['Obadiah', 'Obad', 'Oba', 'Ob'],
	JON: ['Jonah', 'Jon', 'Jnh'],
	MIC: ['Micah', 'Mic'],
	NAM: ['Nahum', 'Nah', 'Na'],
	HAB: ['Habakkuk', 'Hab', 'Hb'],
	ZEP: ['Zephaniah', 'Zeph', 'Zep', 'Zp'],
	HAG: ['Haggai', 'Hag', 'Hg'],
	ZEC: ['Zechariah', 'Zech', 'Zec', 'Zc'],
	MAL: ['Malachi', 'Mal', 'Ml'],
	MAT: ['Matthew', 'Matt', 'Mat', 'Mt'],
	MRK: ['Mark', 'Mrk', 'Mar', 'Mk', 'Mr'],
	LUK: ['Luke', 'Luk', 'Lk'],
	JHN: ['John', 'Jhn', 'Jn'],
	ACT: ['Acts', 'Acts of the Apostles', 'Act', 'Ac'],
	ROM: ['Romans', 'Rom', 'Ro', 'Rm'],
	'1CO': numbered(1, 'Corinthians', 'Cor', 'Co'),
	'2CO': numbered(2, 'Corinthians', 'Cor', 'Co'),
	GAL: ['Galatians', 'Gal', 'Ga'],
	EPH: ['Ephesians', 'Eph', 'Ephes'],
	PHP: ['Philippians', 'Phil', 'Php', 'Pp'],
	COL: ['Colossians', 'Col'],
	'1TH': numbered(1, 'Thessalonians', 'Thess', 'Thes', 'Th'),
	'2TH': numbered(2, 'Thessalonians', 'Thess', 'Thes', 'Th'),
	'1TI': numbered(1, 'Timothy', 'Tim', 'Ti'),
	'2TI': numbered(2, 'Timothy', 'Tim', 'Ti'),
	TIT: ['Titus', 'Tit'],
	PHM: ['Philemon', 'Philem', 'Phlm', 'Phm'],
	HEB: ['Hebrews', 'Heb'],
	JAS: ['James', 'Jas', 'Jm'],
	'1PE': numbered(1, 'Peter', 'Pet', 'Pe', 'Pt'),
	'2PE': numbered(2, 'Peter', 'Pet', 'Pe', 'Pt'),
	'1JN': numbered(1, 'John', 'Jhn', 'Jn'),
	'2JN': numbered(2, 'John', 'Jhn', 'Jn'),
	'3JN': numbered(3, 'John', 'Jhn', 'Jn'),
	JUD: ['Jude'],
	REV: ['Revelation', 'Revelations', 'Rev', 'Re', 'Apocalypse', 'Apoc', 'Revelation of John'],
	TOB: ['Tobit', 'Tobias', 'Tob', 'Tb'],
	JDT: ['Judith', 'Jdt', 'Jdth'],
	WIS: ['Wisdom', 'Wisdom of Solomon', 'Wis', 'Ws'],
	SIR: [
		'Sirach',
		'Ecclesiasticus',
		'Ecclus',
		'Wisdom of Sirach',
		'Wisdom of Ben Sira',
		'Ben Sira',
		'Sir'
	],
	BAR: ['Baruch', 'Bar'],
	'1MA': numbered(1, 'Maccabees', 'Macc', 'Mac', 'Mc', 'Ma'),
	'2MA': numbered(2, 'Maccabees', 'Macc', 'Mac', 'Mc', 'Ma')
};

const ORDINALS: Record<string, string> = {
	i: '1',
	ii: '2',
	iii: '3',
	first: '1',
	second: '2',
	third: '3',
	'1st': '1',
	'2nd': '2',
	'3rd': '3'
};

/**
 * A book name as it is compared: lower case, a leading `I`, `II`, `III`,
 * `First`, `1st`… as a digit, then only letters and digits kept
 * (`1 Cor.` and `1cor` are both `1cor`).
 */
export function normalizeName(name: string): string {
	let s = name.normalize('NFKC').toLowerCase().trim();
	s = s.replace(/^([a-z0-9]+)(?=\s|\.)/, (word) => ORDINALS[word] ?? word);
	return s.replace(/[^a-z0-9]/g, '');
}

let table: Map<string, string> | undefined;
let tableFor: ScriptureIndex['books'] | undefined;

/** Normalised name to USFM code, for the books of `index`. */
function nameTable(books: BookInfo[]): Map<string, string> {
	if (table && tableFor === books) return table;
	const t = new Map<string, string>();
	const add = (name: string, code: string) => {
		const key = normalizeName(name);
		if (key && !t.has(key)) t.set(key, code);
	};
	for (const b of books) {
		add(b.name, b.code);
		for (const n of BOOK_NAMES[b.code] ?? []) add(n, b.code);
	}
	table = t;
	tableFor = books;
	return t;
}

/** The USFM code `name` means, or `undefined`. */
export function findBook(name: string, index: Pick<ScriptureIndex, 'books'>): string | undefined {
	return nameTable(index.books).get(normalizeName(name));
}

// ---- Reading ----------------------------------------------------------------

const EXAMPLE = 'Type a passage such as 1 Corinthians 10:13.';

/**
 * The book, chapter and verses `input` means, or why it can't be read. Only
 * the syntax and the book are checked here; `resolvePassage` checks the
 * numbers against a translation.
 *
 * A chapter alone (`Psalm 23`) is refused: it would be too long for the
 * block screen. In the books of one chapter (Obadiah, Philemon, 2 and
 * 3 John, Jude) a lone number is the verse.
 */
export function parseReference(
	input: string,
	index: Pick<ScriptureIndex, 'books'>
): ParsedReference | ReferenceProblem {
	const typed = input
		.normalize('NFKC')
		.replace(/[‐-―−]/g, '-')
		.replace(/\s+/g, ' ')
		.trim()
		.replace(/\.+$/, '')
		.trim();
	if (typed === '') return { error: 'unreadable', message: EXAMPLE };

	// 1:5-2:3 runs over a chapter.
	if (/\d\s*[:.]\s*\d+\s*-\s*\d+\s*[:.]\s*\d+$/.test(typed)) {
		return {
			error: 'unreadable',
			message: 'Choose verses from one chapter. A passage can not run over into the next.'
		};
	}

	const m = /^(.*?[a-z])\.?\s*(\d{1,3})(?:\s*[:.]\s*(\d{1,3}))?(?:\s*-\s*(\d{1,3}))?$/i.exec(typed);
	if (!m) {
		// A book's name with no numbers is a book, but not a passage.
		const only = findBook(typed, index);
		if (only) return { error: 'needs_verse', message: needsVerse(only, index) };
		return /\d/.test(typed.replace(/^[123]\s*/, ''))
			? { error: 'unreadable', message: `That is not a passage I can read. ${EXAMPLE}` }
			: unknownBook(typed);
	}
	const [, name, first, second, last] = m;
	const book = findBook(name, index);
	if (!book) return unknownBook(name.trim());

	const a = Number(first);
	const b = second === undefined ? undefined : Number(second);
	const c = last === undefined ? undefined : Number(last);

	let ref: ParsedReference;
	if (b === undefined) {
		// No colon: `Jude 24`, `Jude 20-24`. Only a book of one chapter.
		if (!isSingleChapter(book)) {
			return { error: 'needs_verse', message: needsVerse(book, index) };
		}
		ref = { book, chapter: 1, verseStart: a, verseEnd: c ?? a };
	} else {
		ref = { book, chapter: a, verseStart: b, verseEnd: c ?? b };
	}
	if (ref.verseEnd < ref.verseStart) {
		return {
			error: 'backwards',
			message: `The verses are the wrong way round. Put the lower number first, such as ${ref.verseEnd}–${ref.verseStart}.`
		};
	}
	return ref;
}

function bookName(code: string, index: Pick<ScriptureIndex, 'books'>): string {
	const name = index.books.find((b) => b.code === code)?.name ?? code;
	return code === 'PSA' ? 'Psalm' : name;
}

function needsVerse(code: string, index: Pick<ScriptureIndex, 'books'>): string {
	const name = bookName(code, index);
	const example = isSingleChapter(code) ? `${name} 4` : `${name} 1:1`;
	return `Add a verse, such as ${example}. A whole chapter is too long for the block screen.`;
}

function unknownBook(name: string): ReferenceProblem {
	return {
		error: 'unknown_book',
		message: `I don't know a book called “${name}”. ${EXAMPLE}`
	};
}

// ---- Checking against a translation ----------------------------------------

/**
 * Checks `ref` against `translation` and the book's `chapters` (its list of
 * chapters, each a list of verse texts, as `loadBook` gives). Returns `ref`
 * when the chapter and verses exist, else why not. A verse that exists in the
 * numbering but has no words in this translation (`""`) is `passageText`'s
 * to report.
 */
export function resolvePassage(
	ref: ParsedReference,
	translation: Pick<TranslationInfo, 'name' | 'chapters'>,
	chapters: string[][],
	index: Pick<ScriptureIndex, 'books'>
): ParsedReference | ReferenceProblem {
	const name = bookName(ref.book, index);
	const count = translation.chapters[ref.book];
	if (count === undefined) {
		return {
			error: 'book_missing',
			message: `The ${translation.name} does not have ${name}. Choose another translation.`
		};
	}
	if (ref.chapter < 1 || ref.chapter > count) {
		return {
			error: 'chapter_out_of_range',
			message: `${name} has ${count} ${count === 1 ? 'chapter' : 'chapters'} in the ${translation.name}.`
		};
	}
	const verses = chapters[ref.chapter - 1]?.length ?? 0;
	if (ref.verseStart < 1 || ref.verseEnd > verses) {
		return {
			error: 'verse_out_of_range',
			message: `${name} ${ref.chapter} has ${verses} ${verses === 1 ? 'verse' : 'verses'} in the ${translation.name}.`
		};
	}
	return ref;
}

// ---- Writing ----------------------------------------------------------------

/**
 * The canonical form: `1 Corinthians 10:13`, `Psalm 23:1–3` (en dash for a
 * range; the book of Psalms is `Psalm` here, in the singular).
 */
export function formatReference(
	ref: ParsedReference,
	index: Pick<ScriptureIndex, 'books'>
): string {
	const verses =
		ref.verseEnd > ref.verseStart ? `${ref.verseStart}–${ref.verseEnd}` : `${ref.verseStart}`;
	return `${bookName(ref.book, index)} ${ref.chapter}:${verses}`;
}
