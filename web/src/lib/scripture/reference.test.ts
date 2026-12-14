import assert from 'node:assert/strict';
import { test } from 'node:test';
import { index } from './files.ts';
import {
	BOOK_NAMES,
	formatReference,
	isProblem,
	normalizeName,
	parseReference,
	resolvePassage,
	type ParsedReference
} from './reference.ts';

function parse(input: string): ParsedReference {
	const r = parseReference(input, index);
	assert.ok(!isProblem(r), `${input}: ${JSON.stringify(r)}`);
	return r;
}

function problem(input: string): string {
	const r = parseReference(input, index);
	assert.ok(isProblem(r), `${input} should be refused`);
	return r.error;
}

const at = (book: string, chapter: number, verseStart: number, verseEnd = verseStart) => ({
	book,
	chapter,
	verseStart,
	verseEnd
});

test('reads what people type', () => {
	const cases: [string, ParsedReference][] = [
		['1 Corinthians 10:13', at('1CO', 10, 13)],
		['1 Cor 10:13', at('1CO', 10, 13)],
		['1cor 10.13', at('1CO', 10, 13)],
		['I Corinthians 10:13', at('1CO', 10, 13)],
		['First Corinthians 10:13', at('1CO', 10, 13)],
		['1st Corinthians 10:13', at('1CO', 10, 13)],
		['II Cor. 5:17', at('2CO', 5, 17)],
		['John 1:5', at('JHN', 1, 5)],
		['Jn 1:5', at('JHN', 1, 5)],
		['Psalm 23:1', at('PSA', 23, 1)],
		['Ps 23:1-3', at('PSA', 23, 1, 3)],
		['Psalms 23:1–3', at('PSA', 23, 1, 3)],
		['Ps 23:1—3', at('PSA', 23, 1, 3)],
		['Phil 4:6-7', at('PHP', 4, 6, 7)],
		['Song of Songs 2:4', at('SNG', 2, 4)],
		['Canticles 2:4', at('SNG', 2, 4)],
		['Rev 21:4', at('REV', 21, 4)],
		['Revelation 21:4', at('REV', 21, 4)],
		['Apocalypse 21:4', at('REV', 21, 4)],
		['Sirach 2:1', at('SIR', 2, 1)],
		['Ecclesiasticus 2:1', at('SIR', 2, 1)],
		['Wisdom 3:1', at('WIS', 3, 1)],
		['Jude 24', at('JUD', 1, 24)],
		['Jude 1:24', at('JUD', 1, 24)],
		['Jude 20-24', at('JUD', 1, 20, 24)],
		['Obadiah 4', at('OBA', 1, 4)],
		['Philemon 6', at('PHM', 1, 6)],
		['2 John 6', at('2JN', 1, 6)],
		['3 Jn 4', at('3JN', 1, 4)],
		['  JOHN   3 : 16 ', at('JHN', 3, 16)],
		['john 3:16.', at('JHN', 3, 16)],
		['Genesis 1:1.', at('GEN', 1, 1)],
		['1 Macc 2:1', at('1MA', 2, 1)],
		['Tobit 12:8', at('TOB', 12, 8)],
		['Ps. 23.1', at('PSA', 23, 1)]
	];
	for (const [input, want] of cases) assert.deepEqual(parse(input), want, input);
});

test('the confusable names mean one book each, or are refused', () => {
	const books: [string, string][] = [
		['Jn 1:1', 'JHN'],
		['Jon 1:1', 'JON'],
		['Job 1:1', 'JOB'],
		['Joel 1:1', 'JOL'],
		['Josh 1:1', 'JOS'],
		['Jas 1:1', 'JAS'],
		['Jdg 1:1', 'JDG'],
		['Judg 1:1', 'JDG'],
		['Jude 1:1', 'JUD'],
		['Jdt 1:1', 'JDT'],
		['Judith 1:1', 'JDT'],
		['Phil 1:1', 'PHP'],
		['Php 1:1', 'PHP'],
		['Phlm 1:1', 'PHM'],
		['Philem 1:1', 'PHM'],
		['Mk 1:1', 'MRK'],
		['Mt 1:1', 'MAT'],
		['1 Jn 1:1', '1JN'],
		['1 Ki 1:1', '1KI'],
		['Col 1:1', 'COL'],
		['1 Th 1:1', '1TH'],
		['1 Ti 1:1', '1TI'],
		['Tit 1:1', 'TIT'],
		['Ezr 1:1', 'EZR'],
		['Ezek 1:1', 'EZK'],
		['Eccl 1:1', 'ECC'],
		['Ecclus 1:1', 'SIR']
	];
	for (const [input, book] of books) assert.equal(parse(input).book, book, input);
	for (const bad of [
		'Jo 1:1',
		'Jud 1:1',
		'Ph 1:1',
		'Ez 1:1',
		'Ma 1:1',
		'Es 1:1',
		'Mac 1:1',
		'Co 1:1',
		'Sa 1:1',
		'Ki 1:1',
		'Th 1:1',
		'J 1:1',
		'Nonsense 1:1'
	]) {
		assert.equal(problem(bad), 'unknown_book', bad);
	}
});

test('no name is two books', () => {
	const owner = new Map<string, string>();
	for (const [code, names] of Object.entries(BOOK_NAMES)) {
		for (const n of names) {
			const key = normalizeName(n);
			assert.ok(key.length > 0);
			assert.ok(
				!owner.has(key) || owner.get(key) === code,
				`${n} is ${code} and ${owner.get(key)}`
			);
			owner.set(key, code);
		}
	}
	for (const b of index.books) assert.ok(BOOK_NAMES[b.code], `${b.code} has names`);
	// The book names from the index don't collide with them either.
	for (const b of index.books) {
		const key = normalizeName(b.name);
		assert.ok(!owner.has(key) || owner.get(key) === b.code, b.name);
	}
	// A bare number is not a name.
	assert.ok(!owner.has('1') && !owner.has(''));
});

test('a chapter on its own is refused, and says to add a verse', () => {
	for (const input of ['Psalm 23', 'John 3', '1 John 5', 'Ps 23-24', 'Genesis', '1 Corinthians']) {
		const r = parseReference(input, index);
		assert.ok(isProblem(r) && r.error === 'needs_verse', input);
		assert.match(r.message, /verse/);
	}
	const r = parseReference('Psalm 23', index);
	assert.ok(isProblem(r));
	assert.match(r.message, /Psalm 1:1/);
});

test('refuses what it can not read, in plain words', () => {
	assert.equal(problem(''), 'unreadable');
	assert.equal(problem('   '), 'unreadable');
	assert.equal(problem('12:3'), 'unreadable');
	assert.equal(problem('Hello'), 'unknown_book');
	assert.equal(problem('John 3:16-4:2'), 'unreadable');
	assert.equal(problem('John 3:16-15'), 'backwards');
	assert.equal(problem('Jude 24-20'), 'backwards');
	assert.equal(problem('John 3:16,18'), 'unreadable');
	assert.equal(problem('John 3:1234'), 'unreadable');
	const r = parseReference('Foo 1:1', index);
	assert.ok(isProblem(r));
	assert.match(r.message, /Foo/);
	assert.match(r.message, /1 Corinthians 10:13/);
});

test('formats the canonical form', () => {
	assert.equal(formatReference(at('1CO', 10, 13), index), '1 Corinthians 10:13');
	assert.equal(formatReference(at('PSA', 23, 1, 3), index), 'Psalm 23:1–3');
	assert.equal(formatReference(at('PSA', 23, 1), index), 'Psalm 23:1');
	assert.equal(formatReference(at('JUD', 1, 24), index), 'Jude 1:24');
	assert.equal(formatReference(at('SNG', 2, 4), index), 'Song of Solomon 2:4');
});

test('every book name round-trips through format and parse', () => {
	for (const b of index.books) {
		for (const ref of [at(b.code, 1, 1), at(b.code, 2, 3, 5)]) {
			assert.deepEqual(parse(formatReference(ref, index)), ref, b.name);
		}
		// And so does the name on its own, in lower case and without spaces.
		assert.equal(parse(`${b.name.toLowerCase()} 1:1`).book, b.code);
		assert.equal(parse(`${b.name.replace(/ /g, '')} 1:1`).book, b.code);
	}
});

test('checks the numbers against a translation', () => {
	const bsb = index.translations.find((t) => t.id === 'BSB')!;
	const chapters = [['a', 'b'], ['c']];
	const ok = at('1CO', 2, 1);
	assert.deepEqual(resolvePassage(ok, { ...bsb, chapters: { '1CO': 2 } }, chapters, index), ok);
	const small = { ...bsb, chapters: { '1CO': 2 } };
	const kind = (ref: ParsedReference) => {
		const r = resolvePassage(ref, small, chapters, index);
		return isProblem(r) ? r : null;
	};
	assert.equal(kind(at('1CO', 3, 1))?.error, 'chapter_out_of_range');
	assert.match(kind(at('1CO', 3, 1))!.message, /1 Corinthians has 2 chapters in the Berean/);
	assert.equal(kind(at('1CO', 0, 1))?.error, 'chapter_out_of_range');
	assert.equal(kind(at('1CO', 1, 3))?.error, 'verse_out_of_range');
	assert.equal(kind(at('1CO', 1, 2, 3))?.error, 'verse_out_of_range');
	assert.equal(kind(at('1CO', 1, 0))?.error, 'verse_out_of_range');
	assert.match(kind(at('1CO', 1, 3))!.message, /1 Corinthians 1 has 2 verses/);
	assert.equal(kind(at('TOB', 1, 1))?.error, 'book_missing');
});
