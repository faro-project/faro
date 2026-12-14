import assert from 'node:assert/strict';
import { test } from 'node:test';
import {
	cleanOwnWords,
	isPlainLine,
	MAX_PASSAGE_CHARS,
	passageText,
	type PassageProblem
} from './passage.ts';

const ref = (chapter: number, verseStart: number, verseEnd = verseStart) => ({
	book: 'X',
	chapter,
	verseStart,
	verseEnd
});

test('the limit is the device limit', () => {
	// faro_proto::screen::MAX_PASSAGE_CHARS
	assert.equal(MAX_PASSAGE_CHARS, 600);
});

// Ported from faro_proto::screen's tests: texts_are_bounded_single_plain_lines.
test('plain lines, as the devices read them', () => {
	for (const ok of [
		'No temptation has seized you except what is common to man.',
		'',
		'é',
		'“Quoted” — and dashed…',
		'日本語のことば',
		'a b',
		'emoji 🙂 ok'
	]) {
		assert.ok(isPlainLine(ok), JSON.stringify(ok));
	}
	for (const bad of [
		'two\nlines',
		'a\ttab',
		' leading',
		'trailing ',
		'zero\u{200B}width',
		'right\u{202E}to left',
		'bell\u{7}',
		'carriage\rreturn',
		'nul\u{0}',
		'delete\u{7f}',
		'c1\u{85}control',
		'soft\u{AD}hyphen',
		'joiner\u{34F}x',
		'arabic\u{61C}mark',
		'hangul\u{115F}x',
		'hangul\u{1160}x',
		'mongolian\u{180E}x',
		'word\u{2060}joiner',
		'isolate\u{2066}x',
		'invisible\u{206F}x',
		'filler\u{3164}x',
		'selector\u{FE0F}x',
		'bom\u{FEFF}x',
		'half\u{FFA0}x',
		'tag\u{E0001}x',
		'line\u{2028}sep',
		'para\u{2029}sep',
		'\u{A0}nbsp lead',
		'nbsp trail\u{A0}',
		'ideographic\u{3000}',
		'\u{2003}em lead',
		'\u{85}',
		' '
	]) {
		assert.ok(!isPlainLine(bad), JSON.stringify(bad));
	}
});

test('the edges of the hidden ranges are the Rust ones', () => {
	const hidden = [0xad, 0x34f, 0x61c, 0x115f, 0x1160, 0x180e, 0x3164, 0xfeff, 0xffa0];
	for (const c of hidden) assert.ok(!isPlainLine(`a${String.fromCodePoint(c)}b`), c.toString(16));
	// Just outside the ranges is plain text.
	for (const c of [0xff, 0x2010, 0x205e, 0x2070, 0xfdff, 0xfe10, 0xe1000]) {
		assert.ok(isPlainLine(`a${String.fromCodePoint(c)}b`), c.toString(16));
	}
	const ranges: [number, number][] = [
		[0x200b, 0x200f],
		[0x2028, 0x202e],
		[0x2060, 0x206f],
		[0xfe00, 0xfe0f],
		[0xe0000, 0xe0fff]
	];
	for (const [lo, hi] of ranges) {
		for (const c of [lo, hi]) assert.ok(!isPlainLine(`a${String.fromCodePoint(c)}b`));
	}
	// Spaces inside are fine; only the ends are trimmed.
	assert.ok(isPlainLine('a\u{2003}b'));
	assert.ok(isPlainLine('a\u{3000}b'));
	// U+FEFF is not white space in Rust, but it is hidden: refused either way.
	assert.ok(!isPlainLine('\u{FEFF}'));
});

test('own words become one plain line', () => {
	assert.equal(
		cleanOwnWords('  Be still,\n\nand know\tthat I am God.  '),
		'Be still, and know that I am God.'
	);
	assert.equal(cleanOwnWords('a\r\nb\u{2028}c\u{A0}d'), 'a b c d');
	assert.equal(cleanOwnWords('zero\u{200B}width\u{202E}'), 'zerowidth');
	assert.equal(cleanOwnWords('bell\u{7}rung'), 'bell rung');
	assert.equal(cleanOwnWords('\n \t '), '');
	assert.equal(cleanOwnWords('café 🙂'), 'café 🙂');
	for (const s of ['\u{FEFF} x \u{85}y\u{E0001}', 'a\u{3000}\u{3000}b', '\u{1}\u{2}']) {
		assert.ok(isPlainLine(cleanOwnWords(s)), JSON.stringify(s));
	}
});

const chapters = [
	['One.', 'Two.', '', 'Four.'],
	['', '', ''],
	['Three  words\n here.', ' ']
];

test('joins the verses with single spaces and skips empty ones', () => {
	assert.deepEqual(passageText(chapters, ref(1, 1)), { text: 'One.' });
	assert.deepEqual(passageText(chapters, ref(1, 1, 4)), { text: 'One. Two. Four.' });
	assert.deepEqual(passageText(chapters, ref(1, 3, 4)), { text: 'Four.' });
	assert.deepEqual(passageText(chapters, ref(3, 1)), { text: 'Three words here.' });
});

test('a verse this translation lacks is an error', () => {
	const r = passageText(chapters, ref(1, 3)) as PassageProblem;
	assert.equal(r.error, 'missing_verse');
	assert.match(r.message, /does not have that verse/);
	assert.equal((passageText(chapters, ref(2, 1, 3)) as PassageProblem).error, 'missing_verse');
	assert.equal((passageText(chapters, ref(3, 2)) as PassageProblem).error, 'missing_verse');
	assert.equal((passageText(chapters, ref(1, 1, 9)) as PassageProblem).error, 'verse_out_of_range');
	assert.equal((passageText(chapters, ref(9, 1)) as PassageProblem).error, 'verse_out_of_range');
});

test('a long passage says how long, in characters not UTF-16 units', () => {
	const exactly = [['é'.repeat(MAX_PASSAGE_CHARS)]];
	assert.deepEqual(passageText(exactly, ref(1, 1)), { text: 'é'.repeat(MAX_PASSAGE_CHARS) });
	// Astral characters are two UTF-16 units but one character: still fits.
	const astral = [['🙂'.repeat(MAX_PASSAGE_CHARS)]];
	assert.ok('text' in passageText(astral, ref(1, 1)));
	const over = [['x'.repeat(MAX_PASSAGE_CHARS), 'y']];
	const r = passageText(over, ref(1, 1, 2)) as PassageProblem;
	assert.equal(r.error, 'too_long');
	assert.match(r.message, /602 characters/);
	assert.match(r.message, /600 at most/);
	assert.match(r.message, /fewer verses/);
});
