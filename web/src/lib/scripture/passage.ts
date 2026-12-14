// The words of a passage, ready for the block screen (docs/BLOCKING.md §9.1),
// and the rules the signed `BlockScreen` puts on them. Pure.

import type { ParsedReference } from './reference.ts';

/**
 * The longest passage, in characters. Must equal
 * `faro_proto::screen::MAX_PASSAGE_CHARS` (crates/faro-proto/src/screen.rs),
 * which devices enforce. Counted in Unicode code points, as Rust's
 * `chars().count()` does.
 */
export const MAX_PASSAGE_CHARS = 600;

/** `faro_proto::screen::MAX_REFERENCE_CHARS`. */
export const MAX_REFERENCE_CHARS = 80;
/** `faro_proto::screen::MAX_SOURCE_CHARS`. */
export const MAX_SOURCE_CHARS = 40;

/** How many characters `s` has, counting code points as Rust does. */
export function charCount(s: string): number {
	let n = 0;
	for (const _ of s) n++;
	return n;
}

// ---- One line of plain text -------------------------------------------------

/**
 * Whether `c` takes no space or changes the direction of text. Mirrors
 * `faro_proto::screen::is_hidden_format_char` (crates/faro-proto/src/screen.rs)
 * range for range: keep them in step.
 */
export function isHiddenFormatChar(c: number): boolean {
	return (
		c === 0x00ad || // soft hyphen
		c === 0x034f || // combining grapheme joiner
		c === 0x061c || // Arabic letter mark
		c === 0x115f ||
		c === 0x1160 || // Hangul fillers
		c === 0x180e || // Mongolian vowel separator
		(c >= 0x200b && c <= 0x200f) || // zero-width space, joiners, LRM, RLM
		(c >= 0x2028 && c <= 0x202e) || // line/paragraph separators, bidi embeddings
		(c >= 0x2060 && c <= 0x206f) || // word joiner, invisible operators, bidi isolates
		c === 0x3164 || // Hangul filler
		(c >= 0xfe00 && c <= 0xfe0f) || // variation selectors
		c === 0xfeff || // zero-width no-break space
		c === 0xffa0 || // halfwidth Hangul filler
		(c >= 0xe0000 && c <= 0xe0fff) // tags and variation selectors supplement
	);
}

/** Unicode category Cc, as Rust's `char::is_control`. */
function isControl(c: number): boolean {
	return c <= 0x1f || (c >= 0x7f && c <= 0x9f);
}

/**
 * Unicode White_Space, as Rust's `str::trim` trims. (JavaScript's `trim`
 * differs: it also trims U+FEFF and not U+0085.)
 */
function isWhiteSpace(c: number): boolean {
	return (
		(c >= 0x09 && c <= 0x0d) ||
		c === 0x20 ||
		c === 0x85 ||
		c === 0xa0 ||
		c === 0x1680 ||
		(c >= 0x2000 && c <= 0x200a) ||
		c === 0x2028 ||
		c === 0x2029 ||
		c === 0x202f ||
		c === 0x205f ||
		c === 0x3000
	);
}

/**
 * Whether `s` is one line of plain text: no control characters (so no line
 * breaks or tabs), no invisible or text-direction characters, and no space at
 * either end. Mirrors `faro_proto::screen::is_plain_line`
 * (crates/faro-proto/src/screen.rs) exactly: devices refuse a screen where
 * this is false, so the web app must never sign one.
 */
export function isPlainLine(s: string): boolean {
	const points = Array.from(s, (ch) => ch.codePointAt(0) as number);
	if (points.length > 0) {
		if (isWhiteSpace(points[0]) || isWhiteSpace(points[points.length - 1])) return false;
	}
	return !points.some((c) => isControl(c) || isHiddenFormatChar(c));
}

/**
 * Words the member typed themselves, made into one plain line: every run of
 * white space and control characters (line breaks, tabs) becomes one space,
 * invisible and text-direction characters are dropped, and the ends are
 * trimmed. What comes out passes `isPlainLine`.
 */
export function cleanOwnWords(s: string): string {
	let out = '';
	let space = false;
	for (const ch of s) {
		const c = ch.codePointAt(0) as number;
		if (isHiddenFormatChar(c) && !isWhiteSpace(c)) continue;
		if (isWhiteSpace(c) || isControl(c)) {
			space = true;
			continue;
		}
		if (space && out !== '') out += ' ';
		space = false;
		out += ch;
	}
	return out;
}

// ---- A passage from a book --------------------------------------------------

export interface PassageProblem {
	error: 'missing_verse' | 'too_long' | 'verse_out_of_range';
	message: string;
}

/**
 * The words of `ref` from a book's chapters (each a list of verse texts):
 * the verses of the range joined with single spaces, verses this translation
 * lacks (`""`) skipped. One line of plain text, no more than
 * `MAX_PASSAGE_CHARS` characters.
 */
export function passageText(
	chapters: string[][],
	ref: ParsedReference
): { text: string } | PassageProblem {
	const verses = chapters[ref.chapter - 1];
	if (!verses || ref.verseStart < 1 || ref.verseEnd > verses.length) {
		return {
			error: 'verse_out_of_range',
			message: 'This translation does not have those verses.'
		};
	}
	const text = cleanOwnWords(verses.slice(ref.verseStart - 1, ref.verseEnd).join(' '));
	if (text === '') {
		const many = ref.verseEnd > ref.verseStart;
		return {
			error: 'missing_verse',
			message: many
				? 'This translation does not have those verses. Try another translation.'
				: 'This translation does not have that verse. Try another translation.'
		};
	}
	const n = charCount(text);
	if (n > MAX_PASSAGE_CHARS) {
		return {
			error: 'too_long',
			message: `That passage is ${n} characters, and the block screen shows ${MAX_PASSAGE_CHARS} at most. Choose fewer verses.`
		};
	}
	return { text };
}
