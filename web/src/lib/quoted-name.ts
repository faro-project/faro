// A name the instance supplies, for use inside a sentence that asks the
// person to decide something ("Did … send you this link themself?"). It is
// quoted, on one line, with no control, invisible or text-direction
// characters and no quotation marks of its own, so it can't pass for part of
// the sentence.

import { cleanOwnWords } from './scripture/passage.ts';

const QUOTES = /["\u00ab\u00bb\u2018-\u201f\u2039\u203a\u300c-\u300f\u301d-\u301f\uff02]/gu;
/** As many as a signed name has (`sanitizeAllyName`). */
const MAX_CHARS = 64;

/** `“Sam”`, or `none` when nothing is left of the name. */
export function quotedName(name: string, none = 'this person'): string {
	// An apostrophe belongs in a name (“O’Brien”); it closes no double quote.
	const kept = name.toWellFormed().replace(QUOTES, (q) => (q === '\u2019' ? q : ''));
	const clean = [...cleanOwnWords(kept)].slice(0, MAX_CHARS).join('').trimEnd();
	return clean ? `\u201c${clean}\u201d` : none;
}
