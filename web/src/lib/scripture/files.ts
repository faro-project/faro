// Test helper: the real Scripture files, read from assets/scripture. Not
// imported by the app.

import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import type { ScriptureIndex } from './reference.ts';

export const SCRIPTURE_DIR = join(import.meta.dirname, '../../../../assets/scripture');

export const index: ScriptureIndex = JSON.parse(
	readFileSync(join(SCRIPTURE_DIR, 'index.json'), 'utf8')
);

export function readBook(translation: string, book: string): string[][] {
	return JSON.parse(readFileSync(join(SCRIPTURE_DIR, translation, `${book}.json`), 'utf8'));
}
