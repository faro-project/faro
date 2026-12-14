// Svelte drops the whitespace at the end of a block's contents. So
//
//     {#if who}<strong>{who}:</strong>
//     {/if}{w}
//
// renders "You:New-Mac has…", with no space after the colon. Write the space
// out instead: `{#if who}<strong>{who}:</strong>{' '}{/if}{w}`. This finds a
// line that ends inside an `{#if}` and is followed straight away by `{/if}`
// and more words. Run with `npm test`.

import assert from 'node:assert/strict';
import { readdirSync, readFileSync } from 'node:fs';
import { join, relative } from 'node:path';
import { test } from 'node:test';

const src = join(import.meta.dirname, '..');

function svelteFiles(dir: string): string[] {
	return readdirSync(dir, { withFileTypes: true }).flatMap((e) => {
		const path = join(dir, e.name);
		if (e.isDirectory()) return svelteFiles(path);
		return e.name.endsWith('.svelte') ? [path] : [];
	});
}

test('no words run into the ones before an {/if}', () => {
	const glued = /\S[ \t]*\n[ \t]*\{\/if\}(?:[^\s<{]|\{[^#:/])/g;
	const found: string[] = [];
	for (const file of svelteFiles(src)) {
		const text = readFileSync(file, 'utf8');
		for (const m of text.matchAll(glued)) {
			const line = text.slice(0, m.index).split('\n').length;
			found.push(`${relative(src, file)}:${line}`);
		}
	}
	assert.deepEqual(found, []);
});
