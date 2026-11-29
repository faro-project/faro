// The feed's thumbnail check against what Rust's `BlurredThumbnail::new`
// accepts (`thumbnails` in crates/faro-crypto/tests/data/web-vectors.json,
// written by that crate's `web_vectors` test). Run with `npm test`.

import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { test } from 'node:test';
import { b64, unb64 } from '../crypto/bytes.ts';
import {
	MAX_THUMBNAIL_PNG,
	MAX_THUMBNAIL_SIDE,
	MAX_THUMBNAIL_TRANSFORM,
	thumbnailPng
} from './thumbnail.ts';

interface Case {
	name: string;
	width: number;
	height: number;
	transform: string;
	png_head: string;
	pad: number;
	valid: boolean;
}

const V = JSON.parse(
	readFileSync(
		join(import.meta.dirname, '../../../../crates/faro-crypto/tests/data/web-vectors.json'),
		'utf8'
	)
).thumbnails as {
	max_side: number;
	max_png_bytes: number;
	max_transform_bytes: number;
	cases: Case[];
};

const pngOf = (c: Case) => {
	const head = unb64(c.png_head);
	const png = new Uint8Array(head.length + c.pad);
	png.set(head);
	return png;
};

test('the limits are the Rust ones', () => {
	assert.equal(MAX_THUMBNAIL_SIDE, V.max_side);
	assert.equal(MAX_THUMBNAIL_PNG, V.max_png_bytes);
	assert.equal(MAX_THUMBNAIL_TRANSFORM, V.max_transform_bytes);
});

test('a thumbnail is shown exactly when Rust would accept it', () => {
	assert.ok(V.cases.length >= 20);
	assert.ok(V.cases.some((c) => c.valid) && V.cases.some((c) => !c.valid));
	for (const c of V.cases) {
		const png = pngOf(c);
		const t = { width: c.width, height: c.height, transform: c.transform, png: b64(png) };
		const got = thumbnailPng(t);
		assert.equal(got !== null, c.valid, c.name);
		if (got) assert.deepEqual(got, png, c.name);
	}
});

test('what JSON can carry but Rust would never decode is refused', () => {
	const ok = V.cases.find((c) => c.name === 'largest side');
	assert.ok(ok);
	const png = b64(pngOf(ok));
	const base = { width: 320, height: 200, transform: 'gauss12+pix8', png };
	assert.ok(thumbnailPng(base));
	assert.equal(thumbnailPng({ ...base, width: 319.5 }), null);
	assert.equal(thumbnailPng({ ...base, png: png + '!' }), null);
	assert.equal(thumbnailPng({ ...base, transform: undefined as unknown as string }), null);
});
