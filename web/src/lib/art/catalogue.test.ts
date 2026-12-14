import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { test } from 'node:test';
import { isPlainLine } from '../scripture/passage.ts';
import {
	ART_ENGRAVINGS,
	ART_ENGRAVINGS_NO_CHRIST,
	ART_NONE,
	artSetFromName,
	caption,
	createCatalogue,
	dayOf,
	type Manifest
} from './catalogue.ts';

const DIR = join(import.meta.dirname, '../../../../assets/art/engravings');
const manifest: Manifest = JSON.parse(readFileSync(join(DIR, 'manifest.json'), 'utf8'));
const cat = createCatalogue(manifest, (file) => `/pictures/${file}`);

/** The width and height in a JPEG's frame header (as faro-art's test reads it). */
function jpegSize(b: Buffer): [number, number] | null {
	if (b[0] !== 0xff || b[1] !== 0xd8) return null;
	let i = 2;
	for (;;) {
		if (b[i] !== 0xff) return null;
		const marker = b[i + 1];
		const len = b.readUInt16BE(i + 2);
		if (marker >= 0xc0 && marker <= 0xcf && ![0xc4, 0xc8, 0xcc].includes(marker)) {
			return [b.readUInt16BE(i + 7), b.readUInt16BE(i + 5)];
		}
		i += 2 + len;
	}
}

test('the set names are the ones devices know', () => {
	// faro_proto::screen::ART_*
	assert.equal(ART_NONE, 'none');
	assert.equal(ART_ENGRAVINGS, 'engravings');
	assert.equal(ART_ENGRAVINGS_NO_CHRIST, 'engravings_no_christ');
	assert.equal(artSetFromName('engravings'), 'engravings');
	assert.equal(artSetFromName('icons_2'), 'none');
});

test('every work in the manifest has its picture', () => {
	assert.deepEqual([manifest.width, manifest.height], [720, 960]);
	const works = cat.works();
	assert.equal(works.length, manifest.works.length);
	assert.equal(works.length, 24);
	assert.equal(new Set(works.map((w) => w.id)).size, 24, 'ids are unique');
	for (const [w, e] of works.map((w, i) => [w, manifest.works[i]] as const)) {
		assert.equal(e.file, `${w.id}.jpg`);
		assert.equal(w.url, `/pictures/${e.file}`);
		assert.deepEqual(jpegSize(readFileSync(join(DIR, e.file))), [720, 960], w.id);
		for (const t of [w.title, w.artist, w.date, w.alt]) assert.ok(isPlainLine(t) && t !== '');
		assert.ok(w.alt.endsWith('.'), `${w.id}: alt text is a sentence`);
		assert.ok(w.source.startsWith('https://www.metmuseum.org/'));
	}
});

test('the smaller set has no work that depicts Christ', () => {
	assert.deepEqual(cat.worksOf(ART_NONE), []);
	assert.deepEqual(cat.worksOf('nonsense'), []);
	assert.equal(cat.worksOf(ART_ENGRAVINGS).length, 24);
	const small = cat.worksOf(ART_ENGRAVINGS_NO_CHRIST);
	assert.equal(small.length, 12);
	assert.ok(small.every((w) => !w.depictsChrist));
	// By name, as faro-art's test does, so marking one by mistake fails here.
	for (const id of [
		'durer-saint-jerome-in-his-study',
		'rembrandt-christ-at-emmaus',
		'rembrandt-hundred-guilder-print',
		'rembrandt-three-crosses',
		'durer-nativity',
		'rembrandt-angel-appearing-to-the-shepherds',
		'rembrandt-christ-preaching',
		'rembrandt-raising-of-lazarus',
		'rembrandt-agony-in-the-garden',
		'rembrandt-christ-and-the-woman-of-samaria',
		'durer-resurrection',
		'rembrandt-abrahams-sacrifice'
	]) {
		assert.ok(
			small.every((w) => w.id !== id),
			id
		);
		assert.ok(cat.works().some((w) => w.id === id && w.depictsChrist));
	}
});

test('a day shows one picture and the days go round', () => {
	assert.equal(dayOf(0), 0);
	assert.equal(dayOf(86_399_999), 0);
	assert.equal(dayOf(86_400_000), 1);
	assert.equal(dayOf(-1), 0);
	assert.equal(dayOf(Number.NaN), 0);
	assert.equal(cat.workForDay(ART_NONE, 3), null);
	for (const art of [ART_ENGRAVINGS, ART_ENGRAVINGS_NO_CHRIST]) {
		const works = cat.worksOf(art);
		const n = works.length;
		for (let day = 0; day < n * 2; day++) {
			assert.equal(cat.workForDay(art, day)?.id, works[day % n].id);
		}
	}
	assert.equal(cat.workForDay(ART_ENGRAVINGS_NO_CHRIST, 20_800)?.depictsChrist, false);
	// The same answer the Rust gives: 20_800 % 12 = 4 of the smaller set.
	assert.equal(
		cat.workForDay(ART_ENGRAVINGS_NO_CHRIST, 20_800)?.id,
		cat.worksOf(ART_ENGRAVINGS_NO_CHRIST)[4].id
	);
	assert.equal(cat.workForDay(ART_ENGRAVINGS, 20_800)?.id, cat.works()[20_800 % 24].id);
});

test('a caption reads like a label', () => {
	const w = cat.works().find((w) => w.id === 'durer-knight-death-and-the-devil')!;
	assert.equal(caption(w), 'Knight, Death, and the Devil · Albrecht Dürer, 1513');
});
