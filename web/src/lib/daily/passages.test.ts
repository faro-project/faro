import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { test } from 'node:test';
import { createScripture, found } from '../scripture/library.ts';
import { index, readBook, SCRIPTURE_DIR } from '../scripture/files.ts';
import { churchDay, dayNumber, type Day } from './church-year.ts';
import {
	dayName,
	entryFor,
	excerpt,
	referenceIn,
	withoutTitle,
	type DailyEntry,
	type DailyPack
} from './passages.ts';

const pack: DailyPack = JSON.parse(readFileSync(join(SCRIPTURE_DIR, 'daily.json'), 'utf8'));
const library = createScripture(index, async (t, b) => readBook(t, b));
const LISTS = ['ordinary', 'advent', 'christmas', 'lent', 'holy_week', 'easter'] as const;
const all: DailyEntry[] = [...LISTS.flatMap((l) => pack[l]), ...Object.values(pack.days)];
const day = (year: number, month: number, d: number): Day => ({ year, month, day: d });

async function words(entry: DailyEntry, translation: string): Promise<string> {
	const r = await library.lookup(translation, referenceIn(entry, translation));
	assert.ok(found(r), `${translation} ${referenceIn(entry, translation)}: ${JSON.stringify(r)}`);
	return excerpt(withoutTitle(entry, translation, r.text));
}

test('every passage is found in every translation', async () => {
	assert.equal(all.length, 217);
	for (const t of library.translations()) {
		for (const e of all) {
			const text = await words(e, t.id);
			assert.ok(text.length >= 20, `${t.id} ${e.ref}: ${text}`);
			assert.ok(text.length <= 480, `${t.id} ${e.ref} is ${text.length} long`);
		}
	}
});

test('every passage names a theme the pack lists, and no list repeats one', () => {
	for (const e of all) assert.ok(pack.themes.includes(e.theme), `${e.ref}: ${e.theme}`);
	for (const l of LISTS) {
		const refs = pack[l].map((e) => e.ref);
		assert.equal(new Set(refs).size, refs.length, l);
	}
});

test('the Berean words read whole: a capital to start, a full stop or its like to end', async () => {
	// The translation offered first. Two passages are let through as they are
	// worth an ellipsis: Zechariah's song and two sentences Peter and Paul run on.
	const marked = ['Luke 1:78-79', '1 Peter 1:3', '2 Timothy 1:10'];
	for (const e of all) {
		const text = await words(e, 'BSB');
		if (marked.includes(e.ref)) {
			assert.ok(text.includes('…'), e.ref);
			continue;
		}
		assert.match(text, /^[“‘]*\p{Lu}/u, `${e.ref}: ${text}`);
		assert.match(text, /[.!?][”’)]*$/u, `${e.ref}: ${text}`);
	}
});

test('a Douay-Rheims reference is given wherever its numbering differs', async () => {
	// Its Psalms are numbered as the Vulgate numbers them.
	for (const e of all) {
		if (e.ref.startsWith('Psalm ')) assert.ok(e.drc?.startsWith('Psalm '), e.ref);
		if (e.drc_without) {
			const r = await library.lookup('DRC', referenceIn(e, 'DRC'));
			assert.ok(found(r) && r.text.startsWith(e.drc_without), e.ref);
		}
	}
	const shepherd = pack.ordinary.find((e) => e.ref === 'Psalm 23:1-3') as DailyEntry;
	assert.equal(referenceIn(shepherd, 'DRC'), 'Psalm 22:1-3');
	assert.equal(referenceIn(shepherd, 'KJV'), 'Psalm 23:1-3');
	assert.match(await words(shepherd, 'DRC'), /^The Lord ruleth me: and I shall want nothing\./);
	assert.match(await words(shepherd, 'KJV'), /^The Lord is my shepherd; I shall not want\./);
	// Mark 9 and 1 Thessalonians 4 are a verse apart there.
	const unbelief = pack.ordinary.find((e) => e.ref === 'Mark 9:24') as DailyEntry;
	assert.match(await words(unbelief, 'DRC'), /help my unbelief/i);
	const asleep = pack.easter.find((e) => e.ref === '1 Thessalonians 4:14') as DailyEntry;
	assert.match(await words(asleep, 'DRC'), /Jesus died and rose again/);
});

test('the day decides the passage, and nothing else does', () => {
	// The third Monday of Advent 2026.
	assert.equal(entryFor(pack, day(2026, 12, 14)).ref, 'John 1:5');
	// The third Sunday of Advent is "Rejoice" Sunday, whatever the year.
	assert.equal(entryFor(pack, day(2026, 12, 13)).ref, 'Philippians 4:4-5');
	assert.equal(entryFor(pack, day(2027, 12, 12)).ref, 'Philippians 4:4-5');
	// The feasts have their own.
	assert.equal(entryFor(pack, day(2026, 12, 24)).ref, 'Isaiah 9:6');
	assert.equal(entryFor(pack, day(2026, 12, 25)).ref, 'Luke 2:10-11');
	assert.equal(entryFor(pack, day(2027, 1, 6)).ref, 'Matthew 2:10-11');
	assert.equal(entryFor(pack, day(2026, 2, 18)).ref, 'Joel 2:13');
	assert.equal(entryFor(pack, day(2026, 4, 3)).ref, 'Isaiah 53:5');
	assert.equal(entryFor(pack, day(2026, 4, 5)).ref, 'Matthew 28:5-6');
	assert.equal(entryFor(pack, day(2026, 5, 24)).ref, 'Romans 5:5');
	// An ordinary day goes round the long list by the day number.
	const d = day(2026, 7, 1);
	assert.equal(entryFor(pack, d), pack.ordinary[dayNumber(d) % pack.ordinary.length]);
	assert.notEqual(entryFor(pack, day(2026, 7, 2)), entryFor(pack, d));
});

test('every list is used whole, and a week never repeats a passage', () => {
	const seen = new Set<DailyEntry>();
	let last: DailyEntry[] = [];
	const start = dayNumber(day(2026, 1, 1));
	for (let n = start; n < start + 366 * 2; n++) {
		const at = new Date(n * 86_400_000);
		const d = day(at.getUTCFullYear(), at.getUTCMonth() + 1, at.getUTCDate());
		const e = entryFor(pack, d);
		assert.ok(e?.ref, `${d.year}-${d.month}-${d.day}`);
		assert.ok(!last.includes(e), `${e.ref} again within a week of ${d.year}-${d.month}-${d.day}`);
		last = [...last.slice(-6), e];
		seen.add(e);
		assert.equal(entryFor(pack, d, churchDay(d)), e);
	}
	const unused = all.filter((e) => !seen.has(e)).map((e) => e.ref);
	assert.deepEqual(unused, []);
});

test('an excerpt is marked as one, and its words are left alone', () => {
	assert.equal(excerpt('The LORD is my shepherd.'), 'The LORD is my shepherd.');
	assert.equal(excerpt('because of the tender mercy'), '…because of the tender mercy');
	assert.equal(excerpt('Walk as children of light,'), 'Walk as children of light…');
	assert.equal(excerpt('to the Lord; '), '…to the Lord…');
	assert.equal(
		excerpt('He gave the right to become children of God—'),
		'He gave the right to become children of God…'
	);
	// Half a pair of quotation marks gets its partner.
	assert.equal(excerpt('I have overcome the world!”'), '“I have overcome the world!”');
	assert.equal(excerpt('He said, “Do not be afraid.'), 'He said, “Do not be afraid.”');
	assert.equal(excerpt('“Comfort,” says your God. “Speak'), '“Comfort,” says your God. “Speak”');
	assert.equal(
		excerpt('will not be broken,” says the LORD.'),
		'“…will not be broken,” says the LORD.'
	);
	assert.equal(
		excerpt('“Behold” (which means, “God with us”).'),
		'“Behold” (which means, “God with us”).'
	);
	assert.equal(excerpt('  '), '');
});

test('the day is named in full', () => {
	assert.equal(dayName(day(2026, 12, 14)), 'Monday 14 December');
	assert.equal(dayName(day(2027, 1, 1)), 'Friday 1 January');
});
