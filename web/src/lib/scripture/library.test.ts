import assert from 'node:assert/strict';
import { test } from 'node:test';
import { index, readBook } from './files.ts';
import { createScripture, found, type FetchBook } from './library.ts';
import { isProblem } from './reference.ts';

// The fetcher the app has, over the real files, counting its calls.
function scripture() {
	const calls: string[] = [];
	const fetchBook: FetchBook = async (t, b) => {
		calls.push(`${t}/${b}`);
		return readBook(t, b);
	};
	return { lib: createScripture(index, fetchBook), calls };
}

async function words(translation: string, input: string): Promise<string> {
	const r = await scripture().lib.lookup(translation, input);
	assert.ok(found(r), JSON.stringify(r));
	return r.text;
}

test('1 Corinthians 10:13 in the Berean Standard Bible', async () => {
	const r = await scripture().lib.lookup('BSB', '1 cor 10.13');
	assert.deepEqual(r, {
		reference: '1 Corinthians 10:13',
		source: 'BSB',
		text: 'No temptation has seized you except what is common to man. And God is faithful; He will not let you be tempted beyond what you can bear. But when you are tempted, He will also provide an escape, so that you can stand up under it.'
	});
});

test('John 1:5 in the World English Bible', async () => {
	assert.equal(
		await words('WEB', 'John 1:5'),
		'The light shines in the darkness, and the darkness hasn’t overcome it.'
	);
});

test("a psalm's title is not part of its first verse", async () => {
	assert.equal(await words('BSB', 'Psalm 23:1'), 'The LORD is my shepherd; I shall not want.');
	assert.match(await words('KJV', 'Psalm 46:1'), /^God is our refuge and strength/);
	// Nor is a Hebrew letter over a part of Psalm 119.
	assert.match(await words('KJV', 'Psalm 119:9'), /^Wherewithal shall a young man/);
});

test('the Douay-Rheims numbers the Psalms as the Vulgate does', async () => {
	const r = await scripture().lib.lookup('DRC', 'Psalm 22:1');
	assert.ok(found(r));
	assert.ok(r.text.startsWith('A psalm for David. The Lord ruleth me'), r.text);
	assert.equal(r.reference, 'Psalm 22:1');
	assert.equal(r.source, 'DRC');
});

test('Acts 8:37 is not in the Berean Standard Bible', async () => {
	const r = await scripture().lib.lookup('BSB', 'Acts 8:37');
	assert.ok(isProblem(r));
	assert.equal(r.error, 'missing_verse');
	assert.ok(
		(await scripture().lib.lookup('KJV', 'Acts 8:37')) &&
			found(await scripture().lib.lookup('KJV', 'Acts 8:37'))
	);
});

test('says why it can not find a passage', async () => {
	const { lib, calls } = scripture();
	const err = async (t: string, input: string) => {
		const r = await lib.lookup(t, input);
		assert.ok(isProblem(r), input);
		return r.error;
	};
	assert.equal(await err('BSB', 'Psalm 23'), 'needs_verse');
	assert.equal(await err('BSB', 'Nope 1:1'), 'unknown_book');
	assert.equal(await err('BSB', 'John 22:1'), 'chapter_out_of_range');
	assert.equal(await err('BSB', 'John 1:99'), 'verse_out_of_range');
	assert.equal(await err('BSB', 'John 3:16-2'), 'backwards');
	assert.equal(await err('KJV', 'Tobit 1:1'), 'book_missing');
	assert.equal(await err('XXX', 'John 1:1'), 'unknown_translation');
	assert.equal(await err('BSB', 'Psalm 119:1-176'), 'too_long');
	// Tobit isn't loaded for a translation without it.
	assert.ok(!calls.includes('KJV/TOB'));
});

test('a book is loaded once, and a failed load is tried again', async () => {
	let fail = true;
	const calls: string[] = [];
	const lib = createScripture(index, async (t, b) => {
		calls.push(`${t}/${b}`);
		if (fail) throw new Error('offline');
		return readBook(t, b);
	});
	const r = await lib.lookup('BSB', 'John 1:1');
	assert.ok(isProblem(r) && r.error === 'load_failed');
	fail = false;
	assert.ok(found(await lib.lookup('BSB', 'John 1:1')));
	assert.ok(found(await lib.lookup('BSB', 'John 1:2')));
	assert.ok(found(await lib.lookup('BSB', 'John 3:16')));
	assert.deepEqual(calls, ['BSB/JHN', 'BSB/JHN']);
	// Asked together, it is fetched once.
	await Promise.all([lib.loadBook('WEB', 'JHN'), lib.loadBook('WEB', 'JHN')]);
	assert.equal(calls.filter((c) => c === 'WEB/JHN').length, 1);
});

test('a file that is not a book is refused', async () => {
	const lib = createScripture(index, async () => ({ not: 'a book' }));
	const r = await lib.lookup('BSB', 'John 1:1');
	assert.ok(isProblem(r) && r.error === 'load_failed');
});

test('every book of every translation has the chapters the index says', () => {
	let books = 0;
	for (const t of index.translations) {
		for (const [book, chapters] of Object.entries(t.chapters)) {
			const data = readBook(t.id, book);
			assert.equal(data.length, chapters, `${t.id} ${book}`);
			for (const ch of data) {
				assert.ok(ch.length > 0);
				assert.ok(ch.every((v) => typeof v === 'string'));
			}
			books++;
		}
		for (const b of index.books) {
			assert.equal(b.code in t.chapters, t.chapters[b.code] !== undefined);
		}
		assert.ok(t.name && t.licence);
	}
	assert.equal(books, 66 + 73 + 66 + 73);
});

test('every verse the translations have is a plain line once read, or too long to show', () => {
	// What a member could pick as a single verse must fit, but for the limit.
	const lib = scripture().lib;
	return (async () => {
		for (const t of index.translations) {
			for (const book of Object.keys(t.chapters)) {
				const chapters = await lib.loadBook(t.id, book);
				for (const [c, verses] of chapters.entries()) {
					for (const [v, text] of verses.entries()) {
						if (text === '') continue;
						assert.equal(text, text.trim(), `${t.id} ${book} ${c + 1}:${v + 1}`);
						assert.ok(!/[\n\t\r]/.test(text));
					}
				}
			}
		}
	})();
});
