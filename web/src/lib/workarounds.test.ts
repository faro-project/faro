// Archive and proxy sites on the Blocking page (docs/BLOCKING.md §5, §18 D7).
// Run with `npm test`.

import assert from 'node:assert/strict';
import { test } from 'node:test';
import { loosenings, OFFERED_CATEGORIES, waitingSubject, type Waiting } from './blocking.ts';
import type { BlockChoice } from './crypto/proto.ts';
import { categoryName, describeBlockSetting } from './feed/block-settings.ts';
import {
	loadOfferAnswered,
	offerWorkarounds,
	saveOfferAnswered,
	tickCategory,
	WORKAROUNDS
} from './workarounds.ts';

const choice = (categories: string[]): BlockChoice => ({
	delay_secs: 86400,
	categories,
	sites: [],
	allowed: []
});

function memStore(): Storage {
	const map = new Map<string, string>();
	return {
		getItem: (k: string) => map.get(k) ?? null,
		setItem: (k: string, v: string) => void map.set(k, v),
		removeItem: (k: string) => void map.delete(k),
		clear: () => map.clear(),
		key: (i: number) => [...map.keys()][i] ?? null,
		get length() {
			return map.size;
		}
	};
}

test('the page offers archive and proxy sites, and says what they are and what is lost', () => {
	const c = OFFERED_CATEGORIES.find((o) => o.name === WORKAROUNDS);
	assert.ok(c);
	assert.equal(c.label, 'Archive and proxy sites');
	assert.ok(!c.recommended);
	for (const words of ['Wayback Machine', 'archive.today', 'proxies', 'Translate', 'You lose'])
		assert.ok(c.hint?.includes(words), words);
	assert.equal(categoryName(WORKAROUNDS), 'Archive and proxy sites');
});

test('on a first list, ticking adult websites ticks archive and proxy sites too', () => {
	assert.deepEqual(tickCategory([], 'adult', true, true), ['adult', WORKAROUNDS]);
	// It can be unticked, and unticking adult leaves it as it is.
	assert.deepEqual(tickCategory(['adult', WORKAROUNDS], WORKAROUNDS, false, true), ['adult']);
	assert.deepEqual(tickCategory(['adult', WORKAROUNDS], 'adult', false, true), [WORKAROUNDS]);
	// Ticking adult again after unticking it ticks it again, once.
	assert.deepEqual(tickCategory([WORKAROUNDS], 'adult', true, true), [WORKAROUNDS, 'adult']);
	// Other kinds don't bring it.
	assert.deepEqual(tickCategory([], 'gambling', true, true), ['gambling']);
});

test('on a saved list, each box is its own', () => {
	assert.deepEqual(tickCategory([], 'adult', true, false), ['adult']);
	assert.deepEqual(tickCategory(['gambling'], WORKAROUNDS, true, false), ['gambling', WORKAROUNDS]);
});

test('it is offered to a member whose saved list blocks adult websites, and not otherwise', () => {
	const adult = choice(['adult']);
	assert.equal(offerWorkarounds(adult, adult, false), true);
	// Answered before, no list, no adult, already on, or ticked in the edits.
	assert.equal(offerWorkarounds(adult, adult, true), false);
	assert.equal(offerWorkarounds(null, choice([]), false), false);
	assert.equal(offerWorkarounds(choice(['gambling']), choice(['gambling']), false), false);
	const both = choice(['adult', WORKAROUNDS]);
	assert.equal(offerWorkarounds(both, both, false), false);
	assert.equal(offerWorkarounds(adult, both, false), false);
});

test('the answer is remembered for the member, and a broken store forgets quietly', () => {
	const store = memStore();
	assert.equal(loadOfferAnswered('usr_a', store), false);
	saveOfferAnswered('usr_a', store);
	assert.equal(loadOfferAnswered('usr_a', store), true);
	assert.equal(loadOfferAnswered('usr_b', store), false);
	const broken = {
		...memStore(),
		getItem: () => {
			throw new Error('blocked');
		},
		setItem: () => {
			throw new Error('blocked');
		}
	} as Storage;
	saveOfferAnswered('usr_a', broken);
	assert.equal(loadOfferAnswered('usr_a', broken), false);
	assert.equal(loadOfferAnswered('usr_a', null), false);
});

test('turning it off is a loosening like any other, in words', () => {
	assert.deepEqual(loosenings(choice(['adult', WORKAROUNDS]), choice(['adult'])), [
		'Stop blocking archive and proxy sites'
	]);
	assert.deepEqual(loosenings(choice(['adult']), choice(['adult', WORKAROUNDS])), []);
	const key = `block.category.${WORKAROUNDS}`;
	assert.equal(
		describeBlockSetting({ key, old: 'blocked', new: 'allowed' }, 'Mac-X', {
			when: 'future',
			at: 'tomorrow at 21:04'
		}),
		'Archive and proxy sites will be unblocked on Mac-X tomorrow at 21:04.'
	);
	const w = { key, old: 'blocked', new: 'allowed' } as Waiting;
	assert.equal(waitingSubject(w), 'Archive and proxy sites');
});
