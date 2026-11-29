// Paging the feed (#225): a window longer than MAX_PAGES pages keeps the
// newest items and says so. Run with `npm test`.

import assert from 'node:assert/strict';
import { test } from 'node:test';
import type { FeedEntry, FeedResponse } from '../types.ts';
import { MAX_PAGES, PAGE, pageFeed } from './paging.ts';

function alert(i: number): FeedEntry {
	return {
		type: 'alert',
		member_id: 'usr_m',
		device_id: null,
		alert_id: `alr_${i}`,
		kind: 'missed_checkin',
		urgency: 'normal',
		ts_ms: i,
		detail: null,
		received_at_ms: i
	};
}

/** An instance holding items received at 1..n, paging as the server does with `order=desc`. */
function instance(n: number) {
	const asked: URLSearchParams[] = [];
	const get = async (path: string): Promise<FeedResponse> => {
		const q = new URLSearchParams(path.split('?')[1]);
		asked.push(q);
		assert.equal(q.get('order'), 'desc');
		const since = Number(q.get('since_ms'));
		const before = q.has('cursor') ? Number(q.get('cursor')) : Infinity;
		const limit = Number(q.get('limit'));
		const items: FeedEntry[] = [];
		for (let i = n; i > since && items.length < limit; i--) if (i < before) items.push(alert(i));
		const last = items.at(-1);
		return {
			member_id: 'usr_m',
			items,
			next_cursor: last ? String(last.received_at_ms) : (q.get('cursor') ?? null),
			has_more: items.length === limit
		};
	};
	return { get, asked };
}

test('a long window keeps the newest items, newest first, and says it was cut', async () => {
	const n = PAGE * MAX_PAGES + 7;
	const { get, asked } = instance(n);
	const r = await pageFeed(get, 'usr_m', 0);
	assert.equal(r.truncated, true);
	assert.equal(r.items.length, PAGE * MAX_PAGES);
	assert.equal(r.items[0].received_at_ms, n, 'the newest item is first');
	assert.equal(r.items.at(-1)!.received_at_ms, 8, 'only the oldest 7 are left out');
	assert.equal(asked.length, MAX_PAGES);
	// The floor goes with every page, not just the first.
	assert.ok(asked.every((q) => q.get('since_ms') === '0'));
});

test('a window that fits is complete and newest first', async () => {
	const { get } = instance(PAGE * 2);
	const r = await pageFeed(get, 'usr_m', 100);
	assert.equal(r.truncated, false);
	assert.equal(r.items.length, PAGE * 2 - 100);
	assert.deepEqual(
		r.items.slice(0, 3).map((e) => e.received_at_ms),
		[PAGE * 2, PAGE * 2 - 1, PAGE * 2 - 2]
	);
	assert.equal(r.items.at(-1)!.received_at_ms, 101);
});
