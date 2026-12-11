// Several people's feeds as one list (merge.ts). Run with `npm test`.

import assert from 'node:assert/strict';
import { test } from 'node:test';
import type { FeedEntry } from '../types.ts';
import { mergeFeeds, onlyRows } from './merge.ts';

function alert(member: string, id: string, at: number, urgent = false): FeedEntry {
	return {
		type: 'alert',
		member_id: member,
		device_id: null,
		alert_id: id,
		kind: 'missed_checkin',
		urgency: urgent ? 'urgent' : 'normal',
		ts_ms: at,
		detail: null,
		received_at_ms: at
	};
}

function report(member: string, id: string, at: number): FeedEntry {
	return { ...alert(member, id, at), type: 'report', report_id: id } as unknown as FeedEntry;
}

const keyOf = (e: FeedEntry) =>
	e.type === 'report' ? `r:${e.report_id}` : e.type === 'alert' ? `a:${e.alert_id}` : 'e';

// Newest first in each feed, as the server sends them.
const me = {
	memberId: 'usr_me',
	items: [alert('usr_me', 'm2', 50, true), alert('usr_me', 'm1', 10)]
};
const sam = {
	memberId: 'usr_sam',
	items: [report('usr_sam', 's3', 60), alert('usr_sam', 's2', 50), alert('usr_sam', 's1', 20, true)]
};
const pat = { memberId: 'usr_pat', items: null };

test('everyone is interleaved, newest first', () => {
	const rows = mergeFeeds([me, sam, pat], 'all', keyOf);
	assert.deepEqual(
		rows.map((r) => r.key),
		['usr_sam|r:s3', 'usr_me|a:m2', 'usr_sam|a:s2', 'usr_sam|a:s1', 'usr_me|a:m1']
	);
	// Each row knows whose it is; a feed still loading adds nothing.
	assert.equal(rows[0].feed, sam);
	assert.equal(rows[1].feed, me);
});

test('items at the same moment keep the order of the feeds', () => {
	const rows = mergeFeeds([sam, me], 'all', keyOf);
	assert.deepEqual(
		rows.filter((r) => r.e.received_at_ms === 50).map((r) => r.feed.memberId),
		['usr_sam', 'usr_me']
	);
});

test('keys stay unique when two people have an item with the same id', () => {
	const a = { memberId: 'usr_a', items: [alert('usr_a', 'x', 1)] };
	const b = { memberId: 'usr_b', items: [alert('usr_b', 'x', 1)] };
	const keys = mergeFeeds([a, b], 'all', keyOf).map((r) => r.key);
	assert.equal(new Set(keys).size, 2);
});

test('the person picker keeps one person', () => {
	const rows = mergeFeeds([me, sam], 'usr_me', keyOf);
	assert.deepEqual(
		rows.map((r) => r.key),
		['usr_me|a:m2', 'usr_me|a:m1']
	);
	assert.deepEqual(mergeFeeds([me, sam], 'usr_nobody', keyOf), []);
});

test('Urgent and Reports filter the merged list', () => {
	const rows = mergeFeeds([me, sam], 'all', keyOf);
	assert.deepEqual(
		onlyRows(rows, 'urgent').map((r) => r.key),
		['usr_me|a:m2', 'usr_sam|a:s1']
	);
	assert.deepEqual(
		onlyRows(rows, 'reports').map((r) => r.key),
		['usr_sam|r:s3']
	);
	assert.equal(onlyRows(rows, 'all'), rows);
	// Combined with the person picker.
	assert.deepEqual(
		onlyRows(mergeFeeds([me, sam], 'usr_sam', keyOf), 'urgent').map((r) => r.key),
		['usr_sam|a:s1']
	);
});
