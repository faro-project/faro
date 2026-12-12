// Several people's feeds as one list (merge.ts). Run with `npm test`.

import assert from 'node:assert/strict';

import { test } from 'node:test';

import type { FeedEntry } from '../types.ts';

import { bundleReports, mergeFeeds, onlyRows, type Item } from './merge.ts';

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

const shape = (items: Item<{ memberId: string; items: FeedEntry[] | null }>[]) =>
	items.map((i) => (i.kind === 'row' ? i.row.key : `${i.key}[${i.rows.map((r) => r.key)}]`));

test("a person's daily reports of a day are one item, where the newest was", () => {
	const kim = {
		memberId: 'usr_kim',
		items: [report('usr_kim', 'k3', 90), alert('usr_kim', 'k2', 70), report('usr_kim', 'k1', 40)]
	};
	const lee = {
		memberId: 'usr_lee',
		items: [report('usr_lee', 'l2', 80), report('usr_lee', 'l1', 30)]
	};
	const one = { memberId: 'usr_one', items: [report('usr_one', 'o1', 60)] };
	const rows = mergeFeeds([kim, lee, one], 'all', keyOf);
	assert.deepEqual(shape(bundleReports(rows, 'Today')), [
		'reports|Today|usr_kim[usr_kim|r:k3,usr_kim|r:k1]',
		'reports|Today|usr_lee[usr_lee|r:l2,usr_lee|r:l1]',
		'usr_kim|a:k2',
		// A single report stays a row of its own.
		'usr_one|r:o1'
	]);
	// The key names the person and the day, not a report, so a new report
	// joining it keeps it open.
	const later = { ...lee, items: [report('usr_lee', 'l3', 95), ...lee.items] };
	const again = bundleReports(mergeFeeds([later], 'all', keyOf), 'Today');
	assert.equal(again.length, 1);
	assert.equal(again[0].kind === 'reports' && again[0].key, 'reports|Today|usr_lee');
});

test('a report that must stand alone keeps its own row', () => {
	const kim = {
		memberId: 'usr_kim',
		items: [report('usr_kim', 'k3', 90), report('usr_kim', 'k2', 70), report('usr_kim', 'k1', 40)]
	};
	const rows = mergeFeeds([kim], 'all', keyOf);
	const failed = (r: { key: string }) => r.key === 'usr_kim|r:k2';
	assert.deepEqual(shape(bundleReports(rows, 'Today', failed)), [
		'reports|Today|usr_kim[usr_kim|r:k3,usr_kim|r:k1]',
		'usr_kim|r:k2'
	]);
	// Two reports with one alone: the other is no bundle on its own.
	const two = mergeFeeds([{ ...kim, items: kim.items.slice(0, 2) }], 'all', keyOf);
	assert.deepEqual(shape(bundleReports(two, 'Today', failed)), ['usr_kim|r:k3', 'usr_kim|r:k2']);
});
