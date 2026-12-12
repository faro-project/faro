// Times are shown in the person's Faro time zone, not the browser's.

import assert from 'node:assert/strict';
import { test } from 'node:test';
import { dayDiff, dayKey, setTimeZone, time, timeZone, wallClock } from './format.ts';

test('days split at midnight in the chosen zone', () => {
	// 03:30 UTC on 11 Dec is still 10 Dec in Chicago (UTC−6).
	const ms = Date.UTC(2026, 11, 11, 3, 30);
	setTimeZone('America/Chicago');
	try {
		assert.equal(timeZone(), 'America/Chicago');
		assert.equal(dayKey(ms), '2026-12-10');
		assert.equal(dayDiff(ms, Date.UTC(2026, 11, 10, 15, 0)), 0);
		assert.deepEqual(wallClock(ms), { weekday: 3, day: 10, month: 11, minute: 21 * 60 + 30 });
		assert.match(time(ms), /9:30|21:30/);
		setTimeZone('UTC');
		assert.equal(dayKey(ms), '2026-12-11');
		assert.equal(dayDiff(ms, Date.UTC(2026, 11, 10, 15, 0)), 1);
	} finally {
		setTimeZone(undefined);
	}
});

test('an unknown zone falls back to the browser', () => {
	setTimeZone('Mars/Olympus_Mons');
	assert.equal(timeZone(), undefined);
	setTimeZone('');
	assert.equal(timeZone(), undefined);
});
