// Quiet hours keep their wall-clock times across daylight saving (#250).
// Run with `npm test`.

import assert from 'node:assert/strict';
import { test } from 'node:test';
import { showQuietHours, zoneOffsetAt } from './quiet-hours.ts';

// Central Europe: +60 in winter, +120 in summer.
const CET = [60, 120];

test('quiet hours saved in summer time show the same hours in winter', () => {
	// 22:00 to 07:00, saved in July.
	const q = { start_min: 22 * 60, end_min: 7 * 60, tz_offset_min: 120 };
	const shown = showQuietHours(q, 60, CET);
	assert.deepEqual(shown, { start_min: 22 * 60, end_min: 7 * 60, offsetStale: true });
});

test('quiet hours saved with the current offset show as saved', () => {
	const q = { start_min: 23 * 60, end_min: 6 * 60, tz_offset_min: 60 };
	assert.deepEqual(showQuietHours(q, 60, CET), {
		start_min: 23 * 60,
		end_min: 6 * 60,
		offsetStale: false
	});
});

test('quiet hours saved in another zone are moved into this one', () => {
	// Saved in New York (-300) at 22:00 to 07:00; shown in Berlin in winter.
	const q = { start_min: 22 * 60, end_min: 7 * 60, tz_offset_min: -300 };
	assert.deepEqual(showQuietHours(q, 60, CET), {
		start_min: 4 * 60,
		end_min: 13 * 60,
		offsetStale: false
	});
});

test('quiet hours saved in the browser zone show as saved whatever the offset', () => {
	const q = { start_min: 22 * 60, end_min: 7 * 60, tz_offset_min: 120, time_zone: 'Europe/Berlin' };
	const zones = { here: 'Europe/Berlin', offsetOf: () => 60 };
	assert.deepEqual(showQuietHours(q, 60, CET, zones), {
		start_min: 22 * 60,
		end_min: 7 * 60,
		offsetStale: false
	});
});

test('quiet hours saved in another named zone are moved by the zones difference', () => {
	const q = {
		start_min: 22 * 60,
		end_min: 7 * 60,
		tz_offset_min: -300,
		time_zone: 'America/New_York'
	};
	const zones = { here: 'Europe/Berlin', offsetOf: () => -300 };
	assert.deepEqual(showQuietHours(q, 60, CET, zones), {
		start_min: 4 * 60,
		end_min: 13 * 60,
		offsetStale: false
	});
});

test('a zone the browser does not know falls back to the saved offset', () => {
	const q = { start_min: 22 * 60, end_min: 7 * 60, tz_offset_min: 120, time_zone: 'Nowhere/Land' };
	const zones = { here: 'Europe/Berlin', offsetOf: () => undefined };
	assert.equal(showQuietHours(q, 60, CET, zones).offsetStale, true);
});

test('zone offsets come from the time-zone database', () => {
	const july = Date.UTC(2026, 6, 1);
	const january = Date.UTC(2026, 0, 1);
	assert.equal(zoneOffsetAt('America/Chicago', july), -300);
	assert.equal(zoneOffsetAt('America/Chicago', january), -360);
	assert.equal(zoneOffsetAt('Asia/Kolkata', july), 330);
	assert.equal(zoneOffsetAt('UTC', july), 0);
	assert.equal(zoneOffsetAt('Nowhere/Land', july), undefined);
});
