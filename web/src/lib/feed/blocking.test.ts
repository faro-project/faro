// Wording for the bodies and signals of website blocking on computers and
// Android (docs/BLOCKING.md §9, §11). Run with `npm test`.

import assert from 'node:assert/strict';
import { test } from 'node:test';
import { bodyTitle, describeBody, describeTamper, isIosBody, reportSummary } from './describe.ts';
import type { DailyReport, EventBody, FilterOffCause } from '../types.ts';

const MAC = 'Mac-X';

const tamper = (signal: Extract<EventBody, { type: 'tamper' }>['signal']): EventBody => ({
	type: 'tamper',
	signal
});

test("the computer's filter-off causes have their own words", () => {
	const causes: [FilterOffCause, string][] = [
		['dns_changed', "The computer's DNS settings no longer point at Faro."],
		[
			'encrypted_dns',
			'Encrypted DNS was turned on for the whole device, so lookups go around the filter.'
		],
		['resolver_down', 'Another program took the network port the filter needs.']
	];
	for (const [cause, text] of causes) {
		const b = tamper({ signal: 'filter_off', cause });
		assert.equal(bodyTitle(b, MAC), "Faro's web filter is off on Mac-X");
		assert.equal(describeBody(b)[0], `Faro's web filter is off. ${text}`);
		// An iPhone never sends these, so they don't make a device one.
		assert.equal(isIosBody(b), false, cause);
	}
	// A cause this page doesn't know yet still reads as the filter being off.
	const unknown = tamper({ signal: 'filter_off', cause: 'something_new' as FilterOffCause });
	assert.equal(describeBody(unknown)[0], "Faro's web filter is off. The device doesn't say why.");
	assert.equal(isIosBody(tamper({ signal: 'filter_off', cause: 'profile_removed' })), true);
});

test('a bypass says a blocked site got around the filter', () => {
	const b = tamper({ signal: 'filter_bypassed' });
	assert.equal(
		bodyTitle(b, MAC),
		"A blocked site was opened on Mac-X without going through Faro's web filter"
	);
	assert.match(describeBody(b)[0], /secure DNS/);
	assert.equal(isIosBody(b), false);
});

test('a hosts-file entry is described for the report', () => {
	assert.match(describeTamper({ signal: 'hosts_override' }), /hosts file/);
});

test('the block screen summary is counts only', () => {
	const b: EventBody = {
		type: 'block_screen_summary',
		bucket_start: 0,
		bucket_secs: 600,
		shown: 1,
		went_back: 2
	};
	assert.equal(bodyTitle(b, MAC), 'Blocked sites were opened on Mac-X');
	assert.deepEqual(describeBody(b), [
		"Faro's block screen was shown 1 time, and Go back was used 2 times. Which sites is never recorded."
	]);
	assert.equal(isIosBody(b), false);
});

test("a computer's report summary counts the blocked sites opened, when there were any", () => {
	const base: DailyReport = {
		v: 1,
		device_id: 'dev_x',
		device_name: MAC,
		period_start_ms: 0,
		period_end_ms: 86_400_000,
		first_seq: null,
		last_seq: null,
		timeline: [],
		counts: { clean: 4, low: 0, medium: 0, high: 0 },
		flagged: [],
		health: { tamper: [], context: [], agent_restarts: 0, capture_failures: 0, unmonitored_secs: 0 }
	};
	assert.equal(reportSummary(base), '4 screen checks · nothing flagged');
	assert.equal(
		reportSummary({
			...base,
			block_screens: [
				{ day_start_ms: 0, shown: 1, went_back: 1 },
				{ day_start_ms: 86_400_000, shown: 2, went_back: 0 }
			]
		}),
		'4 screen checks · nothing flagged · 3 blocked sites opened'
	);
	assert.equal(
		reportSummary({ ...base, block_screens: [{ day_start_ms: 0, shown: 1, went_back: 0 }] }),
		'4 screen checks · nothing flagged · 1 blocked site opened'
	);
});
