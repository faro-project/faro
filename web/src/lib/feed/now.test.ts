// How an "off" alert stands now (`now.ts`). Run with `npm test`.

import assert from 'node:assert/strict';
import { test } from 'node:test';
import {
	currentState,
	factsOf,
	nowText,
	offAlertOf,
	type Aspect,
	type Fact,
	type OpenedItem
} from './now.ts';
import type { DailyReport, EventBody, FeedEntry } from '../types.ts';

const H = 3_600_000;
const T0 = Date.UTC(2026, 11, 14, 9, 0);
const SCREEN: Aspect = { key: 'permission:screen_recording' };
const FILTER: Aspect = { key: 'filter' };

const off = (at: number, seq: number, aspect = SCREEN): Fact => ({
	type: 'state',
	at,
	seq,
	aspect,
	on: false
});
const on = (at: number, seq: number, aspect = SCREEN): Fact => ({
	type: 'state',
	at,
	seq,
	aspect,
	on: true
});

const alert = { at: T0, seq: 10, aspect: SCREEN };

test('still off: nothing said it is back, and the device checks in', () => {
	assert.deepEqual(currentState(alert, []), { state: 'not_reported' });
	// Other things coming back don't count, nor does the same thing before the alert.
	assert.deepEqual(currentState(alert, [on(T0 + H, 11, FILTER), on(T0 - H, 9), off(T0, 10)]), {
		state: 'not_reported'
	});
	// A check-in gap that ended doesn't change that.
	assert.deepEqual(
		currentState(alert, [
			{ type: 'silent', at: T0 + H },
			{ type: 'online', at: T0 + 2 * H }
		]),
		{ state: 'not_reported' }
	);
});

test('back on since the first word after the alert', () => {
	assert.deepEqual(currentState(alert, [off(T0, 10), on(T0 + H, 11), on(T0 + 2 * H, 12)]), {
		state: 'on',
		since: T0 + H
	});
});

test('back on, then off again later', () => {
	assert.deepEqual(currentState(alert, [on(T0 + H, 11), off(T0 + 2 * H, 12)]), {
		state: 'off_again',
		onAt: T0 + H,
		offAt: T0 + 2 * H
	});
	// And on again after that: on since the last time.
	assert.deepEqual(currentState(alert, [on(T0 + H, 11), off(T0 + 2 * H, 12), on(T0 + 3 * H, 13)]), {
		state: 'on',
		since: T0 + 3 * H
	});
});

test('unknown when the device went quiet: silence is never "back on"', () => {
	assert.deepEqual(currentState(alert, [{ type: 'silent', at: T0 + H }]), {
		state: 'silent',
		since: T0 + H
	});
	// Back on, then quiet: said both ways.
	assert.deepEqual(currentState(alert, [on(T0 + H, 11), { type: 'silent', at: T0 + 2 * H }]), {
		state: 'on',
		since: T0 + H,
		silentSince: T0 + 2 * H
	});
	// Quiet, then back online and back on: on.
	assert.deepEqual(
		currentState(alert, [
			{ type: 'silent', at: T0 + H },
			{ type: 'online', at: T0 + 2 * H },
			on(T0 + 2 * H + 1, 11)
		]),
		{ state: 'on', since: T0 + 2 * H + 1 }
	);
	// Removed or uninstalled.
	assert.deepEqual(currentState(alert, [{ type: 'gone', at: T0 + H }]), {
		state: 'gone',
		at: T0 + H
	});
});

test('facts in any order give the same answer', () => {
	const facts = [on(T0 + H, 11), off(T0 + 2 * H, 12), on(T0 + 3 * H, 13), off(T0, 10)];
	const want = currentState(alert, facts);
	assert.deepEqual(want, { state: 'on', since: T0 + 3 * H });
	for (const order of [
		[3, 2, 1, 0],
		[2, 0, 3, 1],
		[1, 3, 0, 2]
	])
		assert.deepEqual(
			currentState(
				alert,
				order.map((i) => facts[i])
			),
			want
		);
	// Within one device, the chain's order decides, even if the clock went back.
	assert.deepEqual(currentState(alert, [on(T0 - 5_000, 11)]), { state: 'on', since: T0 - 5_000 });
	assert.deepEqual(currentState(alert, [on(T0 + H, 9)]), { state: 'not_reported' });
});

test('per account: another account coming back says nothing', () => {
	const alex = { at: T0, seq: 10, aspect: { key: 'permission:screen_recording', account: 'alex' } };
	const sam = {
		type: 'state' as const,
		at: T0 + H,
		seq: 11,
		on: true,
		aspect: { ...SCREEN, account: 'sam' }
	};
	assert.deepEqual(currentState(alex, [sam]), { state: 'not_reported' });
	const back = { ...sam, aspect: { ...SCREEN, account: 'alex' } };
	assert.deepEqual(currentState(alex, [back]), { state: 'on', since: T0 + H });
});

test('a missed check-in is back once the instance says so', () => {
	const silent = { at: T0, aspect: { key: 'checkin' } };
	assert.deepEqual(currentState(silent, [{ type: 'silent', at: T0 }]), { state: 'not_reported' });
	assert.deepEqual(currentState(silent, [{ type: 'online', at: T0 + H }]), {
		state: 'on',
		since: T0 + H
	});
});

// ---- From the feed --------------------------------------------------------

const event = (seq: number, ts: number, kind: 'tamper' | 'resumed' = 'tamper'): FeedEntry => ({
	type: 'event',
	member_id: 'usr_m',
	device_id: 'dev_1',
	seq,
	ts_ms: ts,
	kind,
	urgency: kind === 'tamper' ? 'urgent' : 'normal',
	blob_id: `b${seq}`,
	received_at_ms: ts
});

const screenOff: EventBody = {
	type: 'tamper',
	signal: { signal: 'permission_revoked', permission: 'screen_recording' }
};
const screenOn: EventBody = {
	type: 'restored',
	signal: 'permission_revoked',
	permission: 'screen_recording'
};
const filterOff: EventBody = {
	type: 'tamper',
	signal: { signal: 'filter_off', cause: 'vpn_disconnected' }
};
const filterOn: EventBody = { type: 'restored', signal: 'filter_off' };

test('facts come only from items that passed their checks', () => {
	const offE = event(10, T0);
	const onE = event(11, T0 + H, 'resumed');
	const bodies = new Map<FeedEntry, OpenedItem>([
		[offE, { kind: 'event', body: screenOff }],
		[onE, { kind: 'event', body: screenOn }]
	]);
	const a = offAlertOf(offE, screenOff);
	assert.deepEqual(a, { at: T0, seq: 10, aspect: SCREEN });
	const facts = factsOf('dev_1', [onE, offE], (e) => bodies.get(e));
	assert.deepEqual(currentState(a!, facts), { state: 'on', since: T0 + H });
	// The "back on" failed its checks (the page gives no content for it).
	const unchecked = factsOf('dev_1', [onE, offE], (e) => (e === onE ? undefined : bodies.get(e)));
	assert.deepEqual(currentState(a!, unchecked), { state: 'not_reported' });
	// Another device's "back on" doesn't count.
	assert.deepEqual(
		factsOf('dev_2', [onE], (e) => bodies.get(e)),
		[]
	);
});

test('the web filter, on a computer or a phone', () => {
	const offE = event(20, T0);
	const onE = event(21, T0 + H, 'resumed');
	const againE = event(22, T0 + 2 * H);
	const bodies = new Map<FeedEntry, OpenedItem>([
		[offE, { kind: 'event', body: filterOff }],
		[onE, { kind: 'event', body: filterOn }],
		[againE, { kind: 'event', body: filterOff }]
	]);
	const opened = (e: FeedEntry) => bodies.get(e);
	const a = offAlertOf(offE, filterOff)!;
	assert.deepEqual(a.aspect, FILTER);
	const facts = factsOf('dev_1', [againE, onE, offE], opened);
	assert.deepEqual(currentState(a, facts), {
		state: 'off_again',
		onAt: T0 + H,
		offAt: T0 + 2 * H
	});
	// The later alert has its own answer: still off.
	assert.deepEqual(currentState(offAlertOf(againE, filterOff)!, facts), { state: 'not_reported' });
});

test("an iPhone's daily report says when its filter came back", () => {
	const offE = event(30, T0);
	const report: FeedEntry = {
		type: 'report',
		member_id: 'usr_m',
		device_id: 'dev_1',
		report_id: 'r1',
		period_start_ms: T0 - 9 * H,
		period_end_ms: T0 + 15 * H,
		blob_id: 'r1',
		received_at_ms: T0 + 15 * H
	};
	const ios = {
		protection: [
			{ start_ms: T0 - 9 * H, end_ms: T0, screen_time: true, filter: true },
			{ start_ms: T0, end_ms: T0 + 2 * H, screen_time: true, filter: false },
			{ start_ms: T0 + 2 * H, end_ms: T0 + 15 * H, screen_time: true, filter: true }
		],
		blocked: [],
		shields: [],
		loosenings: []
	};
	const opened = (e: FeedEntry): OpenedItem | undefined =>
		e === offE
			? { kind: 'event', body: filterOff }
			: { kind: 'report', report: { ios } as unknown as DailyReport };
	const facts = factsOf('dev_1', [report, offE], opened);
	assert.deepEqual(currentState(offAlertOf(offE, filterOff)!, facts), {
		state: 'on',
		since: T0 + 2 * H
	});
});

test('a missed check-in alert and its back-online alert', () => {
	const missed: FeedEntry = {
		type: 'alert',
		member_id: 'usr_m',
		device_id: 'dev_1',
		alert_id: 'a1',
		kind: 'missed_checkin',
		urgency: 'urgent',
		ts_ms: T0,
		detail: 'last_state=active;since_ms=1',
		received_at_ms: T0
	};
	const back: FeedEntry = {
		...missed,
		alert_id: 'a2',
		urgency: 'normal',
		ts_ms: T0 + H,
		detail: 'back_online;silent_ms=3600000',
		received_at_ms: T0 + H
	};
	const a = offAlertOf(missed, undefined)!;
	assert.deepEqual(a.aspect, { key: 'checkin' });
	assert.equal(offAlertOf(back, undefined), undefined, 'back online is no alert of its own');
	const facts = factsOf('dev_1', [back, missed], () => undefined);
	assert.deepEqual(currentState(a, facts), { state: 'on', since: T0 + H });
});

test('other alerts get no "now"', () => {
	assert.equal(
		offAlertOf(event(1, T0), {
			type: 'tamper',
			signal: { signal: 'window_hidden_from_capture', app: 'Viewer' }
		}),
		undefined
	);
	assert.equal(offAlertOf(event(1, T0), undefined), undefined, 'not decrypted yet');
});

test('the words', () => {
	const now = T0 + 3 * H;
	const back = nowText({ state: 'on', since: T0 + H }, SCREEN, 'Laptop-X', now);
	assert.equal(back.tone, 'good');
	assert.match(back.text, /^Screen Recording has been back on since today at \d\d?:\d\d/);
	const quiet = nowText(
		{ state: 'on', since: T0 + H, silentSince: T0 + 2 * H },
		FILTER,
		'Phone-X',
		now
	);
	assert.equal(quiet.tone, 'warn');
	assert.match(
		quiet.text,
		/^Faro's web filter was back on today at .*, but Phone-X stopped checking in today at .*, so how it is now isn't known\.$/
	);
	assert.equal(
		nowText({ state: 'not_reported' }, FILTER, 'Phone-X', now).text,
		"Phone-X hasn't said Faro's web filter is back on."
	);
	assert.match(
		nowText({ state: 'silent', since: T0 + H }, SCREEN, 'Laptop-X', now).text,
		/^Not known: Laptop-X stopped checking in/
	);
	assert.match(
		nowText({ state: 'off_again', onAt: T0 + H, offAt: T0 + 2 * H }, SCREEN, 'Laptop-X', now).text,
		/then off again .* See the later alert\.$/
	);
	assert.match(
		nowText({ state: 'on', since: T0 + H }, { key: 'capture' }, 'Laptop-X', now).text,
		/^Faro has seen the screen since today at/
	);
});
