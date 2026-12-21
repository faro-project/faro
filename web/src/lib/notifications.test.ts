// The Notifications page's logic. Run with `npm test`.

import assert from 'node:assert/strict';
import { test } from 'node:test';
import {
	draftFrom,
	exceptionLine,
	personAnchor,
	phoneName,
	pushSituation,
	settingsPatch,
	showsTamperNote,
	toMin,
	toTime
} from './notifications.ts';
import type { NotificationChoices, NotificationSettings } from './types.ts';

const builtin = (): NotificationChoices => ({
	urgent: { email: 'immediate', push: true },
	normal: { email: 'digest', push: false },
	none: { email: 'off', push: false }
});

function settings(over: Partial<NotificationSettings> = {}): NotificationSettings {
	return {
		default: builtin(),
		quiet_hours: null,
		exceptions: [],
		people: [
			{ id: 'usr_me', display_name: 'Pat', you: true },
			{ id: 'usr_sam', display_name: 'Sam', you: false }
		],
		tamper_minimum: 'digest',
		push: { available: true, phones: [] },
		...over
	};
}

const zone = { tz_offset_min: -360, time_zone: 'America/Chicago' };

test('saving nothing changed sends only the quiet hours', () => {
	const s = settings();
	const patch = settingsPatch(s, draftFrom(s, null), zone);
	assert.deepEqual(patch, { quiet_hours: null });
});

test('a changed default sends the urgencies that changed', () => {
	const s = settings();
	const d = draftFrom(s, null);
	d.default.normal.push = true;
	const patch = settingsPatch(s, d, zone);
	assert.deepEqual(patch.default, { normal: { email: 'digest', push: true } });
	// The draft is a copy: what was loaded is untouched.
	assert.equal(s.default.normal.push, false);
});

test('quiet hours are sent with the zone they are meant in', () => {
	const s = settings();
	const d = draftFrom(s, { start_min: 22 * 60, end_min: 7 * 60 + 30 });
	assert.deepEqual(d.quiet, { on: true, start: '22:00', end: '07:30' });
	assert.deepEqual(settingsPatch(s, d, zone).quiet_hours, {
		start_min: 1320,
		end_min: 450,
		tz_offset_min: -360,
		time_zone: 'America/Chicago'
	});
	const noName = settingsPatch(s, d, { tz_offset_min: 60 }).quiet_hours;
	assert.deepEqual(noName, { start_min: 1320, end_min: 450, tz_offset_min: 60 });
});

test('exceptions are made, changed and removed, and the rest left alone', () => {
	const sam = builtin();
	sam.urgent = { email: 'digest', push: true };
	const s = settings({ exceptions: [{ member_id: 'usr_sam', ...sam }] });
	const d = draftFrom(s, null);
	assert.deepEqual(Object.keys(d.exceptions), ['usr_sam']);
	// Unchanged: not sent.
	assert.equal(settingsPatch(s, d, zone).exceptions, undefined);
	// Made for yourself, removed for Sam.
	d.exceptions['usr_me'] = builtin();
	d.exceptions['usr_me'].none.email = 'digest';
	delete d.exceptions['usr_sam'];
	const patch = settingsPatch(s, d, zone);
	assert.deepEqual(patch.exceptions, {
		usr_me: {
			urgent: { email: 'immediate', push: true },
			normal: { email: 'digest', push: false },
			none: { email: 'digest', push: false }
		},
		usr_sam: null
	});
});

test('an exception for someone no longer listed is never sent', () => {
	const s = settings({ exceptions: [{ member_id: 'usr_gone', ...builtin() }] });
	const d = draftFrom(s, null);
	assert.deepEqual(d.exceptions, {});
	assert.equal(settingsPatch(s, d, zone).exceptions, undefined);
});

test('the tamper note shows when an urgent or normal email is off', () => {
	const c = builtin();
	assert.equal(showsTamperNote(c), false, 'none is off by default');
	c.normal.email = 'off';
	assert.equal(showsTamperNote(c), true);
	c.normal.email = 'digest';
	c.urgent = { email: 'off', push: true };
	assert.equal(showsTamperNote(c), true, 'push on does not replace the email');
});

test('a member page says whether they follow the default', () => {
	const s = settings();
	assert.equal(exceptionLine(s, 'usr_sam', 'Sam'), 'Alerts about Sam follow your default.');
	const e = settings({ exceptions: [{ member_id: 'usr_sam', ...builtin() }] });
	assert.match(exceptionLine(e, 'usr_sam', 'Sam'), /exception for Sam/);
});

test('anchors are plain ids', () => {
	assert.equal(personAnchor('usr_abc123'), 'person-usr_abc123');
	assert.equal(personAnchor('usr_"><x'), 'person-usr_x');
});

test('where push stands, and how a phone is named', () => {
	assert.equal(pushSituation(settings({ push: { available: false, phones: [] } })), 'no_relay');
	assert.equal(pushSituation(settings()), 'no_phones');
	const phone = { label: null, platform: 'fcm' as const, since_ms: 1, this_session: false };
	assert.equal(pushSituation(settings({ push: { available: true, phones: [phone] } })), 'phones');
	assert.equal(phoneName(phone), 'Faro Ally on an Android phone');
	assert.equal(phoneName({ ...phone, platform: 'apns' }), 'Faro Ally on an iPhone or iPad');
	assert.equal(
		phoneName({ ...phone, label: "Faro Ally on Pat's phone" }),
		"Faro Ally on Pat's phone"
	);
});

test('times and minutes', () => {
	assert.equal(toTime(0), '00:00');
	assert.equal(toTime(1439), '23:59');
	assert.equal(toMin('07:30'), 450);
	assert.equal(toMin(''), 0);
});
