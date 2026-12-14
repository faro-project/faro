// Wording for the `block.*` setting keys and the lag warning
// (docs/BLOCKING.md §7, §12). Run with `npm test`.

import assert from 'node:assert/strict';
import { test } from 'node:test';
import {
	anyBehind,
	describeBlockSetting,
	lagText,
	lagWarnings,
	takeUpText,
	unblockTitle
} from './block-settings.ts';
import { bodyTitle, describeBody } from './describe.ts';
import type { EventBody } from '../types.ts';

const MAC = 'Mac-X';
const now = new Date(2026, 10, 26, 21, 4).getTime();
const tomorrow = new Date(2026, 10, 27, 21, 4).getTime();
const HOUR = 3600_000;
const TIME = '(21:04|9:04\\sPM)';

const asked = (changes: { key: string; old?: string; new?: string }[]): EventBody => ({
	type: 'settings_change',
	changes,
	requested_at: now,
	takes_effect_at: tomorrow,
	delay_secs: 86400
});

test('the asked-for unblock is titled with the site and the device', () => {
	const b = asked([{ key: 'block.site', old: 'example.com' }]);
	assert.equal(bodyTitle(b, MAC), 'The member asked to unblock example.com on Mac-X');
	assert.equal(unblockTitle(b, MAC), 'The member asked to unblock example.com on Mac-X');
	const [first, second] = describeBody(b, MAC, now);
	assert.match(
		first,
		new RegExp(`^example\\.com will be unblocked on Mac-X tomorrow at ${TIME}\\.$`)
	);
	assert.match(second, /after the member's 24 hours delay/);
	assert.match(second, /can still cancel/);
});

test('several sites are counted, and other loosenings keep the general title', () => {
	const two = asked([
		{ key: 'block.site', old: 'a.com' },
		{ key: 'block.site', old: 'b.com' }
	]);
	assert.equal(bodyTitle(two, MAC), 'The member asked to unblock 2 sites on Mac-X');
	const category = asked([{ key: 'block.category.adult', old: 'blocked', new: 'allowed' }]);
	assert.equal(bodyTitle(category, MAC), 'Protection on Mac-X is being loosened');
	assert.match(describeBody(category, MAC, now)[0], /^Adult sites will be unblocked on Mac-X /);
});

test('a cancelled request and a tightening are not "asked to unblock"', () => {
	const b = asked([{ key: 'block.site', old: 'example.com' }]);
	assert.equal(
		bodyTitle({ ...b, cancelled_at: now + HOUR } as EventBody, MAC),
		'A change to Mac-X was cancelled'
	);
	const cancelled = describeBody(
		{ ...b, cancelled_at: now + HOUR } as EventBody,
		MAC,
		now + 2 * HOUR
	);
	assert.match(cancelled[0], /cancelled this before it took effect/);
	assert.equal(cancelled[1], 'example.com stays blocked on Mac-X.');
	const added: EventBody = {
		type: 'settings_change',
		changes: [{ key: 'block.site', new: 'example.com' }]
	};
	assert.equal(unblockTitle(added, MAC), undefined);
	assert.deepEqual(describeBody(added, MAC, now), ['example.com is now blocked on Mac-X.']);
});

test('after the time it reads in the past tense', () => {
	const b = asked([{ key: 'block.site', old: 'example.com' }]);
	const words = describeBody(b, MAC, tomorrow + HOUR);
	assert.match(words[0], /^example\.com was unblocked on Mac-X today at /);
	assert.ok(!words.join(' ').includes('can still cancel'));
});

test('categories, allowed sites and the delay have their words', () => {
	const d = (
		c: { key: string; old?: string; new?: string },
		t?: Parameters<typeof describeBlockSetting>[2]
	) => describeBlockSetting(c, MAC, t);
	assert.equal(
		d({ key: 'block.category.adult', old: 'allowed', new: 'blocked' }),
		'Adult sites are now blocked on Mac-X.'
	);
	assert.equal(
		d({ key: 'block.category.gambling', old: 'blocked', new: 'allowed' }, { when: 'cancelled' }),
		'Gambling sites stay blocked on Mac-X.'
	);
	assert.equal(
		d({ key: 'block.category.proxy_vpn', old: 'allowed', new: 'blocked' }),
		'Proxy and VPN sites are now blocked on Mac-X.'
	);
	assert.equal(
		d({ key: 'block.category.dating_apps', old: 'allowed', new: 'blocked' }),
		'dating apps sites are now blocked on Mac-X.'
	);
	assert.equal(
		d({ key: 'block.allowed', new: 'work.example' }),
		'work.example is now allowed on Mac-X, even if a blocked category lists it.'
	);
	assert.equal(
		d({ key: 'block.allowed', new: 'work.example' }, { when: 'future', at: 'tomorrow at 21:04' }),
		'work.example will be allowed on Mac-X tomorrow at 21:04, even if a blocked category lists it.'
	);
	assert.equal(
		d({ key: 'block.allowed', old: 'work.example' }),
		'work.example is no longer allowed on Mac-X.'
	);
	assert.equal(
		d({ key: 'block.delay_hours', old: '24', new: '1' }),
		'The wait before unblocking on Mac-X changed from 24 hours to 1 hour.'
	);
	assert.equal(
		d({ key: 'block.delay_hours', old: '24', new: '0' }),
		'The wait before unblocking on Mac-X changed from 24 hours to no wait.'
	);
	assert.equal(
		d({ key: 'block.delay_hours', old: '24', new: '0.5' }),
		'The wait before unblocking on Mac-X changed from 24 hours to 0.5 hours.'
	);
});

test('a key outside the vocabulary falls back to the plain words', () => {
	assert.equal(describeBlockSetting({ key: 'block.mystery', new: 'x' }, MAC), undefined);
	assert.equal(describeBlockSetting({ key: 'block.category.', new: 'blocked' }, MAC), undefined);
	assert.equal(describeBlockSetting({ key: 'block.site' }, MAC), undefined);
	const b: EventBody = {
		type: 'settings_change',
		changes: [{ key: 'block.mystery', old: 'a', new: 'b' }]
	};
	assert.deepEqual(describeBody(b, MAC, now), ['block.mystery: a → b']);
});

test('the block screen counts read without a site', () => {
	const b: EventBody = {
		type: 'block_screen_summary',
		bucket_start: now,
		bucket_secs: 600,
		shown: 3,
		went_back: 2
	};
	assert.equal(bodyTitle(b, MAC), 'Blocked sites were opened on Mac-X');
	assert.equal(
		describeBody(b, MAC)[0],
		"Faro's block screen was shown 3 times, and Go back was used 2 times. Which sites is never recorded."
	);
});

test('the lag warning names the device and both versions', () => {
	assert.equal(lagText('New-Mac', 4, 5), 'New-Mac has block list 4; the latest is 5.');
	assert.equal(lagText('New-Mac', 5, 5), null);
	assert.equal(lagText('New-Mac', 6, 5), null);
	assert.equal(
		lagText('New-Mac', undefined, 5),
		'New-Mac has not reported a block list yet; the latest is 5.'
	);
	assert.deepEqual(lagWarnings(undefined), []);
	assert.deepEqual(
		lagWarnings({
			latest_version: 5,
			devices: [
				{ device_id: 'dev_a', name: 'New-Mac', applied_version: 4 },
				{ device_id: 'dev_b', name: 'Old-PC', applied_version: 5 },
				{ device_id: 'dev_c', name: 'Phone' }
			]
		}),
		[
			'New-Mac has block list 4; the latest is 5.',
			'Phone has not reported a block list yet; the latest is 5.'
		]
	);
});

test('a computer behind the latest list makes the page check for new keys', () => {
	const mac = { status: 'active', platform: 'macos', block_list_version: 1 };
	assert.equal(anyBehind([]), false);
	assert.equal(anyBehind([{ ...mac, block_list_applied: 1 }]), false);
	// The case a key appeared after the list was saved: nothing reported yet.
	assert.equal(anyBehind([mac]), true);
	assert.equal(anyBehind([{ ...mac, block_list_applied: 0 }]), true);
	// No list, a waiting device, or an iPhone (its own list until #323).
	assert.equal(anyBehind([{ status: 'active', platform: 'macos' }]), false);
	assert.equal(anyBehind([{ ...mac, status: 'pending_endorsement' }]), false);
	assert.equal(anyBehind([{ ...mac, platform: 'ios' }]), false);
});

test('how soon each kind of device takes up a list', () => {
	assert.match(takeUpText('macos'), /^A computer .* within seconds/);
	assert.match(takeUpText('windows'), /^A computer /);
	assert.match(takeUpText('android'), /screen is on/);
	assert.match(takeUpText('ios'), /^An iPhone .* 5 minutes/);
});
