// The Blocking page's logic (docs/BLOCKING.md §5, §6, §13). Run with `npm test`.

import assert from 'node:assert/strict';
import { test } from 'node:test';
import { b64 } from './crypto/bytes.ts';
import { encPublicKey, newEncryptionSecret, newSigningSeed, signPublicKey } from './crypto/keys.ts';
import {
	BLOCK_SETTING,
	deviceEndorsementSigningBytes,
	deviceInboxKeySigningBytes,
	NO_PREV_BLOCK_LIST,
	openBlockList,
	signWith,
	type DeviceEndorsement,
	type DeviceInboxKey
} from './crypto/proto.ts';
import {
	alreadyKept,
	buildSealed,
	checkHostInput,
	choiceOf,
	choiceProblem,
	keepBlocked,
	loosenings,
	missingFrom,
	sealTargets,
	waitingChanges,
	type SettingEvent,
	type Waiting
} from './blocking.ts';
import type { DeviceSummary, EventBody } from './types.ts';

const INST = 'inst_0123456789abcdef';
const MEMBER = 'usr_member01';

// ---- What the member types ------------------------------------------------------

test('a pasted link becomes its host, as IDNA A-labels', () => {
	const ok = (input: string, host: string) =>
		assert.deepEqual(checkHostInput(input), { ok: true, host }, input);
	ok('example.com', 'example.com');
	ok('  Example.COM  ', 'example.com');
	ok('https://www.Example.com/a/b?c=d#e', 'www.example.com');
	ok('*.example.com', 'example.com');
	ok('example.com.', 'example.com');
	ok('http://example.com:8080/x', 'example.com');
	ok('bücher.example', 'xn--bcher-kva.example');
});

test('IP addresses are refused in every spelling', () => {
	for (const input of [
		'1.2.3.4',
		'http://192.168.0.1/admin',
		'0x7f.0.0.1',
		'2130706433',
		'[::1]',
		'http://[2001:db8::1]:8080/',
		'10.0.0.1:80'
	]) {
		const r = checkHostInput(input);
		assert.equal(r.ok, false, input);
		assert.match(r.ok ? '' : r.message, /IP address/, input);
	}
});

test('a bare ending, and anything that is not a name, are refused with a reason', () => {
	for (const input of ['com', 'https://org/', 'localhost', '.com']) {
		const r = checkHostInput(input);
		assert.equal(r.ok, false, input);
		assert.match(r.ok ? '' : r.message, /only an ending|not a website name/, input);
	}
	for (const input of ['', '   ', 'not a site', 'mailto:a@b.com', 'a b.com', 'exa$mple.com']) {
		assert.equal(checkHostInput(input).ok, false, input);
	}
	assert.match(
		(checkHostInput('') as { message: string }).message,
		/Type a website, such as example.com/
	);
	assert.match(
		(checkHostInput('com') as { message: string }).message,
		/full name like example.com/
	);
});

// ---- The choice -------------------------------------------------------------------

test('nothing is on by default, and the wait starts at 24 hours', () => {
	assert.deepEqual(choiceOf(null), {
		delay_secs: 86400,
		categories: [],
		sites: [],
		allowed: []
	});
});

test('a list saved with less than the minimum wait reads as the minimum', () => {
	const list = {
		instance_id: 'ins_1',
		member_id: 'usr_1',
		version: 1,
		prev_hash: '',
		issued_at_ms: 0,
		delay_secs: 0,
		categories: [],
		sites: ['a.com'],
		allowed: []
	};
	assert.equal(choiceOf(list).delay_secs, 86400);
	assert.equal(choiceOf({ ...list, delay_secs: 48 * 3600 }).delay_secs, 48 * 3600);
});

test('what a save would loosen', () => {
	const prev = {
		delay_secs: 86400,
		categories: ['adult', 'gambling'],
		sites: ['a.com', 'b.com'],
		allowed: ['ok.com']
	};
	assert.deepEqual(loosenings(prev, prev), []);
	// Tightenings: a site added, a category on, an allowed site removed, a longer wait.
	assert.deepEqual(
		loosenings(prev, {
			delay_secs: 3 * 86400,
			categories: ['adult', 'gambling', 'proxy_vpn'],
			sites: ['a.com', 'b.com', 'c.com'],
			allowed: []
		}),
		[]
	);
	assert.deepEqual(
		loosenings(prev, {
			delay_secs: 3600,
			categories: ['adult'],
			sites: ['a.com'],
			allowed: ['ok.com', 'new.com']
		}),
		['Unblock b.com', 'Stop blocking gambling sites', 'Allow new.com', 'Shorten the wait']
	);
});

test('a choice outside the limits is refused', () => {
	const c = choiceOf(null);
	assert.equal(choiceProblem(c), null);
	assert.match(choiceProblem({ ...c, delay_secs: 73 * 3600 }) ?? '', /24 to 72/);
	assert.match(choiceProblem({ ...c, delay_secs: -1 }) ?? '', /24 to 72/);
	assert.match(choiceProblem({ ...c, delay_secs: 90 }) ?? '', /whole number|24 to 72/);
	// The minimum wait is 24 hours: nothing shorter is signed.
	assert.match(choiceProblem({ ...c, delay_secs: 0 }) ?? '', /24 to 72/);
	assert.match(choiceProblem({ ...c, delay_secs: 23 * 3600 }) ?? '', /24 to 72/);
	assert.equal(choiceProblem({ ...c, delay_secs: 24 * 3600 }), null);
	const many = Array.from({ length: 2001 }, (_, i) => `s${i}.com`);
	assert.match(choiceProblem({ ...c, sites: many }) ?? '', /at most 2000/);
});

// ---- Sealing ------------------------------------------------------------------------

function member() {
	const signSeed = newSigningSeed();
	const encSecret = newEncryptionSecret();
	return {
		userId: MEMBER,
		signSeed,
		signPk: signPublicKey(signSeed),
		encSecret,
		encPk: encPublicKey(encSecret)
	};
}

/** A device with its member-signed endorsement and its own signed inbox key. */
function device(m: ReturnType<typeof member>, id: string, name: string) {
	const deviceSeed = newSigningSeed();
	const inboxSecret = newEncryptionSecret();
	const endorsement = signWith(
		m.signSeed,
		{
			instance_id: INST,
			member_id: MEMBER,
			device_id: id,
			device_sign_pubkey: b64(signPublicKey(deviceSeed)),
			endorsed_at_ms: 1,
			min_manifest: { version: 1, hash: NO_PREV_BLOCK_LIST }
		} satisfies DeviceEndorsement,
		deviceEndorsementSigningBytes
	);
	const inbox_key = signWith(
		deviceSeed,
		{
			instance_id: INST,
			member_id: MEMBER,
			device_id: id,
			inbox_pubkey: b64(encPublicKey(inboxSecret)),
			created_at_ms: 2
		} satisfies DeviceInboxKey,
		deviceInboxKeySigningBytes
	);
	const summary: DeviceSummary = {
		device_id: id,
		name,
		platform: 'macos',
		status: 'active',
		sign_pubkey: endorsement.device_sign_pubkey,
		key_id: 'k',
		enrolled_at_ms: 1,
		last_seen_at_ms: 2,
		inbox_key
	};
	return { summary, endorsement, inboxSecret, deviceSeed };
}

test('a list is sealed to the member and to each device whose key checks out', () => {
	const m = member();
	const mac = device(m, 'dev_mac', 'Mac-X');
	const pc = device(m, 'dev_pc', 'PC-Y');
	const endorsements = { dev_mac: mac.endorsement, dev_pc: pc.endorsement };
	const t = sealTargets(m.signPk, [mac.summary, pc.summary], endorsements);
	assert.deepEqual(t.recipients.map((r) => r.user_id).sort(), ['dev_mac', 'dev_pc']);

	const choice = {
		delay_secs: 86400,
		categories: ['adult'],
		sites: ['b.com', 'a.com'],
		allowed: []
	};
	const { list, sealed } = buildSealed({
		keys: m,
		instanceId: INST,
		prev: null,
		choice,
		devices: t.recipients,
		now: 1000
	});
	assert.equal(list.version, 1);
	assert.equal(list.prev_hash, NO_PREV_BLOCK_LIST);
	assert.deepEqual(list.sites, ['a.com', 'b.com']);
	assert.equal(sealed.version, 1);

	// The member, and each device, open the same signed list.
	const asMember = openBlockList(sealed, INST, MEMBER, m.signPk, MEMBER, m.encSecret);
	assert.deepEqual(asMember, list);
	const asMac = openBlockList(sealed, INST, MEMBER, m.signPk, 'dev_mac', mac.inboxSecret);
	assert.deepEqual(asMac, list);
	assert.deepEqual(missingFrom(sealed, t), []);

	// The next version links to this one.
	const v2 = buildSealed({
		keys: m,
		instanceId: INST,
		prev: list,
		choice: choiceOf(list),
		devices: t.recipients,
		now: 2000
	});
	assert.equal(v2.list.version, 2);
	assert.notEqual(v2.list.prev_hash, NO_PREV_BLOCK_LIST);
	assert.deepEqual(choiceOf(v2.list), choiceOf(list));
});

test('a device with no verified key gets nothing, and the reason is said', () => {
	const m = member();
	const mac = device(m, 'dev_mac', 'Mac-X');
	const noKey = device(m, 'dev_nokey', 'New-Mac');
	delete noKey.summary.inbox_key;
	const noEndorsement = device(m, 'dev_noend', 'Quiet-Mac');
	// A key the instance made up: signed by a key that is not the device's.
	const fake = device(m, 'dev_fake', 'Fake-Mac');
	fake.summary.inbox_key = device(m, 'dev_fake', 'x').summary.inbox_key;
	// An endorsement signed by someone else.
	const stranger = member();
	const forged = device(stranger, 'dev_forged', 'Forged-Mac');
	const iphone = device(m, 'dev_phone', 'iPhone-Z');
	iphone.summary.platform = 'ios';
	const pending = device(m, 'dev_pending', 'Pending-Mac');
	pending.summary.status = 'pending_endorsement';

	const t = sealTargets(
		m.signPk,
		[
			mac.summary,
			noKey.summary,
			noEndorsement.summary,
			fake.summary,
			forged.summary,
			iphone.summary,
			pending.summary
		],
		{
			dev_mac: mac.endorsement,
			dev_nokey: noKey.endorsement,
			dev_fake: fake.endorsement,
			dev_forged: forged.endorsement,
			dev_phone: iphone.endorsement,
			dev_pending: pending.endorsement
		}
	);
	assert.deepEqual(
		t.recipients.map((r) => r.user_id),
		['dev_mac']
	);
	const why = (id: string) => {
		const r = t.reach[id];
		return r && !r.ok ? r.reason : '';
	};
	assert.match(why('dev_nokey'), /not made its list key/);
	assert.match(why('dev_noend'), /approval has not shown up/);
	assert.match(why('dev_fake'), /did not check out: it is not signed by the device/);
	assert.match(why('dev_forged'), /did not check out: the device endorsement does not verify/);
	// An iPhone blocks by itself and a pending device isn't approved: neither is listed.
	assert.equal(t.reach['dev_phone'], undefined);
	assert.equal(t.reach['dev_pending'], undefined);
});

test('an endorsement filed under another device is not used', () => {
	const m = member();
	const mac = device(m, 'dev_mac', 'Mac-X');
	const other = device(m, 'dev_other', 'Other');
	const t = sealTargets(m.signPk, [mac.summary], { dev_mac: other.endorsement });
	assert.deepEqual(t.recipients, []);
});

test('a device that appears later is found missing from the latest list', () => {
	const m = member();
	const mac = device(m, 'dev_mac', 'Mac-X');
	const first = sealTargets(m.signPk, [mac.summary], { dev_mac: mac.endorsement });
	const { sealed } = buildSealed({
		keys: m,
		instanceId: INST,
		prev: null,
		choice: choiceOf(null),
		devices: first.recipients
	});
	const pc = device(m, 'dev_pc', 'PC-Y');
	const both = sealTargets(m.signPk, [mac.summary, pc.summary], {
		dev_mac: mac.endorsement,
		dev_pc: pc.endorsement
	});
	assert.deepEqual(missingFrom(sealed, both), ['dev_pc']);
});

test('a list that does not validate is not signed', () => {
	const m = member();
	assert.throws(
		() =>
			buildSealed({
				keys: m,
				instanceId: INST,
				prev: null,
				choice: { ...choiceOf(null), sites: ['Not A Host'] },
				devices: []
			}),
		/can't be saved/
	);
});

// ---- Waiting unblocks ------------------------------------------------------------------

const HOUR = 3600_000;
const T0 = Date.UTC(2026, 10, 27, 12, 0);

function ev(
	seq: number,
	ts: number,
	b: Omit<Extract<EventBody, { type: 'settings_change' }>, 'type'>,
	device = 'dev_mac'
): SettingEvent {
	return {
		device_id: device,
		device_name: device === 'dev_mac' ? 'Mac-X' : 'PC-Y',
		seq,
		ts_ms: ts,
		body: { type: 'settings_change', ...b }
	};
}

const unblock = (site: string) => ({ key: BLOCK_SETTING.site, old: site });

const asked = (seq: number, site: string, device = 'dev_mac') =>
	ev(
		seq,
		T0,
		{
			changes: [unblock(site)],
			requested_at: T0,
			takes_effect_at: T0 + 24 * HOUR,
			delay_secs: 86400
		},
		device
	);

test('a request that has not taken effect is waiting, with the time', () => {
	const w = waitingChanges([asked(5, 'example.com')], T0 + HOUR);
	assert.equal(w.length, 1);
	assert.equal(w[0].device_name, 'Mac-X');
	assert.equal(w[0].old, 'example.com');
	assert.equal(w[0].takes_effect_at, T0 + 24 * HOUR);
	assert.equal(w[0].overdue, false);
});

test('taking effect, or a cancellation, ends the wait', () => {
	const applied = ev(6, T0 + 24 * HOUR + 1000, {
		changes: [unblock('example.com')],
		requested_at: T0,
		takes_effect_at: T0 + 24 * HOUR + 500,
		delay_secs: 86400
	});
	assert.deepEqual(waitingChanges([asked(5, 'example.com'), applied], T0 + 25 * HOUR), []);
	// The applied event alone (the request fell outside the window) opens nothing.
	assert.deepEqual(waitingChanges([applied], T0 + 25 * HOUR), []);

	const cancelled = ev(6, T0 + 2 * HOUR, {
		changes: [unblock('example.com')],
		requested_at: T0,
		takes_effect_at: T0 + 24 * HOUR,
		cancelled_at: T0 + 2 * HOUR
	});
	assert.deepEqual(waitingChanges([asked(5, 'example.com'), cancelled], T0 + 3 * HOUR), []);

	// Asked again after a cancellation: waiting once more.
	const again = ev(7, T0 + 3 * HOUR, {
		changes: [unblock('example.com')],
		requested_at: T0 + 3 * HOUR,
		takes_effect_at: T0 + 27 * HOUR
	});
	const w = waitingChanges([asked(5, 'example.com'), cancelled, again], T0 + 4 * HOUR);
	assert.equal(w.length, 1);
	assert.equal(w[0].takes_effect_at, T0 + 27 * HOUR);
});

test('several devices, sites and kinds of change wait separately, soonest first', () => {
	const w = waitingChanges(
		[
			asked(5, 'a.com'),
			asked(6, 'b.com'),
			asked(2, 'a.com', 'dev_pc'),
			ev(7, T0 + HOUR, {
				changes: [
					{ key: `${BLOCK_SETTING.categoryPrefix}adult`, old: 'blocked', new: 'allowed' },
					{ key: BLOCK_SETTING.delayHours, old: '24', new: '1' },
					// A tightening is never waiting.
					{ key: BLOCK_SETTING.site, new: 'c.com' }
				],
				requested_at: T0 + HOUR,
				takes_effect_at: T0 + 25 * HOUR
			})
		],
		T0 + 2 * HOUR
	);
	assert.equal(w.length, 5);
	assert.deepEqual(
		w
			.map((x) => `${x.device_id}:${x.key}`)
			.filter((k) => k.includes('adult') || k.includes('delay')),
		[`dev_mac:${BLOCK_SETTING.categoryPrefix}adult`, `dev_mac:${BLOCK_SETTING.delayHours}`]
	);
});

test('one past its time that the device has not confirmed is overdue, not hidden', () => {
	const w = waitingChanges([asked(5, 'example.com')], T0 + 30 * HOUR);
	assert.equal(w.length, 1);
	assert.equal(w[0].overdue, true);
});

test('events of other settings are ignored', () => {
	const e = ev(3, T0, {
		changes: [{ key: 'ios.site', old: 'x.com' }],
		requested_at: T0,
		takes_effect_at: T0 + 24 * HOUR
	});
	assert.deepEqual(waitingChanges([e], T0), []);
});

test('Keep it blocked saves a list that puts the change back', () => {
	const choice = {
		delay_secs: 3600,
		categories: ['gambling'],
		sites: ['b.com'],
		allowed: ['ok.com']
	};
	const w = (key: string, old?: string, nw?: string): Waiting => ({
		id: key,
		device_id: 'dev_mac',
		device_name: 'Mac-X',
		key,
		old,
		new: nw,
		takes_effect_at: 0,
		overdue: false
	});
	assert.deepEqual(keepBlocked(choice, w(BLOCK_SETTING.site, 'a.com')).sites, ['b.com', 'a.com']);
	assert.deepEqual(keepBlocked(choice, w(BLOCK_SETTING.allowed, undefined, 'ok.com')).allowed, []);
	assert.deepEqual(
		keepBlocked(choice, w(`${BLOCK_SETTING.categoryPrefix}adult`, 'blocked', 'allowed')).categories,
		['gambling', 'adult']
	);
	assert.equal(keepBlocked(choice, w(BLOCK_SETTING.delayHours, '24', '1')).delay_secs, 86400);
	// An old shorter wait is put back as the minimum.
	assert.equal(keepBlocked(choice, w(BLOCK_SETTING.delayHours, '2', '1')).delay_secs, 86400);
	// The input is not changed, and a list that already has it needs no save.
	assert.deepEqual(choice.sites, ['b.com']);
	assert.equal(alreadyKept(choice, w(BLOCK_SETTING.site, 'b.com')), true);
	assert.equal(alreadyKept(choice, w(BLOCK_SETTING.site, 'a.com')), false);
});
