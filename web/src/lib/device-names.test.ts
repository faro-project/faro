// node --experimental-strip-types --test src/lib/device-names.test.ts

import assert from 'node:assert/strict';
import { test } from 'node:test';
import { b64 } from './crypto/bytes.ts';
import { newSigningSeed, signPublicKey } from './crypto/keys.ts';
import { validDeviceName } from './crypto/proto.ts';
import { needsSignedName, signName, type Namer } from './device-names.ts';
import { signedDeviceNames } from './feed/verify.ts';
import type { DeviceSummary } from './types.ts';

function namer(): Namer {
	const signSeed = newSigningSeed();
	return {
		instanceId: 'inst_0123456789abcdef',
		memberId: 'usr_member01',
		signSeed,
		signPk: signPublicKey(signSeed)
	};
}

function device(over: Partial<DeviceSummary> = {}): DeviceSummary {
	return {
		device_id: 'dev_laptop01',
		name: "Sam's MacBook",
		platform: 'macos',
		status: 'active',
		sign_pubkey: b64(new Uint8Array(32)),
		key_id: '0000000000000000',
		enrolled_at_ms: 1,
		last_seen_at_ms: null,
		...over
	};
}

test('an approved device without a good signed name needs one', () => {
	const n = namer();
	assert.ok(needsSignedName(device(), n));
	// Pending ones are named when approved; removed ones never.
	assert.ok(!needsSignedName(device({ status: 'pending_endorsement' }), n));
	assert.ok(!needsSignedName(device({ status: 'removed' }), n));
	// A name no reader would show isn't signed.
	assert.ok(!needsSignedName(device({ name: ' padded' }), n));

	const d = device();
	const signed = { ...d, signed_name: signName(d, n, 1000) };
	assert.ok(!needsSignedName(signed, n));
	// Renamed, or signed with keys since replaced: sign again.
	assert.ok(needsSignedName({ ...signed, name: 'Work laptop' }, n));
	assert.ok(needsSignedName(signed, namer()));
});

test('a new signature is dated after the stored one, even with a slow clock', () => {
	const n = namer();
	const d = device();
	const first = signName(d, n, 5000);
	assert.equal(first.named_at_ms, 5000);
	assert.equal(signName({ ...d, signed_name: first }, n, 10).named_at_ms, 5001);
	assert.equal(signName({ ...d, signed_name: first }, n, 9000).named_at_ms, 9000);
});

test('a reader keeps only names the member signed for that device', () => {
	const n = namer();
	const key = { pk: n.signPk, trust: 'own' as const };
	const good = signName(device(), n, 1);
	const other = signName(device({ device_id: 'dev_other0001' }), n, 1);
	const forged = signName(device(), namer(), 1);
	const names = signedDeviceNames(key, n.instanceId, n.memberId, {
		dev_laptop01: good,
		// Served under the wrong device id.
		dev_phone0001: other,
		dev_other0001: { ...other, name: 'Changed by the server' }
	});
	assert.deepEqual(names, { dev_laptop01: "Sam's MacBook" });
	assert.deepEqual(signedDeviceNames(key, n.instanceId, n.memberId, { dev_laptop01: forged }), {});
	// For another member or instance: left out.
	assert.deepEqual(
		signedDeviceNames(key, n.instanceId, 'usr_someone02', { dev_laptop01: good }),
		{}
	);
	assert.deepEqual(
		signedDeviceNames(key, 'inst_ffffffffffffffff', n.memberId, { dev_laptop01: good }),
		{}
	);
});

test('valid names match the instance rule', () => {
	assert.ok(validDeviceName("Sam's MacBook Pro"));
	assert.ok(validDeviceName('Zoë’s PC'));
	assert.ok(validDeviceName('x'.repeat(64)));
	for (const bad of ['', ' padded', 'padded ', 'tab\there', 'x'.repeat(65), 7, null]) {
		assert.ok(!validDeviceName(bad), String(bad));
	}
});
