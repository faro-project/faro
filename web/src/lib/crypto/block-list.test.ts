// Device inbox keys and block lists (docs/PROTOCOL.md §12) against the
// values Rust produced (crates/faro-crypto/tests/data/web-vectors.json).

import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { test } from 'node:test';
import { hex, unb64 } from './bytes.ts';
import { encPublicKey, newEncryptionSecret, newSigningSeed, signPublicKey } from './keys.ts';
import {
	blockListAad,
	blockListRef,
	blockListSigningBytes,
	checkInboxKey,
	deviceInboxKeySigningBytes,
	isValidCategory,
	isValidHost,
	MAX_BLOCK_DELAY_SECS,
	MAX_BLOCK_SITES,
	NO_PREV_BLOCK_LIST,
	nextBlockList,
	normalizeHost,
	openBlockList,
	sealBlockList,
	signWith,
	validateBlockList,
	verifySigned,
	type BlockList,
	type DeviceEndorsement,
	type DeviceInboxKey,
	type SealedBlockList,
	type Signed
} from './proto.ts';

// eslint-disable-next-line @typescript-eslint/no-explicit-any
const V: any = JSON.parse(
	readFileSync(
		join(import.meta.dirname, '../../../../crates/faro-crypto/tests/data/web-vectors.json'),
		'utf8'
	)
);
const K = V.keys;
const ids = { instance_id: V.ids.instance, member_id: V.ids.member };

function body(l: Signed<BlockList>): BlockList {
	const { sig: _sig, ...b } = l;
	return b;
}

test('device inbox keys match Rust and are checked against the endorsement', () => {
	const memberPk = unb64(K.member_sign_pubkey);
	const ik = V.device_inbox_key.signed as Signed<DeviceInboxKey>;
	const de = V.device_endorsement.signed as Signed<DeviceEndorsement>;
	assert.equal(hex(deviceInboxKeySigningBytes(ik)), V.device_inbox_key.signing_bytes_hex);
	assert.equal(ik.inbox_pubkey, K.device_inbox_pubkey);
	assert.ok(verifySigned(unb64(K.device_sign_pubkey), ik, deviceInboxKeySigningBytes));
	assert.equal(checkInboxKey(memberPk, de, ik), null);

	// A key the instance made up (signed by another key) is refused, and so
	// is a forged endorsement, a key for another device or a weak key.
	const { sig: _sig, ...ikBody } = ik;
	const seed = newSigningSeed();
	const forged = signWith(seed, ikBody, deviceInboxKeySigningBytes);
	assert.match(checkInboxKey(memberPk, de, forged) ?? '', /not signed by the device/);
	assert.match(
		checkInboxKey(memberPk, { ...de, device_id: 'dev_other' }, ik) ?? '',
		/endorsement does not verify/
	);
	assert.match(checkInboxKey(signPublicKey(seed), de, ik) ?? '', /endorsement does not verify/);
	// The Rust vectors' device seed, to sign keys the device itself would
	// never publish.
	const deviceSeed = new Uint8Array(32).fill(0x55);
	assert.equal(hex(signPublicKey(deviceSeed)), hex(unb64(K.device_sign_pubkey)));
	const otherDevice = signWith(
		deviceSeed,
		{ ...ikBody, device_id: 'dev_other' },
		deviceInboxKeySigningBytes
	);
	assert.match(
		checkInboxKey(memberPk, de, otherDevice) ?? '',
		/another instance, member or device/
	);
	const weak = signWith(
		deviceSeed,
		{ ...ikBody, inbox_pubkey: 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA' },
		deviceInboxKeySigningBytes
	);
	assert.match(checkInboxKey(memberPk, de, weak) ?? '', /unusable/);
	assert.match(checkInboxKey(memberPk, de, { ...ik, device_id: 'usr_x' }) ?? '', /malformed/);
});

test('block lists match Rust, and the next version links to the last', () => {
	const memberPk = unb64(K.member_sign_pubkey);
	for (const name of ['block_list', 'block_list_v2']) {
		const l = V[name].signed as Signed<BlockList>;
		assert.equal(validateBlockList(body(l)), null, name);
		assert.equal(hex(blockListSigningBytes(l)), V[name].signing_bytes_hex, name);
		assert.deepEqual(blockListRef(l), { version: l.version, hash: V[name].hash });
		assert.ok(verifySigned(memberPk, l, blockListSigningBytes), name);
		assert.equal(hex(blockListAad(l.instance_id, l.member_id, l.version)), V[name].aad_hex);
	}
	const v1 = body(V.block_list.signed);
	const v2 = body(V.block_list_v2.signed);
	assert.equal(v1.prev_hash, NO_PREV_BLOCK_LIST);
	assert.equal(v2.prev_hash, V.block_list.hash);
	// Built here from the same choice, unsorted and with a duplicate, the
	// next version is exactly the one Rust signed.
	const next = nextBlockList(
		v1,
		{
			delay_secs: v2.delay_secs,
			categories: ['gambling', 'adult', 'gambling'],
			sites: v2.sites,
			allowed: v2.allowed
		},
		ids,
		v2.issued_at_ms
	);
	assert.deepEqual(next, v2);
	const first = nextBlockList(
		null,
		{ delay_secs: 86_400, categories: [], sites: [], allowed: [] },
		ids,
		5
	);
	assert.equal(first.version, 1);
	assert.equal(first.prev_hash, NO_PREV_BLOCK_LIST);
	assert.equal(validateBlockList(first), null);
	// The issue time never goes backwards.
	assert.equal(nextBlockList(v2, v2, ids, 0).issued_at_ms, v2.issued_at_ms + 1);
});

test('block lists sealed by Rust open for the device and the member', () => {
	const memberPk = unb64(K.member_sign_pubkey);
	const sealed = V.block_list_sealed as SealedBlockList;
	const want = V.block_list_v2.signed;
	for (const [me, secret] of [
		[V.ids.device, K.device_inbox_secret],
		[V.ids.member, K.member_enc_secret]
	]) {
		const got = openBlockList(sealed, V.ids.instance, V.ids.member, memberPk, me, unb64(secret));
		assert.deepEqual(got, want);
	}
	// Relabelled by the instance, or read as someone else, it is refused.
	const open = (s: SealedBlockList, memberId = V.ids.member) =>
		openBlockList(s, V.ids.instance, memberId, memberPk, V.ids.member, unb64(K.member_enc_secret));
	assert.throws(() => open({ ...sealed, version: 3 }));
	assert.throws(() => open({ ...sealed, hash: V.block_list.hash }), /labelled/);
	assert.throws(() => open({ ...sealed, prev_hash: V.block_list_v2.hash }), /labelled/);
	assert.throws(() => open({ ...sealed, prev_hash: NO_PREV_BLOCK_LIST }), /follows/);
	assert.throws(() => open(sealed, 'usr_other'));
	assert.throws(() =>
		openBlockList(
			sealed,
			V.ids.instance,
			V.ids.member,
			signPublicKey(newSigningSeed()),
			V.ids.member,
			unb64(K.member_enc_secret)
		)
	);
});

test('a block list sealed here opens here, for each reader only', () => {
	const seed = newSigningSeed();
	const deviceSecret = newEncryptionSecret();
	const memberSecret = newEncryptionSecret();
	const list = signWith(
		seed,
		nextBlockList(
			null,
			{ delay_secs: 3600, categories: ['adult'], sites: ['example.com'], allowed: [] },
			ids
		),
		blockListSigningBytes
	);
	const sealed = sealBlockList(list, [
		{ user_id: V.ids.device, pubkey: encPublicKey(deviceSecret) },
		{ user_id: V.ids.member, pubkey: encPublicKey(memberSecret) }
	]);
	assert.equal(sealed.hash, blockListRef(list).hash);
	const pk = signPublicKey(seed);
	assert.deepEqual(
		openBlockList(sealed, V.ids.instance, V.ids.member, pk, V.ids.device, deviceSecret),
		list
	);
	assert.throws(() =>
		openBlockList(sealed, V.ids.instance, V.ids.member, pk, V.ids.device, memberSecret)
	);
	// An invalid list is never sealed.
	assert.throws(
		() =>
			sealBlockList(
				signWith(seed, { ...body(list), sites: ['Example.com'] }, blockListSigningBytes),
				[{ user_id: V.ids.member, pubkey: encPublicKey(memberSecret) }]
			),
		/invalid entry/
	);
});

test('block list validation', () => {
	const v1 = body(V.block_list.signed);
	const bad = (patch: Partial<BlockList>) => validateBlockList({ ...v1, ...patch });
	assert.match(bad({ version: 0 }) ?? '', /at least 1/);
	assert.match(bad({ prev_hash: V.block_list.hash }) ?? '', /follows nothing/);
	assert.match(bad({ version: 2 }) ?? '', /does not name/);
	assert.match(bad({ prev_hash: 'b3:00' }) ?? '', /malformed/);
	assert.match(bad({ delay_secs: MAX_BLOCK_DELAY_SECS + 1 }) ?? '', /delay/);
	assert.match(bad({ delay_secs: -1 }) ?? '', /delay/);
	assert.match(bad({ delay_secs: 1.5 }) ?? '', /delay/);
	assert.equal(bad({ delay_secs: MAX_BLOCK_DELAY_SECS }), null);
	assert.match(bad({ sites: ['b.com', 'a.com'] }) ?? '', /sorted/);
	assert.match(bad({ sites: ['a.com', 'a.com'] }) ?? '', /sorted/);
	assert.match(bad({ allowed: ['A.com'] }) ?? '', /invalid entry/);
	assert.match(bad({ categories: ['Adult'] }) ?? '', /invalid entry/);
	assert.match(bad({ member_id: 'dev_x' }) ?? '', /member id/);
	assert.match(bad({ sites: 'example.com' as never }) ?? '', /not a list/);
	const many = Array.from(
		{ length: MAX_BLOCK_SITES + 1 },
		(_, i) => `s${String(i).padStart(5, '0')}.com`
	);
	assert.match(bad({ sites: many }) ?? '', /too many/);
	assert.equal(bad({ sites: many.slice(1) }), null);
});

test('host and category syntax agree with Rust', () => {
	for (const ok of ['example.com', 'www.example.com', 'xn--bcher-kva.example', 'a', 'a-b_c.d1']) {
		assert.ok(isValidHost(ok), ok);
	}
	for (const bad of [
		'',
		'Example.com',
		'example.com.',
		'.example.com',
		'a..b',
		'*.example.com',
		'bücher.example',
		`${'a'.repeat(64)}.com`
	]) {
		assert.ok(!isValidHost(bad), bad);
	}
	assert.ok(isValidHost(Array(4).fill('a'.repeat(63)).join('.').slice(0, 253)));
	assert.ok(!isValidHost(Array(4).fill('a'.repeat(63)).join('.').slice(0, 254)));
	for (const ok of ['adult', 'gambling', 'proxy_vpn', 'custom_3']) assert.ok(isValidCategory(ok));
	for (const bad of ['', 'Adult', '3d', '_x', 'a-b', 'a'.repeat(33)])
		assert.ok(!isValidCategory(bad));
});

test('what the member types becomes a host', () => {
	const cases: [string, string | null][] = [
		['example.com', 'example.com'],
		['  Example.COM  ', 'example.com'],
		['https://www.example.com/path?q=1#x', 'www.example.com'],
		['http://example.com:8080/', 'example.com'],
		['*.example.com', 'example.com'],
		['example.com.', 'example.com'],
		['Bücher.example', 'xn--bcher-kva.example'],
		['', null],
		['not a host', null],
		['ftp://example.com', null],
		['javascript:alert(1)', null]
	];
	for (const [input, want] of cases) assert.equal(normalizeHost(input), want, input);
});
