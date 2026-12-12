// The protocol's limits and name rules, against the Rust values (`limits`
// and `block_names` in crates/faro-crypto/tests/data/web-vectors.json,
// which that crate's `web_vectors` test writes from `faro-proto`).
// Run with `npm test`.

import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { test } from 'node:test';
import * as group from './group.ts';
import * as proto from './proto.ts';
import * as roster from './roster.ts';

const V = JSON.parse(
	readFileSync(
		join(import.meta.dirname, '../../../../crates/faro-crypto/tests/data/web-vectors.json'),
		'utf8'
	)
) as {
	limits: Record<string, number>;
	block_names: Record<'hosts' | 'categories', { name: string; valid: boolean }[]>;
};

/** Each TypeScript copy, under its Rust name. */
const TS: Record<string, number> = {
	MAX_MESSAGE_RECIPIENTS: group.MAX_MESSAGE_RECIPIENTS,
	MAX_MESSAGE_CHARS: group.MAX_MESSAGE_CHARS,
	MAX_MESSAGE_CIPHERTEXT: group.MAX_MESSAGE_CIPHERTEXT,
	MAX_CHECK_IN_CIPHERTEXT: group.MAX_CHECK_IN_CIPHERTEXT,
	MAX_ROSTER_CHANGES: roster.MAX_ROSTER_CHANGES,
	MAX_ROSTER_MEMBERS: roster.MAX_ROSTER_MEMBERS,
	MAX_ROSTER_SNAPSHOT_BYTES: roster.MAX_ROSTER_SNAPSHOT_BYTES,
	MAX_MANIFEST_ALLIES: proto.MAX_MANIFEST_ALLIES,
	MAX_ALLY_NAME_CHARS: proto.MAX_ALLY_NAME_CHARS,
	MAX_ALLY_NAME_BYTES: proto.MAX_ALLY_NAME_BYTES,
	MAX_BLOCK_SITES: proto.MAX_BLOCK_SITES,
	MAX_ALLOWED_SITES: proto.MAX_ALLOWED_SITES,
	MAX_BLOCK_CATEGORIES: proto.MAX_BLOCK_CATEGORIES,
	MAX_BLOCK_DELAY_SECS: proto.MAX_BLOCK_DELAY_SECS,
	MIN_BLOCK_DELAY_SECS: proto.MIN_BLOCK_DELAY_SECS,
	MAX_BLOCK_LIST_RECIPIENTS: proto.MAX_BLOCK_LIST_RECIPIENTS,
	MAX_BLOCK_LIST_CIPHERTEXT: proto.MAX_BLOCK_LIST_CIPHERTEXT
};

test('every limit is the Rust one', () => {
	assert.deepEqual(Object.keys(TS).sort(), Object.keys(V.limits).sort());
	for (const [name, rust] of Object.entries(V.limits)) {
		assert.equal(TS[name], rust, name);
	}
});

test('a block list carries the host names Rust accepts', () => {
	const hosts = V.block_names.hosts;
	assert.ok(hosts.some((c) => c.valid) && hosts.some((c) => !c.valid));
	for (const c of hosts) assert.equal(proto.isValidHost(c.name), c.valid, c.name);
});

test('a block list carries the category names Rust accepts', () => {
	const cats = V.block_names.categories;
	assert.ok(cats.some((c) => c.valid) && cats.some((c) => !c.valid));
	for (const c of cats) assert.equal(proto.isValidCategory(c.name), c.valid, c.name);
});
