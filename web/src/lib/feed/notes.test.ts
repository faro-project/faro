// Explanations: shown only when the member signed them for this item.

import assert from 'node:assert/strict';
import { test } from 'node:test';
import { accountKeysFromSeed } from '../crypto/account.ts';
import { b64 } from '../crypto/bytes.ts';
import { newItemId, sealGroupMessage, validateGroupMessage } from '../crypto/group.ts';
import { readExplanation } from './notes.ts';

const INST = 'inst_test';
const sam = accountKeysFromSeed('usr_sam', new Uint8Array(32).fill(1));
const jo = accountKeysFromSeed('usr_jo', new Uint8Array(32).fill(2));
const kim = accountKeysFromSeed('usr_kim', new Uint8Array(32).fill(3));
const KEY = 'e:dev_1:7';

function explain(parent = KEY, author = sam, to = [jo]) {
	return sealGroupMessage(
		author.signSeed,
		author.encPk,
		{
			instance_id: INST,
			group_id: null,
			item_id: newItemId(),
			kind: 'explanation',
			author_id: 'usr_sam',
			issued_at_ms: 1,
			recipients: to.map((p) => ({ user_id: p.userId, enc_pubkey: b64(p.encPk) })),
			parent_id: parent
		},
		'A medical site for class.'
	);
}

const samKey = { pk: sam.signPk, trust: 'checked' as const };

test('an ally reads what the member signed for this item', () => {
	const x = readExplanation(explain(), KEY, 'usr_sam', INST, samKey, 'usr_jo', jo.encSecret, 5);
	assert.deepEqual(x, { status: 'ok', text: 'A medical site for class.', trust: 'checked', at: 5 });
	// The member reads their own.
	const own = readExplanation(
		explain(),
		KEY,
		'usr_sam',
		INST,
		{ pk: sam.signPk, trust: 'own' },
		'usr_sam',
		sam.encSecret
	);
	assert.equal(own.status, 'ok');
});

test('anything else is not shown', () => {
	// Moved to another item, signed by someone else, another instance.
	assert.equal(
		readExplanation(explain('r:other'), KEY, 'usr_sam', INST, samKey, 'usr_jo', jo.encSecret)
			.status,
		'invalid'
	);
	assert.equal(
		readExplanation(explain(KEY, kim), KEY, 'usr_sam', INST, samKey, 'usr_jo', jo.encSecret).status,
		'invalid'
	);
	assert.equal(
		readExplanation(explain(), KEY, 'usr_sam', 'inst_other', samKey, 'usr_jo', jo.encSecret).status,
		'invalid'
	);
	// No key to check against, keys locked, not sealed to this reader.
	assert.equal(
		readExplanation(explain(), KEY, 'usr_sam', INST, null, 'usr_jo', jo.encSecret).status,
		'unchecked'
	);
	assert.equal(
		readExplanation(explain(), KEY, 'usr_sam', INST, samKey, 'usr_jo', null).status,
		'locked'
	);
	assert.equal(
		readExplanation(explain(), KEY, 'usr_sam', INST, samKey, 'usr_kim', kim.encSecret).status,
		'unreadable'
	);
});

test('an explanation is outside any group and names its item', () => {
	const m = explain().message;
	assert.equal(validateGroupMessage(m), null);
	assert.ok(validateGroupMessage({ ...m, parent_id: undefined }));
	assert.ok(validateGroupMessage({ ...m, parent_id: 'e:dev 1:2' }));
	assert.ok(validateGroupMessage({ ...m, group_id: 'a'.repeat(32) }));
});
