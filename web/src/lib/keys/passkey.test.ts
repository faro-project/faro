// Passkey copies (passkey.ts, PROTOCOL.md §15.9): a copy is checked when it
// is made, it opens only with its credential's PRF output for this account,
// and the request asks each credential for its own salt. The WebAuthn calls
// (webauthn.ts) aren't run here. Run with `npm test`.

import assert from 'node:assert/strict';
import { test } from 'node:test';
import { accountKeysFromSeed } from '../crypto/account.ts';
import { b64, equal } from '../crypto/bytes.ts';
import { openPasskeyCopy, type WrappedKeys } from '../crypto/wrapped.ts';
import {
	makePasskeyCopy,
	newPrfSalt,
	passkeyAsk,
	passkeyLabelProblem,
	passkeyList
} from './passkey.ts';

const INST = 'inst_test';
const keys = accountKeysFromSeed('usr_member01', new Uint8Array(32).fill(0x31));
const cred = (n: number) => new Uint8Array(20).fill(n);
const prf = (n: number) => new Uint8Array(32).fill(n);

test('a copy opens with its PRF output, for this account and instance only', () => {
	const salt = newPrfSalt();
	assert.equal(salt.length, 32);
	assert.ok(!equal(salt, newPrfSalt()));
	const c = makePasskeyCopy(keys, INST, cred(1), salt, prf(2), '  Laptop ✓ ', 1234);
	assert.equal(c.credential_id, b64(cred(1)));
	assert.equal(c.prf_salt, b64(salt));
	assert.equal(c.label, 'Laptop ✓', 'trimmed');
	assert.equal(c.added_at_ms, 1234);
	assert.ok(equal(openPasskeyCopy(c, prf(2), INST, keys.userId), keys.seed));
	assert.throws(() => openPasskeyCopy(c, prf(3), INST, keys.userId));
	assert.throws(() => openPasskeyCopy(c, prf(2), 'inst_other', keys.userId));
	assert.throws(() => openPasskeyCopy(c, prf(2), INST, 'usr_other'));
	// Moved to another credential's entry.
	assert.throws(() =>
		openPasskeyCopy({ ...c, credential_id: b64(cred(9)) }, prf(2), INST, keys.userId)
	);
});

test('labels are short', () => {
	assert.equal(passkeyLabelProblem('Phone'), null);
	assert.equal(passkeyLabelProblem('✓'.repeat(64)), null);
	assert.match(passkeyLabelProblem('x'.repeat(65)) ?? '', /at most 64/);
	assert.throws(() => makePasskeyCopy(keys, INST, cred(1), newPrfSalt(), prf(2), 'x'.repeat(65)));
});

test('the request asks each credential for its own salt', () => {
	const a = makePasskeyCopy(keys, INST, cred(1), prf(11), prf(2), 'A', 1);
	const b = makePasskeyCopy(keys, INST, cred(4), prf(12), prf(5), 'B', 2);
	const w = { v: 2, recovery: {}, passkeys: [a, b] } as unknown as WrappedKeys;
	const ask = passkeyAsk(w)!;
	assert.deepEqual(ask.credentialIds, [cred(1), cred(4)]);
	assert.deepEqual(ask.evalByCredential, {
		[b64(cred(1))]: { first: prf(11) },
		[b64(cred(4))]: { first: prf(12) }
	});
	assert.deepEqual(passkeyList(w), [
		{ credentialId: b64(cred(1)), label: 'A', addedAtMs: 1 },
		{ credentialId: b64(cred(4)), label: 'B', addedAtMs: 2 }
	]);
	const none = { v: 2, recovery: {} } as unknown as WrappedKeys;
	assert.equal(passkeyAsk(none), null);
	assert.deepEqual(passkeyList(none), []);
});
