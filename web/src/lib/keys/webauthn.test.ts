// The WebAuthn requests (webauthn.ts, PROTOCOL.md §4.3) against fake
// authenticators: answers shaped like a platform authenticator's (iCloud
// Keychain, Google Password Manager: `prf.enabled` at creation, a PRF output
// at use) and like Bitwarden's, which gives no PRF output anywhere. The
// Bitwarden shapes follow its source as of December 2026: its browser
// extension answers creation with only `credProps` and assertions with `{}`
// (bitwarden/clients, apps/browser/src/autofill/fido2/utils/webauthn-utils.ts),
// and its Android and iOS providers send no PRF output either. Run with
// `npm test`.

import assert from 'node:assert/strict';
import { test } from 'node:test';
import { accountKeysFromSeed } from '../crypto/account.ts';
import { b64, equal, type Bytes } from '../crypto/bytes.ts';
import { openPasskeyCopy } from '../crypto/wrapped.ts';
import { makePasskeyCopy, passkeyAsk } from './passkey.ts';
import {
	aaguidOf,
	knownNoPrfProvider,
	NO_PRF_AT_USE,
	PasskeyError,
	prfAtCreation,
	prfOutputOf
} from './passkey-answer.ts';
import { createPasskey, makePasskeyWithPrf, passkeyPrf, type WebAuthnCalls } from './webauthn.ts';

const RP = 'faro.example.org';
const USER = { id: 'usr_member01', name: 'a@example.org', displayName: 'A' };
const BITWARDEN = 'd548826e79b4db40a3d811116f7e8349';
const OTHER_AAGUID = 'fbfc3007154e4ecc8c0b6e020557d7bd';
const SALT = new Uint8Array(32).fill(9);

function hex(s: string): Uint8Array {
	return Uint8Array.from(s.match(/../g)!, (h) => parseInt(h, 16));
}

/** Authenticator data from a creation: rpIdHash, flags UP|UV|AT, counter 0, AAGUID, then the rest. */
function authData(aaguid: string | null): ArrayBuffer {
	const head = new Uint8Array(37);
	head[32] = aaguid ? 0x45 : 0x05;
	if (!aaguid) return head.buffer;
	const out = new Uint8Array(37 + 16 + 2 + 16);
	out.set(head);
	out.set(hex(aaguid), 37);
	out[54] = 16;
	return out.buffer;
}

interface Fake {
	created: Bytes;
	/** The creation answer's client extension results. */
	atCreate: () => unknown;
	/** The assertion's, given the salt it was asked for. */
	atGet: (salt: Uint8Array) => unknown;
	aaguid: string | null;
	/** Throw this from `get` instead of answering. */
	getThrows?: unknown;
}

/** A fake authenticator, recording what it was asked and what was forgotten. */
function fake(f: Fake) {
	const asked: { create: CredentialCreationOptions[]; get: CredentialRequestOptions[] } = {
		create: [],
		get: []
	};
	const forgotten: string[] = [];
	const calls: WebAuthnCalls = {
		async create(o) {
			asked.create.push(o);
			return {
				rawId: f.created.slice().buffer,
				getClientExtensionResults: f.atCreate,
				response: { getAuthenticatorData: () => authData(f.aaguid) }
			} as unknown as Credential;
		},
		async get(o) {
			asked.get.push(o);
			if (f.getThrows) throw f.getThrows;
			const ext = o.publicKey!.extensions as {
				prf: { evalByCredential: Record<string, { first: Uint8Array }> };
			};
			const salt = ext.prf.evalByCredential[b64(f.created)]?.first;
			return {
				rawId: f.created.slice().buffer,
				getClientExtensionResults: () => f.atGet(salt!),
				response: { getAuthenticatorData: () => authData(null) }
			} as unknown as Credential;
		},
		async forget(rpId, id) {
			assert.equal(rpId, RP);
			forgotten.push(id);
		}
	};
	return { calls, asked, forgotten };
}

/** A PRF output that depends on the salt, as a real one does. */
function prfFor(salt: Uint8Array): ArrayBuffer {
	return new Uint8Array(32).map((_, i) => salt[i] ^ 0x5a).buffer;
}

const platform = (): Fake => ({
	created: new Uint8Array(20).fill(1),
	atCreate: () => ({ prf: { enabled: true } }),
	atGet: (salt) => ({ prf: { results: { first: prfFor(salt) } } }),
	aaguid: OTHER_AAGUID
});

const bitwardenExtension = (): Fake => ({
	// A Bitwarden credential id is a GUID: 16 bytes.
	created: new Uint8Array(16).fill(2),
	atCreate: () => ({ credProps: undefined }),
	atGet: () => ({}),
	aaguid: BITWARDEN
});

/** Bitwarden as Android's provider, through Chrome: no `prf`, and no AAGUID to know it by. */
const bitwardenAndroid = (): Fake => ({
	created: new Uint8Array(16).fill(3),
	atCreate: () => ({}),
	atGet: () => ({}),
	aaguid: null
});

test('creation asks for prf and user verification, and reads prf.enabled', async () => {
	const p = fake(platform());
	const made = await createPasskey(RP, USER, 'Faro', p.calls);
	assert.deepEqual(made, { credentialId: platform().created, prf: 'yes', provider: null });
	const pk = p.asked.create[0].publicKey!;
	assert.equal(pk.rp.id, RP);
	assert.deepEqual(pk.extensions, { prf: {} });
	assert.equal(pk.authenticatorSelection?.userVerification, 'required');
	assert.deepEqual(p.forgotten, []);
});

test('a platform passkey gives its PRF output for the salt asked', async () => {
	const p = fake(platform());
	const r = await makePasskeyWithPrf(RP, USER, 'Faro', SALT, p.calls);
	assert.ok(equal(r.credentialId, platform().created));
	assert.ok(equal(r.prfOutput, new Uint8Array(prfFor(SALT))));
	const pk = p.asked.get[0].publicKey!;
	assert.equal(pk.userVerification, 'required');
	assert.deepEqual(
		pk.allowCredentials?.map((c) => c.id),
		[platform().created]
	);
	assert.deepEqual(p.forgotten, []);
});

test("Bitwarden's extension is told apart at creation, and nothing more is asked", async () => {
	const p = fake(bitwardenExtension());
	await assert.rejects(
		makePasskeyWithPrf(RP, USER, 'Faro', SALT, p.calls),
		(e: unknown) =>
			e instanceof PasskeyError &&
			e.code === 'no_prf' &&
			/^Bitwarden saved the passkey, but it can't/.test(e.message) &&
			/delete it from Bitwarden/.test(e.message)
	);
	assert.equal(p.asked.get.length, 0, 'no second request that cannot succeed');
	assert.deepEqual(p.forgotten, [b64(bitwardenExtension().created)]);
});

test('a provider that says nothing about prf is asked, and told apart by the answer', async () => {
	const p = fake(bitwardenAndroid());
	await assert.rejects(
		makePasskeyWithPrf(RP, USER, 'Faro', SALT, p.calls),
		(e: unknown) =>
			e instanceof PasskeyError &&
			e.code === 'no_prf' &&
			/^The passkey was saved, but the app or device that keeps it can't/.test(e.message) &&
			/such as Bitwarden/.test(e.message)
	);
	assert.equal(p.asked.get.length, 1);
	assert.deepEqual(p.forgotten, [b64(bitwardenAndroid().created)]);
});

test('a provider that leaves out prf.enabled but gives an output still works', async () => {
	const p = fake({ ...platform(), atCreate: () => ({}), aaguid: null });
	const r = await makePasskeyWithPrf(RP, USER, 'Faro', SALT, p.calls);
	assert.ok(equal(r.prfOutput, new Uint8Array(prfFor(SALT))));
	assert.deepEqual(p.forgotten, []);
});

test('prf.enabled false stops at creation, whoever made it', async () => {
	const p = fake({ ...platform(), atCreate: () => ({ prf: { enabled: false } }) });
	await assert.rejects(
		createPasskey(RP, USER, 'Faro', p.calls),
		(e: unknown) => e instanceof PasskeyError && e.code === 'no_prf'
	);
	assert.equal(p.asked.get.length, 0);
	assert.equal(p.forgotten.length, 1);
});

test('a second step that is cancelled leaves no passkey unexplained', async () => {
	const p = fake({ ...platform(), getThrows: new DOMException('no', 'NotAllowedError') });
	await assert.rejects(
		makePasskeyWithPrf(RP, USER, 'Faro', SALT, p.calls),
		(e: unknown) =>
			e instanceof PasskeyError && e.code === 'not_kept' && /was saved, but/.test(e.message)
	);
	assert.equal(p.forgotten.length, 1);
});

test('nothing made, nothing forgotten: a cancelled creation', async () => {
	const p = fake(platform());
	p.calls.create = async () => {
		throw new DOMException('no', 'NotAllowedError');
	};
	await assert.rejects(
		makePasskeyWithPrf(RP, USER, 'Faro', SALT, p.calls),
		(e: unknown) => e instanceof PasskeyError && e.code === 'cancelled'
	);
	assert.deepEqual(p.forgotten, []);
});

test('a failing forget does not hide why', async () => {
	const p = fake(bitwardenExtension());
	p.calls.forget = async () => {
		throw new Error('not supported');
	};
	await assert.rejects(
		createPasskey(RP, USER, 'Faro', p.calls),
		(e: unknown) => e instanceof PasskeyError && e.code === 'no_prf'
	);
});

test('opening: a platform passkey gives the output, one without prf says why', async () => {
	const ask = {
		credentialIds: [platform().created],
		evalByCredential: { [b64(platform().created)]: { first: SALT } }
	};
	const ok = await passkeyPrf(RP, ask, fake(platform()).calls);
	assert.equal(ok.credentialId, b64(platform().created));
	assert.ok(equal(ok.prfOutput, new Uint8Array(prfFor(SALT))));

	// The same credential answering from a provider without prf, such as a
	// passkey moved into Bitwarden.
	const moved = fake({ ...bitwardenExtension(), created: platform().created });
	await assert.rejects(
		passkeyPrf(RP, ask, moved.calls),
		(e: unknown) => e instanceof PasskeyError && e.code === 'no_prf' && e.message === NO_PRF_AT_USE
	);
	assert.deepEqual(moved.forgotten, [], 'a passkey with a copy is never forgotten');

	// A credential with no copy.
	await assert.rejects(
		passkeyPrf(RP, ask, fake(bitwardenExtension()).calls),
		/has no copy of your keys/
	);
});

test('reading answers', () => {
	const answer = (ext: unknown, data: ArrayBuffer | null = null) => ({
		rawId: new ArrayBuffer(16),
		getClientExtensionResults: () => ext,
		response: data ? { getAuthenticatorData: () => data } : {}
	});
	assert.equal(prfAtCreation(answer({ prf: { enabled: true } })), 'yes');
	assert.equal(prfAtCreation(answer({ prf: { enabled: false } })), 'no');
	assert.equal(prfAtCreation(answer({ prf: {} })), 'unknown');
	assert.equal(prfAtCreation(answer({ credProps: { rk: true } })), 'unknown');
	assert.equal(prfAtCreation(answer(undefined)), 'unknown');

	assert.equal(aaguidOf(answer({}, authData(BITWARDEN))), BITWARDEN);
	assert.equal(knownNoPrfProvider(answer({}, authData(BITWARDEN))), 'Bitwarden');
	assert.equal(knownNoPrfProvider(answer({}, authData(OTHER_AAGUID))), null);
	assert.equal(aaguidOf(answer({}, authData(null))), null, 'no attested data');
	assert.equal(aaguidOf(answer({})), null, 'no authenticator data');

	// The output as an ArrayBuffer or a view into a larger buffer.
	const big = new Uint8Array(40).map((_, i) => i);
	const view = new Uint8Array(big.buffer, 4, 32);
	assert.ok(equal(prfOutputOf(answer({ prf: { results: { first: view } } })), view));
	assert.ok(equal(prfOutputOf(answer({ prf: { results: { first: view.slice().buffer } } })), view));
	for (const bad of [
		{},
		{ prf: {} },
		{ prf: { results: {} } },
		{ prf: { results: { first: new ArrayBuffer(16) } } }
	]) {
		assert.throws(
			() => prfOutputOf(answer(bad)),
			(e: unknown) => e instanceof PasskeyError && e.code === 'no_prf'
		);
	}
});

test("a copy made from a platform passkey's answer opens with its answer at use", async () => {
	const keys = accountKeysFromSeed('usr_member01', new Uint8Array(32).fill(0x31));
	const p = fake(platform());
	const made = await makePasskeyWithPrf(RP, USER, 'Faro', SALT, p.calls);
	const copy = makePasskeyCopy(keys, 'inst_test', made.credentialId, SALT, made.prfOutput, 'Phone');
	const ask = passkeyAsk({ v: 2, recovery: {}, passkeys: [copy] } as never)!;
	const used = await passkeyPrf(RP, ask, p.calls);
	assert.equal(used.credentialId, copy.credential_id);
	assert.ok(equal(openPasskeyCopy(copy, used.prfOutput, 'inst_test', keys.userId), keys.seed));
});
