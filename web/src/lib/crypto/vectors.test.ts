// Checks this port against values the Rust crates produced
// (crates/faro-crypto/tests/data/web-vectors.json; that crate's
// `web_vectors` test checks the same file, and the `from_web` part that
// `npm run vectors` writes from this code). Run with `npm test`.

import assert from 'node:assert/strict';
import { ed25519 } from '@noble/curves/ed25519.js';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { test } from 'node:test';
import { b64, fromUtf8, hex, unb64, unhex, utf8 } from './bytes.ts';
import { Canonical, hashToString } from './canonical.ts';
import {
	encPublicKey,
	isUsableSignKey,
	isWeakX25519,
	keyId,
	safetyCode,
	signPublicKey,
	verify
} from './keys.ts';
import {
	deriveFor,
	generateRecoveryCode,
	normalizeRecoveryCode,
	passphraseBytes,
	unwrapSecret,
	UnwrapError,
	wrapSecret
} from './passphrase.ts';
import {
	checkManifest,
	checkManifestKeys,
	deviceEndorsementSigningBytes,
	deviceNameSigningBytes,
	eventBodyAad,
	keyRewrapSigningBytes,
	MANIFEST_FORMAT,
	manifestRef,
	manifestSigningBytes,
	memberBindingSigningBytes,
	nextManifest,
	MAX_ALLY_NAME_BYTES,
	personEndorsementSigningBytes,
	reportBodyAad,
	sanitizeAllyName,
	signWith,
	validateManifest,
	validatePersonEndorsement,
	verifySigned,
	type PersonEndorsement,
	type RecipientManifest,
	type Signed
} from './proto.ts';
import {
	ACCOUNT_ENC_KEY_CONTEXT,
	ACCOUNT_SIGN_KEY_CONTEXT,
	AccountKeyError,
	accountKeysFromSeed,
	bindAccountKeys,
	deriveKey,
	endorsePerson,
	openAccountKeys,
	personStatus,
	verifyAccountKeys,
	wipeAccountKeys,
	type AccountPublicKeys
} from './account.ts';
import {
	hasPassphrase,
	openPasskeyCopy,
	openPassphraseCopy,
	openRecoveryCopy,
	parseWrappedKeys,
	PASSKEY_COPY_KEY_CONTEXT,
	passkeyCopyAad,
	validatePasskeyCopy,
	validateWrappedKeys
} from './wrapped.ts';
import {
	isKeyTransferId,
	KeyTransferError,
	keyTransferId,
	openKeyTransfer,
	sealKeyTransfer
} from './transfer.ts';
import { normalizeEmail } from './email.ts';
import {
	LINK_PROOF_ROOT_CONTEXT,
	parseLinkSecret,
	verifyEnrollProof,
	verifyInviteProof
} from './link-proof.ts';
import { DecryptError, openItem, sealItem, sealOpen, sealTo, type EncryptedItem } from './seal.ts';
import {
	checkInBytes,
	groupMessageBodyAad,
	groupMessageEpochAad,
	groupMessageSigningBytes,
	openGroupMessage,
	openGroupMessageWithEpoch,
	parseCheckIn,
	sealGroupMessage,
	sealGroupMessageToEpoch,
	validateGroupMessage,
	verifyGroupMessage,
	type GroupMessage,
	type SealedGroupMessage
} from './group.ts';

export const VECTORS_PATH = join(
	import.meta.dirname,
	'../../../../crates/faro-crypto/tests/data/web-vectors.json'
);

// eslint-disable-next-line @typescript-eslint/no-explicit-any
const V: any = JSON.parse(readFileSync(VECTORS_PATH, 'utf8'));
const K = V.keys;

test('canonical encoding', () => {
	const layout = new Canonical('t')
		.u16(1)
		.str('ab')
		.u64(2)
		.i64(-1)
		.fixed(new Uint8Array([0xaa, 0xbb]))
		.finish();
	assert.equal(hex(layout), V.canonical.layout_hex);
	assert.equal(
		hex(eventBodyAad(V.ids.instance, V.event_item.device_id, V.event_item.seq)),
		V.canonical.event_body_aad_hex
	);
	assert.equal(
		hex(
			reportBodyAad(
				V.ids.instance,
				V.report_item.device_id,
				V.report_item.period_start_ms,
				V.report_item.period_end_ms
			)
		),
		V.canonical.report_body_aad_hex
	);
	assert.throws(() => new Canonical('t').u64(-1));
	assert.throws(() => new Canonical('t').u64(2 ** 53));
});

test('integers a JavaScript number cannot hold', () => {
	const max = (1n << 64n) - 1n;
	const big = new Canonical('t')
		.u64(max)
		.u64((1n << 53n) + 1n)
		.i64(-(1n << 63n))
		.i64((1n << 63n) - 1n)
		.optU64(max - 1n)
		.optU64(null)
		.finish();
	assert.equal(hex(big), V.canonical.big_ints_hex);
	// Refused rather than encoded: a number past 2^53 (JSON.parse has
	// already rounded it), u64::MAX as an Option, and anything not an
	// integer that BigInt would convert.
	assert.throws(() => new Canonical('t').u64(2 ** 53));
	assert.throws(() => new Canonical('t').optU64(max));
	for (const v of ['123', true, 1.5, null, {}]) {
		assert.throws(() => new Canonical('t').u64(v as unknown as number), String(v));
		assert.throws(() => new Canonical('t').i64(v as unknown as number), String(v));
	}
});

test('key derivation from secrets', () => {
	assert.equal(
		hashToString(signPublicKey(unb64(K.member_sign_seed))).length,
		67 // sanity: hashToString works on any 32 bytes
	);
	assert.deepEqual(signPublicKey(unb64(K.member_sign_seed)), unb64(K.member_sign_pubkey));
	assert.deepEqual(encPublicKey(unb64(K.member_enc_secret)), unb64(K.member_enc_pubkey));
	assert.deepEqual(encPublicKey(unb64(K.ally_a_secret)), unb64(K.ally_a_pubkey));
	assert.deepEqual(encPublicKey(unb64(K.ally_b_secret)), unb64(K.ally_b_pubkey));
});

test('key ids and safety codes', () => {
	for (const k of V.key_id) assert.equal(keyId(unb64(k.pubkey)), k.key_id);
	const { a, b, code } = V.safety_code;
	assert.equal(safetyCode(unb64(a), unb64(b)), code);
	assert.equal(safetyCode(unb64(b), unb64(a)), code);
});

test('ed25519 signatures', () => {
	const pk = unb64(K.member_sign_pubkey);
	const msg = unhex(V.ed25519.msg_hex);
	assert.ok(verify(pk, msg, unb64(V.ed25519.sig)));
	const bad = msg.slice();
	bad[0] ^= 1;
	assert.ok(!verify(pk, bad, unb64(V.ed25519.sig)));
	// The identity point is a small-order key and never verifies.
	const identity = new Uint8Array(32);
	identity[0] = 1;
	assert.ok(!verify(identity, msg, new Uint8Array(64)));
});

test('ed25519 verification is as strict as Rust', () => {
	for (const c of V.ed25519_strict) {
		const [pk, msg, sig] = [unb64(c.pubkey), unhex(c.msg_hex), unb64(c.sig)];
		assert.equal(verify(pk, msg, sig), c.valid, c.name);
		// The cofactored check is what this port used before (#251): each
		// case where it differs keeps testing the difference.
		let cofactored: boolean;
		try {
			cofactored = ed25519.verify(sig, msg, pk, { zip215: false });
		} catch {
			cofactored = false;
		}
		assert.equal(cofactored, c.cofactored, `${c.name} (cofactored)`);
	}
	assert.ok(
		V.ed25519_strict.some((c: { valid: boolean; cofactored: boolean }) => c.cofactored && !c.valid)
	);
});

test('non-canonical ed25519 keys are refused, as in Rust', () => {
	// p + y for small y: the only non-canonical encodings. Some decode (with
	// ZIP-215 leniency) to points that are not of small order.
	let decodable = 0;
	for (let y = 0; y <= 18; y++) {
		const b = new Uint8Array(32).fill(0xff);
		b[31] = 0x7f;
		b[0] = 0xed + y;
		try {
			if (!ed25519.Point.fromBytes(b, true).isSmallOrder()) decodable++;
		} catch {
			// not on the curve
		}
		assert.ok(!isUsableSignKey(b), `p + ${y}`);
	}
	assert.ok(decodable > 0);
});

test('small-order x25519 keys', () => {
	assert.ok(isWeakX25519(new Uint8Array(32)));
	const hi = new Uint8Array(32);
	hi[0] = 1;
	hi[31] = 0x80;
	assert.ok(isWeakX25519(hi));
	assert.ok(!isWeakX25519(unb64(K.ally_a_pubkey)));
});

test('sealed boxes from Rust open', () => {
	const out = sealOpen(unb64(V.sealed_box.sealed), unb64(V.sealed_box.recipient_secret));
	assert.equal(hex(out), V.sealed_box.plaintext_hex);
	assert.throws(() => sealOpen(unb64(V.sealed_box.sealed), unb64(K.ally_b_secret)), DecryptError);
});

test('encrypted items from Rust open for each recipient', () => {
	const ev = V.event_item;
	const item = ev.item as EncryptedItem;
	const aad = eventBodyAad(V.ids.instance, ev.device_id, ev.seq);
	assert.equal(
		fromUtf8(openItem(item, aad, V.ids.member, unb64(K.member_enc_secret))),
		ev.plaintext
	);
	assert.equal(fromUtf8(openItem(item, aad, V.ids.ally_a, unb64(K.ally_a_secret))), ev.plaintext);
	// Wrong AAD (a body moved to another event), wrong key, no envelope.
	const other = eventBodyAad(V.ids.instance, ev.device_id, ev.seq + 1);
	assert.throws(() => openItem(item, other, V.ids.ally_a, unb64(K.ally_a_secret)), DecryptError);
	assert.throws(() => openItem(item, aad, V.ids.ally_a, unb64(K.ally_b_secret)), DecryptError);
	assert.throws(
		() => openItem(item, aad, V.ids.ally_b, unb64(K.ally_b_secret)),
		(e: unknown) => e instanceof DecryptError && e.reason === 'no_envelope'
	);

	const r = V.report_item;
	const raad = reportBodyAad(V.ids.instance, r.device_id, r.period_start_ms, r.period_end_ms);
	assert.equal(
		fromUtf8(openItem(r.item as EncryptedItem, raad, V.ids.ally_b, unb64(K.ally_b_secret))),
		r.plaintext
	);
});

test('wrapped secrets from Rust unwrap', async () => {
	for (const w of V.wrapped) {
		assert.equal(hex(await unwrapSecret(w.wrapped, w.passphrase)), w.plaintext_hex);
		await assert.rejects(unwrapSecret(w.wrapped, w.passphrase + 'x'));
	}
	const tooBig = { ...V.wrapped[0].wrapped, params: { m_cost_kib: 4 << 20, t_cost: 1, p_cost: 1 } };
	await assert.rejects(unwrapSecret(tooBig, 'x'), /unsupported/);
	const lanes = { ...V.wrapped[0].wrapped, params: { m_cost_kib: 64, t_cost: 1, p_cost: 4 } };
	await assert.rejects(unwrapSecret(lanes, 'x'), /unsupported/);
});

test('passphrases are normalized to NFC exactly as in Rust', async () => {
	for (const f of V.passphrase_nfc.forms) {
		const typed = fromUtf8(unhex(f.typed_hex));
		assert.equal(hex(passphraseBytes(typed)), f.nfc_hex, typed);
	}
	for (const w of V.passphrase_nfc_wrapped) {
		const typed = fromUtf8(unhex(w.typed_hex));
		const nfc = typed.normalize('NFC');
		assert.notEqual(typed, nfc);
		// Opens with the text as typed either way, and says when only the
		// as-typed fallback did (a copy wrapped before #228).
		const k = await deriveFor(w.wrapped, typed);
		assert.equal(k.asTyped, w.as_typed);
		assert.equal(hex(await unwrapSecret(w.wrapped, typed)), w.plaintext_hex);
		// Typed in NFC, the new copy opens and the old one doesn't: that is
		// why an old copy is wrapped again after it opens.
		if (w.as_typed) await assert.rejects(unwrapSecret(w.wrapped, nfc), /wrong passphrase/);
		else assert.equal(hex(await unwrapSecret(w.wrapped, nfc)), w.plaintext_hex);
	}
});

test('wrap and unwrap round trip', async () => {
	const secret = new Uint8Array(32).fill(5);
	const w = await wrapSecret(secret, 'pw', { m_cost_kib: 64, t_cost: 1, p_cost: 1 });
	assert.deepEqual(await unwrapSecret(w, 'pw'), secret);
	await assert.rejects(unwrapSecret(w, 'PW'));
});

test('device endorsements and bindings match Rust', () => {
	const pk = unb64(K.member_sign_pubkey);
	for (const [name, bytes] of [
		['device_endorsement', deviceEndorsementSigningBytes],
		['device_name', deviceNameSigningBytes],
		['member_binding', memberBindingSigningBytes]
	] as const) {
		const s = V[name].signed;
		// eslint-disable-next-line @typescript-eslint/no-explicit-any
		assert.equal(hex((bytes as (b: any) => Uint8Array)(s)), V[name].signing_bytes_hex, name);
		// eslint-disable-next-line @typescript-eslint/no-explicit-any
		assert.ok(verifySigned(pk, s, bytes as (b: any) => Uint8Array), name);
	}
});

/** The account keys of the vectors' member, ally A and ally B, from their seeds. */
function account(id: string) {
	// eslint-disable-next-line @typescript-eslint/no-explicit-any
	const a = V.account_keys.find((k: any) => k.account_id === id);
	return accountKeysFromSeed(id, unhex(a.seed_hex));
}

test('format 4 manifests match Rust', () => {
	const member = account(V.ids.member);
	const pk = member.signPk;
	const M = V.manifest_v4;
	const first = M.first.signed as Signed<RecipientManifest>;
	const next = M.next.signed as Signed<RecipientManifest>;
	for (const [m, v] of [
		[first, M.first],
		[next, M.next]
	] as const) {
		assert.equal(m.format, MANIFEST_FORMAT);
		assert.equal(validateManifest(m), null);
		assert.equal(hex(manifestSigningBytes(m)), v.signing_bytes_hex);
		assert.deepEqual(manifestRef(m), { version: m.version, hash: v.hash });
		assert.equal(checkManifest(m, pk, V.ids.instance, V.ids.member), null);
		assert.match(checkManifest(m, pk, V.ids.instance, 'usr_other') ?? '', /different/);
		// Ed25519 is deterministic, so signing again gives Rust's signature.
		const { sig, ...body } = m;
		assert.equal(signWith(member.signSeed, body, manifestSigningBytes).sig, sig);
	}
	// Each ally's keys are their account keys.
	for (const a of first.allies) {
		const k = account(a.ally_id);
		assert.equal(a.sign_pubkey, b64(k.signPk));
		assert.equal(a.enc_pubkey, b64(k.encPk));
	}
	// The next version is linked to the first, and nextManifest builds it.
	assert.equal(next.prev_hash, M.first.hash);
	const { sig: _s, ...nextBody } = next;
	assert.deepEqual(nextManifest(first, first.allies.slice(0, 1), next.issued_at_ms), nextBody);
	assert.ok(hex(manifestSigningBytes(first)).includes('0000000000000001' + '00'.repeat(32)));

	// Every key and name is signed: a false name, a swapped signing key, a
	// relinked list all fail.
	const ally = (i: number, edit: object) => ({
		...first,
		allies: first.allies.map((a, j) => (j === i ? { ...a, ...edit } : a))
	});
	const forged = [
		ally(0, { name: 'Mallory' }),
		ally(1, { sign_pubkey: b64(account(V.ids.member).signPk) }),
		ally(0, { enc_pubkey: first.allies[1].enc_pubkey }),
		{ ...next, prev_hash: M.next.hash }
	];
	for (const f of forged) {
		assert.match(checkManifest(f, pk, V.ids.instance, V.ids.member) ?? '', /signature/);
	}
});

test('formats 1 to 3 and malformed format 4 manifests are refused', () => {
	const m = V.manifest_v4.first.signed as Signed<RecipientManifest>;
	const next = V.manifest_v4.next.signed as Signed<RecipientManifest>;
	for (const format of [1, 2, 3, 5, null, undefined]) {
		const old = { ...m, format: format as unknown as number };
		assert.match(validateManifest(old) ?? '', /unknown format/, String(format));
	}
	const { format: _f, ...unformatted } = m;
	assert.match(
		validateManifest(unformatted as unknown as RecipientManifest) ?? '',
		/unknown format/
	);
	// An ally without a signing key, or without a name (format 1 and 2 shapes).
	const noSign = {
		...m,
		allies: m.allies.map(({ ally_id, enc_pubkey, name }) => ({ ally_id, enc_pubkey, name }))
	};
	assert.match(validateManifest(noSign as unknown as RecipientManifest) ?? '', /no signing key/);
	const noName = {
		...m,
		allies: m.allies.map(({ ally_id, sign_pubkey, enc_pubkey }) => ({
			ally_id,
			sign_pubkey,
			enc_pubkey
		}))
	};
	assert.match(validateManifest(noName as unknown as RecipientManifest) ?? '', /no name/);
	const long = { ...m, allies: m.allies.map((a) => ({ ...a, name: 'é'.repeat(129) })) };
	assert.match(validateManifest(long) ?? '', /too long/);
	assert.match(validateManifest({ ...m, allies: [...m.allies].reverse() }) ?? '', /sorted/);
	assert.match(validateManifest({ ...m, version: 0 }) ?? '', /version/);
	assert.match(
		validateManifest({ ...m, allies: [{ ...m.allies[0], ally_id: m.member_id }] }) ?? '',
		/own ally/
	);
	// prev_hash: required above version 1, refused at 1, and well formed.
	const { prev_hash: _p, ...unlinked } = next;
	assert.match(validateManifest(unlinked) ?? '', /follows/);
	assert.match(validateManifest({ ...m, prev_hash: V.manifest_v4.first.hash }) ?? '', /unexpected/);
	assert.match(validateManifest({ ...next, prev_hash: 'b3:zz' }) ?? '', /malformed prev_hash/);
	// Unusable keys, after the signature (as a device checks them).
	const identity = new Uint8Array(32);
	identity[0] = 1;
	const weak = {
		...m,
		allies: m.allies.map((a, i) => (i ? a : { ...a, sign_pubkey: b64(identity) }))
	};
	assert.match(checkManifestKeys(weak) ?? '', /unusable/);
	const weakEnc = { ...m, member_enc_pubkey: b64(new Uint8Array(32)) };
	assert.match(checkManifestKeys(weakEnc) ?? '', /unusable/);
	assert.equal(checkManifestKeys(m), null);
	// A format 3 document's bytes are never a format 4 one's.
	assert.notEqual(hex(manifestSigningBytes({ ...m, format: 3 })), hex(manifestSigningBytes(m)));
});

test('the next version signs sanitized names, sorted', () => {
	const m = V.manifest_v4.first.signed as Signed<RecipientManifest>;
	const next = nextManifest(
		m,
		[...m.allies].reverse().map((a, i) => ({ ...a, name: i ? a.name : ' Pat\u202e\n Lee ' })),
		0
	);
	assert.equal(next.version, m.version + 1);
	assert.equal(next.issued_at_ms, m.issued_at_ms + 1);
	assert.equal(next.format, MANIFEST_FORMAT);
	assert.equal(next.prev_hash, V.manifest_v4.first.hash);
	assert.equal(validateManifest(next), null);
	assert.ok(!('sig' in next));
	assert.deepEqual(
		next.allies.map((a) => [a.ally_id, a.name]),
		[
			[m.allies[0].ally_id, m.allies[0].name],
			[m.allies[1].ally_id, 'Pat Lee']
		]
	);
});

test('account keys derive from their seed as in Rust', () => {
	for (const a of V.account_keys) {
		const k = accountKeysFromSeed(a.account_id, unhex(a.seed_hex));
		assert.equal(hex(k.signSeed), a.sign_seed_hex);
		assert.equal(hex(k.encSecret), a.enc_secret_hex);
		assert.equal(b64(k.signPk), a.sign_pubkey);
		assert.equal(b64(k.encPk), a.enc_pubkey);
		assert.equal(hex(deriveKey(ACCOUNT_SIGN_KEY_CONTEXT, k.seed)), a.sign_seed_hex);
		assert.equal(hex(deriveKey(ACCOUNT_ENC_KEY_CONTEXT, k.seed)), a.enc_secret_hex);
		// The public keys Rust made verify, and the binding signs again to the same bytes.
		assert.equal(verifyAccountKeys(V.ids.instance, a.account_id, a.public), null);
		const binding = bindAccountKeys(k, V.ids.instance, a.public.enc_binding.endorsed_at_ms);
		assert.deepEqual(binding, a.public.enc_binding);
		const opened = openAccountKeys(unhex(a.seed_hex), V.ids.instance, a.account_id, a.public);
		assert.equal(b64(opened.signPk), a.sign_pubkey);
		wipeAccountKeys(opened);
		assert.ok(opened.signSeed.every((x) => x === 0) && opened.seed.every((x) => x === 0));
	}
	// The safety code two accounts compare is over their signing keys.
	const c = V.account_safety_code;
	assert.equal(safetyCode(unb64(c.a), unb64(c.b)), c.code);
	assert.equal(safetyCode(unb64(c.b), unb64(c.a)), c.code);
});

test('person endorsements match Rust', () => {
	for (const [who, signer] of [
		['by_member', V.ids.member],
		['by_ally', V.ids.ally_a]
	] as const) {
		const e = V.person_endorsement[who];
		const k = account(signer);
		assert.equal(validatePersonEndorsement(e.signed), null);
		assert.equal(hex(personEndorsementSigningBytes(e.signed)), e.signing_bytes_hex);
		assert.ok(verifySigned(k.signPk, e.signed, personEndorsementSigningBytes));
		const again = endorsePerson(
			k,
			V.ids.instance,
			e.signed.subject_id,
			e.signed.subject_sign_pubkey,
			e.signed.endorsed_at_ms
		);
		assert.deepEqual(again, e.signed);
		// Another subject key, time or signer: the signature no longer holds.
		for (const edit of [
			{ subject_sign_pubkey: b64(account(V.ids.ally_b).signPk) },
			{ endorsed_at_ms: e.signed.endorsed_at_ms + 1 },
			{ subject_id: V.ids.ally_b }
		]) {
			assert.ok(!verifySigned(k.signPk, { ...e.signed, ...edit }, personEndorsementSigningBytes));
		}
	}
	const e = V.person_endorsement.by_member.signed;
	assert.match(validatePersonEndorsement({ ...e, subject_id: e.signer_id }) ?? '', /signer/);
	assert.match(validatePersonEndorsement({ ...e, signer_id: 'not an id' }) ?? '', /malformed/);
	assert.match(validatePersonEndorsement({ ...e, instance_id: '' }) ?? '', /malformed/);
	assert.throws(() =>
		endorsePerson(account(V.ids.member), V.ids.instance, V.ids.member, e.subject_sign_pubkey)
	);
});

test('person status matches Rust in every case', () => {
	for (const c of V.person_status) {
		const got = personStatus(
			V.ids.instance,
			c.me,
			unb64(c.my_sign_pubkey),
			c.person,
			c.served,
			c.endorsement
		);
		assert.equal(got, c.status, c.name);
	}
	const ok = V.person_status.find((c: { name: string }) => c.name === 'verified');
	const status = (served: unknown, endorsement: unknown = ok.endorsement) =>
		personStatus(
			V.ids.instance,
			ok.me,
			unb64(ok.my_sign_pubkey),
			ok.person,
			served as AccountPublicKeys,
			endorsement as Signed<PersonEndorsement>
		);
	// No keys, or unusable ones, are bad whatever the endorsement says.
	assert.equal(status(null), 'bad_keys');
	assert.equal(status({ ...ok.served, enc_pubkey: b64(new Uint8Array(32)) }), 'bad_keys');
	assert.equal(status({ ...ok.served, sign_pubkey: 'short' }), 'bad_keys');
	// An endorsement from another instance, or not signed by me.
	assert.equal(status(ok.served, { ...ok.endorsement, instance_id: 'inst_other' }), 'unverified');
	assert.equal(
		status(ok.served, { ...ok.endorsement, sig: V.person_endorsement.by_ally.signed.sig }),
		'unverified'
	);
	assert.equal(status(ok.served, {}), 'unverified');
});

test('key re-wraps match Rust', () => {
	const r = V.key_rewrap_v2;
	assert.equal(hex(keyRewrapSigningBytes(r.signed)), r.signing_bytes_hex);
	const member = account(V.ids.member);
	assert.ok(verifySigned(member.signPk, r.signed, keyRewrapSigningBytes));
	const { sig, ...body } = r.signed;
	assert.equal(signWith(member.signSeed, body, keyRewrapSigningBytes).sig, sig);
	// The wrapped keys are signed as exact text: reformatting breaks it.
	const respaced = { ...r.signed, wrapped_keys: r.signed.wrapped_keys.replace(':', ': ') };
	assert.ok(!verifySigned(member.signPk, respaced, keyRewrapSigningBytes));
	assert.ok(!verifySigned(member.signPk, { ...r.signed, issued_at_ms: 0 }, keyRewrapSigningBytes));
	assert.ok(!verifySigned(account(V.ids.ally_a).signPk, r.signed, keyRewrapSigningBytes));
});

test('wrapped keys from Rust open with the recovery code and the passphrase', async () => {
	const w = V.wrapped_keys;
	const stored = V.account_keys.find(
		(a: { account_id: string }) => a.account_id === w.account_id
	).public;
	const wk = parseWrappedKeys(JSON.stringify(w.wrapped));
	assert.equal(validateWrappedKeys(wk), null);
	assert.ok(hasPassphrase(wk));
	const code: string = w.recovery_code;
	for (const typed of [code, code.toLowerCase().replaceAll('-', ' ')]) {
		const seed = await openRecoveryCopy(wk, typed);
		assert.equal(hex(seed), w.seed_hex);
		wipeAccountKeys(openAccountKeys(seed, V.ids.instance, w.account_id, stored));
	}
	const passphrase = fromUtf8(unhex(w.passphrase_hex));
	assert.notEqual(passphrase, passphrase.normalize('NFC'));
	for (const typed of [passphrase, passphrase.normalize('NFC')]) {
		assert.equal(hex(await openPassphraseCopy(wk, typed)), w.seed_hex);
	}
	await assert.rejects(
		openPassphraseCopy(wk, 'wrong'),
		(e: UnwrapError) => e.reason === 'wrong_passphrase'
	);
	await assert.rejects(openRecoveryCopy(wk, 'not a code'), UnwrapError);
	await assert.rejects(
		openRecoveryCopy(wk, 'ABCD-EFGH-JKMN-PQRS-TVWX-YZ01-2345-6788'),
		(e: UnwrapError) => e.reason === 'wrong_passphrase'
	);
	// Opened under another account's stored keys, the seed is refused.
	const other = V.account_keys[1];
	assert.throws(
		() => openAccountKeys(unhex(w.seed_hex), V.ids.instance, other.account_id, other.public),
		(e: AccountKeyError) => e.reason === 'mismatch'
	);
});

test('key transfers from Rust open, and wait for the digits', () => {
	const t = V.key_transfer;
	const tSecret = unhex(t.t_secret_hex);
	const tPk = encPublicKey(tSecret);
	assert.equal(b64(tPk), t.t_pk);
	assert.equal(keyTransferId(tPk), t.id);
	assert.ok(isKeyTransferId(t.id));
	assert.equal(t.link_fragment, `k=${t.t_pk}`);
	const sealed = unb64(t.sealed);
	assert.equal(hex(sealOpen(sealed, tSecret)), t.payload_hex);
	const opened = openKeyTransfer(tSecret, sealed, V.ids.instance, t.account_id);
	assert.equal(opened.confirm('000000'), null);
	assert.equal(opened.confirm(''), null);
	const seed = opened.confirm(` ${t.check.slice(0, 3)} ${t.check.slice(3)}\n`);
	assert.ok(seed);
	assert.equal(hex(seed), t.seed_hex);
	const stored = V.account_keys.find(
		(a: { account_id: string }) => a.account_id === t.account_id
	).public;
	wipeAccountKeys(openAccountKeys(seed, V.ids.instance, t.account_id, stored));
	opened.forget();
	assert.ok(opened.forgotten);
	assert.equal(opened.confirm(t.check), null);
	// For another instance or account, it opens but is refused.
	assert.throws(
		() => openKeyTransfer(tSecret, sealed, 'inst_other', t.account_id),
		KeyTransferError
	);
	assert.throws(
		() => openKeyTransfer(tSecret, sealed, V.ids.instance, V.ids.ally_a),
		KeyTransferError
	);
	// With another key, it doesn't open.
	assert.throws(
		() => openKeyTransfer(unhex('77'.repeat(32)), sealed, V.ids.instance, t.account_id),
		DecryptError
	);
	// The payload sealKeyTransfer makes is the one Rust pins.
	const mine = sealKeyTransfer(V.ids.instance, t.account_id, tPk, t.check, unhex(t.seed_hex));
	assert.equal(hex(sealOpen(mine, tSecret)), t.payload_hex);
});

test('link proofs from Rust', () => {
	const l = V.link_proof;
	const me = accountKeysFromSeed(l.account_id, unhex(l.seed_hex));
	assert.equal(hex(deriveKey(LINK_PROOF_ROOT_CONTEXT, unhex(l.seed_hex))), l.root_hex);
	for (const purpose of ['enroll', 'invite'] as const) {
		const p = l[purpose];
		const secret = parseLinkSecret(p.text);
		assert.equal(secret.toText(), p.text);
		assert.equal(hex(unb64(secret.nonce)), p.nonce_hex);
		assert.equal(secret.expiresAtMs, l.expires_at_ms);
		assert.equal(hex(unb64(p.text).subarray(24)), p.key_hex);
		// The proof made here is the one Rust makes.
		const mine =
			purpose === 'enroll'
				? secret.enrollProof(V.ids.instance, unb64(p.device_sign_pubkey))
				: secret.inviteProof(V.ids.instance, l.account_id, p.ally_id, unb64(p.ally_sign_pubkey));
		assert.deepEqual(mine, p.proof);
	}
	for (const c of l.status) {
		const got =
			c.purpose === 'enroll'
				? verifyEnrollProof(me, c.instance_id, c.sign_pubkey, c.proof, c.now_ms)
				: verifyInviteProof(
						me,
						c.instance_id,
						c.ally_id,
						c.email,
						c.sign_pubkey,
						c.proof,
						c.now_ms
					);
		assert.equal(got, c.status, c.name);
	}
});

test('passkey copies from Rust open with their PRF output', () => {
	const p = V.passkey_copy;
	const credId = unb64(p.copy.credential_id);
	assert.equal(hex(passkeyCopyAad(V.ids.instance, p.account_id, credId)), p.aad_hex);
	assert.equal(hex(deriveKey(PASSKEY_COPY_KEY_CONTEXT, unhex(p.prf_output_hex))), p.key_hex);
	assert.equal(validatePasskeyCopy(p.copy), null);
	const seed = openPasskeyCopy(p.copy, unhex(p.prf_output_hex), V.ids.instance, p.account_id);
	assert.equal(hex(seed), p.seed_hex);
	// Another PRF output, instance or account doesn't open it.
	for (const [out, inst, acct] of [
		[unhex('6c'.repeat(32)), V.ids.instance, p.account_id],
		[unhex(p.prf_output_hex), 'inst_other', p.account_id],
		[unhex(p.prf_output_hex), V.ids.instance, V.ids.ally_a]
	] as const) {
		assert.throws(
			() => openPasskeyCopy(p.copy, out, inst, acct),
			(e: UnwrapError) => e.reason === 'wrong_passphrase'
		);
	}
	// Moved to another credential, the copy doesn't open either.
	const moved = { ...p.copy, credential_id: b64(utf8('credential-0002')) };
	assert.throws(() =>
		openPasskeyCopy(moved, unhex(p.prf_output_hex), V.ids.instance, p.account_id)
	);
});

test('email addresses are normalised exactly as in Rust', () => {
	assert.ok(V.emails.length > 20);
	for (const v of V.emails as { input_hex: string; output: string | null }[]) {
		// `fromUtf8` drops a leading U+FEFF.
		const input = new TextDecoder('utf-8', { ignoreBOM: true }).decode(unhex(v.input_hex));
		assert.equal(normalizeEmail(input), v.output, JSON.stringify(input));
	}
	assert.equal(normalizeEmail(V.link_proof.invite.typed_email), V.link_proof.invite.email);
});

test('ally names are sanitized exactly as in Rust', () => {
	assert.ok(V.ally_names.length > 10);
	// Inputs are UTF-8 hex: they hold bidi controls.
	for (const v of V.ally_names as { input_hex: string; output: string }[]) {
		const { output } = v;
		const input = fromUtf8(unhex(v.input_hex));
		assert.equal(sanitizeAllyName(input), output, JSON.stringify(input));
		// Stable: sanitizing again changes nothing.
		assert.equal(sanitizeAllyName(output), output);
		assert.ok(utf8(output).length <= MAX_ALLY_NAME_BYTES);
	}
	// A lone surrogate (impossible in Rust strings) becomes U+FFFD, which is
	// what UTF-8 encoding would have signed anyway.
	assert.equal(sanitizeAllyName('a\ud800b'), 'a\ufffdb');
});

test('recovery codes', () => {
	const c = generateRecoveryCode();
	assert.match(c, /^([0-9A-HJKMNP-TV-Z]{4}-){7}[0-9A-HJKMNP-TV-Z]{4}$/);
	assert.notEqual(c, generateRecoveryCode());
	assert.equal(normalizeRecoveryCode(c.toLowerCase().replaceAll('-', ' ')), c);
	assert.equal(
		normalizeRecoveryCode('oooo-iiii-llll-0000-0000-0000-0000-0000'),
		'0000-1111-1111-0000-0000-0000-0000-0000'
	);
	assert.equal(normalizeRecoveryCode('too short'), null);
	assert.equal(normalizeRecoveryCode('UUUU-0000-0000-0000-0000-0000-0000-0000'), null);
});

test('sealing round trips, and Rust opens what the web app sealed', () => {
	const ck = new Uint8Array(32).fill(9);
	assert.deepEqual(sealOpen(sealTo(unb64(K.ally_a_pubkey), ck), unb64(K.ally_a_secret)), ck);
	assert.throws(() => sealTo(new Uint8Array(32), ck), /unusable/);
	const aad = new Uint8Array([1, 2]);
	const item = sealItem(new Uint8Array([7, 7]), aad, [
		{ user_id: V.ids.ally_a, pubkey: unb64(K.ally_a_pubkey) },
		{ user_id: V.ids.member, pubkey: unb64(K.member_enc_pubkey) }
	]);
	assert.deepEqual(
		openItem(item, aad, V.ids.ally_a, unb64(K.ally_a_secret)),
		new Uint8Array([7, 7])
	);
	assert.deepEqual(
		openItem(item, aad, V.ids.member, unb64(K.member_enc_secret)),
		new Uint8Array([7, 7])
	);
});

test('an item sealed to a key its reader replaced is "not shared", not damage', () => {
	const aad = new Uint8Array([1, 2]);
	// Sealed to ally A's old key. A now holds another key (B's, here).
	const item = sealItem(new Uint8Array([7, 7]), aad, [
		{ user_id: V.ids.ally_a, pubkey: unb64(K.ally_a_pubkey) },
		{ user_id: V.ids.member, pubkey: unb64(K.member_enc_pubkey) }
	]);
	const reason = (f: () => unknown) => {
		try {
			f();
		} catch (e) {
			return e instanceof DecryptError ? e.reason : 'other';
		}
		return 'opened';
	};
	assert.equal(
		reason(() => openItem(item, aad, V.ids.ally_a, unb64(K.ally_b_secret))),
		'no_envelope'
	);
	// An envelope that names the reader's key and doesn't open is damage.
	const mine = sealItem(new Uint8Array([7, 7]), aad, [
		{ user_id: V.ids.ally_a, pubkey: unb64(K.ally_b_pubkey) }
	]);
	const broken = {
		...mine,
		envelopes: [{ ...mine.envelopes[0], wrapped_key: b64(new Uint8Array(80)) }]
	};
	assert.equal(
		reason(() => openItem(broken, aad, V.ids.ally_a, unb64(K.ally_b_secret))),
		'decrypt'
	);
	// And the wrong associated data, with the right key, still is.
	assert.equal(
		reason(() => openItem(mine, new Uint8Array([9]), V.ids.ally_a, unb64(K.ally_b_secret))),
		'decrypt'
	);
});

test('group messages match Rust', () => {
	const pk = unb64(K.member_sign_pubkey);
	const seed = unb64(K.member_sign_seed);
	const cf = V.group_message.content_free.signed as Signed<GroupMessage>;
	assert.equal(validateGroupMessage(cf), null);
	assert.equal(hex(groupMessageSigningBytes(cf)), V.group_message.content_free.signing_bytes_hex);
	assert.equal(hex(groupMessageBodyAad(V.ids.instance, cf.item_id)), V.group_message.body_aad_hex);
	const { sig, ...body } = cf;
	assert.equal(signWith(seed, body, groupMessageSigningBytes).sig, sig);
	assert.equal(verifyGroupMessage(pk, { message: cf, body: null }), null);

	// Rust sealed and signed this one: it verifies, and opens for the author
	// and each recipient.
	const s = V.group_message_sealed.sealed as SealedGroupMessage;
	assert.equal(verifyGroupMessage(pk, s), null);
	const text = JSON.parse(V.group_message_sealed.plaintext).text;
	assert.equal(openGroupMessage(s, V.ids.ally_a, unb64(K.ally_a_secret)), text);
	assert.equal(openGroupMessage(s, V.ids.ally_b, unb64(K.ally_b_secret)), text);
	assert.equal(openGroupMessage(s, V.ids.member, unb64(K.member_enc_secret)), text);
});

test('whole-group check-ins and replies match Rust', () => {
	const pk = unb64(K.member_sign_pubkey);
	const seed = unb64(K.member_sign_seed);
	const E = V.group_message_epoch;
	const epochKey = unhex(E.epoch_key_hex);

	// The signed header and the wrap AAD are byte for byte Rust's.
	const cf = E.content_free.signed as Signed<GroupMessage>;
	assert.equal(validateGroupMessage(cf), null);
	assert.equal(cf.epoch, 3);
	assert.equal(hex(groupMessageSigningBytes(cf)), E.content_free.signing_bytes_hex);
	assert.equal(
		hex(groupMessageEpochAad(V.ids.instance, 'fedcba9876543210fedcba9876543210', cf.item_id, 3)),
		E.wrap_aad_hex
	);
	const { sig, ...body } = cf;
	assert.equal(signWith(seed, body, groupMessageSigningBytes).sig, sig);
	assert.equal(verifyGroupMessage(pk, { message: cf, body: null }), null);

	// Rust sealed this check-in: it verifies and opens with the epoch key only.
	const s = E.sealed as SealedGroupMessage;
	assert.equal(verifyGroupMessage(pk, s), null);
	const pt = openGroupMessageWithEpoch(s, epochKey)!;
	assert.deepEqual(parseCheckIn(pt), JSON.parse(E.plaintext));
	assert.throws(() => openGroupMessageWithEpoch(s, new Uint8Array(32).fill(1)), DecryptError);
	assert.throws(() => openGroupMessage(s, V.ids.member, unb64(K.member_enc_secret)));

	// Our own seal round-trips, and a moved or re-epoched copy doesn't open.
	const mine = sealGroupMessageToEpoch(seed, epochKey, body, checkInBytes({ scale: 5 }));
	assert.equal(verifyGroupMessage(pk, mine), null);
	assert.deepEqual(parseCheckIn(openGroupMessageWithEpoch(mine, epochKey)!), { scale: 5 });
	for (const edit of [{ epoch: 4 }, { item_id: 'dddddddddddddddddddddddddddddddd' }]) {
		const moved = { ...mine, message: { ...mine.message, ...edit } };
		assert.throws(() => openGroupMessageWithEpoch(moved, epochKey), DecryptError);
		assert.notEqual(verifyGroupMessage(pk, moved), null);
	}
	// A whole-group message may not name recipients, nor be sealed to people.
	assert.throws(() =>
		sealGroupMessageToEpoch(
			seed,
			epochKey,
			{ ...body, recipients: [{ user_id: V.ids.ally_a, enc_pubkey: K.ally_a_pubkey }] },
			null
		)
	);
	assert.throws(() => sealGroupMessage(seed, unb64(K.member_enc_pubkey), body, 'x'));

	// A reply signs the check-in it answers.
	const R = V.group_message_reply.signed as Signed<GroupMessage>;
	assert.equal(validateGroupMessage(R), null);
	assert.equal(hex(groupMessageSigningBytes(R)), V.group_message_reply.signing_bytes_hex);
	assert.equal(verifyGroupMessage(pk, { message: R, body: null }), null);
	const moved = { ...R, parent_id: 'eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee' };
	assert.notEqual(verifyGroupMessage(pk, { message: moved, body: null }), null);
	const { parent_id: _p, ...orphan } = R;
	assert.notEqual(validateGroupMessage(orphan as Signed<GroupMessage>), null);
});

test('check-in answers are limited', () => {
	assert.throws(() => checkInBytes({ scale: 0 as 1 }));
	assert.throws(() => checkInBytes({ scale: 3, ask: '  ' }));
	assert.throws(() => checkInBytes({ scale: 3, went_well: 'x'.repeat(501) }));
	assert.deepEqual(parseCheckIn(checkInBytes({ scale: 3, ask: 'a call' })), {
		scale: 3,
		ask: 'a call'
	});
});

test('forged and altered group messages are refused', () => {
	const pk = unb64(K.member_sign_pubkey);
	const s = V.group_message_sealed.sealed as SealedGroupMessage;
	// Signed by someone else (an operator holding only public keys can't do
	// better than this): the same message with another key's signature.
	const mallory = new Uint8Array(32).fill(0x99);
	const { sig: _sig, ...header } = s.message;
	const forged = { ...s, message: signWith(mallory, header, groupMessageSigningBytes) };
	assert.match(verifyGroupMessage(pk, forged) ?? '', /signature/);
	// Any edit to the signed header.
	for (const change of [
		{ issued_at_ms: header.issued_at_ms + 1 },
		{ group_id: null },
		{ kind: 'proposal_note' as const },
		{ author_id: 'usr_someone' },
		{ recipients: header.recipients.slice(1) }
	]) {
		const m = { ...s, message: { ...s.message, ...change } };
		assert.notEqual(verifyGroupMessage(pk, m), null, JSON.stringify(change));
	}
	// A swapped body, a dropped author copy, a garbage signature.
	const other = sealGroupMessage(
		unb64(K.member_sign_seed),
		unb64(K.member_enc_pubkey),
		{ ...header, item_id: 'bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb' },
		'another message'
	);
	assert.match(verifyGroupMessage(pk, { ...s, body: other.body }) ?? '', /signed/);
	assert.notEqual(
		verifyGroupMessage(pk, {
			...s,
			body: { ...s.body!, envelopes: s.body!.envelopes.filter((e) => e.recipient !== V.ids.member) }
		}),
		null
	);
	assert.notEqual(verifyGroupMessage(pk, { ...s, message: { ...s.message, sig: 'AAAA' } }), null);
	// A body moved to another item doesn't open there.
	const moved = { ...other, message: { ...other.message, item_id: s.message.item_id } };
	assert.throws(() => openGroupMessage(moved, V.ids.ally_a, unb64(K.ally_a_secret)));
	// No envelope for a stranger.
	assert.throws(
		() => openGroupMessage(s, 'usr_stranger', unb64(K.ally_a_secret)),
		(e: unknown) => e instanceof DecryptError && e.reason === 'no_envelope'
	);
});

test('sealing a group message checks its limits', () => {
	const seed = unb64(K.member_sign_seed);
	const base = {
		instance_id: V.ids.instance,
		group_id: null,
		item_id: 'cccccccccccccccccccccccccccccccc',
		kind: 'reach_out' as const,
		author_id: V.ids.member,
		issued_at_ms: 1,
		recipients: [{ user_id: V.ids.ally_a, enc_pubkey: K.ally_a_pubkey }]
	};
	const enc = unb64(K.member_enc_pubkey);
	assert.equal(sealGroupMessage(seed, enc, base, null).body, null);
	assert.throws(() => sealGroupMessage(seed, enc, base, ' '), /characters/);
	assert.throws(() => sealGroupMessage(seed, enc, base, 'x'.repeat(501)), /characters/);
	assert.ok(sealGroupMessage(seed, enc, base, 'é'.repeat(500)).body);
	assert.throws(() => sealGroupMessage(seed, enc, { ...base, recipients: [] }, null), /recipients/);
	const many = Array.from({ length: 33 }, (_, i) => ({
		user_id: `usr_${String(i).padStart(3, '0')}`,
		enc_pubkey: K.ally_a_pubkey
	}));
	assert.throws(() => sealGroupMessage(seed, enc, { ...base, recipients: many }, null), /many/);
	assert.throws(
		() => sealGroupMessage(seed, enc, { ...base, kind: 'join_request_note' }, 'hi'),
		/group/
	);
});
