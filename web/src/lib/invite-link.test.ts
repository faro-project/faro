// The private invitation link is put together in the member's browser: the
// server's `invite_url` supplies only the address and the token. Run with
// `npm test`.

import assert from 'node:assert/strict';
import { test } from 'node:test';
import { accountKeysFromSeed } from './crypto/account.ts';
import { b64 } from './crypto/bytes.ts';
import { makeLinkSecret } from './crypto/link-proof.ts';
import { buildInviteLink, invitePrivate, parseInviteFragment } from './invite-link.ts';

const ORIGIN = 'https://faro.example.org';
const TOKEN = 'AbCdEfGhIjKlMnOpQrStUvWxYz0123456789-_AbCdE';
const keys = accountKeysFromSeed('usr_member', new Uint8Array(32).fill(1));
const own = {
	s: makeLinkSecret(keys, { invite: 'pat@example.org' }, 'inst_a', 2_000, 1_000).toText(),
	m: b64(keys.signPk)
};
const url = `${ORIGIN}/invite#token=${TOKEN}`;

test('adds the secret and the key to the fragment, and reads them back', () => {
	const link = buildInviteLink(ORIGIN, url, own);
	assert.equal(link, `${ORIGIN}/invite#token=${TOKEN}&s=${own.s}&m=${own.m}`);
	const u = new URL(link);
	// Nothing of it is in the part a browser sends.
	assert.equal(u.search, '');
	assert.equal(u.pathname, '/invite');
	assert.deepEqual(parseInviteFragment(u.hash), { token: TOKEN, own });
	// Under a path prefix.
	assert.equal(
		buildInviteLink(ORIGIN, `${ORIGIN}/faro/invite#token=${TOKEN}`, own),
		`${ORIGIN}/faro/invite#token=${TOKEN}&s=${own.s}&m=${own.m}`
	);
});

test('refuses anything but a plain invitation link on this origin', () => {
	for (const bad of [
		'',
		'garbage',
		`${ORIGIN}/invite`,
		`${ORIGIN}/invite#`,
		`https://evil.example/invite#token=${TOKEN}`,
		`http://faro.example.org/invite#token=${TOKEN}`,
		`https://faro.example.org:8443/invite#token=${TOKEN}`,
		`https://u:p@faro.example.org/invite#token=${TOKEN}`,
		`javascript:alert(1)#token=${TOKEN}`,
		// Another page, or a query a server would see.
		`${ORIGIN}/invites#token=${TOKEN}`,
		`${ORIGIN}/xinvite#token=${TOKEN}`,
		`${ORIGIN}/invite/#token=${TOKEN}`,
		`${ORIGIN}//invite#token=${TOKEN}`,
		`${ORIGIN}/%69nvite#token=${TOKEN}`,
		`${ORIGIN}/invite?x=1#token=${TOKEN}`,
		`${ORIGIN}/invite?#token=${TOKEN}`,
		// An `s` or an `m` of the server's, or anything else in the fragment.
		`${url}&s=${own.s}`,
		`${url}&m=${own.m}`,
		`${url}&s=${own.s}&m=${own.m}`,
		`${ORIGIN}/invite#s=${own.s}&token=${TOKEN}`,
		`${url}&token=${TOKEN}`,
		`${url}&x=1`,
		`${url}#m=${own.m}`,
		`${url} `,
		`${ORIGIN}/invite#t=${TOKEN}`,
		`${ORIGIN}/invite#token=${TOKEN.slice(1)}`,
		`${ORIGIN}/invite#token=${TOKEN}A`,
		`${ORIGIN}/invite#token=${TOKEN.slice(1)}%41`
	]) {
		assert.throws(() => buildInviteLink(ORIGIN, bad, own), /unexpected invitation link/, bad);
	}
});

test("refuses a part of its own that isn't in form, and never repeats it", () => {
	for (const bad of [
		{ ...own, s: own.s.slice(1) },
		{ ...own, s: `${own.s}&` },
		{ ...own, m: own.m.slice(1) },
		{ ...own, m: '' }
	]) {
		assert.throws(
			() => buildInviteLink(ORIGIN, url, bad),
			(e) => e instanceof Error && !e.message.includes(own.s.slice(1, 20))
		);
	}
});

test('a link counts as private only with one good secret and one good key', () => {
	const t = `#token=${TOKEN}`;
	assert.deepEqual(parseInviteFragment(t), { token: TOKEN, own: null });
	assert.deepEqual(parseInviteFragment(''), { token: '', own: null });
	assert.deepEqual(parseInviteFragment(`#m=${own.m}&token=${TOKEN}&s=${own.s}`), {
		token: TOKEN,
		own
	});
	for (const rest of [
		`&s=${own.s}`,
		`&m=${own.m}`,
		`&s=${own.s}&s=${own.s}&m=${own.m}`,
		`&s=${own.s}&m=${own.m}&m=${own.m}`,
		// Cut short in copying.
		`&s=${own.s}&m=${own.m.slice(0, -3)}`,
		`&s=${own.s.slice(0, -1)}&m=${own.m}`,
		`&s=${'!'.repeat(75)}&m=${own.m}`
	]) {
		assert.deepEqual(parseInviteFragment(t + rest), { token: TOKEN, own: null }, rest);
	}
	assert.equal(invitePrivate(undefined, own.m), null);
	assert.equal(invitePrivate(own.s, 5), null);
});
