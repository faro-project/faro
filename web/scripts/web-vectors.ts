// Writes the `from_web` section of crates/faro-crypto/tests/data/web-vectors.json:
// secrets wrapped and structures signed by the web app's crypto code, which
// the Rust test `web_vectors` then opens and verifies. Run `npm run vectors`
// after changing web/src/lib/crypto, then `cargo test -p faro-crypto --test web_vectors`.
//
// The web app is one account here (`usr_web01`, seed 0x66…): everything in
// `from_web` is signed with that account's signing key (`sign_pubkey`).

import { readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { b64, fromUtf8, hex, unb64, unhex, utf8 } from '../src/lib/crypto/bytes.ts';
import {
	accountKeysFromSeed,
	accountPublicKeys,
	bindAccountKeys,
	endorsePerson
} from '../src/lib/crypto/account.ts';
import {
	checkInBytes,
	sealGroupMessage,
	sealGroupMessageToEpoch
} from '../src/lib/crypto/group.ts';
import { encPublicKey, sign } from '../src/lib/crypto/keys.ts';
import { makeLinkSecret, type LinkPurpose } from '../src/lib/crypto/link-proof.ts';
import { deriveWrapKey, wrapSecret, wrapWithKey } from '../src/lib/crypto/passphrase.ts';
import {
	ART_ENGRAVINGS_NO_CHRIST,
	blockListRef,
	blockListSigningBytes,
	blockScreenSigningBytes,
	deviceEndorsementSigningBytes,
	keyRewrapSigningBytes,
	MANIFEST_FORMAT,
	manifestRef,
	manifestSigningBytes,
	nextBlockList,
	nextManifest,
	sealBlockList,
	sealBlockListWithScreen,
	signWith
} from '../src/lib/crypto/proto.ts';
import {
	emptyRoster,
	groupSafetyCode,
	prepareEntries,
	sealEpochKey,
	signSnapshot,
	type RosterChange
} from '../src/lib/crypto/roster.ts';
import { sealKeyTransfer } from '../src/lib/crypto/transfer.ts';
import { sealPasskeyCopy, wrappedKeysJson, wrapSeed } from '../src/lib/crypto/wrapped.ts';

const path = join(import.meta.dirname, '../../crates/faro-crypto/tests/data/web-vectors.json');
const v = JSON.parse(readFileSync(path, 'utf8'));
const cheap = { m_cost_kib: 256, t_cost: 2, p_cost: 1 };
const ids = v.ids;
const memberEnc = v.keys.member_enc_pubkey;

// The web app's account: its seed, and the keys derived from it.
const WEB = 'usr_web01';
const accountSeed = new Uint8Array(32).fill(0x66);
const account = accountKeysFromSeed(WEB, accountSeed);
const seed = account.signSeed;
const pk = account.signPk;
const webPublic = accountPublicKeys(account, ids.instance, 1_790_000_000_000);

/** A Rust vector account's public keys, by id. */
function rustAccount(id: string): { sign_pubkey: string; enc_pubkey: string } {
	return v.account_keys.find((a: { account_id: string }) => a.account_id === id);
}

// The web account's first recipient list, then the next with two allies
// (their account keys) and display names as the instance stores them,
// sanitized by `nextManifest`. Rust checks it verifies and that its own
// sanitizer makes the same names. Then the version after that.
const first = signWith(
	seed,
	{
		format: MANIFEST_FORMAT,
		instance_id: ids.instance,
		member_id: WEB,
		version: 1,
		issued_at_ms: 1_790_000_000_000,
		member_enc_pubkey: b64(account.encPk),
		allies: []
	},
	manifestSigningBytes
);
const rawNames = [' Zoe\u0308\u202e  Smith\n', '\u200f\u{1F64F} Lee\u0000'];
const manifestV4 = signWith(
	seed,
	nextManifest(
		first,
		[ids.ally_a, ids.ally_b].map((id, i) => ({
			ally_id: id,
			sign_pubkey: rustAccount(id).sign_pubkey,
			enc_pubkey: rustAccount(id).enc_pubkey,
			name: rawNames[i]
		})),
		1_790_000_000_500
	),
	manifestSigningBytes
);
const manifestV4Next = signWith(
	seed,
	nextManifest(manifestV4, manifestV4.allies.slice(1), 1_790_000_000_600),
	manifestSigningBytes
);

// Secrets wrapped one at a time (§4.3), one with an extra field (Rust
// must ignore it), and two under one derivation.
const secret = new Uint8Array(32).fill(0x12);
const withExtra = {
	...(await wrapSecret(secret, 'web passphrase', cheap)),
	note: 'extra fields are ignored'
};
const recoveryCode = 'ABCD-EFGH-JKMN-PQRS-TVWX-YZ01-2345-6789';
// A passphrase typed decomposed (#228), which must be wrapped under its NFC
// form: the same text as the Rust vectors use.
const nfdTyped = fromUtf8(
	unhex((v.passphrase_nfc_wrapped as { typed_hex: string }[])[0].typed_hex)
);
const nfdSecret = new Uint8Array(32).fill(0x5a);
const k = await deriveWrapKey('shared derivation', cheap);
const s1 = new Uint8Array(32).fill(0x21);
const s2 = new Uint8Array(32).fill(0x31);

// The web account's wrapped keys (§4.3): its seed under the recovery code
// and under the decomposed passphrase (as its NFC form).
const wrappedKeys = await wrapSeed(accountSeed, recoveryCode, nfdTyped, cheap);

// A key transfer sealed here to a new device's one-use key (§4.4).
const tSecret = new Uint8Array(32).fill(0x5b);
const transferCheck = '314159';
const transferSealed = sealKeyTransfer(
	ids.instance,
	WEB,
	encPublicKey(tSecret),
	transferCheck,
	accountSeed
);

// An enrollment and an invitation link made here, and the proofs a device
// and ally A make with them (§5.3).
const linkExpires = 1_790_000_600_000;
const linkFor = (purpose: LinkPurpose) =>
	makeLinkSecret(account, purpose, ids.instance, linkExpires, linkExpires - 600_000);
const linkEmail = 'Web.Ally@Example.org';
const enrollLink = linkFor('enroll');
const inviteLink = linkFor({ invite: linkEmail });
const linkDevicePk = v.link_proof.enroll.device_sign_pubkey;
const linkAllyPk = rustAccount(ids.ally_a).sign_pubkey;

// A passkey copy made here from a PRF output (§4.3).
const prfOutput = new Uint8Array(32).fill(0x6c);
const passkeyCopy = sealPasskeyCopy(
	accountSeed,
	prfOutput,
	ids.instance,
	WEB,
	utf8('web-credential-01'),
	new Uint8Array(32).fill(0x7d),
	'Laptop ✓',
	1_790_000_400_000
);

const msg = utf8('signed by the web app');
// A reach out sealed and signed here, to both allies.
const messageText = 'Sealed in the browser: can someone call me? ✓';
const groupMessage = sealGroupMessage(
	seed,
	unb64(memberEnc),
	{
		instance_id: ids.instance,
		group_id: 'fedcba9876543210fedcba9876543210',
		item_id: 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa',
		kind: 'reach_out',
		author_id: ids.member,
		issued_at_ms: 1_790_000_600_000,
		recipients: [
			{ user_id: ids.ally_b, enc_pubkey: v.keys.ally_b_pubkey },
			{ user_id: ids.ally_a, enc_pubkey: v.keys.ally_a_pubkey }
		]
	},
	messageText
);
// A check-in to the whole group, sealed here with an epoch key.
const checkIn = { scale: 2 as const, was_hard: 'Sealed in the browser ✓', ask: 'A call' };
const epochKey = new Uint8Array(32).fill(0x5a);
const wholeGroup = sealGroupMessageToEpoch(
	seed,
	epochKey,
	{
		instance_id: ids.instance,
		group_id: 'fedcba9876543210fedcba9876543210',
		item_id: 'bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb',
		kind: 'check_in',
		author_id: ids.member,
		issued_at_ms: 1_790_000_700_000,
		recipients: [],
		epoch: 3
	},
	checkInBytes(checkIn)
);
// A private reply to a check-in, to ally A.
const replyText = 'Proud of you. Calling Sunday ✓';
const reply = sealGroupMessage(
	seed,
	unb64(memberEnc),
	{
		instance_id: ids.instance,
		group_id: 'fedcba9876543210fedcba9876543210',
		item_id: 'cccccccccccccccccccccccccccccccc',
		kind: 'check_in_reply',
		author_id: ids.member,
		issued_at_ms: 1_790_000_800_000,
		recipients: [{ user_id: ids.ally_a, enc_pubkey: v.keys.ally_a_pubkey }],
		parent_id: 'aaaaaaaaaaaaaaaabbbbbbbbbbbbbbbb'
	},
	replyText
);
// A member's first block list and the next one, as the Blocking page signs
// them, and the second sealed to the Rust device's inbox key and to the
// member.
const blockIds = { instance_id: ids.instance, member_id: ids.member };
const blockList = signWith(
	seed,
	nextBlockList(
		null,
		{
			delay_secs: 86_400,
			categories: ['adult'],
			sites: ['xn--bcher-kva.example', 'example.com'],
			allowed: []
		},
		blockIds,
		1_790_001_100_000
	),
	blockListSigningBytes
);
const blockListV2 = signWith(
	seed,
	nextBlockList(
		blockList,
		{
			delay_secs: 0,
			categories: ['gambling', 'adult'],
			sites: ['example.com'],
			allowed: ['work.example.org']
		},
		blockIds,
		1_790_001_200_000
	),
	blockListSigningBytes
);
const blockListSealed = sealBlockList(blockListV2, [
	{ user_id: ids.device, pubkey: unb64(v.keys.device_inbox_pubkey) },
	{ user_id: ids.member, pubkey: unb64(memberEnc) }
]);
// The member's block screen for the second list, and that list sealed with
// it (PROTOCOL.md §12.6).
const blockScreen = signWith(
	seed,
	{
		...blockIds,
		list_version: blockListV2.version,
		list_hash: blockListRef(blockListV2).hash,
		passage: 'God is faithful; He will not let you be tempted beyond what you can bear.',
		reference: '1 Corinthians 10:13',
		source: 'BSB',
		art: ART_ENGRAVINGS_NO_CHRIST
	},
	blockScreenSigningBytes
);
const blockListSealedWithScreen = sealBlockListWithScreen(blockListV2, blockScreen, [
	{ user_id: ids.device, pubkey: unb64(v.keys.device_inbox_pubkey) },
	{ user_id: ids.member, pubkey: unb64(memberEnc) }
]);
v.from_web = {
	comment: 'Written by web/scripts/web-vectors.ts (npm run vectors); checked by the Rust test.',
	sign_pubkey: b64(pk),
	msg_hex: hex(msg),
	sig: b64(sign(seed, msg)),
	wrapped: [
		{ passphrase: 'web passphrase', plaintext_hex: hex(secret), wrapped: withExtra },
		{ passphrase: 'shared derivation', plaintext_hex: hex(s1), wrapped: wrapWithKey(s1, k) },
		{ passphrase: 'shared derivation', plaintext_hex: hex(s2), wrapped: wrapWithKey(s2, k) }
	],
	passphrase_nfc_wrapped: {
		typed_hex: hex(utf8(nfdTyped)),
		plaintext_hex: hex(nfdSecret),
		wrapped: await wrapSecret(nfdSecret, nfdTyped, cheap)
	},
	manifest_v4: manifestV4,
	manifest_v4_raw_names_hex: rawNames.map((n) => hex(utf8(n))),
	manifest_v4_next: manifestV4Next,
	device_endorsement: signWith(
		seed,
		{
			instance_id: ids.instance,
			member_id: WEB,
			device_id: ids.device,
			device_sign_pubkey: v.keys.device_sign_pubkey,
			endorsed_at_ms: 1_790_000_100_000,
			min_manifest: manifestRef(manifestV4Next)
		},
		deviceEndorsementSigningBytes
	),
	member_binding: bindAccountKeys(account, ids.instance, 1_790_000_000_000),
	person_endorsement: endorsePerson(
		account,
		ids.instance,
		ids.ally_a,
		rustAccount(ids.ally_a).sign_pubkey,
		1_790_000_200_000
	),
	key_rewrap_v2: signWith(
		seed,
		{
			instance_id: ids.instance,
			account_id: WEB,
			sign_pubkey: b64(pk),
			issued_at_ms: 1_790_000_300_000,
			wrapped_keys: wrappedKeysJson(wrappedKeys)
		},
		keyRewrapSigningBytes
	),
	wrapped_keys: {
		account_id: WEB,
		public: webPublic,
		wrapped: wrappedKeys,
		recovery_code: recoveryCode,
		seed_hex: hex(accountSeed),
		passphrase_hex: hex(utf8(nfdTyped))
	},
	key_transfer: {
		account_id: WEB,
		t_secret_hex: hex(tSecret),
		sealed: b64(transferSealed),
		check: transferCheck,
		seed_hex: hex(accountSeed)
	},
	link_proof: {
		account_id: WEB,
		seed_hex: hex(accountSeed),
		cases: [
			{
				purpose: 'enroll',
				text: enrollLink.toText(),
				instance_id: ids.instance,
				sign_pubkey: linkDevicePk,
				proof: enrollLink.enrollProof(ids.instance, unb64(linkDevicePk)),
				now_ms: linkExpires
			},
			{
				purpose: 'invite',
				text: inviteLink.toText(),
				instance_id: ids.instance,
				ally_id: ids.ally_a,
				email: linkEmail,
				sign_pubkey: linkAllyPk,
				proof: inviteLink.inviteProof(ids.instance, WEB, ids.ally_a, unb64(linkAllyPk)),
				now_ms: linkExpires
			}
		]
	},
	passkey_copy: {
		account_id: WEB,
		copy: passkeyCopy,
		prf_output_hex: hex(prfOutput),
		seed_hex: hex(accountSeed)
	},
	group_message: {
		sealed: groupMessage,
		plaintext: JSON.stringify({ text: messageText })
	},
	group_message_epoch: {
		sealed: wholeGroup,
		epoch_key_hex: hex(epochKey),
		plaintext: JSON.stringify(checkIn)
	},
	group_message_reply: {
		sealed: reply,
		plaintext: JSON.stringify({ text: replyText })
	},
	block_list: blockList,
	block_list_v2: blockListV2,
	block_list_sealed: blockListSealed,
	block_screen: blockScreen,
	block_list_sealed_with_screen: blockListSealedWithScreen
};
// A roster log signed by the web app: its creator (the web account) and
// ally A join, then ally B joins and ally A leaves, then a pure rotation;
// its snapshot; and the last epoch key sealed to ally A. Everyone has a
// signing key (their account's); the encryption keys are the Rust vectors'
// fixed ones, so Rust can open the sealed key with ally A's.
const webGroup = 'web-group-01';
let roster = emptyRoster(ids.instance, webGroup);
const steps: RosterChange[][] = [
	[
		{
			kind: 'join',
			user_id: ids.ally_a,
			role: 'participant',
			enc_pubkey: v.keys.ally_a_pubkey,
			sign_pubkey: rustAccount(ids.ally_a).sign_pubkey
		},
		{
			kind: 'join',
			user_id: WEB,
			role: 'facilitator',
			enc_pubkey: b64(account.encPk),
			sign_pubkey: b64(pk)
		}
	],
	[
		{ kind: 'leave', user_id: ids.ally_a },
		{
			kind: 'join',
			user_id: ids.ally_b,
			role: 'participant',
			enc_pubkey: v.keys.ally_b_pubkey,
			sign_pubkey: rustAccount(ids.ally_b).sign_pubkey
		}
	],
	[]
];
const rosterEntries = [];
let lastKey: Uint8Array | null = null;
for (const [i, changes] of steps.entries()) {
	const r = prepareEntries(roster, changes, WEB, seed, {
		now: 1_790_000_700_000 + i,
		rotate: true
	});
	roster = r.state;
	for (const e of r.entries) {
		rosterEntries.push(e.entry);
		lastKey = e.epochKey;
	}
}
// Ally A left, so seal the last key to them by hand: the vector only needs
// a box Rust can open.
const sealedForA = sealEpochKey(lastKey!, [
	{
		user_id: ids.ally_a,
		role: 'participant',
		enc_pubkey: v.keys.ally_a_pubkey,
		sign_pubkey: rustAccount(ids.ally_a).sign_pubkey
	}
])[0].sealed_key;
v.from_web.roster = {
	group_id: webGroup,
	entries: rosterEntries,
	snapshot: signSnapshot(roster, WEB, seed, 1_790_000_800_000),
	epoch_key_hex: hex(lastKey!),
	sealed_epoch_key: sealedForA,
	safety_code: groupSafetyCode(ids.instance, webGroup, {
		seq: roster.next_seq - 1,
		hash: roster.head
	})
};

writeFileSync(path, JSON.stringify(v, null, 2) + '\n');
console.log(`wrote from_web to ${path}`);
