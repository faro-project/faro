// Link proofs (docs/PROTOCOL.md §5.3): how a member's client knows that a
// device's or an ally's key came from someone who held the link it made,
// with no code compared. A port of `faro_crypto::link_proof`.
//
// The member's client makes a secret for each link from its own account
// seed (`makeLinkSecret`) and puts it into the link. The instance is never
// sent it: keep it out of every request, log and stored value the instance
// can read. Whoever redeems the link parses the secret (`parseLinkSecret`)
// and MACs a statement naming their own signing key
// (`LinkSecret.enrollProof`, `LinkSecret.inviteProof`). The member's client
// makes the secret again from its seed and what the proof echoes, and checks
// the MAC (`verifyEnrollProof`, `verifyInviteProof`).
//
//   root = BLAKE3-derive-key("faro link proof root v1", account seed)
//   k    = BLAKE3-keyed(root, input)
//     enroll: input = Canonical("faro/link-secret/v1").str("enroll")
//               .str(instance_id).str(account_id)
//               .fixed(nonce).i64(expires_at_ms)
//     invite: input = Canonical("faro/link-secret/v1").str("invite")
//               .str(instance_id).str(account_id).str(invited_email)
//               .fixed(nonce).i64(expires_at_ms)
//   link = base64url(nonce ‖ expires_at_ms (8 bytes, big-endian) ‖ k)
//   tag  = BLAKE3-keyed(k, statement)
//     enroll: Canonical("faro/enroll-proof/v1").str(instance_id)
//               .fixed(device_sign_pubkey)
//     invite: Canonical("faro/invite-proof/v1").str(instance_id)
//               .str(member_id).str(ally_id).fixed(ally_sign_pubkey)
//
// An invitation's secret names the address it was made for, as the instance
// normalises it (email.ts). So a proof made with the link sent to one person
// is worth nothing for anyone else who waits, whoever serves it.

import { blake3 } from '@noble/hashes/blake3.js';
import { deriveKey, SEED_LEN, type AccountKeys } from './account.ts';
import { b64, concat, equal, randomBytes, unb64, unb64Fixed, wipe, type Bytes } from './bytes.ts';
import { Canonical } from './canonical.ts';
import { normalizeEmail } from './email.ts';

const TAG_LINK_SECRET = 'faro/link-secret/v1';
const TAG_ENROLL_PROOF = 'faro/enroll-proof/v1';
const TAG_INVITE_PROOF = 'faro/invite-proof/v1';
/** The `BLAKE3-derive-key` context of the key every link secret is made with. */
export const LINK_PROOF_ROOT_CONTEXT = 'faro link proof root v1';

/** How long after its link expired an enrollment proof still counts. */
export const ENROLL_PROOF_GRACE_MS = 24 * 60 * 60 * 1000;
/** How long after its link expired an invitation proof still counts. */
export const INVITE_PROOF_GRACE_MS = 7 * 24 * 60 * 60 * 1000;

const NONCE_LEN = 16;
const KEY_LEN = 32;
/** Bytes in a link secret: the nonce, the expiry and the key. */
export const LINK_SECRET_LEN = NONCE_LEN + 8 + KEY_LEN;
/** Characters of a link secret in a link. */
export const LINK_SECRET_TEXT_LEN = 75;

/**
 * What a link is for: a device, or the person with an address (normalised
 * here). A secret made for one is worth nothing for another.
 */
export type LinkPurpose = 'enroll' | { invite: string };

/**
 * `faro_proto::api::LinkProof`: proof that whoever redeemed a link held its
 * secret, naming their own key. Nothing in it is secret.
 */
export interface LinkProof {
	/** The link's nonce, echoed: 16 bytes, base64url. */
	nonce: string;
	/** The link's expiry, echoed. */
	expires_at_ms: number;
	/** 32 bytes, base64url. */
	tag: string;
}

/**
 * What a member's client may take a proof for. Only `valid` stands in for a
 * comparison; after either of the others the member compares the fingerprint
 * or the safety code, as without a proof.
 *
 * * `valid`: someone who held the link named exactly this key, in time.
 * * `expired`: the proof is right, but the link expired longer ago than the
 *   grace.
 * * `invalid`: there is no proof, or it is not for this account, link,
 *   purpose or key.
 */
export type LinkProofStatus = 'valid' | 'expired' | 'invalid';

/** The account keys this module needs: whose they are, and the seed. */
type LinkKeys = Pick<AccountKeys, 'userId' | 'seed'>;

const isExpiry = (v: unknown): v is number => Number.isSafeInteger(v) && (v as number) >= 1;

/**
 * The secret in a link. The client that made the link and whoever holds the
 * link have it; the instance must not.
 */
export class LinkSecret {
	#nonce: Bytes;
	#k: Bytes;
	/** When the link expires, as the client that made it chose. */
	readonly expiresAtMs: number;

	/** Use `makeLinkSecret` or `parseLinkSecret`. The bytes are kept, not copied. */
	constructor(nonce: Bytes, expiresAtMs: number, k: Bytes) {
		this.#nonce = nonce;
		this.expiresAtMs = expiresAtMs;
		this.#k = k;
	}

	/**
	 * The nonce every proof made with this secret echoes (`LinkProof.nonce`,
	 * base64url), by which the member's client recognises its own link. Not
	 * secret.
	 */
	get nonce(): string {
		return b64(this.#nonce);
	}

	/** The secret as it goes into a link (`s`), `LINK_SECRET_TEXT_LEN` characters. */
	toText(): string {
		const bytes = concat(this.#nonce, expiryBytes(this.expiresAtMs), this.#key());
		try {
			return b64(bytes);
		} finally {
			wipe(bytes);
		}
	}

	/**
	 * The device's proof (`EnrollRequest.link_proof`): whoever held this
	 * enrollment link has the signing key `deviceSignPk`.
	 */
	enrollProof(instanceId: string, deviceSignPk: Uint8Array): LinkProof {
		return this.#prove(enrollStatement(instanceId, deviceSignPk));
	}

	/**
	 * The ally's proof: whoever held this invitation link is the account
	 * `allyId`, with the signing key `allySignPk`, answering `memberId`'s link.
	 */
	inviteProof(
		instanceId: string,
		memberId: string,
		allyId: string,
		allySignPk: Uint8Array
	): LinkProof {
		return this.#prove(inviteStatement(instanceId, memberId, allyId, allySignPk));
	}

	/** Overwrite the secret. It can't be used afterwards. */
	forget() {
		wipe(this.#k);
		this.#k = new Uint8Array(0);
	}

	#key(): Bytes {
		if (this.#k.length !== KEY_LEN) throw new Error('link secret: forgotten');
		return this.#k;
	}

	#prove(statement: Uint8Array): LinkProof {
		return {
			nonce: this.nonce,
			expires_at_ms: this.expiresAtMs,
			tag: b64(blake3(statement, { key: this.#key() }))
		};
	}
}

function expiryBytes(ms: number): Bytes {
	const b = new Uint8Array(8);
	new DataView(b.buffer).setBigInt64(0, BigInt(ms));
	return b;
}

/**
 * `LinkSecret::parse`: read the `s` of a link, exactly
 * `LINK_SECRET_TEXT_LEN` characters of unpadded base64url with an expiry
 * from 1 to 2^53 - 1. Nothing is trimmed, and the expiry isn't checked
 * against the clock: the instance says whether the link still works. Throws
 * on anything else, never repeating the text.
 */
export function parseLinkSecret(text: string): LinkSecret {
	const bad = () => new Error('malformed link secret');
	if (typeof text !== 'string' || text.length !== LINK_SECRET_TEXT_LEN) throw bad();
	let bytes: Bytes;
	try {
		bytes = unb64(text);
	} catch {
		throw bad();
	}
	try {
		if (bytes.length !== LINK_SECRET_LEN) throw bad();
		const expires = Number(new DataView(bytes.buffer).getBigInt64(NONCE_LEN));
		if (!isExpiry(expires)) throw bad();
		return new LinkSecret(bytes.slice(0, NONCE_LEN), expires, bytes.slice(NONCE_LEN + 8));
	} finally {
		wipe(bytes);
	}
}

function fixedKey(pk: Uint8Array): Uint8Array {
	if (pk.length !== 32) throw new Error('a signing key is 32 bytes');
	return pk;
}

function enrollStatement(instanceId: string, deviceSignPk: Uint8Array): Bytes {
	return new Canonical(TAG_ENROLL_PROOF).str(instanceId).fixed(fixedKey(deviceSignPk)).finish();
}

function inviteStatement(
	instanceId: string,
	memberId: string,
	allyId: string,
	allySignPk: Uint8Array
): Bytes {
	return new Canonical(TAG_INVITE_PROOF)
		.str(instanceId)
		.str(memberId)
		.str(allyId)
		.fixed(fixedKey(allySignPk))
		.finish();
}

/**
 * The key of the account's link with this nonce and expiry. Keys that were
 * locked meanwhile (`wipeAccountKeys` leaves zeros) are refused: anyone could
 * make a link secret from a seed of zeros.
 */
function deriveLinkKey(
	keys: LinkKeys,
	purpose: LinkPurpose,
	instanceId: string,
	nonce: Uint8Array,
	expiresAtMs: number
): Bytes {
	if (keys.seed.length !== SEED_LEN || keys.seed.every((b) => b === 0)) {
		throw new Error('the account keys are locked');
	}
	const c = new Canonical(TAG_LINK_SECRET)
		.str(purpose === 'enroll' ? 'enroll' : 'invite')
		.str(instanceId)
		.str(keys.userId);
	if (purpose !== 'enroll') {
		const email = normalizeEmail(purpose.invite);
		if (email === null) throw new Error('not an email address');
		c.str(email);
	}
	const input = c.fixed(nonce).i64(expiresAtMs).finish();
	const root = deriveKey(LINK_PROOF_ROOT_CONTEXT, keys.seed);
	try {
		return blake3(input, { key: root }) as Bytes;
	} finally {
		wipe(root);
	}
}

/**
 * `make_link_secret`: the secret for a new link of the account `keys`
 * (unlocked), with a fresh nonce. `expiresAtMs` must be later than `now`:
 * pass `now` plus how long such a link works (10 minutes for a code, 7 days
 * for an invitation), not the expiry the instance answered with, which could
 * be years ahead and lengthen the freshness window. Throws when it isn't
 * later, when the keys were locked, or when an invitation's address isn't one
 * the instance accepts. Call it once for each link: every
 * call makes another secret.
 */
export function makeLinkSecret(
	keys: LinkKeys,
	purpose: LinkPurpose,
	instanceId: string,
	expiresAtMs: number,
	now = Date.now()
): LinkSecret {
	if (!isExpiry(expiresAtMs) || !(expiresAtMs > now)) {
		throw new Error('a link must expire in the future');
	}
	const nonce = randomBytes(NONCE_LEN);
	const k = deriveLinkKey(keys, purpose, instanceId, nonce, expiresAtMs);
	return new LinkSecret(nonce, expiresAtMs, k);
}

/**
 * Check `proof`: the tag first, in constant time, then the clock, so only a
 * proof that is right can be `expired`. Never throws: what the instance
 * serves is only typed by assertion, and anything malformed is `invalid`.
 */
function check(
	keys: LinkKeys,
	purpose: LinkPurpose,
	instanceId: string,
	statement: () => Bytes,
	proof: LinkProof | null | undefined,
	now: number
): LinkProofStatus {
	let k: Bytes | null = null;
	try {
		if (!proof || !isExpiry(proof.expires_at_ms)) return 'invalid';
		const nonce = unb64Fixed(proof.nonce, NONCE_LEN);
		const tag = unb64Fixed(proof.tag, 32);
		k = deriveLinkKey(keys, purpose, instanceId, nonce, proof.expires_at_ms);
		if (!equal(blake3(statement(), { key: k }), tag)) return 'invalid';
		const grace = purpose === 'enroll' ? ENROLL_PROOF_GRACE_MS : INVITE_PROOF_GRACE_MS;
		return now <= proof.expires_at_ms + grace ? 'valid' : 'expired';
	} catch {
		return 'invalid';
	} finally {
		wipe(k);
	}
}

/**
 * `verify_enroll_proof`: whether `proof` shows that someone who held one of
 * this account's enrollment links has the signing key `deviceSignPk`
 * (base64url), as the instance serves it for the waiting device. `keys` are
 * the member's own, unlocked, and `instanceId` is the member's own instance.
 */
export function verifyEnrollProof(
	keys: LinkKeys,
	instanceId: string,
	deviceSignPk: string,
	proof: LinkProof | null | undefined,
	now = Date.now()
): LinkProofStatus {
	const statement = () => enrollStatement(instanceId, unb64Fixed(deviceSignPk, 32));
	return check(keys, 'enroll', instanceId, statement, proof, now);
}

/**
 * `verify_invite_proof`: whether `proof` shows that someone who held one of
 * this account's invitation links is the account `allyId` with the signing
 * key `allySignPk` (base64url), and that the link was made for `email`: the
 * id, key and address are all as the instance serves them. The
 * statement's `member_id` is `keys.userId`, the member's own.
 */
export function verifyInviteProof(
	keys: LinkKeys,
	instanceId: string,
	allyId: string,
	email: string,
	allySignPk: string,
	proof: LinkProof | null | undefined,
	now = Date.now()
): LinkProofStatus {
	const statement = () =>
		inviteStatement(instanceId, keys.userId, allyId, unb64Fixed(allySignPk, 32));
	return check(keys, { invite: email }, instanceId, statement, proof, now);
}

/**
 * The nonces that more than one of `waiting` carries in its proof. Each link
 * works once, so an honest instance never lists the same nonce for two:
 * neither may be approved on its proof.
 */
export function sharedNonces(
	waiting: Iterable<{ link_proof?: LinkProof | null }>
): ReadonlySet<string> {
	const once = new Set<string>();
	const shared = new Set<string>();
	for (const { link_proof } of waiting) {
		const n = link_proof?.nonce;
		if (typeof n !== 'string') continue;
		if (once.has(n)) shared.add(n);
		once.add(n);
	}
	return shared;
}
