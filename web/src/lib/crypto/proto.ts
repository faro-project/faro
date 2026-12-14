// The account-signed structures (docs/PROTOCOL.md §5, §15), block lists,
// block screens and device inbox keys (§12) and encryption AADs (§4.1):
// ports of `faro_proto::keys`, `faro_proto::block`, `faro_proto::screen` and
// the `body_aad` helpers.
//
// JSON is transport only; every signature is over `signingBytes`, built
// field by field. On the wire a signed structure is its fields flattened
// together with `sig` (`Signed<T>`).

import { b64, fromUtf8, unb64Fixed, utf8, type Bytes } from './bytes.ts';
import { Canonical, hash, hashFromString, hashToString } from './canonical.ts';
import { isUsableSignKey, isWeakX25519, sign, verify } from './keys.ts';
import { openItem, sealItem, type EncryptedItem, type SealRecipient } from './seal.ts';

export type Signed<T> = T & { sig: string };

export interface ManifestRef {
	version: number;
	/** `b3:<hex>` */
	hash: string;
}

/**
 * One ally in a recipient manifest: their account keys and their name, all
 * inside the member's signature (PROTOCOL.md §5.1).
 */
export interface ManifestAlly {
	ally_id: string;
	/** base64url Ed25519 key: the ally's account signing key, as the member endorsed it. */
	sign_pubkey: string;
	/** base64url X25519 key: the ally's account encryption key, bound to `sign_pubkey`. */
	enc_pubkey: string;
	/** The ally's display name when the member signed (possibly empty). */
	name: string;
}

/**
 * The only recipient manifest format in protocol version 2 (PROTOCOL.md
 * §5.1): each ally is listed with their signing key. Formats 1 to 3 are
 * refused as unknown.
 */
export const MANIFEST_FORMAT = 4;

/** The 32 zero bytes signed for "no previous version" (version 1). */
const NO_PREV = new Uint8Array(32);

export interface RecipientManifest {
	/** `MANIFEST_FORMAT`; any other is refused. */
	format: number;
	instance_id: string;
	member_id: string;
	version: number;
	/**
	 * `b3:<hex>` of version `version - 1`, the list this one was built on.
	 * Present above version 1, absent at 1.
	 */
	prev_hash?: string;
	issued_at_ms: number;
	member_enc_pubkey: string;
	allies: ManifestAlly[];
}

export interface DeviceEndorsement {
	instance_id: string;
	member_id: string;
	device_id: string;
	device_sign_pubkey: string;
	endorsed_at_ms: number;
	min_manifest: ManifestRef;
}

/**
 * `faro_proto::keys::DeviceName` (PROTOCOL.md §5): what the member calls one
 * of their devices, signed with their account key, so an ally's feed can
 * name it without trusting the instance.
 */
export interface DeviceName {
	instance_id: string;
	member_id: string;
	device_id: string;
	name: string;
	named_at_ms: number;
}

/**
 * `faro_proto::keys::PersonEndorsement` (PROTOCOL.md §5.2): "on this
 * instance, account `signer_id` compared the safety code with `subject_id`,
 * whose signing key is `subject_sign_pubkey`, and it matched". Signed with
 * the signer's account key; kept by the instance for the signer only.
 */
export interface PersonEndorsement {
	instance_id: string;
	signer_id: string;
	subject_id: string;
	/** base64url: the subject's account signing key, as the code covered it. */
	subject_sign_pubkey: string;
	endorsed_at_ms: number;
}

/**
 * An account binding its encryption key to its signing key (PROTOCOL.md §5,
 * §4.3). `member_id` is the account's id, whatever the account does.
 */
export interface MemberEncKeyBinding {
	instance_id: string;
	member_id: string;
	member_enc_pubkey: string;
	endorsed_at_ms: number;
}

const key32 = (s: string, what: string) => unb64Fixed(s, 32, what);

export const MAX_MANIFEST_ALLIES = 32;

/** `UserId::is_well_formed` and friends. */
export function isWellFormedId(id: string, prefix: 'usr_' | 'dev_' | 'inst_'): boolean {
	if (typeof id !== 'string' || !id.startsWith(prefix)) return false;
	const rest = id.slice(prefix.length);
	return rest.length >= 1 && rest.length <= 64 && /^[A-Za-z0-9_-]+$/.test(rest);
}

/** Rust orders `UserId`s as byte strings; ids are ASCII, so code units agree. */
export function compareIds(a: string, b: string): number {
	return a < b ? -1 : a > b ? 1 : 0;
}

/** `MAX_ALLY_NAME_CHARS`: the instance's own display-name limit. */
export const MAX_ALLY_NAME_CHARS = 64;
/** `MAX_ALLY_NAME_BYTES`: the longest name a manifest may carry, in UTF-8. */
export const MAX_ALLY_NAME_BYTES = 4 * MAX_ALLY_NAME_CHARS;

// The characters `sanitize_ally_name` removes, and those it turns into a
// space. Explicit lists, not Unicode properties, so both implementations
// agree whatever their Unicode version (docs/PROTOCOL.md §5.1).
const NAME_STRIPPED =
	/[\u0000-\u0008\u000e-\u001f\u007f-\u0084\u0086-\u009f\u061c\u200e\u200f\u202a-\u202e\u2066-\u2069\ufeff\ufff9-\ufffb]/gu;
const NAME_SPACED = /[\u0009-\u000d\u0085\u2028\u2029]/gu;

/**
 * `faro_proto::keys::sanitize_ally_name`: an ally's display name made safe
 * to sign and to show. Applied to every name before signing a manifest;
 * devices apply the Rust version again before showing it. The two must
 * agree byte for byte (`ally_names` in the shared vectors):
 *
 * 1. remove C0 and C1 controls, DEL and the bidi and invisible format
 *    characters above, and turn tabs and line breaks into spaces;
 * 2. normalize to NFC;
 * 3. collapse runs of U+0020 into one, trimmed from both ends;
 * 4. keep at most 64 code points, then trim a trailing space again.
 */
export function sanitizeAllyName(input: string): string {
	// A lone surrogate can't be encoded as UTF-8; the encoder would write
	// U+FFFD for it, so do that here, where it is visible.
	const cleaned = input
		.toWellFormed()
		.replace(NAME_STRIPPED, '')
		.replace(NAME_SPACED, ' ')
		.normalize('NFC');
	let out = '';
	let chars = 0;
	for (const c of cleaned) {
		if (c === ' ' && (out === '' || out.endsWith(' '))) continue;
		if (chars === MAX_ALLY_NAME_CHARS) break;
		out += c;
		chars++;
	}
	return out.replace(/ +$/, '');
}

/**
 * `RecipientManifest::validate`: the structural checks that need no keys.
 * Only format 4 is known: a document without a `format`, or with any other,
 * is refused, and so is an ally without a signing key or a name.
 */
export function validateManifest(m: RecipientManifest): string | null {
	if (!m || typeof m !== 'object') return 'not a recipient list';
	if (m.format !== MANIFEST_FORMAT) return `unknown format ${m.format}`;
	if (!Number.isSafeInteger(m.version) || m.version < 1) return 'version must be at least 1';
	const links = m.version > 1;
	if (links && m.prev_hash == null) return 'it does not name the version it follows';
	if (!links && m.prev_hash != null) return 'it carries an unexpected prev_hash';
	if (m.prev_hash != null) {
		try {
			hashFromString(m.prev_hash);
		} catch {
			return 'it carries a malformed prev_hash';
		}
	}
	if (!Array.isArray(m.allies)) return 'it has no ally list';
	if (m.allies.length > MAX_MANIFEST_ALLIES) return 'too many allies';
	if (!isWellFormedId(m.instance_id, 'inst_')) return 'malformed instance id';
	if (!isWellFormedId(m.member_id, 'usr_')) return 'malformed member id';
	for (let i = 0; i < m.allies.length; i++) {
		const a = m.allies[i];
		if (!isWellFormedId(a?.ally_id, 'usr_')) return 'malformed ally id';
		if (a.ally_id === m.member_id) return 'the member is listed as their own ally';
		if (i > 0 && compareIds(m.allies[i - 1].ally_id, a.ally_id) >= 0) {
			return 'allies are not sorted or not unique';
		}
		if (typeof a.sign_pubkey !== 'string') return 'an ally has no signing key';
		if (typeof a.enc_pubkey !== 'string') return 'an ally has no encryption key';
		if (typeof a.name !== 'string') return 'an ally has no name';
		if (utf8(a.name).length > MAX_ALLY_NAME_BYTES) return 'an ally name is too long';
	}
	return null;
}

/**
 * Tag `faro/recipient-manifest/v4`: the ids, `version`, `prev_hash` (32 zero
 * bytes at version 1), `issued_at_ms`, the member's encryption key, then
 * each ally's id, signing key, encryption key and name. A document that
 * claims another format is encoded under that format's tag, as in Rust, so
 * it never shares bytes with a format 4 one (`validateManifest` refuses it
 * first anyway).
 */
export function manifestSigningBytes(m: RecipientManifest): Bytes {
	const c = new Canonical(`faro/recipient-manifest/v${m.format}`)
		.str(m.instance_id)
		.str(m.member_id)
		.u64(m.version)
		.fixed(m.prev_hash == null ? NO_PREV : hashFromString(m.prev_hash))
		.i64(m.issued_at_ms)
		.fixed(key32(m.member_enc_pubkey, 'member_enc_pubkey'))
		.u64(m.allies.length);
	for (const a of m.allies) {
		c.str(a.ally_id)
			.fixed(key32(a.sign_pubkey, 'ally sign_pubkey'))
			.fixed(key32(a.enc_pubkey, 'ally enc_pubkey'))
			.str(a.name);
	}
	return c.finish();
}

export function manifestRef(m: RecipientManifest): ManifestRef {
	return { version: m.version, hash: hashToString(hash(manifestSigningBytes(m))) };
}

export function deviceEndorsementSigningBytes(e: DeviceEndorsement): Bytes {
	return new Canonical('faro/device-endorsement/v2')
		.str(e.instance_id)
		.str(e.member_id)
		.str(e.device_id)
		.fixed(key32(e.device_sign_pubkey, 'device_sign_pubkey'))
		.i64(e.endorsed_at_ms)
		.u64(e.min_manifest.version)
		.fixed(hashFromString(e.min_manifest.hash))
		.finish();
}

export function deviceNameSigningBytes(n: DeviceName): Bytes {
	return new Canonical('faro/device-name/v1')
		.str(n.instance_id)
		.str(n.member_id)
		.str(n.device_id)
		.str(n.name)
		.i64(n.named_at_ms)
		.finish();
}

/** `MAX_DEVICE_NAME_CHARS`: the longest device name, in code points. */
export const MAX_DEVICE_NAME_CHARS = 64;

/**
 * `DeviceName::name_is_valid`: 1 to 64 code points, no control characters
 * and no surrounding spaces. Only such a name is signed or shown.
 */
export function validDeviceName(name: unknown): name is string {
	if (typeof name !== 'string') return false;
	const n = [...name].length;
	return n >= 1 && n <= MAX_DEVICE_NAME_CHARS && !/\p{Cc}/u.test(name) && name.trim() === name;
}

/** `PersonEndorsement::validate`: well-formed ids, and a subject who isn't the signer. */
export function validatePersonEndorsement(e: PersonEndorsement): string | null {
	if (!isWellFormedId(e.instance_id, 'inst_')) return 'malformed instance id';
	if (!isWellFormedId(e.signer_id, 'usr_') || !isWellFormedId(e.subject_id, 'usr_')) {
		return 'malformed user id';
	}
	if (e.signer_id === e.subject_id) return "an endorsement's subject is never its signer";
	return null;
}

/**
 * `Canonical("faro/person-endorsement/v1").str(instance_id).str(signer_id)
 * .str(subject_id).fixed(subject_sign_pubkey).i64(endorsed_at_ms)`.
 */
export function personEndorsementSigningBytes(e: PersonEndorsement): Bytes {
	return new Canonical('faro/person-endorsement/v1')
		.str(e.instance_id)
		.str(e.signer_id)
		.str(e.subject_id)
		.fixed(key32(e.subject_sign_pubkey, 'subject_sign_pubkey'))
		.i64(e.endorsed_at_ms)
		.finish();
}

export function memberBindingSigningBytes(b: MemberEncKeyBinding): Bytes {
	return new Canonical('faro/member-enc-key/v1')
		.str(b.instance_id)
		.str(b.member_id)
		.fixed(key32(b.member_enc_pubkey, 'member_enc_pubkey'))
		.i64(b.endorsed_at_ms)
		.finish();
}

/**
 * `faro_proto::keys::KeyRewrap`, format 2 (PROTOCOL.md §4.3): replace the
 * stored wrapped copies of the account seed, signed with the account key.
 * `wrapped_keys` is the exact JSON text that is signed.
 */
export interface KeyRewrap {
	instance_id: string;
	account_id: string;
	sign_pubkey: string;
	issued_at_ms: number;
	wrapped_keys: string;
}

/**
 * `Canonical("faro/key-rewrap/v2").str(instance_id).str(account_id)
 * .fixed(sign_pubkey).i64(issued_at_ms).str(wrapped_keys)`.
 */
export function keyRewrapSigningBytes(r: KeyRewrap): Bytes {
	return new Canonical('faro/key-rewrap/v2')
		.str(r.instance_id)
		.str(r.account_id)
		.fixed(key32(r.sign_pubkey, 'sign_pubkey'))
		.i64(r.issued_at_ms)
		.str(r.wrapped_keys)
		.finish();
}

/** Sign `body` with the Ed25519 `seed`, giving the flattened wire form. */
export function signWith<T extends object>(
	seed: Uint8Array,
	body: T,
	signingBytes: (b: T) => Uint8Array
): Signed<T> {
	return { ...body, sig: b64(sign(seed, signingBytes(body))) };
}

/** Split a wire `Signed<T>` and verify it against `pk`. */
export function verifySigned<T extends object>(
	pk: Uint8Array,
	signed: Signed<T>,
	signingBytes: (b: T) => Uint8Array
): boolean {
	const { sig, ...body } = signed;
	try {
		return verify(pk, signingBytes(body as unknown as T), unb64Fixed(sig, 64, 'sig'));
	} catch {
		return false;
	}
}

/**
 * `faro_crypto::validate_manifest_keys` (PROTOCOL.md §5.1 rule 4): no
 * encryption key is a small-order X25519 point and every ally's signing key
 * is usable. Returns the reason, or null.
 */
export function checkManifestKeys(m: RecipientManifest): string | null {
	try {
		if (isWeakX25519(key32(m.member_enc_pubkey, 'key'))) return 'it lists an unusable key';
		for (const a of m.allies) {
			if (isWeakX25519(key32(a.enc_pubkey, 'key'))) return 'it lists an unusable key';
			if (!isUsableSignKey(key32(a.sign_pubkey, 'key'))) return 'it lists an unusable key';
		}
	} catch {
		return 'it lists a malformed key';
	}
	return null;
}

/**
 * Check a manifest the instance served before building on it: structure,
 * the member's own signature, the expected instance and member, and every
 * key usable. Returns the reason it fails, or null.
 */
export function checkManifest(
	m: Signed<RecipientManifest>,
	memberSignPk: Uint8Array,
	instanceId: string,
	memberId: string
): string | null {
	const bad = validateManifest(m);
	if (bad) return bad;
	if (!verifySigned(memberSignPk, m, manifestSigningBytes)) return 'signature does not verify';
	if (m.instance_id !== instanceId || m.member_id !== memberId) {
		return 'it names a different instance or member';
	}
	return checkManifestKeys(m);
}

/** Strip `sig` and normalize the field set, for building the next version. */
export function manifestBody(m: RecipientManifest): RecipientManifest {
	return {
		format: m.format,
		instance_id: m.instance_id,
		member_id: m.member_id,
		version: m.version,
		...(m.prev_hash != null ? { prev_hash: m.prev_hash } : {}),
		issued_at_ms: m.issued_at_ms,
		member_enc_pubkey: m.member_enc_pubkey,
		allies: m.allies.map((a) => ({
			ally_id: a.ally_id,
			sign_pubkey: a.sign_pubkey,
			enc_pubkey: a.enc_pubkey,
			name: a.name
		}))
	};
}

/**
 * The next version of `prev` with `allies` (sorted here), issued now,
 * linked to `prev` by its hash. Each ally's `name` is the display name to
 * sign (the caller decides which: the name the last list signed, unless the
 * member confirmed a new one), sanitized here.
 */
export function nextManifest(
	prev: RecipientManifest,
	allies: ManifestAlly[],
	now = Date.now()
): RecipientManifest {
	const base = manifestBody(prev);
	return {
		format: MANIFEST_FORMAT,
		instance_id: base.instance_id,
		member_id: base.member_id,
		version: prev.version + 1,
		prev_hash: manifestRef(base).hash,
		// Never go backwards, even with a skewed clock.
		issued_at_ms: Math.max(now, prev.issued_at_ms + 1),
		member_enc_pubkey: base.member_enc_pubkey,
		allies: [...allies]
			.map((a) => ({
				ally_id: a.ally_id,
				sign_pubkey: a.sign_pubkey,
				enc_pubkey: a.enc_pubkey,
				name: sanitizeAllyName(a.name ?? '')
			}))
			.sort((a, b) => compareIds(a.ally_id, b.ally_id))
	};
}

// ---- Block lists (docs/PROTOCOL.md §12, docs/BLOCKING.md §6) --------------

/**
 * `faro_proto::block::DeviceInboxKey`: an X25519 key a device made for
 * itself, signed with its own device key (not the member's). Trust it only
 * through `checkInboxKey`.
 */
export interface DeviceInboxKey {
	instance_id: string;
	member_id: string;
	device_id: string;
	/** base64url X25519 key */
	inbox_pubkey: string;
	created_at_ms: number;
}

export function deviceInboxKeySigningBytes(k: DeviceInboxKey): Bytes {
	return new Canonical('faro/device-inbox-key/v1')
		.str(k.instance_id)
		.str(k.member_id)
		.str(k.device_id)
		.fixed(key32(k.inbox_pubkey, 'inbox_pubkey'))
		.i64(k.created_at_ms)
		.finish();
}

/**
 * `faro_crypto::verify_inbox_key`: whether the browser may seal a block list
 * to this inbox key. The device's endorsement must verify under the member
 * key, and the inbox key must name the same instance, member and device,
 * verify under the endorsed device key and not be a small-order point. The
 * instance holds neither key, so it can't put a key of its own here.
 * Returns the reason it fails, or null.
 */
export function checkInboxKey(
	memberSignPk: Uint8Array,
	endorsement: Signed<DeviceEndorsement>,
	inboxKey: Signed<DeviceInboxKey>
): string | null {
	if (
		!isWellFormedId(inboxKey.instance_id, 'inst_') ||
		!isWellFormedId(inboxKey.member_id, 'usr_') ||
		!isWellFormedId(inboxKey.device_id, 'dev_')
	) {
		return 'malformed id';
	}
	if (!verifySigned(memberSignPk, endorsement, deviceEndorsementSigningBytes)) {
		return 'the device endorsement does not verify';
	}
	if (
		inboxKey.instance_id !== endorsement.instance_id ||
		inboxKey.member_id !== endorsement.member_id ||
		inboxKey.device_id !== endorsement.device_id
	) {
		return 'it names another instance, member or device';
	}
	let devicePk: Bytes;
	try {
		devicePk = key32(endorsement.device_sign_pubkey, 'device_sign_pubkey');
	} catch {
		return 'the device endorsement has a malformed key';
	}
	if (!verifySigned(devicePk, inboxKey, deviceInboxKeySigningBytes)) {
		return 'it is not signed by the device';
	}
	try {
		if (isWeakX25519(key32(inboxKey.inbox_pubkey, 'inbox_pubkey'))) return 'it is an unusable key';
	} catch {
		return 'it is a malformed key';
	}
	return null;
}

/** Most sites a list may block (BLOCKING.md §5). */
export const MAX_BLOCK_SITES = 2000;
/** Most allowed sites a list may carry. */
export const MAX_ALLOWED_SITES = 2000;
/** Most categories a list may name. */
export const MAX_BLOCK_CATEGORIES = 64;
/** The longest unblock delay: 72 hours. */
export const MAX_BLOCK_DELAY_SECS = 72 * 3600;
/**
 * The shortest unblock delay: 24 hours. Nothing shorter is signed; a list
 * saved earlier with less stays valid, and devices wait this long anyway.
 */
export const MIN_BLOCK_DELAY_SECS = 24 * 3600;
/** The delay the web app offers first: 24 hours. */
export const DEFAULT_BLOCK_DELAY_SECS = 24 * 3600;
/** Most envelopes on a sealed list (the member and their devices). */
export const MAX_BLOCK_LIST_RECIPIENTS = 64;
/** Most bytes of ciphertext in a sealed list. */
export const MAX_BLOCK_LIST_CIPHERTEXT = 1152 * 1024;

/** `prev_hash` of version 1: 32 zero bytes. */
export const NO_PREV_BLOCK_LIST = hashToString(new Uint8Array(32));

/**
 * `faro_proto::block::BlockList`: what the member chose to block, signed
 * with the member key. `categories`, `sites` and `allowed` are each sorted
 * ascending with no duplicates (`nextBlockList` does it).
 */
export interface BlockList {
	instance_id: string;
	member_id: string;
	version: number;
	/** `b3:<hex>` of version `version - 1`; `NO_PREV_BLOCK_LIST` at 1. */
	prev_hash: string;
	issued_at_ms: number;
	/**
	 * 0 to `MAX_BLOCK_DELAY_SECS`; devices hold anything under
	 * `MIN_BLOCK_DELAY_SECS` to that, and the web app signs nothing shorter.
	 */
	delay_secs: number;
	categories: string[];
	sites: string[];
	allowed: string[];
}

/** What the member picks; `nextBlockList` turns it into the next version. */
export interface BlockChoice {
	delay_secs: number;
	categories: string[];
	sites: string[];
	allowed: string[];
}

/**
 * `faro_proto::block::is_valid_host`: a host as a list carries it. Labels of
 * 1 to 63 bytes of `a-z`, `0-9`, `-` and `_`, at most 253 bytes, no trailing
 * dot, no upper case; internationalized names as IDNA A-labels.
 */
export function isValidHost(host: string): boolean {
	return (
		host.length >= 1 &&
		host.length <= 253 &&
		host.split('.').every((l) => l.length >= 1 && l.length <= 63 && /^[a-z0-9_-]+$/.test(l))
	);
}

/** `faro_proto::block::is_valid_category`: `adult`, `proxy_vpn`, `custom_3`. */
export function isValidCategory(name: string): boolean {
	return /^[a-z][a-z0-9_]{0,31}$/.test(name);
}

/**
 * The host a list should carry for what the member typed or pasted: a name
 * or a link, with or without a scheme, `*.` or a trailing dot. Returns the
 * host lower-cased, as IDNA A-labels (`bücher.example` is
 * `xn--bcher-kva.example`), or null if it isn't one.
 */
export function normalizeHost(input: string): string | null {
	let s = input.trim();
	if (s === '') return null;
	if (!/^[a-z][a-z0-9+.-]*:\/\//i.test(s)) s = `http://${s.replace(/^\*\./, '')}`;
	let host: string;
	try {
		const u = new URL(s);
		if (u.protocol !== 'http:' && u.protocol !== 'https:') return null;
		host = u.hostname;
	} catch {
		return null;
	}
	host = host.replace(/\.$/, '');
	return isValidHost(host) ? host : null;
}

function checkEntries(
	what: string,
	entries: unknown,
	max: number,
	valid: (s: string) => boolean
): string | null {
	if (!Array.isArray(entries)) return `${what} is not a list`;
	if (entries.length > max) return `too many ${what}`;
	for (let i = 0; i < entries.length; i++) {
		const e = entries[i];
		if (typeof e !== 'string' || !valid(e)) return `${what} has an invalid entry`;
		if (i > 0 && compareIds(entries[i - 1], e) >= 0) return `${what} are not sorted or not unique`;
	}
	return null;
}

function checkLink(version: unknown, prevHash: unknown): string | null {
	if (typeof version !== 'number' || !Number.isSafeInteger(version) || version < 1) {
		return 'version must be at least 1';
	}
	if (typeof prevHash !== 'string') return 'it has no prev_hash';
	try {
		hashFromString(prevHash);
	} catch {
		return 'it carries a malformed prev_hash';
	}
	if (version === 1 && prevHash !== NO_PREV_BLOCK_LIST) return 'version 1 follows nothing';
	if (version > 1 && prevHash === NO_PREV_BLOCK_LIST) {
		return 'it does not name the version it follows';
	}
	return null;
}

/** `BlockList::validate`: the structural checks that need no keys. */
export function validateBlockList(l: BlockList): string | null {
	if (typeof l !== 'object' || l === null) return 'not a block list';
	if (typeof l.instance_id !== 'string' || !isWellFormedId(l.instance_id, 'inst_')) {
		return 'malformed instance id';
	}
	if (typeof l.member_id !== 'string' || !isWellFormedId(l.member_id, 'usr_')) {
		return 'malformed member id';
	}
	const link = checkLink(l.version, l.prev_hash);
	if (link) return link;
	if (!Number.isSafeInteger(l.issued_at_ms)) return 'malformed issued_at_ms';
	if (!Number.isInteger(l.delay_secs) || l.delay_secs < 0 || l.delay_secs > MAX_BLOCK_DELAY_SECS) {
		return 'the delay is out of range';
	}
	return (
		checkEntries('categories', l.categories, MAX_BLOCK_CATEGORIES, isValidCategory) ??
		checkEntries('sites', l.sites, MAX_BLOCK_SITES, isValidHost) ??
		checkEntries('allowed', l.allowed, MAX_ALLOWED_SITES, isValidHost)
	);
}

/**
 * Tag `faro/block-list/v1`: the fixed fields (`delay_secs` as a u64), then
 * each of `categories`, `sites` and `allowed` as a count and its entries.
 */
export function blockListSigningBytes(l: BlockList): Bytes {
	const c = new Canonical('faro/block-list/v1')
		.str(l.instance_id)
		.str(l.member_id)
		.u64(l.version)
		.fixed(hashFromString(l.prev_hash))
		.i64(l.issued_at_ms)
		.u64(l.delay_secs);
	for (const list of [l.categories, l.sites, l.allowed]) {
		c.u64(list.length);
		for (const e of list) c.str(e);
	}
	return c.finish();
}

/** `BlockList::reference`: its version and `b3:` hash. */
export function blockListRef(l: BlockList): { version: number; hash: string } {
	return { version: l.version, hash: hashToString(hash(blockListSigningBytes(l))) };
}

const sortedUnique = (xs: string[]) => [...new Set(xs)].sort(compareIds);

/**
 * The next list: version 1 (after nothing, `prev` null, for `instanceId` and
 * `memberId`) or `prev.version + 1` linked to `prev` by its hash, with the
 * entries of `choice` sorted and deduplicated. It doesn't check them:
 * `validateBlockList` before signing.
 */
export function nextBlockList(
	prev: BlockList | null,
	choice: BlockChoice,
	ids: { instance_id: string; member_id: string },
	now = Date.now()
): BlockList {
	return {
		instance_id: ids.instance_id,
		member_id: ids.member_id,
		version: prev ? prev.version + 1 : 1,
		prev_hash: prev ? blockListRef(prev).hash : NO_PREV_BLOCK_LIST,
		// Never go backwards, even with a skewed clock.
		issued_at_ms: prev ? Math.max(now, prev.issued_at_ms + 1) : now,
		delay_secs: choice.delay_secs,
		categories: sortedUnique(choice.categories),
		sites: sortedUnique(choice.sites),
		allowed: sortedUnique(choice.allowed)
	};
}

/** `faro_proto::block::block_list_aad`. */
export function blockListAad(instanceId: string, memberId: string, version: number): Bytes {
	return new Canonical('faro/block-list-body/v1')
		.str(instanceId)
		.str(memberId)
		.u64(version)
		.finish();
}

/** `faro_proto::block::SealedBlockList`: what the instance stores and serves. */
export interface SealedBlockList {
	version: number;
	prev_hash: string;
	hash: string;
	item: EncryptedItem;
}

/**
 * `faro_crypto::seal_block_list`: seal a signed list to every approved
 * device's inbox key (recipient: the device's `dev_…` id, checked with
 * `checkInboxKey`) and to the member's own encryption key (recipient: the
 * member's id), so the web app can read it back.
 */
export function sealBlockList(
	list: Signed<BlockList>,
	recipients: SealRecipient[]
): SealedBlockList {
	return sealBlockListWithScreen(list, null, recipients);
}

/**
 * `faro_crypto::open_block_list`: open a sealed list as `me` with the X25519
 * `secret`, and return it once it is a valid list, signed by the member key,
 * for this instance and member, and exactly the version, `prev_hash` and
 * hash the instance labelled it with. Throws with the reason otherwise.
 * Whether it is newer than what the reader already holds is the caller's
 * check. A block screen sealed beside the list is left out: read it with
 * `openBlockListWithScreen`.
 */
export function openBlockList(
	sealed: SealedBlockList,
	instanceId: string,
	memberId: string,
	memberSignPk: Uint8Array,
	me: string,
	secret: Uint8Array
): Signed<BlockList> {
	return openBlockListWithScreen(sealed, instanceId, memberId, memberSignPk, me, secret).list;
}

// ---- The block screen (PROTOCOL.md §12.6) ---------------------------------
// A port of `faro_proto::screen` and of `faro_crypto`'s
// `seal_block_list_with_screen` and `open_block_list_with_screen`.

/** The JSON member of a sealed list's plaintext that carries the signed screen. */
export const BLOCK_SCREEN_MEMBER = 'screen';
/** Longest passage, in characters (Unicode scalar values, as Rust counts). */
export const MAX_PASSAGE_CHARS = 600;
/** Longest reference (`1 Corinthians 10:13`), in characters. */
export const MAX_REFERENCE_CHARS = 80;
/** Longest source (a translation's short name, such as `BSB`), in characters. */
export const MAX_SOURCE_CHARS = 40;
/** Longest art set name, in bytes. */
export const MAX_ART_LEN = 32;

/** `art`: no picture. */
export const ART_NONE = 'none';
/** `art`: the bundled engravings, all of them. */
export const ART_ENGRAVINGS = 'engravings';
/** `art`: the bundled engravings that don't depict Christ. */
export const ART_ENGRAVINGS_NO_CHRIST = 'engravings_no_christ';

/** `faro_proto::screen::ArtSet`: the sets this build knows. */
export type ArtSet = typeof ART_NONE | typeof ART_ENGRAVINGS | typeof ART_ENGRAVINGS_NO_CHRIST;

/** `ArtSet::from_name`: the set `art` names, or `none` for one this build doesn't know. */
export function artSetOf(art: string): ArtSet {
	return art === ART_ENGRAVINGS || art === ART_ENGRAVINGS_NO_CHRIST ? art : ART_NONE;
}

/**
 * `faro_proto::screen::BlockScreen`: what a member chose to see on their own
 * block screen, signed with the member key and sealed beside the list it
 * names (`list_version`, `list_hash`). `passage` is the words in full (empty
 * for none); `reference` and `source` are shown under it and may be empty;
 * `art` names a set of pictures.
 */
export interface BlockScreen {
	instance_id: string;
	member_id: string;
	list_version: number;
	/** `b3:<hex>`: the hash of the list it travels with. */
	list_hash: string;
	passage: string;
	reference: string;
	source: string;
	art: string;
}

/**
 * `is_hidden_format_char`: a code point that takes no space or changes the
 * direction of text, which could hide words or make a line read as
 * something else.
 */
export function isHiddenFormatChar(cp: number): boolean {
	return (
		cp === 0x00ad || // soft hyphen
		cp === 0x034f || // combining grapheme joiner
		cp === 0x061c || // Arabic letter mark
		cp === 0x115f ||
		cp === 0x1160 || // Hangul fillers
		cp === 0x180e || // Mongolian vowel separator
		(cp >= 0x200b && cp <= 0x200f) || // zero-width space, joiners, LRM, RLM
		(cp >= 0x2028 && cp <= 0x202e) || // line/paragraph separators, bidi embeddings
		(cp >= 0x2060 && cp <= 0x206f) || // word joiner, invisible operators, bidi isolates
		cp === 0x3164 || // Hangul filler
		(cp >= 0xfe00 && cp <= 0xfe0f) || // variation selectors
		cp === 0xfeff || // zero-width no-break space
		cp === 0xffa0 || // halfwidth Hangul filler
		(cp >= 0xe0000 && cp <= 0xe0fff) // tags and variation selectors supplement
	);
}

/** Rust's `char::is_whitespace` (White_Space) and `char::is_control` (Cc). */
const EDGE_SPACE = /^\p{White_Space}|\p{White_Space}$/u;
const CONTROL = /\p{Cc}/u;

/**
 * `is_plain_line`: one line of plain text. No control characters (so no
 * line breaks or tabs), no invisible or text-direction characters, no space
 * at either end, and (which a Rust string can't hold) no lone surrogate.
 */
export function isPlainLine(s: string): boolean {
	if (typeof s !== 'string' || EDGE_SPACE.test(s) || CONTROL.test(s)) return false;
	for (const ch of s) {
		const cp = ch.codePointAt(0)!;
		if ((cp >= 0xd800 && cp <= 0xdfff) || isHiddenFormatChar(cp)) return false;
	}
	return true;
}

/** Characters as Rust counts them: Unicode scalar values, not UTF-16 units. */
function charCount(s: string): number {
	let n = 0;
	for (const _ of s) n++;
	return n;
}

function checkScreenText(field: string, s: unknown, max: number): string | null {
	if (typeof s !== 'string') return `the ${field} is not text`;
	// Code units first: a string with more than 2·max units has more than max characters.
	if (s.length > 2 * max || charCount(s) > max)
		return `the ${field} has more than ${max} characters`;
	if (!isPlainLine(s)) {
		return `the ${field} must be one line of plain text, with no control or invisible characters`;
	}
	return null;
}

/** `BlockScreen::validate`: the structural checks that need no keys. Returns the reason, or null. */
export function validateBlockScreen(s: BlockScreen): string | null {
	if (typeof s !== 'object' || s === null || Array.isArray(s)) return 'not a block screen';
	if (!isWellFormedId(s.instance_id, 'inst_') || !isWellFormedId(s.member_id, 'usr_')) {
		return 'malformed id';
	}
	if (typeof s.list_version !== 'number' || !Number.isSafeInteger(s.list_version)) {
		return 'malformed list_version';
	}
	if (s.list_version < 1) return 'a block screen must name a block list version of at least 1';
	if (typeof s.list_hash !== 'string') return 'malformed list_hash';
	try {
		hashFromString(s.list_hash);
	} catch {
		return 'malformed list_hash';
	}
	const text =
		checkScreenText('passage', s.passage, MAX_PASSAGE_CHARS) ??
		checkScreenText('reference', s.reference, MAX_REFERENCE_CHARS) ??
		checkScreenText('source', s.source, MAX_SOURCE_CHARS);
	if (text) return text;
	if (typeof s.art !== 'string' || !/^[a-z][a-z0-9_]{0,31}$/.test(s.art)) {
		return 'the art set is not a valid name';
	}
	return null;
}

/**
 * Tag `faro/block-screen/v1`: `.str(instance_id).str(member_id)
 * .u64(list_version).fixed(list_hash).str(passage).str(reference)
 * .str(source).str(art)`.
 */
export function blockScreenSigningBytes(s: BlockScreen): Bytes {
	return new Canonical('faro/block-screen/v1')
		.str(s.instance_id)
		.str(s.member_id)
		.u64(s.list_version)
		.fixed(hashFromString(s.list_hash))
		.str(s.passage)
		.str(s.reference)
		.str(s.source)
		.str(s.art)
		.finish();
}

/** A signed list's own members, without a `screen` that came with it. */
function listOnly(list: Signed<BlockList>): Signed<BlockList> {
	const { [BLOCK_SCREEN_MEMBER]: _screen, ...rest } = list as Signed<BlockList> & {
		screen?: unknown;
	};
	return rest;
}

/**
 * `faro_crypto::seal_block_list_with_screen`: `sealBlockList`, with the
 * member's signed block screen beside the list. The plaintext is the signed
 * list's JSON object with one more member, `screen`. The screen must be
 * valid and name this list, instance and member; its signature is the
 * caller's. With null, exactly `sealBlockList`.
 */
export function sealBlockListWithScreen(
	list: Signed<BlockList>,
	screen: Signed<BlockScreen> | null,
	recipients: SealRecipient[]
): SealedBlockList {
	const { sig: _sig, ...body } = listOnly(list);
	const bad = validateBlockList(body);
	if (bad) throw new Error(`not a valid block list: ${bad}`);
	if (recipients.length === 0 || recipients.length > MAX_BLOCK_LIST_RECIPIENTS) {
		throw new Error('a block list goes to 1 to 64 readers');
	}
	const ref = blockListRef(body);
	let doc: object = listOnly(list);
	if (screen) {
		const { sig: _ssig, ...s } = screen;
		const badScreen = validateBlockScreen(s);
		if (badScreen) throw new Error(`not a valid block screen: ${badScreen}`);
		if (s.instance_id !== body.instance_id || s.member_id !== body.member_id) {
			throw new Error('the block screen names another instance or member');
		}
		if (s.list_version !== ref.version || s.list_hash !== ref.hash) {
			throw new Error('the block screen was made for another block list');
		}
		doc = { ...doc, [BLOCK_SCREEN_MEMBER]: screen };
	}
	return {
		version: body.version,
		prev_hash: body.prev_hash,
		hash: ref.hash,
		item: sealItem(
			utf8(JSON.stringify(doc)),
			blockListAad(body.instance_id, body.member_id, body.version),
			recipients
		)
	};
}

/**
 * `faro_crypto::open_block_list_with_screen`: `openBlockList`, and the block
 * screen the member chose, if one came with the list and is theirs. The list
 * is checked exactly as `openBlockList` checks it, and a screen never
 * changes that: one that is missing, malformed, invalid, not signed by
 * `memberSignPk`, or for another instance, member or list is null, and the
 * list is still returned.
 */
export function openBlockListWithScreen(
	sealed: SealedBlockList,
	instanceId: string,
	memberId: string,
	memberSignPk: Uint8Array,
	me: string,
	secret: Uint8Array
): { list: Signed<BlockList>; screen: Signed<BlockScreen> | null } {
	const link = checkLink(sealed.version, sealed.prev_hash);
	if (link) throw new Error(link);
	const n = sealed.item?.envelopes?.length ?? 0;
	if (n === 0 || n > MAX_BLOCK_LIST_RECIPIENTS) throw new Error('it has the wrong envelopes');
	const plaintext = openItem(
		sealed.item,
		blockListAad(instanceId, memberId, sealed.version),
		me,
		secret
	);
	let doc: Signed<BlockList> & { screen?: unknown };
	try {
		doc = JSON.parse(fromUtf8(plaintext));
	} catch {
		throw new Error('it is not a block list');
	}
	if (typeof doc !== 'object' || doc === null || Array.isArray(doc)) {
		throw new Error('it is not a block list');
	}
	const list = listOnly(doc);
	const { sig: _sig, ...body } = list;
	const bad = validateBlockList(body);
	if (bad) throw new Error(bad);
	if (typeof list.sig !== 'string' || !verifySigned(memberSignPk, list, blockListSigningBytes)) {
		throw new Error('its signature does not verify');
	}
	if (body.instance_id !== instanceId || body.member_id !== memberId) {
		throw new Error('it names another instance or member');
	}
	const ref = blockListRef(body);
	if (
		ref.version !== sealed.version ||
		ref.hash !== sealed.hash ||
		body.prev_hash !== sealed.prev_hash
	) {
		throw new Error('it is not the version the server labelled it');
	}
	return { list, screen: screenOf(doc[BLOCK_SCREEN_MEMBER], body, ref.hash, memberSignPk) };
}

/**
 * The member's block screen beside a list that was accepted, or null for
 * anything short of one that is valid, theirs and made for this list. Only
 * its own fields are kept.
 */
function screenOf(
	value: unknown,
	list: BlockList,
	listHash: string,
	memberSignPk: Uint8Array
): Signed<BlockScreen> | null {
	if (typeof value !== 'object' || value === null || Array.isArray(value)) return null;
	const v = value as Record<string, unknown>;
	const body = {
		instance_id: v.instance_id,
		member_id: v.member_id,
		list_version: v.list_version,
		list_hash: v.list_hash,
		passage: v.passage,
		reference: v.reference,
		source: v.source,
		art: v.art
	} as BlockScreen;
	if (validateBlockScreen(body) !== null || typeof v.sig !== 'string') return null;
	const screen: Signed<BlockScreen> = { ...body, sig: v.sig };
	if (!verifySigned(memberSignPk, screen, blockScreenSigningBytes)) return null;
	const ours =
		body.instance_id === list.instance_id &&
		body.member_id === list.member_id &&
		body.list_version === list.version &&
		body.list_hash === listHash;
	return ours ? screen : null;
}

/** `faro_proto::block::setting`: the `block.*` setting keys (BLOCKING.md §7). */
export const BLOCK_SETTING = {
	site: 'block.site',
	allowed: 'block.allowed',
	categoryPrefix: 'block.category.',
	delayHours: 'block.delay_hours'
} as const;

// ---- AADs ----------------------------------------------------------------

export function eventBodyAad(instanceId: string, deviceId: string, seq: number): Bytes {
	return new Canonical('faro/event-body/v1').str(instanceId).str(deviceId).u64(seq).finish();
}

export function reportBodyAad(
	instanceId: string,
	deviceId: string,
	periodStartMs: number,
	periodEndMs: number
): Bytes {
	return new Canonical('faro/report-body/v1')
		.str(instanceId)
		.str(deviceId)
		.i64(periodStartMs)
		.i64(periodEndMs)
		.finish();
}
