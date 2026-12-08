// Giving a new device the account seed from one that is unlocked
// (docs/PROTOCOL.md §15.8), a port of `faro_crypto::transfer`.
//
// The new device N makes a one-use X25519 key pair (`t_sk`, `t_pk`) and
// shows `t_pk`. The unlocked device U picks six check digits
// (`generateCheckDigits`), seals the payload below to `t_pk`
// (`sealKeyTransfer`) and uploads it under `keyTransferId(t_pk)`. N opens it
// (`openKeyTransfer`), checks the seed against the stored keys, and uses it
// only once the person has typed the digits U shows
// (`OpenedKeyTransfer.confirm`).
//
//   payload = Canonical("faro/key-transfer/v1").str(instance_id)
//             .str(account_id).fixed(t_pk).str(check).fixed(seed)

import { concat, equal, fromUtf8, hex, randomBytes, utf8, wipe, type Bytes } from './bytes.ts';
import { Canonical } from './canonical.ts';
import {
	deriveKey,
	openAccountKeys,
	SEED_LEN,
	wipeAccountKeys,
	type AccountPublicKeys
} from './account.ts';
import { encPublicKey, isWeakX25519 } from './keys.ts';
import { sealOpen, sealTo } from './seal.ts';

const TAG_KEY_TRANSFER = 'faro/key-transfer/v1';
/** The `BLAKE3-derive-key` context of a key transfer's id. */
export const KEY_TRANSFER_ID_CONTEXT = 'faro key transfer id v1';
/** Check digits in a key transfer. */
export const CHECK_DIGITS_LEN = 6;
/** Longest sealed key transfer the instance accepts (`MAX_KEY_TRANSFER_BYTES`). */
export const MAX_KEY_TRANSFER_BYTES = 512;

/**
 * The id a transfer to `tPk` is stored under: the first 16 bytes of
 * `BLAKE3-derive-key("faro key transfer id v1", t_pk)`, as lowercase hex. The
 * instance never learns `t_pk` from it.
 */
export function keyTransferId(tPk: Uint8Array): string {
	return hex(deriveKey(KEY_TRANSFER_ID_CONTEXT, tPk).subarray(0, 16));
}

/** `is_well_formed_key_transfer_id`: 32 lowercase hex digits. */
export function isKeyTransferId(id: string): boolean {
	return /^[0-9a-f]{32}$/.test(id);
}

/** The largest multiple of 10^6 below 2^32: values at or above it are drawn again. */
const LIMIT = 2 ** 32 - (2 ** 32 % 1_000_000);

/** Six decimal digits, uniformly from `000000` to `999999`. */
export function generateCheckDigits(): string {
	for (;;) {
		const b = randomBytes(4);
		const n = new DataView(b.buffer).getUint32(0);
		wipe(b);
		if (n < LIMIT) return String(n % 1_000_000).padStart(CHECK_DIGITS_LEN, '0');
	}
}

const isCheckDigits = (s: string) => /^[0-9]{6}$/.test(s);

/** Rust's `u8::is_ascii_whitespace`: space, tab, line feed, form feed, carriage return. */
const ASCII_SPACE = /[ \t\n\f\r]/g;

/**
 * Whether `typed` is `check`, compared in constant time. ASCII whitespace in
 * what the person typed is ignored; anything but six digits never matches.
 */
export function checkDigitsMatch(check: string, typed: string): boolean {
	const t = utf8(typed.replace(ASCII_SPACE, ''));
	try {
		if (!isCheckDigits(check) || t.length !== CHECK_DIGITS_LEN) return false;
		return equal(utf8(check), t);
	} finally {
		wipe(t);
	}
}

/** The payload before the seed. */
function payloadHead(instanceId: string, accountId: string, tPk: Uint8Array, check: string): Bytes {
	return new Canonical(TAG_KEY_TRANSFER)
		.str(instanceId)
		.str(accountId)
		.fixed(tPk)
		.str(check)
		.finish();
}

/**
 * `seal_key_transfer`: seal `seed` to the new device's one-use key `tPk`,
 * with the check digits U will show. U calls this only after the person
 * confirmed, and after opening its keys afresh.
 */
export function sealKeyTransfer(
	instanceId: string,
	accountId: string,
	tPk: Uint8Array,
	check: string,
	seed: Uint8Array
): Bytes {
	if (!isCheckDigits(check)) throw new Error('check digits are six digits');
	if (tPk.length !== 32 || isWeakX25519(tPk)) throw new Error('unusable encryption key');
	if (seed.length !== SEED_LEN) throw new Error('an account seed is 32 bytes');
	const payload = concat(payloadHead(instanceId, accountId, tPk, check), seed);
	try {
		return sealTo(tPk, payload);
	} finally {
		wipe(payload);
	}
}

/** Why a key transfer was refused after it opened. */
export class KeyTransferError extends Error {
	constructor(message: string) {
		super(message);
		this.name = 'KeyTransferError';
	}
}

/**
 * A key transfer N opened and checked: its seed, held back until the person
 * types the digits (`confirm`). N never shows the digits. After three wrong
 * entries the caller forgets it (`forget`) and starts again.
 */
export class OpenedKeyTransfer {
	#check: string;
	#seed: Bytes | null;

	constructor(check: string, seed: Bytes) {
		this.#check = check;
		this.#seed = seed;
	}

	/**
	 * A copy of the seed if `typed` is the transfer's check digits (compared
	 * in constant time), else null for another try. Null once forgotten.
	 */
	confirm(typed: string): Bytes | null {
		if (!this.#seed || !checkDigitsMatch(this.#check, typed)) return null;
		return this.#seed.slice();
	}

	/**
	 * Check the seed against the keys the instance stores for the account
	 * (`openAccountKeys`, PROTOCOL.md §15.8 step 4), before the digits are
	 * asked for. Throws `AccountKeyError`, or `KeyTransferError` once
	 * forgotten. Nothing derived is kept.
	 */
	checkKeys(instanceId: string, accountId: string, stored: AccountPublicKeys) {
		if (!this.#seed) throw new KeyTransferError('key transfer: forgotten');
		wipeAccountKeys(openAccountKeys(this.#seed, instanceId, accountId, stored));
	}

	/** Forget the seed and the digits. */
	forget() {
		wipe(this.#seed);
		this.#seed = null;
		this.#check = '';
	}

	get forgotten(): boolean {
		return this.#seed === null;
	}
}

/** Reads the canonical payload back, field by field. */
class Reader {
	private b: Uint8Array;

	constructor(b: Uint8Array) {
		this.b = b;
	}

	take(n: number): Uint8Array | null {
		if (this.b.length < n) return null;
		const head = this.b.subarray(0, n);
		this.b = this.b.subarray(n);
		return head;
	}

	bytes(): Uint8Array | null {
		const len = this.take(4);
		if (!len) return null;
		return this.take(new DataView(len.buffer, len.byteOffset, 4).getUint32(0));
	}

	get rest(): number {
		return this.b.length;
	}
}

/**
 * `open_key_transfer`: open a key transfer with N's one-use secret `tSecret`
 * and check what it says: the tag, this instance, this account and N's own
 * `t_pk`. The seed must still be checked against the stored keys
 * (`openAccountKeys`) and confirmed by the digits. Throws a
 * `DecryptError` when it doesn't open, a `KeyTransferError` when it says
 * the wrong thing.
 */
export function openKeyTransfer(
	tSecret: Uint8Array,
	sealed: Uint8Array,
	instanceId: string,
	accountId: string
): OpenedKeyTransfer {
	if (sealed.length > MAX_KEY_TRANSFER_BYTES) throw new KeyTransferError('key transfer too large');
	const payload = sealOpen(sealed, tSecret);
	try {
		const r = new Reader(payload);
		const tag = r.take(TAG_KEY_TRANSFER.length + 1);
		if (!tag || !equal(tag, concat(utf8(TAG_KEY_TRANSFER), new Uint8Array([0])))) {
			throw new KeyTransferError('key transfer: tag');
		}
		const inst = r.bytes();
		if (!inst || !equal(inst, utf8(instanceId))) {
			throw new KeyTransferError('key transfer: another instance');
		}
		const acct = r.bytes();
		if (!acct || !equal(acct, utf8(accountId))) {
			throw new KeyTransferError('key transfer: another account');
		}
		const tPk = r.take(32);
		if (!tPk || !equal(tPk, encPublicKey(tSecret))) {
			throw new KeyTransferError("key transfer: another device's key");
		}
		const checkBytes = r.bytes();
		let check = '';
		try {
			check = checkBytes ? fromUtf8(checkBytes) : '';
		} catch {
			check = '';
		}
		if (!checkBytes || checkBytes.length !== CHECK_DIGITS_LEN || !isCheckDigits(check)) {
			throw new KeyTransferError('key transfer: check digits');
		}
		const seed = r.take(SEED_LEN);
		if (!seed) throw new KeyTransferError('key transfer: seed');
		if (r.rest !== 0) throw new KeyTransferError('key transfer: trailing bytes');
		return new OpenedKeyTransfer(check, seed.slice());
	} finally {
		wipe(payload);
	}
}
