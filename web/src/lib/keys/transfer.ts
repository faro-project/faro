// Adding a device from one that is unlocked (docs/PROTOCOL.md §15.8): the
// two sides as plain state, without the API or Svelte, so `npm test` can
// run them. transfer.svelte.ts drives them against the API.
//
// The new device N (`KeyTransferReceiver`) makes a one-use key pair and
// shows `t_pk` as a link, `https://<instance>/keys/send#k=<t_pk>`: the key
// is in the fragment, so the instance isn't sent it. It waits for the
// transfer, opens it, checks what it says and that the seed's keys are the
// stored ones, forgets its one-use secret, and asks for the six digits the
// other device shows. It never shows them itself. It uses the seed only
// once they match; after three wrong entries it forgets the seed and the
// transfer starts again with a new link.
//
// The unlocked device U (`KeyTransferSender`) reads the link, asks the
// person to confirm (whose account, and that the other device is their own
// and in front of them), then needs its keys opened afresh: by fingerprint,
// passkey, passphrase or recovery code, after the confirmation. Keys that
// are merely still unlocked aren't enough. It then seals the seed with new
// digits and, once the instance has it, shows the digits until dismissed.

import { AccountKeyError } from '../crypto/account.ts';
import { b64, unb64Fixed, wipe, type Bytes } from '../crypto/bytes.ts';
import { encPublicKey, isWeakX25519, newEncryptionSecret } from '../crypto/keys.ts';
import { DecryptError } from '../crypto/seal.ts';
import {
	generateCheckDigits,
	KeyTransferError,
	keyTransferId,
	openKeyTransfer,
	sealKeyTransfer,
	type OpenedKeyTransfer
} from '../crypto/transfer.ts';
import type { KeyTransferBody, MyKeys } from '../types.ts';
import { fromSeed, storedPublic, type Unlocked, type UnlockWay } from './unlock.ts';

/** Wrong entries of the digits before the transfer starts again. */
export const DIGIT_ATTEMPTS = 3;

/** The path of the page that sends keys, on the instance. */
export const SEND_PATH = '/keys/send';

/** The link N shows: `https://<instance>/keys/send#k=<t_pk, base64url>`. */
export function transferLink(instanceOrigin: string, tPk: Uint8Array): string {
	return `${instanceOrigin.replace(/\/+$/, '')}${SEND_PATH}#k=${b64(tPk)}`;
}

/** A link that isn't another device's key for this instance. */
export class TransferLinkError extends Error {
	constructor(message: string) {
		super(message);
		this.name = 'TransferLinkError';
	}
}

/**
 * The one-use key in a link N showed (scanned or pasted), checked: it must
 * be for this instance (`instanceOrigin`) and its send page, and a usable
 * X25519 key. A bare key (the text after `k=`) is taken too.
 */
export function parseTransferLink(text: string, instanceOrigin: string): Bytes {
	const t = text.trim();
	let k: string | null;
	if (/^[A-Za-z0-9_-]{43}$/.test(t)) {
		k = t;
	} else {
		let u: URL;
		let here: URL;
		try {
			u = new URL(t);
			here = new URL(instanceOrigin);
		} catch {
			throw new TransferLinkError("That isn't a link from your other device.");
		}
		if (u.origin !== here.origin) {
			throw new TransferLinkError('That link is for another server, so your keys were not sent.');
		}
		const base = here.pathname.replace(/\/+$/, '');
		if (u.pathname.replace(/\/+$/, '') !== `${base}${SEND_PATH}`) {
			throw new TransferLinkError("That isn't a link from your other device.");
		}
		k = new URLSearchParams(u.hash.replace(/^#/, '')).get('k');
	}
	let pk: Bytes;
	try {
		pk = unb64Fixed(k ?? '', 32, 'key');
	} catch {
		throw new TransferLinkError("That link doesn't hold a key. Copy all of it and try again.");
	}
	if (isWeakX25519(pk)) throw new TransferLinkError("That link's key can't be used.");
	return pk;
}

// ---- The new device ---------------------------------------------------------------

export type ReceiveFailure =
	/** It didn't open, or said the wrong thing: possibly not from your device. */
	| 'refused'
	/** It opened to keys other than your account's. */
	| 'mismatch'
	/** The keys the instance stores don't check out. */
	| 'bad_keys'
	/** Three wrong entries of the digits. */
	| 'too_many';

export type ReceiveState =
	| { step: 'waiting' }
	| { step: 'digits'; attemptsLeft: number }
	| { step: 'done' }
	| { step: 'failed'; why: ReceiveFailure; message: string };

const FAILED: Record<ReceiveFailure, string> = {
	refused:
		"What arrived didn't come from your other device as shown here, so it was not used. Start again.",
	mismatch: "What arrived isn't your account's keys, so it was not used. Start again.",
	bad_keys:
		"The keys stored on the server don't check out, so nothing was used. Tell the person who runs this instance.",
	too_many: 'Those digits were wrong three times, so what arrived was forgotten. Start again.'
};

/**
 * N's side of one transfer: a new one-use key pair, its id and link. Make a
 * new one to start again.
 */
export class KeyTransferReceiver {
	readonly tPk: Bytes;
	readonly id: string;
	readonly link: string;
	state: ReceiveState = { step: 'waiting' };

	#tSecret: Bytes | null;
	#opened: OpenedKeyTransfer | null = null;
	readonly #instanceId: string;
	readonly #userId: string;

	constructor(instanceOrigin: string, instanceId: string, userId: string) {
		this.#tSecret = newEncryptionSecret();
		this.tPk = encPublicKey(this.#tSecret);
		this.id = keyTransferId(this.tPk);
		this.link = transferLink(instanceOrigin, this.tPk);
		this.#instanceId = instanceId;
		this.#userId = userId;
	}

	#fail(why: ReceiveFailure): ReceiveState {
		this.forget();
		this.state = { step: 'failed', why, message: FAILED[why] };
		return this.state;
	}

	/**
	 * The transfer arrived (`sealed`, as `GET /v1/me/key-transfers/{id}`
	 * served it). Open it, check it, and check the seed against `stored`
	 * (`GET /v1/me/keys`); the one-use secret is forgotten either way.
	 */
	receive(sealed: Uint8Array, stored: MyKeys): ReceiveState {
		if (this.state.step !== 'waiting' || !this.#tSecret) return this.state;
		try {
			this.#opened = openKeyTransfer(this.#tSecret, sealed, this.#instanceId, this.#userId);
			this.#opened.checkKeys(this.#instanceId, this.#userId, storedPublic(stored));
		} catch (e) {
			if (e instanceof AccountKeyError) {
				return this.#fail(e.reason === 'bad_keys' ? 'bad_keys' : 'mismatch');
			}
			if (e instanceof DecryptError || e instanceof KeyTransferError) return this.#fail('refused');
			this.forget();
			throw e;
		} finally {
			wipe(this.#tSecret);
			this.#tSecret = null;
		}
		this.state = { step: 'digits', attemptsLeft: DIGIT_ATTEMPTS };
		return this.state;
	}

	/**
	 * The digits the person typed. If they are the transfer's, the keys,
	 * checked against `stored` again; else null, and after the third wrong
	 * entry the transfer is forgotten (`state` says so).
	 */
	enterDigits(typed: string, stored: MyKeys, now = Date.now()): Unlocked | null {
		if (this.state.step !== 'digits' || !this.#opened) return null;
		const seed = this.#opened.confirm(typed);
		if (!seed) {
			const left = this.state.attemptsLeft - 1;
			if (left <= 0) this.#fail('too_many');
			else this.state = { step: 'digits', attemptsLeft: left };
			return null;
		}
		try {
			const u = fromSeed(stored, this.#instanceId, this.#userId, seed, 'transfer', now);
			this.forget();
			this.state = { step: 'done' };
			return u;
		} catch (e) {
			if (e instanceof AccountKeyError) {
				this.#fail(e.reason === 'bad_keys' ? 'bad_keys' : 'mismatch');
				return null;
			}
			throw e;
		}
	}

	/** Forget the one-use secret and anything that arrived. */
	forget() {
		wipe(this.#tSecret);
		this.#tSecret = null;
		this.#opened?.forget();
		this.#opened = null;
	}
}

// ---- The unlocked device ------------------------------------------------------------

/** The ways of opening keys that count as opening them afresh for a transfer. */
export const FRESH_UNLOCKS: readonly UnlockWay[] = ['recovery', 'passphrase', 'passkey', 'device'];

export type SendStep = 'confirm' | 'unlock' | 'sent' | 'dismissed';

/** A transfer the sender can't make (yet). */
export class SendError extends Error {
	constructor(message: string) {
		super(message);
		this.name = 'SendError';
	}
}

/** U's side of one transfer, from the link N showed. */
export class KeyTransferSender {
	readonly tPk: Bytes;
	readonly id: string;
	step: SendStep = 'confirm';
	/** When the person confirmed (`Date.now()`): the keys must be opened after it. */
	confirmedAt = 0;
	#check: string | null = null;

	/** Throws `TransferLinkError` for a link that isn't a key for this instance. */
	constructor(linkText: string, instanceOrigin: string) {
		this.tPk = parseTransferLink(linkText, instanceOrigin);
		this.id = keyTransferId(this.tPk);
	}

	/** The person confirmed: this is their own device, in front of them. Next, open the keys afresh. */
	confirm(now = Date.now()) {
		if (this.step !== 'confirm') return;
		this.confirmedAt = now;
		this.step = 'unlock';
	}

	/**
	 * Whether `u` was opened afresh for this transfer: after the
	 * confirmation, by fingerprint, passkey, passphrase or recovery code.
	 */
	isFresh(u: Unlocked | null): boolean {
		return (
			!!u && this.step === 'unlock' && u.at >= this.confirmedAt && FRESH_UNLOCKS.includes(u.how)
		);
	}

	/**
	 * Seal the seed of `u` with new digits: the body of
	 * `PUT /v1/me/key-transfers/{id}`. Call `sent` once the instance has it.
	 */
	seal(u: Unlocked | null, instanceId: string): KeyTransferBody {
		if (this.step !== 'unlock') throw new SendError('Confirm that this is your own device first.');
		if (!this.isFresh(u)) {
			throw new SendError(
				'Open your keys again to send them: fingerprint, passkey, passphrase or recovery code.'
			);
		}
		this.#check = generateCheckDigits();
		const sealed = sealKeyTransfer(instanceId, u!.keys.userId, this.tPk, this.#check, u!.keys.seed);
		return { sealed: b64(sealed) };
	}

	/** The instance has it: show the digits. */
	sent() {
		if (this.step === 'unlock' && this.#check) this.step = 'sent';
	}

	/** The six digits to show, once sent; null before and after. */
	get digits(): string | null {
		return this.step === 'sent' ? this.#check : null;
	}

	/** The person dismissed the digits (or gave up): forget them. */
	dismiss() {
		this.#check = null;
		this.step = 'dismissed';
	}
}
