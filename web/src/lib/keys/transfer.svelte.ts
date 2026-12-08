// Key transfers against the API (docs/PROTOCOL.md §15.8), for the pages:
// `ReceiveTransfer` on the new device, `SendTransfer` on the unlocked one.
// The rules are in transfer.ts; this polls, uploads, and keeps the state
// the pages show. Start and stop them from event handlers or `onMount`,
// never by writing to the page's URL from an `$effect`.

import { api, nullOn404, seg } from '../api.ts';
import { unb64 } from '../crypto/bytes.ts';
import type { KeyTransferBody } from '../types.ts';
import { keyring } from './keyring.svelte.ts';
import { getMyKeys } from './my-keys.ts';
import {
	KeyTransferReceiver,
	KeyTransferSender,
	type ReceiveState,
	type SendStep
} from './transfer.ts';

/** How often the new device asks whether the transfer has arrived. */
const POLL_MS = 2000;
/** How long it waits before it stops asking: twice the instance's 5 minutes. */
const GIVE_UP_MS = 10 * 60 * 1000;

/**
 * The new device's side: shows a link (`link`, also for a QR code), waits
 * for the transfer, then asks for the digits (`enterDigits`). On success
 * the keys are unlocked in the keyring.
 */
export class ReceiveTransfer {
	state = $state<ReceiveState | { step: 'expired' }>({ step: 'waiting' });
	link = $state('');
	/** Something went wrong asking the instance; it keeps asking. */
	problem = $state('');

	#r: KeyTransferReceiver | null = null;
	#timer: ReturnType<typeof setTimeout> | null = null;
	#startedAt = 0;
	readonly #origin: string;
	readonly #instanceId: string;
	readonly #userId: string;

	constructor(instanceOrigin: string, instanceId: string, userId: string) {
		this.#origin = instanceOrigin;
		this.#instanceId = instanceId;
		this.#userId = userId;
	}

	/** Start (or start again): a new link, and wait for the transfer. */
	start() {
		this.stop();
		this.#r = new KeyTransferReceiver(this.#origin, this.#instanceId, this.#userId);
		this.link = this.#r.link;
		this.state = this.#r.state;
		this.problem = '';
		this.#startedAt = Date.now();
		this.#schedule();
	}

	/** Stop asking and forget everything (leaving the page). */
	stop() {
		if (this.#timer) clearTimeout(this.#timer);
		this.#timer = null;
		this.#r?.forget();
		this.#r = null;
	}

	#schedule() {
		this.#timer = setTimeout(() => void this.#poll(), POLL_MS);
	}

	async #poll() {
		const r = this.#r;
		if (!r || r.state.step !== 'waiting') return;
		if (Date.now() - this.#startedAt > GIVE_UP_MS) {
			this.stop();
			this.state = { step: 'expired' };
			return;
		}
		try {
			const t = await nullOn404(api.get<KeyTransferBody>(`/v1/me/key-transfers/${seg(r.id)}`));
			if (r !== this.#r) return;
			if (t) {
				const stored = await getMyKeys();
				if (r !== this.#r) return;
				if (!stored) throw new Error('Your account has no keys to receive.');
				this.state = r.receive(unb64(t.sealed), stored);
				this.problem = '';
				return;
			}
			this.problem = '';
		} catch (e) {
			if (r !== this.#r) return;
			this.problem = e instanceof Error ? e.message : String(e);
		}
		this.#schedule();
	}

	/** The digits the person typed: true once the keys are unlocked. */
	async enterDigits(typed: string): Promise<boolean> {
		const r = this.#r;
		if (!r) return false;
		const stored = await getMyKeys();
		if (!stored || r !== this.#r) return false;
		const u = r.enterDigits(typed, stored);
		this.state = r.state;
		if (!u) return false;
		keyring.set(u);
		this.stop();
		return true;
	}
}

/**
 * The unlocked device's side, from the link the new device showed:
 * `confirm`, then open the keys afresh (any unlock into the keyring), then
 * `send`; then show `digits` until `dismiss`.
 */
export class SendTransfer {
	step = $state<SendStep>('confirm');
	digits = $state<string | null>(null);
	#s: KeyTransferSender;

	/** Throws `TransferLinkError` for a link that isn't for this instance. */
	constructor(linkText: string, instanceOrigin: string) {
		this.#s = new KeyTransferSender(linkText, instanceOrigin);
	}

	confirm() {
		this.#s.confirm();
		this.step = this.#s.step;
	}

	/** Whether the keyring's keys were opened afresh for this transfer. */
	ready(userId: string): boolean {
		return this.#s.isFresh(keyring.unlockedFor(userId));
	}

	/** Seal the freshly opened keys and upload them; then the digits show. */
	async send(userId: string, instanceId: string): Promise<void> {
		const body = this.#s.seal(keyring.unlockedFor(userId), instanceId);
		await api.put(`/v1/me/key-transfers/${seg(this.#s.id)}`, body);
		this.#s.sent();
		this.step = this.#s.step;
		this.digits = this.#s.digits;
	}

	dismiss() {
		this.#s.dismiss();
		this.step = this.#s.step;
		this.digits = null;
	}
}
