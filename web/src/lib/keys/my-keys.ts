// The account's keys on the instance (docs/PROTOCOL.md §15.2, §15.3,
// §15.7): made, read, re-wrapped and replaced. The instance stores only the
// public keys and wrapped copies it can't open. What is checked before
// anything is sent is in wrapping.ts and unlock.ts; this binds them to the
// API.

import { api, ApiError, nullOn404 } from '../api.ts';
import { wipeAccountKeys } from '../crypto/account.ts';
import type { Progress } from '../crypto/passphrase.ts';
import type { MyKeys, ReplaceKeysResponse } from '../types.ts';
import type { AccountKeys } from './keyring.svelte.ts';
import { unlockWithPassphrase, unlockWithRecoveryCode, type Unlocked } from './unlock.ts';
import {
	makeAccountKeys,
	planRewrap,
	sameJson,
	type MadeKeys,
	type RewrapChoice
} from './wrapping.ts';

/** `GET /v1/me/keys`: null when the account has no keys yet. */
export function getMyKeys(): Promise<MyKeys | null> {
	return nullOn404(api.get<MyKeys>('/v1/me/keys'));
}

/** Whether the instance now holds exactly the keys and copies of `made`. */
async function holds(made: MadeKeys): Promise<boolean> {
	const now = await getMyKeys().catch(() => null);
	return (
		!!now &&
		now.sign_pubkey === made.upload.sign_pubkey &&
		now.enc_pubkey === made.upload.enc_pubkey &&
		sameJson(now.wrapped_keys, made.upload.wrapped_keys)
	);
}

/**
 * Make the account's keys and store them (`PUT /v1/me/keys`, once). With
 * `passphrase` null there is no passphrase copy: only in Faro Ally with a
 * device copy kept right after (`keepNewKeys`), or with a passkey copy added
 * right after (passkey-flow.ts). Returns the keys, unlocked, and the
 * recovery code to show once.
 */
export async function createKeys(
	userId: string,
	instanceId: string,
	passphrase: string | null,
	onProgress?: Progress
): Promise<MadeKeys> {
	const made = await makeAccountKeys(userId, instanceId, passphrase, onProgress);
	try {
		await api.put('/v1/me/keys', made.upload);
	} catch (e) {
		// The answer may be lost after the keys were stored. If the stored keys
		// are these, it worked, and the recovery code must still be shown.
		if (!(await holds(made))) {
			wipeAccountKeys(made.keys);
			throw e;
		}
	}
	return made;
}

/** The keys just made, as the keyring holds them (`keyring.set`). */
export function madeUnlocked(made: MadeKeys): Unlocked {
	return { keys: made.keys, how: 'new', at: Date.now() };
}

/**
 * Open the keys with the passphrase, or the recovery code when `recovery`
 * is set. Fetches what the instance stores; throws an `Error` when the
 * account has no keys, else as unlock.ts.
 */
export async function unlockKeys(
	userId: string,
	instanceId: string,
	secret: string,
	recovery: boolean,
	onProgress?: Progress
): Promise<Unlocked> {
	const stored = await getMyKeys();
	if (!stored) throw new Error('Your keys are not set up.');
	return recovery
		? unlockWithRecoveryCode(stored, instanceId, userId, secret, onProgress)
		: unlockWithPassphrase(stored, instanceId, userId, secret, onProgress);
}

/**
 * Change the copies of the unlocked keys (`PUT /v1/me/keys/wrapped`, §15.3):
 * set, change or remove the passphrase, a new recovery code, add or remove
 * a passkey copy, as `choice` says. One signed `KeyRewrap`, checked before
 * it is sent (wrapping.ts). Returns the new recovery code, if one was made.
 */
export async function rewrapKeys(
	keys: AccountKeys,
	instanceId: string,
	choice: RewrapChoice,
	onProgress?: Progress
): Promise<string | null> {
	const stored = await getMyKeys();
	if (!stored) throw new Error('Your keys are not set up.');
	const r = await planRewrap(keys, stored, instanceId, choice, onProgress);
	try {
		await api.put('/v1/me/keys/wrapped', r.body);
	} catch (e) {
		// The answer may be lost after the new copies were stored: then the old
		// recovery code may no longer work, so the new one must be shown.
		const now = await getMyKeys().catch(() => null);
		if (!now || !sameJson(now.wrapped_keys, JSON.parse(r.body.wrapped_keys))) throw e;
	}
	return r.recoveryCode;
}

/**
 * Replace lost keys with new ones (`POST /v1/me/keys/replace`, §15.7). For
 * someone who can open no copy of their seed: nothing carries over. Every
 * active ally link, either way, waits for a new comparison and approval;
 * every device is removed and must be enrolled again; the old recipient
 * lists, block lists and endorsements are deleted. Needs a sign-in within
 * the last ten minutes (`reauth_required`); refused within a day of the
 * last replacement (`keys_replaced_recently`). Returns the new keys,
 * unlocked, with the recovery code to show, and who must approve again.
 */
export async function replaceKeys(
	userId: string,
	instanceId: string,
	passphrase: string | null,
	onProgress?: Progress
): Promise<{ made: MadeKeys; replaced: ReplaceKeysResponse }> {
	const made = await makeAccountKeys(userId, instanceId, passphrase, onProgress);
	try {
		const replaced = await api.post<ReplaceKeysResponse>('/v1/me/keys/replace', made.upload);
		return { made, replaced };
	} catch (e) {
		// As for `createKeys`: if the answer was lost after the new keys were
		// stored, they are the keys now, and their recovery code must be shown.
		// Who must approve again is then unknown here; the allies page lists them.
		if (!(await holds(made))) {
			wipeAccountKeys(made.keys);
			throw e;
		}
		return {
			made,
			replaced: {
				sign_pubkey: made.upload.sign_pubkey,
				enc_pubkey: made.upload.enc_pubkey,
				to_reapprove: []
			}
		};
	}
}

/** A sentence for what can go wrong making, changing or replacing keys. */
export function keysErrorMessage(e: unknown): string | null {
	if (!(e instanceof ApiError)) return null;
	switch (e.code) {
		case 'keys_exist':
			return 'Your account already has keys. Reload the page to unlock them.';
		case 'keys_required':
			return 'Your account has no keys yet. Set them up first.';
		case 'keys_replaced_recently':
			return 'Your keys were replaced less than a day ago. You can replace them again tomorrow.';
		case 'keys_unchanged':
			return 'Those are the keys your account already has.';
		case 'reauth_required':
			return 'For your safety, sign in again first. Then replace your keys within ten minutes.';
	}
	return null;
}
