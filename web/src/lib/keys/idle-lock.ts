// How long unlocked keys stay unlocked without being used (keyring.svelte.ts).
// 30 minutes unless the person chooses longer, in Settings. The choice is
// kept with the other things a browser, or an account in Faro Ally,
// remembers (storage.ts): it is about this place, not the account.
//
// "Until I quit" is the app's only: there the keys then lock on Lock, on
// sign-out and when the app quits. A browser tab left open on a shared
// computer is the case the timer exists for, so a browser always has one.
//
// No SvelteKit or platform imports, so plain-Node tests can load it.

import { localStore } from '../storage.ts';

/** Idle minutes before the keys lock, or `quit`: no timer (Faro Ally only). */
export type IdleLock = 30 | 120 | 480 | 'quit';

export const DEFAULT_IDLE_LOCK: IdleLock = 30;

const KEY = 'faro.idleLock';

/** The choices a place offers, shortest first. */
export function idleLockChoices(isApp: boolean): IdleLock[] {
	return isApp ? [30, 120, 480, 'quit'] : [30, 120, 480];
}

/** A stored choice, or the default for anything else. */
export function parseIdleLock(raw: string | null | undefined, isApp: boolean): IdleLock {
	const v: unknown = raw === 'quit' ? 'quit' : Number(raw);
	return idleLockChoices(isApp).find((c) => c === v) ?? DEFAULT_IDLE_LOCK;
}

export function readIdleLock(isApp: boolean): IdleLock {
	try {
		return parseIdleLock(localStore()?.getItem(KEY), isApp);
	} catch {
		return DEFAULT_IDLE_LOCK;
	}
}

export function saveIdleLock(v: IdleLock): void {
	try {
		if (v === DEFAULT_IDLE_LOCK) localStore()?.removeItem(KEY);
		else localStore()?.setItem(KEY, String(v));
	} catch {
		// Nowhere to keep it: the default applies.
	}
}

/** The timer's length, or null for no timer. */
export function idleLockMs(v: IdleLock): number | null {
	return v === 'quit' ? null : v * 60 * 1000;
}

/** "30 minutes", "2 hours". Not for `quit`. */
function span(minutes: number): string {
	return minutes < 60 ? `${minutes} minutes` : `${minutes / 60} hours`;
}

/** The choice, as an option in a list: "After 2 hours without use". */
export function idleLockLabel(v: IdleLock): string {
	return v === 'quit' ? 'Only when I lock them or quit the app' : `After ${span(v)} without use`;
}

/**
 * How unlocked keys end up locked, to finish "They stay unlocked until you
 * lock them, sign out, or …": "leave them unused for 30 minutes", "quit the
 * app".
 */
export function idleLockEnding(v: IdleLock): string {
	return v === 'quit' ? 'quit the app' : `leave them unused for ${span(v)}`;
}
