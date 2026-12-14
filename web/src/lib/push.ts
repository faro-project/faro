// Push notifications in Faro Ally on a phone (docs/ALLY-APP.md §11): the
// words the two places that turn them on share (the accounts page and
// Home's one-time offer), and where the offer remembers it was answered.
//
// The answer is kept where the pages keep things on this device
// (`localStore()`, which in the app is the open account's own store), so
// the offer is made once for each account on each phone.
//
// No SvelteKit imports, so plain-Node tests can load it.

import { localStore } from './storage.ts';

/** What the app's `push_enable` and `push_disable` can fail with, in words. */
export const PUSH_ERRORS: Record<string, string> = {
	permission_denied:
		"This phone doesn't let Faro Ally show notifications. Allow them in the phone's settings, then try again.",
	relay_unreachable: "The push relay couldn't be reached. Try again later.",
	push_unavailable: "This instance doesn't send push notifications.",
	no_play_services:
		'This phone has no Google Play services, which push notifications on Android need. Email alerts keep working.',
	no_push_address: "This phone couldn't get a push address. Try again later."
};

/** What turning push on tells the project's relay. Said wherever it is offered. */
export const PUSH_RELAY_NOTE =
	"Push notifications go through a relay the Faro project runs, because Apple and Google only let an app's publisher send them. The relay learns this phone's push address, which instance alerted it and when. It never learns who you are, who you support or what happened. Email alerts keep working either way.";

const key = (userId: string) => `faro.pushOffer.${userId}`;

/**
 * Whether Home should offer push: the app can turn it on for this account
 * (`on` is not null), it is off, and the person hasn't answered the offer
 * on this device. Where nothing can be kept, nothing is offered: an offer
 * that can't remember "Not now" would ask at every visit.
 */
export function shouldOfferPush(on: boolean | null, userId: string): boolean {
	if (on !== false) return false;
	const store = localStore();
	if (!store) return false;
	try {
		return store.getItem(key(userId)) === null;
	} catch {
		return false;
	}
}

/** The person answered the offer, either way: don't make it again here. */
export function rememberPushOffer(userId: string): void {
	try {
		localStore()?.setItem(key(userId), 'answered');
	} catch {
		// Nothing can be kept: `shouldOfferPush` offers nothing then.
	}
}
