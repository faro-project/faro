// The `workarounds` category on the Blocking page (docs/BLOCKING.md §5 and
// §18, D7): web archives, caches, web proxies and translators' page proxies,
// the sites that show other sites, so a site blocked by name can still be
// seen through them.
//
// * On a first list, ticking adult websites ticks it too
//   (`tickCategory`). Nothing is blocked until the member saves.
// * A member whose saved list blocks adult websites but not this is asked
//   once (`offerWorkarounds`), and the answer is remembered in this browser
//   (`loadOfferAnswered`, `saveOfferAnswered`). Saying yes only ticks it;
//   saving is still the member's choice.
// * Turning it off is a loosening like any other (`loosenings` in
//   blocking.ts): it waits the unblock delay and allies are told.
//
// No SvelteKit imports, so `npm test` can load it.

import type { BlockChoice } from './crypto/proto.ts';
import { localStore } from './storage.ts';

/** The category's name in the list and the domain bundle. */
export const WORKAROUNDS = 'workarounds';
/** The category a first list ticks it with. */
export const WORKAROUNDS_COMPANION = 'adult';

/**
 * The categories after the member ticks or unticks `name`. On a first list
 * (no list saved yet), ticking adult websites ticks `workarounds` too, which
 * the member can untick before saving. Unticking adult leaves it as it is,
 * and on a saved list each box is its own.
 */
export function tickCategory(
	categories: string[],
	name: string,
	on: boolean,
	firstList: boolean
): string[] {
	const rest = categories.filter((c) => c !== name);
	if (!on) return rest;
	const next = [...rest, name];
	if (firstList && name === WORKAROUNDS_COMPANION && !next.includes(WORKAROUNDS)) {
		next.push(WORKAROUNDS);
	}
	return next;
}

/**
 * Whether to ask the member to add `workarounds`: they have a saved list
 * that blocks adult websites but not it, the edits they are making don't
 * add it already, and they haven't answered before.
 */
export function offerWorkarounds(
	saved: BlockChoice | null,
	draft: BlockChoice,
	answered: boolean
): boolean {
	return (
		!answered &&
		saved !== null &&
		saved.categories.includes(WORKAROUNDS_COMPANION) &&
		!saved.categories.includes(WORKAROUNDS) &&
		!draft.categories.includes(WORKAROUNDS)
	);
}

const offerKey = (userId: string) => `faro.workarounds-offer.v1.${userId}`;

/** Whether this member already answered the offer, in this browser. */
export function loadOfferAnswered(userId: string, store: Storage | null = localStore()): boolean {
	try {
		return store?.getItem(offerKey(userId)) === 'answered';
	} catch {
		return false;
	}
}

/** Remember that this member answered the offer, so it isn't made again. */
export function saveOfferAnswered(userId: string, store: Storage | null = localStore()) {
	try {
		store?.setItem(offerKey(userId), 'answered');
	} catch {
		// Storage is off: the offer may be made again on the next visit.
	}
}
