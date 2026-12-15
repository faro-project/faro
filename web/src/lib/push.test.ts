import assert from 'node:assert/strict';
import { test } from 'node:test';
import { rememberPushOffer, shouldOfferPush } from './push.ts';
import { installStore } from './storage.ts';

function memory(): Storage {
	const m = new Map<string, string>();
	return {
		getItem: (k: string) => m.get(k) ?? null,
		setItem: (k: string, v: string) => void m.set(k, v),
		removeItem: (k: string) => void m.delete(k),
		clear: () => m.clear(),
		key: (i: number) => [...m.keys()][i] ?? null,
		get length() {
			return m.size;
		}
	};
}

let store: Storage | null = null;
installStore(() => store);

test('push is offered once, where it is off and can be turned on', () => {
	store = memory();
	assert.equal(shouldOfferPush(false, 'u1'), true);
	// On already, or not something this app can turn on (a browser, a computer,
	// an instance without the relay): nothing to offer.
	assert.equal(shouldOfferPush(true, 'u1'), false);
	assert.equal(shouldOfferPush(null, 'u1'), false);

	rememberPushOffer('u1');
	assert.equal(shouldOfferPush(false, 'u1'), false);
	// Another account on the same phone is asked for itself.
	assert.equal(shouldOfferPush(false, 'u2'), true);
});

test('where nothing can be kept, push is not offered at every visit', () => {
	store = null;
	assert.equal(shouldOfferPush(false, 'u1'), false);
	rememberPushOffer('u1');
	assert.equal(shouldOfferPush(false, 'u1'), false);
});
