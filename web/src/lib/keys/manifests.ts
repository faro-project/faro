// The member's recipient manifests (docs/PROTOCOL.md §5.1, §15.5), against
// the API and localStorage. The rules are in `manifest-trust.ts`; this
// binds them to both. Lists are signed with the account's signing key.

import { api, nullOn404, seg } from '../api.ts';
import {
	manifestRef,
	manifestSigningBytes,
	nextManifest,
	signWith,
	type RecipientManifest,
	type Signed
} from '../crypto/proto.ts';
import { localStore } from '../storage.ts';
import type { AccountKeys } from './keyring.svelte.ts';
import {
	acceptServed,
	ensureManifestWith,
	ManifestTrustError,
	recordSigned,
	storageManifestStore,
	type ManifestCheckpointStore,
	type ManifestSource
} from './manifest-trust.ts';

/** The highest list this browser has signed or seen for the member's current signing key. */
export function manifestStore(keys: AccountKeys, instanceId: string): ManifestCheckpointStore {
	return storageManifestStore(localStore(), instanceId, keys.userId, keys.signPk);
}

function apiSource(keys: AccountKeys): ManifestSource {
	return {
		latest: () =>
			nullOn404(
				api.get<Signed<RecipientManifest>>(`/v1/members/${seg(keys.userId)}/recipient-manifest`)
			),
		put: (m) => api.put('/v1/me/recipient-manifest', m)
	};
}

/**
 * The member's latest recipient manifest, verified against their own
 * signing key and against the highest one this browser has signed or seen
 * (no rollback, no fork). Null if they have none yet.
 */
export async function latestManifest(
	keys: AccountKeys,
	instanceId: string
): Promise<Signed<RecipientManifest> | null> {
	const served = await apiSource(keys).latest();
	return acceptServed(served, keys, instanceId, manifestStore(keys, instanceId));
}

/** Sign a manifest body with the account's signing key. */
export function signManifest(keys: AccountKeys, m: RecipientManifest): Signed<RecipientManifest> {
	return signWith(keys.signSeed, m, manifestSigningBytes);
}

/**
 * Sign `body` and hand it to `send` (the upload). Once the instance has
 * accepted it, this browser remembers it as the highest list it signed.
 */
export async function signAndSend<T>(
	keys: AccountKeys,
	instanceId: string,
	body: RecipientManifest,
	send: (m: Signed<RecipientManifest>) => Promise<T>
): Promise<T> {
	const m = signManifest(keys, body);
	const r = await send(m);
	recordSigned(manifestStore(keys, instanceId), m);
	return r;
}

/**
 * The checked latest list; signs and uploads the first one (no allies) if
 * there is none.
 */
export function ensureManifest(
	keys: AccountKeys,
	instanceId: string
): Promise<Signed<RecipientManifest>> {
	return ensureManifestWith(apiSource(keys), keys, instanceId, manifestStore(keys, instanceId));
}

export { ManifestTrustError, manifestRef, nextManifest };
