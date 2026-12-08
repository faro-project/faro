// The signed-in account's endorsements (docs/PROTOCOL.md §15.4), loaded
// once and shared: who it has verified. `GET /v1/me/endorsements` serves
// them to their signer only. What they mean is decided in person.ts
// against the account's own unlocked signing key, never on the instance's
// word: the instance can leave one out (the person then shows as not yet
// verified) but can't make one.

import { api, seg } from '../api.ts';
import type { AccountPublicKeys } from '../crypto/account.ts';
import type { PersonEndorsement, Signed } from '../crypto/proto.ts';
import type { MyEndorsements } from '../types.ts';
import type { AccountKeys } from './keyring.svelte.ts';
import {
	endorseCompared,
	endorsedKey,
	statusOf,
	verificationOf,
	type PersonStatus,
	type Verification
} from './person.ts';

class Endorsements {
	/** This account's endorsements, or null until loaded. */
	list = $state.raw<Signed<PersonEndorsement>[] | null>(null);
	private owner: string | null = null;
	private pending: Promise<Signed<PersonEndorsement>[]> | null = null;

	/** Load them for `userId` (once; `force` to load again). */
	load(userId: string, force = false): Promise<Signed<PersonEndorsement>[]> {
		if (this.owner !== userId) this.clear();
		if (this.list && !force) return Promise.resolve(this.list);
		this.pending ??= api
			.get<MyEndorsements>('/v1/me/endorsements')
			.then((r) => {
				const list = Array.isArray(r?.endorsements) ? r.endorsements : [];
				this.owner = userId;
				this.list = list;
				return list;
			})
			.finally(() => (this.pending = null));
		return this.pending;
	}

	/** Forget them (signing out, another account). */
	clear() {
		this.list = null;
		this.owner = null;
	}

	/** Keep `e` as this account's endorsement of its subject (after the instance stored it). */
	remember(e: Signed<PersonEndorsement>) {
		const rest = (this.list ?? []).filter((x) => x.subject_id !== e.subject_id);
		this.list = [...rest, e];
		this.owner = e.signer_id;
	}

	/**
	 * Sign and upload this account's endorsement of `person` once the codes
	 * matched (`PUT /v1/me/endorsements/{id}`). `shown` is the signing key
	 * whose code was on screen (person.ts, `endorseCompared`).
	 */
	async endorse(
		keys: AccountKeys,
		instanceId: string,
		person: string,
		served: AccountPublicKeys | null | undefined,
		shown: string | null
	): Promise<Signed<PersonEndorsement>> {
		const e = endorseCompared(keys, instanceId, person, served, shown);
		await api.put(`/v1/me/endorsements/${seg(person)}`, e);
		this.remember(e);
		return e;
	}

	/** Withdraw this account's endorsement of `person` (`DELETE`). */
	async withdraw(person: string): Promise<void> {
		await api.delete(`/v1/me/endorsements/${seg(person)}`);
		if (this.list) this.list = this.list.filter((x) => x.subject_id !== person);
	}

	/** Whether `person` is verified for `keys`' account; null until loaded. */
	status(
		instanceId: string,
		keys: AccountKeys,
		person: string,
		served: AccountPublicKeys | null | undefined
	): PersonStatus | null {
		if (!this.list || this.owner !== keys.userId) return null;
		return statusOf(instanceId, keys, person, served, this.list);
	}

	/** `status` as the pages show it. */
	verification(
		instanceId: string,
		keys: AccountKeys,
		person: string,
		served: AccountPublicKeys | null | undefined
	): Verification {
		return verificationOf(this.status(instanceId, keys, person, served));
	}

	/** The signing key this account endorsed for `person`, if one checks out. */
	endorsedKey(instanceId: string, keys: AccountKeys, person: string): string | null {
		if (this.owner !== keys.userId) return null;
		return endorsedKey(instanceId, keys, person, this.list);
	}
}

export const endorsements = new Endorsements();
