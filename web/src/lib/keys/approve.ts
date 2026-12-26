// Approving an ally (ARCHITECTURE.md §5.2 step 4, PROTOCOL.md §5.1), shared
// by the Allies page and the group page: the member compares the safety
// code with the ally (unless they already verified them, or the ally proved
// their key with the private link the member sent, §5.3), then signs a
// `PersonEndorsement` of the ally's signing key and the next recipient list
// with the ally added; the server stores both in one transaction
// (`POST /v1/me/allies/{ally_id}/approve`). Nothing else makes a link
// active, whether it began as an email invitation or an alliance proposal.
// What is signed is decided in approval.ts.

import { api, ApiError, describeError, seg } from '../api.ts';
import type { PersonEndorsement, RecipientManifest, Signed } from '../crypto/proto.ts';
import type { ApproveAlly } from '../types.ts';
import { planApproval, type ApprovalTarget, type Confirmed } from './approval.ts';
import { endorsements } from './endorsements.svelte.ts';
import type { AccountKeys } from './keyring.svelte.ts';
import { ManifestTrustError } from './manifest-trust.ts';
import { signAndSend } from './manifests.ts';
import { CompareError, endorsementOf } from './person.ts';

export {
	approvalManifest,
	approvalWay,
	BY_LINK,
	codeForAlly,
	linkShared,
	listedWithOtherKey,
	planApproval,
	type ApprovalTarget,
	type ApprovalWay,
	type Confirmed,
	type PlannedApproval
} from './approval.ts';

/**
 * Approve `ally`: their endorsement (this account's existing one if it
 * verifies, else a new one for `shown`: the key whose code the member just
 * confirmed, or `BY_LINK` for the key the ally's link proof names) and the
 * recipient list with them added (`base` and `names`, the list the page
 * showed). `existing` defaults to this account's loaded
 * endorsement of the ally (endorsements.svelte.ts). Throws on failure; see
 * [approveErrorMessage].
 */
export async function approveAlly(
	keys: AccountKeys,
	instanceId: string,
	ally: ApprovalTarget,
	base: Signed<RecipientManifest>,
	shown: Confirmed | null,
	names?: ReadonlyMap<string, string>,
	existing: Signed<PersonEndorsement> | null = endorsementOf(
		endorsements.list,
		keys.userId,
		ally.ally_id
	)
): Promise<void> {
	const plan = planApproval(keys, instanceId, ally, base, existing, shown, names);
	await signAndSend(keys, instanceId, plan.manifest, (manifest) => {
		const body: ApproveAlly = { endorsement: plan.endorsement, manifest };
		return api.post(`/v1/me/allies/${seg(ally.ally_id)}/approve`, body);
	});
	endorsements.remember(plan.endorsement);
}

/** A sentence for what can go wrong approving. */
export function approveErrorMessage(e: unknown): string {
	if (e instanceof ManifestTrustError || e instanceof CompareError) return e.message;
	if (e instanceof ApiError) {
		switch (e.code) {
			case 'ally_not_active':
			case 'ally_already_in_manifest':
				return 'Your recipient list still names an ally who left or replaced their keys. Confirm the updated list on the Allies page first.';
			case 'manifest_version_mismatch':
			case 'manifest_prev_mismatch':
				return 'Your recipient list changed in another tab. Reload this page and try again.';
			case 'not_pending':
			case 'already_active':
				return 'This ally was already approved or removed elsewhere.';
			case 'stale_key':
			case 'stale_recipient_key':
				return "The ally's keys changed. Reload the page and compare the new safety code.";
		}
	}
	return describeError(e);
}
