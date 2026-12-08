<script lang="ts">
	// "Group encryption" (GROUPS.md §10.3, §10.5): the group's signed member
	// list, and the roster work facilitators' browsers do. Everyone uses
	// their account keys (docs/PROTOCOL.md §15.6): nothing is made here, and
	// nothing is sealed to a key that depends on what kind of person someone
	// is.
	//
	// * Everyone: the roster is checked against this browser's checkpoint
	//   (`roster-sync.ts`). Anything that doesn't check out is refused, the
	//   last accepted list is kept, and a warning is shown. Someone whose
	//   account has no keys yet is asked to make them (<UnlockKeys>).
	// * Facilitators: once their keys are unlocked, their browser signs what
	//   is pending (leaves and removals) and rotates the group key. Joins,
	//   other people's new keys and role changes are shown for approval
	//   first: they add a reader with a key from the server, or change who
	//   signs the member list, on the server's word. A join or key change is
	//   shown with whether the keys check out and whether the facilitator
	//   compared codes with that person, and one whose keys don't check out
	//   is never offered for signing.
	// * While someone who left is still in the signed list, whole-group
	//   posting waits: "Waiting for a facilitator to update the group".
	import { place } from '#place';
	import { untrack } from 'svelte';
	import { api, describeError, seg } from '../../api.ts';
	import type { AccountPublicKeys } from '../../crypto/account.ts';
	import { unb64 } from '../../crypto/bytes.ts';
	import { formatKeyId, keyId } from '../../crypto/keys.ts';
	import { checkpointOf, type RosterChange, type RosterState } from '../../crypto/roster.ts';
	import { instance } from '../../instance.svelte.ts';
	import { endorsements } from '../../keys/endorsements.svelte.ts';
	import { keyring } from '../../keys/keyring.svelte.ts';
	import { verificationOf } from '../../keys/person.ts';
	import {
		canSign,
		loadRoster,
		rosterPending,
		signerOf,
		signPendingWork
	} from '../../roster-api.ts';
	import {
		changeKey,
		checkPendingKeys,
		type PendingKeyCheck,
		type RosterPending
	} from '../../roster-sync.ts';
	import { session } from '../../session.svelte.ts';
	import type { GroupView, Page, RosterEntry as Person, User } from '../../types.ts';
	import ComparePerson from '../ComparePerson.svelte';
	import UnlockKeys from '../UnlockKeys.svelte';

	let {
		group,
		user,
		onstatus
	}: {
		group: GroupView;
		user: User;
		/** Whole-group posting must wait while `postingPaused`. */
		onstatus?: (s: { postingPaused: boolean; roster: RosterState | null }) => void;
	} = $props();

	let roster = $state.raw<RosterState | null>(null);
	let warning = $state('');
	let pending = $state.raw<RosterPending | null>(null);
	let needsApproval = $state.raw<RosterChange[]>([]);
	let refused = $state.raw<RosterChange[]>([]);
	let names = $state<Record<string, string>>({});
	let busy = $state(false);
	let error = $state('');
	let loadError = $state('');
	let autoRanFor = '';

	let isFacilitator = $derived(
		group.my_role === 'facilitator' && !group.archived_at_ms && !group.groups_disabled
	);
	let inRoster = $derived(!!roster && Object.hasOwn(roster.members, user.id));
	let memberCount = $derived(roster ? Object.keys(roster.members).length : 0);

	async function refresh() {
		loadError = '';
		try {
			const r = await loadRoster(group.id, user.id);
			roster = r.state;
			warning = r.warning ?? '';
			pending = await rosterPending(group.id);
			onstatus?.({ postingPaused: pending.posting_paused, roster });
		} catch (e) {
			loadError = describeError(e);
		}
	}

	$effect(() => {
		if (group.id && user.id) untrack(() => void refresh());
	});

	// A facilitator's own comparisons, to say who they have verified.
	$effect(() => {
		if (isFacilitator) endorsements.load(user.id).catch(() => {});
	});

	let keys = $derived(keyring.for(user.id));
	let signerNow = $derived(keys ? signerOf(keys) : null);
	let mayAct = $derived(!!signerNow && !!roster && canSign(roster, signerNow));

	async function work(approved?: Set<string>) {
		const k = keyring.for(user.id);
		if (!k || !roster || warning) return;
		busy = true;
		error = '';
		try {
			const r = await signPendingWork(group.id, roster, signerOf(k), approved);
			roster = r.state;
			pending = r.pending;
			needsApproval = r.needsApproval;
			refused = r.refused;
			onstatus?.({ postingPaused: pending.posting_paused, roster });
		} catch (e) {
			error =
				e instanceof Error && !(e as { status?: number }).status ? e.message : describeError(e);
		} finally {
			busy = false;
		}
	}

	// Pending work is done automatically when a facilitator's keys are open.
	$effect(() => {
		if (!isFacilitator || !mayAct || !pending || warning || busy) return;
		const key = `${checkpointOf(roster!)?.seq ?? -1}:${pending.changes.length}`;
		if (key === autoRanFor || pending.changes.length === 0) return;
		autoRanFor = key;
		void work();
	});

	// Names for the approval list.
	$effect(() => {
		const ids = needsApproval.map((c) => c.user_id).filter((id) => !(id in names));
		if (!ids.length) return;
		void (async () => {
			const found: Record<string, string> = {};
			let cursor: string | null = null;
			for (let i = 0; i < 50 && ids.some((id) => !(id in found)); i++) {
				const qs: string = cursor ? `?cursor=${encodeURIComponent(cursor)}` : '';
				const page: Page<Person> = await api
					.get<Page<Person>>(`/v1/groups/${seg(group.id)}/participants${qs}`)
					.catch(() => ({ items: [], next_cursor: null }));
				for (const p of page.items) found[p.user_id] = p.display_name;
				cursor = page.next_cursor;
				if (!cursor) break;
			}
			// Asked once per person, found or not.
			for (const id of ids) found[id] ??= 'Someone no longer in the group';
			names = { ...names, ...found };
		})();
	});

	function describe(c: RosterChange): string {
		switch (c.kind) {
			case 'join':
				return c.role === 'facilitator' ? 'joins, as a facilitator' : 'joins';
			case 'keys':
				return 'has new keys';
			case 'role':
				return c.role === 'facilitator' ? 'becomes a facilitator' : 'stops being a facilitator';
			case 'leave':
				return 'leaves the group';
			case 'remove':
				return 'is removed from the group';
		}
	}

	function keyOf(c: RosterChange): string {
		if (c.kind !== 'join' && c.kind !== 'keys') return '';
		try {
			return formatKeyId(keyId(unb64(c.enc_pubkey)));
		} catch {
			return '?';
		}
	}

	/** Whether the keys in a join or key change check out, and whether this facilitator compared codes. */
	function checkOf(c: RosterChange): PendingKeyCheck | null {
		const inst = instance.info?.instance_id;
		if (!inst || !keys || !pending) return null;
		return checkPendingKeys(inst, c, pending.bindings, keys, endorsements.list);
	}

	/** The keys as the server named them, for comparing codes with that person. */
	function servedFor(c: RosterChange): AccountPublicKeys | null {
		if ((c.kind !== 'join' && c.kind !== 'keys') || !c.sign_pubkey) return null;
		const b =
			pending?.bindings && Object.hasOwn(pending.bindings, c.user_id)
				? pending.bindings[c.user_id]
				: null;
		return b ? { sign_pubkey: c.sign_pubkey, enc_pubkey: c.enc_pubkey, enc_binding: b } : null;
	}

	/** The changes that may be approved: any that name keys must have keys that check out. */
	let approvable = $derived(
		needsApproval.filter((c) => {
			if (c.kind !== 'join' && c.kind !== 'keys') return true;
			const k = checkOf(c);
			return !!k && k.ok;
		})
	);
</script>

<section class="section" aria-labelledby="group-keys-h">
	<h2 id="group-keys-h">Group encryption</h2>

	{#if warning}
		<div class="notice warn" role="alert"><p>{warning}</p></div>
	{/if}
	{#if loadError}
		<div class="notice error" role="alert"><p>{loadError}</p></div>
	{/if}
	{#if pending?.posting_paused}
		<div class="notice info" role="status">
			<p>
				Waiting for a facilitator to update the group. Posts to the whole group are paused until
				then; you can still send to people by name.
			</p>
		</div>
	{/if}

	{#if !session.hasKeys}
		<h3>Your keys are needed here</h3>
		<p>
			What people share with the whole group is encrypted on their own devices, so only people in
			the group can read it. To receive it, you need your keys. Faro makes them in {place.yours}
			and shows you a recovery code.
		</p>
		<UnlockKeys {user} onunlocked={() => void refresh()} />
	{:else if roster}
		<p class="muted">
			{#if inRoster}
				{place.Here} checked the group's signed member list: {memberCount}
				{memberCount === 1 ? 'person' : 'people'}, update {roster.next_seq}.
			{:else if roster.next_seq === 0}
				The group's member list hasn't been signed yet.
			{:else}
				Waiting for a facilitator to add you to the group's encryption.
			{/if}
		</p>
	{/if}

	{#if isFacilitator && session.hasKeys}
		{#if !keys}
			{#if pending && (pending.changes.length > 0 || pending.snapshot_due)}
				<h3>Update the group</h3>
				<p class="muted">
					The group's member list has changes to sign. Unlock your keys and {place.yours} signs them and
					makes a new group key, so people who left can't read what comes next.
				</p>
				<UnlockKeys {user} />
			{/if}
		{:else if signerNow && roster && !mayAct}
			<p class="muted small">Another facilitator signs the group's changes.</p>
		{:else if mayAct}
			{#if busy}<p class="muted" role="status">Updating the group…</p>{/if}
			{#if error}<div class="notice error" role="alert"><p>{error}</p></div>{/if}
			{#if refused.length}
				<div class="notice warn" role="alert">
					<p>
						The server offered keys that weren't signed: keys for you that aren't the ones in
						{place.yours}, or keys for {refused.length === 1 ? 'someone' : 'people'} that don't check
						out. Ask the person who runs this instance.
					</p>
				</div>
			{/if}
			{#if needsApproval.length}
				<div class="card">
					<h3>Changes to the group's member list</h3>
					<p>
						The server says these changes are due. Each one changes who can read what the group
						shares, or who facilitates it, so {place.yours} signs it only once you approve. Check that
						each is something the group expects. Key ids are shown so you can compare them, and so is
						whether you have compared safety codes with that person.
					</p>
					<ul class="approve">
						{#each needsApproval as c (c.user_id)}
							{@const check = checkOf(c)}
							{@const served = servedFor(c)}
							<li>
								<strong>{c.user_id === user.id ? 'You' : (names[c.user_id] ?? c.user_id)}</strong>
								{describe(c)}
								<span class="mono small">{keyOf(c)}</span>
								{#if check && !check.ok}
									<span class="chip urgent">Keys don't check out</span>
									<span class="small">
										These keys can't be signed: {check.reason}. Ask the person who runs this
										instance.
									</span>
								{:else if check}
									{@const v = verificationOf(check.status)}
									{#if v === 'verified'}
										<span class="chip good">Code checked</span>
									{:else if v === 'changed'}
										<span class="chip urgent">Keys replaced</span>
										<span class="small">
											They replaced their keys since you compared safety codes. Compare the new code
											before you approve.
										</span>
									{:else}
										<span class="chip pending">Not compared yet</span>
									{/if}
									{#if v !== 'verified' && served && c.user_id !== user.id}
										<details class="compare">
											<summary class="small">Compare safety codes</summary>
											<ComparePerson
												person={{ id: c.user_id, name: names[c.user_id] ?? 'this person' }}
												{served}
												viewer={user}
											/>
										</details>
									{/if}
								{/if}
							</li>
						{/each}
					</ul>
					<div class="actions">
						<button
							class="primary"
							type="button"
							disabled={busy || approvable.length === 0}
							onclick={() => work(new Set(approvable.map(changeKey)))}
						>
							{approvable.length === needsApproval.length
								? `Approve ${needsApproval.length === 1 ? 'it' : `all ${needsApproval.length}`}`
								: `Approve the ${approvable.length === 1 ? 'one' : approvable.length} that check out`}
						</button>
					</div>
				</div>
			{/if}
		{/if}
		{#if pending?.waiting_for_keys.length}
			<p class="muted small">
				{pending.waiting_for_keys.length}
				{pending.waiting_for_keys.length === 1 ? 'person has' : 'people have'} no keys yet. They're added
				once they make them.
			</p>
		{/if}
	{/if}
</section>

<style>
	.approve {
		list-style: none;
		padding: 0;
		margin: 0 0 1rem;
		border: 1px solid var(--border);
		border-radius: var(--radius-sm);
		background: var(--surface-2);
	}

	.approve li {
		padding: 0.45rem 0.75rem;
		border-top: 1px solid var(--border);
		font-size: 0.94rem;
	}

	.approve li:first-child {
		border-top: none;
	}

	.approve strong {
		font-family: var(--mono);
		font-size: 0.86rem;
		font-weight: 600;
		letter-spacing: -0.01em;
	}

	.approve .mono {
		font-size: 0.76rem;
		color: var(--muted);
		margin-left: 0.25rem;
	}

	.compare {
		margin-top: 0.4rem;
	}
</style>
