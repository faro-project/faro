<script lang="ts">
	// One group: /groups/view?id=… (docs/GROUPS.md §8.1, §9, §17).
	//
	// The id is read from the address in the browser (pages are prerendered,
	// so there is no server-side route per group). Someone who isn't in the
	// group gets a 404 from the API and sees "not found", as if it didn't
	// exist.
	//
	// Alliance proposals, meetings and the roster's person actions are
	// #122 (WaitingForYou, MeetingCard, RosterPersonActions); "What this group
	// can see about me" is #124 (SharingSettings).
	//
	// GroupKeys (#125) is the group's signed member list and epoch keys: it
	// warns when the list doesn't check out, and facilitators' browsers sign
	// pending changes from it.

	import { onMount } from 'svelte';
	import { goto } from '$app/navigation';
	import { resolve } from '$app/paths';
	import { api, ApiError, seg } from '#lib/api.ts';
	import { date } from '#lib/format.ts';
	import { leaveConfirmation } from '#lib/groups.ts';
	import { groupError } from '#lib/groups-api.ts';
	import { proposals } from '#lib/proposals.svelte.ts';
	import { session } from '#lib/session.svelte.ts';
	import type { RosterState } from '#lib/crypto/roster.ts';
	import type { GroupAlly, GroupView } from '#lib/types.ts';
	import Gate from '#lib/ui/Gate.svelte';
	import CheckIns from '#lib/ui/groups/CheckIns.svelte';
	import GroupHistory from '#lib/ui/groups/GroupHistory.svelte';
	import GroupKeys from '#lib/ui/groups/GroupKeys.svelte';
	import GroupSafetyCode from '#lib/ui/groups/GroupSafetyCode.svelte';
	import InvitePeople from '#lib/ui/groups/InvitePeople.svelte';
	import ManageGroup from '#lib/ui/groups/ManageGroup.svelte';
	import MeetingCard from '#lib/ui/groups/MeetingCard.svelte';
	import PairingCards from '#lib/ui/groups/PairingCards.svelte';
	import Roster from '#lib/ui/groups/Roster.svelte';
	import RosterPersonActions from '#lib/ui/groups/RosterPersonActions.svelte';
	import SharingSettings from '#lib/ui/groups/SharingSettings.svelte';
	import WaitingForYou from '#lib/ui/groups/WaitingForYou.svelte';
	import Icon from '#lib/ui/Icon.svelte';
	import ReachOut from '#lib/ui/ReachOut.svelte';

	let groupId = $state('');
	let group = $state<GroupView | null>(null);
	let view = $state<'loading' | 'ok' | 'missing' | 'error'>('loading');
	let error = $state('');
	let tab = $state<'group' | 'manage'>('group');
	let historyVersion = $state(0);
	/** From GroupKeys: the roster this browser verified, and whether whole-group posting waits. */
	let postingPaused = $state(false);
	let roster = $state.raw<RosterState | null>(null);
	let loadedFor = '';

	onMount(() => {
		groupId = new URLSearchParams(location.search).get('id') ?? '';
	});

	async function load() {
		view = 'loading';
		try {
			group = await api.get<GroupView>(`/v1/groups/${seg(groupId)}`);
			view = 'ok';
		} catch (e) {
			if (e instanceof ApiError && e.status === 404) {
				view = 'missing';
			} else {
				error = groupError(e);
				view = 'error';
			}
		}
	}

	$effect(() => {
		const u = session.user;
		const k = `${u?.id}:${groupId}`;
		if (u && groupId && k !== loadedFor) {
			loadedFor = k;
			void load();
			void proposals.refresh(u.roles);
		}
	});

	/** The group changed: keep the new copy (or fetch one) and the history. */
	async function changed(next?: GroupView) {
		historyVersion++;
		if (next) {
			group = next;
			return;
		}
		try {
			group = await api.get<GroupView>(`/v1/groups/${seg(groupId)}`);
		} catch {
			// The page keeps what it has; reloading shows the current state.
		}
	}

	let isFacilitator = $derived(group?.my_role === 'facilitator');
	let archived = $derived(!!group?.archived_at_ms);
	/** Closed, or switched off for the whole instance: read-only either way. */
	let readOnly = $derived(archived || !!group?.groups_disabled);
	let offer = $derived(
		!!group?.facilitator_offer_until_ms && group.facilitator_offer_until_ms > Date.now()
	);
	let myAlliesInvitable = $derived(
		proposals.links.myAllies.filter((a) => a.state === 'active').map((a) => a.id)
	);
	let people = $state<{ id: string; name: string }[]>([]);

	$effect(() => {
		// Names for the "pick from your allies" list come from the allies page's data.
		const ids = myAlliesInvitable;
		if (!ids.length) {
			people = [];
			return;
		}
		void api
			.get<{ allies: { ally_id: string; display_name: string; state: string }[] }>('/v1/me/allies')
			.then(
				(r) =>
					(people = r.allies
						.filter((a) => a.state === 'active')
						.map((a) => ({ id: a.ally_id, name: a.display_name }))
						.sort((a, b) => a.name.localeCompare(b.name)))
			)
			.catch(() => (people = []));
	});

	// Facilitator offer: a facilitator asked, or the last facilitator's
	// account was deleted. Nobody becomes one without saying yes.
	let offerBusy = $state(false);
	let offerError = $state('');

	async function answerOffer(accept: boolean) {
		offerBusy = true;
		offerError = '';
		try {
			const path = `/v1/groups/${seg(groupId)}/facilitator-offer/${accept ? 'accept' : 'decline'}`;
			if (accept) {
				await changed(await api.post<GroupView>(path));
			} else {
				await api.post<void>(path);
				await changed();
			}
		} catch (e) {
			offerError = groupError(e);
		} finally {
			offerBusy = false;
		}
	}

	// Leaving: always possible, one step, and alliances stay (§9). The
	// confirmation names the allies who are in this group, from a short list
	// the server keeps for exactly this (not the whole roster).
	let leaveDialog = $state<HTMLDialogElement | null>(null);
	let leaveBusy = $state(false);
	let leaveError = $state('');
	let leaveText = $state('');
	let leaveReady = $state(false);

	async function openLeave() {
		leaveError = '';
		leaveReady = false;
		leaveText = '';
		leaveDialog?.showModal();
		try {
			const allies = await api.get<GroupAlly[]>(`/v1/groups/${seg(groupId)}/me/allies`);
			leaveText = leaveConfirmation(allies.map((p) => p.display_name));
		} catch {
			leaveText = leaveConfirmation([]);
		}
		leaveReady = true;
	}

	async function leave() {
		leaveBusy = true;
		leaveError = '';
		try {
			await api.delete(`/v1/groups/${seg(groupId)}/me`);
			leaveDialog?.close();
			await goto(resolve('/groups'));
		} catch (e) {
			leaveError = groupError(e);
		} finally {
			leaveBusy = false;
		}
	}
</script>

<svelte:head>
	<title>{group ? `${group.name} · Groups` : 'Group'} · Faro</title>
</svelte:head>

<Gate>
	{#snippet children(user)}
		<p class="crumb">
			<a class="back" href={resolve('/groups')}><Icon name="arrow-left" /> Groups</a>
		</p>

		{#if view === 'loading'}
			<p class="muted loading" role="status">Loading…</p>
		{:else if view === 'missing'}
			<section class="card">
				<h1>Group not found</h1>
				<p>
					This group doesn't exist, or you're not in it. If someone invited you, open the invitation
					from your email or from <a href={resolve('/groups')}>your groups</a>.
				</p>
			</section>
		{:else if view === 'error'}
			<div class="notice error" role="alert"><p>{error}</p></div>
			<button class="secondary" type="button" onclick={load}>Try again</button>
		{:else if group}
			<div class="page-head">
				<h1>
					{group.name}
					{#if archived}<span class="chip off">Closed</span>{/if}
				</h1>
				{#if group.description}<p class="description">{group.description}</p>{/if}
				<p class="meta">
					{group.participant_count}
					{group.participant_count === 1 ? 'person' : 'people'}
					{#if group.facilitators.length}
						· Facilitated by {group.facilitators.map((f) => f.display_name).join(', ')}
					{/if}
				</p>
			</div>

			{#if archived}
				<div class="notice warn" role="status">
					<p>
						This group was closed. You can still read it
						{#if group.delete_after_ms}until {date(group.delete_after_ms)}, when it is deleted{/if}.
						You can still stop sharing with it or leave.
					</p>
				</div>
			{:else if group.groups_disabled}
				<div class="notice warn" role="status">
					<p>
						Groups are switched off on this instance, so this group can only be read for now. You
						can still stop sharing with it or leave.
					</p>
				</div>
			{/if}

			{#if offer && !archived}
				<div class="notice info" role="status">
					<p>
						{#if group.no_facilitator}
							This group has no facilitator. You've been asked to take the role, so someone can
							invite people and look after the group.
						{:else}
							A facilitator asked you to become a facilitator of this group too. Facilitators can
							edit the group, invite and remove people, and close it. If the group is listed, your
							name is shown in its listing.
						{/if}
					</p>
					<div class="actions">
						<button
							class="primary small"
							type="button"
							disabled={offerBusy}
							onclick={() => answerOffer(true)}
						>
							Become a facilitator
						</button>
						<button
							class="secondary small"
							type="button"
							disabled={offerBusy}
							onclick={() => answerOffer(false)}
						>
							Not now
						</button>
					</div>
					{#if offerError}<p class="field-error" role="alert">{offerError}</p>{/if}
				</div>
			{:else if group.no_facilitator}
				<div class="notice info" role="status">
					<p>
						This group has no facilitator at the moment. Nobody can invite people or change it until
						one is chosen.
					</p>
				</div>
			{/if}

			{#if isFacilitator && !readOnly}
				<nav class="tabs" aria-label="Group">
					<button
						type="button"
						aria-current={tab === 'group' ? 'page' : undefined}
						onclick={() => (tab = 'group')}
					>
						Group
					</button>
					<button
						type="button"
						aria-current={tab === 'manage' ? 'page' : undefined}
						onclick={() => (tab = 'manage')}
					>
						Manage
					</button>
				</nav>
			{/if}

			{#if tab === 'manage' && isFacilitator && !readOnly}
				<ManageGroup
					{group}
					myId={user.id}
					{people}
					onchanged={changed}
					onarchived={() => goto(resolve('/groups'))}
				/>
			{:else}
				{#if !readOnly}
					<section class="section reach" aria-labelledby="reach-h">
						<div>
							<h2 id="reach-h">Struggling?</h2>
							<p class="muted small">
								Reach out to your allies, the facilitators or people here. They're told right away,
								without any details. Answers show on your <a href={resolve('/')}>home page</a>.
							</p>
						</div>
						<ReachOut
							{user}
							groupId={group.id}
							participants={group.participant_count}
							{roster}
							{postingPaused}
						/>
					</section>
				{/if}
				<PairingCards groupId={group.id} {readOnly} />
				<WaitingForYou groupId={group.id} {readOnly} />
				<MeetingCard {group} />
				<CheckIns {group} {user} {roster} {postingPaused} {readOnly} />

				<section class="section" aria-labelledby="roster-h">
					<h2 id="roster-h">People</h2>
					<Roster groupId={group.id} myId={user.id} signed={roster}>
						{#snippet actions(person)}
							<RosterPersonActions {groupId} {person} {readOnly} />
						{/snippet}
					</Roster>
				</section>

				{#if group.can_invite && !isFacilitator}
					<InvitePeople {group} {people} oninvited={() => changed()} />
				{/if}

				<section class="section" aria-labelledby="history-h">
					<h2 id="history-h">History</h2>
					<p class="muted">
						Everyone in the group can see who joined, left or was removed, so nobody is added
						unseen.
					</p>
					<GroupHistory groupId={group.id} version={historyVersion} />
				</section>

				<GroupKeys
					{group}
					{user}
					onstatus={(s) => {
						postingPaused = s.postingPaused;
						roster = s.roster;
					}}
				/>
				<GroupSafetyCode {roster} />

				<SharingSettings
					groupId={group.id}
					audience={group.participant_count}
					initial={group.my_sharing}
					{readOnly}
				/>

				{#if !user.roles.member}
					<p class="muted small">
						Want to use Faro on your own computer too? Joining a group doesn't require it. Ask the
						person who runs this instance how to get started.
					</p>
				{/if}

				<section class="section" aria-labelledby="leave-h">
					<h2 id="leave-h">Leave this group</h2>
					<p class="muted">You can leave at any time. Your alliances stay as they are.</p>
					<div class="actions">
						<button class="secondary" type="button" onclick={openLeave}>Leave group…</button>
					</div>
				</section>
			{/if}
		{/if}
	{/snippet}
</Gate>

<dialog bind:this={leaveDialog} closedby="any" aria-labelledby="leave-title">
	<h2 id="leave-title">Leave {group?.name ?? 'this group'}?</h2>
	{#if leaveReady}
		<p>{leaveText}</p>
		<p class="muted">The group's facilitators are told that you left.</p>
	{:else}
		<p class="muted" role="status">One moment…</p>
	{/if}
	{#if leaveError}<div class="notice error" role="alert"><p>{leaveError}</p></div>{/if}
	<div class="actions">
		<button class="danger" type="button" onclick={leave} disabled={leaveBusy || !leaveReady}>
			{leaveBusy ? 'Leaving…' : 'Leave group'}
		</button>
		<button class="secondary" type="button" onclick={() => leaveDialog?.close()}>Cancel</button>
	</div>
	<p class="muted small"><a href={resolve('/allies')}>Allies</a></p>
</dialog>

<style>
	.crumb {
		margin: 0 0 1rem;
	}

	h1 {
		display: flex;
		flex-wrap: wrap;
		align-items: center;
		gap: 0.3rem 0.6rem;
	}

	.description {
		white-space: pre-wrap;
		margin-bottom: 0.5rem;
	}

	.page-head .meta {
		font-family: var(--mono);
		font-size: 0.78rem;
		font-variant-numeric: tabular-nums;
	}

	.reach {
		display: flex;
		flex-wrap: wrap;
		align-items: center;
		justify-content: space-between;
		gap: 0.75rem;
		padding: 1rem 1.25rem;
		background: var(--surface);
		border: 1px solid var(--border);
		border-left: 2px solid var(--brand);
		border-radius: var(--radius);
		box-shadow: var(--shadow);
	}

	.reach h2 {
		margin: 0;
	}

	.reach p {
		margin: 0.2rem 0 0;
	}

	.tabs {
		display: flex;
		gap: 0.25rem;
		margin-bottom: 1.5rem;
		border-bottom: 1px solid var(--border);
	}

	.tabs button {
		background: none;
		border: none;
		border-bottom: 2px solid transparent;
		border-radius: 0;
		margin-bottom: -1px;
		min-height: 0;
		padding: 0.5rem 0.75rem;
		color: var(--muted);
		font-size: 0.82rem;
		font-weight: 500;
	}

	.tabs button:hover {
		color: var(--text);
	}

	.tabs button[aria-current='page'] {
		color: var(--text);
		border-bottom-color: var(--accent);
	}
</style>
