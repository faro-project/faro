<script lang="ts">
	// One member, seen by their ally: /supporting/member?id=usr_…
	//
	// The id is read from the address in the browser (pages are prerendered,
	// so there is no server-side route per member).
	import { onMount } from 'svelte';
	import { goto } from '$app/navigation';
	import { resolve } from '$app/paths';
	import { api, describeError, seg } from '#lib/api.ts';
	import FeedView from '#lib/feed/FeedView.svelte';
	import { date } from '#lib/format.ts';
	import { exceptionLine, personAnchor } from '#lib/notifications.ts';
	import { session } from '#lib/session.svelte.ts';
	import type { NotificationSettings, SupportedMember } from '#lib/types.ts';
	import ComparePerson from '#lib/ui/ComparePerson.svelte';
	import Gate from '#lib/ui/Gate.svelte';
	import Icon from '#lib/ui/Icon.svelte';
	import Info from '#lib/ui/Info.svelte';

	let memberId = $state('');
	let member = $state<SupportedMember | null>(null);
	let view = $state<'loading' | 'ok' | 'missing' | 'error'>('loading');
	let error = $state('');
	type Tab = 'activity' | 'notifications' | 'code';
	let tab = $state<Tab>('activity');
	const TABS: { id: Tab; label: string }[] = [
		{ id: 'activity', label: 'Activity' },
		{ id: 'notifications', label: 'Notifications' },
		{ id: 'code', label: 'Safety code' }
	];

	/** Arrow keys, Home and End move between the tabs (WAI-ARIA tabs pattern). */
	function tabKey(e: KeyboardEvent) {
		const i = TABS.findIndex((t) => t.id === tab);
		const next =
			e.key === 'ArrowRight'
				? (i + 1) % TABS.length
				: e.key === 'ArrowLeft'
					? (i + TABS.length - 1) % TABS.length
					: e.key === 'Home'
						? 0
						: e.key === 'End'
							? TABS.length - 1
							: -1;
		if (next < 0) return;
		e.preventDefault();
		tab = TABS[next].id;
		document.getElementById(`tab-${tab}`)?.focus();
	}
	/** How the viewer hears about people: loaded when the tab opens. */
	let notify = $state<NotificationSettings | null>(null);
	let notifyError = $state('');
	$effect(() => {
		if (tab !== 'notifications' || notify) return;
		notifyError = '';
		api
			.get<NotificationSettings>('/v1/me/notification-settings')
			.then((s) => (notify = s))
			.catch((e) => (notifyError = describeError(e)));
	});
	let leaveDialog = $state<HTMLDialogElement | null>(null);
	let leaveBusy = $state(false);
	let leaveError = $state('');
	let loadedFor = '';

	onMount(() => {
		memberId = new URLSearchParams(location.search).get('id') ?? '';
	});

	async function load() {
		view = 'loading';
		try {
			const all = await api.get<SupportedMember[]>('/v1/ally/members');
			member = all.find((m) => m.member_id === memberId) ?? null;
			view = member ? 'ok' : 'missing';
		} catch (e) {
			error = describeError(e);
			view = 'error';
		}
	}

	$effect(() => {
		const u = session.user;
		const k = `${u?.id}:${memberId}`;
		if (u?.roles.ally && memberId && k !== loadedFor) {
			loadedFor = k;
			void load();
		}
	});

	async function leave() {
		if (!member) return;
		leaveBusy = true;
		leaveError = '';
		try {
			await api.delete(`/v1/ally/members/${seg(member.member_id)}`);
			leaveDialog?.close();
			await goto(resolve('/supporting'));
		} catch (e) {
			leaveError = describeError(e);
		} finally {
			leaveBusy = false;
		}
	}
</script>

<svelte:head>
	<title>{member ? `${member.display_name} · ` : ''}Supporting · Faro</title>
</svelte:head>

<Gate role="ally">
	{#snippet children(user)}
		<p class="back-row">
			<a class="back" href={resolve('/supporting')}>
				<Icon name="arrow-left" /> People you support
			</a>
		</p>
		{#if view === 'loading'}
			<p class="muted loading" role="status">Loading…</p>
		{:else if view === 'error'}
			<div class="notice error" role="alert"><p>{error}</p></div>
		{:else if view === 'missing' || !member}
			<section class="card">
				<h1>Not found</h1>
				<p>
					You aren't an ally for this person (any more). They may have removed you, or the link is
					wrong.
				</p>
			</section>
		{:else}
			<div class="page-head">
				<h1>{member.display_name}</h1>
				<p>
					{member.state === 'active'
						? `You have been ${member.display_name}'s ally since ${date(member.activated_at_ms ?? member.created_at_ms)}.`
						: `${member.display_name} hasn't approved you yet.`}
				</p>
			</div>

			<div class="tabs" role="tablist" aria-label="Sections" tabindex="-1" onkeydown={tabKey}>
				{#each TABS as t (t.id)}
					<button
						id="tab-{t.id}"
						role="tab"
						type="button"
						aria-selected={tab === t.id}
						aria-controls="tabpanel"
						tabindex={tab === t.id ? 0 : -1}
						onclick={() => (tab = t.id)}
					>
						{t.label}
					</button>
				{/each}
			</div>

			<div id="tabpanel" role="tabpanel" aria-labelledby="tab-{tab}" tabindex="0">
				{#if tab === 'activity'}
					{#if member.state === 'active'}
						<FeedView
							viewer={user}
							sources={[
								{
									memberId: member.member_id,
									viewing: 'ally',
									name: member.display_name,
									memberKeys: member.member_keys,
									nameOf: (id) => (id === user.id ? 'You' : undefined)
								}
							]}
						/>
					{:else}
						<div class="empty">
							<p>You'll see {member.display_name}'s activity once they approve you.</p>
						</div>
					{/if}
				{:else if tab === 'notifications'}
					<section class="card">
						<h2>
							Notifications about {member.display_name}
							<Info label="What notifications contain">
								Emails and pushes never contain details, only that something happened. Open Faro to
								read them.
							</Info>
						</h2>
						{#if notifyError}
							<div class="notice error" role="alert"><p>{notifyError}</p></div>
						{:else if !notify}
							<p class="muted loading" role="status">Loading…</p>
						{:else}
							<p>{exceptionLine(notify, member.member_id, member.display_name)}</p>
							<a href="{resolve('/notifications')}#{personAnchor(member.member_id)}">
								Change how you hear about {member.display_name}
							</a>
						{/if}
					</section>
				{:else}
					<section class="card">
						<h2>Safety code</h2>
						<ComparePerson
							person={{ id: member.member_id, name: member.display_name }}
							served={member.member_keys}
							viewer={user}
						/>
						<p class="muted small">
							{member.display_name} finds the code on their Allies page, under “Safety code” beside your
							name.
						</p>
					</section>
				{/if}
			</div>

			<section class="leave">
				<button
					class="link"
					type="button"
					onclick={() => {
						leaveError = '';
						leaveDialog?.showModal();
					}}
				>
					Stop being {member.display_name}'s ally…
				</button>
			</section>

			<dialog bind:this={leaveDialog} closedby="any" aria-labelledby="leave-title">
				<h2 id="leave-title">Stop being {member.display_name}'s ally?</h2>
				<p>
					You lose access to their reports and alerts right away. Faro tells {member.display_name} and
					their other allies.
				</p>
				{#if leaveError}<div class="notice error" role="alert"><p>{leaveError}</p></div>{/if}
				<div class="actions">
					<button class="danger" type="button" onclick={leave} disabled={leaveBusy}>
						{leaveBusy ? 'Leaving…' : 'Stop being their ally'}
					</button>
					<button class="secondary" type="button" onclick={() => leaveDialog?.close()}>
						Cancel
					</button>
				</div>
			</dialog>
		{/if}
	{/snippet}
</Gate>

<style>
	.back-row {
		margin: -0.75rem 0 1rem;
	}

	.tabs {
		display: flex;
		gap: 0.25rem;
		border-bottom: 1px solid var(--border);
		margin-bottom: 1.25rem;
		overflow-x: auto;
	}

	.tabs button {
		background: none;
		border: none;
		border-bottom: 2px solid transparent;
		border-radius: 0;
		color: var(--muted);
		font-size: 0.8rem;
		padding: 0.5rem 0.75rem;
		margin-bottom: -1px;
		min-height: 0;
	}

	.tabs button:hover {
		color: var(--text);
	}

	.tabs button[aria-selected='true'] {
		color: var(--text);
		border-bottom-color: var(--accent);
	}

	.leave {
		margin-top: 3rem;
		padding-top: 1rem;
		border-top: 1px solid var(--border);
		font-size: 0.88rem;
	}
</style>
