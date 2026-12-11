<script lang="ts">
	// Activity, in one list: the member's own feed (exactly what their allies
	// see, §6, §12 "full transparency", opened with the member's own key)
	// and the feeds of everyone they support as an ally, newest first, with
	// a person picker among the filters. Someone who is only an ally sees the
	// people they support; someone who is only a member, their own.
	import { resolve } from '$app/paths';
	import { api } from '#lib/api.ts';
	import FeedView from '#lib/feed/FeedView.svelte';
	import type { FeedSource } from '#lib/feed/member-feed.svelte.ts';
	import { session } from '#lib/session.svelte.ts';
	import type { DeviceSummary, MyAllies, Platform, SupportedMember } from '#lib/types.ts';
	import Gate from '#lib/ui/Gate.svelte';

	let deviceNames = $state<Record<string, string>>({});
	let devicePlatforms = $state<Record<string, Platform>>({});
	let allyNames = $state<Record<string, string>>({});
	let supported = $state<SupportedMember[]>([]);
	let supportedLoaded = $state(false);
	let loadedFor = '';

	$effect(() => {
		const u = session.user;
		if (!u || u.id === loadedFor) return;
		loadedFor = u.id;
		if (u.roles.member) {
			api
				.get<DeviceSummary[]>('/v1/me/devices')
				.then((ds) => {
					deviceNames = Object.fromEntries(ds.map((d) => [d.device_id, d.name]));
					devicePlatforms = Object.fromEntries(ds.map((d) => [d.device_id, d.platform]));
				})
				.catch(() => {});
			api
				.get<MyAllies>('/v1/me/allies')
				.then(
					(m) => (allyNames = Object.fromEntries(m.allies.map((a) => [a.ally_id, a.display_name])))
				)
				.catch(() => {});
		}
		if (u.roles.ally) {
			api
				.get<SupportedMember[]>('/v1/ally/members')
				.then((ms) => (supported = ms))
				.catch(() => {})
				.finally(() => (supportedLoaded = true));
		} else {
			supportedLoaded = true;
		}
	});

	/** You first (a member with keys), then the people you support, by name. */
	let sources = $derived.by((): FeedSource[] => {
		const u = session.user;
		if (!u) return [];
		const out: FeedSource[] = [];
		if (u.roles.member && session.hasKeys)
			out.push({
				memberId: u.id,
				viewing: 'member',
				name: 'You',
				deviceNames,
				devicePlatforms,
				nameOf: (id) => allyNames[id]
			});
		const active = supported
			.filter((m) => m.state === 'active')
			.sort((a, b) => a.display_name.localeCompare(b.display_name));
		for (const m of active)
			out.push({
				memberId: m.member_id,
				viewing: 'ally',
				name: m.display_name,
				memberKeys: m.member_keys,
				nameOf: (id) => (id === u.id ? 'You' : undefined)
			});
		return out;
	});

	let waiting = $derived(supported.filter((m) => m.state !== 'active').length);
</script>

<svelte:head>
	<title>Activity · Faro</title>
</svelte:head>

<Gate>
	{#snippet children(user)}
		<div class="page-head">
			<h1>Activity</h1>
			{#if user.roles.member && user.roles.ally}
				<p>
					Your own activity and that of the people you support, in one list. Yours is exactly what
					your allies see. If something was flagged by mistake, tell your allies; that conversation
					is the point.
				</p>
			{:else if user.roles.member}
				<p>
					This is exactly what your allies see: alerts, flagged moments and daily reports from your
					computers. If something was flagged by mistake, tell your allies; that conversation is the
					point.
				</p>
			{:else if user.roles.ally}
				<p>
					Alerts, flagged moments and daily reports from the people you support, in one list. Open
					<a href={resolve('/supporting')}>Supporting</a> for one person's notifications and safety code.
				</p>
			{:else}
				<p>
					Activity is for members and allies. Ask the instance's admin for an invitation, or accept
					someone's invitation to be their ally.
				</p>
			{/if}
		</div>
		{#if user.roles.member && !session.hasKeys}
			<div class="notice info">
				<p>
					Nothing of yours to show yet. <a href={resolve('/keys')}>Set up your keys</a>, then
					<a href={resolve('/computers')}>add a computer</a>.
				</p>
			</div>
		{/if}
		{#if waiting}
			<p class="muted small">
				{waiting === 1 ? 'One person you support hasn’t' : `${waiting} people you support haven’t`}
				approved you yet. Their activity shows here once they do.
			</p>
		{/if}
		{#if sources.length}
			<FeedView viewer={user} {sources} />
		{:else if supportedLoaded && (user.roles.ally || (user.roles.member && session.hasKeys))}
			<div class="empty"><p>Nothing to show yet.</p></div>
		{/if}
	{/snippet}
</Gate>
