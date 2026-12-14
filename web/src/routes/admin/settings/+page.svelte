<script lang="ts">
	import { onMount } from 'svelte';
	import { api, describeError } from '#lib/api.ts';
	import BlockScreenSettingsForm from '#lib/admin/BlockScreenSettingsForm.svelte';
	import DailyPassageSettingsForm from '#lib/admin/DailyPassageSettingsForm.svelte';
	import GroupSettingsForm from '#lib/admin/GroupSettingsForm.svelte';
	import SettingsForm from '#lib/admin/SettingsForm.svelte';
	import type { InstanceSettings } from '#lib/types.ts';

	let settings = $state<InstanceSettings | null>(null);
	let error = $state('');

	async function load() {
		error = '';
		try {
			settings = await api.get<InstanceSettings>('/admin/api/settings');
		} catch (e) {
			error = describeError(e);
		}
	}

	onMount(load);
</script>

<svelte:head>
	<title>Settings · Admin · Faro</title>
</svelte:head>

<h1>Settings</h1>
<p class="muted">
	The instance name, web address, mail server and HTTPS are set in faro.toml or FARO_* variables on
	the server.
</p>

{#if error}
	<div class="notice error" role="alert">{error}</div>
	<button class="secondary" type="button" onclick={load}>Try again</button>
{:else if !settings}
	<p class="muted loading" role="status">Loading…</p>
{:else}
	<SettingsForm
		{settings}
		heading="Registration, retention, check-ins and updates"
		submitLabel="Save settings"
		showLiveness
		showUpdates
		onsaved={(s) => (settings = s)}
	/>
	<GroupSettingsForm groups={settings.groups} onsaved={(g) => settings && (settings.groups = g)} />
	<BlockScreenSettingsForm
		offered={settings.block_screen_words}
		onsaved={(s) => settings && (settings.block_screen_words = s.block_screen_words)}
	/>
	<DailyPassageSettingsForm
		offered={settings.daily_passage}
		onsaved={(s) => settings && (settings.daily_passage = s.daily_passage)}
	/>
{/if}
