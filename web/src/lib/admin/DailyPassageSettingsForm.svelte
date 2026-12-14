<script lang="ts">
	// Whether the instance offers everyone a daily passage of Scripture and a
	// picture on Home (lib/ui/DailyPassage.svelte), saved with
	// PATCH /admin/api/settings as `{ daily_passage }`. Off by default. It
	// only decides whether Home offers it: whether a person turned it on, and
	// what they chose, is kept on their own device and never reaches the
	// instance's database.
	import { api, ApiError, describeError } from '#lib/api.ts';
	import type { InstanceSettings, SettingsPatch } from '#lib/types.ts';
	import Icon from '#lib/ui/Icon.svelte';

	let {
		offered,
		onsaved
	}: {
		offered: boolean;
		onsaved: (s: InstanceSettings) => void;
	} = $props();

	// svelte-ignore state_referenced_locally
	let baseline = $state(offered);
	// svelte-ignore state_referenced_locally
	let draft = $state(offered);
	let busy = $state(false);
	let error = $state('');
	let saved = $state(false);

	async function save(e: SubmitEvent) {
		e.preventDefault();
		error = '';
		saved = false;
		if (draft === baseline) {
			saved = true;
			return;
		}
		busy = true;
		try {
			const body: SettingsPatch = { daily_passage: draft };
			const next = await api.patch<InstanceSettings>('/admin/api/settings', body);
			baseline = next.daily_passage;
			draft = next.daily_passage;
			saved = true;
			onsaved(next);
		} catch (err) {
			error =
				err instanceof ApiError && err.code === 'invalid_settings'
					? `The server rejected this setting: ${err.message}`
					: describeError(err);
		} finally {
			busy = false;
		}
	}
</script>

<form class="card" onsubmit={save} oninput={() => (saved = false)} novalidate>
	<h2>A daily passage on Home</h2>
	<p class="muted">
		With this on, each person can choose to see a passage of Scripture on their Home page each day,
		with an engraving beside it. The day decides the passage, so everyone who has it on reads the
		same one. Nothing changes for anyone who doesn't turn it on for themselves.
	</p>

	{#if error}<div class="notice error" role="alert"><p>{error}</p></div>{/if}

	<label class="check">
		<input type="checkbox" bind:checked={draft} />
		<span>
			Offer everyone a daily passage on Home
			<span class="hint">
				Home asks each person once whether to show it. They choose the translation, from the four
				that come with Faro, and the pictures, from the engravings that come with Faro, or none.
				Nothing is fetched from anywhere else. The passages follow the Western church year.
			</span>
		</span>
	</label>

	<p class="hint">
		Who has it on isn't kept in anyone's account: each person's choice stays in their own browser or
		app. Turning this off hides the passage for everyone, and their choices are still there if you
		turn it on again.
	</p>

	<div class="actions">
		<button class="primary" type="submit" disabled={busy}>
			{busy ? 'Saving…' : 'Save daily passage setting'}
		</button>
		{#if saved}<span class="saved" role="status"><Icon name="check" /> Saved</span>{/if}
	</div>
</form>

<style>
	/* A checkbox row gets the same room below it as a field. */
	.check {
		margin-bottom: 1.1rem;
	}
</style>
