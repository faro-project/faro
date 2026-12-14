<script lang="ts">
	// Whether the instance offers members words and pictures of their own
	// choosing for their block screen (docs/BLOCKING.md §9.1), saved with
	// PATCH /admin/api/settings as `{ block_screen_words }`. Off by default.
	// It only decides whether the Blocking page offers it: what a member
	// chooses travels sealed inside their block list, which the instance
	// can't read.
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
			const body: SettingsPatch = { block_screen_words: draft };
			const next = await api.patch<InstanceSettings>('/admin/api/settings', body);
			baseline = next.block_screen_words;
			draft = next.block_screen_words;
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
	<h2>Words and pictures on the block screen</h2>
	<p class="muted">
		When a computer or phone blocks a website, it shows a block screen. With this on, each member
		can choose to see a Bible passage or words of their own there, and a picture beside them.
		Nothing changes for anyone who doesn't turn it on for themselves.
	</p>

	{#if error}<div class="notice error" role="alert"><p>{error}</p></div>{/if}

	<label class="check">
		<input type="checkbox" bind:checked={draft} />
		<span>
			Offer members words and pictures for their block screen
			<span class="hint">
				Members choose a passage from the Bible translations that come with Faro, or write their own
				words, and can add a picture from the engravings that come with Faro. Nothing is fetched
				from anywhere else. What a member chooses is sealed inside their block list: this instance
				can't read it, and their allies aren't told.
			</span>
		</span>
	</label>

	<p class="hint">
		Turning this off later only stops offering it. A member who has already chosen words can still
		see and remove them on their Blocking page, and their computers and phones keep showing what
		they chose until they change it.
	</p>

	<div class="actions">
		<button class="primary" type="submit" disabled={busy}>
			{busy ? 'Saving…' : 'Save block screen setting'}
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
