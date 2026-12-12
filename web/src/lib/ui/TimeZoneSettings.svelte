<script lang="ts">
	// The person's own time zone (`PATCH /v1/me {time_zone}`), or the
	// instance's. Their computers end each day's report at its midnight, and
	// the web shows times in it.

	import { api, ApiError, describeError } from '../api.ts';
	import { session } from '../session.svelte.ts';
	import type { Me } from '../types.ts';
	import Info from './Info.svelte';
	import TimeZoneSelect from './TimeZoneSelect.svelte';

	let choice = $state(session.ownTimeZone ?? '');
	let busy = $state(false);
	let error = $state('');
	let saved = $state(false);

	function browserZone(): string | undefined {
		try {
			return new Intl.DateTimeFormat().resolvedOptions().timeZone || undefined;
		} catch {
			return undefined;
		}
	}
	const here = browserZone();

	async function save(e: SubmitEvent) {
		e.preventDefault();
		error = '';
		saved = false;
		busy = true;
		try {
			const me = await api.patch<Me>('/v1/me', { time_zone: choice });
			session.zones(me);
			choice = me.own_time_zone ?? '';
			saved = true;
		} catch (err) {
			error =
				err instanceof ApiError && err.code === 'invalid_time_zone'
					? 'The server doesn’t know that time zone.'
					: describeError(err);
		} finally {
			busy = false;
		}
	}
</script>

<form class="tz" onsubmit={save} oninput={() => (saved = false)}>
	<div class="field">
		<label for="own-tz">
			Time zone
			<Info label="What the time zone does">
				Your daily reports cover one day from midnight to midnight in this zone, and Faro shows
				times in it. Some browsers hide their zone from web pages, so Faro doesn’t rely on it.
			</Info>
		</label>
		<TimeZoneSelect
			id="own-tz"
			bind:value={choice}
			follow="The instance’s ({session.instanceTimeZone.replaceAll('_', ' ')})"
		/>
		{#if here && here !== session.timeZone}
			<span class="hint">
				This browser says {here.replaceAll('_', ' ')}.
				<button class="link" type="button" onclick={() => (choice = here)}>Use it</button>
			</span>
		{/if}
	</div>
	<div class="actions">
		<button class="secondary small" type="submit" disabled={busy}>
			{busy ? 'Saving…' : 'Save time zone'}
		</button>
		{#if saved}<span class="muted" role="status">Saved.</span>{/if}
	</div>
	{#if error}<p class="field-error" role="alert">{error}</p>{/if}
</form>

<style>
	.tz {
		margin-top: var(--space-4, 1rem);
	}
</style>
