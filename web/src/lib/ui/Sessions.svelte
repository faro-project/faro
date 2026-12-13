<script lang="ts">
	// Settings → Where you're signed in (ALLY-APP.md §8.2): every browser and
	// Faro Ally app signed in to this account, with Sign out for each. An app
	// session can sit on a lost phone for months; this is how it's ended.
	// An instance from before the list answers 404, and the section hides.
	import { onMount } from 'svelte';
	import { goto } from '$app/navigation';
	import { resolve } from '$app/paths';
	import { platform } from '#platform';
	import { api, describeError, nullOn404, seg } from '#lib/api.ts';
	import { ago, dateTime } from '#lib/format.ts';
	import { session } from '#lib/session.svelte.ts';
	import type { SessionInfo } from '#lib/types.ts';

	let rows = $state<SessionInfo[] | null | undefined>(undefined);
	let error = $state('');
	let busyId = $state('');

	async function load() {
		error = '';
		try {
			rows = await nullOn404(api.get<SessionInfo[]>('/v1/me/sessions'));
		} catch (e) {
			error = describeError(e);
		}
	}

	onMount(load);

	function kind(s: SessionInfo): string {
		if (s.kind === 'app') return s.current && platform.isApp ? 'Faro Ally (this app)' : 'Faro Ally';
		return s.current && !platform.isApp ? 'This browser' : 'A browser';
	}

	async function end(s: SessionInfo) {
		busyId = s.id;
		error = '';
		try {
			if (s.current) {
				// The session this page runs on: sign out here as the header does.
				await session.signOut();
				await goto(resolve('/signin'));
				return;
			}
			await api.delete<void>(`/v1/me/sessions/${seg(s.id)}`);
			rows = (rows ?? []).filter((r) => r.id !== s.id);
		} catch (e) {
			error = describeError(e);
		} finally {
			busyId = '';
		}
	}
</script>

{#if rows !== null}
	<section class="card">
		<h2>Where you're signed in</h2>
		<p class="muted">
			Every browser and Faro Ally app signed in to this account. Sign out anything you don't
			recognise, or a device you no longer have.
		</p>
		{#if rows === undefined && !error}
			<p class="muted loading" role="status">Loading…</p>
		{:else if rows}
			<ul class="rows">
				{#each rows as s (s.id)}
					<li>
						<div class="row-main">
							<div>
								<div class="row-title">
									<strong>{kind(s)}</strong>
									{#if s.current}<span class="chip good">You're using it</span>{/if}
									{#if s.push}<span class="chip">Push notifications on</span>{/if}
								</div>
								{#if s.kind === 'app' && s.label}
									<div class="row-meta">The app calls itself: {s.label}</div>
								{/if}
								<div class="row-meta">
									Signed in <span title={dateTime(s.created_at_ms)}>{ago(s.created_at_ms)}</span>,
									last used
									<span title={dateTime(s.last_seen_at_ms)}>{ago(s.last_seen_at_ms)}</span>
								</div>
							</div>
							<div class="row-actions">
								<button
									class="secondary small"
									type="button"
									disabled={busyId === s.id}
									onclick={() => end(s)}
								>
									{busyId === s.id ? 'Signing out…' : 'Sign out'}
								</button>
							</div>
						</div>
					</li>
				{/each}
			</ul>
		{/if}
		{#if error}
			<div class="notice error" role="alert"><p>{error}</p></div>
			<button class="secondary small" type="button" onclick={load}>Try again</button>
		{/if}
	</section>
{/if}
