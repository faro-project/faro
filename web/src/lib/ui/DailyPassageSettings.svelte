<script lang="ts">
	// A person's own choices for the daily passage on Home (lib/ui/
	// DailyPassage.svelte): whether to see it, the translation, the pictures
	// and whether the church season is named. Each change is kept at once, on
	// this device only (lib/daily/prefs.ts): there is nothing to send.
	import { ART_CHOICES } from '#lib/block-screen.ts';
	import { artSetFromName } from '#lib/art/engravings.ts';
	import { loadPrefs, savePrefs, translationOf, type DailyPrefs } from '#lib/daily/prefs.ts';
	import { translations } from '#lib/daily/today.ts';
	import Icon from '#lib/ui/Icon.svelte';

	let { userId }: { userId: string } = $props();

	const offered = translations();

	let prefs = $state<DailyPrefs | null>(null);
	let kept = $state<boolean | null>(null);

	$effect(() => {
		const p = loadPrefs(userId);
		prefs = {
			...p,
			translation: translationOf(
				p,
				offered.map((t) => t.id)
			)
		};
	});

	function change(next: Partial<DailyPrefs>) {
		if (!prefs) return;
		prefs = { ...prefs, ...next };
		kept = savePrefs(userId, prefs);
	}
</script>

{#if prefs}
	<section class="card" id="daily-passage" aria-labelledby="h-daily">
		<h2 id="h-daily">Daily passage</h2>
		<p class="muted">
			This instance offers a passage of Scripture on Home each day, with an engraving beside it. The
			day decides the passage, and it is the same for everyone who has this on.
		</p>

		<label class="check">
			<input
				type="checkbox"
				checked={prefs.on === true}
				onchange={(e) => change({ on: e.currentTarget.checked })}
			/>
			<span>
				Show the daily passage on Home
				<span class="hint">
					It is shown only to you. Your choices here are kept on this device, not in your account,
					so they don't follow you to another browser or phone.
				</span>
			</span>
		</label>

		{#if prefs.on === true}
			<div class="field">
				<label for="daily-translation">Translation</label>
				<select
					id="daily-translation"
					value={prefs.translation}
					onchange={(e) => change({ translation: e.currentTarget.value })}
				>
					{#each offered as t (t.id)}
						<option value={t.id}>{t.name}</option>
					{/each}
				</select>
				<span class="hint">
					The Douay-Rheims numbers the Psalms as the Vulgate does, so its reference can differ by
					one for the same words.
				</span>
			</div>

			<fieldset>
				<legend>Picture</legend>
				{#each ART_CHOICES as c (c.art)}
					<label class="check">
						<input
							type="radio"
							name="daily-art"
							value={c.art}
							checked={prefs.art === c.art}
							onchange={() => change({ art: artSetFromName(c.art) })}
						/>
						<span>
							{c.label}
							{#if c.hint}<span class="hint">{c.hint}</span>{/if}
						</span>
					</label>
				{/each}
			</fieldset>

			<label class="check">
				<input
					type="checkbox"
					checked={prefs.season}
					onchange={(e) => change({ season: e.currentTarget.checked })}
				/>
				<span>
					Name the season of the church year
					<span class="hint">
						Such as “Third week of Advent”, beside the date. The passages follow the Western church
						year either way: Advent, Christmas, Lent, Holy Week and Easter have their own.
					</span>
				</span>
			</label>
		{/if}

		{#if kept === true}
			<p class="saved" role="status"><Icon name="check" /> Kept on this device</p>
		{:else if kept === false}
			<div class="notice warn" role="alert">
				<p>
					This browser won't let Faro keep anything (a private window does this), so your choice
					lasts only until you leave this page.
				</p>
			</div>
		{/if}
	</section>
{/if}

<style>
	fieldset {
		margin-bottom: 1.1rem;
	}

	fieldset .check + .check {
		margin-top: 0.5rem;
	}

	.saved {
		margin: 1rem 0 0;
	}
</style>
