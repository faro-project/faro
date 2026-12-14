<script lang="ts">
	// The daily passage on Home (docs/DEVELOPMENT.md, "The daily passage on
	// Home"): a passage of Scripture, the same for everyone on a calendar day,
	// with an engraving beside it. Shown only when the instance offers it and
	// the person turned it on; until they answer, Home asks once.
	//
	// The date alone decides the passage (lib/daily/passages.ts): nothing about
	// the person does, so it is never Faro's comment on them. Whether they have
	// it on, and what they chose, stays on this device (lib/daily/prefs.ts).
	import { onMount } from 'svelte';
	import { resolve } from '$app/paths';
	import { attribution } from '#lib/block-screen.ts';
	import { localDay, type Day } from '#lib/daily/church-year.ts';
	import { dayName } from '#lib/daily/passages.ts';
	import { DEFAULT_PREFS, loadPrefs, savePrefs, type DailyPrefs } from '#lib/daily/prefs.ts';
	import { passageOf, pictureOf, type Today } from '#lib/daily/today.ts';

	let {
		userId,
		offered,
		instanceName,
		now = () => new Date()
	}: {
		userId: string;
		/** The instance offers it (`daily_passage`). */
		offered: boolean;
		instanceName: string;
		/** The clock, for the preview and tests. */
		now?: () => Date;
	} = $props();

	let prefs = $state<DailyPrefs | null>(null);
	let day = $state<Day | null>(null);
	let today = $state<Today | null>(null);
	let cantKeep = $state(false);

	// Read on the device, after the page has loaded: nothing is known on the
	// server, and the store isn't there until then.
	onMount(() => {
		day = localDay(now());
		// A page left open overnight shows the new day when it is looked at again.
		const seen = () => {
			if (document.visibilityState !== 'visible') return;
			const d = localDay(now());
			if (!day || d.day !== day.day || d.month !== day.month || d.year !== day.year) day = d;
		};
		document.addEventListener('visibilitychange', seen);
		return () => document.removeEventListener('visibilitychange', seen);
	});

	$effect(() => {
		prefs = loadPrefs(userId);
	});

	let shown = $derived(offered && prefs?.on === true && day !== null);
	let picture = $derived(shown && prefs && day ? pictureOf(day, prefs) : null);

	$effect(() => {
		if (!shown || !prefs || !day) {
			today = null;
			return;
		}
		let current = true;
		passageOf(day, prefs).then((t) => {
			if (current) today = t;
		});
		return () => {
			current = false;
		};
	});

	function answer(on: boolean) {
		const next = { ...(prefs ?? DEFAULT_PREFS), on };
		cantKeep = !savePrefs(userId, next);
		prefs = next;
	}
</script>

{#if offered && prefs && prefs.on === null}
	<section class="notice info offer" aria-labelledby="daily-offer">
		<p>
			<strong id="daily-offer">A passage of Scripture here each day?</strong>
			{instanceName} offers one on this page, with an engraving beside it. Everyone who turns it on reads
			the same passage that day.
		</p>
		<p>
			It is shown only to you. Your choice is kept on this device, not in your account, and you can
			change it in Settings.
		</p>
		<div class="actions">
			<button class="primary small" type="button" onclick={() => answer(true)}>Show it</button>
			<button class="secondary small" type="button" onclick={() => answer(false)}>No thanks</button>
		</div>
	</section>
{:else if shown && prefs && day}
	<section class="daily" class:with-picture={picture} aria-labelledby="daily-when">
		<div class="words">
			<p class="when" id="daily-when">
				<span>Today · {dayName(day)}</span>
				{#if prefs.season && today?.season}<span class="season">{today.season}</span>{/if}
			</p>
			<!-- The room is kept while the words load, so the page below doesn't jump. -->
			<blockquote class:loading={!today}>
				{#if today?.text}<p lang="en">{today.text}</p>{/if}
			</blockquote>
			{#if today}
				<p class="reference">{attribution(today.reference, today.source)}</p>
			{/if}
			<p class="about">
				Everyone here with this on reads the same passage today.
				<a href="{resolve('/settings')}#daily-passage">Passage settings</a>
			</p>
			{#if cantKeep}
				<p class="about">
					This browser won't let Faro keep your choice, so Home will ask again next time.
				</p>
			{/if}
		</div>
		{#if picture}
			<!-- The print with its label under it, as a gallery sets one under a frame. -->
			<figure>
				<img src={picture.url} alt={picture.alt} width="168" height="224" />
				<figcaption>
					<span class="title">{picture.title}</span>
					<span class="by">{picture.artist}, {picture.date}</span>
				</figcaption>
			</figure>
		{/if}
	</section>
{:else if shown && prefs && day}
	<section class="daily" class:with-picture={picture} aria-labelledby="daily-when">
		<div class="words">
			<p class="when" id="daily-when">
				<span>Today · {dayName(day)}</span>
				{#if prefs.season && today?.season}<span class="season">{today.season}</span>{/if}
			</p>
			<!-- The room is kept while the words load, so the page below doesn't jump. -->
			<blockquote class:loading={!today}>
				{#if today?.text}<p lang="en">{today.text}</p>{/if}
			</blockquote>
			{#if today}
				<p class="reference">{attribution(today.reference, today.source)}</p>
			{/if}
			{#if cantKeep}
				<p class="cant-keep">
					This browser won't let Faro keep your choice, so Home will ask again next time.
				</p>
			{/if}
		</div>
		{#if picture}
			<figure aria-labelledby="daily-art">
				<img src={picture.url} alt={picture.alt} width="150" height="200" />
			</figure>
		{/if}
		<!-- The band's foot: what this is on the left, and on the right the
		     print's label, as a gallery sets one under a frame. -->
		<div class="foot">
			<p class="about">
				Everyone here with this on reads the same passage today.
				<a href="{resolve('/settings')}#daily-passage">Passage settings</a>
			</p>
			{#if picture}
				<p class="label" id="daily-art">
					<span class="title">{picture.title}</span>
					<span class="by">{picture.artist}, {picture.date}</span>
				</p>
			{/if}
		</div>
	</section>
{/if}

<style>
	.offer {
		margin-bottom: 1rem;
	}

	/* A band between two hairlines, not a card: it is the page's epigraph,
	   quieter than anything the page asks of the person. */
	.daily {
		display: grid;
		grid-template-columns: minmax(0, 1fr);
		gap: 1.25rem 2rem;
		align-items: center;
		border-block: 1px solid var(--border);
		padding: 1.4rem 0.25rem;
		margin-bottom: 1.5rem;
	}

	.daily.with-picture {
		grid-template-columns: minmax(0, 1fr) auto;
	}

	.when {
		display: flex;
		flex-wrap: wrap;
		gap: 0.2rem 0.9rem;
		margin: 0 0 0.8rem;
		font-family: var(--mono);
		font-size: 0.74rem;
		letter-spacing: 0.04em;
		text-transform: uppercase;
		color: var(--muted);
	}

	.season {
		color: var(--accent);
	}

	blockquote {
		margin: 0;
		padding: 0;
		border: 0;
		max-width: 38rem;
	}

	blockquote.loading {
		min-height: 3.4rem;
	}

	/* Scripture is set in a serif, so it reads as a voice other than Faro's.
	   The system's own: no font is fetched or added. */
	blockquote p {
		margin: 0;
		font-family: ui-serif, 'Iowan Old Style', 'Palatino Linotype', Palatino, Georgia, serif;
		font-size: 1.3rem;
		line-height: 1.5;
		letter-spacing: 0;
		color: var(--text);
		text-wrap: pretty;
	}

	.reference {
		margin: 0.75rem 0 0;
		font-family: var(--mono);
		font-size: 0.82rem;
		color: var(--muted);
	}

	.about {
		margin: 0.9rem 0 0;
		font-size: 0.82rem;
		color: var(--muted);
	}

	figure {
		margin: 0;
		width: 10.5rem;
	}

	/* The pictures are opaque, amber on graphite, made for a dark plate: in
	   the light theme the plate is a small dark print on the page. */
	img {
		display: block;
		width: 100%;
		height: auto;
		border-radius: 3px;
		background: #181818;
	}

	figcaption {
		margin-top: 0.5rem;
		color: var(--muted);
	}

	/* The title as a label prints it, in the passage's serif; the artist and
	   date under it in the reference's mono. */
	.title {
		display: block;
		font-family: ui-serif, 'Iowan Old Style', 'Palatino Linotype', Palatino, Georgia, serif;
		font-style: italic;
		font-size: 0.78rem;
		line-height: 1.3;
		color: var(--text);
	}

	.by {
		display: block;
		margin-top: 0.25rem;
		font-family: var(--mono);
		font-size: 0.62rem;
		line-height: 1.4;
		letter-spacing: 0.02em;
	}

	/* On a phone the print goes under the words, smaller, with its label
	   beside it. */
	@media (max-width: 34rem) {
		.daily.with-picture {
			grid-template-columns: minmax(0, 1fr);
		}

		blockquote p {
			font-size: 1.16rem;
		}

		figure {
			width: auto;
			display: flex;
			align-items: flex-end;
			gap: 0.8rem;
		}

		img {
			width: 6.5rem;
		}

		figcaption {
			margin: 0;
		}
	}
</style>
