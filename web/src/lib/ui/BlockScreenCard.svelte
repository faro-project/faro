<script lang="ts">
	// "Words for your block screen" on the Blocking page (docs/BLOCKING.md
	// §9.1): a passage of Scripture or the member's own words, and a picture,
	// that their own computers and phones show when they block a page. It is
	// signed and sealed with the list (PROTOCOL.md §12.6) by the page's
	// `onsave`, which issues a new list version with the same contents.
	//
	// The texts and pictures are the app's own files (`scripture/load.ts`,
	// `art/engravings.ts`); nothing is fetched from anywhere else. The logic
	// is in `block-screen.ts`.
	import { untrack } from 'svelte';
	import {
		ART_CHOICES,
		attribution,
		DOUAY_RHEIMS,
		draftOf,
		ownWordsCount,
		screenFromDraft,
		type ScreenDraft
	} from '#lib/block-screen.ts';
	import { normalScreen, sameScreen, type ScreenChoice } from '#lib/blocking.ts';
	import { caption, dayOf, workForDay } from '#lib/art/engravings.ts';
	import { found, lookup, translations } from '#lib/scripture/load.ts';
	import { MAX_PASSAGE_CHARS, MAX_REFERENCE_CHARS } from '#lib/scripture/passage.ts';
	import Icon from '#lib/ui/Icon.svelte';

	let {
		current,
		offered,
		hasList,
		busy,
		onsave
	}: {
		/** The screen the member's latest list carries, or null. */
		current: ScreenChoice | null;
		/** The instance offers this (`block_screen_words`). */
		offered: boolean;
		/** The member has saved a list: the words travel with it. */
		hasList: boolean;
		busy: boolean;
		/** Issue a new list version with this screen (null: none). True when saved. */
		onsave: (screen: ScreenChoice | null) => Promise<boolean>;
	} = $props();

	const books = translations();
	const ids = books.map((t) => t.id);

	let draft = $state<ScreenDraft>(draftOf(null, ids));
	let lookupError = $state('');
	let looking = $state(false);
	let problem = $state('');
	let loadedFor = '';

	// Start from what the latest list carries, and again after each save.
	$effect(() => {
		const key = JSON.stringify(normalScreen(current));
		if (key !== loadedFor) {
			loadedFor = key;
			untrack(() => {
				draft = draftOf(current, ids);
				lookupError = '';
				problem = '';
			});
		}
	});

	let result = $derived(screenFromDraft(draft));
	let dirty = $derived(!result.ok || !sameScreen(result.screen, current));
	let has = $derived(normalScreen(current) !== null);
	let today = $derived(workForDay(draft.on ? draft.art : 'none', dayOf(Date.now())));
	/** What the preview shows: the draft's words, as they would be signed. */
	let shown = $derived.by(() => {
		if (!draft.on) return null;
		if (draft.words === 'scripture' && draft.found && draft.found.source === draft.translation) {
			return {
				text: draft.found.text,
				line: attribution(draft.found.reference, draft.found.source)
			};
		}
		if (draft.words === 'own' && result.ok && result.screen) {
			return {
				text: result.screen.passage,
				line: attribution(result.screen.reference, result.screen.source)
			};
		}
		return null;
	});

	// ---- Looking a passage up -----------------------------------------------------

	let seq = 0;
	let timer: ReturnType<typeof setTimeout> | undefined;
	$effect(() => () => clearTimeout(timer));

	async function look() {
		clearTimeout(timer);
		const input = draft.referenceInput.trim();
		const translation = draft.translation;
		const mine = ++seq;
		if (input === '') {
			draft.found = null;
			lookupError = '';
			return;
		}
		if (draft.found?.source === translation && draft.found.reference === input) return;
		looking = true;
		try {
			const r = await lookup(translation, input);
			if (mine !== seq) return;
			if (found(r)) {
				draft.found = r;
				lookupError = '';
			} else {
				draft.found = null;
				lookupError = r.message;
			}
		} catch {
			if (mine !== seq) return;
			draft.found = null;
			lookupError = 'That passage could not be loaded. Try again.';
		} finally {
			if (mine === seq) looking = false;
		}
	}

	function lookSoon() {
		clearTimeout(timer);
		draft.found = null;
		timer = setTimeout(() => void look(), 600);
	}

	// ---- Saving --------------------------------------------------------------------

	async function save(ev: SubmitEvent) {
		ev.preventDefault();
		problem = '';
		if (draft.words === 'scripture' && draft.on && !draft.found) await look();
		const r = screenFromDraft(draft);
		if (!r.ok) {
			problem = r.message;
			return;
		}
		await onsave(r.screen);
	}

	async function remove() {
		problem = '';
		await onsave(null);
	}

	function discard() {
		draft = draftOf(current, ids);
		lookupError = '';
		problem = '';
	}
</script>

<section class="section" aria-labelledby="screen-words">
	<h2 id="screen-words">Words for your block screen</h2>

	{#if !offered}
		<p>
			This instance no longer offers words and pictures for the block screen. Yours are still on
			your list, and your computers and phones still show them. You can remove them.
		</p>
		<div class="actions">
			<button class="secondary" type="button" disabled={busy} onclick={remove}>
				{busy ? 'Saving…' : 'Remove my words and picture'}
			</button>
		</div>
	{:else}
		<p class="muted">
			When one of your computers or phones blocks a website, it can show words you chose now, for
			that moment: a passage of Scripture or your own words, and a picture beside them.
		</p>

		<form onsubmit={save} novalidate>
			<label class="check">
				<input type="checkbox" bind:checked={draft.on} />
				<span>Show my own words or a picture on my block screen</span>
			</label>

			{#if draft.on}
				<fieldset>
					<legend>Words</legend>
					<label class="choice">
						<input type="radio" name="screen-words" value="scripture" bind:group={draft.words} />
						<span>A passage of Scripture</span>
					</label>
					<label class="choice">
						<input type="radio" name="screen-words" value="own" bind:group={draft.words} />
						<span>My own words</span>
					</label>
					<label class="choice">
						<input type="radio" name="screen-words" value="none" bind:group={draft.words} />
						<span>No words, only a picture</span>
					</label>
				</fieldset>

				{#if draft.words === 'scripture'}
					<div class="field">
						<label for="screen-translation">Translation</label>
						<select
							id="screen-translation"
							bind:value={draft.translation}
							onchange={() => {
								draft.found = null;
								void look();
							}}
						>
							{#each books as t (t.id)}
								<option value={t.id}>{t.name}</option>
							{/each}
						</select>
						{#if draft.translation === DOUAY_RHEIMS}
							<span class="hint">
								The Douay-Rheims numbers most Psalms one lower than other translations: Psalm 23 is
								Psalm 22 here.
							</span>
						{/if}
					</div>
					<div class="field">
						<label for="screen-reference">
							Passage
							<span class="hint">A reference such as 1 Corinthians 10:13 or Psalm 46:1–3.</span>
						</label>
						<input
							id="screen-reference"
							type="text"
							bind:value={draft.referenceInput}
							autocomplete="off"
							spellcheck="false"
							placeholder="1 Corinthians 10:13"
							aria-invalid={lookupError ? 'true' : undefined}
							aria-describedby={lookupError ? 'screen-lookup-error' : undefined}
							oninput={lookSoon}
							onblur={() => void look()}
							onkeydown={(e) => {
								if (e.key === 'Enter') {
									e.preventDefault();
									void look();
								}
							}}
						/>
						{#if looking}<span class="hint" role="status">Looking it up…</span>{/if}
						{#if lookupError}
							<span class="field-error" id="screen-lookup-error" role="alert">{lookupError}</span>
						{/if}
					</div>
				{:else if draft.words === 'own'}
					<div class="field">
						<label for="screen-own">
							Your words
							<span class="hint">
								One paragraph: line breaks become spaces. {ownWordsCount(draft)} of {MAX_PASSAGE_CHARS}
								characters.
							</span>
						</label>
						<textarea id="screen-own" rows="4" bind:value={draft.ownWords}></textarea>
					</div>
					<div class="field">
						<label for="screen-from">
							Where it's from
							<span class="hint">Optional: a name, a book or a date, shown under your words.</span>
						</label>
						<input
							id="screen-from"
							type="text"
							maxlength={MAX_REFERENCE_CHARS}
							bind:value={draft.ownFrom}
							autocomplete="off"
						/>
					</div>
				{/if}

				<fieldset>
					<legend>Picture</legend>
					{#each ART_CHOICES as c (c.art)}
						<label class="choice">
							<input type="radio" name="screen-art" value={c.art} bind:group={draft.art} />
							<span>
								{c.label}
								{#if c.hint}<span class="hint">{c.hint}</span>{/if}
							</span>
						</label>
					{/each}
				</fieldset>

				<div class="preview-wrap">
					<p class="small muted">What your block screen will look like:</p>
					<div class="preview" aria-label="Preview of your block screen" role="group">
						<div class="shield">
							<p class="eyebrow">Blocked by Faro</p>
							<p class="headline">You chose to block example.com.</p>
							<p class="body">
								If this was habit, going back is all it takes. If something heavier is going on, you
								don't have to carry it alone.
							</p>
							{#if shown}
								<p class="label">Words you chose for this moment</p>
								<p class="passage">{shown.text}</p>
								{#if shown.line}<p class="line">{shown.line}</p>{/if}
							{/if}
							<div class="fake-buttons" aria-hidden="true">
								<span class="fake primary">Go back</span>
								<span class="fake">Reach out to my allies…</span>
							</div>
						</div>
						{#if today}
							<figure class="plate">
								<img src={today.url} alt={today.alt} width="180" height="240" />
								<figcaption>{caption(today)}</figcaption>
							</figure>
						{/if}
					</div>
					{#if today}
						<p class="small muted">
							Today's picture. A different one each day, the same on all your devices.
						</p>
					{/if}
				</div>
			{/if}

			<ul class="notes small">
				<li>
					Everyone who uses a shared computer sees its block screen, and so sees your words and
					picture.
				</li>
				<li>This is yours alone: your allies aren't told, and this server can't read it.</li>
				<li>
					Computers and Android phones show the words and the picture. An iPhone shows the words
					only, and only on sites its own Screen Time shield covers.
				</li>
			</ul>

			{#if problem}<div class="notice error" role="alert"><p>{problem}</p></div>{/if}
			{#if !hasList}
				<p class="notice warn">
					Save a block list above first: your words go with it to your computers and phones.
				</p>
			{/if}

			<div class="actions">
				<button class="primary" type="submit" disabled={busy || !dirty || !hasList}>
					{busy ? 'Saving…' : 'Save'}
				</button>
				{#if dirty}
					<button class="secondary" type="button" disabled={busy} onclick={discard}>
						Discard changes
					</button>
				{/if}
				{#if has && !busy && !dirty}
					<span class="saved small"><Icon name="check" /> Saved with your list</span>
				{/if}
			</div>
		</form>
	{/if}
</section>

<style>
	.check {
		margin-bottom: 1rem;
	}

	.preview-wrap {
		margin: 1rem 0;
	}

	/* The block screen's own colours (faro_platform::block_screen, Palette::DARK). */
	.preview {
		display: flex;
		flex-wrap: wrap;
		gap: 1rem;
		align-items: flex-start;
		background: #181818;
		border-radius: var(--radius-sm);
		padding: 1rem;
	}

	.shield {
		flex: 1 1 18rem;
		background: #202020;
		color: #ececec;
		border: 1px solid #2f2f2f;
		border-top: 3px solid #f19e4b;
		border-radius: var(--radius-sm);
		padding: 1rem 1.1rem;
	}

	.shield p {
		margin: 0 0 0.6rem;
	}

	.eyebrow {
		font-family: var(--mono);
		font-size: 0.78rem;
		color: #f19e4b;
	}

	.headline {
		font-weight: 600;
		font-size: 1.1rem;
	}

	.body,
	.line {
		color: #a3a3a3;
		font-size: 0.9rem;
	}

	.label {
		font-size: 0.78rem;
		color: #a3a3a3;
		margin-top: 1rem !important;
	}

	.passage {
		font-family: ui-serif, Georgia, 'Times New Roman', serif;
		font-size: 1.05rem;
		line-height: 1.5;
	}

	.fake-buttons {
		display: flex;
		gap: 0.5rem;
		flex-wrap: wrap;
		margin-top: 0.8rem;
	}

	.fake {
		font-size: 0.82rem;
		padding: 0.35rem 0.7rem;
		border-radius: var(--radius-sm);
		border: 1px solid #444;
	}

	.fake.primary {
		background: #f19e4b;
		color: #1a1006;
		border-color: #f19e4b;
	}

	/* The picture stands beside the card when there is room (a device leaves it out on a narrow window; here it wraps below, so the member sees it). */
	.plate {
		flex: 0 0 auto;
		width: 180px;
		margin: 0;
		background: #181818;
	}

	.plate img {
		display: block;
		width: 100%;
		height: auto;
		aspect-ratio: 3 / 4;
	}

	.plate figcaption {
		font-size: 0.75rem;
		color: #a3a3a3;
		margin-top: 0.35rem;
	}

	.notes {
		color: var(--muted);
		padding-left: 1.1rem;
	}
</style>
