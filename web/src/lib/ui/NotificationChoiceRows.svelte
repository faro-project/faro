<script lang="ts">
	// Three rows, one per urgency, each with the email drop-down and, where
	// the instance sends push, a push switch (notifications.ts). Used for the
	// default and for each exception on /notifications. The two controls
	// wrap under the row's label on a narrow screen and never overflow it.
	import { EMAIL_MODES, URGENCY_ROWS } from '../notifications.ts';
	import type { NotificationChoices } from '../types.ts';

	let {
		choices = $bindable(),
		scope,
		about,
		push
	}: {
		choices: NotificationChoices;
		/** Unique on the page: the ids of the controls start with it. */
		scope: string;
		/** Who the rows are about, for screen readers: "by default", "about Sam". */
		about: string;
		/** Show the push switches (the instance sends push). */
		push: boolean;
	} = $props();
</script>

<div class="rows-of-choices">
	{#each URGENCY_ROWS as row (row.id)}
		<div class="pref" role="group" aria-labelledby="{scope}-{row.id}-label">
			<span class="pref-label" id="{scope}-{row.id}-label">
				{row.label}
				<span class="hint">{row.hint}</span>
			</span>
			<span class="pref-controls">
				<label class="email">
					<span class="visually-hidden">Email for {row.label.toLowerCase()} alerts {about}</span>
					<select id="{scope}-{row.id}-email" bind:value={choices[row.id].email}>
						{#each EMAIL_MODES as m (m.v)}<option value={m.v}>{m.label}</option>{/each}
					</select>
				</label>
				{#if push}
					<label class="check push">
						<input id="{scope}-{row.id}-push" type="checkbox" bind:checked={choices[row.id].push} />
						Push<span class="visually-hidden"> for {row.label.toLowerCase()} alerts {about}</span>
					</label>
				{/if}
			</span>
		</div>
	{/each}
</div>

<style>
	.pref {
		display: flex;
		justify-content: space-between;
		align-items: center;
		gap: 0.5rem 1rem;
		flex-wrap: wrap;
		padding: 0.55rem 0;
		border-bottom: 1px solid var(--border);
	}

	/* Set as a form label is (app.css), though it names two controls. */
	.pref-label {
		display: block;
		font-family: var(--mono);
		font-size: 0.82rem;
		font-weight: 500;
		letter-spacing: -0.01em;
		min-width: 0;
	}

	.pref-controls {
		display: flex;
		flex-wrap: wrap;
		align-items: center;
		gap: 0.5rem 1rem;
		min-width: 0;
		max-width: 100%;
	}

	.pref-controls label {
		margin: 0;
	}

	/* The drop-down can shrink with a narrow row rather than push it wider. */
	.email {
		min-width: 0;
		max-width: 100%;
	}

	.email select {
		max-width: 100%;
	}

	.push {
		align-items: center;
		white-space: nowrap;
	}

	.push input {
		margin-top: 0;
	}
</style>
