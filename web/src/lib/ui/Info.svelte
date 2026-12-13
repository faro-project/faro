<script lang="ts">
	// A small "i" that opens a note: for the explanations a page doesn't need
	// to show all the time. The note is plain text and links (phrasing
	// content). It shows while the mouse is over the icon, stays open on a
	// click or Enter, and closes on Escape, a click elsewhere, or the button
	// again. Screen readers hear the button's label and whether it is open;
	// the note follows it in reading order. Another icon can stand in for the
	// "i", such as the check mark of a verified signature (`tone="ok"`).
	import type { Snippet } from 'svelte';
	import Icon, { type IconName } from './Icon.svelte';

	let {
		label = 'More about this',
		icon = 'info',
		tone = 'muted',
		children
	}: { label?: string; icon?: IconName; tone?: 'muted' | 'ok'; children: Snippet } = $props();

	const id = $props.id();
	let pinned = $state(false);
	let hovered = $state(false);
	let open = $derived(pinned || hovered);
	let root = $state<HTMLElement>();
	let button = $state<HTMLButtonElement>();
	let note = $state<HTMLElement>();

	// The note opens under the icon, lined up with it. Near the right edge
	// of a narrow screen that would run off the page and make it scroll
	// sideways, so it is moved left until it fits (and never past the left
	// edge).
	const EDGE = 12;
	const START = -8;
	let left = $state(START);
	function place() {
		if (!root || !note) return;
		const from = root.getBoundingClientRect().left;
		const page = document.documentElement.clientWidth;
		const over = from + START + note.offsetWidth - (page - EDGE);
		left = Math.max(EDGE - from, over > 0 ? START - over : START);
	}
	$effect(() => {
		if (open && note) place();
	});

	function key(e: KeyboardEvent) {
		if (open && e.key === 'Escape') {
			pinned = hovered = false;
			button?.focus();
		}
	}

	function away(e: MouseEvent) {
		if (pinned && root && !root.contains(e.target as Node)) pinned = false;
	}
</script>

<svelte:window onkeydown={key} onclick={away} onresize={() => open && place()} />

<span class="info" bind:this={root}>
	<button
		bind:this={button}
		type="button"
		class="i {tone}"
		aria-label={label}
		aria-expanded={open}
		aria-controls={id}
		onclick={() => (pinned = !pinned)}
		onpointerenter={(e) => (hovered = e.pointerType === 'mouse')}
		onpointerleave={() => (hovered = false)}
	>
		<Icon name={icon} />
	</button>
	{#if open}
		<span class="note" {id} role="note" bind:this={note} style:left="{left}px">
			{@render children()}
		</span>
	{/if}
</span>

<style>
	.info {
		position: relative;
		display: inline-block;
		/* Centred on the lowercase letters of the text it follows. */
		vertical-align: middle;
		margin-top: -0.2em;
		line-height: 0;
	}

	/* A circle just bigger than the icon, whatever buttons look like
	   elsewhere (their minimum height made this a tall pill). */
	.i {
		display: grid;
		place-items: center;
		width: 1.35rem;
		height: 1.35rem;
		min-height: 0;
		padding: 0;
		border: none;
		border-radius: 50%;
		background: none;
		color: var(--muted);
		font-size: 1rem;
		line-height: 0;
		cursor: pointer;
		transition:
			color var(--dur-1),
			background-color var(--dur-1),
			scale var(--dur-1) var(--ease);
	}

	.i :global(svg) {
		display: block;
	}

	.i:active,
	.i[aria-expanded='true'] {
		color: var(--accent);
		background: var(--accent-soft);
	}

	.i.ok,
	.i.ok:active,
	.i.ok[aria-expanded='true'] {
		color: var(--ok);
	}

	.i.ok:active,
	.i.ok[aria-expanded='true'] {
		background: var(--ok-bg);
	}

	@media (hover: hover) {
		.i:hover {
			color: var(--accent);
			background: var(--accent-soft);
		}

		.i.ok:hover {
			color: var(--ok);
			background: var(--ok-bg);
		}
	}

	.note {
		position: absolute;
		top: calc(100% + 0.4rem);
		/* `left` is set in the script, so the note stays on the screen. */
		z-index: 30;
		display: block;
		width: max-content;
		max-width: min(22rem, calc(100vw - 24px));
		padding: 0.65rem 0.8rem;
		border: 1px solid var(--border-strong);
		border-radius: var(--radius);
		background: var(--surface);
		box-shadow: var(--shadow-lg);
		color: var(--text);
		font-size: 0.875rem;
		font-weight: normal;
		line-height: 1.5;
		text-align: left;
		white-space: normal;
		/* It grows out of the icon it belongs to. */
		transform-origin: 1rem top;
		transition:
			opacity var(--dur-1) var(--ease-out),
			scale var(--dur-1) var(--ease-out);
	}

	@starting-style {
		.note {
			opacity: 0;
			scale: 0.96;
		}
	}
</style>
