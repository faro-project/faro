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

<svelte:window onkeydown={key} onclick={away} />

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
	{#if open}<span class="note" {id} role="note">{@render children()}</span>{/if}
</span>

<style>
	.info {
		position: relative;
		display: inline-flex;
		vertical-align: middle;
	}

	.i {
		display: inline-flex;
		align-items: center;
		justify-content: center;
		padding: 0.15rem;
		margin: -0.15rem 0;
		border: none;
		border-radius: 999px;
		background: none;
		color: var(--muted);
		font-size: 1rem;
		line-height: 1;
		cursor: pointer;
	}

	.i:hover,
	.i[aria-expanded='true'] {
		color: var(--accent);
		background: var(--accent-soft);
	}

	.i.ok,
	.i.ok:hover,
	.i.ok[aria-expanded='true'] {
		color: var(--ok);
	}

	.i.ok:hover,
	.i.ok[aria-expanded='true'] {
		background: var(--ok-bg);
	}

	.note {
		position: absolute;
		top: calc(100% + 0.4rem);
		left: -0.5rem;
		z-index: 30;
		display: block;
		width: max-content;
		max-width: min(22rem, calc(100vw - 2rem));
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
	}
</style>
