<script lang="ts">
	// A dialog that opens as soon as it is rendered: put it in `{#if open}` so
	// a long list (a roster) pays for a dialog only while one is showing.
	//
	// It comes in by app.css's dialog rules. Going out it is removed, not
	// closed, so those rules never see it leave: `leave` plays the same
	// motion before Svelte takes the element away.
	import { onMount, type Snippet } from 'svelte';
	import { cubicIn } from 'svelte/easing';
	import type { TransitionConfig } from 'svelte/transition';
	import { reducedMotion } from '../nav-motion.ts';

	let { title, onclose, children }: { title: string; onclose: () => void; children: Snippet } =
		$props();

	let el = $state<HTMLDialogElement | null>(null);
	const id = `modal-${Math.random().toString(36).slice(2, 8)}`;

	onMount(() => {
		el?.showModal();
	});

	/** app.css's closing dialog: a sheet sinks on a phone, a box fades back elsewhere. */
	function leave(node: HTMLElement): TransitionConfig {
		if (reducedMotion()) return { duration: 0 };
		const sheet = matchMedia('(max-width: 560px)').matches;
		const duration = sheet ? 200 : 120;
		// The dimmed page behind it is a pseudo-element, which a transition's
		// `css` can't reach.
		node.animate(
			{ opacity: [1, 0] },
			{ duration, pseudoElement: '::backdrop', fill: 'forwards', easing: 'linear' }
		);
		return {
			duration,
			easing: cubicIn,
			css: (t, u) =>
				sheet
					? `translate: 0 ${u * 100}%`
					: `opacity: ${t}; translate: 0 ${u * 0.5}rem; scale: ${1 - u * 0.02}`
		};
	}
</script>

<!-- `closedby="any"`: a tap on the dimmed page closes it, as Escape does. -->
<dialog bind:this={el} {onclose} closedby="any" aria-labelledby="{id}-title" out:leave>
	<h2 id="{id}-title">{title}</h2>
	{@render children()}
</dialog>
