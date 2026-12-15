<script lang="ts">
	// Pull down to refresh, in Faro Ally on a touch screen. A phone's app has
	// no live connection (a phone is told by push, platform/app.ts), and a
	// WebView has no refresh of its own as a browser has, so without this a
	// page shows what it loaded until the person leaves it and comes back.
	//
	// Dragging down from the top of the page brings a ring down. Letting go
	// past the mark calls `onrefresh`, which loads the page's content again
	// without reloading the window, so unlocked keys stay unlocked. Nothing
	// happens while a dialog is open or a field has the keyboard: a slip of
	// the finger there must not throw away what was typed.
	//
	// The listeners are passive. They never stop the page from scrolling.
	import { onMount } from 'svelte';
	import { isPull, PULL_ARM, pullOf } from '../pull.ts';

	let { onrefresh }: { onrefresh: () => Promise<unknown> } = $props();

	/** How long the ring turns at least, so a quick answer doesn't flicker. */
	const MIN_TURN_MS = 500;

	let pull = $state(0);
	let refreshing = $state(false);
	let start: { x: number; y: number } | null = null;

	const TYPING = 'input:not([type=checkbox], [type=radio], [type=button]), textarea, select';

	/** Scrolled inside something of its own (a long list in a card): that scrolls first. */
	function scrolledWithin(target: EventTarget | null): boolean {
		for (let el = target instanceof Element ? target : null; el; el = el.parentElement) {
			if (el.scrollTop > 0) return true;
		}
		return false;
	}

	function blocked(target: EventTarget | null): boolean {
		if (refreshing) return true;
		if (document.querySelector('dialog[open]')) return true;
		const active = document.activeElement;
		if (active?.matches(TYPING) || (active instanceof HTMLElement && active.isContentEditable)) {
			return true;
		}
		return scrolledWithin(target);
	}

	function down(e: TouchEvent) {
		start =
			e.touches.length === 1 && !blocked(e.target)
				? { x: e.touches[0].clientX, y: e.touches[0].clientY }
				: null;
		pull = 0;
	}

	function move(e: TouchEvent) {
		if (!start || refreshing) return;
		const t = e.touches[0];
		const dx = t.clientX - start.x;
		const dy = t.clientY - start.y;
		// Not a pull after all (a sideways swipe, a second finger, the page
		// scrolled): forget this touch.
		if (e.touches.length !== 1 || (pull === 0 && dy > 8 && !isPull(dx, dy))) {
			start = null;
			pull = 0;
			return;
		}
		pull = pullOf(dy);
	}

	async function up() {
		const armed = start !== null && pull >= PULL_ARM;
		start = null;
		if (!armed) {
			pull = 0;
			return;
		}
		refreshing = true;
		pull = PULL_ARM;
		try {
			await Promise.all([
				onrefresh().catch(() => {}),
				new Promise((done) => setTimeout(done, MIN_TURN_MS))
			]);
		} finally {
			refreshing = false;
			pull = 0;
		}
	}

	onMount(() => {
		const passive = { passive: true } as const;
		window.addEventListener('touchstart', down, passive);
		window.addEventListener('touchmove', move, passive);
		window.addEventListener('touchend', up, passive);
		window.addEventListener('touchcancel', up, passive);
		return () => {
			window.removeEventListener('touchstart', down);
			window.removeEventListener('touchmove', move);
			window.removeEventListener('touchend', up);
			window.removeEventListener('touchcancel', up);
		};
	});
</script>

{#if pull > 0 || refreshing}
	<div
		class="pull"
		class:armed={pull >= PULL_ARM}
		class:refreshing
		style:translate="-50% {pull}px"
		style:opacity={refreshing ? 1 : Math.min(1, (2 * pull) / PULL_ARM)}
		role="status"
	>
		<span class="ring" style:rotate={refreshing ? undefined : `${pull * 4}deg`}></span>
		<span class="visually-hidden">
			{refreshing ? 'Refreshing…' : pull >= PULL_ARM ? 'Let go to refresh' : 'Pull down to refresh'}
		</span>
	</div>
{/if}

<style>
	/* A small disc that comes down from the top edge with the finger, clearer
	   as it comes, and rests under the header while the page loads again. */
	.pull {
		position: fixed;
		z-index: 60;
		left: 50%;
		top: calc(env(safe-area-inset-top, 0px) + 0.25rem);
		width: 2.25rem;
		height: 2.25rem;
		display: grid;
		place-items: center;
		border-radius: 50%;
		background: var(--surface);
		border: 1px solid var(--border);
		box-shadow: var(--shadow);
		pointer-events: none;
	}

	.ring {
		width: 1.1rem;
		height: 1.1rem;
		border: 2px solid var(--border-strong);
		border-top-color: var(--muted);
		border-radius: 50%;
	}

	.armed .ring,
	.refreshing .ring {
		border-top-color: var(--accent);
	}

	.refreshing .ring {
		animation: spin 0.8s linear infinite;
	}
</style>
