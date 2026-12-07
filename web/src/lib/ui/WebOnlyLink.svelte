<script lang="ts">
	// A link to a page only the instance's own website has (the admin
	// console, setup). In a browser it is that link; Faro Ally doesn't have
	// those pages, so there it opens them in the system's browser instead.
	import type { Snippet } from 'svelte';
	import { resolve } from '$app/paths';
	import { platform } from '#platform';
	import type { WebOnlyPath } from '#lib/platform/types.ts';

	let {
		path,
		class: cls = '',
		children
	}: { path: WebOnlyPath; class?: string; children: Snippet } = $props();

	let error = $state('');

	function open() {
		error = '';
		platform.openOnWeb(path).catch(() => (error = 'Could not open the browser. Try again.'));
	}
</script>

{#if platform.isApp}
	<button class={cls} type="button" onclick={open}>Open on the web</button>
	{#if error}<p class="field-error" role="alert">{error}</p>{/if}
{:else}
	<a class={cls} href={resolve(path)}>{@render children()}</a>
{/if}
