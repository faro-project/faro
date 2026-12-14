<script lang="ts">
	// Asks a member whose list blocks adult websites, once, whether to block
	// archive and proxy sites too (docs/BLOCKING.md §5, lib/workarounds.ts).
	// Yes only ticks the box: nothing changes on a device until they save.
	let { onyes, onno }: { onyes: () => void; onno: () => void } = $props();
</script>

<section class="notice info" aria-labelledby="workarounds-offer">
	<p>
		<strong id="workarounds-offer">Block archive and proxy sites too?</strong>
		You block adult websites. A site you block can still be seen through a web archive such as the Wayback
		Machine, a web proxy, or a page translated through Google or Bing Translate. Faro can now block those
		as well.
	</p>
	<p>
		You would lose the Wayback Machine for research and old links, and translating whole web pages.
		Nothing changes on your computers unless you add it and save.
	</p>
	<div class="actions">
		<button class="primary small" type="button" onclick={onyes}>Add it to my list</button>
		<button class="secondary small" type="button" onclick={onno}>No thanks</button>
	</div>
</section>
