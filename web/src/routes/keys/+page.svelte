<script lang="ts">
	// Your keys (docs/PROTOCOL.md §15): one set for every account, whatever
	// the person does here. They sign what you approve and open what is shared
	// with you. This page makes them (once), unlocks them and manages them;
	// it is open to every signed-in account, not only members.
	import { place } from '#place';
	import Gate from '#lib/ui/Gate.svelte';
	import KeysSettings from '#lib/ui/KeysSettings.svelte';
</script>

<svelte:head>
	<title>Your keys · Faro</title>
</svelte:head>

<Gate>
	{#snippet children(user)}
		<div class="page-head">
			<h1>Your keys</h1>
			<p>
				Your keys are made and kept in {place.yours}. They approve your computers and allies, and
				open what is shared with you. The server stores them locked, and can't open them.
			</p>
		</div>

		<KeysSettings {user} />
	{/snippet}
</Gate>
