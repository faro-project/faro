<script lang="ts">
	// A picker for an IANA time zone, from the zones this browser knows. A
	// zone it doesn't list (an older browser, or a name saved elsewhere) is
	// still offered, so picking leaves it alone.

	let {
		id,
		value = $bindable(),
		follow
	}: {
		id: string;
		value: string;
		/** Offer an empty choice with this label (for example "The instance's"). */
		follow?: string;
	} = $props();

	function known(): string[] {
		let all: string[] = [];
		try {
			all =
				(Intl as unknown as { supportedValuesOf?(k: string): string[] }).supportedValuesOf?.(
					'timeZone'
				) ?? [];
		} catch {
			all = [];
		}
		return all.includes('UTC') ? all : ['UTC', ...all];
	}

	const zones = known();
	let shown = $derived(value && !zones.includes(value) ? [value, ...zones] : zones);
</script>

<select {id} bind:value>
	{#if follow}<option value="">{follow}</option>{/if}
	{#each shown as z (z)}
		<option value={z}>{z.replaceAll('_', ' ')}</option>
	{/each}
</select>
