<script lang="ts">
	// The mark of a signed message (<SignedNote>): a check for a signature
	// by someone whose keys you compared, or by you, and an "i" for one that
	// isn't verified yet. The sentence is in its note. Keys replaced since
	// you compared them get a warning in words where the message is, not a
	// mark, so this shows nothing for `changed`.
	import type { SignatureMark } from '../reach-out.ts';
	import Info from './Info.svelte';

	let { signature, name }: { signature: SignatureMark; /** The author's name. */ name: string } =
		$props();
</script>

{#if signature === 'verified'}
	<Info icon="check" tone="ok" label="Signed by {name}">
		Signed by {name}, whose keys you checked with a safety code.
	</Info>
{:else if signature === 'own'}
	<Info icon="check" tone="ok" label="Signed by you">Signed by you.</Info>
{:else if signature === 'unverified'}
	<Info label="Signed, not yet verified">
		Signed with {name}'s keys. Not yet verified: comparing safety codes in person confirms it's
		theirs.
	</Info>
{/if}
