<script lang="ts">
	// The small mark beside a person's name: whether this account has checked
	// their keys, by comparing safety codes (docs/PROTOCOL.md §5.2) or through
	// a private invitation link (§5.3). One component
	// for every list, so the three states read the same everywhere. It loads
	// the account's comparisons itself, and shows nothing until they have
	// loaded or while the keys that read them are locked.
	import type { AccountPublicKeys } from '../crypto/account.ts';
	import { instance } from '../instance.svelte.ts';
	import { endorsements } from '../keys/endorsements.svelte.ts';
	import { keyring } from '../keys/keyring.svelte.ts';
	import { verificationOf } from '../keys/person.ts';
	import Icon from './Icon.svelte';

	let {
		viewer,
		person,
		served,
		signKey
	}: {
		/** The signed-in account's id. */
		viewer: string;
		/** Who the mark is for. */
		person: string;
		/** Their keys as the instance serves them now; none if they have no keys. */
		served?: AccountPublicKeys | null;
		/**
		 * Instead of `served`: their signing key as a group's signed member
		 * list names it (the facilitators vouched for the keys together).
		 */
		signKey?: string | null;
	} = $props();

	$effect(() => {
		endorsements.load(viewer).catch(() => {});
	});

	let status = $derived.by(() => {
		const keys = keyring.keys;
		const inst = instance.info?.instance_id;
		if (!keys || keys.userId !== viewer || !inst) return null;
		if (served === undefined && signKey !== undefined) {
			if (!signKey || endorsements.list === null) return null;
			const e = endorsements.endorsedKey(inst, keys, person);
			return !e
				? ('unverified' as const)
				: e === signKey
					? ('verified' as const)
					: ('changed' as const);
		}
		const s = endorsements.status(inst, keys, person, served);
		return s === null ? null : verificationOf(s);
	});
</script>

{#if status === 'verified'}
	<span class="chip good"><Icon name="check" /> Keys checked</span>
{:else if status === 'changed'}
	<span class="chip urgent"><Icon name="alert" /> Keys replaced</span>
{:else if status === 'unverified'}
	<span class="chip pending">Not compared yet</span>
{/if}
