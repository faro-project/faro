<script lang="ts">
	// An optional short message, signed with your keys and encrypted to the
	// people it is for (GROUPS.md §10.2). Everyone has one set of keys
	// (docs/PROTOCOL.md §15.6), so anyone can write one; it needs them
	// unlocked, to sign it, and <UnlockKeys> makes them first if there are
	// none.
	import { keyring } from '../keys/keyring.svelte.ts';
	import { MAX_NOTE_CHARS, noteLength } from '../reach-out.ts';
	import type { User } from '../types.ts';
	import UnlockKeys from './UnlockKeys.svelte';

	let {
		user,
		text = $bindable(''),
		alwaysSign = false,
		label = 'Add a note (optional)',
		placeholder = '',
		id = `note-${Math.random().toString(36).slice(2, 8)}`
	}: {
		user: User;
		text?: string;
		/** Offer to unlock even with no text (what is sent is signed either way). */
		alwaysSign?: boolean;
		label?: string;
		placeholder?: string;
		id?: string;
	} = $props();

	let n = $derived(noteLength(text));
	let unlocked = $derived(!!keyring.for(user.id));
</script>

<div class="field">
	<label for={id}>{label}</label>
	<textarea
		{id}
		rows="3"
		bind:value={text}
		{placeholder}
		aria-describedby="{id}-count"
		aria-invalid={n > MAX_NOTE_CHARS ? 'true' : undefined}></textarea>
	<span class="hint" id="{id}-count" class:over={n > MAX_NOTE_CHARS}>
		<span class="count">{n} / {MAX_NOTE_CHARS}</span>. Encrypted to them and signed by you: the
		server can't read it.
	</span>
</div>
{#if (alwaysSign || text.trim()) && !unlocked}
	<h3>Unlock your keys to sign it</h3>
	<p class="muted small">Your signature shows it really comes from you.</p>
	<UnlockKeys {user} />
{/if}

<style>
	.count {
		font-family: var(--mono);
		font-size: 0.8rem;
		font-variant-numeric: tabular-nums;
	}

	.over {
		color: var(--danger);
	}

	.over .count {
		font-weight: 600;
	}
</style>
