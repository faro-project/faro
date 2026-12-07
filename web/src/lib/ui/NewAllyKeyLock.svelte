<script lang="ts">
	// How a new ally key is locked. Everywhere: with a passphrase, typed
	// twice. In Faro Ally on a device with a fingerprint or face check, the
	// person can instead have no passphrase at all (docs/ALLY-APP.md §9.4):
	// the device keeps a copy that only the fingerprint or face opens, and
	// the recovery code is the way in from anywhere else. The key is made
	// here; whoever uses this uploads it, then calls `keepNewAllyKey`
	// (biometric.svelte.ts), which puts the copy on the device.
	import { onMount } from 'svelte';
	import type { Progress } from '../crypto/passphrase.ts';
	import { newAllyKey, type NewAllyKey } from '../keys/ally.ts';
	import { biometricUnlock } from '../keys/biometric.svelte.ts';
	import NewPassphrase from './NewPassphrase.svelte';

	let { id, disabled = false }: { id: string; disabled?: boolean } = $props();

	let passphrase = $state('');
	let picker = $state<ReturnType<typeof NewPassphrase> | null>(null);
	/** A passphrase after all, on a device that could do without. */
	let wantPassphrase = $state(false);

	const canBio = $derived(biometricUnlock.ready('ally'));
	const bio = $derived(canBio && !wantPassphrase);
	const name = $derived(biometricUnlock.name('ally'));

	onMount(() => void biometricUnlock.refresh('ally'));

	/** Whether a key can be made; shows what is wrong if not. */
	export function check(): boolean {
		return bio || !!picker?.check();
	}

	/** Make the key: under the passphrase, or with none. Not uploaded. */
	export function make(userId: string, onProgress?: Progress): Promise<NewAllyKey> {
		return newAllyKey(userId, bio ? null : passphrase, onProgress);
	}

	/** Forget what was typed, once the key is stored. */
	export function clear() {
		passphrase = '';
	}
</script>

{#if bio}
	<div class="no-passphrase">
		<p>
			<strong>You'll unlock it with {name}.</strong> There is no passphrase to remember. A copy of
			the key is kept in this device's keychain, encrypted so that only this device can open it, and
			only with {name}.
		</p>
		<p class="muted small">
			Next you get a recovery code. It is the only way to open the key anywhere else, and on this
			device if {name} is ever changed or reset, so keep it somewhere safe.
		</p>
		<button class="link" type="button" {disabled} onclick={() => (wantPassphrase = true)}>
			Use a passphrase instead
		</button>
	</div>
{:else}
	<NewPassphrase bind:this={picker} bind:value={passphrase} {id} />
	{#if canBio}
		<button class="link" type="button" {disabled} onclick={() => (wantPassphrase = false)}>
			Use {name} instead, with no passphrase
		</button>
	{/if}
{/if}

<style>
	.no-passphrase {
		margin: 0.75rem 0;
	}

	.no-passphrase p {
		margin: 0 0 0.5rem;
	}
</style>
