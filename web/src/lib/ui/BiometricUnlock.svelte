<script lang="ts">
	// Your keys, in Faro Ally on a device with a fingerprint or face check:
	// whether they unlock with it, and turning that on or off
	// (docs/ALLY-APP.md §9.3). Shows nothing in a browser, or on a device
	// that has no such check.
	import { onMount } from 'svelte';
	import { ApiError } from '../api-error.ts';
	import { describeError } from '../api.ts';
	import { biometricUnlock } from '../keys/biometric.svelte.ts';
	import { keyring } from '../keys/keyring.svelte.ts';
	import type { User } from '../types.ts';

	let { user, onchanged }: { user: User; onchanged?: () => void } = $props();

	let busy = $state(false);
	let error = $state('');

	const status = $derived(biometricUnlock.status);
	const name = $derived(biometricUnlock.name);
	const title = $derived(biometricUnlock.title);
	const place = $derived(biometricUnlock.place);
	const unlocked = $derived(keyring.keys !== null && keyring.keys.userId === user.id);

	onMount(() => void biometricUnlock.refresh());

	async function turnOn() {
		error = '';
		busy = true;
		try {
			const k = keyring.for(user.id);
			if (k) await biometricUnlock.enable(k);
			onchanged?.();
		} catch (e) {
			// The person said no to the system's question (Windows, Android):
			// nothing was kept, and nothing is wrong.
			if (!(e instanceof ApiError && e.code === 'bio_cancelled')) error = describeError(e);
		} finally {
			busy = false;
		}
	}

	async function turnOff() {
		error = '';
		busy = true;
		try {
			await biometricUnlock.disable();
			onchanged?.();
		} catch (e) {
			error = describeError(e);
		} finally {
			busy = false;
		}
	}
</script>

{#if status && status.available !== 'unavailable'}
	<div class="bio">
		<h3>{title}</h3>
		{#if status.available === 'not_set_up'}
			<p class="muted small">
				This device has {name}, with nothing set up. Set it up in the device's settings to unlock
				your keys with it.
			</p>
		{:else if status.enabled}
			<p>
				<strong>{title} unlocks your keys on this device.</strong> A copy is kept in {place},
				encrypted so that only this device can open it, and only with {name}. It stops working if {name}
				is changed on the device, and is deleted when you sign out here.
			</p>
			<button class="secondary small wraps" type="button" onclick={turnOff} disabled={busy}>
				{busy ? 'Turning off…' : `Turn off ${name} and delete the copy`}
			</button>
		{:else}
			<p class="muted small">
				You can unlock your keys with {name} instead of typing. That keeps a copy in {place},
				encrypted so that only this device can open it, and only with {name}. Without it, your keys
				are never stored here.{#if biometricUnlock.asksToTurnOn}
					Turning it on asks for {name}.{/if}
			</p>
			{#if unlocked}
				<button class="secondary small wraps" type="button" onclick={turnOn} disabled={busy}>
					{busy ? 'Turning on…' : `Unlock with ${name} on this device`}
				</button>
			{:else}
				<p class="muted small">Unlock your keys first, then turn it on here.</p>
			{/if}
		{/if}
		{#if error}<div class="notice error" role="alert"><p>{error}</p></div>{/if}
	</div>
{/if}

<style>
	.bio {
		margin: 0.5rem 0 1rem;
	}

	.bio p {
		margin: 0 0 0.5rem;
	}
</style>
