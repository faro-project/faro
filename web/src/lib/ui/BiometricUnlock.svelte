<script lang="ts">
	// Settings, in Faro Ally on a device with a fingerprint or face check:
	// whether this key unlocks with it, and turning that on or off
	// (docs/ALLY-APP.md §9.3). Shows nothing in a browser, or on a device
	// that has no such check.
	import { onMount } from 'svelte';
	import { describeError } from '../api.ts';
	import { biometricUnlock } from '../keys/biometric.svelte.ts';
	import { keyring } from '../keys/keyring.svelte.ts';
	import type { User } from '../types.ts';

	let { kind, user }: { kind: 'member' | 'ally'; user: User } = $props();

	let busy = $state(false);
	let error = $state('');

	const status = $derived(biometricUnlock.status(kind));
	const name = $derived(biometricUnlock.name(kind));
	const what = $derived(kind === 'member' ? 'these keys' : 'this key');
	const unlocked = $derived(
		kind === 'member' ? keyring.memberFor(user.id) !== null : keyring.allyFor(user.id) !== null
	);

	onMount(() => void biometricUnlock.refresh(kind));

	async function turnOn() {
		error = '';
		busy = true;
		try {
			if (kind === 'member') {
				const k = keyring.memberFor(user.id);
				if (k) await biometricUnlock.enable('member', k);
			} else {
				const k = keyring.allyFor(user.id);
				if (k) await biometricUnlock.enable('ally', k);
			}
		} catch (e) {
			error = describeError(e);
		} finally {
			busy = false;
		}
	}

	async function turnOff() {
		error = '';
		busy = true;
		try {
			await biometricUnlock.disable(kind);
		} catch (e) {
			error = describeError(e);
		} finally {
			busy = false;
		}
	}
</script>

{#if status && status.available !== 'unavailable'}
	<div class="bio">
		{#if status.available === 'not_set_up'}
			<p class="muted small">
				This device has {name}, with nothing enrolled. Set it up in the device's settings to unlock
				{what} with it.
			</p>
		{:else if status.enabled}
			<p>
				<strong>{name} unlocks {what} on this device.</strong> A copy is kept in this device's
				keychain, encrypted so that only this device can open it, and only with {name}. It stops
				working if
				{name} is changed on the device, and is deleted when you sign out here.
			</p>
			<button class="secondary small" type="button" onclick={turnOff} disabled={busy}>
				{busy ? 'Turning off…' : `Turn off ${name} and delete the copy`}
			</button>
		{:else}
			<p class="muted small">
				You can unlock {what} with {name} instead of typing the passphrase. That keeps a copy in this
				device's keychain, encrypted so that only this device can open it, and only with {name}.
				Without it, your keys are never stored here.
			</p>
			{#if unlocked}
				<button class="secondary small" type="button" onclick={turnOn} disabled={busy}>
					{busy ? 'Turning on…' : `Unlock with ${name} on this device`}
				</button>
			{:else}
				<p class="muted small">
					Unlock {what} first, then turn it on here; or tick the box where you type your passphrase.
				</p>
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
