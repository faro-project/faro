<script lang="ts">
	// Everything about the account's keys, in one place (Settings and /keys):
	// making and unlocking them (`UnlockKeys`, which shows nothing once they
	// are unlocked), then, for keys that exist, how they open (passphrase,
	// recovery code, passkeys, fingerprint or face), how long they stay
	// unlocked, sending them to another device, and replacing lost ones.
	import { place } from '#place';
	import { platform } from '#platform';
	import { onMount } from 'svelte';
	import { describeError } from '../api.ts';
	import { unb64 } from '../crypto/bytes.ts';
	import { formatKeyId, keyId } from '../crypto/keys.ts';
	import { idleLockChoices, idleLockLabel, parseIdleLock } from '../keys/idle-lock.ts';
	import { keyring } from '../keys/keyring.svelte.ts';
	import { getMyKeys } from '../keys/my-keys.ts';
	import { storedWrapped } from '../keys/unlock.ts';
	import type { MyKeys, User } from '../types.ts';
	import BiometricUnlock from './BiometricUnlock.svelte';
	import ChangePassphrase from './ChangePassphrase.svelte';
	import Icon from './Icon.svelte';
	import Passkeys from './Passkeys.svelte';
	import ReplaceKeys from './ReplaceKeys.svelte';
	import SendKeys from './SendKeys.svelte';
	import UnlockKeys from './UnlockKeys.svelte';

	let { user }: { user: User } = $props();

	let stored = $state<MyKeys | null | undefined>(undefined);
	let error = $state('');

	/** The stored copies, if they can be read at all. */
	const readable = $derived.by(() => {
		if (!stored) return false;
		try {
			storedWrapped(stored);
			return true;
		} catch {
			return false;
		}
	});
	const unlocked = $derived(keyring.keys !== null && keyring.keys.userId === user.id);

	async function reload() {
		try {
			stored = await getMyKeys();
			error = '';
		} catch (e) {
			error = describeError(e);
		}
	}

	onMount(() => {
		void reload();
		// The idle-lock choice is read where the pages keep things, which in
		// the app is known only once the account's store is loaded.
		keyring.touch();
	});
</script>

<UnlockKeys {user} onunlocked={reload} />

{#if error}
	<div class="notice error" role="alert"><p>{error}</p></div>
	<button class="secondary" type="button" onclick={reload}>Try again</button>
{/if}

{#if stored}
	<section class="card" id="your-keys" aria-labelledby="your-keys-title">
		<h2 id="your-keys-title">Your keys</h2>
		<p>
			Fingerprint <code>{formatKeyId(keyId(unb64(stored.sign_pubkey)))}</code>.
			{unlocked ? `Unlocked in ${place.tab}.` : 'Locked.'}
		</p>
		{#if unlocked}
			<button class="secondary small" type="button" onclick={() => keyring.lock()}>
				<Icon name="lock" /> Lock my keys now
			</button>
		{/if}

		{#if readable}
			<ChangePassphrase {user} {stored} onchanged={reload} />
			<Passkeys {user} {stored} onchanged={reload} />
			<BiometricUnlock {user} onchanged={reload} />
		{:else}
			<div class="notice error" role="alert">
				<p>
					The copies of your keys on the server can't be read, so they can't be changed here. Tell
					the person who runs this instance.
				</p>
			</div>
		{/if}

		<div class="field idle-lock">
			<label for="idle-lock">
				Lock my keys again
				<span class="hint">
					{platform.isApp
						? 'Unlocked keys stay in this app only, however they were unlocked. Quitting the app, signing out and Lock always lock them.'
						: 'Unlocked keys stay in one browser tab. Closing or reloading it, signing out and Lock always lock them.'}
					This choice is for {place.here} only.
				</span>
			</label>
			<select
				id="idle-lock"
				value={String(keyring.idleLock)}
				onchange={(e) => keyring.setIdleLock(parseIdleLock(e.currentTarget.value, platform.isApp))}
			>
				{#each idleLockChoices(platform.isApp) as c (c)}
					<option value={String(c)}>{idleLockLabel(c)}</option>
				{/each}
			</select>
		</div>

		<SendKeys />
	</section>

	<ReplaceKeys {user} onreplaced={reload} />
{/if}

<style>
	:global(#your-keys h3) {
		margin-top: 1.4rem;
	}

	.idle-lock {
		margin-top: 1.1rem;
	}

	.idle-lock select {
		max-width: min(24rem, 100%);
	}
</style>
