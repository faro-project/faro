<script lang="ts">
	// The account's keys, wherever a page needs them: wrap the part of the
	// page that needs unlocked keys in this, and it shows that part once they
	// are unlocked. Until then it shows how they can be unlocked here, and only
	// the ways this account and device have: the fingerprint or face check
	// (Faro Ally), a passkey, the passphrase, the recovery code, or keys sent
	// from another device. An account with no keys yet is shown how to make
	// them, in place (`MakeKeys`), and goes on once the recovery code is saved.
	//
	// Decryption happens in the browser; the server only ever sees copies it
	// can't open (docs/PROTOCOL.md §4.3).
	import { place } from '#place';
	import { onDestroy, onMount, untrack, type Snippet } from 'svelte';
	import { resolve } from '$app/paths';
	import { describeError } from '../api.ts';
	import { wipeAccountKeys } from '../crypto/account.ts';
	import { normalizeRecoveryCode, UnwrapError } from '../crypto/passphrase.ts';
	import { hasPassphrase } from '../crypto/wrapped.ts';
	import { instance } from '../instance.svelte.ts';
	import { biometricUnlock } from '../keys/biometric.svelte.ts';
	import { idleLockEnding, readIdleLock } from '../keys/idle-lock.ts';
	import { keyring } from '../keys/keyring.svelte.ts';
	import { getMyKeys, unlockKeys } from '../keys/my-keys.ts';
	import { canUsePasskeys, unlockWithPasskeyCopy } from '../keys/passkey-flow.ts';
	import { storedWrapped, unlockErrorMessage, type Unlocked } from '../keys/unlock.ts';
	import { PasskeyError } from '../keys/webauthn.ts';
	import type { User } from '../types.ts';
	import Icon from './Icon.svelte';
	import MakeKeys from './MakeKeys.svelte';
	import ReceiveKeys from './ReceiveKeys.svelte';

	let {
		user,
		onunlocked,
		children
	}: {
		user: User;
		/** The keys became unlocked (opened, or just made and their recovery code saved). */
		onunlocked?: () => void;
		/** What needs the keys: shown once they are unlocked. */
		children?: Snippet;
	} = $props();

	type Way = 'passphrase' | 'recovery' | 'transfer';

	let view = $state<'loading' | 'none' | 'ready' | 'error'>('loading');
	let error = $state('');
	let withPassphrase = $state(false);
	let passkeys = $state(0);
	let way = $state<Way>('passphrase');
	let secret = $state('');
	let busy = $state(false);
	let progress = $state(0);
	let fieldError = $state('');
	let asking = $state<'device' | 'passkey' | null>(null);
	/** Turn on the fingerprint or face check, with this unlock. */
	let keep = $state(false);
	/** Why the fingerprint or face check, or the passkey, didn't unlock. */
	let note = $state('');
	/**
	 * The unlock worked and the device's copy couldn't be kept: said before the
	 * keys unlock, because unlocking takes this form off the page.
	 */
	let unkept = $state<{ why: string; finish: () => void; discard: () => void } | null>(null);

	const unlocked = $derived(keyring.keys !== null && keyring.keys.userId === user.id);
	const bioOn = $derived(place.isApp && biometricUnlock.on);
	const bioName = $derived(biometricUnlock.name);
	const passkeyOn = $derived(canUsePasskeys() && passkeys > 0);
	/** Keys just made are unlocked at once, but their recovery code is shown first (`view` stays `none`). */
	const open = $derived(unlocked && view !== 'none');

	onDestroy(() => unkept?.discard());

	async function load() {
		view = 'loading';
		error = '';
		try {
			const stored = await getMyKeys();
			await biometricUnlock.refresh();
			if (!stored) {
				view = 'none';
				return;
			}
			const w = storedWrapped(stored);
			withPassphrase = hasPassphrase(w);
			passkeys = w.passkeys?.length ?? 0;
			way = withPassphrase ? 'passphrase' : 'recovery';
			view = 'ready';
		} catch (e) {
			error = e instanceof UnwrapError ? unlockErrorMessage(e) : describeError(e);
			view = 'error';
		}
	}

	onMount(load);

	// Tell the page when its keys are open, and look at the stored copies
	// again each time they lock (they may have changed meanwhile).
	let wasOpen = untrack(() => open);
	let wasUnlocked = untrack(() => unlocked);
	$effect(() => {
		const now = open;
		const isUnlocked = unlocked;
		if (now && !wasOpen) untrack(() => onunlocked?.());
		if (!isUnlocked && wasUnlocked) untrack(() => void load());
		wasOpen = now;
		wasUnlocked = isUnlocked;
	});

	function reset() {
		secret = '';
		fieldError = '';
		error = '';
		note = '';
	}

	function choose(w: Way) {
		reset();
		way = w;
	}

	/** Keep the keys, once any device copy asked for is made. */
	async function finish(u: Unlocked) {
		if (keep && biometricUnlock.ready) {
			try {
				await biometricUnlock.enable(u.keys);
			} catch (err) {
				unkept = {
					why: describeError(err),
					finish: () => {
						unkept = null;
						keyring.set(u);
					},
					discard: () => wipeAccountKeys(u.keys)
				};
				return;
			}
		}
		secret = '';
		keyring.set(u);
	}

	async function unlock(e: SubmitEvent) {
		e.preventDefault();
		fieldError = '';
		error = '';
		const inst = instance.info;
		if (!inst) {
			error = 'Faro has not finished loading. Try again in a moment.';
			return;
		}
		const recovery = way === 'recovery';
		let input = secret;
		if (recovery) {
			const n = normalizeRecoveryCode(secret);
			if (!n) {
				fieldError = 'A recovery code is 32 letters and digits, in 8 groups of 4.';
				return;
			}
			input = n;
		} else if (!secret) {
			fieldError = 'Enter your passphrase.';
			return;
		}
		busy = true;
		progress = 0;
		note = '';
		try {
			const u = await unlockKeys(user.id, inst.instance_id, input, recovery, (f) => (progress = f));
			await finish(u);
		} catch (err) {
			if (err instanceof UnwrapError && err.reason === 'wrong_passphrase') {
				fieldError = unlockErrorMessage(err, recovery ? 'recovery' : 'passphrase');
			} else {
				error = unlockErrorMessage(err, recovery ? 'recovery' : 'passphrase');
			}
		} finally {
			busy = false;
		}
	}

	async function unlockWithBio() {
		const inst = instance.info;
		if (!inst) return;
		error = '';
		fieldError = '';
		note = '';
		asking = 'device';
		try {
			const stored = await getMyKeys();
			if (!stored) throw new Error('Your keys are not set up.');
			const outcome = await biometricUnlock.unlock(stored, inst.instance_id, user.id);
			if (outcome === 'gone') {
				note = `The copy of your keys kept on this device can no longer be used, so it was deleted. That happens when ${bioName} is changed on the device, or the keys are replaced. Unlock another way; you can turn ${bioName} on again.`;
			} else if (outcome === 'unavailable') {
				note = `${biometricUnlock.title} can't be used right now. Unlock another way.`;
			}
		} catch (err) {
			error = unlockErrorMessage(err, 'device');
		} finally {
			asking = null;
		}
	}

	async function unlockWithPasskey() {
		const inst = instance.info;
		if (!inst) return;
		error = '';
		fieldError = '';
		note = '';
		asking = 'passkey';
		try {
			const u = await unlockWithPasskeyCopy(inst.instance_id, user.id);
			await finish(u);
		} catch (err) {
			if (err instanceof PasskeyError) {
				if (err.code !== 'cancelled') note = `${err.message} Unlock another way.`;
			} else {
				error = unlockErrorMessage(err, 'passkey');
			}
		} finally {
			asking = null;
		}
	}
</script>

{#if open}
	{@render children?.()}
{:else if view === 'none'}
	<MakeKeys {user} ondone={load} onexists={load} />
{:else if view === 'loading'}
	<p class="muted" role="status">Loading your keys…</p>
{:else if view === 'error'}
	<div class="notice error" role="alert"><p>{error}</p></div>
	<button class="secondary" type="button" onclick={load}>Try again</button>
{:else if way === 'transfer'}
	<ReceiveKeys {user} onback={() => choose(withPassphrase ? 'passphrase' : 'recovery')} />
{:else}
	<form class="card unlock" onsubmit={unlock} novalidate>
		<h2>Unlock your keys</h2>
		<p class="muted">
			Your keys open what is shared with you and sign what you approve. They stay unlocked in {place.tab}
			until you lock them, sign out, or {idleLockEnding(readIdleLock(place.isApp))}.
		</p>
		{#if error}<div class="notice error" role="alert"><p>{error}</p></div>{/if}
		{#if unkept}
			<div class="notice warn" role="alert">
				<p>
					That worked, but {bioName} couldn't be turned on: {unkept.why} Nothing was kept on this device.
					You can try again in Settings.
				</p>
			</div>
			<div class="actions">
				<button class="primary" type="button" onclick={() => unkept?.finish()}>
					<Icon name="unlock" /> Continue
				</button>
			</div>
		{:else}
			{#if bioOn || passkeyOn}
				<div class="actions">
					{#if bioOn}
						<button
							class="primary wraps"
							type="button"
							onclick={unlockWithBio}
							disabled={busy || asking !== null}
						>
							<Icon name="unlock" />
							{asking === 'device' ? `Waiting for ${bioName}…` : `Unlock with ${bioName}`}
						</button>
					{/if}
					{#if passkeyOn}
						<button
							class={bioOn ? 'secondary' : 'primary'}
							type="button"
							onclick={unlockWithPasskey}
							disabled={busy || asking !== null}
						>
							<Icon name="unlock" />
							{asking === 'passkey' ? 'Waiting for your passkey…' : 'Unlock with a passkey'}
						</button>
					{/if}
				</div>
				<p class="muted small or">Or with:</p>
			{/if}
			{#if note}<div class="notice info" role="status"><p>{note}</p></div>{/if}
			<div class="field">
				<label for="unlock-secret">
					{way === 'recovery' ? 'Recovery code' : 'Passphrase'}
				</label>
				<input
					id="unlock-secret"
					type={way === 'recovery' ? 'text' : 'password'}
					class:mono={way === 'recovery'}
					bind:value={secret}
					autocomplete={way === 'recovery' ? 'off' : 'current-password'}
					autocapitalize="off"
					spellcheck="false"
					aria-invalid={fieldError ? 'true' : undefined}
					aria-describedby={fieldError ? 'unlock-secret-error' : undefined}
				/>
				{#if fieldError}<span class="field-error" id="unlock-secret-error">{fieldError}</span>{/if}
			</div>
			{#if biometricUnlock.ready && !biometricUnlock.on && place.isApp}
				<label class="check">
					<input type="checkbox" bind:checked={keep} disabled={busy} />
					Unlock with {bioName} on this device from now on
				</label>
				<p class="muted small keep">
					This keeps a copy of your keys in {biometricUnlock.place}, encrypted so that only this
					device can open it, and only with {bioName}. Without it, your keys are never stored here:
					they are only in memory while unlocked. You can turn this off in Settings.
				</p>
			{/if}
			{#if busy}
				<progress max="1" value={progress} aria-label="Unlocking"></progress>
			{/if}
			<div class="actions">
				<button
					class={bioOn || passkeyOn ? 'secondary' : 'primary'}
					type="submit"
					disabled={busy || asking !== null}
				>
					<Icon name="unlock" />
					{busy ? 'Unlocking…' : 'Unlock'}
				</button>
				{#if way === 'recovery' && withPassphrase}
					<button class="link" type="button" onclick={() => choose('passphrase')}>
						Use my passphrase
					</button>
				{:else if way === 'passphrase'}
					<button class="link" type="button" onclick={() => choose('recovery')}>
						Forgot it? Use the recovery code
					</button>
				{/if}
			</div>
			{#if way === 'recovery' && !withPassphrase && !bioOn && !passkeyOn}
				<p class="muted small">
					Your keys have no passphrase. On this device they open with your recovery code, or with
					keys sent from another device.
				</p>
			{/if}
			<p class="small other">
				<button class="link" type="button" onclick={() => choose('transfer')}>
					Get my keys from another device
				</button>
			</p>
			<p class="muted small lost">
				Lost your recovery code too? <a href="{resolve('/settings')}#replace-keys">
					Replace your keys
				</a>. Everyone you are linked with then approves you again.
			</p>
		{/if}
	</form>
{/if}

<style>
	.unlock {
		max-width: 34rem;
	}

	progress {
		margin-top: 0.25rem;
	}

	.or {
		margin: 0.75rem 0 0.25rem;
	}

	.keep {
		margin: 0.25rem 0 0;
	}

	.other {
		margin: 0.75rem 0 0;
	}

	.lost {
		margin: 0.5rem 0 0;
	}
</style>
