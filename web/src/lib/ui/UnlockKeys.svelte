<script lang="ts">
	// Unlock the member keys or the ally key with the passphrase (or the
	// recovery code). Decryption happens here, in the browser; the server
	// only ever sees the wrapped form.
	//
	// In Faro Ally, on a device with a fingerprint or face check, the person
	// can also choose to unlock with that (docs/ALLY-APP.md §9.3): a box
	// here turns it on, and from then on a button asks for the fingerprint.
	// The passphrase always still works.
	//
	// An ally key can have no passphrase (§9.4): then the fingerprint or
	// face opens it on the device that keeps a copy, and the recovery code
	// everywhere else, so this form asks for the code and never a passphrase.
	import { place } from '#place';
	import { onDestroy, onMount, type Snippet } from 'svelte';
	import { resolve } from '$app/paths';
	import { describeError } from '../api.ts';
	import { wipe } from '../crypto/bytes.ts';
	import { normalizeRecoveryCode, UnwrapError } from '../crypto/passphrase.ts';
	import { instance } from '../instance.svelte.ts';
	import { blobHasPassphrase, getAllyKey, rewrapAllyKey, unlockAllyKey } from '../keys/ally.ts';
	import { biometricUnlock } from '../keys/biometric.svelte.ts';
	import { idleLockEnding, readIdleLock } from '../keys/idle-lock.ts';
	import { keyring } from '../keys/keyring.svelte.ts';
	import { getMemberKeys, rewrapMemberKeys, unlockMemberKeys } from '../keys/member.ts';
	import type { AllyKeyBlob, MemberKeysBlob, User } from '../types.ts';
	import Icon from './Icon.svelte';

	let {
		kind,
		user,
		onunlocked,
		intro
	}: {
		kind: 'member' | 'ally';
		user: User;
		onunlocked?: () => void;
		intro?: Snippet;
	} = $props();

	let view = $state<'loading' | 'none' | 'ready' | 'error'>('loading');
	let memberBlob: MemberKeysBlob | null = null;
	let allyBlob: AllyKeyBlob | null = null;
	let secret = $state('');
	let useRecovery = $state(false);
	/** The key has no passphrase: only the recovery code can be typed. */
	let noPassphrase = $state(false);
	let busy = $state(false);
	let progress = $state(0);
	let error = $state('');
	let fieldError = $state('');
	/** Turn on unlocking with the fingerprint or face, with this unlock. */
	let keep = $state(false);
	let asking = $state(false);
	/** Why the fingerprint or face didn't unlock, when the passphrase must. */
	let bioNote = $state('');
	/**
	 * The passphrase was right and the copy couldn't be kept: said before the
	 * keys unlock, because unlocking takes this form off the page.
	 */
	let unkept = $state<{ why: string; finish: () => void; discard: () => void } | null>(null);

	const id = $derived(`unlock-${kind}`);
	const bioName = $derived(biometricUnlock.name(kind));
	/** What is typed here when the fingerprint or face isn't used. */
	const typed = $derived(noPassphrase ? 'recovery code' : 'passphrase');

	onDestroy(() => unkept?.discard());

	async function load() {
		view = 'loading';
		error = '';
		try {
			if (kind === 'member') memberBlob = await getMemberKeys();
			else allyBlob = await getAllyKey();
			await biometricUnlock.refresh(kind);
			noPassphrase = kind === 'ally' && !!allyBlob && !blobHasPassphrase(allyBlob);
			if (noPassphrase) useRecovery = true;
			view = (kind === 'member' ? memberBlob : allyBlob) ? 'ready' : 'none';
		} catch (e) {
			error = describeError(e);
			view = 'error';
		}
	}

	onMount(load);

	async function unlock(e: SubmitEvent) {
		e.preventDefault();
		fieldError = '';
		error = '';
		let input = secret;
		if (useRecovery) {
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
		bioNote = '';
		try {
			const inst = instance.info;
			// With no passphrase, the code is the ordinary way in: nothing to
			// suggest changing afterwards.
			const viaRecovery = useRecovery;
			const recovered = viaRecovery && !noPassphrase;
			// The keys, and what to do with them once any copy is kept.
			let finish: (() => void) | null = null;
			let discard = () => {};
			let keepCopy: (() => Promise<void>) | null = null;
			if (kind === 'member' && memberBlob) {
				const u = await unlockMemberKeys(
					memberBlob,
					user.id,
					input,
					useRecovery,
					(f) => (progress = f)
				);
				keepCopy = () => biometricUnlock.enable('member', u.keys);
				discard = () => wipe(u.keys.signSeed, u.keys.encSecret);
				finish = () => {
					keyring.setMember(u.keys, recovered);
					// Wrapped before passphrases were normalized (#228): wrap the
					// passphrase copy again, same passphrase, so it opens however the
					// passphrase is typed. Only ever the passphrase copy (a recovery
					// code is ASCII, so never needs it). Best effort; the next unlock
					// tries again.
					if (u.wrappedAsTyped && !viaRecovery && inst) {
						const choice = { passphrase: input, newRecovery: false };
						void rewrapMemberKeys(u.keys, inst.instance_id, choice).catch(() => {});
					}
				};
			} else if (kind === 'ally' && allyBlob) {
				const u = await unlockAllyKey(allyBlob, user.id, input, useRecovery, (f) => (progress = f));
				keepCopy = () => biometricUnlock.enable('ally', u.keys);
				discard = () => wipe(u.keys.encSecret);
				finish = () => {
					keyring.setAlly(u.keys, recovered);
					if (u.wrappedAsTyped && !viaRecovery && inst) {
						const choice = { passphrase: input, newRecovery: false };
						void rewrapAllyKey(u.keys, inst.instance_id, choice).catch(() => {});
					}
				};
			}
			if (!finish) return;
			const done = finish;
			const unlocked = () => {
				unkept = null;
				secret = '';
				done();
				onunlocked?.();
			};
			if (keep && keepCopy && biometricUnlock.ready(kind)) {
				try {
					await keepCopy();
				} catch (err) {
					unkept = { why: describeError(err), finish: unlocked, discard };
					return;
				}
			}
			unlocked();
		} catch (err) {
			if (err instanceof UnwrapError && err.reason === 'wrong_passphrase') {
				fieldError = useRecovery
					? 'That recovery code does not unlock these keys.'
					: 'That passphrase does not unlock these keys.';
			} else if (err instanceof UnwrapError) {
				error = err.message;
			} else {
				error = describeError(err);
			}
		} finally {
			busy = false;
		}
	}

	async function unlockWithBio() {
		const blob = kind === 'member' ? memberBlob : allyBlob;
		if (!blob) return;
		error = '';
		fieldError = '';
		bioNote = '';
		asking = true;
		try {
			const name = bioName;
			const outcome = await biometricUnlock.unlock(kind, blob, user.id);
			if (outcome === 'unlocked') {
				secret = '';
				onunlocked?.();
			} else if (outcome === 'gone') {
				bioNote = `The copy of ${kind === 'member' ? 'your keys' : 'your key'} kept on this device can no longer be used, so it was deleted. That happens when ${name} is changed on the device, or the keys are replaced. Unlock with your ${typed}; you can turn ${name} on again.`;
			} else if (outcome === 'unavailable') {
				bioNote = `${name} can't be used right now. Unlock with your ${typed}.`;
			}
		} catch (err) {
			error = describeError(err);
		} finally {
			asking = false;
		}
	}
</script>

{#if view === 'loading'}
	<p class="muted" role="status">Loading your keys…</p>
{:else if view === 'error'}
	<div class="notice error" role="alert"><p>{error}</p></div>
	<button class="secondary" type="button" onclick={load}>Try again</button>
{:else if view === 'none'}
	<div class="notice info">
		{#if kind === 'member'}
			<p>
				You haven't set up your keys yet. <a href={resolve('/keys')}>Set up your keys</a> to add computers
				and allies.
			</p>
		{:else}
			<p>
				You don't have an ally key yet. It is created when you accept your first invitation to be
				someone's ally.
			</p>
		{/if}
	</div>
{:else}
	<form class="card unlock" onsubmit={unlock} novalidate>
		{#if intro}
			{@render intro()}
		{:else}
			<h2>Unlock your {kind === 'member' ? 'keys' : 'ally key'}</h2>
			<p class="muted">
				{kind === 'member'
					? 'Your passphrase unlocks the keys that approve your computers and allies and open your reports.'
					: noPassphrase
						? biometricUnlock.on(kind)
							? `${bioName} unlocks the key that opens what the people you support share with you. It has no passphrase.`
							: 'This key opens what the people you support share with you. It has no passphrase: your recovery code unlocks it here.'
						: 'Your passphrase unlocks the key that opens what the people you support share with you.'}
				They stay unlocked in {place.tab} until you lock them, sign out, or
				{idleLockEnding(readIdleLock(place.isApp))}.
			</p>
		{/if}
		{#if error}<div class="notice error" role="alert"><p>{error}</p></div>{/if}
		{#if unkept}
			<div class="notice warn" role="alert">
				<p>
					Your {typed} is right, but {bioName} couldn't be turned on: {unkept.why} Nothing was kept on
					this device. You can try again in Settings.
				</p>
			</div>
			<div class="actions">
				<button class="primary" type="button" onclick={() => unkept?.finish()}>
					<Icon name="unlock" /> Continue
				</button>
			</div>
		{:else}
			{@render form()}
		{/if}
	</form>
{/if}

{#snippet form()}
	{#if biometricUnlock.on(kind)}
		<div class="actions">
			<button class="primary" type="button" onclick={unlockWithBio} disabled={busy || asking}>
				<Icon name="unlock" />
				{asking ? `Waiting for ${bioName}…` : `Unlock with ${bioName}`}
			</button>
		</div>
		<p class="muted small or">Or with your {typed}:</p>
	{/if}
	{#if bioNote}<div class="notice info" role="status"><p>{bioNote}</p></div>{/if}
	<div class="field">
		<label for={id}>{useRecovery ? 'Recovery code' : 'Passphrase'}</label>
		<input
			{id}
			type={useRecovery ? 'text' : 'password'}
			class:mono={useRecovery}
			bind:value={secret}
			autocomplete={useRecovery ? 'off' : 'current-password'}
			autocapitalize="off"
			spellcheck="false"
			aria-invalid={fieldError ? 'true' : undefined}
			aria-describedby={fieldError ? `${id}-error` : undefined}
		/>
		{#if fieldError}<span class="field-error" id="{id}-error">{fieldError}</span>{/if}
	</div>
	{#if biometricUnlock.ready(kind) && !biometricUnlock.on(kind)}
		<label class="check">
			<input type="checkbox" bind:checked={keep} disabled={busy} />
			Unlock with {bioName} on this device from now on
		</label>
		<p class="muted small keep">
			This keeps a copy of {kind === 'member' ? 'these keys' : 'this key'} in this device's keychain,
			encrypted so that only this device can open it, and only with {bioName}. Without it, your keys
			are never stored here: they are only in memory while unlocked. Your {typed} still works, and you
			can turn this off in Settings.
		</p>
	{/if}
	{#if busy}
		<progress max="1" value={progress} aria-label="Unlocking"></progress>
	{/if}
	<div class="actions">
		<button
			class={biometricUnlock.on(kind) ? 'secondary' : 'primary'}
			type="submit"
			disabled={busy || asking}
		>
			<Icon name="unlock" />
			{busy ? 'Unlocking…' : 'Unlock'}
		</button>
		{#if !noPassphrase}
			<button
				class="link"
				type="button"
				onclick={() => {
					useRecovery = !useRecovery;
					secret = '';
					fieldError = '';
				}}
			>
				{useRecovery ? 'Use my passphrase' : 'Forgot it? Use the recovery code'}
			</button>
		{/if}
	</div>
	{#if kind === 'ally' && useRecovery}
		<p class="muted small lost">
			{noPassphrase ? 'Lost your recovery code?' : 'Lost your recovery code as well?'}
			<a href="{resolve('/settings')}#replace-ally-key">Replace your ally key</a>. Everyone you
			support then approves you again.
		</p>
	{/if}
{/snippet}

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

	.lost {
		margin: 0.75rem 0 0;
	}
</style>
