<script lang="ts">
	// Your passphrase and recovery code, for keys that are unlocked: set,
	// change or remove the passphrase, or make a new recovery code. The keys
	// themselves stay the same; only the copies the server holds change
	// (docs/PROTOCOL.md §4.3), so nobody else sees a difference.
	//
	// A passphrase is removed only together with a new recovery code, and only
	// where another way in exists on this device (the fingerprint or face
	// check in Faro Ally, or a passkey): otherwise the recovery code would be
	// typed at every unlock.
	import { ApiError, describeError } from '../api.ts';
	import { hasPassphrase } from '../crypto/wrapped.ts';
	import { instance } from '../instance.svelte.ts';
	import { biometricUnlock } from '../keys/biometric.svelte.ts';
	import { keyring } from '../keys/keyring.svelte.ts';
	import { keysErrorMessage, rewrapKeys } from '../keys/my-keys.ts';
	import { storedWrapped } from '../keys/unlock.ts';
	import { rewrapProblem, type RewrapChoice } from '../keys/wrapping.ts';
	import type { MyKeys, User } from '../types.ts';
	import NewPassphrase from './NewPassphrase.svelte';
	import RecoveryCode from './RecoveryCode.svelte';

	let {
		user,
		stored,
		onchanged
	}: {
		user: User;
		/** What the server holds now. */
		stored: MyKeys;
		/** The copies changed: read them again. */
		onchanged?: () => void;
	} = $props();

	let mode = $state<'passphrase' | 'recovery' | 'remove' | null>(null);
	let passphrase = $state('');
	let newRecovery = $state(false);
	let picker = $state<ReturnType<typeof NewPassphrase> | null>(null);
	let busy = $state(false);
	let progress = $state(0);
	let error = $state('');
	let done = $state('');
	let recoveryCode = $state('');
	let kept = $state<{ noPassphrase: boolean; bio: string | null; problem: string } | null>(null);

	const wrapped = $derived(storedWrapped(stored));
	const has = $derived(hasPassphrase(wrapped));
	const unlocked = $derived(keyring.keys !== null && keyring.keys.userId === user.id);
	const bioOn = $derived(biometricUnlock.on);
	const passkeys = $derived(wrapped.passkeys?.length ?? 0);
	/** Another way in on this device, so that the passphrase can go. */
	const otherWay = $derived(bioOn || passkeys > 0);
	const removeProblem = $derived(
		has ? rewrapProblem(wrapped, { passphrase: null, newRecovery: true }) : null
	);

	function explain(err: unknown): string {
		const known = keysErrorMessage(err);
		if (known) return known;
		if (err instanceof ApiError && err.code === 'stale_request') {
			return "The server refused the change because this device's clock is off, or it took too long. Check the date and time, then try again.";
		}
		if (err instanceof ApiError && err.code === 'bad_rewrap_proof') {
			return "The server didn't accept the proof that these are your keys. Nothing was changed. Try again.";
		}
		return err instanceof Error && !(err instanceof ApiError) ? err.message : describeError(err);
	}

	async function submit(e: SubmitEvent) {
		e.preventDefault();
		const inst = instance.info;
		const keys = keyring.for(user.id);
		if (!inst || !keys || !mode) return;
		let choice: RewrapChoice;
		if (mode === 'passphrase') {
			if (!picker?.check()) return;
			choice = { passphrase, newRecovery };
		} else if (mode === 'remove') {
			choice = { passphrase: null, newRecovery: true };
			if (!otherWay) {
				error =
					'Set up another way to unlock on this device first, or the recovery code would be your only way in.';
				return;
			}
		} else {
			choice = { newRecovery: true };
		}
		const problem = rewrapProblem(wrapped, choice);
		if (problem) {
			error = problem;
			return;
		}
		const added = mode === 'passphrase' && !has;
		busy = true;
		error = '';
		progress = 0;
		try {
			const code = await rewrapKeys(keys, inst.instance_id, choice, (f) => (progress = f));
			passphrase = '';
			newRecovery = false;
			if (mode === 'passphrase') {
				// Keys opened with the recovery code stop asking for a passphrase.
				if (keyring.how === 'recovery') keyring.how = 'passphrase';
				done = added
					? code
						? 'Your keys now have a passphrase, and a new recovery code. Your old recovery code no longer works.'
						: 'Your keys now have a passphrase. Your recovery code still works.'
					: code
						? 'Your passphrase and recovery code are changed. Your old recovery code no longer works.'
						: 'Your passphrase is changed. Your recovery code still works.';
			} else if (mode === 'remove') {
				done =
					'Your keys no longer have a passphrase. Your new recovery code opens them anywhere. Your old recovery code no longer works.';
			} else {
				done = has
					? 'You have a new recovery code. Your old one no longer works, and your passphrase is unchanged.'
					: 'You have a new recovery code. Your old one no longer works.';
			}
			kept =
				mode === 'remove'
					? {
							noPassphrase: true,
							bio: bioOn ? biometricUnlock.title : passkeys ? 'Your passkey' : null,
							problem: ''
						}
					: null;
			if (code) recoveryCode = code;
			mode = null;
			onchanged?.();
		} catch (err) {
			error = explain(err);
		} finally {
			busy = false;
		}
	}

	function start(m: 'passphrase' | 'recovery' | 'remove') {
		mode = m;
		done = '';
		error = '';
	}
</script>

<h3>Passphrase and recovery code</h3>
{#if recoveryCode}
	<RecoveryCode code={recoveryCode} {kept} ondone={() => (recoveryCode = '')} doneLabel="Done" />
{:else}
	{#if done}<div class="notice ok" role="status"><p>{done}</p></div>{/if}
	{#if keyring.recovered && !mode}
		<div class="notice warn" role="status">
			<p>
				You unlocked with your recovery code. Choose a passphrase (or add a passkey) so you don't
				need it next time.
			</p>
		</div>
	{/if}
	{#if !mode}
		<p class="muted small">
			{has
				? 'Your keys have a passphrase and a recovery code.'
				: 'Your keys have no passphrase. Your recovery code, and the other ways below, open them.'}
		</p>
		{#if !unlocked}
			<p class="muted small">Unlock your keys to change any of this.</p>
		{:else}
			<div class="actions">
				<button class="secondary" type="button" onclick={() => start('passphrase')}>
					{has ? 'Change my passphrase…' : 'Add a passphrase…'}
				</button>
				<button class="secondary" type="button" onclick={() => start('recovery')}>
					Get a new recovery code…
				</button>
				{#if has && otherWay && !removeProblem}
					<button class="secondary" type="button" onclick={() => start('remove')}>
						Remove my passphrase…
					</button>
				{/if}
			</div>
			{#if has && !otherWay}
				<p class="muted small">
					To remove the passphrase, first set up {biometricUnlock.ready
						? biometricUnlock.name
						: 'a passkey'}
					below, so that something else opens your keys on this device.
				</p>
			{/if}
		{/if}
	{:else}
		<form onsubmit={submit} novalidate>
			{#if mode === 'passphrase'}
				<NewPassphrase
					bind:this={picker}
					bind:value={passphrase}
					id="changed-passphrase"
					label={has ? 'New passphrase' : 'Passphrase'}
				/>
				<label class="check">
					<input type="checkbox" bind:checked={newRecovery} />
					Also make a new recovery code (the old one stops working)
				</label>
			{:else if mode === 'remove'}
				<p>
					Your keys will have no passphrase.
					{bioOn
						? `${biometricUnlock.title} opens them on this device.`
						: 'Your passkey opens them on this device.'}
					Anywhere else, and here if that stops working, only the recovery code does.
				</p>
				<p>
					You get a new recovery code now, and the one you have stops working. If you lose the new
					code and the other way in, your keys can't be opened again: you would have to replace
					them.
				</p>
			{:else}
				<p>
					A new recovery code replaces the one you have, which stops working.
					{has ? 'Your passphrase stays the same.' : ''} Use this if you lost your recovery code or think
					someone else has seen it.
				</p>
			{/if}
			{#if busy}<progress
					max="1"
					value={progress}
					aria-label={mode === 'passphrase'
						? 'Saving your passphrase'
						: mode === 'remove'
							? 'Removing your passphrase'
							: 'Making a new recovery code'}
				></progress>{/if}
			{#if error}<div class="notice error" role="alert"><p>{error}</p></div>{/if}
			<div class="actions">
				<button class="primary" type="submit" disabled={busy}>
					{#if mode === 'passphrase'}
						{busy ? 'Saving…' : has ? 'Change passphrase' : 'Add passphrase'}
					{:else if mode === 'remove'}
						{busy ? 'Removing…' : 'Remove the passphrase'}
					{:else}
						{busy ? 'Making a new code…' : 'Make a new recovery code'}
					{/if}
				</button>
				<button class="secondary" type="button" disabled={busy} onclick={() => (mode = null)}>
					Cancel
				</button>
			</div>
		</form>
	{/if}
{/if}

<style>
	progress {
		margin-top: 0.75rem;
	}
</style>
