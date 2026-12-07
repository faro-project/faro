<script lang="ts">
	// A new passphrase, a new recovery code, or both, for the member keys or
	// the ally key. The keys stay the same; only their wrapped copies on the
	// server change (PROTOCOL.md §4.3), so nobody else sees a difference.
	//
	// An ally key may have no passphrase (docs/ALLY-APP.md §9.4). One that
	// has none can be given one here, and in Faro Ally, on a device whose
	// fingerprint or face check already opens the key, one that has a
	// passphrase can stop having it.
	import { onMount } from 'svelte';
	import { ApiError, describeError } from '../api.ts';
	import { instance } from '../instance.svelte.ts';
	import { blobHasPassphrase, getAllyKey, rewrapAllyKey } from '../keys/ally.ts';
	import { biometricUnlock, type KeptAllyKey } from '../keys/biometric.svelte.ts';
	import { keyring } from '../keys/keyring.svelte.ts';
	import { rewrapMemberKeys } from '../keys/member.ts';
	import type { RewrapChoice } from '../keys/wrapping.ts';
	import type { User } from '../types.ts';
	import NewPassphrase from './NewPassphrase.svelte';
	import RecoveryCode from './RecoveryCode.svelte';
	import UnlockKeys from './UnlockKeys.svelte';

	let { user, kind }: { user: User; kind: 'member' | 'ally' } = $props();

	const recovered = () => (kind === 'member' ? keyring.memberRecovered : keyring.allyRecovered);
	const unlocked = () =>
		kind === 'member' ? keyring.memberFor(user.id) : keyring.allyFor(user.id);

	// Unlocked with the recovery code: offer a new passphrase straight away.
	let mode = $state<'passphrase' | 'recovery' | 'drop' | null>(recovered() ? 'passphrase' : null);
	/** Whether the key has a passphrase now. Member keys always do. */
	let hasPassphrase = $state(true);
	let kept = $state<KeptAllyKey | null>(null);
	const bioName = $derived(biometricUnlock.name(kind));
	/** Only where the fingerprint or face already opens this key. */
	const canDrop = $derived(kind === 'ally' && hasPassphrase && biometricUnlock.on('ally'));

	async function readHasPassphrase() {
		if (kind !== 'ally') return;
		try {
			hasPassphrase = blobHasPassphrase(await getAllyKey());
		} catch {
			// Unknown: the form says "change", which also works for adding one.
		}
	}

	onMount(() => {
		void readHasPassphrase();
		void biometricUnlock.refresh(kind);
	});
	let passphrase = $state('');
	let newRecovery = $state(false);
	let picker = $state<ReturnType<typeof NewPassphrase> | null>(null);
	let busy = $state(false);
	let progress = $state(0);
	let error = $state('');
	let done = $state('');
	let recoveryCode = $state('');

	function explain(err: unknown): string {
		if (err instanceof ApiError && err.code === 'stale_request') {
			return kind === 'member'
				? "The server refused the change because this computer's clock is off. Check the date and time, then try again."
				: 'That took too long and the server stopped waiting. Try again.';
		}
		if (err instanceof ApiError && err.code === 'bad_rewrap_proof') {
			return "The server didn't accept the proof that this is your key. Nothing was changed. Try again.";
		}
		return err instanceof Error && !(err instanceof ApiError) ? err.message : describeError(err);
	}

	async function submit(e: SubmitEvent) {
		e.preventDefault();
		const inst = instance.info;
		if (!inst || !mode) return;
		if (mode === 'passphrase' && !picker?.check()) return;
		const choice: RewrapChoice =
			mode === 'passphrase'
				? { passphrase, newRecovery }
				: { passphrase: null, newRecovery: true, dropPassphrase: mode === 'drop' };
		// Asked again here: without the device's copy, a key with no
		// passphrase opens with the recovery code alone.
		if (mode === 'drop' && !biometricUnlock.on('ally')) {
			error = `${bioName} no longer unlocks this key on this device, so its passphrase was kept. Turn ${bioName} on above first.`;
			return;
		}
		const added = mode === 'passphrase' && !hasPassphrase;
		busy = true;
		error = '';
		progress = 0;
		const onProgress = (f: number) => (progress = f);
		try {
			let code: string | null;
			if (kind === 'member') {
				const keys = keyring.memberFor(user.id);
				if (!keys) return;
				code = await rewrapMemberKeys(keys, inst.instance_id, choice, onProgress);
				keyring.memberRecovered = false;
			} else {
				const key = keyring.allyFor(user.id);
				if (!key) return;
				code = await rewrapAllyKey(key, inst.instance_id, choice, onProgress);
				keyring.allyRecovered = false;
			}
			passphrase = '';
			if (choice.dropPassphrase) {
				hasPassphrase = false;
				done = `Your key no longer has a passphrase. ${bioName} opens it on this device, and your new recovery code opens it anywhere. Your old recovery code no longer works.`;
			} else if (!choice.passphrase) {
				done = hasPassphrase
					? 'You have a new recovery code. Your old one no longer works, and your passphrase is unchanged.'
					: 'You have a new recovery code. Your old one no longer works.';
			} else {
				hasPassphrase = true;
				done = added
					? code
						? 'Your key now has a passphrase, and a new recovery code. Your old recovery code no longer works.'
						: 'Your key now has a passphrase. Your recovery code still works.'
					: code
						? 'Your passphrase and recovery code are changed. Your old recovery code no longer works.'
						: 'Your passphrase is changed. Your recovery code still works.';
			}
			kept = hasPassphrase
				? null
				: {
						noPassphrase: true,
						bio: biometricUnlock.on('ally') ? bioName : null,
						problem: ''
					};
			if (code) recoveryCode = code;
			mode = null;
		} catch (err) {
			error = explain(err);
		} finally {
			busy = false;
		}
	}

	function start(m: 'passphrase' | 'recovery' | 'drop') {
		mode = m;
		done = '';
		error = '';
	}
</script>

{#if recoveryCode}
	<RecoveryCode code={recoveryCode} {kept} ondone={() => (recoveryCode = '')} doneLabel="Done" />
{:else}
	{#if done}<div class="notice ok" role="status"><p>{done}</p></div>{/if}
	{#if !mode}
		<div class="actions">
			<button class="secondary" type="button" onclick={() => start('passphrase')}>
				{hasPassphrase ? 'Change my passphrase…' : 'Add a passphrase…'}
			</button>
			<button class="secondary" type="button" onclick={() => start('recovery')}>
				Get a new recovery code…
			</button>
			{#if canDrop}
				<button class="secondary" type="button" onclick={() => start('drop')}>
					Stop using a passphrase…
				</button>
			{/if}
		</div>
		{#if !hasPassphrase}
			<p class="muted small">
				This key has no passphrase. {biometricUnlock.on('ally')
					? `${bioName} opens it on this device, and your recovery code opens it anywhere.`
					: 'Your recovery code opens it.'}
				A passphrase is a third way in, for a browser or a device without the copy.
			</p>
		{/if}
	{:else if !unlocked()}
		<UnlockKeys {kind} {user}>
			{#snippet intro()}
				<h3>Unlock your {kind === 'member' ? 'keys' : 'ally key'} first</h3>
				<p class="muted">
					{hasPassphrase
						? 'With your current passphrase, or your recovery code if you forgot it.'
						: 'With your recovery code.'}
				</p>
			{/snippet}
		</UnlockKeys>
		<button class="link" type="button" onclick={() => (mode = null)}>Cancel</button>
	{:else}
		<form onsubmit={submit} novalidate>
			{#if mode === 'passphrase'}
				{#if recovered()}
					<p class="notice warn">
						You unlocked with your recovery code. Choose a new passphrase so you don't need it next
						time.
					</p>
				{/if}
				<NewPassphrase
					bind:this={picker}
					bind:value={passphrase}
					id="{kind}-changed-passphrase"
					label={hasPassphrase ? 'New passphrase' : 'Passphrase'}
				/>
				<label class="check">
					<input type="checkbox" bind:checked={newRecovery} />
					Also make a new recovery code (the old one stops working)
				</label>
			{:else if mode === 'drop'}
				<p>
					Your key will have no passphrase. {bioName} opens it on this device. Anywhere else, and here
					if {bioName} is ever changed or reset, only the recovery code does.
				</p>
				<p>
					You get a new recovery code now, and the one you have stops working. If you lose the new
					code and this device's copy, the key can't be opened again: you would have to replace it,
					and everyone you support would approve you again.
				</p>
			{:else}
				<p>
					A new recovery code replaces the one you have, which stops working.
					{hasPassphrase ? 'Your passphrase stays the same.' : ''} Use this if you lost your recovery
					code or think someone else has seen it.
				</p>
			{/if}
			{#if busy}<progress
					max="1"
					value={progress}
					aria-label={mode === 'passphrase'
						? 'Changing your passphrase'
						: mode === 'drop'
							? 'Removing your passphrase'
							: 'Making a new recovery code'}
				></progress>{/if}
			{#if error}<div class="notice error" role="alert"><p>{error}</p></div>{/if}
			<div class="actions">
				<button class="primary" type="submit" disabled={busy}>
					{#if mode === 'passphrase'}
						{busy ? 'Saving…' : hasPassphrase ? 'Change passphrase' : 'Add passphrase'}
					{:else if mode === 'drop'}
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
