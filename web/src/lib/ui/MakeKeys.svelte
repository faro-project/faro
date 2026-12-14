<script lang="ts">
	// Making an account's keys (docs/PROTOCOL.md §4.3), once: a
	// recovery code always, and a passphrase unless there is another way to
	// open the keys on this device: in Faro Ally a fingerprint or face check,
	// in a browser a passkey. The keys are made here and the server keeps
	// only copies it can't open. Used for the first keys (`UnlockKeys`) and,
	// with its own `make`, for replacing lost ones (`ReplaceKeys`).
	//
	// Order matters: the keys are stored first; then the other way in is set
	// up (the device's copy, or a passkey copy); only then is the recovery
	// code shown, so that screen can say what opens the keys. If a passkey
	// can't be made, the keys have only the recovery code, so a passphrase is
	// asked for instead of leaving it at that.
	import { place } from '#place';
	import { onMount, type Snippet } from 'svelte';
	import { ApiError, describeError } from '../api.ts';
	import { instance } from '../instance.svelte.ts';
	import { biometricUnlock, keepNewKeys, type KeptKeys } from '../keys/biometric.svelte.ts';
	import { keyring } from '../keys/keyring.svelte.ts';
	import { createKeys, keysErrorMessage, madeUnlocked, rewrapKeys } from '../keys/my-keys.ts';
	import { addPasskeyCopy, canUsePasskeys } from '../keys/passkey-flow.ts';
	import { passkeyLabelProblem } from '../keys/passkey.ts';
	import { PasskeyError } from '../keys/webauthn.ts';
	import type { MadeKeys } from '../keys/wrapping.ts';
	import { session } from '../session.svelte.ts';
	import type { User } from '../types.ts';
	import NewPassphrase from './NewPassphrase.svelte';
	import RecoveryCode from './RecoveryCode.svelte';

	let {
		user,
		make,
		heading = 'Make your keys',
		submitLabel = 'Make my keys',
		busyLabel = 'Making your keys…',
		intro,
		extra,
		blocked = false,
		plain = false,
		ondone,
		onexists
	}: {
		user: User;
		/** Make and store the keys. Default: the account's first keys. */
		make?: (passphrase: string | null, onProgress: (fraction: number) => void) => Promise<MadeKeys>;
		heading?: string;
		submitLabel?: string;
		busyLabel?: string;
		/** Words above the choice, in place of the usual ones. */
		intro?: Snippet;
		/** More form, above the button (a tick box that must be ticked, say). */
		extra?: Snippet;
		/** Keep the button off until the parent allows it. */
		blocked?: boolean;
		/** Inside a card already: no card of its own. */
		plain?: boolean;
		/** The recovery code was saved. */
		ondone: () => void;
		/** The account turned out to have keys already. */
		onexists?: () => void;
	} = $props();

	let step = $state<'choose' | 'fallback' | 'code'>('choose');
	let passphrase = $state('');
	let picker = $state<ReturnType<typeof NewPassphrase> | null>(null);
	let fallbackPassphrase = $state('');
	let fallbackPicker = $state<ReturnType<typeof NewPassphrase> | null>(null);
	let withoutPassphrase = $state(false);
	let label = $state('This device');
	let labelError = $state('');
	let busy = $state(false);
	let progress = $state(0);
	let error = $state('');
	let recoveryCode = $state('');
	let kept = $state<KeptKeys | null>(null);
	let passkeyProblem = $state('');
	let made: MadeKeys | null = null;

	const canBio = $derived(place.isApp && biometricUnlock.ready);
	const canPasskey = canUsePasskeys();
	const canSkip = $derived(canBio || canPasskey);
	const skipping = $derived(canSkip && withoutPassphrase);

	onMount(() => void biometricUnlock.refresh());

	function explain(e: unknown): string {
		return (
			keysErrorMessage(e) ??
			(e instanceof Error && !(e instanceof ApiError) ? e.message : describeError(e))
		);
	}

	async function submit(e: SubmitEvent) {
		e.preventDefault();
		error = '';
		labelError = '';
		const inst = instance.info;
		if (!inst) {
			error = 'Faro has not finished loading. Try again in a moment.';
			return;
		}
		if (skipping && !canBio) {
			const bad = passkeyLabelProblem(label) ?? (label.trim() ? null : 'Give it a name.');
			if (bad) {
				labelError = bad;
				return;
			}
		}
		if (!skipping && !picker?.check()) return;
		busy = true;
		progress = 0;
		try {
			const onProgress = (f: number) => (progress = f);
			const chosen = skipping ? null : passphrase;
			made = make
				? await make(chosen, onProgress)
				: await createKeys(user.id, inst.instance_id, chosen, onProgress);
			passphrase = '';
			keyring.set(madeUnlocked(made));
			session.hasKeys = true;
			recoveryCode = made.recoveryCode;
			if (!skipping) {
				kept = null;
				step = 'code';
			} else if (canBio) {
				kept = await keepNewKeys(made);
				step = 'code';
			} else {
				await addPasskey();
			}
		} catch (err) {
			error = explain(err);
			if (err instanceof ApiError && err.code === 'keys_exist') onexists?.();
		} finally {
			busy = false;
		}
	}

	/** Keep a passkey copy of the keys just made; on failure, ask for a passphrase. */
	async function addPasskey() {
		const inst = instance.info;
		if (!made || !inst) return;
		passkeyProblem = '';
		try {
			await addPasskeyCopy(made.keys, inst.instance_id, inst.name, user, label.trim());
			kept = { noPassphrase: true, bio: 'Your passkey', problem: '' };
			step = 'code';
		} catch (err) {
			passkeyProblem =
				err instanceof PasskeyError && err.code === 'cancelled'
					? 'The passkey was not made.'
					: explain(err);
			step = 'fallback';
		}
	}

	async function retryPasskey() {
		busy = true;
		error = '';
		try {
			await addPasskey();
		} finally {
			busy = false;
		}
	}

	async function setFallback(e: SubmitEvent) {
		e.preventDefault();
		error = '';
		const inst = instance.info;
		if (!made || !inst || !fallbackPicker?.check()) return;
		busy = true;
		progress = 0;
		try {
			await rewrapKeys(
				made.keys,
				inst.instance_id,
				{ passphrase: fallbackPassphrase },
				(f) => (progress = f)
			);
			fallbackPassphrase = '';
			kept = null;
			step = 'code';
		} catch (err) {
			error = explain(err);
		} finally {
			busy = false;
		}
	}

	function finish() {
		recoveryCode = '';
		made = null;
		ondone();
	}
</script>

{#if step === 'code'}
	<RecoveryCode code={recoveryCode} {kept} ondone={finish} />
{:else if step === 'fallback'}
	<form class:card={!plain} onsubmit={setFallback} novalidate>
		<h2>Choose a passphrase</h2>
		<div class="notice warn" role="alert">
			<p>
				Your passkey could not be set up{passkeyProblem ? `: ${passkeyProblem}` : '.'} Your keys are made
				and unlocked now, but so far only a recovery code opens them. Choose a passphrase so you can open
				them on this device, or try the passkey again.
			</p>
		</div>
		<NewPassphrase
			bind:this={fallbackPicker}
			bind:value={fallbackPassphrase}
			id="fallback-passphrase"
		/>
		{#if busy}<progress max="1" value={progress} aria-label="Saving your passphrase"
			></progress>{/if}
		{#if error}<div class="notice error" role="alert"><p>{error}</p></div>{/if}
		<div class="actions">
			<button class="primary" type="submit" disabled={busy}>
				{busy ? 'Saving…' : 'Use this passphrase'}
			</button>
			<button class="secondary" type="button" disabled={busy} onclick={retryPasskey}>
				Try the passkey again
			</button>
		</div>
	</form>
{:else}
	<form class="make" class:card={!plain} onsubmit={submit} novalidate>
		<h2>{heading}</h2>
		{#if intro}
			{@render intro()}
		{:else}
			<p>
				Everyone has one set of keys, made once. They are made in {place.here} and kept locked: the server
				stores only copies it can't open. You'll get a recovery code to save.
			</p>
		{/if}
		{#if skipping}
			<div class="no-passphrase">
				{#if canBio}
					<p>
						<strong>You'll unlock your keys with {biometricUnlock.name}.</strong> There is no
						passphrase to remember. A copy is kept in {biometricUnlock.place}, encrypted so that
						only this device can open it, and only with {biometricUnlock.name}.
					</p>
				{:else}
					<p>
						<strong>You'll unlock your keys with a passkey.</strong> There is no passphrase to remember.
						Next, this browser asks you to make the passkey. Save it in your phone's or computer's own
						passkeys, or on a security key: passkeys kept in some password managers, such as Bitwarden,
						can't open your keys yet.
					</p>
					<div class="field">
						<label for="make-passkey-label">
							Name for the passkey
							<span class="hint">So you can tell it apart later, in your settings.</span>
						</label>
						<input
							id="make-passkey-label"
							type="text"
							bind:value={label}
							autocomplete="off"
							aria-invalid={labelError ? 'true' : undefined}
							aria-describedby={labelError ? 'make-passkey-label-error' : undefined}
						/>
						{#if labelError}
							<span class="field-error" id="make-passkey-label-error">{labelError}</span>
						{/if}
					</div>
				{/if}
				<p class="muted small">
					Next you get a recovery code. It is the only way to open your keys anywhere else, and here
					if that stops working, so keep it somewhere safe.
				</p>
				<button
					class="link"
					type="button"
					disabled={busy}
					onclick={() => (withoutPassphrase = false)}
				>
					Use a passphrase instead
				</button>
			</div>
		{:else}
			<NewPassphrase bind:this={picker} bind:value={passphrase} id="make-passphrase" />
			{#if canSkip}
				<button
					class="link"
					type="button"
					disabled={busy}
					onclick={() => (withoutPassphrase = true)}
				>
					{canBio
						? `Use ${biometricUnlock.name} instead, with no passphrase`
						: 'Use a passkey instead, with no passphrase'}
				</button>
			{/if}
		{/if}
		{@render extra?.()}
		{#if busy}<progress max="1" value={progress} aria-label={busyLabel}></progress>{/if}
		{#if error}<div class="notice error" role="alert"><p>{error}</p></div>{/if}
		<div class="actions">
			<button class="primary" type="submit" disabled={busy || blocked}>
				{busy ? busyLabel : submitLabel}
			</button>
		</div>
	</form>
{/if}

<style>
	.make {
		max-width: 34rem;
	}

	.no-passphrase {
		margin: 0.75rem 0;
	}

	.no-passphrase p {
		margin: 0 0 0.5rem;
	}

	progress {
		margin-top: 0.75rem;
	}
</style>
