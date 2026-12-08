<script lang="ts">
	// "Get my keys from another device" (docs/PROTOCOL.md §15.8), the
	// receiving side. This device shows a link and a QR code; the person
	// opens it on a device where their keys are unlocked, which sends the
	// keys and shows six digits. This device then asks for those digits
	// (three tries). The link carries only a one-use public key.
	import { platform } from '#platform';
	import { onDestroy, onMount } from 'svelte';
	import { instance } from '../instance.svelte.ts';
	import { ReceiveTransfer } from '../keys/transfer.svelte.ts';
	import type { User } from '../types.ts';
	import Icon from './Icon.svelte';
	import QrCode from './QrCode.svelte';

	let { user, onback }: { user: User; onback?: () => void } = $props();

	let transfer = $state<ReceiveTransfer | null>(null);
	let digits = $state('');
	let digitsError = $state('');
	let busy = $state(false);
	let copied = $state(false);
	let startError = $state('');

	onMount(() => {
		const inst = instance.info;
		if (!inst) {
			startError = 'Faro has not finished loading. Go back and try again.';
			return;
		}
		const t = new ReceiveTransfer(platform.instanceOrigin(), inst.instance_id, user.id);
		transfer = t;
		t.start();
	});

	onDestroy(() => transfer?.stop());

	function again() {
		digits = '';
		digitsError = '';
		transfer?.start();
	}

	async function copy() {
		if (!transfer) return;
		try {
			await navigator.clipboard.writeText(transfer.link);
			copied = true;
			setTimeout(() => (copied = false), 2500);
		} catch {
			copied = false;
		}
	}

	async function submitDigits(e: SubmitEvent) {
		e.preventDefault();
		if (!transfer) return;
		digitsError = '';
		const typed = digits.replace(/\s+/g, '');
		if (!/^\d{6}$/.test(typed)) {
			digitsError = 'Type the six digits the other device shows.';
			return;
		}
		busy = true;
		try {
			const ok = await transfer.enterDigits(typed);
			if (!ok && transfer.state.step === 'digits') {
				digitsError = `Those digits don't match. You have ${transfer.state.attemptsLeft} ${transfer.state.attemptsLeft === 1 ? 'try' : 'tries'} left.`;
				digits = '';
			}
			// On success the keys are unlocked, and the page moves on by itself.
		} catch (err) {
			digitsError = err instanceof Error ? err.message : String(err);
		} finally {
			busy = false;
		}
	}
</script>

<section class="card receive" aria-labelledby="receive-title">
	<h2 id="receive-title">Get my keys from another device</h2>
	{#if startError}
		<div class="notice error" role="alert"><p>{startError}</p></div>
	{:else if !transfer}
		<p class="muted" role="status">Getting ready…</p>
	{:else if transfer.state.step === 'waiting'}
		<p>
			On another device where you are signed in and your keys are unlocked, open Settings and choose
			“Send my keys to another device”. Then scan this code with its camera, or paste the link
			there. It must be your own device.
		</p>
		<QrCode text={transfer.link} label="Link to send your keys to this device" />
		<div class="field link-field">
			<label for="receive-link">Link</label>
			<input
				id="receive-link"
				type="text"
				readonly
				value={transfer.link}
				onfocus={(e) => e.currentTarget.select()}
			/>
		</div>
		<div class="actions">
			<button class="secondary small" type="button" onclick={copy}>
				{#if copied}
					<Icon name="check" /> Copied
				{:else}
					<Icon name="copy" /> Copy the link
				{/if}
			</button>
		</div>
		<p class="muted" role="status">Waiting for your other device…</p>
		{#if transfer.problem}
			<div class="notice warn" role="status">
				<p>Faro could not check for your keys just now: {transfer.problem} It keeps trying.</p>
			</div>
		{/if}
		<p class="muted small">This link works once, for a few minutes.</p>
	{:else if transfer.state.step === 'digits'}
		<form onsubmit={submitDigits} novalidate>
			<p>
				Your keys have arrived. Your other device is showing six digits. Type them here to finish.
			</p>
			<div class="field">
				<label for="receive-digits">Six digits</label>
				<input
					id="receive-digits"
					class="mono"
					type="text"
					inputmode="numeric"
					autocomplete="off"
					maxlength="7"
					bind:value={digits}
					aria-invalid={digitsError ? 'true' : undefined}
					aria-describedby={digitsError ? 'receive-digits-error' : undefined}
				/>
				{#if digitsError}
					<span class="field-error" id="receive-digits-error" role="alert">{digitsError}</span>
				{/if}
			</div>
			<div class="actions">
				<button class="primary" type="submit" disabled={busy}>
					{busy ? 'Checking…' : 'Unlock my keys'}
				</button>
			</div>
			<p class="muted small">
				{transfer.state.attemptsLeft}
				{transfer.state.attemptsLeft === 1 ? 'try' : 'tries'} left.
			</p>
		</form>
	{:else if transfer.state.step === 'failed'}
		<div class="notice error" role="alert"><p>{transfer.state.message}</p></div>
		<div class="actions">
			<button class="primary" type="button" onclick={again}>Start again</button>
		</div>
	{:else if transfer.state.step === 'expired'}
		<div class="notice warn" role="alert">
			<p>Nothing arrived, and this link has stopped working.</p>
		</div>
		<div class="actions">
			<button class="primary" type="button" onclick={again}>Start again</button>
		</div>
	{:else}
		<p class="muted" role="status">Your keys are unlocked.</p>
	{/if}
	{#if onback}
		<div class="actions">
			<button class="link" type="button" onclick={onback}>Back to the other ways to unlock</button>
		</div>
	{/if}
</section>

<style>
	.receive {
		max-width: 34rem;
	}

	.link-field {
		margin-top: 0.75rem;
	}

	.link-field input {
		font-family: var(--mono);
		font-size: 0.8rem;
	}

	#receive-digits {
		max-width: 10rem;
		font-size: 1.3rem;
		letter-spacing: 0.15em;
	}
</style>
