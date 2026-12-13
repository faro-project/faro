<script lang="ts">
	// Send my keys to another device (docs/PROTOCOL.md §4.4), the sending
	// side. The other device showed a link, `/keys/send#k=…`, which holds a
	// one-use public key (so it is fine in the address bar). Scanning its QR
	// code with a phone camera, or pasting the link in Settings, brings the
	// person here.
	//
	// The steps: confirm that the other device is theirs and in front of them;
	// open the keys afresh (they are locked first, so a still-unlocked tab
	// doesn't count); send; then show six digits until dismissed, which the
	// other device asks for.
	import { platform } from '#platform';
	import { onMount } from 'svelte';
	import { resolve } from '$app/paths';
	import { describeError } from '#lib/api.ts';
	import { instance } from '#lib/instance.svelte.ts';
	import { keyring } from '#lib/keys/keyring.svelte.ts';
	import { SendTransfer } from '#lib/keys/transfer.svelte.ts';
	import { SendError, TransferLinkError } from '#lib/keys/transfer.ts';
	import type { User } from '#lib/types.ts';
	import Gate from '#lib/ui/Gate.svelte';
	import Icon from '#lib/ui/Icon.svelte';
	import UnlockKeys from '#lib/ui/UnlockKeys.svelte';

	let sender = $state<SendTransfer | null>(null);
	let linkError = $state('');
	let checked = $state(false);
	let fresh = $state(false);
	let busy = $state(false);
	let error = $state('');
	let hashSeen = $state(false);

	function read() {
		const k = new URLSearchParams(location.hash.replace(/^#/, '')).get('k');
		hashSeen = true;
		if (!k) {
			sender = null;
			linkError =
				'This page needs the link your other device shows. Open it from there, or paste it in Settings under “Send my keys to another device”.';
			return;
		}
		try {
			sender = new SendTransfer(k, platform.instanceOrigin());
			linkError = '';
			checked = false;
			fresh = false;
			error = '';
		} catch (e) {
			sender = null;
			linkError =
				e instanceof TransferLinkError ? e.message : "That isn't a link from your other device.";
		}
	}

	onMount(read);

	function confirm() {
		if (!sender || !checked) return;
		sender.confirm();
		// Keys that are merely still unlocked don't count: lock them, so they must be opened again.
		keyring.lock();
		fresh = false;
	}

	/** Called when the keys are open: whether it was afresh, after the confirmation. */
	function opened(user: User) {
		fresh = !!sender?.ready(user.id);
	}

	async function send(user: User) {
		const inst = instance.info;
		if (!sender || !inst) return;
		error = '';
		busy = true;
		try {
			await sender.send(user.id, inst.instance_id);
		} catch (e) {
			if (e instanceof SendError) {
				error = e.message;
				fresh = false;
			} else {
				error = describeError(e);
			}
		} finally {
			busy = false;
		}
	}
</script>

<svelte:window onhashchange={read} />

<svelte:head>
	<title>Send my keys · Faro</title>
</svelte:head>

<Gate>
	{#snippet children(user)}
		<div class="page-head">
			<h1>Send my keys to another device</h1>
		</div>

		{#if linkError}
			<div class="notice error" role="alert"><p>{linkError}</p></div>
			<div class="actions">
				<a class="button secondary" href={resolve('/settings')}>Go to Settings</a>
			</div>
		{:else if !hashSeen || !sender}
			<p class="muted loading" role="status">Loading…</p>
		{:else if sender.step === 'confirm'}
			<section class="card">
				<h2>Is that device yours?</h2>
				<p>
					Another device asked for the keys of <strong>{user.email}</strong>. Anyone who gets your
					keys can read what is shared with you and act as you.
				</p>
				<p>Only go on if that device is your own, and it is in front of you now.</p>
				<label class="check">
					<input type="checkbox" bind:checked />
					That device is mine, and I am looking at it
				</label>
				<div class="actions">
					<button class="primary" type="button" disabled={!checked} onclick={confirm}>
						Go on
					</button>
					<a class="button secondary" href={resolve('/')}>Cancel</a>
				</div>
			</section>
		{:else if sender.step === 'unlock'}
			<p class="muted">First, open your keys again, so we know it is you.</p>
			<UnlockKeys {user} onunlocked={() => opened(user)}>
				<section class="card">
					<h2>Send your keys</h2>
					{#if fresh}
						<p>
							Your keys will be sent to the other device. It then asks for six digits, which this
							page shows once they are sent.
						</p>
						{#if error}<div class="notice error" role="alert"><p>{error}</p></div>{/if}
						<div class="actions">
							<button class="primary" type="button" disabled={busy} onclick={() => send(user)}>
								<Icon name="unlock" />
								{busy ? 'Sending…' : 'Send my keys'}
							</button>
						</div>
					{:else}
						<div class="notice warn" role="alert">
							<p>
								Your keys have to be opened again for this: with your passphrase, a passkey, your
								recovery code, or your fingerprint or face. Lock them and unlock them again.
							</p>
						</div>
						{#if error}<div class="notice error" role="alert"><p>{error}</p></div>{/if}
						<div class="actions">
							<button class="secondary" type="button" onclick={() => keyring.lock()}>
								<Icon name="lock" /> Lock my keys
							</button>
						</div>
					{/if}
				</section>
			</UnlockKeys>
		{:else if sender.step === 'sent'}
			<section class="card" aria-labelledby="digits-title">
				<h2 id="digits-title">Type these digits on your other device</h2>
				<p class="digits" role="status" aria-label="The six digits: {sender.digits ?? ''}">
					{sender.digits}
				</p>
				<p>
					Your keys are on their way. Your other device asks for these six digits before it unlocks
					them. Keep this page open until it has.
				</p>
				<div class="actions">
					<button class="primary" type="button" onclick={() => sender?.dismiss()}>Done</button>
				</div>
			</section>
		{:else}
			<div class="notice ok" role="status">
				<p>Done. If your other device didn't unlock, start again from there.</p>
			</div>
			<div class="actions">
				<a class="button secondary" href={resolve('/settings')}>Back to Settings</a>
			</div>
		{/if}
	{/snippet}
</Gate>

<style>
	.digits {
		font-family: var(--mono);
		font-size: 2.4rem;
		letter-spacing: 0.3em;
		margin: 0.5rem 0 1rem;
	}
</style>
