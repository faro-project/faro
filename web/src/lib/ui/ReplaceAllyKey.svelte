<script lang="ts">
	// The settings card for an ally who can no longer unlock their key: they
	// lost the passphrase and the recovery code, or the recovery code of a
	// key with no passphrase. Nobody can open the key for them, so they make
	// a new one (PROTOCOL.md §4.3, "Replacing a lost ally key"). Everyone who
	// approved the old key is told and approves the new one, after comparing
	// its safety code, exactly as they approved the first. Like deleting the
	// account, the server wants a sign-in within the last 10 minutes.
	import { onMount } from 'svelte';
	import { resolve } from '$app/paths';
	import { api, ApiError, describeError } from '../api.ts';
	import { joinNames } from '../groups.ts';
	import { replaceAllyKey } from '../keys/ally.ts';
	import { biometricUnlock, keepNewAllyKey, type KeptAllyKey } from '../keys/biometric.svelte.ts';
	import { keyring } from '../keys/keyring.svelte.ts';
	import { Reauth } from '../reauth.svelte.ts';
	import { session } from '../session.svelte.ts';
	import type { SupportedMember, User } from '../types.ts';
	import NewAllyKeyLock from './NewAllyKeyLock.svelte';
	import RecoveryCode from './RecoveryCode.svelte';

	let { user, onreplaced }: { user: User; onreplaced?: () => void } = $props();

	const reauth = new Reauth();

	let open = $state(false);
	let members = $state<string[] | null>(null);
	let lock = $state<ReturnType<typeof NewAllyKeyLock> | null>(null);
	let sure = $state(false);
	let busy = $state(false);
	let progress = $state(0);
	let error = $state('');
	let recoveryCode = $state('');
	let kept = $state<KeptAllyKey | null>(null);
	/** How many people were asked to approve the new key, once it is replaced. */
	let asked = $state<number | null>(null);
	let loadedFor = '';

	$effect(() => reauth.watch());

	// Coming back from confirming it's you, or from the unlock form's link
	// (`…/settings#replace-ally-key`): the card isn't on the page yet when
	// the browser looks for the fragment.
	let card = $state<HTMLElement | null>(null);
	onMount(() => {
		if (location.hash === '#replace-ally-key') {
			open = true;
			card?.scrollIntoView();
		}
	});

	$effect(() => {
		if (!open || user.id === loadedFor) return;
		loadedFor = user.id;
		api
			.get<SupportedMember[]>('/v1/ally/members')
			.then((ms) => (members = ms.filter((m) => m.state === 'active').map((m) => m.display_name)))
			.catch(() => (members = []));
	});

	let supported = $derived(members?.length ? joinNames(members) : 'Everyone you support');

	async function confirmItsYou() {
		error = '';
		busy = true;
		try {
			await reauth.sendLink(user.email, 'replace-key');
		} catch (e) {
			error = describeError(e);
		} finally {
			busy = false;
		}
	}

	async function replace(e: SubmitEvent) {
		e.preventDefault();
		error = '';
		if (!sure || !lock?.check()) return;
		busy = true;
		progress = 0;
		try {
			const k = await lock.make(user.id, (f) => (progress = f));
			const r = await replaceAllyKey(k);
			lock.clear();
			keyring.setAlly(k.key);
			kept = await keepNewAllyKey(k);
			// A copy of the old key on this device opens nothing now.
			if (!kept.noPassphrase && biometricUnlock.on('ally')) {
				await biometricUnlock.disable('ally').catch(() => {});
			}
			asked = r.to_reapprove.length;
			sure = false;
			recoveryCode = k.recoveryCode;
			onreplaced?.();
		} catch (err) {
			if (err instanceof ApiError && err.code === 'reauth_required') {
				// The clocks disagree; ask the server again.
				await session.refresh().catch(() => {});
				error = "Your sign-in is more than 10 minutes old. Confirm it's you first.";
			} else if (err instanceof ApiError && err.code === 'ally_key_replaced_recently') {
				error =
					'You replaced your ally key less than a day ago. It can be replaced once a day; try again tomorrow.';
			} else if (err instanceof ApiError && err.code === 'ally_key_required') {
				error = 'You have no ally key to replace.';
			} else {
				error = describeError(err);
			}
		} finally {
			busy = false;
		}
	}
</script>

<svelte:window onfocus={() => reauth.recheck()} />

{#if !session.deletion}
	<section
		class="card"
		id="replace-ally-key"
		aria-labelledby="replace-ally-key-title"
		bind:this={card}
	>
		<h2 id="replace-ally-key-title">Replace a lost ally key</h2>
		{#if recoveryCode}
			<RecoveryCode
				code={recoveryCode}
				{kept}
				ondone={() => (recoveryCode = '')}
				doneLabel="Done"
			/>
		{:else if asked !== null}
			<div class="notice ok" role="status">
				<p>
					You have a new ally key.
					{#if asked > 0}
						{asked === 1 ? 'The person you support has' : `The ${asked} people you support have`} been
						told. You'll see what they share again once they approve you: compare the new safety code
						with each of them, in person or on a call.
					{:else}
						Nobody had approved the old one, so there is nobody to ask again.
					{/if}
				</p>
			</div>
			{#if asked > 0}
				<div class="actions">
					<a class="button secondary" href={resolve('/supporting')}>Show my safety codes</a>
				</div>
			{/if}
		{:else if !open}
			<p class="muted">
				If you've lost your passphrase and your recovery code, nobody can unlock your ally key, not
				even whoever runs this server. You can make a new key instead, and the people you support
				approve you again.
			</p>
			<div class="actions">
				<button class="secondary" type="button" onclick={() => (open = true)}>
					Replace my ally key…
				</button>
			</div>
		{:else}
			<p>
				Only do this if you can't unlock your key any more. If you still have your passphrase or
				your recovery code, unlock with that instead and nothing has to change.
			</p>
			<p>Replacing your ally key:</p>
			<ul class="effects">
				<li>
					<strong>Makes a new key, in place of the lost one.</strong> What was shared with you until now
					was encrypted to the old key, and stays closed for good. You'll read what is shared from here
					on.
				</li>
				<li>
					<strong>Tells {members?.length ? supported : 'everyone you support'} now</strong>, and
					their other allies, with an alert they can't switch off.
				</li>
				<li>
					<strong>Stops you being their ally until each approves you again.</strong> They compare a new
					safety code with you first, as they did the first time. Until then you see nothing of theirs
					and get no alerts about them.
				</li>
				<li>
					<strong>In groups</strong>, you receive what people share with the whole group again once
					a facilitator confirms your new key.
				</li>
			</ul>
			<p class="muted small">You can do this once a day.</p>

			{#if error}<div class="notice error" role="alert"><p>{error}</p></div>{/if}
			{#if !reauth.fresh}
				<p>
					First confirm it's you: Faro emails a sign-in link to <strong>{user.email}</strong>.
				</p>
				{#if reauth.linkSentAt}
					<div class="notice info" role="status">
						<p>Check your email and open the link. It brings you back here.</p>
					</div>
				{/if}
				<div class="actions">
					<button class="secondary" type="button" onclick={confirmItsYou} disabled={busy}>
						{busy ? 'Sending…' : reauth.linkSentAt ? 'Send another link' : "Confirm it's you"}
					</button>
					<button class="link" type="button" onclick={() => (open = false)}>Cancel</button>
				</div>
			{:else}
				<form onsubmit={replace} novalidate>
					<h3>Your new key</h3>
					<NewAllyKeyLock bind:this={lock} id="replaced-ally-passphrase" disabled={busy} />
					<label class="check">
						<input type="checkbox" bind:checked={sure} disabled={busy} />
						I can't unlock my ally key, and I understand that what was shared with me until now stays
						closed
					</label>
					{#if busy}<progress max="1" value={progress} aria-label="Making your new key"
						></progress>{/if}
					<div class="actions">
						<button class="primary" type="submit" disabled={busy || !sure}>
							{busy ? 'Replacing…' : 'Replace my ally key'}
						</button>
						<button class="link" type="button" disabled={busy} onclick={() => (open = false)}>
							Cancel
						</button>
					</div>
				</form>
			{/if}
		{/if}
	</section>
{/if}

<style>
	.effects li + li {
		margin-top: 0.4rem;
	}

	progress {
		margin-top: 0.75rem;
	}
</style>
