<script lang="ts">
	// The settings card for someone who can no longer unlock their keys: they
	// lost the passphrase (if any), the recovery code and every other way in.
	// Nobody can open the keys for them, so they make new ones (docs/PROTOCOL.md
	// §15.7). Nothing carries over: every ally link, in both directions, is
	// approved again after comparing new codes, and the person's computers and
	// phones are enrolled again. Like deleting the account, the server wants a
	// sign-in within the last 10 minutes.
	import { resolve } from '$app/paths';
	import { onMount } from 'svelte';
	import { ApiError, describeError } from '../api.ts';
	import { instance } from '../instance.svelte.ts';
	import { biometricUnlock } from '../keys/biometric.svelte.ts';
	import { replaceKeys } from '../keys/my-keys.ts';
	import type { MadeKeys } from '../keys/wrapping.ts';
	import { Reauth } from '../reauth.svelte.ts';
	import { session } from '../session.svelte.ts';
	import type { User } from '../types.ts';
	import MakeKeys from './MakeKeys.svelte';

	let { user, onreplaced }: { user: User; onreplaced?: () => void } = $props();

	const reauth = new Reauth();

	let open = $state(false);
	let sure = $state(false);
	let busy = $state(false);
	let error = $state('');
	/** How many people were asked to approve the new keys; null until replaced. */
	let asked = $state<number | null>(null);
	let reapprove = 0;

	$effect(() => reauth.watch());

	// Coming back from confirming it's you, or from the unlock form's link
	// (`…/settings#replace-keys`): the card isn't on the page yet when the
	// browser looks for the fragment.
	let card = $state<HTMLElement | null>(null);
	onMount(() => {
		if (location.hash === '#replace-keys') {
			open = true;
			card?.scrollIntoView();
		}
	});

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

	async function makeNew(
		passphrase: string | null,
		onProgress: (fraction: number) => void
	): Promise<MadeKeys> {
		const inst = instance.info;
		if (!inst) throw new Error('Faro has not finished loading. Try again in a moment.');
		try {
			const r = await replaceKeys(user.id, inst.instance_id, passphrase, onProgress);
			reapprove = r.replaced.to_reapprove.length;
			// A copy of the old keys on this device opens nothing now.
			if (biometricUnlock.on) await biometricUnlock.disable().catch(() => {});
			return r.made;
		} catch (e) {
			// The clocks may disagree about how old the sign-in is: ask the server again.
			if (e instanceof ApiError && e.code === 'reauth_required') {
				await session.refresh().catch(() => {});
				reauth.tick();
			}
			throw e;
		}
	}

	function replaced() {
		asked = reapprove;
		sure = false;
		onreplaced?.();
	}
</script>

<svelte:window onfocus={() => reauth.recheck()} />

{#if !session.deletion}
	<section class="card" id="replace-keys" aria-labelledby="replace-keys-title" bind:this={card}>
		<h2 id="replace-keys-title">Replace lost keys</h2>
		{#if asked !== null}
			<div class="notice ok" role="status">
				<p>
					You have new keys.
					{#if asked > 0}
						{asked === 1 ? 'One person has' : `${asked} people have`} been told, and
						{asked === 1 ? 'must' : 'must each'} approve you again. Compare the new codes with
						{asked === 1 ? 'them' : 'each of them'}, in person or on a call.
					{:else}
						Nobody was linked with you, so nobody has to approve you again.
					{/if}
					Enrol each of your computers and phones again so they start reporting.
				</p>
			</div>
			<div class="actions">
				<a class="button secondary" href={resolve('/allies')}>Allies</a>
				<a class="button secondary" href={resolve('/supporting')}>Supporting</a>
				<a class="button secondary" href={resolve('/computers')}>Computers</a>
			</div>
		{:else if !open}
			<p class="muted">
				If you've lost your passphrase, your recovery code and every other way to unlock your keys,
				nobody can open them for you, not even whoever runs this server. You can make new keys
				instead. Everyone you are linked with then approves you again.
			</p>
			<div class="actions">
				<button class="secondary" type="button" onclick={() => (open = true)}>
					Replace my keys…
				</button>
			</div>
		{:else}
			<p>
				Only do this if you can't unlock your keys any more. If you still have your passphrase, your
				recovery code, a passkey, or another device where they are unlocked, use that and nothing
				has to change.
			</p>
			<p>Replacing your keys:</p>
			<ul class="effects">
				<li>
					<strong>Makes new keys, in place of the lost ones.</strong> What was shared with you until now
					was locked to the old keys, and stays closed for good.
				</li>
				<li>
					<strong>Ends every ally link, in both directions, until it is approved again.</strong>
					Each person you support, and each of your allies, compares a new code with you first, as they
					did the first time. Until then you see nothing of theirs and they see nothing of yours.
				</li>
				<li>
					<strong>Stops your computers and phones reporting</strong> until you enrol each of them again.
				</li>
				<li>
					<strong>Tells your allies, and the people you support, right away</strong>, with an alert
					they can't switch off.
				</li>
				<li>
					<strong>In groups</strong>, you receive what people share with the whole group again once
					a facilitator confirms your new keys.
				</li>
			</ul>
			<p class="muted small">You can do this once a day.</p>

			{#if error}<div class="notice error" role="alert"><p>{error}</p></div>{/if}
			{#if !reauth.fresh}
				<p>First confirm it's you: Faro emails a sign-in link to <strong>{user.email}</strong>.</p>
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
				<MakeKeys
					{user}
					make={makeNew}
					heading="Your new keys"
					submitLabel="Replace my keys"
					busyLabel="Replacing your keys…"
					blocked={!sure}
					plain
					ondone={replaced}
				>
					{#snippet intro()}
						<p>Choose how the new keys are locked. You get a new recovery code to save.</p>
					{/snippet}
					{#snippet extra()}
						<label class="check">
							<input type="checkbox" bind:checked={sure} />
							I can't unlock my keys. I understand that what was shared with me until now stays closed,
							and that everyone I am linked with must approve me again.
						</label>
					{/snippet}
				</MakeKeys>
				<div class="actions">
					<button class="link" type="button" onclick={() => (open = false)}>Cancel</button>
				</div>
			{/if}
		{/if}
	</section>
{/if}

<style>
	.effects li + li {
		margin-top: 0.4rem;
	}
</style>
