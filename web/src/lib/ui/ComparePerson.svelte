<script lang="ts">
	// Comparing safety codes with one person, for every place that does it
	// (docs/PROTOCOL.md §5.2). There is one code for a pair of people, over
	// both signing keys: the same on both screens, whoever is the member.
	//
	// When the codes match the person says so and this browser signs a
	// record of it, kept by the instance, so every device they use sees the
	// person as verified (and so does every list that names them). If that
	// person later replaces their keys the record no longer fits: this says
	// so and shows the new code.
	//
	// Two ways to confirm:
	// * `endorse` (the default): a button signs the record right away.
	// * `tick`: a box tied to the key whose code is on screen (keys/compared.ts,
	//   #226), for a page that signs something else with it (approving an
	//   ally). The page reads `review` and signs; this only shows the code
	//   and records the tick.
	import { place } from '#place';
	import { describeError } from '../api.ts';
	import type { AccountPublicKeys } from '../crypto/account.ts';
	import { instance } from '../instance.svelte.ts';
	import { beginReview, isTicked, keyChanged, setTick, type KeyReview } from '../keys/compared.ts';
	import { endorsements } from '../keys/endorsements.svelte.ts';
	import { keyring } from '../keys/keyring.svelte.ts';
	import { CompareError, safetyCodeWith } from '../keys/person.ts';
	import type { User } from '../types.ts';
	import Icon from './Icon.svelte';
	import UnlockKeys from './UnlockKeys.svelte';

	let {
		person,
		served,
		viewer,
		confirm = 'endorse',
		review = $bindable(null),
		ondone,
		lead
	}: {
		person: { id: string; name: string };
		/** The person's keys as the instance serves them now. */
		served: AccountPublicKeys | null | undefined;
		viewer: User;
		confirm?: 'endorse' | 'tick';
		/** With `confirm="tick"`: the tick, which the page reads to sign. */
		review?: KeyReview | null;
		/** The record was signed. */
		ondone?: () => void;
		/** What to say about reading the code, when the default doesn't fit. */
		lead?: string;
	} = $props();

	let keys = $derived(keyring.for(viewer.id));
	let inst = $derived(instance.info?.instance_id ?? null);
	let busy = $state(false);
	let error = $state('');

	$effect(() => {
		endorsements.load(viewer.id).catch((e) => (error = describeError(e)));
	});

	// The key on screen, and the one the review started with.
	let shown = $derived(served?.sign_pubkey ?? null);
	$effect(() => {
		if (review?.id !== person.id) review = beginReview(person.id, shown);
	});

	let code = $derived(keys && inst ? safetyCodeWith(keys, inst, person.id, served) : null);
	let status = $derived(keys && inst ? endorsements.status(inst, keys, person.id, served) : null);

	async function saveCompared() {
		if (!keys || !inst || !shown) return;
		busy = true;
		error = '';
		try {
			await endorsements.endorse(keys, inst, person.id, served, shown);
			ondone?.();
		} catch (e) {
			error = e instanceof CompareError ? e.message : describeError(e);
		} finally {
			busy = false;
		}
	}
</script>

<UnlockKeys user={viewer}>
	{#if !served}
		<p class="muted">
			{person.name} hasn't set up their keys yet, so there is no safety code.
		</p>
	{:else if !code}
		<div class="notice error" role="alert">
			<p>
				{person.name}'s keys don't check out, so there is no safety code to compare. Tell the person
				who runs this instance.
			</p>
		</div>
	{:else if status === null}
		<p class="muted loading" role="status">Loading…</p>
	{:else}
		{#if status === 'keys_replaced'}
			<div class="notice error" role="alert">
				<p>
					<strong>{person.name} replaced their keys</strong> since you checked them. Unless they told
					you they did, ask them before trusting anything from them, and compare the new code below.
				</p>
			</div>
		{/if}
		<p>
			{lead ??
				`Read this to ${person.name} in person or on a call (not by email or text), and have them read theirs to you. You both see the same code.`}
		</p>
		<p class="code-display digits" aria-label="Safety code">
			{#each code.split(' ') as g, i (i)}<span>{g}</span>{/each}
		</p>
		{#if status === 'verified'}
			<p class="small">
				<span class="chip good"><Icon name="check" /> Checked</span> You have checked {person.name}'s
				keys, with this code or with a link they sent you or you sent them. It counts on every
				device you use. You can still compare the code with them at any time.
			</p>
		{:else}
			{#if keyChanged(review, shown)}
				<div class="notice warn" role="alert">
					<p>
						The keys this server lists for {person.name} changed while you were looking at it, so the
						code above is new. Compare it with them again before you go on.
					</p>
				</div>
			{/if}
			{#if confirm === 'tick'}
				<label class="check">
					<input
						type="checkbox"
						checked={isTicked(review, shown)}
						onchange={(e) => {
							review = setTick(
								review ?? beginReview(person.id, shown),
								e.currentTarget.checked,
								shown
							);
						}}
					/>
					{person.name}'s code is the same
				</label>
			{:else}
				<button class="secondary small" type="button" disabled={busy} onclick={saveCompared}>
					{busy ? 'Saving…' : 'We compared it and it matches'}
				</button>
				<p class="muted small">
					{place.Here} then shows {person.name} as checked, and warns you if their keys ever change.
				</p>
			{/if}
		{/if}
	{/if}
	{#if error}<div class="notice error" role="alert"><p>{error}</p></div>{/if}
</UnlockKeys>
