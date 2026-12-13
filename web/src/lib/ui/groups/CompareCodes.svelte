<script lang="ts">
	// Comparing safety codes with one person (GROUPS.md §7.4, §7.5), on one
	// screen. There is one code for a pair of people (PROTOCOL.md §5.2), so
	// it is shown once: if they are your ally and waiting for you, you
	// compare it and approve them; if you are only their ally and waiting for
	// them, you confirm it so you know it is them, and they approve you on
	// their side. A partnership is the first case, and approving them
	// settles your side of the second too. Each person approves only their
	// own side, and approving is the same signing the Allies page does
	// (keys/approve.ts), so nothing here can make a link active some other
	// way. A person you already compared (here or elsewhere) is approved
	// with no second comparison. The list it signs is built on the checked
	// latest one and shown first; other allies keep the names it signed (a
	// new name is confirmed on the Allies page).
	import { api } from '#lib/api.ts';
	import type { RecipientManifest, Signed } from '#lib/crypto/proto.ts';
	import { instance } from '#lib/instance.svelte.ts';
	import {
		approvalManifest,
		approveAlly,
		approveErrorMessage,
		codeForAlly
	} from '#lib/keys/approve.ts';
	import { beginReview, isTicked, keyToApprove, type KeyReview } from '#lib/keys/compared.ts';
	import { endorsements } from '#lib/keys/endorsements.svelte.ts';
	import { keyring } from '#lib/keys/keyring.svelte.ts';
	import { ensureManifest } from '#lib/keys/manifests.ts';
	import type { AllyLink, MyAllies, SupportedMember, User } from '#lib/types.ts';
	import ComparePerson from '../ComparePerson.svelte';
	import RecipientList from '../RecipientList.svelte';
	import UnlockKeys from '../UnlockKeys.svelte';

	let {
		person,
		user,
		ondone
	}: {
		person: { id: string; name: string };
		user: User;
		/** Something changed (an approval): reload what depends on it. */
		ondone?: () => void;
	} = $props();

	let mine = $state<AllyLink | null>(null);
	let theirs = $state<SupportedMember | null>(null);
	let loaded = $state(false);
	/** The checked latest list, which approving builds on. */
	let base = $state<Signed<RecipientManifest> | null>(null);
	let baseFor = '';
	let error = $state('');
	/** The tick, tied to the key whose code was on screen (#226). */
	let review = $state<KeyReview | null>(null);
	let busy = $state(false);
	let approved = $state(false);

	let keys = $derived(keyring.for(user.id));
	let inst = $derived(instance.info?.instance_id ?? null);
	/** Their keys as the instance serves them now, from whichever side lists them. */
	let served = $derived(mine?.ally_keys ?? theirs?.member_keys ?? null);

	async function load() {
		error = '';
		try {
			const [allies, members] = await Promise.all([
				api.get<MyAllies>('/v1/me/allies').catch(() => null),
				api.get<SupportedMember[]>('/v1/ally/members').catch(() => null)
			]);
			mine = allies?.allies.find((a) => a.ally_id === person.id && a.state === 'pending') ?? null;
			theirs = members?.find((m) => m.member_id === person.id && m.state === 'pending') ?? null;
			// A reload that finds other keys keeps the first as the ones the
			// review started with, so the page can say they changed.
			if (!mine && !theirs) review = null;
			else if (review?.id !== person.id)
				review = beginReview(person.id, (mine?.ally_keys ?? theirs?.member_keys)?.sign_pubkey);
		} catch (e) {
			error = approveErrorMessage(e);
		}
		loaded = true;
	}

	$effect(() => {
		void person.id;
		void load();
	});

	$effect(() => {
		endorsements.load(user.id).catch(() => {});
	});

	let verified = $derived(
		!!keys && !!inst && endorsements.status(inst, keys, person.id, served) === 'verified'
	);
	let code = $derived(mine && inst ? codeForAlly(keys, inst, mine) : null);
	let next = $derived(base && code && mine && inst ? approvalManifest(base, inst, mine) : null);

	async function loadBase() {
		if (!keys || !inst) return;
		baseFor = person.id;
		try {
			base = await ensureManifest(keys, inst);
		} catch (e) {
			base = null;
			error = approveErrorMessage(e);
		}
	}

	$effect(() => {
		if (keys && code && !base && baseFor !== person.id) void loadBase();
	});

	async function approve() {
		const link = mine;
		// The key whose code is on screen, and only if the box was ticked for
		// it; none needed for someone already compared.
		const shown = keyToApprove(review, link?.ally_keys?.sign_pubkey);
		if (!link || !keys || !inst || !base || (!shown && !verified)) return;
		busy = true;
		error = '';
		try {
			await approveAlly(keys, inst, link, base, shown);
			base = null;
			baseFor = '';
			approved = true;
			review = null;
			ondone?.();
			await load();
		} catch (e) {
			error = approveErrorMessage(e);
			// The list may have changed meanwhile: check it again.
			base = null;
			baseFor = '';
		} finally {
			busy = false;
		}
	}
</script>

{#if !loaded}
	<p class="muted loading" role="status">Loading…</p>
{:else}
	{#if approved}
		<div class="notice ok" role="status">
			<p>
				{person.name} is now your ally. Your computers start encrypting to them within a few minutes.
			</p>
		</div>
	{/if}

	{#if mine && theirs}
		<p>
			You're partnering up with <strong>{person.name}</strong>. You compare one code, then each of
			you approves the other. <strong>Each of you approves only your own side:</strong> you approve
			{person.name}, and {person.name} approves you.
		</p>
	{/if}

	{#if mine}
		<section class="side" aria-labelledby="approve-h">
			<h3 id="approve-h">Approve {person.name} as your ally</h3>
			<UnlockKeys {user}>
				<ComparePerson
					{person}
					{served}
					viewer={user}
					confirm="tick"
					bind:review
					lead="Ask {person.name} to open Faro and read you their safety code, in person or on a call (not by email or text). It must be exactly this one, the same on both screens:"
				/>
				{#if code}
					{#if next && base}
						<RecipientList title="Your recipient list with {person.name}" list={next} {base} />
					{:else}
						<p class="muted" role="status">Checking your recipient list…</p>
					{/if}
					<div class="actions">
						<button
							class="primary"
							type="button"
							disabled={!(verified || isTicked(review, mine.ally_keys?.sign_pubkey)) ||
								busy ||
								!next}
							onclick={approve}
						>
							{busy ? 'Approving…' : `Approve ${person.name}`}
						</button>
					</div>
				{/if}
			</UnlockKeys>
		</section>
	{:else if theirs}
		<section class="side" aria-labelledby="show-h">
			<h3 id="show-h">{person.name} approves you</h3>
			<ComparePerson
				person={{ id: theirs.member_id, name: theirs.display_name }}
				served={theirs.member_keys}
				viewer={user}
			/>
		</section>
	{/if}

	{#if !mine && !theirs && !approved}
		<p class="muted">There is nothing waiting to compare with {person.name} right now.</p>
	{/if}
	{#if error}<div class="notice error" role="alert"><p>{error}</p></div>{/if}
{/if}

<style>
	.side {
		margin: 1.25rem 0;
		padding-top: 1.1rem;
		border-top: 1px solid var(--border);
	}

	.side :global(.code-display) {
		margin: 0.5rem 0 1rem;
	}

	.side h3 {
		margin-top: 0;
	}
</style>
