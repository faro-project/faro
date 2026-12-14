<script lang="ts">
	// Reach outs to you and from you (GROUPS.md §8.3), on the home page.
	// To you: who is reaching out, their message (opened and checked here),
	// and "I'll call" / "I'm here". You see that others answered (so five
	// people don't all call at once), not who. From you: who answered.
	//
	// A reach out asks to talk soon, so it doesn't stay here for good: it
	// leaves the list when it is a week old, or when you dismiss it. The
	// instance keeps the dismissal for your account, so it is gone wherever
	// you are signed in; nobody else is told. "Earlier reach outs" shows
	// the rest of what the instance still keeps.
	import { onDestroy } from 'svelte';
	import { ago } from '../format.ts';
	import { onLive } from '../live.ts';
	import { touchesInbox } from '../live-hint.ts';
	import {
		answerReachOut,
		dismissReachOut,
		listReachOuts,
		reachOutError,
		setQuietBypass
	} from '../reach-out-api.ts';
	import {
		answerLabel,
		othersLine,
		shownOnHome,
		NO_MESSAGE_LINE,
		UNVERIFIED_LINE,
		type Answer,
		type IncomingReachOut,
		type MyReachOuts,
		type SignatureMark
	} from '../reach-out.ts';
	import type { User } from '../types.ts';
	import Icon from './Icon.svelte';
	import SignedMark from './SignedMark.svelte';
	import SignedNote from './SignedNote.svelte';

	let { user, version = 0 }: { user: User; version?: number } = $props();

	let data = $state<MyReachOuts | null>(null);
	let error = $state('');
	let busyId = $state('');
	/** When the list was last loaded: what "a week old" is measured from. */
	let now = $state(Date.now());
	/** Also list the reach outs that are old or were dismissed. */
	let showEarlier = $state(false);
	/** What each message's signature says, for the mark beside its title. */
	let marks = $state<Record<string, SignatureMark | null | undefined>>({});

	async function load() {
		try {
			data = await listReachOuts();
			now = Date.now();
			error = '';
		} catch (e) {
			error = reachOutError(e);
		}
	}

	let current = $derived({
		incoming: data?.incoming.filter((r) => shownOnHome(r, now)) ?? [],
		outgoing: data?.outgoing.filter((r) => shownOnHome(r, now)) ?? []
	});
	let earlier = $derived(
		data
			? data.incoming.length +
					data.outgoing.length -
					current.incoming.length -
					current.outgoing.length
			: 0
	);
	let incoming = $derived(showEarlier ? (data?.incoming ?? []) : current.incoming);
	let outgoing = $derived(showEarlier ? (data?.outgoing ?? []) : current.outgoing);

	async function dismiss(id: string) {
		busyId = id;
		error = '';
		try {
			await dismissReachOut(id);
			const at = Date.now();
			const mark = <T extends { id: string; dismissed_at_ms: number | null }>(r: T): T =>
				r.id === id ? { ...r, dismissed_at_ms: r.dismissed_at_ms ?? at } : r;
			if (data) data = { incoming: data.incoming.map(mark), outgoing: data.outgoing.map(mark) };
		} catch (e) {
			error = reachOutError(e);
		} finally {
			busyId = '';
		}
	}

	$effect(() => {
		void version;
		void user.id;
		void load();
	});

	// Someone reached out to you, or answered: show it now.
	onDestroy(
		onLive((h) => {
			if (touchesInbox(h)) void load();
		})
	);

	function replace(next: IncomingReachOut) {
		if (!data) return;
		data = { ...data, incoming: data.incoming.map((r) => (r.id === next.id ? next : r)) };
	}

	async function answer(r: IncomingReachOut, a: Answer) {
		busyId = r.id;
		error = '';
		try {
			replace(await answerReachOut(r.id, a));
		} catch (e) {
			error = reachOutError(e);
		} finally {
			busyId = '';
		}
	}

	async function letThrough(r: IncomingReachOut) {
		busyId = r.id;
		error = '';
		try {
			await setQuietBypass(r.from.user_id, true);
			if (data) {
				data = {
					...data,
					incoming: data.incoming.map((x) =>
						x.from.user_id === r.from.user_id ? { ...x, quiet_hours_bypass: true } : x
					)
				};
			}
		} catch (e) {
			error = reachOutError(e);
		} finally {
			busyId = '';
		}
	}

	const WHO: Record<string, string> = {
		allies: 'your allies',
		facilitators: 'the facilitators',
		people: 'people you chose'
	};
</script>

{#if error}<div class="notice error" role="alert"><p>{error}</p></div>{/if}

{#if incoming.length}
	<h3>Reaching out to you</h3>
	<ul class="rows">
		{#each incoming as r (r.id)}
			{@const others = othersLine(r.others_answered)}
			{@const mark = marks[r.id]}
			<li>
				<div class="row-head">
					<div class="row-title">
						<strong>{r.from.display_name} is reaching out</strong>
						{#if mark}<SignedMark signature={mark} name={r.from.display_name} />{/if}
					</div>
					{#if shownOnHome(r, now)}
						<button
							class="link small"
							type="button"
							disabled={busyId === r.id}
							onclick={() => dismiss(r.id)}
						>
							Dismiss
						</button>
					{/if}
				</div>
				<div class="row-meta">
					{ago(r.created_at_ms, now)}{#if r.group_name}
						· {r.group_name}{/if}
				</div>
				{#if r.signed && r.message_id}
					<SignedNote
						messageId={r.message_id}
						{user}
						author={r.from.user_id}
						showMark={false}
						emptyLine={NO_MESSAGE_LINE}
						bind:signature={marks[r.id]}
					/>
				{:else}
					<p class="muted small">{UNVERIFIED_LINE}</p>
				{/if}
				{#if others}<p class="small">{others}</p>{/if}
				<div class="actions">
					{#each ['call', 'here'] as const as a (a)}
						<button
							class={r.my_answer === a ? 'primary small' : 'secondary small'}
							type="button"
							aria-pressed={r.my_answer === a}
							disabled={busyId === r.id}
							onclick={() => answer(r, a)}
						>
							{answerLabel(a)}
						</button>
					{/each}
				</div>
				{#if r.my_answer}
					<p class="muted small">
						You answered "{answerLabel(r.my_answer)}". {r.from.display_name} can see that.
					</p>
				{/if}
				{#if !r.quiet_hours_bypass}
					<button
						class="link small"
						type="button"
						disabled={busyId === r.id}
						onclick={() => letThrough(r)}
					>
						Let {r.from.display_name}'s reach outs through quiet hours
					</button>
				{/if}
			</li>
		{/each}
	</ul>
{/if}

{#if outgoing.length}
	<h3>You reached out</h3>
	<ul class="rows">
		{#each outgoing as r (r.id)}
			{@const answered = r.recipients.filter((p) => p.answer)}
			{@const mark = marks[r.id]}
			<li>
				<div class="row-head">
					<div class="row-title to">
						<span>
							To {WHO[r.audience] ?? 'people'}{#if r.group_name}
								in {r.group_name}{/if}
						</span>
						{#if mark}<SignedMark signature={mark} name={user.display_name} />{/if}
					</div>
					{#if shownOnHome(r, now)}
						<button
							class="link small"
							type="button"
							disabled={busyId === r.id}
							onclick={() => dismiss(r.id)}
						>
							Dismiss
						</button>
					{/if}
				</div>
				<div class="row-meta">
					{ago(r.created_at_ms, now)} · {r.recipients.map((p) => p.display_name).join(', ')}
				</div>
				{#if r.signed && r.message_id}
					<SignedNote
						messageId={r.message_id}
						{user}
						author={user.id}
						showMark={false}
						emptyLine={NO_MESSAGE_LINE}
						bind:signature={marks[r.id]}
					/>
				{:else}
					<p class="muted small">{NO_MESSAGE_LINE}</p>
				{/if}
				{#if answered.length}
					<ul class="answers">
						{#each answered as p (p.user_id)}
							<li><Icon name="check" /> {p.display_name}: "{answerLabel(p.answer!)}"</li>
						{/each}
					</ul>
				{:else}
					<p class="muted small">Nobody has answered yet.</p>
				{/if}
			</li>
		{/each}
	</ul>
{/if}

{#if earlier > 0}
	<p class="earlier">
		<button
			class="link small"
			type="button"
			aria-expanded={showEarlier}
			onclick={() => (showEarlier = !showEarlier)}
		>
			{#if showEarlier}
				Hide earlier reach outs
			{:else}
				Show {earlier} earlier reach out{earlier === 1 ? '' : 's'}
			{/if}
		</button>
	</p>
{/if}

<style>
	h3 {
		margin: 1.1rem 0 0.5rem;
	}

	.rows li {
		display: block;
	}

	/* The title, with the signature's mark beside it, and Dismiss at the end
	   of the same line. */
	.row-head {
		display: flex;
		align-items: baseline;
		justify-content: space-between;
		gap: 0.75rem;
	}

	/* An action on the row, in the face the row's other buttons use. */
	.row-head button {
		flex: none;
		font-family: var(--mono);
		font-size: 0.8rem;
	}

	/* Beside a title the mark is centred by the row, not nudged up to sit
	   among lowercase letters. */
	.row-title :global(.info) {
		margin-top: 0;
	}

	.earlier {
		margin: 0.75rem 0 0;
	}

	.to {
		font-family: var(--mono);
		font-size: 0.92rem;
		font-weight: 600;
		letter-spacing: -0.01em;
	}

	/* When and where: metadata, in the code face. */
	.row-meta {
		font-family: var(--mono);
		font-size: 0.78rem;
		margin-bottom: 0.4rem;
	}

	.answers {
		list-style: none;
		padding: 0;
		margin: 0.3rem 0 0;
		font-size: 0.92rem;
	}

	.answers li {
		display: flex;
		align-items: baseline;
		gap: 0.4rem;
	}

	.answers :global(.icon) {
		color: var(--ok);
		align-self: center;
	}

	.rows .actions {
		margin-top: 0.6rem;
	}
</style>
