<script lang="ts">
	// A signed, encrypted message (a reach out's text, or a note on a
	// proposal or join request), opened here in the browser (GROUPS.md
	// §10.2). It is shown only if the author's signature checks out; the
	// server can't read it or write one in someone's name. Whether the keys
	// are really the author's is what comparing safety codes tells you (the
	// signed-in account's comparisons, docs/PROTOCOL.md §5.2); for a
	// message in a group (other than a join request's note, whose author
	// isn't in it yet), the key must also be the author's in the group's
	// member list as this browser verified it.
	import { place } from '#place';
	import type { RosterState } from '../crypto/roster.ts';
	import { epochKeyFor } from '../check-in-api.ts';
	import { describeError } from '../api.ts';
	import { instance } from '../instance.svelte.ts';
	import { endorsements } from '../keys/endorsements.svelte.ts';
	import { keyring } from '../keys/keyring.svelte.ts';
	import { getMessage, reachOutError } from '../reach-out-api.ts';
	import { readMessage, type MessageView, type SignatureMark } from '../reach-out.ts';
	import { loadRoster } from '../roster-api.ts';
	import type { User } from '../types.ts';
	import SignedMark from './SignedMark.svelte';
	import UnlockKeys from './UnlockKeys.svelte';

	let {
		messageId,
		user,
		author = null,
		showMark = true,
		emptyLine = '',
		signature = $bindable()
	}: {
		messageId: string;
		user: User;
		/** Who the page says wrote it: anything signed by someone else is refused. */
		author?: string | null;
		/**
		 * false: the page shows the mark itself, beside its own title
		 * (<SignedMark> with `signature`), so a row isn't spent on one icon.
		 * The warning about replaced keys is a sentence and is always here.
		 */
		showMark?: boolean;
		/**
		 * What to say when the message is signed and carries no text (a reach
		 * out sent with open keys and nothing written). Nothing, when empty.
		 */
		emptyLine?: string;
		/** What the signature says, once the message is open; null until then. */
		signature?: SignatureMark | null;
	} = $props();

	let view = $state<MessageView | null>(null);
	let error = $state('');
	let unlocking = $state(false);
	let loadedFor = '';
	/** The key of a whole-group message's epoch, opened against the verified roster. */
	let epochKey = $state.raw<Uint8Array | null>(null);
	let epochTried = '';
	/** The verified roster of the message's group, and which group it is for. */
	let roster = $state.raw<RosterState | null>(null);
	let rosterFor = $state('');
	let needsRoster = $derived(
		!!view?.message?.group_id && view.message.kind !== 'join_request_note'
	);

	$effect(() => {
		if (messageId === loadedFor) return;
		loadedFor = messageId;
		view = null;
		error = '';
		void instance.load().catch(() => {});
		getMessage(messageId)
			.then((v) => (view = v))
			.catch((e) => (error = reachOutError(e)));
	});

	// Who is verified for this account: loaded for the mark under the note.
	$effect(() => {
		endorsements.load(user.id).catch((e) => console.warn(describeError(e)));
	});

	// A whole-group message opens with its epoch's key: once something is
	// unlocked, check the group's roster and open this browser's copy of it.
	$effect(() => {
		const m = view?.message;
		const unlockedNow = keyring.keys?.userId === user.id;
		if (!m || m.epoch == null || !m.group_id || !unlockedNow) return;
		const key = `${m.item_id}:${m.epoch}`;
		if (epochTried === key) return;
		epochTried = key;
		const { group_id, epoch } = m;
		void loadRoster(group_id, user.id)
			.then((r) => epochKeyFor(group_id, user.id, r.state, epoch))
			.then((k) => (epochKey = k?.key ?? null))
			.catch(() => {
				epochTried = '';
			});
	});

	$effect(() => {
		const gid = view?.message?.group_id;
		if (!needsRoster || !gid || rosterFor === gid) return;
		void loadRoster(gid, user.id)
			.then((r) => (roster = r.state))
			.catch(() => (roster = null))
			.finally(() => (rosterFor = gid));
	});

	let result = $derived(
		view && (!needsRoster || rosterFor === view.message.group_id)
			? readMessage(
					view,
					user.id,
					{ keys: keyring.keys, epochKey, endorsements: endorsements.list },
					instance.info?.instance_id,
					author,
					null,
					needsRoster ? roster : null
				)
			: null
	);

	$effect(() => {
		if (result?.status === 'invalid') console.warn('refused a group message:', result.reason);
	});

	let mark = $derived.by((): SignatureMark | null => {
		if (!view || result?.status !== 'ok') return null;
		if (result.verified === 'changed') return 'changed';
		// Your own message is "signed by you", not by someone you compared codes with.
		return view.author.user_id === user.id ? 'own' : result.verified;
	});
	$effect(() => {
		signature = mark;
	});
</script>

{#if error}
	<p class="muted small">The message couldn't be loaded. {error}</p>
{:else if !view || !result}
	<p class="muted small" role="status">Loading the message…</p>
{:else if result.status === 'invalid'}
	<div class="notice warn small" role="alert">
		<p>This message's signature doesn't check out, so it isn't shown.</p>
	</div>
{:else if result.status === 'locked'}
	{#if unlocking}
		<h3>Unlock to read</h3>
		<p class="muted small">
			The message is encrypted for you. Your passphrase opens it here, in {place.tab}.
		</p>
		<UnlockKeys {user} onunlocked={() => (unlocking = false)} />
	{:else}
		<p class="small">
			{view.author.display_name} wrote a message.
			<button class="link" type="button" onclick={() => (unlocking = true)}>Unlock to read</button>
		</p>
	{/if}
{:else if result.status === 'unreadable'}
	<p class="muted small">Your keys don't open this message.</p>
{:else}
	{#if result.text !== null}
		<blockquote class="note">{result.text}</blockquote>
	{:else if emptyLine}
		<p class="muted small">{emptyLine}</p>
	{/if}
	{#if mark === 'changed'}
		<p class="muted small signed">
			<span class="warn">
				Signed with keys that aren't the ones you checked for {view.author.display_name}. They
				replaced their keys; compare safety codes with them to be sure.
			</span>
		</p>
	{:else if showMark && mark}
		<p class="muted small signed">
			<SignedMark signature={mark} name={view.author.display_name} />
		</p>
	{/if}
{/if}

<style>
	.note {
		margin: 0.4rem 0 0.3rem;
		padding: 0.5rem 0.8rem;
		background: var(--surface-2);
		border-left: 2px solid var(--border-strong);
		border-radius: 0 var(--radius-sm) var(--radius-sm) 0;
		font-size: 0.95rem;
		line-height: 1.55;
		white-space: pre-wrap;
		overflow-wrap: anywhere;
	}

	.signed {
		margin-bottom: 0.4rem;
	}

	.signed :global(.icon) {
		color: var(--ok);
	}

	.warn {
		color: var(--warn);
	}
</style>
