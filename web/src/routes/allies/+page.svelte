<script lang="ts">
	// The member's allies (ARCHITECTURE.md §5.2 steps 1, 2 and 4; §7 step 4).
	//
	// * Invite by email. The invitee signs in with that address, creates
	//   their keys (if they have none) in their own browser and accepts.
	// * They then wait here. The member and the ally compare one safety code
	//   over their two signing keys (the member's from the unlocked keys, not
	//   from the server); if it matches, approving signs a record that the
	//   member compared the ally and the next recipient list with the ally
	//   added, and the server stores both in one transaction. Someone the
	//   member already compared (a partner who compared the other way, a
	//   person met in a group) is approved with no second comparison, but the
	//   list change is shown first all the same (docs/PROTOCOL.md §5.2, §5.1).
	// * Removing an approved ally signs the next list without them; the
	//   server tells them and the other allies. When an ally leaves on their
	//   own, the list still names them until the member signs a new one.
	// * Every list is built on the latest one, checked against the highest
	//   list this browser has signed or seen (`ensureManifest`: no rollback
	//   or fork), and shown with names and key ids before it is signed
	//   (`RecipientList`). Each ally keeps the name the last list signed,
	//   unless the member ticks the new name the server shows, so phones can
	//   name allies without trusting the server (PROTOCOL.md §5.1).

	import { resolve } from '$app/paths';
	import { api, ApiError, describeError, seg } from '#lib/api.ts';
	import type { RecipientManifest, Signed } from '#lib/crypto/proto.ts';
	import { ago, date, dateTime } from '#lib/format.ts';
	import { joinNames } from '#lib/groups.ts';
	import { instance } from '#lib/instance.svelte.ts';
	import {
		approvalManifest,
		approveAlly,
		approveErrorMessage,
		codeForAlly
	} from '#lib/keys/approve.ts';
	import { beginReview, isTicked, keyToApprove, type KeyReview } from '#lib/keys/compared.ts';
	import { endorsements } from '#lib/keys/endorsements.svelte.ts';
	import { keyring, type AccountKeys } from '#lib/keys/keyring.svelte.ts';
	import { nameChanges, namesToSign, planNext, type NameChange } from '#lib/keys/manifest-trust.ts';
	import { ensureManifest, signAndSend } from '#lib/keys/manifests.ts';
	import type { PersonStatus } from '#lib/keys/person.ts';
	import { session } from '#lib/session.svelte.ts';
	import type { AllyLink, InviteCreated, MyAllies } from '#lib/types.ts';
	import ComparePerson from '#lib/ui/ComparePerson.svelte';
	import Gate from '#lib/ui/Gate.svelte';
	import { afterClose } from '#lib/ui/dialog.ts';
	import Icon from '#lib/ui/Icon.svelte';
	import Info from '#lib/ui/Info.svelte';
	import PersonMark from '#lib/ui/PersonMark.svelte';
	import RecipientList from '#lib/ui/RecipientList.svelte';
	import UnlockKeys from '#lib/ui/UnlockKeys.svelte';

	let mine = $state<MyAllies | null>(null);
	/** Names of the groups links came from, for the "From Tuesday group" label. */
	let groupNames = $state<Record<string, string>>({});
	let loadError = $state('');
	let loadedFor = '';

	let inviteEmail = $state('');
	let inviteBusy = $state(false);
	let inviteError = $state('');
	let invited = $state<InviteCreated[]>([]);

	/**
	 * The pending ally being reviewed, and the key the member ticked "the
	 * code is the same" for. The tick counts only while the list still names
	 * that key (#226): declining someone else reloads it.
	 */
	let review = $state<KeyReview | null>(null);
	let reviewing = $derived(review?.id ?? null);
	let busy = $state(false);
	let actionError = $state('');
	let done = $state('');

	let removeDialog = $state<HTMLDialogElement | null>(null);
	let removing = $state<AllyLink | null>(null);
	let removeError = $state('');

	/** The latest list, checked; every list signed here is built on it. */
	let base = $state<Signed<RecipientManifest> | null>(null);
	let baseLoading = $state(false);
	let baseError = $state('');
	/** Allies whose new name the member ticked to sign. */
	let accepted = $state(new Set<string>());

	async function load() {
		loadError = '';
		try {
			mine = await api.get<MyAllies>('/v1/me/allies');
			if (mine.allies.some((a) => a.origin_group_id)) {
				api
					.get<{ id: string; name: string }[]>('/v1/groups')
					.then((gs) => (groupNames = Object.fromEntries(gs.map((g) => [g.id, g.name]))))
					.catch(() => {});
			}
		} catch (e) {
			loadError = describeError(e);
		}
	}

	$effect(() => {
		const u = session.user;
		if (u?.roles.member && u.id !== loadedFor) {
			loadedFor = u.id;
			void load();
		}
	});

	let pending = $derived(mine?.allies.filter((a) => a.state === 'pending') ?? []);
	/**
	 * Allies who replaced a lost key and whose old key the recipient list
	 * still names: the list is signed without it before they are approved
	 * again (the server refuses the other order).
	 */
	let rekeyedListed = $derived(
		pending.filter((a) => a.rekeyed_at_ms && mine?.manifest?.departed.includes(a.ally_id))
	);
	let active = $derived(
		(mine?.allies.filter((a) => a.state === 'active') ?? []).sort((a, b) =>
			a.display_name.localeCompare(b.display_name)
		)
	);

	const message = approveErrorMessage;

	async function invite(e: SubmitEvent) {
		e.preventDefault();
		inviteError = '';
		const email = inviteEmail.trim();
		if (!/^[^\s@]+@[^\s@]+$/.test(email)) {
			inviteError = 'Enter an email address.';
			return;
		}
		inviteBusy = true;
		try {
			const created = await api.post<InviteCreated>('/v1/me/invites', { email });
			invited = [created, ...invited.filter((i) => i.email !== created.email)];
			inviteEmail = '';
		} catch (err) {
			const codes: Record<string, string> = {
				cannot_invite_self: "You can't be your own ally.",
				already_linked: `${email} is already your ally, or has accepted an invitation.`,
				too_many_allies: 'You have the most allies one person can have (32).',
				too_many_invites:
					'You have 20 invitations waiting. Wait until some are accepted or expire (after 7 days).',
				invalid_email: 'The server could not read this email address.'
			};
			inviteError =
				err instanceof ApiError && codes[err.code] ? codes[err.code] : describeError(err);
		} finally {
			inviteBusy = false;
		}
	}

	// While the account is being deleted, nothing new joins it (§12).
	let deleting = $derived(!!session.deletion);

	let copied = $state('');
	async function copy(text: string) {
		try {
			await navigator.clipboard.writeText(text);
			copied = text;
			setTimeout(() => (copied = ''), 2500);
		} catch {
			copied = '';
		}
	}

	function keysOrNull(): AccountKeys | null {
		return keyring.for(session.user?.id);
	}

	// What the member's own comparisons say about a person, once loaded.
	$effect(() => {
		const id = session.user?.id;
		if (id) endorsements.load(id).catch(() => {});
	});

	function statusOf(a: AllyLink): PersonStatus | null {
		const k = keyring.keys;
		const inst = instance.info?.instance_id;
		if (!k || k.userId !== session.user?.id || !inst) return null;
		return endorsements.status(inst, k, a.ally_id, a.ally_keys);
	}

	async function loadBase() {
		const keys = keysOrNull();
		const inst = instance.info;
		if (!keys || !inst) return;
		baseLoading = true;
		baseError = '';
		try {
			base = await ensureManifest(keys, inst.instance_id);
		} catch (e) {
			base = null;
			baseError = message(e);
		} finally {
			baseLoading = false;
		}
	}

	// Once the keys are unlocked, fetch and check the list to build on.
	$effect(() => {
		if (keyring.for(session.user?.id) && mine && !base && !baseLoading && !baseError) {
			void loadBase();
		}
	});

	/** After signing, or when the list changed elsewhere: start again. */
	function resetBase(e?: unknown) {
		if (
			e === undefined ||
			(e instanceof ApiError &&
				['manifest_version_mismatch', 'manifest_prev_mismatch'].includes(e.code))
		) {
			base = null;
			accepted = new Set();
		}
	}

	/**
	 * Each ally's display name as this page shows it. A name that differs
	 * from the one the last list signed is offered as a change (`changes`)
	 * and signed only once ticked (`names`); phones show the signed names
	 * (docs/PROTOCOL.md §5.1), and `nextManifest` sanitizes them.
	 */
	let current = $derived(new Map((mine?.allies ?? []).map((l) => [l.ally_id, l.display_name])));
	let names = $derived(base ? namesToSign(base, current, accepted) : new Map<string, string>());

	/** The name changes that matter for `list`: allies who stay in it. */
	function changesFor(list: RecipientManifest): NameChange[] {
		if (!base) return [];
		const kept = new Set(list.allies.map((a) => a.ally_id));
		return nameChanges(base, current).filter((c) => kept.has(c.ally_id));
	}

	function removalList(ids: Iterable<string>): RecipientManifest | null {
		return base ? planNext(base, { kind: 'remove', ids: new Set(ids) }, names) : null;
	}

	async function approve(a: AllyLink) {
		const keys = keysOrNull();
		const inst = instance.info;
		// The key whose code is on screen, and only if the member ticked for
		// it; none needed for someone the member already compared.
		const shown = review?.id === a.ally_id ? keyToApprove(review, a.ally_keys?.sign_pubkey) : null;
		if (!keys || !inst || !base || (!shown && statusOf(a) !== 'verified')) return;
		busy = true;
		actionError = '';
		try {
			await approveAlly(keys, inst.instance_id, a, base, shown, names);
			done = `${a.display_name} is now your ally. Your computers start encrypting to them within a few minutes.`;
			review = null;
			resetBase();
			await load();
		} catch (e) {
			actionError = message(e);
			resetBase(e);
		} finally {
			busy = false;
		}
	}

	function confirmRemove(a: AllyLink) {
		removing = a;
		removeError = '';
		removeDialog?.showModal();
	}

	async function remove() {
		const a = removing;
		if (!a) return;
		busy = true;
		removeError = '';
		try {
			if (a.state === 'active') {
				const keys = keysOrNull();
				const inst = instance.info;
				const next = removalList([a.ally_id]);
				if (!keys || !inst || !next) return;
				await signAndSend(keys, inst.instance_id, next, (manifest) =>
					api.delete(`/v1/me/allies/${seg(a.ally_id)}`, { manifest })
				);
				resetBase();
				done = `${a.display_name} is no longer your ally. They and your other allies are being told.`;
			} else {
				await api.delete(`/v1/me/allies/${seg(a.ally_id)}`);
				done = `You declined ${a.display_name}.`;
			}
			removeDialog?.close();
			if (reviewing === a.ally_id) review = null;
			await load();
		} catch (e) {
			removeError = message(e);
			resetBase(e);
		} finally {
			busy = false;
		}
	}

	async function refreshList() {
		const keys = keysOrNull();
		const inst = instance.info;
		const next = refreshed;
		if (!keys || !inst || !next) return;
		busy = true;
		actionError = '';
		try {
			await signAndSend(keys, inst.instance_id, next, (m) =>
				api.put('/v1/me/recipient-manifest', m)
			);
			done =
				'Your recipient list is up to date. Your computers stop encrypting to anyone who left.';
			resetBase();
			await load();
		} catch (e) {
			actionError = message(e);
			resetBase(e);
		} finally {
			busy = false;
		}
	}

	/** The list "Sign the updated list" signs: without the allies who left. */
	let refreshed = $derived(mine?.manifest ? removalList(mine.manifest.departed) : null);
	/** The list the remove dialog signs. */
	let afterRemoval = $derived(
		removing?.state === 'active' ? removalList([removing.ally_id]) : null
	);

	/** The safety code from the unlocked keys and the ally's served keys. */
	function codeFor(a: AllyLink): string | null {
		const inst = instance.info?.instance_id;
		return inst ? codeForAlly(keyring.for(session.user?.id), inst, a) : null;
	}
</script>

<svelte:head>
	<title>Allies · Faro</title>
</svelte:head>

<Gate role="member">
	{#snippet children(user)}
		<div class="page-head">
			<h1>Your allies</h1>
			<p>
				Allies are people you trust to see your reports and alerts.
				<Info label="Who can read what">
					Everything is encrypted to them and to you only. The people who run this server can't read
					it, with one limit: you unlock it in a page this server sends you (<a
						href={resolve('/privacy')}
					>
						What this instance can see
					</a> says more).
				</Info>
			</p>
		</div>

		{#if done}<div class="notice ok" role="status"><p>{done}</p></div>{/if}
		{#if actionError && !reviewing}<div class="notice error" role="alert">
				<p>{actionError}</p>
			</div>{/if}

		{#if deleting}
			<div class="notice warn">
				<p>
					Your account is being deleted, so you can't invite or approve allies. Your allies keep
					getting your alerts until the deletion.
				</p>
			</div>
		{:else if !session.hasKeys}
			<div class="notice info">
				<p>
					You can invite allies now; to approve them, first <a href={resolve('/keys')}>
						set up your keys
					</a>.
				</p>
			</div>
		{/if}

		{#if mine?.manifest?.needs_update}
			<section class="card attention" aria-labelledby="refresh">
				<h2 id="refresh">Confirm your updated ally list</h2>
				{#if rekeyedListed.length && rekeyedListed.length === mine.manifest.departed.length}
					<p>
						{joinNames(rekeyedListed.map((a) => a.display_name))}
						replaced their keys, which people do when they have lost the old ones. They can't see anything
						here until you approve them again, but your computers keep encrypting new items to the lost
						{rekeyedListed.length === 1 ? 'key' : 'keys'} until you sign your updated list. Sign it, then
						compare the new safety code with them below.
					</p>
				{:else}
					<p>
						{mine.manifest.departed.length === 1
							? 'An ally'
							: `${mine.manifest.departed.length} allies`} stopped being your ally{rekeyedListed.length
							? ', or replaced their keys'
							: ''}. They can no longer see anything here, but your computers keep encrypting new
						items to them until you sign your updated list.
					</p>
				{/if}
				<UnlockKeys {user}>
					{#if refreshed && base}
						<RecipientList
							title="The updated list"
							list={refreshed}
							{base}
							changes={changesFor(refreshed)}
							bind:accepted
						/>
					{:else if baseError}
						{@render listError()}
					{:else}
						<p class="muted" role="status">Checking your recipient list…</p>
					{/if}
					<button class="primary" type="button" onclick={refreshList} disabled={busy || !refreshed}>
						{busy ? 'Signing…' : 'Sign the updated list'}
					</button>
				</UnlockKeys>
			</section>
		{/if}

		{#if pending.length}
			<section class="section" aria-labelledby="waiting">
				<h2 id="waiting">Waiting for your approval</h2>
				<ul class="rows">
					{#each pending as a (a.ally_id)}
						<li>
							<div class="row-main">
								<div>
									<div class="row-title">
										<strong>{a.display_name}</strong>
										<span class="chip pending">
											{a.rekeyed_at_ms
												? 'Replaced their keys'
												: a.origin_group_id
													? 'Accepted your proposal'
													: 'Accepted your invitation'}
										</span>
										{#if a.origin_group_id && groupNames[a.origin_group_id]}
											<span class="chip normal">From {groupNames[a.origin_group_id]}</span>
										{/if}
										{#if a.deletion_purge_after_ms}
											<span class="chip off">Account being deleted</span>
										{/if}
									</div>
									<div class="row-meta stamp">
										{a.email} ·
										<span title={dateTime(a.created_at_ms)}>{ago(a.created_at_ms)}</span>
									</div>
								</div>
								<div class="row-actions">
									{#if rekeyedListed.includes(a)}
										<span class="muted small">Sign your updated list above first</span>
									{:else if reviewing !== a.ally_id && !deleting && !a.deletion_purge_after_ms}
										<button
											class="primary small"
											type="button"
											onclick={() => {
												review = beginReview(a.ally_id, a.ally_keys?.sign_pubkey);
												actionError = '';
												done = '';
											}}
										>
											Compare codes and approve
										</button>
									{/if}
									<button class="secondary small" type="button" onclick={() => confirmRemove(a)}>
										Decline
									</button>
								</div>
							</div>
							{#if reviewing === a.ally_id && !deleting}
								<div class="review">
									<UnlockKeys {user}>
										{@const code = codeFor(a)}
										{@const verified = statusOf(a) === 'verified'}
										{#if a.rekeyed_at_ms}
											<div class="notice info">
												<p>
													{a.display_name} was your ally and replaced their keys on
													{date(a.rekeyed_at_ms)}. Their safety code is new. If they didn't tell you
													they were doing this, ask them before you approve: someone who got into
													their account could have made the new keys.
												</p>
											</div>
										{/if}
										<ComparePerson
											person={{ id: a.ally_id, name: a.display_name }}
											served={a.ally_keys}
											viewer={user}
											confirm="tick"
											bind:review
											lead="Ask {a.display_name} to open Faro and read you their safety code, in person or on a call (not by email or text). It must be exactly this one, the same on both screens:"
										/>
										{#if code}
											<p class="muted small">
												Why compare?
												<Info label="Why compare safety codes">
													Matching codes prove that the keys you approve are really theirs, and not
													ones the server swapped in.
												</Info>
											</p>
											{#if base}
												{@const list = approvalManifest(
													base,
													instance.info?.instance_id ?? '',
													a,
													names
												)}
												<RecipientList
													title="Your recipient list with {a.display_name}"
													{list}
													{base}
													changes={changesFor(list)}
													bind:accepted
												/>
											{:else if baseError}
												{@render listError()}
											{:else}
												<p class="muted" role="status">Checking your recipient list…</p>
											{/if}
											{#if actionError}<div class="notice error" role="alert">
													<p>{actionError}</p>
												</div>{/if}
											<div class="actions">
												<button
													class="primary"
													type="button"
													disabled={!(verified || isTicked(review, a.ally_keys?.sign_pubkey)) ||
														busy ||
														!base}
													onclick={() => approve(a)}
												>
													{busy ? 'Approving…' : `Approve ${a.display_name}`}
												</button>
												<button class="secondary" type="button" onclick={() => (review = null)}>
													Cancel
												</button>
											</div>
										{:else}
											<div class="actions">
												<button class="secondary" type="button" onclick={() => (review = null)}>
													Cancel
												</button>
											</div>
										{/if}
									</UnlockKeys>
								</div>
							{/if}
						</li>
					{/each}
				</ul>
			</section>
		{/if}

		<section class="section" aria-labelledby="current">
			<h2 id="current">Allies</h2>
			{#if loadError}
				<div class="notice error" role="alert"><p>{loadError}</p></div>
				<button class="secondary" type="button" onclick={load}>Try again</button>
			{:else if !mine}
				<p class="muted loading" role="status">Loading…</p>
			{:else if active.length === 0}
				<div class="empty"><p>No allies yet. Invite someone you trust below.</p></div>
			{:else}
				<ul class="rows">
					{#each active as a (a.ally_id)}
						<li>
							<div class="row-main">
								<div>
									<div class="row-title">
										<strong>{a.display_name}</strong><span class="chip good">Ally</span>
										<PersonMark viewer={user.id} person={a.ally_id} served={a.ally_keys} />
										{#if a.origin_group_id && groupNames[a.origin_group_id]}
											<span class="chip normal">From {groupNames[a.origin_group_id]}</span>
										{/if}
										{#if a.deletion_purge_after_ms}
											<span class="chip normal">Leaving {date(a.deletion_purge_after_ms)}</span>
										{/if}
									</div>
									<div class="row-meta stamp">
										{a.email} · since {date(a.activated_at_ms ?? a.created_at_ms)}
									</div>
									{#if a.deletion_purge_after_ms}
										<div class="row-meta">
											{a.display_name}'s account is being deleted. They stay your ally until {date(
												a.deletion_purge_after_ms
											)}; then confirm your updated ally list here.
										</div>
									{/if}
								</div>
								<button class="secondary small" type="button" onclick={() => confirmRemove(a)}>
									Remove…
								</button>
							</div>
						</li>
					{/each}
				</ul>
			{/if}
		</section>

		{#if !deleting}
			<form class="card section" onsubmit={invite} novalidate>
				<h2>
					Invite an ally
					<Info label="How inviting works">
						They get an email invitation, valid for 7 days, and accept it by signing in with that
						address. You approve them after comparing a safety code.
					</Info>
				</h2>
				<div class="invite-row">
					<label class="visually-hidden" for="ally-email">Ally's email address</label>
					<input
						id="ally-email"
						type="email"
						placeholder="name@example.org"
						bind:value={inviteEmail}
						autocomplete="off"
						aria-invalid={inviteError ? 'true' : undefined}
						aria-describedby={inviteError ? 'ally-email-error' : undefined}
					/>
					<button class="primary" type="submit" disabled={inviteBusy}>
						{inviteBusy ? 'Sending…' : 'Send invitation'}
					</button>
				</div>
				{#if inviteError}<span class="field-error" id="ally-email-error">{inviteError}</span>{/if}
				{#if invited.length}
					<ul class="sent" aria-live="polite">
						{#each invited as i (i.email)}
							<li>
								<span>
									<Icon name="check" /> Invitation sent to <strong>{i.email}</strong>, valid until {date(
										i.expires_at_ms
									)}.
								</span>
								<button class="link small" type="button" onclick={() => copy(i.invite_url)}>
									{#if copied === i.invite_url}
										<Icon name="check" /> Copied
									{:else}
										Copy the link
									{/if}
								</button>
							</li>
						{/each}
					</ul>
					<p class="muted small">
						Sharing the link another way is safe.
						<Info label="Why sharing the link is safe">
							Only {invited.length === 1 ? 'that address' : 'those addresses'} can accept it.
						</Info>
					</p>
				{/if}
			</form>
		{/if}
	{/snippet}
</Gate>

<dialog
	bind:this={removeDialog}
	onclose={afterClose(() => (removing = null))}
	closedby="any"
	aria-labelledby="remove-title"
>
	{#if removing}
		{#if removing.state === 'active'}
			<h2 id="remove-title">Remove {removing.display_name} as your ally?</h2>
			<p>
				They lose access to your reports and alerts at once, older ones included: the server stops
				giving them anything. Faro tells them and your other allies. You sign a new recipient list
				without them, so your computers stop encrypting to them.
			</p>
			{#if session.user}
				<UnlockKeys user={session.user}>
					{#if afterRemoval && base}
						<RecipientList
							title="Your new recipient list"
							list={afterRemoval}
							{base}
							changes={changesFor(afterRemoval)}
							bind:accepted
						/>
					{:else if baseError}
						{@render listError()}
					{:else}
						<p class="muted" role="status">Checking your recipient list…</p>
					{/if}
				</UnlockKeys>
			{/if}
		{:else}
			<h2 id="remove-title">Decline {removing.display_name}?</h2>
			<p>
				They accepted your invitation but were never approved, so they have never seen anything.
			</p>
		{/if}
		{#if removeError}<div class="notice error" role="alert"><p>{removeError}</p></div>{/if}
		<div class="actions">
			<button
				class="danger"
				type="button"
				onclick={remove}
				disabled={busy ||
					(removing.state === 'active' && (!keyring.for(session.user?.id) || !afterRemoval))}
			>
				{busy ? 'Removing…' : removing.state === 'active' ? 'Remove ally' : 'Decline'}
			</button>
			<button class="secondary" type="button" onclick={() => removeDialog?.close()}>Cancel</button>
		</div>
	{/if}
</dialog>

{#snippet listError()}
	<div class="notice error" role="alert">
		<p>{baseError}</p>
		<button
			class="secondary small"
			type="button"
			onclick={() => {
				baseError = '';
				base = null;
			}}
		>
			Try again
		</button>
	</div>
{/snippet}

<style>
	.attention {
		border-color: color-mix(in srgb, var(--warn) 45%, var(--border));
		margin-bottom: 2rem;
	}

	/* Addresses and dates are data: the code face. */

	.review {
		margin-top: 1rem;
		padding-top: 1rem;
		border-top: 1px dashed var(--border);
	}

	.invite-row {
		display: flex;
		gap: 0.6rem;
		flex-wrap: wrap;
	}

	.invite-row input {
		flex: 1 1 14rem;
		width: auto;
	}

	.sent {
		list-style: none;
		padding: 0;
		margin: 1rem 0 0.5rem;
		color: var(--ok);
		font-size: 0.92rem;
	}

	.sent li {
		display: flex;
		flex-wrap: wrap;
		gap: 0.25rem 0.75rem;
		align-items: baseline;
	}
</style>
