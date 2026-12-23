<script lang="ts">
	// The member's allies (ARCHITECTURE.md §5.2 steps 1, 2 and 4; §7 step 4).
	//
	// * Invite an address. The member sends the link themself, with a secret
	//   this page adds and the instance never sees (invite-link.ts,
	//   docs/PROTOCOL.md §5.3), or the instance emails it without one. The
	//   invitee signs in with that address, creates their keys (if they have
	//   none) in their own browser and accepts.
	// * Someone who accepted with the member's own link has proved their key
	//   with its secret: there is no code to compare, and the member approves
	//   them with one click (`approvalWay`). Approval is never automatic. The
	//   secret is tied to the address the member typed, and the row leads with
	//   that address: the name beside it is the server's word.
	// * Anyone else waits here. The member and the ally compare one safety code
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

	import { platform } from '#platform';
	import { onMount } from 'svelte';
	import { resolve } from '$app/paths';
	import { api, ApiError, describeError, seg } from '#lib/api.ts';
	import { b64 } from '#lib/crypto/bytes.ts';
	import { makeLinkSecret } from '#lib/crypto/link-proof.ts';
	import type { RecipientManifest, Signed } from '#lib/crypto/proto.ts';
	import { ago, date, dateTime } from '#lib/format.ts';
	import { joinNames } from '#lib/groups.ts';
	import { instance } from '#lib/instance.svelte.ts';
	import { quotedName } from '#lib/quoted-name.ts';
	import { buildInviteLink } from '#lib/invite-link.ts';
	import {
		approvalManifest,
		approvalWay,
		approveAlly,
		approveErrorMessage,
		BY_LINK,
		codeForAlly,
		linkShared,
		listedWithOtherKey,
		type ApprovalWay
	} from '#lib/keys/approve.ts';
	import { beginReview, isTicked, keyToApprove, type KeyReview } from '#lib/keys/compared.ts';
	import { endorsements } from '#lib/keys/endorsements.svelte.ts';
	import { keyring, type AccountKeys } from '#lib/keys/keyring.svelte.ts';
	import { nameChanges, namesToSign, planNext, type NameChange } from '#lib/keys/manifest-trust.ts';
	import { ensureManifest, signAndSend } from '#lib/keys/manifests.ts';
	import { CompareError, endorsementOf, type PersonStatus } from '#lib/keys/person.ts';
	import { session } from '#lib/session.svelte.ts';
	import type { AllyLink, InviteCreated, MyAllies } from '#lib/types.ts';
	import ComparePerson from '#lib/ui/ComparePerson.svelte';
	import Gate from '#lib/ui/Gate.svelte';
	import { afterClose } from '#lib/ui/dialog.ts';
	import Icon from '#lib/ui/Icon.svelte';
	import Info from '#lib/ui/Info.svelte';
	import PersonMark from '#lib/ui/PersonMark.svelte';
	import QrCode from '#lib/ui/QrCode.svelte';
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
	/** How the invitation travels: the member sends the link, or the instance emails it. */
	let sendBy = $state<'self' | 'email'>('self');
	/**
	 * The private link just made. Kept in this page's memory only: it can't
	 * be shown again, because the instance never has the member's part.
	 */
	let made = $state<{ email: string; link: string; alsoEmailed: boolean } | null>(null);
	/** The ally whose safety code is shown in the list of allies. */
	let codeShown = $state<string | null>(null);
	/** "Make the link" was clicked with the keys locked. */
	let wantsLink = $state(false);
	let canShare = $state(false);
	onMount(() => {
		canShare = typeof navigator.share === 'function';
	});

	/** How long an invitation works, by this browser's own clock (§5.3). */
	const INVITE_MS = 7 * 24 * 60 * 60 * 1000;

	/** The waiting ally whose "Unlock to approve" was clicked. */
	let unlocking = $state<string | null>(null);
	/** The waiting ally whose one-click approval failed, for the error beside it. */
	let failedLink = $state<string | null>(null);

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
		const who = session.user?.id;
		try {
			const list = await api.get<MyAllies>('/v1/me/allies');
			// Another member signed in meanwhile.
			if (session.user?.id !== who) return;
			mine = list;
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
			// Nothing of one account is left for another that signs in here.
			mine = null;
			groupNames = {};
			inviteEmail = '';
			inviteError = '';
			invited = [];
			made = null;
			wantsLink = false;
			unlocking = null;
			failedLink = null;
			codeShown = null;
			review = null;
			actionError = '';
			done = '';
			removeDialog?.close();
			removing = null;
			base = null;
			baseError = '';
			accepted = new Set();
			void load();
		}
	});

	// The link proves who someone is, so it goes when the keys lock or the
	// account changes.
	$effect(() => {
		if (!keyring.keys || keyring.keys.userId !== session.user?.id) made = null;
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
		if (sendBy === 'self') {
			await makeLink(email);
			return;
		}
		inviteBusy = true;
		try {
			const created = await api.post<InviteCreated>('/v1/me/invites', { email });
			invited = [created, ...invited.filter((i) => i.email !== created.email)];
			inviteEmail = '';
		} catch (err) {
			inviteError = inviteMessage(err, email);
		} finally {
			inviteBusy = false;
		}
	}

	/**
	 * Create the invitation without an email, and add this browser's part to
	 * its link. The secret and the key go into the link and nowhere else.
	 */
	async function makeLink(email: string) {
		const keys = keysOrNull();
		const inst = instance.info;
		if (!keys || !inst) {
			if (keys) {
				inviteError = 'Faro has not finished loading. Try again in a moment.';
				return;
			}
			// Shown under the form; unlocking them goes on from here.
			wantsLink = true;
			unlocking = null;
			review = null;
			return;
		}
		wantsLink = false;
		inviteBusy = true;
		made = null;
		try {
			const created = await api.post<InviteCreated>('/v1/me/invites', {
				email,
				send_email: false
			});
			// This browser's own clock, never the instance's `expires_at_ms`:
			// the time the proof counts for hangs on it.
			if (session.user?.id !== keys.userId) return;
			if (keysOrNull() !== keys) {
				throw new Error(
					'Your keys were locked before the link was made. Unlock them and make it again.'
				);
			}
			const secret = makeLinkSecret(
				keys,
				{ invite: email },
				inst.instance_id,
				Date.now() + INVITE_MS
			);
			try {
				made = {
					email,
					link: buildInviteLink(platform.instanceOrigin(), created.invite_url, {
						s: secret.toText(),
						m: b64(keys.signPk)
					}),
					alsoEmailed: created.emailed !== false
				};
			} finally {
				secret.forget();
			}
			inviteEmail = '';
		} catch (err) {
			inviteError =
				err instanceof Error && !(err instanceof ApiError)
					? err.message
					: inviteMessage(err, email);
		} finally {
			inviteBusy = false;
		}
	}

	async function share(link: string) {
		try {
			await navigator.share({ url: link });
		} catch {
			// Closed without sending: the link is still on the page.
		}
	}

	function inviteMessage(err: unknown, email: string): string {
		const codes: Record<string, string> = {
			cannot_invite_self: "You can't be your own ally.",
			already_linked: `${email} is already your ally, or has accepted an invitation.`,
			too_many_allies: 'You have the most allies one person can have (32).',
			too_many_invites:
				'You have 20 invitations waiting. Wait until some are accepted or expire (after 7 days).',
			invalid_email: 'The server could not read this email address.',
			keys_required: 'Set up your keys first.'
		};
		return err instanceof ApiError && codes[err.code] ? codes[err.code] : describeError(err);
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

	/**
	 * The recipient list still names them from before they left or replaced
	 * their keys: the list is signed without them first.
	 */
	function stillListed(a: AllyLink): boolean {
		return !!mine?.manifest?.departed.includes(a.ally_id);
	}

	/** How `a` is approved: by the private link they used, or by comparing. */
	function wayFor(a: AllyLink): ApprovalWay {
		const me = session.user?.id;
		const k = keyring.keys?.userId === me ? keyring.keys : null;
		const existing = me ? endorsementOf(endorsements.list, me, a.ally_id) : null;
		return approvalWay(k, instance.info?.instance_id, a, existing, { base, waiting: pending });
	}

	function compare(a: AllyLink) {
		review = beginReview(a.ally_id, a.ally_keys?.sign_pubkey);
		unlocking = null;
		wantsLink = false;
		failedLink = null;
		actionError = '';
		done = '';
	}

	// Unlocked for someone whose proof turned out not to count: go on to the
	// comparison they would have been offered.
	$effect(() => {
		const a = pending.find((p) => p.ally_id === unlocking);
		if (!a || wayFor(a) === 'unlock') return;
		if (wayFor(a) === 'compare') compare(a);
		unlocking = null;
	});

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

	/**
	 * Approve someone who accepted with the private link. The proof is checked
	 * again against the key in the list this page has now (`planApproval`
	 * does it once more for the key it signs); if it no longer holds, the
	 * member compares the code.
	 */
	async function approveByLink(a: AllyLink) {
		const keys = keysOrNull();
		const inst = instance.info;
		if (!keys || !inst || !base) return;
		const now = mine?.allies.find((x) => x.ally_id === a.ally_id && x.state === 'pending');
		busy = true;
		actionError = '';
		failedLink = null;
		try {
			if (!now) throw new CompareError('This ally is no longer waiting. Reload the page.');
			// Again, with everyone who waits now.
			if (wayFor(now) !== 'link') {
				throw new CompareError(
					"The private link doesn't prove this ally's keys any more. Compare the safety code with them instead."
				);
			}
			await approveAlly(keys, inst.instance_id, now, base, BY_LINK, names);
			done = `${a.display_name} is now your ally. Your computers start encrypting to them within a few minutes.`;
			settled(a.ally_id);
			resetBase();
			await load();
		} catch (e) {
			if (now && wayFor(now) !== 'link') compare(now);
			else failedLink = a.ally_id;
			actionError = message(e);
			resetBase(e);
		} finally {
			busy = false;
		}
	}

	/** Approved: no longer waiting, before the lists are fetched again. */
	function settled(id: string) {
		if (!mine) return;
		mine = {
			...mine,
			allies: mine.allies.map((a) => (a.ally_id === id ? { ...a, state: 'active' } : a))
		};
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
			settled(a.ally_id);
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
		{#if actionError && !reviewing && !failedLink}<div class="notice error" role="alert">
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
					To invite allies and approve them, first <a href={resolve('/keys')}>set up your keys</a>.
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
						{@const way = wayFor(a)}
						{@const byLink =
							way === 'link' &&
							!stillListed(a) &&
							reviewing !== a.ally_id &&
							!deleting &&
							!a.deletion_purge_after_ms}
						<li>
							<div class="row-main">
								<div>
									<div class="row-title">
										<!-- The name is the server's word; the link was made for the address. -->
										<strong>{byLink ? a.email : a.display_name}</strong>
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
										{byLink ? quotedName(a.display_name, 'No name') : a.email} ·
										<span title={dateTime(a.created_at_ms)}>{ago(a.created_at_ms)}</span>
									</div>
								</div>
								<div class="row-actions">
									{#if stillListed(a)}
										<span class="muted small">Sign your updated list above first</span>
									{:else if reviewing !== a.ally_id && !deleting && !a.deletion_purge_after_ms}
										{#if way === 'compare'}
											<button class="primary small" type="button" onclick={() => compare(a)}>
												Compare codes and approve
											</button>
										{:else if way === 'unlock' && unlocking !== a.ally_id}
											<button
												class="primary small"
												type="button"
												onclick={() => {
													unlocking = a.ally_id;
													wantsLink = false;
													review = null;
													actionError = '';
													done = '';
												}}
											>
												Unlock to approve
											</button>
										{/if}
									{/if}
									<button class="secondary small" type="button" onclick={() => confirmRemove(a)}>
										Decline
									</button>
								</div>
							</div>
							{#if linkShared(a, pending)}
								<div class="notice error" role="alert">
									<p>
										<strong>Something is wrong here.</strong> Two people who wait say they used the same
										private link, and a link is for one person. Don't approve either of them until you
										have compared the safety code with them, in person or on a call.
									</p>
								</div>
							{:else if a.link_proof && !a.rekeyed_at_ms && !stillListed(a) && listedWithOtherKey(a, base)}
								<div class="notice warn" role="alert">
									<p>
										The recipient list you signed last names {a.display_name} with another key. Their
										key is new, so compare the safety code with them before you approve.
									</p>
								</div>
							{/if}
							{#if way === 'unlock' && unlocking === a.ally_id && !deleting}
								<div class="review"><UnlockKeys {user} /></div>
							{/if}
							{#if byLink}
								<div class="review">
									<p>
										<strong>{a.email}</strong> accepted with the private link you made for that address,
										so there is no code to compare.
									</p>
									<p class="muted small">
										If you removed or declined this person before, don't approve them.
									</p>
									{#if base}
										{@const list = approvalManifest(
											base,
											instance.info?.instance_id ?? '',
											a,
											names
										)}
										<RecipientList
											title="Your recipient list with {a.email}"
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
									{#if actionError && failedLink === a.ally_id}
										<div class="notice error" role="alert"><p>{actionError}</p></div>
									{/if}
									<div class="actions">
										<button
											class="primary"
											type="button"
											disabled={busy || !base}
											onclick={() => approveByLink(a)}
										>
											{busy ? 'Approving…' : `Approve ${a.email}`}
										</button>
										<button class="link small" type="button" onclick={() => compare(a)}>
											Compare the safety code instead
										</button>
									</div>
								</div>
							{/if}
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
								<div class="row-actions">
									<button
										class="secondary small"
										type="button"
										aria-expanded={codeShown === a.ally_id}
										onclick={() => (codeShown = codeShown === a.ally_id ? null : a.ally_id)}
									>
										{codeShown === a.ally_id ? 'Hide safety code' : 'Safety code'}
									</button>
									<button class="secondary small" type="button" onclick={() => confirmRemove(a)}>
										Remove…
									</button>
								</div>
							</div>
							{#if codeShown === a.ally_id}
								<div class="review">
									<ComparePerson
										person={{ id: a.ally_id, name: a.display_name }}
										served={a.ally_keys}
										viewer={user}
									/>
								</div>
							{/if}
						</li>
					{/each}
				</ul>
			{/if}
		</section>

		{#if !deleting}
			<section class="card section" aria-labelledby="invite">
				<h2 id="invite">
					Invite an ally
					<Info label="How inviting works">
						They open your invitation, valid for 7 days, and accept it by signing in with the
						address you give here. Then you approve them on this page.
					</Info>
				</h2>
				<form onsubmit={invite} novalidate>
					<div class="field">
						<label for="ally-email">Their email address</label>
						<input
							id="ally-email"
							type="email"
							placeholder="name@example.org"
							bind:value={inviteEmail}
							autocomplete="off"
							aria-invalid={inviteError ? 'true' : undefined}
							aria-describedby={inviteError ? 'ally-email-error' : undefined}
						/>
						{#if inviteError}<span class="field-error" id="ally-email-error">
								{inviteError}
							</span>{/if}
					</div>
					<fieldset class="send-by">
						<legend>How the invitation reaches them</legend>
						<label class="check">
							<input type="radio" name="send-by" value="self" bind:group={sendBy} />
							<span>
								I'll send the link myself
								<span class="hint">
									In a text or a messenger, or as a QR code they scan. Usually there is no code to
									compare afterwards.
								</span>
							</span>
						</label>
						<label class="check">
							<input type="radio" name="send-by" value="email" bind:group={sendBy} />
							<span>
								Email it for me
								<span class="hint">
									Faro emails them the invitation. The two of you compare a safety code before you
									approve them.
								</span>
							</span>
						</label>
					</fieldset>
					{#if sendBy === 'email'}
						<button class="primary" type="submit" disabled={inviteBusy}>
							{inviteBusy ? 'Sending…' : 'Send invitation'}
						</button>
					{:else if !wantsLink}
						<button class="primary" type="submit" disabled={inviteBusy}>
							{inviteBusy ? 'Making the link…' : 'Make the link'}
						</button>
					{/if}
				</form>
				{#if sendBy === 'self' && wantsLink}
					<div class="invite-keys">
						<p class="muted small">The link is made with your keys.</p>
						<UnlockKeys {user} onunlocked={() => void makeLink(inviteEmail.trim())} />
					</div>
				{/if}
				{#if made}
					<div class="made" aria-live="polite">
						<h3>The link for {made.email}</h3>
						{#if made.alsoEmailed}
							<div class="notice warn">
								<p>
									This server emailed {made.email} an invitation too. Ask them to open the link you send,
									not the one in the email. If they use the email, you compare a safety code.
								</p>
							</div>
						{/if}
						<p>
							Send it in a text or a messenger, or let them scan it in person. Don't put it in an
							email: this link is what proves your ally's keys are theirs, and the people who run
							this server may be able to read mail.
						</p>
						<QrCode text={made.link} label="QR code for the invitation link" />
						<div class="actions">
							{#if canShare}
								<button
									class="primary small"
									type="button"
									onclick={() => made && share(made.link)}
								>
									Share…
								</button>
							{/if}
							<button
								class="{canShare ? 'secondary' : 'primary'} small"
								type="button"
								onclick={() => made && copy(made.link)}
							>
								{#if copied === made.link}
									<Icon name="check" /> Copied
								{:else}
									<Icon name="copy" /> Copy link
								{/if}
							</button>
							<button class="secondary small" type="button" onclick={() => (made = null)}>
								Done
							</button>
						</div>
						<p class="muted small">
							It works for 7 days, for {made.email} only. This page can't show it again once you close
							it or your keys lock. If you need another, invite them again: that makes a new link.
						</p>
					</div>
				{/if}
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
						You can pass on {invited.length === 1 ? 'this link' : 'these links'} another way too. Only
						the invited address can use a link, and the two of you still compare a safety code before
						you approve them.
					</p>
				{/if}
			</section>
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

	.send-by {
		display: grid;
		gap: 0.6rem;
	}

	.invite-keys {
		margin-top: 1rem;
	}

	.made {
		margin-top: 1.25rem;
		padding-top: 1.25rem;
		border-top: 1px dashed var(--border);
	}

	.made .actions + p {
		margin: 0.75rem 0 0;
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
