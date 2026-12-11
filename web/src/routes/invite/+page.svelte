<script lang="ts">
	// Where invitation emails link: /invite#token=….
	//
	// Looks the invitation up (GET /v1/invites/{token}) to say who sent it.
	//
	// * A member invitation is accepted by signing in with the invited
	//   address, so this page hands over to /signin. Someone already signed
	//   in with that address (an ally, say) joins here instead
	//   (`POST /v1/invites/{token}/join`): /signin would only say they are
	//   signed in, and nothing would redeem it.
	// * An ally invitation needs a session for the invited address, then the
	//   account's keys (docs/PROTOCOL.md §4.3): <UnlockKeys> makes them on a
	//   first invitation and opens them after that. `POST
	//   /v1/invites/{token}/accept` carries no key. Afterwards the page shows
	//   the safety code to compare with the member.
	//
	// The token leaves the address bar as soon as the page loads. It is kept
	// in localStorage across the sign-in (see pending-invite.ts).

	import { platform } from '#platform';
	import { onMount } from 'svelte';
	import { goto } from '$app/navigation';
	import { resolve } from '$app/paths';
	import { api, ApiError, describeError, seg } from '#lib/api.ts';
	import { date } from '#lib/format.ts';
	import { isRandomToken, tokenFromHash } from '#lib/link-token.ts';
	import {
		clearPendingInvite,
		pendingInvite,
		savePendingInvite
	} from '#lib/keys/pending-invite.ts';
	import { session } from '#lib/session.svelte.ts';
	import type { InviteAccepted, InviteInfo, InviteJoined, SupportedMember } from '#lib/types.ts';
	import ComparePerson from '#lib/ui/ComparePerson.svelte';
	import DisplayName from '#lib/ui/DisplayName.svelte';
	import UnlockKeys from '#lib/ui/UnlockKeys.svelte';

	type View = 'loading' | 'missing' | 'invalid' | 'ok' | 'error';

	let view = $state<View>('loading');
	let info = $state<InviteInfo | null>(null);
	let error = $state('');

	let token = '';

	// Ally acceptance.
	let namer = $state<ReturnType<typeof DisplayName> | null>(null);
	let busy = $state(false);
	let acceptError = $state('');
	/** Set once the instance stored the acceptance, whatever fails after. */
	let done = $state(false);
	let accepted = $state<SupportedMember | null>(null);

	async function load() {
		// Keep the token out of the address bar (and history), but in memory
		// so "Try again" still has it.
		if (location.hash) {
			token = tokenFromHash(location.hash);
			history.replaceState(history.state, '', location.pathname + location.search);
		}
		if (!token) token = pendingInvite()?.token ?? '';
		view = 'loading';
		if (!token) {
			view = 'missing';
			return;
		}
		if (!isRandomToken(token)) {
			view = 'invalid';
			return;
		}
		try {
			info = await api.get<InviteInfo>(`/v1/invites/${seg(token)}`);
			view = 'ok';
			if (info.kind === 'ally') savePendingInvite(token, info.email);
		} catch (e) {
			if (e instanceof ApiError && e.status === 404) {
				clearPendingInvite();
				view = 'invalid';
			} else {
				error = describeError(e);
				view = 'error';
			}
		}
	}

	onMount(() => {
		void session.refresh().catch(() => {});
		void load();
	});

	let signinHref = $derived(
		info ? `${resolve('/signin')}?email=${encodeURIComponent(info.email)}` : resolve('/signin')
	);

	let rightAccount = $derived(
		!!info && !!session.user && session.user.email.toLowerCase() === info.email.toLowerCase()
	);

	async function showAccepted(memberId: string | null) {
		try {
			await session.refresh();
			const members = await api.get<SupportedMember[]>('/v1/ally/members');
			accepted = members.find((m) => m.member_id === memberId) ?? null;
		} catch {
			// The page links to People you support, which shows the code too.
		}
	}

	function acceptMessage(err: unknown): string {
		if (err instanceof ApiError) {
			switch (err.code) {
				case 'invite_email_mismatch':
					return `This invitation is for ${info?.email}. Sign in with that address.`;
				case 'already_linked':
					return `You are already ${info?.inviter_display_name}'s ally.`;
				case 'keys_required':
					return 'You need your keys first. Reload this page to set them up.';
				case 'cannot_invite_self':
					return "You can't be your own ally.";
			}
			if (err.status === 404) return 'This invitation has expired or was already used.';
		}
		return describeError(err);
	}

	/**
	 * Accept the invitation. No key goes with it: the account's keys already
	 * exist. Once the instance has stored the acceptance, what follows (the
	 * session, the safety code) is best effort (#250).
	 */
	async function accept(e: SubmitEvent) {
		e.preventDefault();
		if (namer && !(await namer.save())) return;
		busy = true;
		acceptError = '';
		try {
			const res = await api.post<InviteAccepted>(`/v1/invites/${seg(token)}/accept`, {});
			done = true;
			clearPendingInvite();
			void showAccepted(res.member_id);
		} catch (err) {
			acceptError = acceptMessage(err);
		} finally {
			busy = false;
		}
	}

	/** Redeem a member invitation from the session already open. */
	async function join() {
		busy = true;
		acceptError = '';
		try {
			await api.post<InviteJoined>(`/v1/invites/${seg(token)}/join`, {});
			done = true;
			await session.refresh().catch(() => {});
		} catch (err) {
			acceptError = acceptMessage(err);
		} finally {
			busy = false;
		}
	}

	async function switchAccount() {
		await session.signOut().catch(() => {});
	}

	/** Stop coming back here after signing in; the email link still works. */
	async function notNow() {
		clearPendingInvite();
		await goto(resolve('/'));
	}
</script>

<svelte:window onhashchange={() => location.hash && load()} />

<svelte:head>
	<title>Invitation · Faro</title>
</svelte:head>

{#if view === 'loading'}
	<p class="muted" role="status">Opening the invitation…</p>
{:else if view === 'ok' && info}
	<h1>
		{done ? 'Invitation accepted' : `You're invited to ${info.instance_name}`}
	</h1>
	{#if info.kind === 'member' && done}
		<section class="card">
			<p>You're now a member of {info.instance_name}.</p>
			<div class="actions">
				<a class="button primary" href={resolve('/')}>Continue</a>
			</div>
		</section>
	{:else if info.kind === 'member'}
		<section class="card">
			<p>
				<strong>{info.inviter_display_name}</strong> invited you to join {info.instance_name}, a
				Faro accountability instance.
			</p>
			{#if !session.loaded}
				<p class="muted" role="status">Checking your sign-in…</p>
			{:else if rightAccount}
				<p>You're signed in as <strong>{info.email}</strong>.</p>
				<p class="muted">The invitation is valid until {date(info.expires_at_ms)}.</p>
				{#if acceptError}<div class="notice error" role="alert"><p>{acceptError}</p></div>{/if}
				<div class="actions">
					<button class="primary" type="button" onclick={join} disabled={busy}>
						{busy ? 'Joining…' : `Join ${info.instance_name}`}
					</button>
				</div>
			{:else if session.user}
				<div class="notice warn">
					<p>
						You're signed in as <strong>{session.user.email}</strong>, but this invitation is for
						<strong>{info.email}</strong>.
					</p>
				</div>
				<div class="actions">
					<button class="secondary" type="button" onclick={switchAccount}>
						Sign out and switch
					</button>
				</div>
			{:else}
				<p>
					To accept, sign in with <strong>{info.email}</strong>. Faro emails you a sign-in link;
					there's no password. Your account is created the first time you sign in.
				</p>
				<p class="muted">The invitation is valid until {date(info.expires_at_ms)}.</p>
				<div class="actions">
					<a class="button primary" href={signinHref}>Sign in with {info.email}</a>
				</div>
			{/if}
		</section>
	{:else if accepted}
		<section class="card">
			<p>
				You accepted <strong>{info.inviter_display_name}</strong>'s invitation. Before you see
				anything, they approve you, after you both compare this safety code.
			</p>
			{#if session.user}
				<ComparePerson
					person={{ id: accepted.member_id, name: accepted.display_name }}
					served={accepted.member_keys}
					viewer={session.user}
				/>
			{/if}
			<div class="actions">
				<a class="button secondary" href={resolve('/supporting')}>People you support</a>
			</div>
		</section>
	{:else if done}
		<section class="card">
			<p>
				You accepted <strong>{info.inviter_display_name}</strong>'s invitation. Before you see
				anything, they approve you, after you both compare a safety code. Find it under People you
				support.
			</p>
			<div class="actions">
				<a class="button primary" href={resolve('/supporting')}>People you support</a>
			</div>
		</section>
	{:else}
		<section class="card">
			<p>
				<strong>{info.inviter_display_name}</strong> invited you to be their accountability ally on
				{info.instance_name}.
			</p>
			<p class="muted">
				As an ally you're told when something needs attention, and you can read what
				{info.inviter_display_name} shares with you after unlocking it with keys only you hold. The people
				who run this server can't read it{#if !platform.isApp}, with one limit: you unlock it in a
					page this server sends you (<a href={resolve('/privacy')}>What this instance can see</a> says
					more){/if}. Valid until {date(info.expires_at_ms)}.
			</p>

			{#if !session.loaded}
				<p class="muted" role="status">Checking your sign-in…</p>
			{:else if !session.user}
				<p>
					First, sign in with <strong>{info.email}</strong>. Come back to this page afterwards; it
					remembers the invitation.
				</p>
				<div class="actions">
					<a class="button primary" href={signinHref}>Sign in with {info.email}</a>
				</div>
			{:else if !rightAccount}
				<div class="notice warn">
					<p>
						You're signed in as <strong>{session.user.email}</strong>, but this invitation is for
						<strong>{info.email}</strong>.
					</p>
				</div>
				<div class="actions">
					<button class="secondary" type="button" onclick={switchAccount}>
						Sign out and switch
					</button>
				</div>
			{:else}
				<UnlockKeys user={session.user}>
					<form onsubmit={accept} novalidate>
						<DisplayName
							bind:this={namer}
							label="Your name"
							hint="{info.inviter_display_name} sees it when approving you."
							onsaved={() => {}}
						/>
						{#if acceptError}<div class="notice error" role="alert"><p>{acceptError}</p></div>{/if}
						<div class="actions">
							<button class="primary" type="submit" disabled={busy}>
								{busy ? 'Accepting…' : `Accept ${info.inviter_display_name}'s invitation`}
							</button>
						</div>
					</form>
				</UnlockKeys>
			{/if}
			<p class="muted small not-now">
				Not ready to decide?
				<button class="link" type="button" onclick={notNow}>Not now</button>
				The link in the email keeps working until {date(info.expires_at_ms)}.
			</p>
		</section>
	{/if}
{:else if view === 'invalid'}
	<h1>This invitation no longer works</h1>
	<section class="card">
		<p>
			Invitations are valid for 7 days and work once. This one has expired, was already used, or the
			link was not copied in full. Ask the person who invited you to send a new one.
		</p>
		<p>If you already have an account, you can <a href={resolve('/signin')}>sign in</a>.</p>
	</section>
{:else if view === 'missing'}
	<h1>Open the link from your invitation</h1>
	<section class="card">
		<p>
			This page opens the invitation in the link you were emailed, and that link is missing here.
			Open it again from the email.
		</p>
	</section>
{:else}
	<h1>Invitation</h1>
	<div class="notice error" role="alert"><p>{error}</p></div>
	<button class="secondary" type="button" onclick={load}>Try again</button>
{/if}

<style>
	h1 {
		margin-bottom: 1rem;
	}

	.not-now {
		margin-top: 1.5rem;
	}
</style>
