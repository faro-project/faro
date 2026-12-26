<script lang="ts">
	// Where invitations link: /invite#token=…, and for a link the member sent
	// themself /invite#token=…&s=…&m=… (docs/PROTOCOL.md §5.3).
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
	// * With the member's own part in the link, the page first checks that the
	//   instance serves the member's key the link names. If not, it stops and
	//   takes the acceptance back. Then
	//   it proves this account's key to the member, and asks whether the
	//   member sent the link themself. A yes takes the place of the comparison
	//   (keys/invite-accept.ts decides what is shown).
	//
	// The token, `s` and `m` leave the address bar as soon as the page loads.
	// They are kept in localStorage across the sign-in (see pending-invite.ts).
	// `s` is never sent anywhere.

	import { platform } from '#platform';
	import { onMount } from 'svelte';
	import { goto } from '$app/navigation';
	import { resolve } from '$app/paths';
	import { api, ApiError, describeError, seg } from '#lib/api.ts';
	import { date } from '#lib/format.ts';
	import { instance } from '#lib/instance.svelte.ts';
	import { parseInviteFragment, type InvitePrivate } from '#lib/invite-link.ts';
	import { endorsements } from '#lib/keys/endorsements.svelte.ts';
	import {
		acceptStep,
		checkInviter,
		makeInviteProof,
		withdrawAcceptance,
		type AcceptState
	} from '#lib/keys/invite-accept.ts';
	import { keyring } from '#lib/keys/keyring.svelte.ts';
	import { CompareError } from '#lib/keys/person.ts';
	import { quotedName } from '#lib/quoted-name.ts';
	import { isRandomToken } from '#lib/link-token.ts';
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
	/** What the member's own link added to the token, if it was one. */
	let own = $state.raw<InvitePrivate | null>(null);

	// Ally acceptance.
	let namer = $state<ReturnType<typeof DisplayName> | null>(null);
	let busy = $state(false);
	let acceptError = $state('');
	/** Set once the instance stored the acceptance, whatever fails after. */
	let done = $state(false);
	let accepted = $state<SupportedMember | null>(null);
	let memberId = '';

	// After accepting from a link the member sent themself.
	let inviter = $state<AcceptState['inviter']>('checking');
	let proof = $state<AcceptState['proof']>('sending');
	/** This account's endorsement of the member's key is signed. */
	let verified = $state(false);
	let answer = $state<AcceptState['answer']>(null);
	let choice = $state<'yes' | 'no' | 'unsure' | null>(null);
	let answerError = $state('');
	/** Taking the acceptance back after a mismatch. */
	let withdrawal = $state<'under way' | 'withdrawn' | 'failed'>('under way');
	let step = $derived(acceptStep({ private: !!own, inviter, proof, verified, answer }));

	/** The inviter's name, which is the server's word, for the sentences that ask or warn. */
	let who = $derived(quotedName(info?.inviter_display_name ?? ''));

	async function load() {
		// Keep the link's secrets out of the address bar (and history), but in
		// memory so "Try again" still has them.
		if (location.hash) {
			({ token, own } = parseInviteFragment(location.hash));
			// Another link opened in this tab starts again: nothing found out
			// about the last one counts for it.
			done = false;
			accepted = null;
			memberId = '';
			inviter = 'checking';
			proof = 'sending';
			verified = false;
			answer = null;
			choice = null;
			acceptError = '';
			answerError = '';
			withdrawal = 'under way';
			history.replaceState(history.state, '', location.pathname + location.search);
		}
		if (!token) {
			const kept = pendingInvite();
			token = kept?.token ?? '';
			own = kept?.own ?? null;
		}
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
			if (info.kind === 'ally') savePendingInvite(token, info.email, 'ally', own);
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

	async function showAccepted() {
		inviter = 'checking';
		await session.refresh().catch(() => {});
		try {
			const members = await api.get<SupportedMember[]>('/v1/ally/members');
			accepted = members.find((m) => m.member_id === memberId) ?? null;
		} catch {
			// The page links to People you support, which shows the code too.
		}
		if (own) await checkLink(own);
	}

	/**
	 * The member sent this link with their key and a secret in it: check the
	 * key the instance serves for them, and only then prove this account's.
	 */
	async function checkLink(link: InvitePrivate) {
		const inst = instance.info?.instance_id;
		if (!accepted || !inst) {
			inviter = 'failed';
			return;
		}
		inviter = checkInviter(inst, memberId, link, accepted.member_keys);
		if (inviter === 'mismatch') await withdraw();
		if (inviter !== 'match') return;
		const keys = keyring.for(session.user?.id);
		try {
			if (!keys) throw new Error('the keys are locked');
			await endorsements.load(keys.userId).catch(() => {});
			verified = endorsements.status(inst, keys, memberId, accepted.member_keys) === 'verified';
			await api.put(
				`/v1/ally/members/${seg(memberId)}/link-proof`,
				makeInviteProof(keys, inst, memberId, link)
			);
			proof = 'stored';
		} catch {
			// An older instance, say. The two compare the safety code instead.
			proof = 'failed';
		}
	}

	/** After a mismatch: don't stay waiting for approval by someone unknown. */
	async function withdraw() {
		withdrawal = 'under way';
		withdrawal = await withdrawAcceptance(() => api.delete(`/v1/ally/members/${seg(memberId)}`));
		await session.refresh().catch(() => {});
	}

	/** The answer to whether the member sent the link themself. */
	async function answerSent(e: SubmitEvent) {
		e.preventDefault();
		if (!choice) return;
		if (choice !== 'yes') {
			answer = choice;
			return;
		}
		const keys = keyring.for(session.user?.id);
		const inst = instance.info?.instance_id;
		if (!keys || !inst || !accepted || !own) return;
		busy = true;
		answerError = '';
		try {
			// `own.m`, the key in the link: refused if another one is served.
			await endorsements.endorse(keys, inst, memberId, accepted.member_keys, own.m);
			answer = 'yes';
			verified = true;
		} catch (err) {
			answerError = err instanceof CompareError ? err.message : describeError(err);
		} finally {
			busy = false;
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
			memberId = res.member_id;
			void showAccepted();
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

	/** Stop coming back here after signing in; the invitation link still works. */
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
		{done && own && step === 'stop'
			? 'Stop here'
			: done
				? 'Invitation accepted'
				: `You're invited to ${info.instance_name}`}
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
	{:else if done && own && step === 'stop'}
		<section class="card">
			<div class="notice error" role="alert">
				<p>
					<strong>
						This link doesn't match the keys this server lists for {who}.
					</strong>
					The link you opened names one set of keys, and the server gave you another.
				</p>
			</div>
			<p>
				Don't go on. Tell {who}, in person or on a call, that the link they sent didn't match. This
				also happens if they replaced their keys after sending the link; either way, ask them for a
				new invitation. Until you two know why, don't trust anything this server shows you as
				theirs. Nothing was signed or sent with your keys.
			</p>
			{#if withdrawal === 'withdrawn'}
				<p role="status">
					Your acceptance was withdrawn, so you're no longer waiting for {who} to approve you.
				</p>
			{:else if withdrawal === 'failed'}
				<div class="notice warn" role="alert">
					<p>
						Your acceptance couldn't be withdrawn just now, so {who} may still see you waiting for approval.
					</p>
				</div>
				<div class="actions">
					<button class="secondary" type="button" onclick={withdraw}>Try to withdraw again</button>
				</div>
			{:else}
				<p class="muted" role="status">Withdrawing your acceptance…</p>
			{/if}
		</section>
	{:else if done && own && step === 'checking'}
		<section class="card">
			<p class="muted" role="status">Checking the link…</p>
		</section>
	{:else if done && own && step === 'retry'}
		<section class="card">
			<p>
				You accepted <strong>{info.inviter_display_name}</strong>'s invitation, but the link
				couldn't be checked just now.
			</p>
			<div class="actions">
				<button class="primary" type="button" onclick={showAccepted}>Check again</button>
			</div>
		</section>
	{:else if done && own && step === 'ask' && session.user}
		<section class="card">
			<p>You accepted <strong>{info.inviter_display_name}</strong>'s invitation. One question:</p>
			<UnlockKeys user={session.user}>
				<form onsubmit={answerSent}>
					<fieldset class="choices">
						<legend>Did {who} send you this link themself?</legend>
						<p class="muted small">
							That means {who} sent it in a message, or showed you a code to scan. It's about the invitation
							link you opened first, not the email you got to sign in.
						</p>
						<label class="check">
							<input type="radio" name="sent" value="yes" bind:group={choice} />
							Yes, {who} sent it to me in a message, or showed me the code
						</label>
						<label class="check">
							<input type="radio" name="sent" value="no" bind:group={choice} />
							No, it came in an email, even one with the name {who} on it, or some other way
						</label>
						<label class="check">
							<input type="radio" name="sent" value="unsure" bind:group={choice} />
							I'm not sure
						</label>
					</fieldset>
					<p class="muted small">
						Why ask? Whoever runs this server could send you a link of their own that names the
						wrong keys. They can't do that to a link {who} gave you. If you're not sure, say so: you compare
						a safety code instead.
					</p>
					{#if answerError}<div class="notice error" role="alert"><p>{answerError}</p></div>{/if}
					<div class="actions">
						<button class="primary" type="submit" disabled={!choice || busy}>
							{busy ? 'Saving…' : 'Continue'}
						</button>
					</div>
				</form>
			</UnlockKeys>
		</section>
	{:else if done && own && step === 'settled'}
		<section class="card">
			<p>
				You're done, and there is nothing to compare. <strong>{info.inviter_display_name}</strong> approves
				you next. Faro emails you when they do, and then you can see what they share.
			</p>
			<div class="actions">
				<a class="button secondary" href={resolve('/supporting')}>People you support</a>
			</div>
		</section>
	{:else if accepted}
		<section class="card">
			{#if own && proof === 'failed'}
				<div class="notice info">
					<p>
						This server didn't take the proof from your link, so the two of you compare a safety
						code instead.
					</p>
				</div>
			{/if}
			{#if own && proof === 'stored'}
				<p>
					You accepted <strong>{info.inviter_display_name}</strong>'s invitation. They approve you
					next, and they may do it without this safety code, because the link proved your keys to
					them. It didn't prove theirs to you: until the two of you compare the code, what you see
					of {info.inviter_display_name}
					stays unconfirmed.
				</p>
			{:else}
				<p>
					You accepted <strong>{info.inviter_display_name}</strong>'s invitation. Before you see
					anything, they approve you, after you both compare this safety code.
				</p>
			{/if}
			{#if session.user}
				<ComparePerson
					person={{ id: accepted.member_id, name: accepted.display_name }}
					served={accepted.member_keys}
					viewer={session.user}
				/>
				{#if own && proof === 'stored'}
					<p class="muted small">
						{info.inviter_display_name} finds the code on their Allies page: under “Compare the safety
						code instead” while you wait, and under “Safety code” beside your name once they have approved
						you.
					</p>
				{/if}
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
				Your invitation link keeps working until {date(info.expires_at_ms)}.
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
			This page opens the invitation in the link you were sent, and that link is missing here. Open
			it again from the message or email it came in.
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

	.choices {
		display: grid;
		gap: 0.6rem;
	}

	.choices p {
		margin: 0;
	}

	.not-now {
		margin-top: 1.5rem;
	}
</style>
