<script lang="ts">
	// Where sign-in emails link: /auth/verify#token=….
	//
	// The token is in the fragment, so it never reaches the server's logs or a
	// Referer header. The page takes it out of the address bar (and history)
	// as soon as it loads, and only spends it when the person clicks: some
	// mail filters open links, and run their scripts, to scan them, and
	// would otherwise use up the one-time link before its owner does.
	//
	// A link Faro Ally asked for is refused here (`409 app_sign_in`) and not
	// used up, and the page hands it to the app instead (ALLY-APP.md §8.1).

	import { onMount } from 'svelte';
	import { goto } from '$app/navigation';
	import { resolve } from '$app/paths';
	import { allySignInLink } from '#lib/ally-link.ts';
	import { api, ApiError, describeError } from '#lib/api.ts';
	import { inviteIsFor, pendingInvite } from '#lib/keys/pending-invite.ts';
	import { isRandomToken, tokenFromHash } from '#lib/link-token.ts';
	import { checkProtocol, ProtocolMismatchError } from '#lib/protocol.ts';
	import { takeReturnTo } from '#lib/return-to.ts';
	import { session } from '#lib/session.svelte.ts';
	import type { VerifyResponse, WellKnown } from '#lib/types.ts';

	type State =
		| 'loading'
		| 'missing'
		| 'ready'
		| 'verifying'
		| 'expired'
		| 'closed'
		| 'app'
		| 'protocol'
		| 'error';

	let view = $state<State>('loading');
	let error = $state('');
	let instanceName = $state('');
	/** Why this instance can't be used: it speaks another protocol version. */
	let protocolError = $state('');
	let token = '';
	/** The app's own word for itself, from the instance's `app_sign_in` answer. */
	let appLabel = $state('');
	/** The link for the app: the token stays in memory for it, not in the address bar. */
	let appLink = $state('');

	/** Take the token out of the fragment, and the fragment out of the URL. */
	function readToken() {
		if (protocolError) return;
		if (!location.hash && view !== 'loading') return;
		token = tokenFromHash(location.hash);
		if (location.hash) {
			history.replaceState(history.state, '', location.pathname + location.search);
		}
		error = '';
		view = !token ? 'missing' : isRandomToken(token) ? 'ready' : 'expired';
	}

	onMount(() => {
		readToken();
		api
			.get<WellKnown>('/.well-known/faro')
			.then((w) => {
				instanceName = checkProtocol(w).name;
			})
			.catch((e) => {
				// An instance of another protocol version can't be used: say so now,
				// before a sign-in that would lead to keys this page can't open.
				if (e instanceof ProtocolMismatchError) {
					protocolError = e.message;
					token = '';
					view = 'protocol';
				}
			});
	});

	async function verify() {
		view = 'verifying';
		error = '';
		try {
			const res = await api.post<VerifyResponse>('/v1/auth/magic-link/verify', { token });
			token = '';
			session.signedIn(res.user);
			// Back to the page that asked them to confirm it's them, if any, or
			// else to an invitation for this address they were accepting.
			const back = takeReturnTo();
			const to =
				back === 'delete-account'
					? `${resolve('/settings')}#delete-account`
					: back === 'replace-key'
						? `${resolve('/settings')}#replace-keys`
						: back === 'admin-people'
							? resolve('/admin/people')
							: inviteIsFor(pendingInvite(), res.user.email)
								? resolve('/invite')
								: resolve('/');
			await goto(to, { replaceState: true });
		} catch (e) {
			if (e instanceof ApiError && e.code === 'app_sign_in') {
				// The instance didn't use the link: the app finishes with it.
				const label = (e.body as { label?: unknown } | undefined)?.label;
				appLabel = typeof label === 'string' ? label : '';
				appLink = allySignInLink(location.origin + resolve('/').replace(/\/$/, ''), token);
				view = 'app';
			} else if (e instanceof ApiError && e.code === 'invalid_or_expired_link') {
				token = '';
				view = 'expired';
			} else if (e instanceof ApiError && e.code === 'registration_closed') {
				token = '';
				view = 'closed';
			} else {
				// Network trouble or rate limiting: the link may still be good.
				error = describeError(e);
				view = 'error';
			}
		}
	}
</script>

<!-- A second link opened in the same tab only changes the fragment. -->
<svelte:window onhashchange={readToken} />

<svelte:head>
	<title>Sign in · Faro</title>
</svelte:head>

<h1>Sign in{instanceName ? ` to ${instanceName}` : ''}</h1>

{#if view === 'protocol'}
	<section class="card">
		<h2>This server can't be used</h2>
		<div class="notice error" role="alert"><p>{protocolError}</p></div>
	</section>
{:else if view === 'ready' || view === 'verifying' || view === 'error'}
	<section class="card">
		{#if error}
			<div class="notice error" role="alert">{error}</div>
		{/if}
		<p>You opened a sign-in link. Continue to sign in on this browser.</p>
		<div class="actions">
			<button class="primary" type="button" onclick={verify} disabled={view === 'verifying'}>
				{view === 'verifying' ? 'Signing in…' : view === 'error' ? 'Try again' : 'Sign in'}
			</button>
		</div>
	</section>
{:else if view === 'app'}
	<section class="card">
		<h2>Open this link in Faro Ally</h2>
		<p>This link signs in the Faro Ally app, not this browser.</p>
		{#if appLabel}
			<p>The app calls itself: <strong>{appLabel}</strong></p>
		{/if}
		<div class="actions">
			<a class="button primary" href={appLink}>Open Faro Ally</a>
		</div>
		<p class="muted">
			If the app isn't on this device, copy the link from the email and paste it into Faro Ally.
		</p>
	</section>
{:else if view === 'expired'}
	<section class="card">
		<h2>This link no longer works</h2>
		<p>
			Sign-in links work once, for 15 minutes. This one has expired, was already used, or was not
			copied in full.
		</p>
		<div class="actions">
			<a class="button primary" href={resolve('/signin')}>Get a new link</a>
		</div>
	</section>
{:else if view === 'closed'}
	<section class="card">
		<h2>This instance isn't taking new accounts</h2>
		<p>
			There is no account for this address, and the instance stopped accepting new ones after the
			link was sent. If you were invited, ask the person who invited you to send a new invitation.
		</p>
	</section>
{:else if view === 'missing'}
	<section class="card">
		<h2>Open the link from your email</h2>
		<p>
			This page signs you in from the link in a sign-in email, and that link is missing here. Open
			it again from the email, or ask for a new one.
		</p>
		<div class="actions">
			<a class="button primary" href={resolve('/signin')}>Get a sign-in link</a>
		</div>
	</section>
{/if}
