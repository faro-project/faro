<script lang="ts">
	// Email sign-in (docs/ARCHITECTURE.md §9 "Authentication"): ask for a
	// one-time link, which arrives by email and opens /auth/verify.
	//
	// The server answers the same way whether or not the address has an
	// account (or may create one), and so does this page: it never says
	// whether an account exists.

	import { onMount } from 'svelte';
	import { resolve } from '$app/paths';
	import BrandMark from '#lib/ui/BrandMark.svelte';
	import OperatorNote from '#lib/ui/OperatorNote.svelte';
	import SupportContact from '#lib/ui/SupportContact.svelte';
	import { api, ApiError, describeError } from '#lib/api.ts';
	import { branding } from '#lib/branding.svelte.ts';
	import { checkProtocol, ProtocolMismatchError } from '#lib/protocol.ts';
	import { session } from '#lib/session.svelte.ts';
	import type { MagicLinkResponse, WellKnown } from '#lib/types.ts';

	let email = $state('');
	let sentTo = $state('');
	let busy = $state(false);
	let error = $state('');
	let fieldError = $state('');
	let instanceName = $state('');
	/** Why this instance can't be used: it speaks another protocol version. */
	let protocolError = $state('');

	onMount(() => {
		// The invitation page passes the invited address along.
		email = new URLSearchParams(location.search).get('email') ?? '';
		void session.refresh().catch(() => {});
		void branding.load().catch(() => {});
		api
			.get<WellKnown>('/.well-known/faro')
			.then((w) => (instanceName = checkProtocol(w).name))
			.catch((e) => {
				if (e instanceof ProtocolMismatchError) protocolError = e.message;
			});
	});

	async function send(e?: SubmitEvent) {
		e?.preventDefault();
		error = '';
		fieldError = '';
		const address = email.trim();
		if (!/^[^\s@]+@[^\s@]+$/.test(address)) {
			fieldError = 'Enter your email address.';
			return;
		}
		busy = true;
		try {
			await api.post<MagicLinkResponse>('/v1/auth/magic-link', { email: address });
			sentTo = address;
		} catch (err) {
			if (err instanceof ApiError && err.code === 'invalid_email') {
				fieldError = 'The server could not read this email address.';
			} else {
				error = describeError(err);
			}
		} finally {
			busy = false;
		}
	}

	function differentAddress() {
		sentTo = '';
		error = '';
	}

	async function signOut() {
		try {
			await session.signOut();
		} catch (err) {
			error = describeError(err);
		}
	}
</script>

<svelte:head>
	<title>Sign in · Faro</title>
</svelte:head>

<div class="brand-mark">
	<BrandMark size="large" logo={branding.info?.logo} name={branding.info?.instance_name} />
</div>

<h1>Sign in{instanceName ? ` to ${instanceName}` : ''}</h1>

{#if !session.user}
	<!-- The instance's own welcome line: labelled, quiet page chrome. -->
	<OperatorNote text={branding.info?.welcome} />
{/if}

{#if error}
	<div class="notice error" role="alert">{error}</div>
{/if}

{#if protocolError}
	<section class="card">
		<h2>This server can't be used</h2>
		<div class="notice error" role="alert"><p>{protocolError}</p></div>
	</section>
{:else if session.user}
	<section class="card">
		<h2>You are signed in</h2>
		<p>
			This browser is signed in as <strong>{session.user.display_name}</strong>
			({session.user.email}).
		</p>
		<div class="actions">
			<a class="button primary" href={resolve('/')}>Continue</a>
			<button class="secondary" type="button" onclick={signOut}>Sign out</button>
		</div>
	</section>
{:else if sentTo}
	<section class="card" aria-live="polite">
		<h2>Check your email</h2>
		<p>
			If <strong>{sentTo}</strong> can sign in here, a sign-in link is on its way. Open it on the device
			where you want to be signed in. It works once, for 15 minutes.
		</p>
		<p class="muted">
			Nothing after a few minutes? Check the spam folder, and that the address is the one you were
			invited with. Your instance's admin can check that email is working.
		</p>
		<div class="actions">
			<button class="secondary" type="button" onclick={() => send()} disabled={busy}>
				{busy ? 'Sending…' : 'Send another link'}
			</button>
			<button class="link" type="button" onclick={differentAddress}>Use a different address</button>
		</div>
	</section>
{:else}
	<form class="card" onsubmit={send} novalidate>
		<p>Enter your email address and we'll send you a link to sign in. There's no password.</p>
		<div class="field">
			<label for="signin-email">Email address</label>
			<input
				id="signin-email"
				type="email"
				bind:value={email}
				autocomplete="email"
				aria-invalid={fieldError ? 'true' : undefined}
				aria-describedby={fieldError ? 'signin-email-error' : undefined}
			/>
			{#if fieldError}
				<span class="field-error" id="signin-email-error">{fieldError}</span>
			{/if}
		</div>
		<div class="actions">
			<button class="primary" type="submit" disabled={busy}>
				{busy ? 'Sending…' : 'Email me a sign-in link'}
			</button>
		</div>
	</form>
{/if}

{#if !session.user && branding.info?.support}
	<p class="support muted">
		<SupportContact contact={branding.info.support} />
	</p>
{/if}

<style>
	.brand-mark {
		display: flex;
		justify-content: center;
		margin: 0.25rem 0 2rem;
	}

	.support {
		margin-top: 1.5rem;
		font-size: 0.87rem;
	}
</style>
