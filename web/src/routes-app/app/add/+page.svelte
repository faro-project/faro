<script lang="ts">
	// Adding an instance to Faro Ally and signing in to it (ALLY-APP.md §7,
	// §8.1): the person types the instance's address, checks its name, address
	// and identity key, then signs in by email. The email's link opens the app
	// ("Open Faro Ally" on the page it opens), or is pasted here, for an email
	// read on another device or a link handler that fails (ALLY-APP-PLAN.md D6).
	// `?account=` signs in again to an account the app already has. With
	// `&then=delete-account` that sign-in is "Confirm it's you": the person is
	// signed in and deleting their account, which needs a sign-in within the
	// last ten minutes (DeleteAccount.svelte, `confirmSignIn` in app.ts). The
	// page then goes back to that card in Settings. `&then=replace-key` is
	// the same for replacing lost keys (ReplaceKeys.svelte).
	//
	// Like /signin, it never says whether an account exists for an address.
	// App build only (src/routes-app, see vite.config.ts).
	import { onMount, untrack } from 'svelte';
	import { resolve } from '$app/paths';
	import { page } from '$app/state';
	import { ApiError, describeError } from '#lib/api.ts';
	import { protocolProblem } from '#lib/protocol.ts';
	import Icon from '#lib/ui/Icon.svelte';
	import { ally, appHref, commands, on, openAccount, updateAccount } from '#lib/platform/app.ts';
	import type { AppAccount, InstanceProbe, PendingSignIn } from '#lib/platform/types.ts';

	type Step = 'address' | 'confirm' | 'email' | 'sent' | 'already';

	let step = $state<Step>('address');
	let address = $state('');
	let probe = $state<InstanceProbe | null>(null);
	let account = $state<AppAccount | null>(null);
	let email = $state('');
	let pending = $state<PendingSignIn | null>(null);
	let link = $state('');
	let busy = $state(false);
	let error = $state('');
	let fieldError = $state('');
	let finishing = false;

	const TOO_OLD =
		'This instance runs a version of Faro that is too old for Faro Ally. Ask its admin to update it.';

	function words(e: unknown, known: Record<string, string>): string {
		return (e instanceof ApiError && known[e.code]) || describeError(e);
	}

	/** Start over for `?account=`, or with a new address. */
	function begin(id: string | null) {
		error = '';
		fieldError = '';
		pending = null;
		link = '';
		const existing = id ? (ally.list?.accounts.find((a) => a.id === id) ?? null) : null;
		account = existing;
		probe = null;
		email = page.url.searchParams.get('email') ?? existing?.user?.email ?? '';
		if (!existing) {
			// An invitation link named an instance the app doesn't have yet:
			// its address is filled in, and still confirmed by the person.
			address = page.url.searchParams.get('instance') ?? address;
			step = 'address';
			return;
		}
		step = 'email';
		if (existing.problem === 'instance_too_old') error = TOO_OLD;
		// A sign-in already under way for it: wait for that link.
		commands
			.signinPending()
			.then((list) => {
				const p = list.find((s) => s.account === existing.id && s.expires_at_ms > Date.now());
				if (p && account?.id === existing.id) {
					pending = p;
					email = p.email;
					step = 'sent';
				}
			})
			.catch(() => {});
	}

	let param = $derived(page.url.searchParams.get('account'));
	/** Signing in again to confirm it's them: to delete the account, or replace a lost key. */
	let then = $derived(page.url.searchParams.get('then'));
	let confirming = $derived(
		(then === 'delete-account' || then === 'replace-key') && account?.signed_in === true
	);
	let settingsHash = $derived<`#${string}`>(
		then === 'replace-key' ? '#replace-keys' : '#delete-account'
	);
	let settingsHref = $derived(`${resolve('/settings')}${settingsHash}`);
	$effect(() => {
		const id = param;
		untrack(() => begin(id));
	});

	onMount(() => {
		const offs = [
			on('signin-finished', (p) => {
				if (account && p.account === account.id) void finished(account.id);
			}),
			on('signin-failed', (e) => {
				if (step === 'sent') error = FINISH_ERRORS[e.code] ?? `${e.message} (${e.code})`;
			})
		];
		return () => {
			for (const off of offs) void off.then((f) => f());
		};
	});

	const PROBE_ERRORS: Record<string, string> = {
		invalid_url:
			"That isn't an address Faro Ally can use. Enter it as your browser shows it, like faro.example.org.",
		not_https: 'Faro Ally only connects to an instance over https.',
		unreachable: "Faro Ally couldn't reach that address. Check it, and that this device is online.",
		not_faro: "There's no Faro instance at that address."
	};

	async function find(e: SubmitEvent) {
		e.preventDefault();
		error = '';
		fieldError = '';
		let url = address.trim();
		if (!url) {
			fieldError = "Enter your instance's address.";
			return;
		}
		if (!/^[a-z][a-z0-9+.-]*:\/\//i.test(url)) url = `https://${url}`;
		busy = true;
		try {
			const p = await commands.instanceProbe(url);
			if (!p.supported) {
				error = TOO_OLD;
				return;
			}
			// An instance of another protocol version stores keys this app can't use.
			const protocol = protocolProblem(p.protocol);
			if (protocol) {
				error = protocol;
				return;
			}
			probe = p;
			step = 'confirm';
		} catch (err) {
			fieldError = words(err, PROBE_ERRORS);
		} finally {
			busy = false;
		}
	}

	async function add() {
		if (!probe) return;
		error = '';
		busy = true;
		try {
			const a = await commands.accountAdd(probe.instance_url, probe.instance_id);
			updateAccount(a);
			account = a;
			if (a.user && !email) email = a.user.email;
			step = a.signed_in && !a.problem ? 'already' : 'email';
		} catch (err) {
			error = words(err, {
				instance_changed:
					'The instance answered differently a moment ago. Check the address and start again.'
			});
			step = 'address';
		} finally {
			busy = false;
		}
	}

	async function send(e?: SubmitEvent) {
		e?.preventDefault();
		if (!account) return;
		error = '';
		fieldError = '';
		const to = email.trim();
		if (!/^[^\s@]+@[^\s@]+$/.test(to)) {
			fieldError = 'Enter your email address.';
			return;
		}
		busy = true;
		try {
			pending = await commands.signinStart(account.id, to);
			step = 'sent';
		} catch (err) {
			error = words(err, { invalid_email: 'The server could not read this email address.' });
		} finally {
			busy = false;
		}
	}

	const FINISH_ERRORS: Record<string, string> = {
		no_pending_sign_in: "There's no sign-in waiting for this link here. Ask for a new link.",
		wrong_instance: 'That link is for a different instance.',
		invalid_or_expired_link:
			'That link no longer works. Sign-in links work once, for 15 minutes. Ask for a new one.',
		registration_closed:
			"There is no account for this address, and the instance isn't taking new ones. If you were invited, ask for a new invitation."
	};

	async function finish(e: SubmitEvent) {
		e.preventDefault();
		error = '';
		fieldError = '';
		if (!link.trim()) {
			fieldError = 'Paste the link from the email.';
			return;
		}
		busy = true;
		try {
			const a = await commands.signinFinish(link.trim());
			link = '';
			await finished(a.id);
		} catch (err) {
			fieldError = words(err, FINISH_ERRORS);
			busy = false;
		}
	}

	/** Signed in: open the account (its keys locked, its pages loaded). */
	async function finished(id: string) {
		if (finishing) return;
		finishing = true;
		busy = true;
		try {
			if (confirming) await openAccount(id, '/settings', { hash: settingsHash });
			else await openAccount(id, '/', { seen: true });
		} catch (err) {
			finishing = false;
			busy = false;
			error = describeError(err);
		}
	}

	async function differentAddress() {
		if (account) await commands.signinCancel(account.id).catch(() => {});
		pending = null;
		error = '';
		step = 'email';
	}
</script>

<svelte:head>
	<title>{confirming ? "Confirm it's you" : 'Add an instance'} · Faro Ally</title>
</svelte:head>

<div class="app-page">
	{#if confirming}
		<p><a class="back" href={settingsHref}><Icon name="arrow-left" /> Settings</a></p>
		<h1>Confirm it's you</h1>
		<p class="muted">
			{then === 'replace-key' ? 'Replacing your keys' : 'Deleting your account'} needs a sign-in from
			the last 10 minutes. Sign in again here, and Faro Ally takes you back to Settings to finish.
		</p>
	{:else}
		<p><a class="back" href={appHref('/app')}><Icon name="arrow-left" /> Accounts</a></p>
		<h1>{account ? 'Sign in' : 'Add an instance'}</h1>
	{/if}

	{#if account && step !== 'address' && step !== 'confirm'}
		<!-- The instance's own name, labelled as its. -->
		<dl class="facts">
			<dt>Instance</dt>
			<dd>{account.instance_name}</dd>
			<dt>Address</dt>
			<dd class="mono">{account.instance_url}</dd>
		</dl>
	{/if}

	{#if error}
		<div class="notice error" role="alert"><p>{error}</p></div>
	{/if}

	{#if step === 'address'}
		<form class="card" onsubmit={find} novalidate>
			<p>
				Enter the address of the Faro instance you use, as your browser shows it. Ask the person who
				invited you if you're not sure.
			</p>
			<div class="field">
				<label for="add-address">Instance address</label>
				<input
					id="add-address"
					type="url"
					inputmode="url"
					autocapitalize="off"
					autocomplete="url"
					spellcheck="false"
					placeholder="faro.example.org"
					bind:value={address}
					aria-invalid={fieldError ? 'true' : undefined}
					aria-describedby={fieldError ? 'add-address-error' : undefined}
				/>
				{#if fieldError}
					<span class="field-error" id="add-address-error">{fieldError}</span>
				{/if}
			</div>
			<div class="actions">
				<button class="primary" type="submit" disabled={busy}>
					{busy ? 'Looking…' : 'Continue'}
				</button>
			</div>
		</form>
	{:else if step === 'confirm' && probe}
		<section class="card">
			<h2>Is this your instance?</h2>
			<dl class="facts">
				<dt>Its name</dt>
				<dd>{probe.instance_name}</dd>
				<dt>Address</dt>
				<dd class="mono">{probe.instance_url}</dd>
				<dt>Identity key</dt>
				<dd class="mono">{probe.identity_key_id}</dd>
			</dl>
			<p class="muted">
				The name is the one the instance gives itself. Faro Ally remembers this instance's identity
				key, and stops using the account if the key ever changes.
			</p>
			<div class="actions">
				<button class="primary" type="button" onclick={add} disabled={busy}>
					{busy ? 'Adding…' : 'Add this instance'}
				</button>
				<button class="secondary" type="button" onclick={() => (step = 'address')} disabled={busy}>
					Back
				</button>
			</div>
		</section>
	{:else if step === 'already' && account}
		<section class="card">
			<h2>You're already signed in here</h2>
			<p>Faro Ally already has this instance, signed in as {account.user?.email ?? 'you'}.</p>
			<div class="actions">
				<button
					class="primary"
					type="button"
					onclick={() => account && finished(account.id)}
					disabled={busy}
				>
					Open
				</button>
			</div>
		</section>
	{:else if step === 'email' && account}
		{#if account.problem !== 'instance_too_old'}
			<form class="card" onsubmit={send} novalidate>
				<p>Enter your email address and we'll send you a link to sign in. There's no password.</p>
				<div class="field">
					<label for="add-email">Email address</label>
					<input
						id="add-email"
						type="email"
						autocapitalize="off"
						autocomplete="email"
						readonly={confirming}
						bind:value={email}
						aria-invalid={fieldError ? 'true' : undefined}
						aria-describedby={fieldError ? 'add-email-error' : undefined}
					/>
					{#if fieldError}
						<span class="field-error" id="add-email-error">{fieldError}</span>
					{/if}
				</div>
				<div class="actions">
					<button class="primary" type="submit" disabled={busy}>
						{busy ? 'Sending…' : 'Email me a sign-in link'}
					</button>
				</div>
			</form>
		{/if}
	{:else if step === 'sent' && account && pending}
		<section class="card" aria-live="polite">
			<h2>Check your email</h2>
			<p>
				If <strong>{pending.email}</strong> can sign in here, a sign-in link is on its way. Open the
				link on this device and choose <strong>Open Faro Ally</strong>, or paste the link here. It
				works once, for 15 minutes.
			</p>
			<form onsubmit={finish} novalidate>
				<div class="field">
					<label for="add-link">Sign-in link</label>
					<input
						id="add-link"
						type="url"
						inputmode="url"
						autocapitalize="off"
						autocomplete="off"
						spellcheck="false"
						bind:value={link}
						aria-invalid={fieldError ? 'true' : undefined}
						aria-describedby={fieldError ? 'add-link-error' : undefined}
					/>
					{#if fieldError}
						<span class="field-error" id="add-link-error">{fieldError}</span>
					{/if}
				</div>
				<div class="actions">
					<button class="primary" type="submit" disabled={busy}>
						{busy ? 'Signing in…' : 'Sign in'}
					</button>
				</div>
			</form>
			<p class="muted">
				Nothing after a few minutes? Check the spam folder, and that the address is the one you were
				invited with. Your instance's admin can check that email is working.
			</p>
			<div class="actions">
				<button class="secondary" type="button" onclick={() => send()} disabled={busy}>
					Send another link
				</button>
				{#if !confirming}
					<button class="link" type="button" onclick={differentAddress} disabled={busy}>
						Use a different address
					</button>
				{/if}
			</div>
		</section>
	{/if}
</div>

<style>
	/* Fingers, not pointers: every control here is at least 44px tall. */
	.app-page :global(button:not(.link)),
	.app-page :global(.button),
	.app-page :global(input) {
		min-height: 44px;
	}

	.app-page :global(button.link),
	.back {
		min-height: 44px;
		display: inline-flex;
		align-items: center;
	}
</style>
