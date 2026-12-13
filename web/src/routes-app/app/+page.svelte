<script lang="ts">
	// Faro Ally's accounts (ALLY-APP.md §7, ALLY-APP-PLAN.md §6): each
	// instance the app has an account on, who is signed in there and what is
	// new, without unlocking anything. The counts come from the app's core,
	// which polls `GET /v1/ally/summary`: metadata, nothing decrypted. The
	// window shows one account at a time (D5): opening another locks the keys
	// and reloads the pages for it.
	//
	// App build only (src/routes-app, see vite.config.ts). The instance's name
	// and address are its own text, shown as text and labelled as its.
	import { onMount } from 'svelte';
	import { ApiError, describeError } from '#lib/api.ts';
	import { ago } from '#lib/format.ts';
	import {
		ally,
		appHref,
		commands,
		openAccount,
		platform,
		updateAccount
	} from '#lib/platform/app.ts';
	import type { AppAccount } from '#lib/platform/types.ts';

	let errors = $state<Record<string, string>>({});
	let busy = $state('');
	let removing = $state('');
	let checking = $state(false);
	let checkError = $state('');
	let openAtLogin = $state<boolean | null>(null);
	let loginError = $state('');

	let accounts = $derived(ally.list?.accounts ?? []);
	let desktop = $derived(!!ally.info && !ally.info.mobile);

	onMount(() => {
		commands
			.settingsGet()
			.then((s) => (openAtLogin = s.open_at_login))
			.catch(() => {});
	});

	function fail(a: AppAccount, e: unknown, words: Record<string, string> = {}) {
		const code = e instanceof ApiError ? e.code : '';
		errors[a.id] = words[code] ?? describeError(e);
	}

	async function act(a: AppAccount, run: () => Promise<unknown>, words?: Record<string, string>) {
		busy = a.id;
		errors[a.id] = '';
		try {
			await run();
		} catch (e) {
			fail(a, e, words);
		} finally {
			busy = '';
		}
	}

	const open = (a: AppAccount) => act(a, () => openAccount(a.id, '/', { seen: true }));

	const remove = (a: AppAccount) =>
		act(a, async () => {
			await commands.accountRemove(a.id);
			removing = '';
			// `accounts-changed` follows; don't show it until then.
			if (ally.list) {
				ally.list = { ...ally.list, accounts: ally.list.accounts.filter((x) => x.id !== a.id) };
			}
		});

	const setNotifications = (a: AppAccount, on: boolean) =>
		act(a, async () => updateAccount(await commands.accountSetNotifications(a.id, on)));

	const PUSH_ERRORS: Record<string, string> = {
		permission_denied:
			"This phone doesn't let Faro Ally show notifications. Allow them in the phone's settings, then try again.",
		relay_unreachable: "The push relay couldn't be reached. Try again later.",
		push_unavailable: "This instance doesn't send push notifications.",
		no_play_services:
			'This phone has no Google Play services, which push notifications on Android need. Email alerts keep working.',
		no_push_address: "This phone couldn't get a push address. Try again later."
	};

	const setPush = (a: AppAccount, on: boolean) =>
		act(
			a,
			async () =>
				updateAccount(await (on ? commands.pushEnable(a.id) : commands.pushDisable(a.id))),
			PUSH_ERRORS
		);

	async function checkNow() {
		checking = true;
		checkError = '';
		try {
			ally.summaries = await commands.summaryRefresh();
		} catch (e) {
			checkError = describeError(e);
		} finally {
			checking = false;
		}
	}

	async function setOpenAtLogin(on: boolean) {
		loginError = '';
		try {
			openAtLogin = (await commands.settingsSet(on)).open_at_login;
		} catch (e) {
			loginError = describeError(e);
		}
	}

	function webSite(a: AppAccount) {
		platform.openExternal(a.instance_url).catch((e) => fail(a, e));
	}

	/** The members with something new, and how much. */
	function news(a: AppAccount) {
		return (ally.summaryFor(a.id)?.members ?? []).filter((m) => m.urgent > 0 || m.normal > 0);
	}
</script>

<svelte:head>
	<title>Accounts · Faro Ally</title>
</svelte:head>

<div class="app-page">
	<div class="page-head">
		<h1>Accounts</h1>
		<p>The Faro instances this app signs in to, and what's new on each.</p>
	</div>

	<div class="actions top">
		<a class="button primary" href={appHref('/app/add')}>Add an instance</a>
		{#if accounts.some((a) => a.signed_in && !a.problem)}
			<button class="secondary" type="button" onclick={checkNow} disabled={checking}>
				{checking ? 'Checking…' : 'Check now'}
			</button>
		{/if}
	</div>
	{#if checkError}<div class="notice error" role="alert"><p>{checkError}</p></div>{/if}

	{#if ally.list && accounts.length === 0}
		<section class="card">
			<h2>No accounts yet</h2>
			<p>
				Add the Faro instance you use as an ally. You sign in with your email address, as on the
				web, and your passphrase stays the one you already have.
			</p>
		</section>
	{/if}

	{#each accounts as a (a.id)}
		{@const summary = ally.summaryFor(a.id)}
		{@const usable = a.signed_in && !a.problem}
		<section class="card" aria-labelledby="name-{a.id}">
			<span class="eyebrow">Instance</span>
			<div class="head">
				<h2 id="name-{a.id}">{a.instance_name}</h2>
				{#if a.id === ally.list?.active}<span class="chip good">Open now</span>{/if}
			</div>
			<p class="mono muted address">{a.instance_url}</p>

			{#if a.problem === 'identity_changed'}
				<div class="notice error" role="alert">
					<p>
						<strong>This instance's identity has changed since you added it.</strong>
						Faro Ally has stopped using this account: it sends nothing to the instance and reads nothing
						from it. The instance may have been moved or rebuilt, or someone else may be answering at
						its address. Ask its admin what happened. If they confirm a move or a rebuild, remove the
						account here and add the instance again.
					</p>
				</div>
			{:else if a.problem === 'instance_too_old'}
				<div class="notice warn" role="status">
					<p>
						This instance runs a version of Faro that is too old for Faro Ally. Ask its admin to
						update it. Until then, use it on the web.
					</p>
				</div>
			{/if}

			{#if !a.problem}
				<dl class="facts">
					<dt>Signed in as</dt>
					<dd>
						{#if a.signed_in && a.user}
							{a.user.display_name} <span class="mono muted">({a.user.email})</span>
						{:else}
							Not signed in
						{/if}
					</dd>
				</dl>
			{/if}

			{#if usable}
				<h3>What's new</h3>
				{#if !summary}
					<p class="muted">Not checked yet.</p>
				{:else}
					{#if news(a).length === 0}
						<p class="muted">Nothing new since you last opened it.</p>
					{:else}
						<ul class="rows">
							{#each news(a) as m (m.member_id)}
								<li>
									<div class="row-title">
										<strong>{m.is_self ? 'You' : m.display_name}</strong>
										{#if m.urgent > 0}<span class="chip urgent">{m.urgent} urgent</span>{/if}
										{#if m.normal > 0}<span class="chip normal">{m.normal} new</span>{/if}
									</div>
								</li>
							{/each}
						</ul>
					{/if}
					<p class="muted small checked">
						{summary.ok
							? `Checked ${ago(summary.checked_at_ms)}.`
							: `Couldn't check just now. These are from ${ago(summary.checked_at_ms)}.`}
					</p>
				{/if}
			{/if}

			<div class="actions">
				{#if a.problem === 'instance_too_old'}
					<button class="secondary" type="button" onclick={() => webSite(a)}>
						Open on the web
					</button>
				{:else if usable}
					<button class="primary" type="button" onclick={() => open(a)} disabled={busy === a.id}>
						Open
					</button>
				{:else if !a.problem}
					<a class="button primary" href="{appHref('/app/add')}?account={encodeURIComponent(a.id)}">
						Sign in again
					</a>
				{/if}
				<button
					class="secondary"
					type="button"
					onclick={() => (removing = removing === a.id ? '' : a.id)}
					disabled={busy === a.id}
				>
					Remove
				</button>
			</div>

			{#if removing === a.id}
				<div class="notice warn" role="status">
					<p>
						Remove this account from Faro Ally? The app signs out on the instance and forgets what
						it kept for the account, including which safety codes you checked. Your account on the
						instance stays as it is.
					</p>
					<div class="actions">
						<button class="danger" type="button" onclick={() => remove(a)} disabled={busy === a.id}>
							{busy === a.id ? 'Removing…' : 'Remove'}
						</button>
						<button class="secondary" type="button" onclick={() => (removing = '')}>Cancel</button>
					</div>
				</div>
			{/if}

			{#if usable && desktop}
				<label class="check switch">
					<input
						type="checkbox"
						checked={a.notifications}
						disabled={busy === a.id}
						onchange={(e) => setNotifications(a, e.currentTarget.checked)}
					/>
					Notify me on this computer when something new arrives
				</label>
			{/if}

			{#if usable && a.push !== 'unavailable'}
				<label class="check switch">
					<input
						type="checkbox"
						checked={a.push === 'on'}
						disabled={busy === a.id}
						onchange={(e) => setPush(a, e.currentTarget.checked)}
						aria-describedby="push-{a.id}"
					/>
					Push notifications on this phone
				</label>
				<p class="muted small" id="push-{a.id}">
					Push notifications go through a relay the Faro project runs, because Apple and Google only
					let an app's publisher send them. The relay learns this phone's push address, which
					instance alerted it and when. It never learns who you are, who you support or what
					happened. Email alerts keep working either way.
				</p>
			{/if}

			{#if errors[a.id]}<div class="notice error" role="alert"><p>{errors[a.id]}</p></div>{/if}
		</section>
	{/each}

	{#if desktop && openAtLogin !== null}
		<section class="card">
			<h2>This computer</h2>
			<label class="check switch">
				<input
					type="checkbox"
					checked={openAtLogin}
					onchange={(e) => setOpenAtLogin(e.currentTarget.checked)}
				/>
				Open Faro Ally when I log in, so it can tell me what's new
			</label>
			{#if loginError}<div class="notice error" role="alert"><p>{loginError}</p></div>{/if}
		</section>
	{/if}
</div>

<style>
	.top {
		margin: 0 0 1.5rem;
	}

	.head {
		display: flex;
		flex-wrap: wrap;
		align-items: center;
		gap: 0.5rem 0.75rem;
	}

	.head h2 {
		margin: 0;
		overflow-wrap: anywhere;
	}

	.address {
		margin: 0.25rem 0 1rem;
		overflow-wrap: anywhere;
	}

	h3 {
		margin-top: 1rem;
	}

	.checked {
		margin: 0.5rem 0 0;
	}

	.switch {
		margin-top: 1rem;
	}

	/* Fingers, not pointers: every control here is at least 44px tall. */
	.app-page :global(button),
	.app-page :global(.button),
	.switch {
		min-height: 44px;
	}

	.switch {
		align-items: center;
	}

	.switch input {
		margin-top: 0;
		width: 1.25rem;
		height: 1.25rem;
	}
</style>
