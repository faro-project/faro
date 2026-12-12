<script lang="ts">
	// A click on a notification, or a link from anywhere that looks like one
	// (ALLY-APP.md §12). Any web page or program can open `faro-ally://open`,
	// and opening another account's feed locks the keys of the one that is
	// open, so this asks first, in words the instance and the person chose,
	// shown as text. Nothing is added or changed by arriving here.
	//
	// App build only (src/routes-app, see vite.config.ts).
	import { page } from '$app/state';
	import { describeError } from '#lib/api.ts';
	import { ally, appHref, openMember } from '#lib/platform/app.ts';

	let busy = $state(false);
	let error = $state('');

	let accountId = $derived(page.url.searchParams.get('account') ?? '');
	let memberId = $derived(page.url.searchParams.get('member') ?? '');
	// Only an account the app has and a member its last poll named: the
	// address is the app's own, but nothing here is trusted for being in it.
	let account = $derived(ally.list?.accounts.find((a) => a.id === accountId) ?? null);
	let member = $derived(
		ally.summaryFor(accountId)?.members.find((m) => m.member_id === memberId) ?? null
	);
	let switching = $derived(!!account && ally.list?.active !== account.id);

	async function open() {
		busy = true;
		error = '';
		try {
			await openMember(accountId, memberId);
		} catch (e) {
			error = describeError(e);
			busy = false;
		}
	}
</script>

<svelte:head>
	<title>Open alerts · Faro Ally</title>
</svelte:head>

<div class="app-page">
	{#if account && member}
		<div class="page-head">
			<h1>Open {member.display_name}'s alerts?</h1>
			<p>
				On <strong>{account.instance_name}</strong>
				<span class="mono">({account.instance_url})</span>. The name is the one the instance gives
				itself.
			</p>
		</div>
		<section class="card">
			{#if switching}
				<p>
					This is another account than the one that is open. Opening it locks the keys of the
					account that is open, and you will need to unlock them again to come back.
				</p>
			{:else}
				<p>This link didn't come from a notification this app just showed, so it asks first.</p>
			{/if}
			<div class="actions">
				<button class="primary" type="button" onclick={open} disabled={busy}>
					{busy ? 'Opening…' : 'Open'}
				</button>
				<a class="button secondary" href={appHref('/app')}>Not now</a>
			</div>
			{#if error}<div class="notice error" role="alert"><p>{error}</p></div>{/if}
		</section>
	{:else}
		<div class="page-head">
			<h1>Nothing to open</h1>
			<p>Faro Ally doesn't know that account or person any more.</p>
		</div>
		<div class="actions">
			<a class="button primary" href={appHref('/app')}>Accounts</a>
		</div>
	{/if}
</div>

<style>
	.app-page :global(button:not(.link)),
	.app-page :global(a.button) {
		min-height: 44px;
	}
</style>
