<script lang="ts">
	import { place } from '#place';
	import '@fontsource-variable/fira-code';
	import '../app.css';
	import { onMount } from 'svelte';
	import { fade } from 'svelte/transition';
	import { afterNavigate, goto, onNavigate } from '$app/navigation';
	import { resolve } from '$app/paths';
	import { page } from '$app/state';
	import icon from '$brand/faro-icon.svg';
	import { platform } from '#platform';
	import { describeError } from '#lib/api.ts';
	import { branding } from '#lib/branding.svelte.ts';
	import { directory } from '#lib/directory.svelte.ts';
	import { date } from '#lib/format.ts';
	import { instance } from '#lib/instance.svelte.ts';
	import { keyring } from '#lib/keys/keyring.svelte.ts';
	import { navMotion, reducedMotion, withNavMotion } from '#lib/nav-motion.ts';
	import { session } from '#lib/session.svelte.ts';
	import BrandMark from '#lib/ui/BrandMark.svelte';
	import Icon from '#lib/ui/Icon.svelte';
	import Modal from '#lib/ui/Modal.svelte';
	import PullRefresh from '#lib/ui/PullRefresh.svelte';
	import SupportContact from '#lib/ui/SupportContact.svelte';
	import type { LayoutProps } from './$types';

	let { children }: LayoutProps = $props();

	let signOutError = $state('');
	let cancelBusy = $state(false);
	let cancelError = $state('');
	let cancelled = $state(false);

	// In Faro Ally nothing renders until the app's core has said which
	// account the window shows and its store is loaded (platform/app.ts).
	let ready = $state(!platform.isApp);
	let startError = $state('');
	// Where the platform sends this page instead (the app: to its accounts
	// list, or to sign in again); never in a browser.
	let redirectTo = $derived(ready ? platform.redirect(page.url) : null);
	$effect(() => {
		// Also when the page changes under the same redirect: signing out
		// goes to /signin, which redirects to where the core's news had
		// already sent the window, and that first trip was cancelled. With
		// only `redirectTo` to watch, nothing would run again and the page
		// stayed on "Loading…".
		void page.url.href;
		if (redirectTo) void goto(redirectTo, { replaceState: true });
	});

	async function cancelDeletion() {
		cancelBusy = true;
		cancelError = '';
		try {
			await session.cancelDeletion();
			cancelled = true;
		} catch (e) {
			cancelError = describeError(e);
		} finally {
			cancelBusy = false;
		}
	}

	// Pull down to refresh, in the app: the page is drawn again, so it loads
	// what it shows again, and the header's counts follow. The window isn't
	// reloaded, so unlocked keys stay unlocked.
	let refreshes = $state(0);
	async function refreshPage() {
		refreshes += 1;
		if (session.user) await session.refresh();
	}
	// Not on a page that is one step of signing in: drawn again, it would
	// spend its one-time link or code a second time.
	let noPullRefresh = $derived(
		/\/(signin|auth\/verify|app\/add|app\/open)$/.test(page.url.pathname)
	);

	// The sign-in pages show their own state; a "Sign in" link there is noise.
	let onSignInPage = $derived(/\/(signin|auth\/verify|app|app\/add)$/.test(page.url.pathname));

	// Pages that are a single form or message read better narrow.
	let narrow = $derived(
		/\/(signin|auth\/verify|invite|group-invite|setup|keys|keys\/send|privacy|licenses|app\/add)$/.test(
			page.url.pathname
		)
	);

	type NavItem = {
		path: '/' | '/activity' | '/computers' | '/allies' | '/groups' | '/supporting' | '/admin';
		label: string;
		match: RegExp;
		/** Jumps to a part of the page, as "Find a group" does on Groups. */
		hash?: string;
	};
	let nav = $derived.by((): NavItem[] => {
		const r = session.user?.roles;
		if (!r) return [];
		const items: NavItem[] = [{ path: '/', label: 'Home', match: /^\/$/ }];
		// Activity lists your own and the people you support, so it is for both roles.
		if (r.member || r.ally)
			items.push({ path: '/activity', label: 'Activity', match: /^\/activity/ });
		if (r.member) {
			items.push(
				{ path: '/computers', label: 'Computers', match: /^\/computers/ },
				{ path: '/allies', label: 'Allies', match: /^\/allies/ }
			);
		}
		if (r.ally) items.push({ path: '/supporting', label: 'Supporting', match: /^\/supporting/ });
		// Groups are for everyone with an account: joining one needs neither role.
		items.push({ path: '/groups', label: 'Groups', match: /^\/groups/ });
		// "Find a group" (GROUPS.md §17) is shown when the instance lists groups.
		if (directory.has) {
			items.push({
				path: '/groups',
				label: 'Find a group',
				hash: '#find-a-group',
				match: /^$never/
			});
		}
		// The app has no admin console: Home offers it on the web instead.
		if (r.admin && !platform.isApp) {
			items.push({ path: '/admin', label: 'Admin', match: /^\/admin/ });
		}
		return items;
	});

	function current(item: NavItem): boolean {
		const base = resolve('/').replace(/\/$/, '');
		return item.match.test(page.url.pathname.slice(base.length) || '/');
	}

	// The instance's branding (operator content, see #lib/branding.ts): its
	// logo next to Faro's, its name, and a support contact in the footer.
	let showName = $derived(
		!platform.account &&
			!!instance.info &&
			instance.info.name !== 'Faro' &&
			(branding.info?.show_name ?? true)
	);
	let homeLabel = $derived(
		branding.info?.logo ? `${branding.info.instance_name} and Faro, home` : 'Faro home'
	);

	let footerText = $derived.by(() => {
		const i = instance.info;
		if (!i) return 'Powered by Faro';
		const powered = `Powered by Faro ${i.server_version}`;
		return i.name === 'Faro' ? powered : `${i.name} · ${powered}`;
	});

	// Whether to offer "Find a group": asked once per person who is signed in.
	$effect(() => {
		const u = session.user;
		if (u) void directory.check(u.id);
		else directory.clear();
	});

	function start() {
		// Header only: pages that need the session handle errors themselves.
		session.refresh().catch(() => {});
		instance.load().catch(() => {});
		branding.load().catch(() => {});
	}

	onMount(() => {
		if (ready) return start();
		platform.ready().then(
			() => {
				ready = true;
				start();
			},
			(e) => (startError = describeError(e))
		);
	});

	// On a narrow screen the pages and the account sit behind a menu button.
	let menuOpen = $state(false);
	afterNavigate(() => (menuOpen = false));

	// One page gives way to the next as a view transition (#lib/nav-motion.ts
	// says which way it moves; app.css draws it). The menu closes first, so
	// it folds away with the old page instead of sitting over the new one.
	onNavigate((navigation) => {
		if (navigation.willUnload) return;
		menuOpen = false;
		const motion = navMotion(
			{
				from: navigation.from?.url ?? null,
				to: navigation.to?.url ?? null,
				type: navigation.type,
				delta: navigation.type === 'popstate' ? navigation.delta : undefined
			},
			resolve('/').replace(/\/$/, '')
		);
		return withNavMotion(motion, () => navigation.complete);
	});

	// Signing out asks first: it is one tap away and ends the session.
	let askSignOut = $state(false);
	let signingOut = $state(false);
	async function signOut() {
		signOutError = '';
		signingOut = true;
		try {
			await session.signOut();
			await goto(resolve('/signin'));
		} catch {
			signOutError = 'Could not sign out. Try again.';
		} finally {
			signingOut = false;
			askSignOut = false;
			menuOpen = false;
		}
	}

	function escape(e: KeyboardEvent) {
		if (e.key === 'Escape') menuOpen = false;
	}
</script>

<svelte:head>
	<link rel="icon" href={icon} type="image/svg+xml" />
</svelte:head>

<svelte:window onkeydown={escape} />

<a class="skip" href="#main">Skip to content</a>

<header class="site-header" class:menu-open={menuOpen}>
	<div class="bar">
		<a class="brand" href={resolve('/')} aria-label={homeLabel}>
			<BrandMark logo={branding.info?.logo} name={branding.info?.instance_name} />
			{#if showName && instance.info}
				<span class="instance" title="This instance">{instance.info.name}</span>
			{/if}
		</a>
		{#if platform.account}
			<!-- Faro Ally: the instance this window shows, and the way to the others. -->
			<a class="switch" href={platform.account.href} title="Your accounts">
				<span class="visually-hidden">Instance:</span>
				{platform.account.name}
			</a>
		{/if}
		<div class="account">
			{#if session.user}
				{#if keyring.unlocked}
					<button
						class="secondary small lock"
						type="button"
						onclick={() => keyring.lock()}
						title={`Forget your unlocked keys in ${place.tab}`}
						aria-label="Lock your keys"
					>
						<Icon name="lock" /> <span class="wide">Lock</span>
					</button>
				{/if}
				<a class="who wide" href={resolve('/settings')} title="{session.user.email} · settings">
					{session.user.display_name}
				</a>
				<button
					class="icon-button wide"
					type="button"
					title="Sign out"
					aria-label="Sign out"
					onclick={() => (askSignOut = true)}
				>
					<Icon name="sign-out" />
				</button>
				<button
					class="icon-button menu-button"
					type="button"
					aria-label={menuOpen ? 'Close the menu' : 'Menu'}
					aria-expanded={menuOpen}
					aria-controls="site-menu"
					onclick={() => (menuOpen = !menuOpen)}
				>
					<Icon name={menuOpen ? 'close' : 'menu'} />
				</button>
			{:else if session.loaded && !onSignInPage}
				<a class="button primary small" href={resolve('/signin')}>Sign in</a>
			{/if}
		</div>
	</div>
	{#if session.user}
		<nav
			id="site-menu"
			class="main-nav"
			class:open={menuOpen}
			class:single={nav.length <= 1}
			aria-label="Main"
		>
			{#if nav.length > 1}
				{#each nav as item (item.label)}
					<a
						href="{resolve(item.path)}{item.hash ?? ''}"
						aria-current={current(item) ? 'page' : undefined}
					>
						{item.label}
					</a>
				{/each}
			{/if}
			<!-- The account, on a narrow screen: the bar has no room for it. -->
			<div class="menu-account">
				<a href={resolve('/settings')}>
					<span class="name">{session.user.display_name}</span>
					<span class="what">Settings</span>
				</a>
				<button
					class="link"
					type="button"
					onclick={() => {
						menuOpen = false;
						askSignOut = true;
					}}
				>
					<Icon name="sign-out" /> Sign out
				</button>
			</div>
		</nav>
	{/if}
</header>

{#if menuOpen}
	<!-- Narrow screens: the page dims under the open menu, and a tap on it
	     closes the menu. Not for assistive technology: the menu button says
	     it is open, and Escape closes it. -->
	<div
		class="scrim"
		aria-hidden="true"
		onclick={() => (menuOpen = false)}
		transition:fade={{ duration: reducedMotion() ? 0 : 160 }}
	></div>
{/if}

{#if askSignOut}
	<Modal title="Sign out?" onclose={() => (askSignOut = false)}>
		<p>
			{#if platform.isApp}
				To come back to this account you will need a new sign-in link by email.
			{:else}
				You will need to sign in again to come back.
			{/if}
			Your unlocked keys are forgotten in {place.tab}.
		</p>
		<div class="actions">
			<button class="primary" type="button" onclick={signOut} disabled={signingOut}>
				{signingOut ? 'Signing out…' : 'Sign out'}
			</button>
			<button class="secondary" type="button" onclick={() => (askSignOut = false)}> Cancel </button>
		</div>
	</Modal>
{/if}

<main id="main" class:narrow>
	{#if signOutError}
		<div class="notice error" role="alert">{signOutError}</div>
	{/if}
	{#if session.user && session.deletion}
		<div class="notice warn" role="status">
			<p>
				<strong>Your account will be deleted on {date(session.deletion.purge_after_ms)}.</strong>
				{#if session.deletion.by_admin}
					The instance administrator asked for this.
				{/if}
				{#if session.deletion.started_at_ms}
					The deletion has started and can no longer be cancelled.
				{:else}
					Until then nothing changes, and you can cancel. Everyone who was told about the deletion
					is told if you cancel.
				{/if}
			</p>
			{#if !session.deletion.started_at_ms}
				<div class="actions">
					<button
						class="secondary small"
						type="button"
						onclick={cancelDeletion}
						disabled={cancelBusy}
					>
						{cancelBusy ? 'Cancelling…' : 'Cancel deletion'}
					</button>
				</div>
			{/if}
			{#if cancelError}<p class="field-error" role="alert">{cancelError}</p>{/if}
		</div>
	{:else if cancelled && session.user}
		<div class="notice ok" role="status">
			<p>
				Your account will not be deleted. Everyone who was told about the deletion is being told it
				was cancelled.
			</p>
		</div>
	{/if}
	{#if keyring.recovered && !page.url.pathname.endsWith('/settings') && !page.url.pathname.endsWith('/keys')}
		<div class="notice warn" role="status">
			<p>
				You unlocked your keys with your recovery code.
				<a href={resolve('/keys')}>Choose a passphrase or add a passkey</a> so you don't need it next
				time.
			</p>
		</div>
	{/if}
	{#if startError}
		<div class="notice error" role="alert"><p>Faro Ally could not start: {startError}</p></div>
	{:else if !ready || redirectTo}
		<p class="muted loading" role="status">Loading…</p>
	{:else}
		{#if platform.isApp && !noPullRefresh}<PullRefresh onrefresh={refreshPage} />{/if}
		<!-- Times are formatted in the person's zone: redraw when it changes.
		     A pull down to refresh (the app) draws the page again too. -->
		{#key `${session.timeZone}|${refreshes}`}
			{@render children()}
		{/key}
	{/if}
</main>

<footer class="site-footer">
	<div class="inner">
		<span class="powered">{footerText}</span>
		<SupportContact contact={branding.info?.support} />
		<span class="links">
			<a href={resolve('/privacy')}>What this instance can see</a>
			<a href={resolve('/licenses')}>Licences</a>
		</span>
	</div>
</footer>

<style>
	.skip {
		position: absolute;
		left: -999px;
		top: 0.5rem;
		background: var(--surface);
		border: 1px solid var(--border-strong);
		font-family: var(--mono);
		font-size: 0.85rem;
		padding: 0.45rem 0.75rem;
		border-radius: var(--radius-sm);
		z-index: 20;
	}

	.skip:focus {
		left: 0.5rem;
	}

	.site-header {
		position: sticky;
		top: 0;
		z-index: 10;
		background: color-mix(in srgb, var(--bg) 82%, transparent);
		backdrop-filter: saturate(1.4) blur(10px);
		-webkit-backdrop-filter: saturate(1.4) blur(10px);
		border-bottom: 1px solid var(--border);
		/* Its own layer in a page change, so it stays put while the page
		   under it moves (app.css, "Page changes"). */
		view-transition-name: site-header;
	}

	/* The blur can't be part of that layer's picture: for the length of a
	   page change the header is solid, so no text shows through it. Likewise
	   while the menu hangs from it: the two are one surface. */
	:global(:root[data-nav]) .site-header,
	.site-header.menu-open {
		background: var(--bg);
	}

	.bar,
	.main-nav,
	.site-footer .inner {
		max-width: 66rem;
		margin: 0 auto;
		padding-left: 20px;
		padding-right: 20px;
	}

	.bar {
		display: flex;
		align-items: center;
		justify-content: space-between;
		gap: 1rem;
		height: 3.4rem;
	}

	.brand {
		display: inline-flex;
		align-items: center;
		gap: 0.75rem;
		text-decoration: none;
		min-width: 0;
		color: var(--text);
	}

	.instance {
		font-family: var(--mono);
		color: var(--muted);
		font-size: 0.8rem;
		font-weight: 500;
		padding-left: 0.75rem;
		border-left: 1px solid var(--border-strong);
		white-space: nowrap;
		overflow: hidden;
		text-overflow: ellipsis;
	}

	.account {
		display: flex;
		align-items: center;
		gap: 1rem;
		min-width: 0;
		font-family: var(--mono);
		font-size: 0.82rem;
	}

	.account :global(button.link) {
		color: var(--muted);
		text-decoration: none;
	}

	.account :global(button.link:hover) {
		color: var(--text);
	}

	/* Faro Ally's account switcher. */
	.switch {
		display: inline-flex;
		align-items: center;
		min-height: 44px;
		min-width: 0;
		margin-right: auto;
		padding-left: 0.75rem;
		border-left: 1px solid var(--border-strong);
		font-family: var(--mono);
		font-size: 0.8rem;
		font-weight: 500;
		color: var(--muted);
		text-decoration: none;
		white-space: nowrap;
		overflow: hidden;
		text-overflow: ellipsis;
	}

	@media (hover: hover) {
		.switch:hover {
			color: var(--text);
		}
	}

	.who {
		color: var(--text);
		font-weight: 500;
		text-decoration: none;
		overflow: hidden;
		text-overflow: ellipsis;
		white-space: nowrap;
		max-width: 12rem;
	}

	@media (hover: hover) {
		.who:hover {
			color: var(--accent);
		}
	}

	/* A button that is only an icon: a 44px target around a quiet glyph. */
	.icon-button {
		display: grid;
		place-items: center;
		width: 2.75rem;
		height: 2.75rem;
		min-height: 0;
		margin: 0 -0.6rem;
		padding: 0;
		border: none;
		border-radius: 50%;
		background: none;
		color: var(--muted);
		font-size: 1.15rem;
		cursor: pointer;
	}

	.icon-button:active,
	.icon-button[aria-expanded='true'] {
		color: var(--text);
		background: var(--surface-2);
	}

	.icon-button:active {
		scale: 0.92;
	}

	@media (hover: hover) {
		.icon-button:hover {
			color: var(--text);
			background: var(--surface-2);
		}
	}

	/* Under the open menu, on a narrow screen (below). */
	.scrim {
		display: none;
	}

	/* The menu button and the account's rows in the menu are for narrow
	   screens only (below). */
	.menu-button,
	.menu-account {
		display: none;
	}

	.main-nav.single {
		display: none;
	}

	.main-nav {
		display: flex;
		gap: 0.15rem;
		overflow-x: auto;
		scrollbar-width: none;
		margin-top: -0.35rem;
	}

	.main-nav a {
		position: relative;
		font-family: var(--mono);
		font-size: 0.82rem;
		font-weight: 500;
		padding: 0.45rem 0.65rem 0.7rem;
		color: var(--muted);
		text-decoration: none;
		white-space: nowrap;
	}

	.main-nav a:first-child {
		margin-left: -0.65rem;
	}

	@media (hover: hover) {
		.main-nav a:hover {
			color: var(--text);
		}
	}

	.main-nav a[aria-current='page'] {
		color: var(--text);
	}

	.main-nav a[aria-current='page']::after {
		content: '';
		position: absolute;
		left: 0.65rem;
		right: 0.65rem;
		bottom: -1px;
		height: 2px;
		border-radius: 2px 2px 0 0;
		background: var(--brand);
	}

	main {
		flex: 1;
		width: 100%;
		max-width: 66rem;
		margin: 0 auto;
		padding: 2.25rem 20px 4rem;
	}

	main.narrow {
		max-width: 40rem;
	}

	.site-footer {
		border-top: 1px solid var(--border);
		color: var(--muted);
		font-family: var(--mono);
		font-size: 0.75rem;
	}

	.site-footer .inner {
		display: flex;
		flex-wrap: wrap;
		align-items: center;
		justify-content: space-between;
		gap: 0.5rem 1.5rem;
		padding-top: 1.1rem;
		padding-bottom: 1.4rem;
	}

	.site-footer a {
		color: var(--muted);
	}

	@media (hover: hover) {
		.site-footer a:hover {
			color: var(--text);
		}
	}

	.links {
		display: flex;
		flex-wrap: wrap;
		gap: 0.25rem 1.25rem;
	}

	@media (max-width: 560px) {
		.instance {
			display: none;
		}

		.account {
			gap: 0.75rem;
		}

		.bar,
		.main-nav,
		.site-footer .inner,
		main {
			padding-left: 16px;
			padding-right: 16px;
		}

		main {
			padding-top: 1.5rem;
		}
	}

	/* Narrow: the bar keeps the brand, the instance, Lock and a menu button.
	   The pages, Settings and Sign out are a list that the button opens. */
	@media (max-width: 640px) {
		.wide {
			display: none;
		}

		.menu-button {
			display: grid;
		}

		.bar {
			gap: 0.75rem;
		}

		/* The menu hangs from the header, over the page (which doesn't move),
		   and drops into place. Closed, it is still laid out but hidden, also
		   from the keyboard and screen readers, so it can fade both ways. */
		.main-nav,
		.main-nav.single {
			position: absolute;
			top: 100%;
			left: 0;
			right: 0;
			display: flex;
			flex-direction: column;
			gap: 0;
			margin-top: 0;
			padding-top: 0.25rem;
			padding-bottom: 0.75rem;
			max-height: calc(100vh - 3.4rem);
			max-height: calc(100dvh - 100%);
			overflow-y: auto;
			overscroll-behavior: contain;
			background: var(--bg);
			border-bottom: 1px solid var(--border);
			box-shadow: var(--shadow-lg);
			visibility: hidden;
			opacity: 0;
			translate: 0 -0.5rem;
			transition:
				opacity var(--dur-1) var(--ease-in),
				translate var(--dur-1) var(--ease-in),
				visibility 0s linear var(--dur-1);
			/* A layer of its own in a page change: an open menu fades away
			   over the new page without the header changing (app.css). */
			view-transition-name: site-menu;
		}

		.main-nav.open {
			visibility: visible;
			opacity: 1;
			translate: none;
			transition:
				opacity var(--dur-2) var(--ease-out),
				translate var(--dur-2) var(--ease-out),
				visibility 0s;
		}

		.scrim {
			display: block;
			position: fixed;
			inset: 0;
			z-index: 9;
			background: rgb(10 10 10 / 0.35);
			/* A drag that starts on it doesn't scroll the page underneath. */
			touch-action: none;
		}

		.main-nav a,
		.main-nav .menu-account :global(button) {
			display: flex;
			align-items: center;
			gap: 0.6rem;
			min-height: 2.9rem;
			margin: 0;
			padding: 0.5rem 0.25rem;
			font-size: 0.95rem;
			text-align: left;
		}

		.main-nav a:first-child {
			margin-left: 0;
		}

		.main-nav a[aria-current='page']::after {
			left: -16px;
			right: auto;
			top: 0.6rem;
			bottom: 0.6rem;
			width: 3px;
			height: auto;
			border-radius: 0 2px 2px 0;
		}

		.menu-account {
			display: block;
			margin-top: 0.5rem;
			padding-top: 0.5rem;
			border-top: 1px solid var(--border);
		}

		.menu-account a {
			justify-content: space-between;
			color: var(--text);
		}

		.menu-account .name {
			min-width: 0;
			overflow: hidden;
			text-overflow: ellipsis;
			white-space: nowrap;
		}

		.menu-account .what {
			flex: none;
			color: var(--muted);
			font-size: 0.82rem;
		}

		.menu-account :global(button.link) {
			width: 100%;
			justify-content: flex-start;
			font-family: var(--mono);
			font-weight: 500;
			color: var(--muted);
			text-decoration: none;
		}
	}
</style>
