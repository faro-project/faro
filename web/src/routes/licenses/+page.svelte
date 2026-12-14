<script lang="ts">
	// Third-party licences, public: the npm packages in this web app's
	// bundle with their licence texts. `npm run build` writes them to
	// /third-party-licenses.txt (scripts/third-party.ts); this page shows
	// that file. The programs' own notices ship with them.
	//
	// Faro Ally's window may fetch nothing (its CSP's connect-src is the app's
	// IPC only), so there the file is shown in a frame from the app's bundle.
	import { onMount } from 'svelte';
	import { platform } from '#platform';
	import manifest from '$art/engravings/manifest.json';
	import scripture from '$scripture/index.json';

	const NOTICES = '/third-party-licenses.txt';

	let text = $state<string | null>(null);
	let error = $state('');

	onMount(async () => {
		if (platform.isApp) return;
		try {
			const r = await fetch(NOTICES, { cache: 'no-cache' });
			if (!r.ok) throw new Error(`${r.status}`);
			text = await r.text();
		} catch {
			error = 'The licence notices could not be loaded. A development build has none.';
		}
	});
</script>

<svelte:head>
	<title>Licences · Faro</title>
</svelte:head>

<div class="page-head">
	<h1>Licences</h1>
	<p>
		Faro is free software under the GNU Affero General Public License, version 3 or later. It is
		built on open-source work by others, whose licences ask that their copyright notices and licence
		texts travel with it.
	</p>
</div>

<section class="card">
	{#if platform.isApp}
		<h2>This app's pages</h2>
		<p>The pages of Faro Ally include the packages below.</p>
		<iframe class="notices" src={NOTICES} title="Licences of the packages in these pages"></iframe>
	{:else}
		<h2>This web app</h2>
		<p>
			The pages you are using include the packages below. The same text is available as a
			<a href={NOTICES} download>plain text file</a>.
		</p>
		{#if error}
			<div class="notice error" role="alert"><p>{error}</p></div>
		{:else if text === null}
			<p class="muted loading" role="status">Loading…</p>
		{:else}
			<pre class="notices">{text}</pre>
		{/if}
	{/if}
</section>

<section class="card">
	<h2>Faro's programs</h2>
	<p>
		The instance's server and the Mac and Windows apps list the software they are built from next to
		the programs: in <code>/usr/share/faro/notices</code> in the server's container image (and as a
		download next to each release's server binaries), in <code>/Library/Faro/notices</code> on a
		Mac, and in <code>C:\Program Files\Faro\notices</code> on Windows.
	</p>
</section>

<section class="card">
	<h2>Scripture and pictures</h2>
	<p>
		A member can choose words and a picture to see when one of their own devices blocks a page, if
		the instance offers it. They are part of Faro, so nothing is fetched from anywhere else.
	</p>
	<h3>Translations</h3>
	<ul class="credits">
		{#each scripture.translations as t (t.id)}
			<li><strong>{t.name}</strong> ({t.id}). {t.licence}</li>
		{/each}
	</ul>
	<h3>Pictures</h3>
	<p>{manifest.licence_note}</p>
	<ul class="credits">
		{#each manifest.works as w (w.id)}
			<li>
				{w.artist}, <em>{w.title}</em>, {w.date}. {w.collection}, {w.accession}.
				<a href={w.source} rel="noreferrer noopener">The museum's page</a>
			</li>
		{/each}
	</ul>
</section>

<style>
	.credits {
		margin: 0.5rem 0 0;
		padding-left: 1.25rem;
		line-height: 1.6;
	}

	/* A long text in the code face, in its own scrolling box. */
	.notices {
		max-height: 32rem;
		overflow: auto;
		font-size: 0.75rem;
		line-height: 1.6;
		margin: 0.75rem 0 0;
	}

	iframe.notices {
		display: block;
		width: 100%;
		height: 32rem;
		border: 1px solid var(--border);
		border-radius: var(--radius-sm);
		background: var(--surface);
	}
</style>
