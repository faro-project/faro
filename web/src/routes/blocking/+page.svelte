<script lang="ts">
	// Blocking: the member chooses which websites their computers and Android
	// phones block (docs/BLOCKING.md §5, §6 and §13).
	//
	// Saving builds the next version of the list, signs it with the unlocked
	// keys and seals it in this browser to each approved device's
	// verified inbox key and to the member's own key. The instance stores the
	// ciphertext and never sees what is in it, so reading the current list
	// back also needs the keys unlocked.
	//
	// What is waiting to unblock comes from the devices' own settings_change
	// events (the device is the clock), checked as the feed checks them, not
	// from the list the member saved.
	import { place } from '#place';
	import { untrack } from 'svelte';
	import { resolve } from '$app/paths';
	import { describeError } from '#lib/api.ts';
	import {
		alreadyKept,
		choiceOf,
		choiceProblem,
		checkHostInput,
		keepBlocked,
		listDevices,
		loosenings,
		OFFERED_CATEGORIES,
		sameChoice,
		screenChoiceOf,
		sealTargets,
		waitingChanges,
		waitingSubject,
		type DeviceReach,
		type ScreenChoice,
		type SealTargets,
		type Waiting
	} from '#lib/blocking.ts';
	import { cardShown } from '#lib/block-screen.ts';
	import {
		ListConflict,
		loadSettingEvents,
		loadSnapshot,
		reissueIfNeeded,
		saveChoice,
		type Snapshot
	} from '#lib/blocking-api.ts';
	import type { BlockChoice } from '#lib/crypto/proto.ts';
	import { describeBlockSetting, lagText, takeUpText } from '#lib/feed/block-settings.ts';
	import { whenText } from '#lib/feed/describe.ts';
	import { ago, dateTime } from '#lib/format.ts';
	import { instance } from '#lib/instance.svelte.ts';
	import { keyring } from '#lib/keys/keyring.svelte.ts';
	import { session } from '#lib/session.svelte.ts';
	import BlockScreenCard from '#lib/ui/BlockScreenCard.svelte';
	import Gate from '#lib/ui/Gate.svelte';
	import Icon from '#lib/ui/Icon.svelte';
	import Info from '#lib/ui/Info.svelte';
	import UnlockKeys from '#lib/ui/UnlockKeys.svelte';
	import WorkaroundsOffer from '#lib/ui/WorkaroundsOffer.svelte';
	import {
		loadOfferAnswered,
		offerWorkarounds,
		saveOfferAnswered,
		tickCategory,
		WORKAROUNDS
	} from '#lib/workarounds.ts';

	let snap = $state.raw<Snapshot | null>(null);
	let targets = $state.raw<SealTargets | null>(null);
	let waiting = $state.raw<Waiting[]>([]);
	let loading = $state(false);
	let loadError = $state('');
	let loadedFor = '';

	/** The saved list, as the page edits it. */
	let saved = $state.raw<BlockChoice>(choiceOf(null));
	let draft = $state<BlockChoice>(choiceOf(null));
	let siteInput = $state('');
	let allowedInput = $state('');
	let siteError = $state('');
	let allowedError = $state('');

	let busy = $state(false);
	let saveError = $state('');
	let notice = $state('');
	let sentTo = $state.raw<{ name: string; reach: DeviceReach }[]>([]);
	let now = $state(Date.now());

	const tick = setInterval(() => (now = Date.now()), 30_000);
	$effect(() => () => clearInterval(tick));

	let dirty = $derived(!sameChoice(saved, draft));
	let version = $derived(snap?.latest?.list.version ?? null);
	let hours = $derived(Math.round(draft.delay_secs / 3600));
	let savedHours = $derived(Math.round(saved.delay_secs / 3600));
	/** What saving would unblock, each after the wait already saved. */
	let unblocking = $derived(snap?.latest ? loosenings(saved, draft) : []);
	let problem = $derived(choiceProblem(draft));
	let devices = $derived(snap ? listDevices(snap.devices) : []);
	/** How many computers a save would reach: those whose list key checks out. */
	let sealedTo = $derived(targets?.recipients.length ?? 0);
	/** The words and picture the latest list carries (PROTOCOL.md §12.6). */
	let screen = $derived(screenChoiceOf(snap?.latest?.screen));

	function unlocked() {
		return keyring.for(session.user?.id);
	}

	async function load(keepDraft = false) {
		const keys = unlocked();
		const inst = instance.info;
		if (!keys || !inst) return;
		loading = true;
		loadError = '';
		try {
			let s = await loadSnapshot(keys, inst.instance_id);
			// A device approved earlier whose key has appeared since is sealed
			// to now, with the same contents (BLOCKING.md §6.4).
			const t0 = sealTargets(keys.signPk, s.devices, s.endorsements);
			if (s.latest && t0.recipients.some((r) => !hasEnvelope(s, r.user_id))) {
				try {
					const r = await reissueIfNeeded(keys, inst.instance_id, {}, s);
					if (r.kind === 'issued') {
						notice = `Your list (now version ${r.version}) was sent to a computer that had not had it yet.`;
						s = await loadSnapshot(keys, inst.instance_id);
					}
				} catch (e) {
					if (!(e instanceof ListConflict)) notice = '';
					s = await loadSnapshot(keys, inst.instance_id);
				}
			}
			snap = s;
			targets = sealTargets(keys.signPk, s.devices, s.endorsements);
			const latest = choiceOf(s.latest?.list ?? null);
			saved = latest;
			if (!keepDraft) draft = choiceOf(s.latest?.list ?? null);
			const events = s.feed
				? await loadSettingEvents(keys, inst.instance_id, s.feed, s.devices, Date.now())
				: [];
			waiting = waitingChanges(events, Date.now());
		} catch (e) {
			loadError = e instanceof Error && !('code' in e) ? e.message : describeError(e);
		} finally {
			loading = false;
		}
	}

	function hasEnvelope(s: Snapshot, deviceId: string): boolean {
		return !!s.latest?.sealed.item.envelopes.some((e) => e.recipient === deviceId);
	}

	// Once the keys are unlocked, read the list and what the devices say.
	$effect(() => {
		const u = session.user;
		const keys = u ? keyring.keys : null;
		const inst = instance.info;
		if (u?.roles.member && keys && keys.userId === u.id && inst) {
			const k = `${u.id}:${inst.instance_id}`;
			if (k !== loadedFor) {
				loadedFor = k;
				void untrack(() => load());
			}
		} else if (!keys) {
			// Locked: forget what was decrypted.
			loadedFor = '';
			snap = null;
			targets = null;
			waiting = [];
			draft = choiceOf(null);
			saved = choiceOf(null);
		}
	});

	// ---- Editing -------------------------------------------------------------------

	function addSite() {
		const r = checkHostInput(siteInput);
		siteError = r.ok ? '' : r.message;
		if (!r.ok) return;
		if (!draft.sites.includes(r.host)) draft.sites = [...draft.sites, r.host].sort();
		siteInput = '';
	}

	function addAllowed() {
		const r = checkHostInput(allowedInput);
		allowedError = r.ok ? '' : r.message;
		if (!r.ok) return;
		if (!draft.allowed.includes(r.host)) draft.allowed = [...draft.allowed, r.host].sort();
		allowedInput = '';
	}

	function toggleCategory(name: string, on: boolean) {
		draft.categories = tickCategory(draft.categories, name, on, version === null);
	}

	// ---- Archive and proxy sites, offered once (lib/workarounds.ts) ------------------

	let offerAnswered = $state(true);
	$effect(() => {
		const id = session.user?.id;
		offerAnswered = id ? loadOfferAnswered(id) : true;
	});
	let offering = $derived(!!snap?.latest && offerWorkarounds(saved, draft, offerAnswered));

	function answerOffer(yes: boolean) {
		const id = session.user?.id;
		if (id) saveOfferAnswered(id);
		offerAnswered = true;
		if (yes) {
			toggleCategory(WORKAROUNDS, true);
			notice = 'Archive and proxy sites are ticked in your list below. Save to block them.';
		}
	}

	function setHours(h: number) {
		const n = Number.isFinite(h) ? Math.min(72, Math.max(24, Math.round(h))) : 24;
		draft.delay_secs = n * 3600;
	}

	/** Categories the list carries that this page doesn't offer: kept as they are. */
	let otherCategories = $derived(
		draft.categories.filter((c) => !OFFERED_CATEGORIES.some((o) => o.name === c))
	);

	// ---- Saving --------------------------------------------------------------------

	async function save(choice: BlockChoice, what: string) {
		const keys = unlocked();
		const inst = instance.info;
		const s = snap;
		if (!keys || !inst || !s) return;
		busy = true;
		saveError = '';
		notice = '';
		sentTo = [];
		try {
			const r = await saveChoice(keys, inst.instance_id, s, choice);
			notice = `${what} Saved as version ${r.version}.`;
			sentTo = s.devices
				.filter((d) => r.targets.reach[d.device_id])
				.map((d) => ({ name: d.name, reach: r.targets.reach[d.device_id] }));
			await load();
		} catch (e) {
			if (e instanceof ListConflict) {
				saveError = e.message;
				await load();
			} else {
				saveError = e instanceof Error && !('code' in e) ? e.message : describeError(e);
			}
		} finally {
			busy = false;
		}
	}

	/**
	 * Save new words or a new picture for the block screen: a new version of
	 * the list with exactly the contents already saved, so nothing is
	 * tightened or loosened and the devices wait for nothing. Edits to the
	 * list that are not saved yet stay as they are.
	 */
	async function saveScreen(next: ScreenChoice | null): Promise<boolean> {
		const keys = unlocked();
		const inst = instance.info;
		const s = snap;
		if (!keys || !inst || !s?.latest) return false;
		busy = true;
		saveError = '';
		notice = '';
		sentTo = [];
		try {
			const r = await saveChoice(keys, inst.instance_id, s, choiceOf(s.latest.list), next);
			notice = next
				? `Your block screen was saved with your list (version ${r.version}).`
				: `Your words and picture were removed from your block screen (list version ${r.version}).`;
			sentTo = s.devices
				.filter((d) => r.targets.reach[d.device_id])
				.map((d) => ({ name: d.name, reach: r.targets.reach[d.device_id] }));
			await load(true);
			return true;
		} catch (e) {
			if (e instanceof ListConflict) {
				saveError = e.message;
				await load(true);
			} else {
				saveError = e instanceof Error && !('code' in e) ? e.message : describeError(e);
			}
			return false;
		} finally {
			busy = false;
		}
	}

	function onsave(ev: SubmitEvent) {
		ev.preventDefault();
		if (problem) {
			saveError = problem;
			return;
		}
		void save(draft, 'Your list was signed and sealed.');
	}

	function keep(w: Waiting) {
		void save(keepBlocked(saved, w), `${waitingSubject(w)} stays blocked on every computer.`);
	}

	function waitingText(w: Waiting): string {
		const at = whenText(w.takes_effect_at, now);
		if (w.overdue) {
			return `${waitingSubject(w)} was due to change on ${w.device_name} ${at}. ${w.device_name} has not said it did yet.`;
		}
		const words = describeBlockSetting({ key: w.key, old: w.old, new: w.new }, w.device_name, {
			when: 'future',
			at
		});
		return words ?? `${waitingSubject(w)} changes on ${w.device_name} ${at}.`;
	}

	function discard() {
		draft = {
			delay_secs: saved.delay_secs,
			categories: [...saved.categories],
			sites: [...saved.sites],
			allowed: [...saved.allowed]
		};
		siteError = allowedError = '';
	}
</script>

<svelte:head>
	<title>Blocking · Faro</title>
</svelte:head>

<Gate role="member">
	{#snippet children(user)}
		<p class="back-row">
			<a class="back" href={resolve('/computers')}>
				<Icon name="arrow-left" /> Your computers
			</a>
		</p>
		<div class="page-head">
			<h1>Blocking</h1>
			<p>
				Choose websites to block on your own computers and Android phones. Nothing is blocked until
				you save a list.
			</p>
		</div>

		{#if !keyring.for(user.id)}
			<h2>
				Unlock your keys
				<Info label="Why your keys are needed">
					Your list is signed with your keys and encrypted to your computers in {place.here}. This
					server can't read it, and neither can your allies. If you have no keys yet, you make them
					here.
				</Info>
			</h2>
			<UnlockKeys {user} />
		{:else}
			<section class="card explain" aria-label="How blocking works">
				<p>
					<strong>
						Blocking more works within a few minutes. Unblocking waits {savedHours}
						hour{savedHours === 1 ? '' : 's'}, and your allies are told when you ask.
					</strong>
					<Info label="How blocking works">
						A site you block is blocked with everything under it: <code>example.com</code> also
						blocks <code>www.example.com</code>. Each computer applies the list itself, in two
						layers: it refuses to look the name up, and it covers the page in the browser with a
						screen that says Faro blocked it. Your allies see when you change the list, never the
						list: for a site you unblock they see its name.
					</Info>
				</p>
			</section>

			{#if loadError}
				<div class="notice error" role="alert"><p>{loadError}</p></div>
				<button class="secondary" type="button" onclick={() => load()}>Try again</button>
			{:else if !snap}
				<p class="muted" role="status">Opening your list…</p>
			{:else}
				{#if notice}
					<div class="notice ok" role="status">
						<p>{notice}</p>
						{#each sentTo.filter((s) => !s.reach.ok) as s (s.name)}
							<p>
								<strong>{s.name}</strong> did not get it.
								{s.reach.ok ? '' : s.reach.reason} It gets the list when you visit this page after it
								has one.
							</p>
						{/each}
					</div>
				{/if}
				{#if saveError}<div class="notice warn" role="alert"><p>{saveError}</p></div>{/if}

				<section class="section" aria-labelledby="devices">
					<h2 id="devices">Your computers</h2>
					{#if devices.length === 0}
						<div class="empty">
							<p>
								No computers or Android phones yet. <a href={resolve('/computers')}>Add one</a>
								to use a list. An iPhone keeps its own choices in the Faro app.
							</p>
						</div>
					{:else}
						<ul class="rows">
							{#each devices as d (d.device_id)}
								{@const reach = targets?.reach[d.device_id]}
								{@const lag =
									version === null ? null : lagText(d.name, d.block_list_applied, version)}
								<li>
									<div class="row-main">
										<div>
											<div class="row-title">
												<strong>{d.name}</strong>
												{#if d.platform === 'linux'}
													<span class="chip">Not blocked yet</span>
												{:else if version === null}
													<span class="chip">No list yet</span>
												{:else if lag}
													<span class="chip normal">Behind</span>
												{:else}
													<span class="chip good">Up to date</span>
												{/if}
											</div>
											<div class="row-meta">
												{#if d.platform === 'linux'}
													Faro doesn't block websites on Linux yet, whatever your list says.
												{:else if version === null}
													Nothing is blocked until you save a list.
												{:else if d.block_list_applied === undefined}
													Has not reported a block list
												{:else}
													Has block list {d.block_list_applied}
												{/if}
												{#if d.last_seen_at_ms}
													· checked in
													<span title={dateTime(d.last_seen_at_ms)}>
														{ago(d.last_seen_at_ms, now)}
													</span>
												{/if}
											</div>
											{#if lag}<p class="lag small">{lag} {takeUpText(d.platform)}</p>{/if}
											{#if reach && !reach.ok}
												<p class="lag small">
													Your next list can't be sent to it yet. {reach.reason}
												</p>
											{/if}
										</div>
									</div>
								</li>
							{/each}
						</ul>
					{/if}
				</section>

				{#if waiting.length}
					<section class="section" aria-labelledby="waiting">
						<h2 id="waiting">
							Waiting to unblock
							<Info label="About this list">
								Read from what your computers themselves reported. Keeping a site blocked saves a
								new list that puts it back.
							</Info>
						</h2>
						<ul class="rows">
							{#each waiting as w (w.id)}
								<li>
									<div class="row-main">
										<div>
											<div class="row-title">
												<strong>{waitingSubject(w)}</strong>
												<span class={w.overdue ? 'chip pending' : 'chip normal'}>
													{w.overdue ? 'Due' : 'Waiting'}
												</span>
											</div>
											<div class="row-meta">{waitingText(w)}</div>
											{#if alreadyKept(saved, w)}
												<p class="muted small">
													Your latest list already keeps this blocked. {w.device_name} cancels the wait
													when it takes that list up.
												</p>
											{/if}
										</div>
										{#if !alreadyKept(saved, w)}
											<button
												class="primary small"
												type="button"
												disabled={busy || dirty}
												title={dirty ? 'Save or discard your edits first' : undefined}
												onclick={() => keep(w)}
											>
												Keep it blocked
											</button>
										{/if}
									</div>
								</li>
							{/each}
						</ul>
						{#if dirty}
							<p class="muted small">
								Save or discard your edits below before keeping a site blocked.
							</p>
						{/if}
					</section>
				{/if}

				{#if offering}
					<WorkaroundsOffer onyes={() => answerOffer(true)} onno={() => answerOffer(false)} />
				{/if}

				<form class="section" aria-labelledby="list" onsubmit={onsave}>
					<h2 id="list">
						{version === null ? 'Your list' : `Your list, version ${version}`}
					</h2>
					{#if version === null}
						<p class="muted">
							You haven't saved a list, so nothing is blocked. Adult websites are a good place to
							start, but they are not on until you choose them.
						</p>
					{/if}

					<fieldset>
						<legend>
							Kinds of website
							<Info label="Where these lists come from">
								Faro's list of sites in each kind is built into every computer, so it can be checked
								and never leaves it.
							</Info>
						</legend>
						{#each OFFERED_CATEGORIES as c (c.name)}
							<label class="check">
								<input
									type="checkbox"
									checked={draft.categories.includes(c.name)}
									onchange={(e) => toggleCategory(c.name, e.currentTarget.checked)}
								/>
								<span>
									{c.label}
									{#if c.recommended}<span class="chip good">Recommended</span>{/if}
									{#if c.hint}
										<span class="hint">
											{c.hint}
											{#if c.name === WORKAROUNDS && version === null}
												Ticking adult websites ticks this too; you can untick it.
											{/if}
										</span>
									{/if}
								</span>
							</label>
						{/each}
						{#if otherCategories.length}
							<p class="muted small">
								Also blocked, kept as they are: {otherCategories.join(', ')}.
							</p>
						{/if}
					</fieldset>

					<div class="field">
						<label for="site">
							Websites to block
							<span class="hint">
								A name like example.com or a pasted link. It blocks the site and everything under
								it.
							</span>
						</label>
						<div class="add-row">
							<input
								id="site"
								type="text"
								bind:value={siteInput}
								autocomplete="off"
								autocapitalize="off"
								spellcheck="false"
								placeholder="example.com"
								aria-invalid={siteError ? 'true' : undefined}
								onkeydown={(e) => {
									if (e.key === 'Enter') {
										e.preventDefault();
										addSite();
									}
								}}
							/>
							<button class="secondary" type="button" onclick={addSite}>Add</button>
						</div>
						{#if siteError}<span class="field-error" role="alert">{siteError}</span>{/if}
						{#if draft.sites.length}
							<ul class="hosts">
								{#each draft.sites as s (s)}
									<li>
										<code>{s}</code>
										{#if !saved.sites.includes(s)}<span class="chip good">New</span>{/if}
										<button
											class="link"
											type="button"
											aria-label="Remove {s}"
											onclick={() => (draft.sites = draft.sites.filter((x) => x !== s))}
										>
											Remove
										</button>
									</li>
								{/each}
							</ul>
						{/if}
						{#each saved.sites.filter((s) => !draft.sites.includes(s)) as s (s)}
							<p class="muted small">
								<code>{s}</code> will be unblocked when you save, after the wait.
							</p>
						{/each}
					</div>

					<div class="field">
						<label for="allowed">
							Websites to allow
							<span class="hint">
								For a site a kind above blocks that you need, such as a work site. A site you block
								yourself stays blocked.
							</span>
						</label>
						<div class="add-row">
							<input
								id="allowed"
								type="text"
								bind:value={allowedInput}
								autocomplete="off"
								autocapitalize="off"
								spellcheck="false"
								placeholder="work.example"
								aria-invalid={allowedError ? 'true' : undefined}
								onkeydown={(e) => {
									if (e.key === 'Enter') {
										e.preventDefault();
										addAllowed();
									}
								}}
							/>
							<button class="secondary" type="button" onclick={addAllowed}>Add</button>
						</div>
						{#if allowedError}<span class="field-error" role="alert">{allowedError}</span>{/if}
						{#if draft.allowed.length}
							<ul class="hosts">
								{#each draft.allowed as s (s)}
									<li>
										<code>{s}</code>
										{#if !saved.allowed.includes(s)}<span class="chip normal">Waits</span>{/if}
										<button
											class="link"
											type="button"
											aria-label="Stop allowing {s}"
											onclick={() => (draft.allowed = draft.allowed.filter((x) => x !== s))}
										>
											Remove
										</button>
									</li>
								{/each}
							</ul>
						{/if}
					</div>

					<div class="field">
						<label for="delay">
							Wait before unblocking, in hours
							<span class="hint">
								24 to 72. Unblocking, allowing a site, turning a kind off and shortening this wait
								all wait as long as it was before this save. Blocking more never waits.
							</span>
						</label>
						<input
							id="delay"
							class="hours"
							type="number"
							min="24"
							max="72"
							step="1"
							value={hours}
							onchange={(e) => setHours(e.currentTarget.valueAsNumber)}
						/>
					</div>

					{#if unblocking.length}
						<div class="notice warn">
							<p>
								<strong>
									This unblocks{unblocking.length === 1 ? '' : ' things'} after {savedHours} hour{savedHours ===
									1
										? ''
										: 's'}, and your allies are told now.
								</strong>
							</p>
							<ul>
								{#each unblocking as u (u)}<li>{u}</li>{/each}
							</ul>
						</div>
					{/if}

					{#if problem}<div class="notice error" role="alert"><p>{problem}</p></div>{/if}

					<div class="actions">
						<button class="primary" type="submit" disabled={busy || !dirty || !!problem}>
							{busy ? 'Saving…' : 'Save'}
						</button>
						{#if dirty}
							<button class="secondary" type="button" disabled={busy} onclick={discard}>
								Discard changes
							</button>
						{/if}
						<Info label="What saving does">
							Saving signs the list with your keys and seals it to you and to {sealedTo === 0
								? 'no computer yet'
								: sealedTo === 1
									? 'one computer'
									: `${sealedTo} computers`}.
						</Info>
					</div>
					{#if devices.length === 0}
						<p class="muted small">Add a computer to have it applied.</p>
					{/if}
				</form>

				{#if cardShown(session.blockScreenWords, screen)}
					<BlockScreenCard
						current={screen}
						offered={session.blockScreenWords}
						hasList={version !== null}
						{busy}
						onsave={saveScreen}
					/>
				{/if}
			{/if}
		{/if}
	{/snippet}
</Gate>

<style>
	.back-row {
		margin: -0.75rem 0 1rem;
	}

	.explain {
		margin-bottom: 1.75rem;
	}

	.explain p:first-child {
		margin-top: 0;
	}

	.lag {
		color: var(--warn);
		margin: 0.35rem 0 0;
	}

	.add-row {
		display: flex;
		gap: 0.6rem;
		flex-wrap: wrap;
	}

	.add-row input {
		flex: 1 1 14rem;
		width: auto;
	}

	.hosts {
		list-style: none;
		padding: 0;
		margin: 0.75rem 0 0;
		display: flex;
		flex-direction: column;
		gap: 0.35rem;
	}

	.hosts li {
		display: flex;
		align-items: center;
		gap: 0.6rem;
		flex-wrap: wrap;
	}

	.hours {
		width: 6rem;
	}

	form.section {
		margin-top: 2rem;
	}
</style>
