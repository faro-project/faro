<script lang="ts">
	// Notifications: how you hear about everyone you hear about (yourself,
	// and each member you support), in one place (ARCHITECTURE.md §5.4).
	// One default, one set of quiet hours, an exception for anyone, reach
	// outs, and which phones get pushes. Sections 1 to 3 save together.
	// Linked from Settings, from each member's page (#person-…) and from
	// Faro Ally's accounts page (#push); not in the main navigation.
	import { tick } from 'svelte';
	import { platform } from '#platform';
	import { ApiError, api, describeError } from '#lib/api.ts';
	import { date } from '#lib/format.ts';
	import {
		PUSH_ANCHOR,
		TAMPER_NOTE,
		copyChoices,
		draftFrom,
		personAnchor,
		phoneName,
		pushSituation,
		settingsPatch,
		showsTamperNote,
		type Draft
	} from '#lib/notifications.ts';
	import { PUSH_ERRORS, PUSH_RELAY_NOTE } from '#lib/push.ts';
	import {
		browserZone,
		offsetAt,
		showQuietHours,
		zoneOffsetAt,
		zoneOffsets
	} from '#lib/quiet-hours.ts';
	import { session } from '#lib/session.svelte.ts';
	import type { NotificationSettings } from '#lib/types.ts';
	import Gate from '#lib/ui/Gate.svelte';
	import Icon from '#lib/ui/Icon.svelte';
	import Info from '#lib/ui/Info.svelte';
	import NotificationChoiceRows from '#lib/ui/NotificationChoiceRows.svelte';
	import ReachOutSettings from '#lib/ui/ReachOutSettings.svelte';

	let settings = $state<NotificationSettings | null>(null);
	let draft = $state<Draft | null>(null);
	/** Saved before the instance stored zones, then a daylight-saving change: applied an hour off until saved again. */
	let quietStale = $state(false);
	let loadError = $state('');
	let error = $state('');
	let saved = $state(false);
	let busy = $state(false);
	let pushBusy = $state(false);
	let pushError = $state('');
	let loadedFor = '';
	let scrolled = false;

	function apply(s: NotificationSettings) {
		settings = s;
		quietStale = false;
		let shown = null;
		if (s.quiet_hours) {
			// Shown in the person's own time zone, as the same wall-clock hours
			// across a daylight-saving change (`quiet-hours.ts`).
			const q = showQuietHours(s.quiet_hours, offsetAt(Date.now()), zoneOffsets(), {
				here: browserZone(),
				offsetOf: (name) => zoneOffsetAt(name, Date.now())
			});
			shown = q;
			quietStale = q.offsetStale;
		}
		draft = draftFrom(s, shown);
	}

	async function load() {
		loadError = '';
		try {
			apply(await api.get<NotificationSettings>('/v1/me/notification-settings'));
		} catch (e) {
			loadError = describeError(e);
			return;
		}
		// A link to one person's part, or to the phones, lands there once
		// the page has drawn it.
		if (!scrolled && location.hash.length > 1) {
			scrolled = true;
			await tick();
			document.getElementById(decodeURIComponent(location.hash.slice(1)))?.scrollIntoView();
		}
	}

	$effect(() => {
		const u = session.user;
		if (u && u.id !== loadedFor) {
			loadedFor = u.id;
			void load();
		}
	});

	async function save(e: SubmitEvent) {
		e.preventDefault();
		if (!settings || !draft) return;
		error = '';
		saved = false;
		busy = true;
		const zone = browserZone();
		try {
			apply(
				await api.put<NotificationSettings>(
					'/v1/me/notification-settings',
					settingsPatch(settings, draft, {
						tz_offset_min: offsetAt(Date.now()),
						...(zone ? { time_zone: zone } : {})
					})
				)
			);
			saved = true;
		} catch (err) {
			error = describeError(err);
		} finally {
			busy = false;
		}
	}

	function makeException(id: string) {
		if (!draft) return;
		saved = false;
		draft.exceptions[id] = copyChoices(draft.default);
	}

	function removeException(id: string) {
		if (!draft) return;
		saved = false;
		delete draft.exceptions[id];
	}

	/** This phone's switch, in Faro Ally on a phone: the accounts page's commands. */
	async function setThisPhone(on: boolean) {
		const p = platform.push;
		if (!p) return;
		pushBusy = true;
		pushError = '';
		try {
			await (on ? p.enable() : p.disable());
			await load();
		} catch (e) {
			const code = e instanceof ApiError ? e.code : '';
			pushError = PUSH_ERRORS[code] ?? describeError(e);
		} finally {
			pushBusy = false;
		}
	}

	let showPush = $derived(!!settings && settings.push.available);
	let situation = $derived(settings ? pushSituation(settings) : null);
</script>

<svelte:head>
	<title>Notifications · Faro</title>
</svelte:head>

<Gate>
	{#snippet children(user)}
		<div class="page-head">
			<h1>Notifications</h1>
		</div>

		{#if loadError}
			<div class="notice error" role="alert"><p>{loadError}</p></div>
			<button class="secondary small" type="button" onclick={load}>Try again</button>
		{:else if !settings || !draft}
			<p class="muted loading" role="status">Loading…</p>
		{:else}
			<form onsubmit={save} novalidate>
				<section class="card" aria-labelledby="default-title">
					<h2 id="default-title">
						How you hear about people
						<Info label="What notifications contain">
							Emails and pushes never contain details, only that something happened. Open Faro to
							read them. A push wakes Faro Ally on your phone; it says only that something is new.
						</Info>
					</h2>
					<p class="muted">
						For alerts about you and about each member you support, unless you make an exception for
						them below.{#if showPush}{' '}Email and push are separate choices: a push can come
							without an email.{/if}
					</p>
					<NotificationChoiceRows
						bind:choices={draft.default}
						scope="default"
						about="by default"
						push={showPush}
					/>
					{#if showsTamperNote(draft.default)}
						<p class="notice warn small">{TAMPER_NOTE}</p>
					{/if}
				</section>

				<section class="card" aria-labelledby="quiet-title">
					<h2 id="quiet-title">Quiet hours</h2>
					<label class="check">
						<input type="checkbox" bind:checked={draft.quiet.on} />
						Hold emails and pushes until quiet hours end
					</label>
					{#if draft.quiet.on}
						<div class="quiet">
							<label for="q-start">From</label>
							<input id="q-start" type="time" bind:value={draft.quiet.start} />
							<label for="q-end">to</label>
							<input id="q-end" type="time" bind:value={draft.quiet.end} />
						</div>
						{#if quietStale}
							<p class="notice warn small">
								These hours were saved before Faro recorded a time zone, and the clocks have changed
								since, so notifications are held an hour off. Save to keep them at these times.
							</p>
						{/if}
						<p class="muted small">
							They apply to everyone you hear about. Alerts that can't be switched off are held for
							12 hours at most.
						</p>
					{/if}
				</section>

				<section class="card" aria-labelledby="exceptions-title">
					<h2 id="exceptions-title">Exceptions</h2>
					<p class="muted">
						An exception replaces your default for alerts about one person. Quiet hours still apply.
					</p>
					<ul class="rows people">
						{#each settings.people as p (p.id)}
							{@const name = p.you ? 'You' : p.display_name}
							<li id={personAnchor(p.id)}>
								<div class="person-head">
									<strong>{name}</strong>
									{#if draft.exceptions[p.id]}
										<button class="link" type="button" onclick={() => removeException(p.id)}>
											Remove the exception
										</button>
									{:else}
										<span class="muted small">Follows the default</span>
										<button class="link" type="button" onclick={() => makeException(p.id)}>
											Make an exception
										</button>
									{/if}
								</div>
								{#if draft.exceptions[p.id]}
									<NotificationChoiceRows
										bind:choices={draft.exceptions[p.id]}
										scope={personAnchor(p.id)}
										about={p.you ? 'about yourself' : `about ${p.display_name}`}
										push={showPush}
									/>
									{#if showsTamperNote(draft.exceptions[p.id])}
										<p class="notice warn small">{TAMPER_NOTE}</p>
									{/if}
								{/if}
							</li>
						{/each}
					</ul>
					{#if error}<div class="notice error" role="alert"><p>{error}</p></div>{/if}
					<div class="actions">
						<button class="primary" type="submit" disabled={busy}>
							{busy ? 'Saving…' : 'Save'}
						</button>
						{#if saved}<span class="saved" role="status"><Icon name="check" /> Saved</span>{/if}
					</div>
					<p class="muted small">Save keeps this section and the two above it.</p>
				</section>
			</form>

			<section class="card" aria-labelledby="reach-title">
				<h2 id="reach-title">
					Reach outs
					<Info label="About reach outs">
						When someone reaches out to you, you're told right away, after your quiet hours. For
						each person you can let their reach outs through quiet hours, move them to the digest,
						or switch them off. One that comes right away also wakes your phones that have push on.
					</Info>
				</h2>
				<ReachOutSettings />
			</section>

			<section class="card" id={PUSH_ANCHOR} aria-labelledby="push-title">
				<h2 id="push-title">Push on your phones</h2>
				{#if situation === 'no_relay'}
					<p class="muted">
						This instance doesn't send push notifications, so Faro tells you by email.
					</p>
				{:else}
					{#if settings.push.phones.length}
						<ul class="rows">
							{#each settings.push.phones as ph (ph.since_ms + phoneName(ph))}
								<li>
									<div class="row-main">
										<div class="row-title">
											<strong>{phoneName(ph)}</strong>
											{#if ph.this_session}<span class="muted small">(this phone)</span>{/if}
										</div>
										<div class="row-meta">Push on since {date(ph.since_ms)}</div>
									</div>
								</li>
							{/each}
						</ul>
					{:else}
						<p class="notice warn small">
							None of your phones has push on yet, so no phone gets the pushes chosen above.
						</p>
					{/if}
					{#if platform.push}
						<label class="check switch">
							<input
								type="checkbox"
								checked={platform.push.on}
								disabled={pushBusy}
								onchange={(e) => setThisPhone(e.currentTarget.checked)}
								aria-describedby="push-relay-note"
							/>
							Push notifications on this phone
						</label>
						<p class="muted small" id="push-relay-note">{PUSH_RELAY_NOTE}</p>
						{#if pushError}<div class="notice error" role="alert"><p>{pushError}</p></div>{/if}
					{:else}
						<p class="muted small">
							Pushes reach Faro Ally on a phone. Turn them on in Faro Ally on that phone.
						</p>
					{/if}
				{/if}
			</section>

			<section class="card" aria-labelledby="always-title">
				<h2 id="always-title">Always sent</h2>
				<p class="muted">These reach you whatever you choose above.</p>
				<ul class="always">
					<li>
						Alerts that Faro was stopped, removed or interfered with, that a computer stopped
						checking in, isn't sending what it records or was removed, or that records are missing
						or unverified: by email, at least in the hourly digest. A push never takes the place of
						that email.
					</li>
					<li>
						Notices about your own account, or one you're allied with, being disabled by an admin,
						deleted, or its deletion cancelled, and about being removed as someone's ally: by email,
						at least in the hourly digest.
					</li>
					{#if user.roles.admin}
						<li>
							As an admin, the admin log: someone becoming or no longer being an admin, accounts an
							admin creates, disables, re-enables or deletes, and changed settings. By email, right
							away{showPush ? ', and on a phone with push on' : ''}.
						</li>
					{/if}
				</ul>
			</section>
		{/if}
	{/snippet}
</Gate>

<style>
	/* The cards after the form keep the gap cards have between them (app.css). */
	form + .card {
		margin-top: 1rem;
	}

	.quiet {
		display: flex;
		flex-wrap: wrap;
		align-items: center;
		gap: 0.5rem;
		margin-top: 0.6rem;
	}

	.quiet label {
		margin: 0;
		font-weight: 400;
	}

	.person-head {
		display: flex;
		flex-wrap: wrap;
		align-items: baseline;
		gap: 0.25rem 0.75rem;
	}

	.people li {
		scroll-margin-top: 4rem;
	}

	.switch {
		margin-top: 1rem;
		align-items: center;
	}

	.always li + li {
		margin-top: 0.4rem;
	}
</style>
