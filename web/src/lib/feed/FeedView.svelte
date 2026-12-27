<script lang="ts">
	// A feed of alerts, flagged moments, tamper signals and daily reports,
	// newest first: one member's, or several people's in one list (the
	// viewer's own and those of the people they support). The list is
	// metadata from the server; with the viewer's key unlocked, each item's
	// details are fetched and decrypted here. A member sees exactly what
	// their allies see (§6, §12).
	//
	// Each person's items are loaded and checked on their own
	// (`member-feed.svelte.ts`): against that member's key and their
	// devices' signatures and hash chains. Items that fail are marked and
	// their details not shown; gaps in a computer's history are listed above
	// the feed, under the person they concern.
	import { place } from '#place';
	import { onDestroy, untrack } from 'svelte';
	import { count, dateTime, dayDiff, plural, time, weekdayDate } from '../format.ts';
	import { keyring } from '../keys/keyring.svelte.ts';
	import { touchesFeed } from '../live-hint.ts';
	import { onLive } from '../live.ts';
	import type { User } from '../types.ts';
	import { reachOutError } from '../reach-out-api.ts';
	import Icon from '../ui/Icon.svelte';
	import Info from '../ui/Info.svelte';
	import UnlockKeys from '../ui/UnlockKeys.svelte';
	import { bodyTitle, describeBody, describeEntry, reportSummary } from './describe.ts';
	import { entryKey, FAILURE_TEXT, hasContent, thumbnailUrl } from './feed.ts';
	import { MemberFeed, type FeedSource } from './member-feed.svelte.ts';
	import {
		bundleReports,
		isReport,
		isUrgent,
		mergeFeeds,
		onlyRows,
		type Item,
		type Only,
		type Row
	} from './merge.ts';
	import ReportView from './ReportView.svelte';

	let {
		viewer,
		sources
	}: {
		viewer: User;
		/** Whose feeds to list, in the order the person picker offers them. */
		sources: FeedSource[];
	} = $props();

	const WINDOWS = [
		{ days: 1, label: 'Last day' },
		{ days: 7, label: 'Last 7 days' },
		{ days: 30, label: 'Last 30 days' },
		{ days: 90, label: 'Last 90 days' }
	];

	let days = $state(7);
	let only = $state<Only>('all');
	/** A member id, or everyone listed. */
	let person = $state('all');
	let expanded = $state<Record<string, boolean>>({});
	/** Show items the viewer resolved (hidden by default; nobody else is told). */
	let showResolved = $state(false);
	/** Explanations being written, by row key. */
	let drafts = $state<Record<string, string>>({});
	let noteBusy = $state<Record<string, boolean>>({});
	let noteError = $state<Record<string, string>>({});

	async function address(r: Row<MemberFeed>, change: { resolved?: boolean; text?: string | null }) {
		noteBusy[r.key] = true;
		noteError[r.key] = '';
		try {
			await r.feed.address(r.e, change);
			if (change.text !== undefined) delete drafts[r.key];
		} catch (err) {
			noteError[r.key] = reachOutError(err);
		} finally {
			noteBusy[r.key] = false;
		}
	}

	let secret = $derived(keyring.keys?.userId === viewer.id ? keyring.keys.encSecret : null);

	const sinceMs = (d: number) => Date.now() - d * 86400_000;

	let feeds = $state.raw<MemberFeed[]>([]);

	// One feed per person listed: new ones are started and loaded, ones no
	// longer listed are stopped, and the rest take what the page now knows.
	$effect(() => {
		const list = sources;
		untrack(() => {
			const next: MemberFeed[] = [];
			for (const s of list) {
				let f = feeds.find((x) => x.memberId === s.memberId);
				if (f) {
					f.source = s;
				} else {
					f = new MemberFeed(
						s,
						() => viewer,
						() => secret
					);
					f.start();
					void f.load(sinceMs(days), true);
				}
				next.push(f);
			}
			for (const f of feeds) if (!next.includes(f)) f.stop();
			feeds = next;
		});
	});

	// A new time range loads everyone again, histories and all.
	let loadedDays = untrack(() => days);
	$effect(() => {
		const d = days;
		untrack(() => {
			if (d === loadedDays) return;
			loadedDays = d;
			for (const f of feeds) void f.load(sinceMs(d), true);
		});
	});

	function refresh() {
		for (const f of feeds) if (!f.loading) void f.load(sinceMs(days));
	}

	const timer = setInterval(() => {
		if (document.visibilityState === 'visible') refresh();
	}, 120_000);
	onDestroy(() => {
		clearInterval(timer);
		for (const f of feeds) f.stop();
	});

	// A live hint reloads that person's feed at once; one that comes during
	// a load, once more after it. The two-minute refresh above stays for when
	// hints can't come.
	const again = new Set<MemberFeed>();
	onDestroy(
		onLive((h) => {
			for (const f of feeds) {
				if (!touchesFeed(h, f.memberId)) continue;
				if (f.loading) again.add(f);
				else void f.load(sinceMs(days));
			}
		})
	);
	$effect(() => {
		for (const f of feeds) {
			if (f.loading || !again.has(f)) continue;
			again.delete(f);
			untrack(() => void f.load(sinceMs(days)));
		}
	});

	let multi = $derived(feeds.length > 1);
	let loading = $derived(feeds.some((f) => f.loading));

	// Someone no longer listed (an ally removed, say): back to everyone.
	$effect(() => {
		if (person !== 'all' && !feeds.some((f) => f.memberId === person)) person = 'all';
	});

	let visible = $derived(person === 'all' ? feeds : feeds.filter((f) => f.memberId === person));

	/** Everyone's items in one list, newest first. */
	let rows = $derived(mergeFeeds(feeds, person, entryKey));

	/** Nothing to show until everyone listed has answered (or failed to). */
	let settled = $derived(visible.every((f) => f.items !== null || f.error));

	/** What the viewer resolved is left out unless asked for. */
	let resolvedCount = $derived(rows.filter((r) => r.feed.resolved(r.e)).length);
	let open = $derived(showResolved ? rows : rows.filter((r) => !r.feed.resolved(r.e)));
	let shown = $derived(onlyRows(open, only));
	let urgentCount = $derived(open.filter((r) => isUrgent(r.e)).length);
	let reportCount = $derived(open.filter((r) => isReport(r.e)).length);

	function dayLabel(ms: number): string {
		const shift = dayDiff(ms, Date.now());
		if (shift === 0) return 'Today';
		if (shift === -1) return 'Yesterday';
		return weekdayDate(ms);
	}

	let groups = $derived.by(() => {
		const days: { label: string; rows: Row<MemberFeed>[] }[] = [];
		for (const r of shown) {
			const label = dayLabel(r.e.received_at_ms);
			if (days.at(-1)?.label === label) days.at(-1)!.rows.push(r);
			else days.push({ label, rows: [r] });
		}
		// Everything shows each person's daily reports of a day as one row;
		// Reports lists them one by one. One that failed its checks stays on
		// its own, so a problem is never folded away.
		return days.map(({ label, rows }) => ({
			label,
			items:
				only === 'all'
					? bundleReports(rows, label, (r) => r.feed.verdict(r.e).status === 'failed')
					: rows.map((row): Item<MemberFeed> => ({ kind: 'row', row }))
		}));
	});
</script>

{#snippet notices(f: MemberFeed)}
	{@const own = f.source.viewing === 'member'}
	{@const who = multi ? (own ? 'You' : f.source.name) : ''}
	{#if f.error}
		<div class="notice error" role="alert">
			<p>
				{#if who}<strong>{who}:</strong>{' '}{/if}{f.error}
			</p>
		</div>
	{:else if f.items}
		{#if !own && !f.memberKey}
			<div class="notice warn">
				<p>
					{#if who}<strong>{who}:</strong>
					{/if}
					{#if !secret}
						Nothing here can be checked until you unlock your keys.
					{:else if !f.comparisonsLoaded}
						{f.loadError || 'Loading whose keys you checked…'}
					{:else}
						Nothing here can be checked yet: this person hasn't set up their keys, so their
						computers' signatures can't be confirmed.
					{/if}
				</p>
			</div>
		{:else if f.memberKey?.trust === 'unchecked'}
			<div class="notice warn">
				<p>
					<strong>{who ? `${who}: not` : 'Not'} confirmed yet.</strong> These items are signed by
					computers approved with the key the server reports for this person, but you haven't
					checked that key, so the server could have made them up. Compare safety codes (the
					<em>Safety code</em> tab{multi ? ' of this person, under Supporting' : ''}) to confirm
					them.
				</p>
			</div>
		{:else if f.memberKey?.trust === 'changed'}
			<div class="notice error" role="alert">
				<p>
					<strong>{who || 'This person'} replaced their keys</strong> since you checked them. Items are
					checked against the old keys, so anything signed with the new one shows as not verified until
					you compare the new safety code.
				</p>
			</div>
		{/if}
		{#if f.lagging.length}
			<div class="notice warn">
				{#each f.lagging as w (w)}<p>
						{#if who}<strong>{who}:</strong>{' '}{/if}{w}
					</p>{/each}
				<p class="muted small">
					A computer takes up a new list within seconds while it is online, an Android phone while
					its screen is on (or when it next comes on), and an iPhone within 5 minutes while it is
					awake. Until it does, the older list is what it blocks.
				</p>
			</div>
		{/if}
		{#if f.failedCount || f.gaps.length || f.broken.length || f.chainErrors.length}
			<div class="notice error" role="alert">
				{#if who}<p><strong>{who}</strong></p>{/if}
				{#if f.failedCount}
					<p>
						<strong>
							{f.failedCount === 1 ? 'One item' : `${f.failedCount} items`} failed {f.failedCount ===
							1
								? 'its'
								: 'their'} checks.
						</strong>
						{f.failedCount === 1 ? "It isn't" : "They aren't"} what this person's computers signed, so
						the server may have made {f.failedCount === 1 ? 'it' : 'them'} up or changed {f.failedCount ===
						1
							? 'it'
							: 'them'}. {f.failedCount === 1 ? 'It is' : 'They are'} marked below, without details.
					</p>
				{/if}
				{#if f.gaps.length || f.broken.length}
					<p><strong>The history the server provided has gaps:</strong></p>
					<ul class="gaps">
						{#each f.broken as b (b.device)}<li>
								{f.device(b.device)}'s history doesn't add up: {b.reason}.
							</li>{/each}
						{#each f.gaps as g (`${g.deviceId}:${g.kind}:${g.from}`)}<li>{f.gapText(g)}</li>{/each}
					</ul>
					<p class="small">
						A computer can lose events it couldn't send (the server then also raises a “chain gap”
						alert), or the server may be holding something back. Talk with {own
							? 'your allies'
							: 'this person'} about it.
					</p>
				{/if}
				{#if f.chainErrors.length}
					<p class="small">
						The history of {f.chainErrors.map((d) => f.device(d)).join(', ')} couldn't be loaded, so gaps
						there aren't checked. Refresh to try again.
					</p>
				{/if}
			</div>
		{:else if f.chainsPending}
			<p class="muted small" role="status">
				Checking {who ? `${who === 'You' ? 'your' : `${who}'s`}` : 'each'} computers' history…
			</p>
		{:else if f.memberKey && (f.memberKey.trust === 'own' || f.memberKey.trust === 'checked') && f.items.length}
			<p class="muted small checked">
				<Icon name="check" />
				{#if who}<strong>{who}:</strong>{/if} Every event and report {multi ? '' : 'below '}is
				signed by one of {own ? 'your' : 'their'} computers, and their history has no gaps.
			</p>
		{/if}
		{#if f.chainCapped.length}
			<p class="muted small">
				Only part of the history of {f.chainCapped.map((d) => f.device(d)).join(', ')} was checked. Choose
				a shorter range to check all of it.
			</p>
		{/if}
		{#if f.truncated && f.items.length}
			<div class="notice warn">
				<p>
					Showing the most recent {count(f.items.length)} items{who
						? ` for ${who === 'You' ? 'you' : who}`
						: ''}, back to {dateTime(f.items[f.items.length - 1].received_at_ms)}. Older items in
					this range aren't shown.
				</p>
			</div>
		{/if}
	{/if}
{/snippet}

{#if !secret}
	<div class="unlock-wrap">
		<h2>Unlock to see the details</h2>
		<p class="muted">
			Below is what the server knows: what kind of thing happened, and when. The details are
			encrypted; your keys open them in {place.here}.
		</p>
		<UnlockKeys user={viewer} />
	</div>
{/if}

<div class="toolbar">
	<div class="filters">
		{#if multi}
			<label class="visually-hidden" for="feed-person">Person</label>
			<select id="feed-person" bind:value={person}>
				<option value="all">Everyone</option>
				{#each feeds as f (f.memberId)}<option value={f.memberId}>{f.source.name}</option>{/each}
			</select>
		{/if}
		<label class="visually-hidden" for="feed-window">Time range</label>
		<select id="feed-window" bind:value={days}>
			{#each WINDOWS as w (w.days)}<option value={w.days}>{w.label}</option>{/each}
		</select>
		<div class="seg" role="group" aria-label="Show">
			<button
				type="button"
				class:on={only === 'all'}
				aria-pressed={only === 'all'}
				onclick={() => (only = 'all')}
			>
				Everything
			</button>
			<button
				type="button"
				class:on={only === 'urgent'}
				aria-pressed={only === 'urgent'}
				onclick={() => (only = 'urgent')}
			>
				Urgent{urgentCount ? ` (${urgentCount})` : ''}
			</button>
			<button
				type="button"
				class:on={only === 'reports'}
				aria-pressed={only === 'reports'}
				onclick={() => (only = 'reports')}
			>
				Reports{reportCount ? ` (${reportCount})` : ''}
			</button>
		</div>
	</div>
	<div class="filters">
		{#if resolvedCount || showResolved}
			<label class="check small">
				<input type="checkbox" bind:checked={showResolved} />
				Show resolved{resolvedCount ? ` (${resolvedCount})` : ''}
			</label>
		{/if}
		<button class="secondary small" type="button" onclick={refresh} disabled={loading}>
			{loading ? 'Refreshing…' : 'Refresh'}
		</button>
	</div>
</div>

{#each visible as f (f.memberId)}{@render notices(f)}{/each}

{#snippet entry(r: Row<MemberFeed>)}
	{@const f = r.feed}
	{@const e = r.e}
	{@const k = entryKey(e)}
	{@const d = describeEntry(e, f.nameOf, f.device(e.device_id), f.platform(e.device_id))}
	{@const o = f.opened[k]}
	{@const v = f.verdict(e)}
	{@const title =
		(typeof o === 'object' &&
			v.status !== 'failed' &&
			o.kind === 'event' &&
			bodyTitle(o.body, f.device(e.device_id), f.platform(e.device_id))) ||
		d.title}
	{@const done = f.resolved(e)}
	{@const now = v.status === 'failed' ? undefined : f.nowOf(e)}
	{@const x = f.explanations[k]}
	<li class="tone-{d.tone}" class:resolved={done}>
		<div class="entry">
			<span class="dot" aria-hidden="true"></span>
			<div class="body">
				<div class="row-title">
					<strong>{title}</strong>
					{#if e.type !== 'report' && e.urgency === 'urgent'}<span class="chip urgent">
							Urgent
						</span>{/if}
					{#if e.type === 'alert'}<span
							class="chip"
							title="Raised by the server from what it can see"
						>
							Server
						</span>{/if}
					{#if done}<span class="chip good">Resolved</span>{/if}
					{#if v.status === 'failed'}<span class="chip off">Not verified</span>
					{:else if v.status === 'unconfirmed'}<span
							class="chip pending"
							title="Signed by a computer approved with a key you haven't checked"
						>
							Unconfirmed
						</span>{/if}
				</div>
				<div class="row-meta">
					{#if multi}<span class="who">{f.source.name}</span> ·
					{/if}<span class="time" title={dateTime(e.received_at_ms)}>
						{time(e.received_at_ms)}
					</span>
					{#if e.type === 'event' || e.type === 'report'}
						· {f.device(e.device_id)}{/if}
					{#if d.text && e.type === 'alert'}
						· {d.text}{/if}
				</div>
				{#if v.status === 'failed'}
					<p class="small unverified">
						<Icon name="alert" /> Not verified: {v.reason}. It may not have come from {f.device(
							e.device_id
						)} at all.
					</p>
				{/if}

				<!-- Content comes from a device: if it doesn't render, only this item fails. -->
				<svelte:boundary>
					{#if hasContent(e)}
						{#if v.status === 'failed'}
							<p class="muted small">Details not shown, because this item failed its checks.</p>
						{:else if !secret}
							<p class="locked small"><Icon name="lock" /> Details encrypted</p>
						{:else if o === 'loading' || o === undefined}
							<p class="muted small">Decrypting…</p>
						{:else if typeof o === 'string'}
							<p class="muted small">{FAILURE_TEXT[o]}</p>
						{:else if o.kind === 'event'}
							<ul class="details small">
								{#each describeBody(o.body, f.device(e.device_id), Date.now(), f.platform(e.device_id)) as line, i (i)}<li>
										{line}
									</li>{/each}
							</ul>
							{#if o.body.type === 'flag' && o.body.thumbnail}
								{@const url = thumbnailUrl(o.body.thumbnail)}
								{#if url}
									<img
										class="thumb"
										src={url}
										alt="Blurred thumbnail of the screen"
										width={o.body.thumbnail.width}
										height={o.body.thumbnail.height}
									/>
								{/if}
							{/if}
						{:else}
							<p class="small">{reportSummary(o.report)}</p>
							<button
								class="link small"
								type="button"
								onclick={() => (expanded[r.key] = !expanded[r.key])}
								aria-expanded={!!expanded[r.key]}
							>
								{expanded[r.key] ? 'Hide the report' : 'Show the report'}
							</button>
							{#if expanded[r.key]}<ReportView
									report={o.report}
									platform={f.platform(e.device_id)}
								/>{/if}
						{/if}
					{/if}
					{#snippet failed()}
						<p class="muted small">{FAILURE_TEXT.unreadable}</p>
					{/snippet}
				</svelte:boundary>

				{#if now}
					<!-- How things stand now (now.ts): context next to the alert, which keeps its meaning. -->
					<p class="now small now-{now.tone}">
						<Icon name={now.tone === 'good' ? 'check' : 'alert'} />
						<span><strong>Now:</strong> {now.text}</span>
					</p>
				{/if}

				{#if x}
					<div class="explanation small">
						<p class="ex-head">
							<strong>{f.own ? 'Your explanation' : `${f.source.name} explained`}</strong>
							{#if x.status === 'ok' && (x.trust === 'own' || x.trust === 'checked')}
								<Info icon="check" tone="ok" label="Signed by {f.own ? 'you' : f.source.name}">
									Signed by {f.own ? 'you' : f.source.name}{x.trust === 'checked'
										? ', whose keys you checked'
										: ''}. The server can't read or change it.
								</Info>
							{/if}
						</p>
						{#if x.status === 'ok'}
							<p class="ex-text">{x.text}</p>
						{:else if x.status === 'locked'}
							<p class="locked"><Icon name="lock" /> Encrypted</p>
						{:else if x.status === 'unreadable'}
							<p class="muted">It wasn't sealed to you, so it can't be shown.</p>
						{:else if x.status === 'unchecked'}
							<p class="muted">It can't be checked yet, so it isn't shown.</p>
						{:else}
							<p class="unverified"><Icon name="alert" /> Not verified: {x.reason}.</p>
						{/if}
					</div>
				{/if}

				{#if v.status !== 'failed'}
					{#if f.own && drafts[r.key] !== undefined}
						<form
							class="explain"
							onsubmit={(ev) => {
								ev.preventDefault();
								void address(r, { resolved: true, text: drafts[r.key].trim() });
							}}
						>
							<label class="small" for="ex-{r.key}">
								What was this? Your allies will read it, and only they can.
							</label>
							<textarea id="ex-{r.key}" rows="2" maxlength="500" bind:value={drafts[r.key]}
							></textarea>
							<div class="actions">
								<button
									class="primary small"
									type="submit"
									disabled={noteBusy[r.key] || !drafts[r.key].trim() || !secret}
								>
									{noteBusy[r.key] ? 'Sending…' : 'Send and resolve'}
								</button>
								<button class="secondary small" type="button" onclick={() => delete drafts[r.key]}>
									Cancel
								</button>
							</div>
						</form>
					{:else}
						<div class="note-actions">
							<button
								class="link small"
								type="button"
								disabled={noteBusy[r.key]}
								onclick={() => address(r, { resolved: !done })}
							>
								{done ? 'Reopen' : 'Resolve'}
							</button>
							{#if f.own && secret}
								<button
									class="link small"
									type="button"
									onclick={() => (drafts[r.key] = x?.status === 'ok' ? x.text : '')}
								>
									{x ? 'Edit explanation' : 'Explain…'}
								</button>
							{/if}
							{#if f.own && x}
								<button
									class="link small"
									type="button"
									disabled={noteBusy[r.key]}
									onclick={() => address(r, { text: null })}
								>
									Remove explanation
								</button>
							{/if}
						</div>
					{/if}
					{#if noteError[r.key]}<p class="field-error small" role="alert">
							{noteError[r.key]}
						</p>{/if}
				{/if}
			</div>
		</div>
	</li>
{/snippet}

{#if !settled && !rows.length}
	<p class="muted loading" role="status">Loading…</p>
{:else if shown.length === 0}
	{#if !visible.every((f) => f.error)}
		<div class="empty">
			<p>
				{resolvedCount && !showResolved && rows.length
					? 'Everything here is resolved.'
					: only === 'urgent'
						? 'Nothing urgent in this time range.'
						: only === 'reports'
							? 'No daily reports in this time range.'
							: 'Nothing in this time range.'}
			</p>
			<p class="small">
				Everyday screen checks that found nothing don't show up here; they are counted in daily
				reports.
			</p>
		</div>
	{/if}
{:else}
	{#each groups as g (g.label)}
		<h3 class="day">{g.label}</h3>
		<ul class="rows feed">
			{#each g.items as it (it.kind === 'row' ? it.row.key : it.key)}
				{#if it.kind === 'row'}
					{@render entry(it.row)}
				{:else}
					{@const f = it.feed}
					{@const open = !!expanded[it.key]}
					<li class="tone-info bundle">
						<div class="entry">
							<span class="dot" aria-hidden="true"></span>
							<div class="body">
								<div class="row-title">
									<strong>Daily reports</strong>
								</div>
								<div class="row-meta">
									{#if multi}<span class="who">{f.source.name}</span> ·{' '}{/if}{plural(
										it.rows.length,
										'device'
									)}:
									{it.rows.map((r) => f.device(r.e.device_id)).join(', ')}
								</div>
								<button
									class="link small"
									type="button"
									onclick={() => (expanded[it.key] = !open)}
									aria-expanded={open}
								>
									{open ? 'Hide them' : 'Show each one'}
								</button>
							</div>
						</div>
						{#if open}
							<ul class="rows feed nested">
								{#each it.rows as r (r.key)}{@render entry(r)}{/each}
							</ul>
						{/if}
					</li>
				{/if}
			{/each}
		</ul>
	{/each}
{/if}

<style>
	.unlock-wrap {
		margin-bottom: 1.5rem;
	}

	li.resolved .body > :not(.note-actions):not(.explanation) {
		opacity: 0.7;
	}

	.explanation {
		margin-top: 0.5rem;
		padding: 0.5rem 0.75rem;
		border-left: 3px solid var(--border-strong);
		background: var(--surface-2, transparent);
		border-radius: var(--radius-sm);
	}

	.explanation p {
		margin: 0;
	}

	.ex-head {
		display: flex;
		align-items: center;
		gap: 0.35rem;
	}

	.ex-text {
		white-space: pre-wrap;
		overflow-wrap: anywhere;
	}

	.note-actions {
		display: flex;
		flex-wrap: wrap;
		gap: 0.35rem;
		margin: 0.45rem 0 0 -0.5rem;
	}

	/* Quiet until pointed at: every row has them. */
	.note-actions button {
		padding: 0.15rem 0.5rem;
		border-radius: var(--radius-sm);
		color: var(--muted);
		font-family: var(--mono);
		font-size: 0.76rem;
		text-decoration: none;
	}

	.note-actions button:active:not(:disabled),
	.note-actions button:focus-visible {
		background: var(--surface-2);
		color: var(--accent);
	}

	@media (hover: hover) {
		.note-actions button:hover:not(:disabled) {
			background: var(--surface-2);
			color: var(--accent);
		}
	}

	.explain {
		display: grid;
		gap: 0.4rem;
		margin-top: 0.5rem;
		max-width: 36rem;
	}

	.explain textarea {
		width: 100%;
	}

	/* A question in the page's own voice, not a form heading. */
	.explain label {
		font-family: var(--font);
		font-weight: 400;
		letter-spacing: 0;
		color: var(--muted);
	}

	.check {
		display: inline-flex;
		align-items: center;
		gap: 0.35rem;
	}

	.toolbar {
		display: flex;
		flex-wrap: wrap;
		align-items: center;
		justify-content: space-between;
		gap: 0.75rem;
		margin-bottom: 1rem;
	}

	.filters {
		display: flex;
		flex-wrap: wrap;
		gap: 0.6rem;
		align-items: center;
	}

	.seg {
		display: inline-flex;
		border: 1px solid var(--border-strong);
		border-radius: var(--radius-sm);
		overflow: hidden;
	}

	.seg button {
		background: var(--surface);
		color: var(--muted);
		border: none;
		border-radius: 0;
		min-height: 2.2rem;
		padding: 0.35rem 0.75rem;
		font-size: 0.78rem;
		font-variant-numeric: tabular-nums;
	}

	.seg button + button {
		border-left: 1px solid var(--border-strong);
	}

	.seg button:active:not(.on) {
		background: var(--surface-2);
		color: var(--text);
	}

	@media (hover: hover) {
		.seg button:hover:not(.on) {
			background: var(--surface-2);
			color: var(--text);
		}
	}

	.seg button.on {
		background: var(--accent-soft);
		color: var(--accent);
	}

	.day {
		font-size: 0.7rem;
		font-weight: 500;
		text-transform: uppercase;
		letter-spacing: 0.09em;
		color: var(--muted);
		margin: 1.5rem 0 0.5rem;
	}

	.entry {
		display: flex;
		gap: 0.75rem;
	}

	.dot {
		width: 0.5rem;
		height: 0.5rem;
		border-radius: 50%;
		margin-top: 0.55rem;
		flex: none;
		background: var(--border-strong);
	}

	.who {
		font-weight: 600;
		color: var(--text);
	}

	.time {
		font-family: var(--mono);
		font-size: 0.78rem;
		font-variant-numeric: tabular-nums;
	}

	.tone-urgent .dot {
		background: var(--danger);
	}

	.tone-normal .dot {
		background: var(--brand);
	}

	.tone-good .dot {
		background: var(--ok);
	}

	/* A person's daily reports of a day, opened: their rows, indented. */
	.nested {
		margin: 0.6rem 0 0 1.4rem;
		box-shadow: none;
	}

	.tone-info .dot {
		background: var(--seq-3);
	}

	.body {
		min-width: 0;
		flex: 1;
	}

	.details {
		margin: 0.4rem 0 0;
		padding-left: 1.1rem;
		overflow-wrap: anywhere;
	}

	.locked {
		display: flex;
		align-items: center;
		gap: 0.4rem;
		color: var(--muted);
		font-family: var(--mono);
		font-size: 0.78rem;
		margin: 0.35rem 0 0;
	}

	.unverified {
		color: var(--danger);
		margin: 0.35rem 0 0;
	}

	/* How an "off" alert stands now (now.ts). */
	.now {
		display: flex;
		align-items: flex-start;
		gap: 0.4rem;
		margin: 0.4rem 0 0;
		padding: 0.35rem 0.55rem;
		border-radius: 6px;
		background: var(--warn-bg);
		overflow-wrap: anywhere;
	}

	.now :global(.icon) {
		flex: none;
		margin-top: 0.15rem;
		color: var(--warn);
	}

	.now-good :global(.icon) {
		color: var(--ok);
	}

	.now-good {
		background: none;
		padding-left: 0;
	}

	.gaps {
		margin: 0.3rem 0 0.5rem;
		padding-left: 1.1rem;
	}

	.checked {
		margin: 0 0 1rem;
	}

	.checked :global(.icon) {
		color: var(--ok);
	}

	.body > p.small {
		margin: 0.35rem 0 0.2rem;
	}

	.thumb {
		display: block;
		margin-top: 0.6rem;
		width: 160px;
		max-width: 100%;
		height: auto;
		border-radius: var(--radius-sm);
		border: 1px solid var(--border);
	}
</style>
