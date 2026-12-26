// One member's feed, loaded, decrypted and checked: what FeedView shows,
// for one person. FeedView keeps one of these for each person it lists,
// so a single list can hold the viewer's own activity and that of the
// people they support.
//
// Nothing the server says is taken on trust: each item is checked against
// the member's key (the member's own, or the one an ally compared by
// safety code) and its device's signature and hash chain (`verify.ts`).
// Items that fail are marked and their details not shown; gaps in a
// computer's history are listed above the feed.
import { untrack } from 'svelte';
import { api, describeError } from '../api.ts';
import type { AccountPublicKeys } from '../crypto/account.ts';
import type { DeviceEndorsement, DeviceName, Signed } from '../crypto/proto.ts';
import { instance } from '../instance.svelte.ts';
import { keyring } from '../keys/keyring.svelte.ts';
import { endorsements as personEndorsements } from '../keys/endorsements.svelte.ts';
import { composeMessage } from '../reach-out.ts';
import { loadCheckedRecipients } from '../reach-out-api.ts';
import type { BlockListStatus, ChainLink, FeedEntry, FeedNote, Platform, User } from '../types.ts';
import { readExplanation, type Explained } from './notes.ts';
import { lagWarnings } from './block-settings.ts';
import { isIosBody, platformOf, type NameOf } from './describe.ts';
import { currentState, factsOf, nowText, offAlertOf, type OpenedItem } from './now.ts';
import {
	entryKey,
	hasContent,
	loadChain,
	loadFeed,
	openEntry,
	type OpenFailure,
	type Opened
} from './feed.ts';
import {
	allyMemberKey,
	chainRange,
	checkChain,
	checkEntry,
	deviceKeys,
	passed,
	signedDeviceNames,
	type ChainCheck,
	type Gap,
	type ItemCheck,
	type MemberKey
} from './verify.ts';

/** Whose feed, and what the page knows about them. */
export interface FeedSource {
	memberId: string;
	/** The viewer's own feed (`member`), or a member they support (`ally`). */
	viewing: 'member' | 'ally';
	/** What to call them in a list that holds several people ("You", a name). */
	name: string;
	/**
	 * For an ally: the member's keys as the server reports them. Trusted
	 * only once the ally checked them: by the safety code (docs/PROTOCOL.md
	 * §5.2) or the member's private link (§5.3).
	 */
	memberKeys?: AccountPublicKeys | null;
	nameOf?: NameOf;
	deviceNames?: Record<string, string>;
	/** What each device is, where the page knows (the member's own device list). */
	devicePlatforms?: Record<string, Platform>;
}

type Chain =
	| { range: string; status: 'loading' | 'error' }
	| { range: string; status: 'ok'; links: ChainLink[]; complete: boolean };

export class MemberFeed {
	/** Replace it (not its fields) when what the page knows changes. */
	source = $state.raw<FeedSource>({ memberId: '', viewing: 'member', name: '' });
	items = $state<FeedEntry[] | null>(null);
	truncated = $state(false);
	error = $state('');
	loading = $state(false);
	opened = $state<Record<string, Opened | OpenFailure | 'loading'>>({});
	/** The viewer's comparisons failed to load (an ally's checks start from them). */
	loadError = $state('');
	#learnedNames = $state<Record<string, string>>({});
	#serverPlatforms = $state<Record<string, Platform>>({});
	#learnedIos = $state<Record<string, true>>({});
	#endorsements = $state<Record<string, Signed<DeviceEndorsement>>>({});
	#servedNames = $state<Record<string, Signed<DeviceName>>>({});
	#loadedSince = $state(0);
	#blockLists = $state<BlockListStatus | undefined>(undefined);
	/** The member's notes, by `entryKey` (`notes.ts`). */
	#notes = $state<Record<string, FeedNote>>({});
	#chains = $state<Record<string, Chain>>({});
	#viewer: () => User;
	#secret: () => Uint8Array | null;
	#stop: (() => void) | null = null;

	constructor(source: FeedSource, viewer: () => User, secret: () => Uint8Array | null) {
		this.source = source;
		this.#viewer = viewer;
		this.#secret = secret;
	}

	get memberId(): string {
		return this.source.memberId;
	}

	/** Loads the items received since `sinceMs`, keeping what was opened. */
	async load(sinceMs: number, fresh = false) {
		if (fresh) this.#chains = {};
		this.loading = true;
		this.error = '';
		try {
			const r = await loadFeed(this.memberId, sinceMs);
			this.items = r.items;
			this.truncated = r.truncated;
			this.#serverPlatforms = r.platforms;
			this.#endorsements = r.endorsements;
			this.#servedNames = r.names;
			this.#blockLists = r.blockLists;
			this.#notes = r.notes;
			this.#loadedSince = sinceMs;
			// A history that failed to load is fetched again.
			for (const [d, c] of Object.entries(this.#chains))
				if (c.status === 'error') delete this.#chains[d];
		} catch (e) {
			this.error = describeError(e);
		} finally {
			this.loading = false;
		}
	}

	/**
	 * Starts decrypting what is listed and fetching each computer's history
	 * to check it. Call once; `stop` ends it.
	 */
	start() {
		if (this.#stop) return;
		this.#stop = $effect.root(() => {
			$effect(() => {
				if (this.source.viewing === 'ally')
					personEndorsements
						.load(this.#viewer().id)
						.catch((e) => (this.loadError = describeError(e)));
			});

			// Lock clears what was decrypted.
			$effect(() => {
				if (!this.#secret()) this.opened = {};
			});

			// Decrypt everything shown, a few at a time.
			$effect(() => {
				const s = this.#secret();
				const inst = instance.info;
				const list = this.items;
				const viewerId = this.#viewer().id;
				if (!s || !inst || !list) return;
				const todo = untrack(() =>
					list.filter((e) => hasContent(e) && !(entryKey(e) in this.opened))
				);
				if (!todo.length) return;
				untrack(() => {
					for (const e of todo) this.opened[entryKey(e)] = 'loading';
				});
				let i = 0;
				const worker = async () => {
					while (i < todo.length) {
						const e = todo[i++];
						const k = entryKey(e);
						try {
							const o = await openEntry(e, inst.instance_id, viewerId, s);
							this.opened[k] = o;
							// Only what a computer signed names it.
							if (!passed(untrack(() => this.checks[k]))) continue;
							if (o.kind === 'report' && e.type === 'report') {
								this.#learnedNames[e.device_id] = o.report.device_name;
								if (o.report.ios) this.#learnedIos[e.device_id] = true;
							}
							if (o.kind === 'event' && e.device_id && isIosBody(o.body))
								this.#learnedIos[e.device_id] = true;
						} catch (err) {
							this.opened[k] = typeof err === 'string' ? (err as OpenFailure) : 'broken';
						}
					}
				};
				void Promise.all([worker(), worker(), worker(), worker()]);
			});

			// Fetch each checked device's chain over the range the feed covers.
			$effect(() => {
				const list = this.items;
				const ks = this.#keys;
				void this.checks;
				if (!list || !this.memberKey) return;
				untrack(() => {
					for (const [dev, pk] of ks) {
						if (typeof pk === 'string') continue;
						const r = chainRange(list, dev, this.#ok);
						if (!r) continue;
						const range = `${r.lo}-${r.hi}`;
						if (this.#chains[dev]?.range === range) continue;
						this.#chains[dev] = { range, status: 'loading' };
						loadChain(this.memberId, dev, r.lo, r.hi)
							.then((c) => {
								if (this.#chains[dev]?.range === range)
									this.#chains[dev] = { range, status: 'ok', ...c };
							})
							.catch(() => {
								if (this.#chains[dev]?.range === range)
									this.#chains[dev] = { range, status: 'error' };
							});
					}
				});
			});
		});
	}

	stop() {
		this.#stop?.();
		this.#stop = null;
	}

	/**
	 * What a device is, if the page knows: from the member's device list, from
	 * the feed (which tells an ally too), or from what an iPhone sent.
	 */
	platform(id: string | null): Platform | undefined {
		return (
			platformOf(id, this.source.devicePlatforms ?? {}, this.#serverPlatforms) ??
			(id && this.#learnedIos[id] ? ('ios' as const) : undefined)
		);
	}

	device(id: string | null): string {
		if (!id) return 'A computer';
		// The member's own list, then what the member signed (an ally has no
		// list), then what a computer's signed report called itself.
		return (
			this.source.deviceNames?.[id] ??
			this.#signedNames[id] ??
			this.#learnedNames[id] ??
			'A computer'
		);
	}

	nameOf: NameOf = (id) => this.source.nameOf?.(id);

	// ---- Checking (verify.ts) ----------------------------------------------

	comparisonsLoaded = $derived(
		this.source.viewing === 'member' || personEndorsements.list !== null
	);

	/** The member key to check against, and where it came from. */
	memberKey = $derived.by((): MemberKey | null => {
		const k = keyring.keys;
		const viewer = this.#viewer();
		if (this.source.viewing === 'member') {
			return k && k.userId === viewer.id ? { pk: k.signPk, trust: 'own' } : null;
		}
		// An ally checks against the key they compared, even when the
		// instance now serves another (docs/PROTOCOL.md §5.2). Until their
		// comparisons are known (and the keys that read them are open) nothing
		// is checked against a key the instance merely reports.
		const inst = instance.info?.instance_id;
		if (!k || k.userId !== viewer.id || !inst || !this.comparisonsLoaded) return null;
		return allyMemberKey(
			this.source.memberKeys?.sign_pubkey ?? null,
			personEndorsements.endorsedKey(inst, k, this.memberId)
		);
	});

	/** The names the member signed, checked against the member key. */
	#signedNames = $derived(
		this.memberKey && instance.info
			? signedDeviceNames(
					this.memberKey,
					instance.info.instance_id,
					this.memberId,
					this.#servedNames
				)
			: {}
	);

	#keys = $derived(
		this.memberKey && instance.info
			? deviceKeys(this.memberKey, instance.info.instance_id, this.memberId, this.#endorsements)
			: new Map<string, Uint8Array | string>()
	);

	checks = $derived.by(() => {
		const out: Record<string, ItemCheck> = {};
		const inst = instance.info?.instance_id;
		for (const e of this.items ?? []) {
			out[entryKey(e)] = inst
				? checkEntry(e, this.memberKey, this.#keys, inst, this.memberId)
				: { status: 'unchecked' as const };
		}
		return out;
	});

	#ok = (e: FeedEntry) => passed(this.checks[entryKey(e)]);

	/** An item's decrypted content, if it passed its checks. */
	#checkedContent = (e: FeedEntry): OpenedItem | undefined => {
		const o = this.opened[entryKey(e)];
		return typeof o === 'object' && this.#ok(e) ? o : undefined;
	};

	/**
	 * For an alert that says part of monitoring is off: how it stands now,
	 * from what came after it in this feed (`now.ts`). Nothing the server
	 * could have made up says something is back.
	 */
	nowOf(e: FeedEntry): { text: string; tone: 'good' | 'warn' } | undefined {
		if (!e.device_id) return undefined;
		const o = this.#checkedContent(e);
		const alert = offAlertOf(e, o?.kind === 'event' ? o.body : undefined);
		if (!alert) return undefined;
		const facts = factsOf(e.device_id, this.items ?? [], this.#checkedContent);
		return nowText(currentState(alert, facts), alert.aspect, this.device(e.device_id));
	}

	/** Every stored event above urgency `none` received after this must be listed. */
	#listedAfter = $derived(
		this.truncated && this.items?.length
			? this.items[this.items.length - 1].received_at_ms
			: this.#loadedSince
	);

	#chainChecks = $derived.by(() => {
		const out: Record<string, ChainCheck> = {};
		const inst = instance.info?.instance_id;
		const items = this.items;
		if (!items || !inst) return out;
		for (const [dev, c] of Object.entries(this.#chains)) {
			const pk = this.#keys.get(dev);
			const r = chainRange(items, dev, this.#ok);
			if (c.status !== 'ok' || !(pk instanceof Uint8Array) || !r || c.range !== `${r.lo}-${r.hi}`)
				continue;
			out[dev] = checkChain({
				instanceId: inst,
				deviceId: dev,
				devicePk: pk,
				range: r,
				links: c.links,
				complete: c.complete,
				entries: items,
				listedAfterMs: this.#listedAfter,
				ok: this.#ok
			});
		}
		return out;
	});

	// ---- Notes (notes.ts) ----------------------------------------------------

	/** The viewer's own item, which they can resolve and explain. */
	get own(): boolean {
		return this.source.viewing === 'member' && this.memberId === this.#viewer().id;
	}

	/** The viewer marked it resolved (only ever told to them). */
	resolved(e: FeedEntry): boolean {
		return this.#notes[entryKey(e)]?.resolved_at_ms != null;
	}

	/** Each explanation, checked against the member key and opened. */
	explanations = $derived.by(() => {
		const out: Record<string, Explained> = {};
		const inst = instance.info?.instance_id ?? null;
		const me = this.#viewer().id;
		const secret = this.#secret();
		for (const [k, n] of Object.entries(this.#notes)) {
			if (!n.explanation) continue;
			out[k] = readExplanation(
				n.explanation,
				k,
				this.memberId,
				inst,
				this.memberKey,
				me,
				secret,
				n.explained_at_ms
			);
		}
		return out;
	});

	/**
	 * Resolve or reopen an item for the viewer alone, and, on one of their
	 * own, attach (`text`) or remove (`text: null`) its explanation. Throws
	 * what the request threw.
	 */
	async address(e: FeedEntry, change: { resolved?: boolean; text?: string | null }) {
		if (!this.own && change.text !== undefined)
			throw new Error('Only your own activity can be explained.');
		const k = entryKey(e);
		const body: Record<string, unknown> = { item_key: k };
		if (!this.own) body.member_id = this.memberId;
		if (change.resolved !== undefined) body.resolved = change.resolved;
		if (change.text === null) body.remove_explanation = true;
		else if (change.text !== undefined) {
			const keys = keyring.keys;
			if (!keys || keys.userId !== this.memberId) throw new Error('Unlock your keys first.');
			const to = await loadCheckedRecipients(keys, 'explanation');
			body.explanation = composeMessage(keys, to, 'explanation', null, change.text, Date.now(), k);
		}
		await api.put<void>('/v1/me/feed-notes', body);
		const now = Date.now();
		const prev = this.#notes[k] ?? {};
		const next: FeedNote = { ...prev };
		if (change.resolved === true) next.resolved_at_ms = now;
		if (change.resolved === false) delete next.resolved_at_ms;
		if (change.text === null) {
			delete next.explanation;
			delete next.explained_at_ms;
		} else if (body.explanation) {
			next.explanation = body.explanation as FeedNote['explanation'];
			next.explained_at_ms = now;
		}
		this.#notes = { ...this.#notes, [k]: next };
	}

	/** Computers behind the member's latest block list (BLOCKING.md §6.3). */
	lagging = $derived(lagWarnings(this.#blockLists));

	chainsPending = $derived(Object.values(this.#chains).some((c) => c.status === 'loading'));
	chainErrors = $derived(
		Object.entries(this.#chains)
			.filter(([, c]) => c.status === 'error')
			.map(([d]) => d)
	);
	chainCapped = $derived(
		Object.entries(this.#chains)
			.filter(([, c]) => c.status === 'ok' && !c.complete)
			.map(([d]) => d)
	);

	/** An item's check, with what the chain and its content add. */
	verdict(e: FeedEntry): ItemCheck {
		const k = entryKey(e);
		const c = this.checks[k] ?? { status: 'unchecked' };
		if (!passed(c)) return c;
		if (e.type === 'event' && this.#chainChecks[e.device_id]?.notInChain.has(e.seq)) {
			return { status: 'failed', reason: 'it isn’t part of this computer’s history' };
		}
		if (this.opened[k] === 'tampered')
			return { status: 'failed', reason: 'its details were replaced' };
		return c;
	}

	failedCount = $derived(
		(this.items ?? []).filter((e) => this.verdict(e).status === 'failed').length
	);
	gaps = $derived(Object.values(this.#chainChecks).flatMap((c) => c.gaps));
	broken = $derived(
		Object.entries(this.#chainChecks)
			.filter(([, c]) => c.broken)
			.map(([d, c]) => ({ device: d, reason: c.broken! }))
	);

	gapText(g: Gap): string {
		const name = this.device(g.deviceId);
		if (g.kind === 'withheld') {
			const what = (g.eventKind ?? 'event').replaceAll('_', ' ');
			return `The server holds a “${what}” event from ${name} (number ${g.from}) that it left out of this list.`;
		}
		const n = g.to - g.from + 1;
		const which = n === 1 ? `number ${g.from}` : `numbers ${g.from} to ${g.to}`;
		return `${n === 1 ? 'An event' : `${n} events`} from ${name} ${n === 1 ? 'is' : 'are'} missing (${which})${g.inReport ? ', which its daily report counts' : ''}.`;
	}
}
