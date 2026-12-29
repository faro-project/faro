<script lang="ts">
	// The member's computers (ARCHITECTURE.md §7 "Member" steps 2 and 3).
	//
	// 1. "Add a device" creates a one-time code (10 minutes) and shows it with
	//    the enrollment link, as a QR code for a phone and as a link for a
	//    computer. The link carries `m`, the fingerprint of the member key,
	//    taken from the *unlocked* key so a server can't swap in its own, and
	//    `s`, a secret made from the account's seed (PROTOCOL.md §5.3), which
	//    the server is never sent. The recipient list is shown beside it.
	// 2. The computer enrolls and appears here as waiting, with its proof
	//    that it held that secret. `keys/enroll-verdict.ts` decides what
	//    happens next: a proof from a link this page made is approved at once
	//    and said so, if the list to sign is still the one shown beside the
	//    link; one from another link of the member's takes a click; and
	//    without a valid proof the member compares the key fingerprints.
	//    Approving signs a device endorsement anchored to the current
	//    recipient list (`min_manifest`). That list is checked against the
	//    highest one this browser has signed or seen (no rollback to a list
	//    that still names a removed ally) and shown, names and key ids.
	//    It also signs the computer's name (PROTOCOL.md §5, `DeviceName`), so
	//    allies' feeds can name it; computers approved before that are named
	//    on the next visit (`device-names.ts`).
	// 3. Removing an active computer stops its monitoring, so the server
	//    alerts the member's allies (urgent, can't be switched off).

	import { place } from '#place';
	import { onDestroy, untrack } from 'svelte';
	import { resolve } from '$app/paths';
	import { api, ApiError, describeError, seg } from '#lib/api.ts';
	import { unb64 } from '#lib/crypto/bytes.ts';
	import { keyId } from '#lib/crypto/keys.ts';
	import { makeLinkSecret } from '#lib/crypto/link-proof.ts';
	import {
		deviceEndorsementSigningBytes,
		manifestRef,
		signWith,
		type DeviceEndorsement,
		type RecipientManifest,
		type Signed
	} from '#lib/crypto/proto.ts';
	import { ago, date, dateTime } from '#lib/format.ts';
	import { reissueIfNeeded } from '#lib/blocking-api.ts';
	import { namePath, needsSignedName, signName, type Namer } from '#lib/device-names.ts';
	import { buildEnrollLink } from '#lib/enroll-link.ts';
	import { platform } from '#platform';
	import { anyBehind, lagText } from '#lib/feed/block-settings.ts';
	import { instance } from '#lib/instance.svelte.ts';
	import {
		beginReview,
		isTicked,
		keyChanged,
		keyToApprove,
		setTick,
		type KeyReview
	} from '#lib/keys/compared.ts';
	import {
		ALONE_GRACE_MS,
		answered,
		enrollVerdicts,
		linkMade,
		listed,
		mayApproveAlone,
		NO_LINKS,
		provenKey,
		spend,
		type EnrollVerdict,
		type PageLinks
	} from '#lib/keys/enroll-verdict.ts';
	import { keyring, type AccountKeys } from '#lib/keys/keyring.svelte.ts';
	import { ensureManifest } from '#lib/keys/manifests.ts';
	import { session } from '#lib/session.svelte.ts';
	import type { DeviceSummary, EnrollCode, Platform } from '#lib/types.ts';
	import Gate from '#lib/ui/Gate.svelte';
	import { afterClose } from '#lib/ui/dialog.ts';
	import Icon from '#lib/ui/Icon.svelte';
	import Info from '#lib/ui/Info.svelte';
	import QrCode from '#lib/ui/QrCode.svelte';
	import RecipientList from '#lib/ui/RecipientList.svelte';
	import UnlockKeys from '#lib/ui/UnlockKeys.svelte';

	let devices = $state<DeviceSummary[] | null>(null);
	let loadError = $state('');
	let loadedFor = '';

	// The steps for adding a device are open. They are the same for a
	// computer and a phone (docs/IOS.md §14): one code, shown every way a
	// device can take it.
	let adding = $state(false);
	/** A code, with the link made for it: once, since each secret is new. */
	interface Offer {
		code: string;
		/** Empty when it couldn't be built, with the reason in `error`. */
		link: string;
		/** The same without the secret, for the terminal commands. */
		commandLink: string;
		error: string;
		nonce: string;
		/** The recipient list shown beside the link. */
		list: RecipientManifest;
		/** By this browser's clock, never the instance's. */
		expiresAtMs: number;
		/** By the instance's clock, to compare with `enrolled_at_ms`. */
		madeAtMs: number;
		/**
		 * A device has joined since, so the code is probably used up. It stays
		 * so when that device is removed again.
		 */
		used: boolean;
	}
	/** How long a code works (`ENROLL_CODE_TTL_MS` in the instance). */
	const CODE_TTL_MS = 10 * 60 * 1000;
	/** Look for new computers this often, until `ALONE_GRACE_MS` after a code expired. */
	const POLL_MS = 3000;
	let offer = $state.raw<Offer | null>(null);
	let codeBusy = $state(false);
	let codeError = $state('');
	let pollUntil = 0;
	let now = $state(Date.now());

	/**
	 * The computer being approved, and the key the member ticked for. The
	 * page shows and signs the key the latest list names, and only once the
	 * tick is for that key (#226): the list is fetched again while a code
	 * is showing.
	 */
	let review = $state<KeyReview | null>(null);
	/** The computer an approval is under way for: one at a time. */
	let approving = $state<string | null>(null);
	/** The one the page is approving by itself. */
	let approvingAlone = $state<string | null>(null);
	/** Why the last approval of a computer failed, by device id. */
	let approveErrors = $state<Record<string, string>>({});
	let done = $state('');
	/** The checked list a device is anchored to, as shown. */
	let anchor = $state.raw<Signed<RecipientManifest> | null>(null);
	let anchorBusy = $state(false);
	let anchorError = $state('');

	/**
	 * The links made on this page, and the devices it already has an answer
	 * for. In memory only: after a reload the member is asked.
	 */
	let links = $state.raw<PageLinks>(NO_LINKS);
	/** Computers this page approved by itself, and the list each encrypts to. */
	let added = $state.raw<{ device: DeviceSummary; list: RecipientManifest; note: string }[]>([]);
	/** The key each waiting computer was first listed with here (#226). */
	const firstKeys = new Map<string, string>();

	let removeDialog = $state<HTMLDialogElement | null>(null);
	let removing = $state<DeviceSummary | null>(null);
	let removeBusy = $state(false);
	let removeError = $state('');

	const PLATFORM: Record<Platform, string> = {
		macos: 'Mac',
		windows: 'Windows',
		linux: 'Linux',
		ios: 'iPhone',
		android: 'Android'
	};

	let loads = 0;
	let applied = 0;
	async function load() {
		const n = ++loads;
		loadError = '';
		try {
			const list = await api.get<DeviceSummary[]>('/v1/me/devices');
			// An answer that a newer one overtook would show an approved
			// computer as waiting again.
			if (n < applied) return;
			applied = n;
			for (const d of list) {
				if (!firstKeys.has(d.device_id)) firstKeys.set(d.device_id, d.sign_pubkey);
			}
			const o = offer;
			if (
				o &&
				!o.used &&
				list.some((d) => d.link_proof?.nonce === o.nonce || d.enrolled_at_ms >= o.madeAtMs)
			) {
				offer = { ...o, used: true };
			}
			links = listed(links, list);
			devices = list;
		} catch (e) {
			loadError = describeError(e);
		}
	}

	$effect(() => {
		const u = session.user;
		if (u?.roles.member && u.id !== loadedFor) {
			loadedFor = u.id;
			// Nothing made for one account is offered to another.
			adding = false;
			offer = null;
			links = NO_LINKS;
			firstKeys.clear();
			added = [];
			review = null;
			anchor = null;
			anchorError = '';
			approveErrors = {};
			done = '';
			void load();
		}
	});

	/** This account's unlocked keys. Unlike `keyring.for`, reading them doesn't put off the idle lock. */
	let myKeys = $derived(keyring.keys?.userId === session.user?.id ? keyring.keys : null);

	/** Who signs device names here, once the keys are open. */
	function namer(): Namer | null {
		const keys = keyring.for(session.user?.id);
		const inst = instance.info;
		if (!keys || !inst) return null;
		return {
			instanceId: inst.instance_id,
			memberId: keys.userId,
			signSeed: keys.signSeed,
			signPk: keys.signPk
		};
	}

	/** Sign and store `d`'s name. Best effort: allies fall back to other names. */
	async function nameDevice(d: DeviceSummary, n: Namer): Promise<boolean> {
		try {
			await api.put(namePath(d.device_id), signName(d, n, Date.now()));
			return true;
		} catch {
			return false;
		}
	}

	// Computers approved before names were signed, or whose name was signed
	// with keys since replaced, are named for allies once per visit.
	let namesTried = false;
	$effect(() => {
		const n = namer();
		if (namesTried || !n || !devices || deleting) return;
		const unnamed = devices.filter((d) => needsSignedName(d, n));
		namesTried = true;
		if (unnamed.length === 0) return;
		void (async () => {
			let any = false;
			for (const d of unnamed) any = (await nameDevice(d, n)) || any;
			if (any) await load();
		})();
	});

	// A computer approved before it had a list key, or before blocking was on
	// it, can't open a list saved earlier. Once its key appears, this browser
	// re-issues the list with the same contents, sealed to it too
	// (docs/BLOCKING.md §6.4), as the Blocking page does. Only a key that is
	// missing from the latest list leads to a new version, and it's tried once
	// per visit.
	let reissueTried = false;
	$effect(() => {
		const keys = keyring.for(session.user?.id);
		const inst = instance.info;
		if (reissueTried || !keys || !inst || !devices || deleting || !anyBehind(devices)) return;
		reissueTried = true;
		void (async () => {
			try {
				const r = await reissueIfNeeded(keys, inst.instance_id);
				if (r.kind === 'issued') {
					done = `Your block list (now version ${r.version}) was sent to a computer that had not had it yet.`;
					await load();
				}
			} catch {
				// Another tab saved first, or the instance is unreachable: the next
				// visit here or to the Blocking page tries again.
			}
		})();
	});

	// After a code was made, look for the new computer, and a little longer
	// than the code works. By the clock, because a background tab ticks slowly.
	let lastPoll = 0;
	const tick = setInterval(() => {
		now = Date.now();
		if (now < pollUntil && now - lastPoll >= POLL_MS) {
			lastPoll = now;
			void load();
		}
	}, 1000);
	onDestroy(() => clearInterval(tick));

	let pending = $derived(devices?.filter((d) => d.status === 'pending_endorsement') ?? []);
	// While the account is being deleted, nothing new joins it (§12).
	let deleting = $derived(!!session.deletion);
	let active = $derived(
		(devices?.filter((d) => d.status === 'active') ?? []).sort((a, b) =>
			a.name.localeCompare(b.name)
		)
	);

	/** What happens with each waiting computer. */
	let verdicts = $derived.by(() => {
		const all = enrollVerdicts(
			pending,
			instance.info ? myKeys : null,
			instance.info?.instance_id ?? '',
			links,
			now
		);
		// Its link is spent as soon as the approval starts.
		if (approvingAlone) all.set(approvingAlone, { way: 'auto', again: false });
		return all;
	});
	const NO_PROOF: EnrollVerdict = { way: 'compare', again: false };

	let codeUsed = $derived(!!offer?.used);
	let remaining = $derived(offer ? Math.max(0, offer.expiresAtMs - now) : 0);
	let remainingText = $derived(
		`${Math.floor(remaining / 60000)}:${String(Math.floor((remaining % 60000) / 1000)).padStart(2, '0')}`
	);

	function openAdd() {
		// A code that still works is shown again: only 5 can be unused at once.
		if (codeUsed || remaining === 0) offer = null;
		codeError = '';
		adding = true;
	}

	// Opening the panel makes the first code. A failure or an expired code
	// waits for the button.
	$effect(() => {
		if (adding && !deleting && myKeys && instance.info && !offer && !codeBusy && !codeError) {
			untrack(() => void newCode());
		}
	});

	async function newCode() {
		const keys = keyring.for(session.user?.id);
		const inst = instance.info;
		if (!keys || !inst) return;
		codeBusy = true;
		codeError = '';
		try {
			// A computer can't start without a recipient list to bootstrap from.
			const list = await ensureManifest(keys, inst.instance_id);
			// The link's expiry goes into its secret and bounds how long a proof
			// counts, so it comes from this clock, not from the instance's answer.
			const expiresAtMs = Date.now() + CODE_TTL_MS;
			const code = await api.post<EnrollCode>('/v1/me/enroll-codes');
			offer = makeOffer(keys, inst.instance_id, code, expiresAtMs, list);
			now = Date.now();
			pollUntil = expiresAtMs + ALONE_GRACE_MS;
		} catch (e) {
			if (e instanceof ApiError && e.code === 'too_many_codes') {
				codeError = 'You have 5 unused codes. Wait 10 minutes for them to expire.';
			} else {
				codeError = e instanceof Error && !(e instanceof ApiError) ? e.message : describeError(e);
			}
		} finally {
			codeBusy = false;
		}
	}

	/** The link for `code`, from the unlocked keys, with a new secret. */
	function makeOffer(
		keys: AccountKeys,
		instanceId: string,
		code: EnrollCode,
		expiresAtMs: number,
		list: RecipientManifest
	): Offer {
		const secret = makeLinkSecret(keys, 'enroll', instanceId, expiresAtMs);
		const o = {
			code: code.code,
			nonce: secret.nonce,
			list,
			expiresAtMs,
			madeAtMs: code.expires_at_ms - CODE_TTL_MS,
			used: false
		};
		try {
			// Built here, not from the server's `enroll_url`: the server must not
			// be able to choose the fingerprint the device checks (#179).
			const build = (s: string | null) =>
				buildEnrollLink(platform.instanceOrigin(), code.enroll_url, keyId(keys.signPk), s);
			const [link, commandLink] = [build(secret.toText()), build(null)];
			links = linkMade(links, secret.nonce, expiresAtMs, list);
			return { ...o, link, commandLink, error: '' };
		} catch (e) {
			return {
				...o,
				link: '',
				commandLink: '',
				error: e instanceof Error ? e.message : 'Could not build the link.'
			};
		} finally {
			secret.forget();
		}
	}
	let link = $derived(offer?.link ?? '');

	// In Faro Ally: hand the enrollment link to the system, which opens Faro's
	// client if it is installed on this device. (In a browser it is a link.)
	let openError = $state('');
	async function openInFaro() {
		openError = '';
		try {
			await platform.openExternal(link);
		} catch {
			openError =
				"Faro didn't open. It may not be installed on this device. Copy the link and paste it into Faro instead.";
		}
	}

	let copied = $state('');
	async function copy(text: string, what: string) {
		try {
			await navigator.clipboard.writeText(text);
			copied = what;
			setTimeout(() => (copied = ''), 2500);
		} catch {
			copied = '';
		}
	}

	function startApprove(d: DeviceSummary) {
		// From the key it was first listed with, so a change before the review
		// was opened is warned about too.
		review = beginReview(d.device_id, firstKeys.get(d.device_id) ?? d.sign_pubkey);
		setError(d.device_id, '');
		done = '';
		anchor = null;
		anchorError = '';
	}

	function setError(id: string, message: string) {
		const { [id]: _, ...rest } = approveErrors;
		approveErrors = message ? { ...rest, [id]: message } : rest;
	}

	function messageOf(e: unknown): string {
		return e instanceof Error && !(e instanceof ApiError) ? e.message : describeError(e);
	}

	/** Load (again) the list a device would be anchored to. */
	async function loadAnchor() {
		const keys = keyring.for(session.user?.id);
		const inst = instance.info;
		if (!keys || !inst || anchorBusy) return;
		anchorBusy = true;
		anchorError = '';
		try {
			// The first list is signed here if there is none yet: making keys
			// no longer makes one.
			anchor = await ensureManifest(keys, inst.instance_id);
		} catch (e) {
			anchor = null;
			anchorError = messageOf(e);
		} finally {
			anchorBusy = false;
		}
	}

	// Once the keys are unlocked, fetch and check the list to show.
	let showsAnchor = $derived(
		!deleting && !!myKeys && (!!review || [...verdicts.values()].some((v) => v.way === 'one-click'))
	);
	$effect(() => {
		if (showsAnchor && !anchor && !anchorError && !anchorBusy) {
			untrack(() => void loadAnchor());
		}
	});

	/**
	 * Sign `d`'s key as `devicePk`, anchored to exactly the list `m`, and send
	 * it; then sign its name and send it the block list. The caller has
	 * established that `devicePk` is the device's. Returns a sentence about the
	 * block list.
	 */
	async function endorse(
		d: DeviceSummary,
		devicePk: string,
		m: Signed<RecipientManifest>,
		keys: AccountKeys,
		instanceId: string
	): Promise<string> {
		const body = signWith(
			keys.signSeed,
			{
				instance_id: instanceId,
				member_id: keys.userId,
				device_id: d.device_id,
				device_sign_pubkey: devicePk,
				endorsed_at_ms: Date.now(),
				min_manifest: manifestRef(m)
			},
			deviceEndorsementSigningBytes
		);
		try {
			await api.post(`/v1/devices/${seg(d.device_id)}/endorse`, body);
		} catch (e) {
			// The list changed after it was shown: show the new one. A tick was
			// for the old one.
			if (e instanceof ApiError && e.code === 'stale_min_manifest') {
				anchor = null;
				if (review) review = setTick(review, false, null);
				await loadAnchor();
				throw new Error('Your recipient list changed. Check the new list and approve again.');
			}
			throw e;
		}
		const n = namer();
		if (n) await nameDevice(d, n);
		return reissueList(keys.userId, instanceId, d, body);
	}

	/** After an approval: put away what it finished, and show the new list. */
	async function approved(d: DeviceSummary) {
		links = answered(links, d);
		// Not waiting any more, whether or not the list can be fetched again.
		devices =
			devices?.map((x) => (x.device_id === d.device_id ? { ...x, status: 'active' } : x)) ?? null;
		if (review?.id === d.device_id) review = null;
		if (codeUsed) {
			adding = false;
			offer = null;
		}
		await load();
	}

	async function approveFailed(d: DeviceSummary, e: unknown) {
		if (e instanceof ApiError && e.code === 'already_endorsed') await approved(d);
		else setError(d.device_id, messageOf(e));
	}

	/** Approve the computer under review: its fingerprint was compared. */
	async function approve() {
		const r = review;
		const d = pending.find((x) => x.device_id === r?.id);
		// The key whose fingerprint is on screen now, and only if the member
		// ticked for that key: never a key from an earlier fetch of the list.
		const devicePk = keyToApprove(r, d?.sign_pubkey);
		const keys = keyring.for(session.user?.id);
		const inst = instance.info;
		// Anchored to exactly the list shown, which was checked when loaded.
		const m = anchor;
		if (approving || !d || !devicePk || !keys || !inst || !m) return;
		approving = d.device_id;
		setError(d.device_id, '');
		try {
			const listNote = await endorse(d, devicePk, m, keys, inst.instance_id);
			done = `${d.name} is approved. It starts monitoring within a minute.${listNote}`;
			await approved(d);
		} catch (e) {
			await approveFailed(d, e);
		} finally {
			approving = null;
		}
	}

	/**
	 * Approve a computer whose link proof stands in for the comparison
	 * (PROTOCOL.md §5.3): by itself (`alone`), or at the member's click. If it
	 * fails, or the list to sign isn't the one shown beside the link, the link
	 * is spent all the same, so the member is asked next.
	 */
	async function approveProven(d: DeviceSummary, alone: boolean) {
		const keys = keyring.for(session.user?.id);
		const inst = instance.info;
		// At a click, anchored to exactly the list shown.
		const shown = alone ? null : anchor;
		if (approving || !keys || !inst || (!alone && !shown)) return;
		approving = d.device_id;
		approvingAlone = alone ? d.device_id : null;
		const nonce = d.link_proof?.nonce;
		const made = nonce === undefined ? undefined : links.links.get(nonce);
		links = spend(links, nonce);
		setError(d.device_id, '');
		if (!alone) done = '';
		try {
			const m = shown ?? (await ensureManifest(keys, inst.instance_id));
			// "Not mine", meanwhile.
			if (alone && links.answered.has(d.sign_pubkey)) return;
			if (alone && !mayApproveAlone(made, m, Date.now())) {
				anchor = m;
				anchorError = '';
				throw new Error(
					'This page did not approve it by itself, because your recipient list is not the one shown beside the link. That happens when you add or remove an ally meanwhile. Check the list here before you approve.'
				);
			}
			const latest = pending.find((x) => x.device_id === d.device_id);
			if (!latest) return;
			const devicePk = provenKey(d, pending, keys, inst.instance_id, Date.now());
			if (!devicePk) {
				throw new Error(
					keyring.keys === keys
						? `What this server says about ${d.name} changed, so it was not approved.`
						: `Your keys were locked before ${d.name} was approved.`
				);
			}
			const listNote = await endorse(latest, devicePk, m, keys, inst.instance_id);
			if (alone) added = [...added, { device: latest, list: m, note: listNote }];
			else done = `${d.name} is approved. It starts monitoring within a minute.${listNote}`;
			await approved(d);
		} catch (e) {
			await approveFailed(d, e);
		} finally {
			approving = null;
			approvingAlone = null;
		}
	}

	// A computer that proved it had a link made on this page needs no answer.
	$effect(() => {
		if (approving || deleting) return;
		const d = pending.find((x) => verdicts.get(x.device_id)?.way === 'auto');
		if (d) untrack(() => void approveProven(d, true));
	});

	/**
	 * Approving a device re-issues the member's block list to include it
	 * (docs/BLOCKING.md §6.4): the same contents as the next version, sealed to
	 * the new device too. The approval stands whatever happens here. A device
	 * with no verified inbox key yet gets its list on a later visit to this
	 * page or the Blocking page. Returns a sentence to add to the approval's
	 * message.
	 */
	async function reissueList(
		userId: string,
		instanceId: string,
		d: DeviceSummary,
		endorsement: Signed<DeviceEndorsement>
	): Promise<string> {
		const keys = keyring.for(userId);
		if (!keys) return '';
		try {
			const r = await reissueIfNeeded(keys, instanceId, { [d.device_id]: endorsement });
			if (r.kind === 'none') return '';
			const reach = r.reach[d.device_id];
			if (reach && !reach.ok) {
				return ' Its block list will follow: it has no list key we can check yet. It is sent the next time you open this page after it has one.';
			}
			return r.kind === 'issued' ? ` Your block list (version ${r.version}) was sent to it.` : '';
		} catch {
			return ' Its block list could not be sent just now. Open the Blocking page to send it.';
		}
	}

	function confirmRemove(d: DeviceSummary) {
		// An answer, "Not mine" included: the page never approves this key by
		// itself again, even if the server lists it as waiting once more.
		links = answered(links, d);
		removing = d;
		removeError = '';
		removeDialog?.showModal();
	}

	async function remove() {
		const d = removing;
		if (!d) return;
		removeBusy = true;
		removeError = '';
		try {
			await api.delete(`/v1/me/devices/${seg(d.device_id)}`);
			done =
				d.status === 'active'
					? `${d.name} was removed. Your allies are being told.`
					: `${d.name} was removed.`;
			removeDialog?.close();
			if (review?.id === d.device_id) review = null;
			added = added.filter((a) => a.device.device_id !== d.device_id);
			await load();
		} catch (e) {
			removeError = describeError(e);
		} finally {
			removeBusy = false;
		}
	}

	function seen(d: DeviceSummary): { text: string; stale: boolean } {
		if (!d.last_seen_at_ms) return { text: 'Has not checked in yet', stale: true };
		const stale = now - d.last_seen_at_ms > 30 * 60 * 1000;
		return { text: `Checked in ${ago(d.last_seen_at_ms, now)}`, stale };
	}
</script>

<svelte:head>
	<title>Computers · Faro</title>
</svelte:head>

{#snippet approveError(d: DeviceSummary)}
	{#if approveErrors[d.device_id]}
		<div class="notice error" role="alert"><p>{approveErrors[d.device_id]}</p></div>
	{/if}
{/snippet}

<Gate role="member">
	{#snippet children(user)}
		<div class="page-head">
			<h1>Your computers</h1>
			<p>
				Each computer you add monitors every account on it, and reports to you and your allies.
				Everyone who uses it is told.
			</p>
		</div>

		{#if done}<div class="notice ok" role="status"><p>{done}</p></div>{/if}
		{#each added as a (a.device.device_id)}
			<div class="notice ok" role="status">
				<p>
					<strong>{a.device.name}</strong> ({PLATFORM[a.device.platform]}) was added. It proved that
					it had the link made on this page, so there is no fingerprint to compare. It starts
					monitoring within a minute.{a.note}
				</p>
				<p>
					If you didn't just set it up, remove it below. If your own device says the code didn't
					work or was already used, someone else used the link first: remove this one. Removing a
					computer tells your allies.
				</p>
			</div>
			<RecipientList title="{a.device.name} will encrypt to" list={a.list} settled />
		{/each}

		{#if deleting}
			<div class="notice warn">
				<p>
					Your account is being deleted, so you can't add or approve computers. Your computers are
					still monitored until the deletion.
				</p>
			</div>
		{:else if !session.hasKeys}
			<div class="notice info">
				<p>
					Before adding a computer, <a href={resolve('/keys')}>set up your keys</a>. They approve
					your computers.
				</p>
			</div>
		{/if}

		{#if session.hasKeys && !deleting}
			<p class="blocking-link">
				<a href={resolve('/blocking')}>Block websites on your computers</a>
			</p>
		{/if}

		{#if pending.length}
			<section class="section" aria-labelledby="waiting">
				<h2 id="waiting">Waiting for your approval</h2>
				<ul class="rows">
					{#each pending as d (d.device_id)}
						{@const { way, reason, again } = verdicts.get(d.device_id) ?? NO_PROOF}
						{@const reviewing = review?.id === d.device_id && !deleting}
						<li>
							<div class="row-main">
								<div>
									<div class="row-title">
										<strong>{d.name}</strong>
										<span class="chip pending">Waiting</span>
										<span class="chip">{PLATFORM[d.platform]}</span>
									</div>
									<div class="row-meta">
										Enrolled <span title={dateTime(d.enrolled_at_ms)}>
											{ago(d.enrolled_at_ms, now)}
										</span>
									</div>
								</div>
								<div class="row-actions">
									{#if !reviewing && !deleting && (way === 'locked' || way === 'compare')}
										<button class="primary small" type="button" onclick={() => startApprove(d)}>
											{way === 'locked' ? 'Unlock to approve' : 'Review and approve'}
										</button>
									{/if}
									<button class="secondary small" type="button" onclick={() => confirmRemove(d)}>
										Not mine
									</button>
								</div>
							</div>
							{#if !deleting}
								{#if reason === 'swapped'}
									<div class="notice error" role="alert">
										<p>
											<strong>Something is wrong with this device.</strong> It sent a proof from a link
											made on this page, but the proof doesn't fit the key this server lists for it. Someone
											may have put another key in its place. Don't approve it unless the fingerprint it
											shows is exactly the same.
										</p>
									</div>
								{:else if reason === 'shared'}
									<div class="notice error" role="alert">
										<p>
											<strong>Something is wrong here.</strong> Two waiting devices say they used the
											same link, and a link works only once. Don't approve either of them unless the fingerprint
											it shows is exactly the same. Choose "Not mine" for any device that isn't in front
											of you.
										</p>
									</div>
								{/if}
								{#if again}
									<div class="notice warn" role="alert">
										<p>
											You already approved this device, removed it or chose "Not mine" for it on
											this page, and this server lists it as waiting again. Don't approve it unless
											you know why.
										</p>
									</div>
								{/if}
							{/if}
							{#if deleting}
								<!-- Nothing new joins the account. -->
							{:else if way === 'auto'}
								<div class="approve">
									<p class="muted" role="status">It had the link made on this page. Adding it…</p>
								</div>
							{:else if way === 'one-click'}
								<div class="approve">
									<p>
										<strong>{d.name}</strong> used an enrollment link made with your keys, so there is
										no fingerprint to compare.
									</p>
									<p class="muted small">
										If you didn't set it up, or you removed it before, don't approve it: choose "Not
										mine".
									</p>
									{#if anchor}
										<RecipientList title="{d.name} will encrypt to" list={anchor} />
									{:else if anchorError}
										<div class="notice error" role="alert"><p>{anchorError}</p></div>
										<button class="secondary small" type="button" onclick={loadAnchor}>
											Try again
										</button>
									{:else}
										<p class="muted" role="status">Checking your recipient list…</p>
									{/if}
									{@render approveError(d)}
									<div class="actions">
										<button
											class="primary"
											type="button"
											aria-label="Approve {d.name}"
											disabled={!!approving || !anchor}
											onclick={() => approveProven(d, false)}
										>
											{approving === d.device_id ? 'Approving…' : 'Approve'}
										</button>
									</div>
								</div>
							{:else if !reviewing}
								{@render approveError(d)}
							{:else}
								<div class="approve">
									{#if !keyring.for(user.id)}
										<h3>
											Unlock your keys to approve {d.name}
											<Info label="Why your keys are needed">
												Approving signs this computer's key with your keys.
											</Info>
										</h3>
										<UnlockKeys {user} />
									{:else}
										{#if keyChanged(review, d.sign_pubkey)}
											<div class="notice warn" role="alert">
												<p>
													The key this server lists for {d.name} changed while you were looking at it,
													so the fingerprint below is new. Check it against the computer again. If you
													didn't set this computer up again just now, choose "Not mine".
												</p>
											</div>
										{/if}
										{#if reason === 'expired'}
											<p>
												It used your enrollment link, but too long ago for that to count, so compare
												its fingerprint.
											</p>
										{:else if reason === 'invalid'}
											<p>
												It sent a proof that it used your enrollment link, but the proof didn't
												check out, so compare its fingerprint.
											</p>
										{/if}
										<p>
											On <strong>{d.name}</strong>, Faro showed a <em>device key fingerprint</em> when
											it enrolled. Check that it is exactly:
										</p>
										<p class="code-display">{keyId(unb64(d.sign_pubkey))}</p>
										<p class="muted small">
											If it's different, or you didn't just set up this computer, don't approve it:
											choose "Not mine".
										</p>
										{#if anchor}
											<RecipientList title="{d.name} will encrypt to" list={anchor} />
										{:else if anchorError}
											<div class="notice error" role="alert"><p>{anchorError}</p></div>
										{:else}
											<p class="muted" role="status">Checking your recipient list…</p>
										{/if}
										<label class="check">
											<input
												type="checkbox"
												checked={isTicked(review, d.sign_pubkey)}
												onchange={(e) => {
													if (review)
														review = setTick(review, e.currentTarget.checked, d.sign_pubkey);
												}}
											/>
											The fingerprint on the computer is the same, and so is the list above
										</label>
										{@render approveError(d)}
										<div class="actions">
											<button
												class="primary"
												type="button"
												disabled={!isTicked(review, d.sign_pubkey) || !!approving || !anchor}
												onclick={approve}
											>
												{approving === d.device_id ? 'Approving…' : `Approve ${d.name}`}
											</button>
											<button class="secondary" type="button" onclick={() => (review = null)}>
												Cancel
											</button>
										</div>
									{/if}
								</div>
							{/if}
						</li>
					{/each}
				</ul>
			</section>
		{/if}

		<section class="section" aria-labelledby="add">
			<div class="section-head">
				<h2 id="add">Add a device</h2>
				{#if !adding && session.hasKeys && !deleting}
					<div class="actions inline">
						<button class="primary small" type="button" onclick={openAdd}> Add a device </button>
					</div>
				{/if}
			</div>
			{#if adding && !deleting}
				<div class="card">
					{#if !keyring.for(user.id)}
						<h3>
							Unlock your keys
							<Info label="Why your keys are needed">
								The enrollment link carries your key's fingerprint, so the device can check it is
								joining your account, and a secret made from your keys, so this page can check that
								the device had the link. The link is made in {place.here}, and this server is never
								sent the secret.
							</Info>
						</h3>
						<UnlockKeys {user} />
					{:else}
						<ol class="steps">
							<li>
								<strong>Install Faro</strong> on the device. On a computer, use the official, project-signed
								installer. On a phone, install the Faro app (on an iPhone from the App Store, or TestFlight
								in the beta). The installer, or the app's first page, explains what is monitored.
							</li>
							<li>
								<strong>Enroll it</strong> with a one-time code.
								{#if !offer || remaining === 0 || codeUsed}
									{#if codeUsed}
										<p class="muted small">
											A device has joined since the last code was made. To add another, make a new
											code.
										</p>
									{:else if offer}
										<p class="muted small">The last code expired.</p>
									{/if}
									{#if codeError}<div class="notice error" role="alert">
											<p>{codeError}</p>
										</div>{/if}
									{#if offer || codeError}
										<div class="actions inline">
											<button class="primary" type="button" onclick={newCode} disabled={codeBusy}>
												{codeBusy ? 'Creating…' : 'Create a new code'}
											</button>
										</div>
									{:else}
										<p class="muted" role="status">Creating a code…</p>
									{/if}
								{:else}
									<p class="code-display big">{offer.code}</p>
									<p class="muted small">Works once, for the next {remainingText}.</p>
									{#if offer.error}<div class="notice error" role="alert">
											<p>{offer.error}</p>
										</div>{/if}
									{#if link}
										<RecipientList title="This device will send its reports to" list={offer.list} />
										<div class="ways">
											<div>
												<h3>
													On a phone
													<Info label="About this QR code">
														The QR code holds the enrollment link. It is made in {place.here}: the
														link is never sent anywhere to make it.
													</Info>
												</h3>
												<p class="small">
													In Faro on the phone, tap <strong>Scan the QR code</strong> and point it at
													this:
												</p>
												<QrCode text={link} label="QR code for the enrollment link" />
											</div>
											<div>
												<h3>On a computer</h3>
												<p class="small">With Faro installed, open the enrollment link:</p>
												<p class="muted small">
													On Linux, use the terminal command below for now: the link opens nothing
													there yet.
												</p>
												<div class="actions inline">
													{#if platform.isApp}
														<!-- The app's window opens no link itself: its core checks
													     this one and hands it to the system. -->
														<button class="primary small" type="button" onclick={openInFaro}>
															Open in Faro
														</button>
													{:else}
														<a class="button primary small" href={link}>Open in Faro</a>
													{/if}
													<button
														class="secondary small"
														type="button"
														onclick={() => copy(link, 'link')}
													>
														{#if copied === 'link'}
															<Icon name="check" /> Copied
														{:else}
															<Icon name="copy" /> Copy link
														{/if}
													</button>
												</div>
												{#if openError}<p class="field-error" role="alert">{openError}</p>{/if}
												<p class="muted small">
													{#if platform.isApp}
														"Open in Faro" works when you are using Faro Ally on the device you are
														adding, a phone too.
													{:else}
														"Open in Faro" works when this page is open on the device you are
														adding, a phone too.
													{/if}
													Adding another device?
													<Info label="Enrolling from another device">
														Copy the link and send it to the device. On a computer, choose
														<strong>Enroll this computer…</strong> from the Faro icon (in the menu bar
														on a Mac, the tray icon in the notification area on Windows) and paste it,
														or type this instance's address and the code above. An administrator of the
														computer approves: on a Mac with their name and password, on Windows in the
														administrator prompt. On a phone, paste the link into Faro where it asks for
														one.
													</Info>
												</p>
												<p class="muted small">
													Until the code is used, anyone who has this link can add a device to your
													account. Send it only to yourself, and not by email.
												</p>
											</div>
										</div>
										<details>
											<summary>Or use a terminal</summary>
											<p class="muted small">
												These commands leave out the link's secret, because other people on the
												computer could see it there, so you compare a fingerprint on this page
												afterwards.
											</p>
											<p>On a Mac, run this in Terminal:</p>
											<pre class="command"><code
													>sudo /Library/Faro/bin/faro-service enroll --link '{offer.commandLink}'</code
												></pre>
											<div class="actions inline">
												<button
													class="secondary small"
													type="button"
													onclick={() =>
														copy(
															`sudo /Library/Faro/bin/faro-service enroll --link '${offer?.commandLink}'`,
															'command'
														)}
												>
													{#if copied === 'command'}
														<Icon name="check" /> Copied
													{:else}
														<Icon name="copy" /> Copy command
													{/if}
												</button>
											</div>
											<p>On Windows, run this in a terminal opened as administrator:</p>
											<pre class="command"><code
													>&amp; "C:\Program Files\Faro\faro-service.exe" enroll --link '{offer.commandLink}'</code
												></pre>
											<div class="actions inline">
												<button
													class="secondary small"
													type="button"
													onclick={() =>
														copy(
															`& "C:\\Program Files\\Faro\\faro-service.exe" enroll --link '${offer?.commandLink}'`,
															'command-windows'
														)}
												>
													{#if copied === 'command-windows'}
														<Icon name="check" /> Copied
													{:else}
														<Icon name="copy" /> Copy command
													{/if}
												</button>
											</div>
											<p>On Linux, run this in a terminal:</p>
											<pre class="command"><code
													>sudo faro-service enroll --link '{offer.commandLink}'</code
												></pre>
											<div class="actions inline">
												<button
													class="secondary small"
													type="button"
													onclick={() =>
														copy(
															`sudo faro-service enroll --link '${offer?.commandLink}'`,
															'command-linux'
														)}
												>
													{#if copied === 'command-linux'}
														<Icon name="check" /> Copied
													{:else}
														<Icon name="copy" /> Copy command
													{/if}
												</button>
											</div>
										</details>
									{/if}
								{/if}
							</li>
							<li>
								<strong>Keep this page open</strong> until the device appears. If it used the link
								or the QR code, this page adds it by itself and tells you. If you close the page
								first, open Computers later and choose <strong>Approve</strong>. If you typed the
								code, used a terminal, or the device has an older version of Faro, this page shows a
								fingerprint to compare instead.
							</li>
						</ol>
						<button class="link" type="button" onclick={() => (adding = false)}> Done </button>
					{/if}
				</div>
			{/if}
		</section>

		<section class="section" aria-labelledby="active">
			<h2 id="active">Monitored computers</h2>
			{#if loadError}
				<div class="notice error" role="alert"><p>{loadError}</p></div>
				<button class="secondary" type="button" onclick={load}>Try again</button>
			{:else if !devices}
				<p class="muted loading" role="status">Loading…</p>
			{:else if active.length === 0}
				<div class="empty"><p>No computers yet.</p></div>
			{:else}
				<ul class="rows">
					{#each active as d (d.device_id)}
						{@const s = seen(d)}
						<li>
							<div class="row-main">
								<div>
									<div class="row-title">
										<strong>{d.name}</strong>
										<span class="chip">{PLATFORM[d.platform]}</span>
										{#if d.platform === 'ios'}<span
												class="chip"
												title="It blocks sites and apps. It can't see the screen."
											>
												Blocks, doesn't watch
											</span>{/if}
										{#if s.stale}<span class="chip normal">Quiet</span>{:else}<span
												class="chip good"
											>
												Online
											</span>{/if}
									</div>
									<div class="row-meta">
										<span title={d.last_seen_at_ms ? dateTime(d.last_seen_at_ms) : undefined}>
											{s.text}
										</span>
										· added {date(d.enrolled_at_ms)} · key
										<code>{keyId(unb64(d.sign_pubkey))}</code>
									</div>
									{#if d.platform !== 'ios' && d.block_list_version !== undefined}
										{@const lag = lagText(d.name, d.block_list_applied, d.block_list_version)}
										<div class="row-meta">
											{#if lag}
												<span class="lag">{lag}</span>
											{:else}
												Block list {d.block_list_version}, up to date
											{/if}
										</div>
									{/if}
								</div>
								<button class="secondary small" type="button" onclick={() => confirmRemove(d)}>
									Remove…
								</button>
							</div>
						</li>
					{/each}
				</ul>
			{/if}
		</section>
	{/snippet}
</Gate>

<dialog
	bind:this={removeDialog}
	onclose={afterClose(() => (removing = null))}
	closedby="any"
	aria-labelledby="remove-title"
>
	{#if removing}
		<h2 id="remove-title">Remove {removing.name}?</h2>
		{#if removing.status === 'active'}
			<p>
				It stops reporting, and its key stops working on this server. Your allies get an urgent
				alert that a computer was removed.
			</p>
			<p class="muted">To stop monitoring for good, also uninstall Faro on that computer.</p>
		{:else}
			<p>
				It was never approved, so it never monitored anything. Removing it cancels its enrollment.
				If you don't recognise it, removing it is the right thing to do.
			</p>
		{/if}
		{#if removeError}<div class="notice error" role="alert"><p>{removeError}</p></div>{/if}
		<div class="actions">
			<button class="danger" type="button" onclick={remove} disabled={removeBusy}>
				{removeBusy ? 'Removing…' : 'Remove'}
			</button>
			<button class="secondary" type="button" onclick={() => removeDialog?.close()}>Cancel</button>
		</div>
	{/if}
</dialog>

<style>
	.section-head {
		display: flex;
		align-items: center;
		justify-content: space-between;
		gap: 1rem;
		margin-bottom: 0.75rem;
	}

	.section-head h2 {
		margin: 0;
	}

	.approve {
		margin-top: 1rem;
		padding-top: 1rem;
		border-top: 1px dashed var(--border);
	}

	/* Device names, check-in times and dates are data: the code face. */
	.row-meta {
		font-family: var(--mono);
		font-size: 0.78rem;
		letter-spacing: -0.01em;
	}

	.row-meta code {
		font-size: inherit;
	}

	.blocking-link {
		margin: -0.5rem 0 1.5rem;
		font-size: 0.88rem;
	}

	.lag {
		color: var(--warn, var(--text));
	}

	.big {
		font-size: 1.6rem;
		letter-spacing: 0.14em;
		width: fit-content;
		margin: 0.6rem 0 0.25rem;
	}

	.command {
		margin: 0;
	}

	/* The two ways to hand the code over, side by side where there is room. */
	.ways {
		display: flex;
		flex-wrap: wrap;
		gap: 1.1rem 2.5rem;
		margin-top: 0.9rem;
	}

	.ways > div {
		flex: 1 1 15rem;
		min-width: 0;
	}

	.ways h3 {
		margin: 0 0 0.3rem;
	}

	.ways p {
		margin: 0 0 0.5rem;
	}

	.ways .actions.inline {
		margin-top: 0;
		margin-bottom: 0.6rem;
	}

	details {
		margin-top: 0.9rem;
	}

	summary {
		font-family: var(--mono);
		font-size: 0.8rem;
		color: var(--muted);
	}

	summary:hover {
		color: var(--text);
	}

	details[open] summary {
		margin-bottom: 0.6rem;
	}

	.actions.inline {
		margin-top: 0.75rem;
	}
</style>
