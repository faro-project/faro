<script lang="ts">
	// The member's computers (ARCHITECTURE.md §7 "Member" steps 2 and 3).
	//
	// 1. "Add a computer" creates a one-time code (10 minutes) and shows the
	//    enrollment link, with `m`, the fingerprint of the member key, taken
	//    from the *unlocked* key so a server can't swap in its own.
	// 2. The computer enrolls and shows its own key's fingerprint. It appears
	//    here as waiting; the member compares the fingerprints and approves,
	//    which signs a device endorsement anchored to the current recipient
	//    list (`min_manifest`). That list is checked against the highest one
	//    this browser has signed or seen (no rollback to a list that still
	//    names a removed ally) and shown, names and key ids, before approving.
	//    It also signs the computer's name (PROTOCOL.md §5, `DeviceName`), so
	//    allies' feeds can name it; computers approved before that are named
	//    on the next visit (`device-names.ts`).
	// 3. Removing an active computer stops its monitoring, so the server
	//    alerts the member's allies (urgent, can't be switched off).

	import { place } from '#place';
	import { onDestroy } from 'svelte';
	import { resolve } from '$app/paths';
	import { api, ApiError, describeError, seg } from '#lib/api.ts';
	import { unb64 } from '#lib/crypto/bytes.ts';
	import { keyId } from '#lib/crypto/keys.ts';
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
	import { keyring } from '#lib/keys/keyring.svelte.ts';
	import { ensureManifest } from '#lib/keys/manifests.ts';
	import { session } from '#lib/session.svelte.ts';
	import type { DeviceSummary, EnrollCode, Platform } from '#lib/types.ts';
	import Gate from '#lib/ui/Gate.svelte';
	import Icon from '#lib/ui/Icon.svelte';
	import Info from '#lib/ui/Info.svelte';
	import QrCode from '#lib/ui/QrCode.svelte';
	import RecipientList from '#lib/ui/RecipientList.svelte';
	import UnlockKeys from '#lib/ui/UnlockKeys.svelte';

	let devices = $state<DeviceSummary[] | null>(null);
	let loadError = $state('');
	let loadedFor = '';

	// What is being added: a computer, or an iPhone (docs/IOS.md §14).
	let adding = $state<'computer' | 'iphone' | null>(null);
	let code = $state<EnrollCode | null>(null);
	let codeBusy = $state(false);
	let codeError = $state('');
	let now = $state(Date.now());

	/**
	 * The computer being approved, and the key the member ticked for. The
	 * page shows and signs the key the latest list names, and only once the
	 * tick is for that key (#226): the list is fetched again while a code
	 * is showing.
	 */
	let review = $state<KeyReview | null>(null);
	let approveBusy = $state(false);
	let approveError = $state('');
	let done = $state('');
	/** The checked list the device being approved is anchored to, as shown. */
	let anchor = $state<Signed<RecipientManifest> | null>(null);
	let anchorFor = $state('');
	let anchorError = $state('');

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

	async function load() {
		loadError = '';
		try {
			devices = await api.get<DeviceSummary[]>('/v1/me/devices');
		} catch (e) {
			loadError = describeError(e);
		}
	}

	$effect(() => {
		const u = session.user;
		if (u?.roles.member && u.id !== loadedFor) {
			loadedFor = u.id;
			void load();
		}
	});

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

	// While a code is showing, tick the clock and look for the new computer.
	let ticks = 0;
	const tick = setInterval(() => {
		now = Date.now();
		if (code && now < code.expires_at_ms && ++ticks % 5 === 0) void load();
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

	async function newCode() {
		const keys = keyring.for(session.user?.id);
		const inst = instance.info;
		if (!keys || !inst) return;
		codeBusy = true;
		codeError = '';
		try {
			// A computer can't start without a recipient list to bootstrap from.
			await ensureManifest(keys, inst.instance_id);
			code = await api.post<EnrollCode>('/v1/me/enroll-codes');
			now = Date.now();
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

	/** The link with the member key fingerprint, from the unlocked key. */
	let linkState = $derived.by(() => {
		const k = keyring.keys;
		const keys = k && k.userId === session.user?.id ? k : null;
		if (!code || !keys) return { link: '', error: '' };
		try {
			// Built here, not from the server's `enroll_url`: the server must not
			// be able to choose the fingerprint the device checks (#179).
			return {
				link: buildEnrollLink(platform.instanceOrigin(), code.enroll_url, keyId(keys.signPk)),
				error: ''
			};
		} catch (e) {
			return { link: '', error: e instanceof Error ? e.message : 'Could not build the link.' };
		}
	});
	let link = $derived(linkState.link);

	let remaining = $derived(code ? Math.max(0, code.expires_at_ms - now) : 0);
	let remainingText = $derived(
		`${Math.floor(remaining / 60000)}:${String(Math.floor((remaining % 60000) / 1000)).padStart(2, '0')}`
	);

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
		review = beginReview(d.device_id, d.sign_pubkey);
		approveError = '';
		done = '';
		anchor = null;
		anchorFor = '';
		anchorError = '';
	}

	/** Load (again) the list a device would be anchored to. */
	async function loadAnchor(deviceId: string) {
		const keys = keyring.for(session.user?.id);
		const inst = instance.info;
		if (!keys || !inst) return;
		anchorFor = deviceId;
		anchorError = '';
		try {
			// The first list is signed here if there is none yet: making keys
			// no longer makes one.
			const m = await ensureManifest(keys, inst.instance_id);
			if (review?.id === deviceId) anchor = m;
		} catch (e) {
			anchor = null;
			anchorError = e instanceof Error && !(e instanceof ApiError) ? e.message : describeError(e);
		}
	}

	// Once the keys are unlocked, fetch and check the list to show.
	$effect(() => {
		const id = review?.id;
		if (id && keyring.for(session.user?.id) && anchorFor !== id) {
			void loadAnchor(id);
		}
	});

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
		if (!d || !devicePk || !keys || !inst || !m) return;
		approveBusy = true;
		approveError = '';
		try {
			const body = signWith(
				keys.signSeed,
				{
					instance_id: inst.instance_id,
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
				// The list changed after it was shown: show the new one.
				if (e instanceof ApiError && e.code === 'stale_min_manifest') {
					anchor = null;
					await loadAnchor(d.device_id);
					throw new Error('Your recipient list changed. Check the new list and approve again.');
				}
				throw e;
			}
			const n = namer();
			if (n) await nameDevice(d, n);
			const listNote = await reissueList(keys.userId, inst.instance_id, d, body);
			done = `${d.name} is approved. It starts monitoring within a minute.${listNote}`;
			review = null;
			await load();
		} catch (e) {
			if (e instanceof ApiError && e.code === 'already_endorsed') {
				review = null;
				await load();
			} else {
				approveError =
					e instanceof Error && !(e instanceof ApiError) ? e.message : describeError(e);
			}
		} finally {
			approveBusy = false;
		}
	}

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
				<span class="muted">choose what is blocked, and see which computer has which list</span>
			</p>
		{/if}

		{#if pending.length}
			<section class="section" aria-labelledby="waiting">
				<h2 id="waiting">Waiting for your approval</h2>
				<ul class="rows">
					{#each pending as d (d.device_id)}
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
									{#if review?.id !== d.device_id && !deleting}
										<button class="primary small" type="button" onclick={() => startApprove(d)}>
											Review and approve
										</button>
									{/if}
									<button class="secondary small" type="button" onclick={() => confirmRemove(d)}>
										Not mine
									</button>
								</div>
							</div>
							{#if review?.id === d.device_id && !deleting}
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
										{#if approveError}<div class="notice error" role="alert">
												<p>{approveError}</p>
											</div>{/if}
										<div class="actions">
											<button
												class="primary"
												type="button"
												disabled={!isTicked(review, d.sign_pubkey) || approveBusy || !anchor}
												onclick={approve}
											>
												{approveBusy ? 'Approving…' : `Approve ${d.name}`}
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
				<h2 id="add">Add a computer or an iPhone</h2>
				{#if !adding && session.hasKeys && !deleting}
					<div class="actions inline">
						<button class="primary small" type="button" onclick={() => (adding = 'computer')}>
							Add a computer
						</button>
						<button class="primary small" type="button" onclick={() => (adding = 'iphone')}>
							Add an iPhone
						</button>
					</div>
				{/if}
			</div>
			{#if adding && !deleting}
				<div class="card">
					{#if !keyring.for(user.id)}
						<h3>
							Unlock your keys
							<Info label="Why your keys are needed">
								The enrollment link carries your key's fingerprint, so the {adding === 'iphone'
									? 'iPhone'
									: 'computer'} can check it is joining your account. It is read from your unlocked keys.
							</Info>
						</h3>
						<UnlockKeys {user} />
					{:else}
						{#if adding === 'iphone'}
							<ol class="steps">
								<li>
									<strong>Install Faro</strong> on the iPhone from the App Store (or TestFlight in the
									beta), open it and read the first page.
								</li>
								<li>
									<strong>Get the enrollment link to the iPhone</strong> with a one-time code.
									{#if !code || remaining === 0}
										{#if codeError}<div class="notice error" role="alert">
												<p>{codeError}</p>
											</div>{/if}
										<div class="actions inline">
											<button class="primary" type="button" onclick={newCode} disabled={codeBusy}>
												{codeBusy
													? 'Creating…'
													: code
														? 'Create a new code'
														: 'Create an enrollment code'}
											</button>
										</div>
										{#if code}<p class="muted small">The last code expired.</p>{/if}
									{:else}
										<p class="muted small">Works once, for the next {remainingText}.</p>
										{#if linkState.error}<div class="notice error" role="alert">
												<p>{linkState.error}</p>
											</div>{/if}
										<p>
											In Faro on the iPhone, scan this code with the camera on the link screen:
											<Info label="About this code">
												The code is made in {place.here}. The link is never sent anywhere to make
												it.
											</Info>
										</p>
										<QrCode text={link} label="QR code for the iPhone enrollment link" />
										<p>Or copy the link and paste it into Faro on the iPhone:</p>
										<pre class="command"><code>{link}</code></pre>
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
												"Open in Faro" works when you are using Faro Ally on the iPhone itself.
											{:else}
												"Open in Faro" works when this page is open on the iPhone itself.
											{/if}
										</p>
									{/if}
								</li>
								<li>
									<strong>Approve it here.</strong> It appears above as waiting, with a fingerprint to
									compare.
								</li>
							</ol>
						{:else}
							<ol class="steps">
								<li>
									<strong>Install Faro</strong> on the computer from the official, project-signed installer.
									The installer explains what is monitored.
								</li>
								<li>
									<strong>Enroll it</strong> with a one-time code.
									{#if !code || remaining === 0}
										{#if codeError}<div class="notice error" role="alert">
												<p>{codeError}</p>
											</div>{/if}
										<div class="actions inline">
											<button class="primary" type="button" onclick={newCode} disabled={codeBusy}>
												{codeBusy
													? 'Creating…'
													: code
														? 'Create a new code'
														: 'Create an enrollment code'}
											</button>
										</div>
										{#if code}<p class="muted small">The last code expired.</p>{/if}
									{:else}
										<p class="code-display big">{code.code}</p>
										<p class="muted small">Works once, for the next {remainingText}.</p>
										{#if linkState.error}<div class="notice error" role="alert">
												<p>{linkState.error}</p>
											</div>{/if}
										<p>On the computer, with Faro installed, open the enrollment link:</p>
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
											Using another device?
											<Info label="Enrolling from another device">
												Copy the link and send it to the computer. There, choose
												<strong>Enroll this computer…</strong> from the Faro icon (in the menu bar on
												a Mac, the tray icon in the notification area on Windows) and paste it. An administrator
												of the computer approves: on a Mac with their name and password, on Windows in
												the administrator prompt.
											</Info>
										</p>
										<details>
											<summary>Or use a terminal</summary>
											<p>On a Mac, run this in Terminal:</p>
											<pre class="command"><code
													>sudo /Library/Faro/bin/faro-service enroll --link '{link}'</code
												></pre>
											<div class="actions inline">
												<button
													class="secondary small"
													type="button"
													onclick={() =>
														copy(
															`sudo /Library/Faro/bin/faro-service enroll --link '${link}'`,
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
													>&amp; "C:\Program Files\Faro\faro-service.exe" enroll --link '{link}'</code
												></pre>
											<div class="actions inline">
												<button
													class="secondary small"
													type="button"
													onclick={() =>
														copy(
															`& "C:\\Program Files\\Faro\\faro-service.exe" enroll --link '${link}'`,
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
										</details>
									{/if}
								</li>
								<li>
									<strong>Approve it here.</strong> It appears above as waiting, with a fingerprint to
									compare.
								</li>
							</ol>
						{/if}
						<button
							class="link"
							type="button"
							onclick={() => {
								adding = null;
								code = null;
							}}
						>
							Done
						</button>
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
				<p class="muted" role="status">Loading…</p>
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

<dialog bind:this={removeDialog} onclose={() => (removing = null)} aria-labelledby="remove-title">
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

	.blocking-link .muted {
		margin-left: 0.5rem;
		font-size: 0.8rem;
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
