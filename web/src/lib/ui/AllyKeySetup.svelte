<script lang="ts">
	// The ally key a proposal needs (GROUPS.md §7.1): sending an offer or a
	// partnership, or accepting a request or partnership, makes someone an
	// ally, and an ally has one encryption key. If this person already has
	// one, this renders nothing and `prepare()` says so. If not, it asks how
	// to lock one (the key is made here and the server keeps it locked: with
	// a passphrase, or in Faro Ally with the device's fingerprint or face
	// check and none), exactly as accepting an email invitation does
	// (routes/invite). The caller sends the returned upload with its
	// request, then calls `commit()`, which keeps the key unlocked for this
	// session and shows the recovery code.
	import { place } from '#place';
	import { platform } from '#platform';
	import { resolve } from '$app/paths';
	import { onMount } from 'svelte';
	import { describeError } from '../api.ts';
	import { b64 } from '../crypto/bytes.ts';
	import { getAllyKey, type NewAllyKey } from '../keys/ally.ts';
	import { keepNewAllyKey, type KeptAllyKey } from '../keys/biometric.svelte.ts';
	import { keyring } from '../keys/keyring.svelte.ts';
	import type { AllyKeyUpload, User } from '../types.ts';
	import NewAllyKeyLock from './NewAllyKeyLock.svelte';
	import RecoveryCode from './RecoveryCode.svelte';

	let {
		user,
		ready = $bindable(false),
		recovering = $bindable(false),
		onrecovered
	}: {
		user: User;
		/** True once it is known whether a key must be made. */
		ready?: boolean;
		/** True while the recovery code is showing: finish before moving on. */
		recovering?: boolean;
		/** The recovery code was saved. */
		onrecovered?: () => void;
	} = $props();

	let need = $state(false);
	let error = $state('');
	let lock = $state<ReturnType<typeof NewAllyKeyLock> | null>(null);
	let busy = $state(false);
	let progress = $state(0);
	let pending: NewAllyKey | null = null;
	let recoveryCode = $state('');
	let kept = $state<KeptAllyKey | null>(null);

	onMount(async () => {
		try {
			need = (await getAllyKey()) === null;
		} catch (e) {
			error = describeError(e);
		}
		ready = true;
	});

	/**
	 * The key to send, `null` when there is already one on the server, or
	 * `false` when one can't be made yet (the form says why).
	 */
	export async function prepare(): Promise<AllyKeyUpload | null | false> {
		if (!need) return null;
		if (pending) return upload(pending);
		if (!lock?.check()) return false;
		busy = true;
		error = '';
		progress = 0;
		try {
			pending = await lock.make(user.id, (f) => (progress = f));
			return upload(pending);
		} catch (e) {
			error = describeError(e);
			return false;
		} finally {
			busy = false;
		}
	}

	function upload(k: NewAllyKey): AllyKeyUpload {
		return { enc_pubkey: b64(k.key.encPk), wrapped_privkey: k.wrapped };
	}

	/** The server accepted the key: keep it unlocked and show the recovery code. */
	export function commit() {
		const k = pending;
		if (!k) return;
		pending = null;
		keyring.setAlly(k.key);
		recovering = true;
		lock?.clear();
		// A key with no passphrase gets its copy on the device before the
		// recovery code shows, so that screen can say what opens the key.
		void keepNewAllyKey(k).then((how) => {
			kept = how;
			recoveryCode = k.recoveryCode;
			need = false;
		});
	}
</script>

{#if recoveryCode}
	<RecoveryCode
		code={recoveryCode}
		{kept}
		ondone={() => {
			recoveryCode = '';
			recovering = false;
			onrecovered?.();
		}}
	/>
{:else if need}
	<div class="ally-key">
		<h3>Make your ally key</h3>
		<p class="muted">
			Being someone's ally needs a key that opens what they share with you. It is made in
			{place.here} and locked so that only you can open it. The people who run this server can't read
			it{#if !platform.isApp}, with one limit: this page comes from the server (<a
					href={resolve('/privacy')}
				>
					What this instance can see
				</a>
				says more){/if}.
		</p>
		<NewAllyKeyLock bind:this={lock} id="proposal-ally-passphrase" disabled={busy} />
		{#if busy}<progress max="1" value={progress} aria-label="Creating your key"></progress>{/if}
	</div>
{/if}
{#if error}<div class="notice error" role="alert"><p>{error}</p></div>{/if}

<style>
	.ally-key {
		margin: 1rem 0;
	}
</style>
