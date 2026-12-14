<script lang="ts">
	// Passkeys that open your keys in a browser (docs/PROTOCOL.md §4.3): the
	// list, adding one, removing one. A passkey is a way to unlock keys you
	// are already signed in with; it is not a way to sign in. Not offered in
	// Faro Ally, which keeps its own copy (fingerprint or face).
	import { ApiError, describeError } from '../api.ts';
	import { date } from '../format.ts';
	import { hasPassphrase } from '../crypto/wrapped.ts';
	import { instance } from '../instance.svelte.ts';
	import { keyring } from '../keys/keyring.svelte.ts';
	import { keysErrorMessage } from '../keys/my-keys.ts';
	import { addPasskeyCopy, canUsePasskeys, removePasskeyCopy } from '../keys/passkey-flow.ts';
	import { passkeyLabelProblem, passkeyList } from '../keys/passkey.ts';
	import { storedWrapped } from '../keys/unlock.ts';
	import { PasskeyError } from '../keys/webauthn.ts';
	import { MAX_PASSKEY_COPIES } from '../crypto/wrapped.ts';
	import type { MyKeys, User } from '../types.ts';

	let {
		user,
		stored,
		onchanged
	}: {
		user: User;
		stored: MyKeys;
		onchanged?: () => void;
	} = $props();

	let label = $state('');
	let labelError = $state('');
	let busy = $state(false);
	let removing = $state('');
	let error = $state('');
	let done = $state('');

	const wrapped = $derived(storedWrapped(stored));
	const list = $derived(passkeyList(wrapped));
	const unlocked = $derived(keyring.keys !== null && keyring.keys.userId === user.id);
	const canAdd = canUsePasskeys();
	const lastWay = $derived(!hasPassphrase(wrapped) && list.length === 1);

	function explain(err: unknown): string {
		if (err instanceof PasskeyError) {
			return err.code === 'cancelled' ? 'The passkey was not made.' : err.message;
		}
		const known = keysErrorMessage(err);
		if (known) return known;
		if (err instanceof ApiError && err.code === 'stale_request') {
			return "The server refused the change because this device's clock is off, or it took too long. Check the date and time, then try again.";
		}
		return err instanceof Error && !(err instanceof ApiError) ? err.message : describeError(err);
	}

	async function add(e: SubmitEvent) {
		e.preventDefault();
		error = '';
		done = '';
		labelError = '';
		const inst = instance.info;
		const keys = keyring.for(user.id);
		if (!inst || !keys) return;
		const bad = passkeyLabelProblem(label) ?? (label.trim() ? null : 'Give it a name.');
		if (bad) {
			labelError = bad;
			return;
		}
		busy = true;
		try {
			await addPasskeyCopy(keys, inst.instance_id, inst.name, user, label.trim());
			label = '';
			// Keys opened with the recovery code stop asking for something new.
			if (keyring.how === 'recovery') keyring.how = 'passkey';
			done = 'Your passkey is added. You can unlock your keys with it next time.';
			onchanged?.();
		} catch (err) {
			error = explain(err);
		} finally {
			busy = false;
		}
	}

	async function remove(credentialId: string, name: string) {
		error = '';
		done = '';
		const inst = instance.info;
		const keys = keyring.for(user.id);
		if (!inst || !keys) return;
		removing = credentialId;
		try {
			await removePasskeyCopy(keys, inst.instance_id, credentialId);
			done = `The passkey “${name}” no longer opens your keys. You can also delete it from your device or password manager.`;
			onchanged?.();
		} catch (err) {
			error = explain(err);
		} finally {
			removing = '';
		}
	}
</script>

{#if canAdd || list.length}
	<h3>Passkeys</h3>
	<p class="muted small">
		A passkey unlocks your keys with your device's own check, such as a fingerprint, face or PIN,
		instead of typing. It does not sign you in.
	</p>
	{#if list.length}
		<ul class="passkeys">
			{#each list as p (p.credentialId)}
				<li>
					<span>
						<strong>{p.label || 'Passkey'}</strong>
						<span class="muted small">added {date(p.addedAtMs)}</span>
					</span>
					<button
						class="secondary small"
						type="button"
						disabled={!unlocked || removing !== '' || busy}
						aria-label="Remove the passkey {p.label || 'Passkey'}"
						onclick={() => remove(p.credentialId, p.label || 'Passkey')}
					>
						{removing === p.credentialId ? 'Removing…' : 'Remove'}
					</button>
				</li>
			{/each}
		</ul>
		{#if lastWay}
			<p class="muted small">
				This is the only way, apart from your recovery code, that opens your keys here. If you
				remove it, add a passphrase first.
			</p>
		{/if}
	{:else}
		<p class="muted small">You have no passkeys yet.</p>
	{/if}
	{#if done}<div class="notice ok" role="status"><p>{done}</p></div>{/if}
	{#if error}<div class="notice error" role="alert"><p>{error}</p></div>{/if}
	{#if !unlocked}
		<p class="muted small">Unlock your keys to add or remove a passkey.</p>
	{:else if canAdd && list.length >= MAX_PASSKEY_COPIES}
		<p class="muted small">
			Your keys can have at most {MAX_PASSKEY_COPIES} passkeys. Remove one to add another.
		</p>
	{:else if canAdd}
		<form onsubmit={add} novalidate>
			<div class="field">
				<label for="passkey-label">
					Name for a new passkey
					<span class="hint">So you can tell it apart later, such as “Work laptop”.</span>
				</label>
				<input
					id="passkey-label"
					type="text"
					bind:value={label}
					autocomplete="off"
					aria-invalid={labelError ? 'true' : undefined}
					aria-describedby={labelError ? 'passkey-label-error' : undefined}
				/>
				{#if labelError}<span class="field-error" id="passkey-label-error">{labelError}</span>{/if}
			</div>
			<p class="muted small">
				When you're asked where to save it, choose your phone's or computer's own passkeys, or a
				security key. Passkeys kept in some password managers, such as Bitwarden, can't open your
				keys yet.
			</p>
			<div class="actions">
				<button class="secondary" type="submit" disabled={busy || removing !== ''}>
					{busy ? 'Waiting for your passkey…' : 'Add a passkey'}
				</button>
			</div>
		</form>
	{:else}
		<p class="muted small">This browser can't make passkeys, so you can remove them here only.</p>
	{/if}
{/if}

<style>
	.passkeys {
		list-style: none;
		margin: 0.5rem 0;
		padding: 0;
	}

	.passkeys li {
		display: flex;
		align-items: center;
		justify-content: space-between;
		gap: 1rem;
		padding: 0.4rem 0;
		border-bottom: 1px solid var(--border);
	}
</style>
