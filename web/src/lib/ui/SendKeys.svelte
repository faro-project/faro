<script lang="ts">
	// "Send my keys to another device" (docs/PROTOCOL.md §15.8), the start of
	// it, in Settings. The other device shows a link and a QR code; the
	// person pastes the link here, or scans the code with a phone camera,
	// which opens the same page. The page itself (`/keys/send`) does the
	// rest: confirming, opening the keys afresh, sending.
	import { platform } from '#platform';
	import { goto } from '$app/navigation';
	import { resolve } from '$app/paths';
	import { b64 } from '../crypto/bytes.ts';
	import { parseTransferLink, TransferLinkError } from '../keys/transfer.ts';

	let link = $state('');
	let error = $state('');

	async function go(e: SubmitEvent) {
		e.preventDefault();
		error = '';
		let key: string;
		try {
			key = b64(parseTransferLink(link, platform.instanceOrigin()));
		} catch (err) {
			error =
				err instanceof TransferLinkError
					? err.message
					: 'That is not a link from your other device.';
			return;
		}
		link = '';
		await goto(`${resolve('/keys/send')}#k=${key}`);
	}
</script>

<h3>Send my keys to another device</h3>
<p class="muted small">
	To use your keys on another device, choose “Get my keys from another device” there. It shows a
	link and a code. Paste the link here, or scan the code with your phone's camera.
</p>
<form onsubmit={go} novalidate>
	<div class="field">
		<label for="send-link">Link from your other device</label>
		<input
			id="send-link"
			type="text"
			bind:value={link}
			autocomplete="off"
			autocapitalize="off"
			spellcheck="false"
			aria-invalid={error ? 'true' : undefined}
			aria-describedby={error ? 'send-link-error' : undefined}
		/>
		{#if error}<span class="field-error" id="send-link-error" role="alert">{error}</span>{/if}
	</div>
	<div class="actions">
		<button class="secondary" type="submit" disabled={!link.trim()}>Continue</button>
	</div>
</form>
