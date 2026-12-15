<script lang="ts">
	// Faro Ally on a phone: a one-time offer, on Home, to turn on push
	// notifications for the open account. The switch itself is on the
	// accounts page, where few people look; without push a phone hears of
	// nothing while the app is closed (docs/ALLY-APP.md §11).
	//
	// Push goes through the project's relay, so it stays a choice: the
	// offer says what the relay learns, in the accounts page's own words,
	// and "Not now" is remembered on this phone like "Turn on" is
	// (push.ts). In a browser and on a computer `platform.push` is null and
	// nothing is shown.
	import { platform } from '#platform';
	import { ApiError, describeError } from '../api.ts';
	import { PUSH_ERRORS, PUSH_RELAY_NOTE, rememberPushOffer, shouldOfferPush } from '../push.ts';

	let { userId }: { userId: string } = $props();

	let busy = $state(false);
	let error = $state('');
	/** Answered in this visit: `on` shows where to turn it off again. */
	let answered = $state<null | 'on' | 'later'>(null);

	let push = $derived(platform.push);
	let offer = $derived(answered === null && shouldOfferPush(push ? push.on : null, userId));

	async function turnOn() {
		if (!push) return;
		busy = true;
		error = '';
		try {
			await push.enable();
			rememberPushOffer(userId);
			answered = 'on';
		} catch (e) {
			const code = e instanceof ApiError ? e.code : '';
			error = PUSH_ERRORS[code] ?? describeError(e);
		} finally {
			busy = false;
		}
	}

	function notNow() {
		rememberPushOffer(userId);
		error = '';
		answered = 'later';
	}
</script>

{#if offer}
	<section class="notice info offer" aria-labelledby="push-offer">
		<p>
			<strong id="push-offer">Get notifications on this phone?</strong>
			Faro Ally can send this phone a push notification when something new arrives. Until you turn that
			on, alerts reach you by email only.
		</p>
		<p class="small">{PUSH_RELAY_NOTE}</p>
		{#if error}<div class="notice error" role="alert"><p>{error}</p></div>{/if}
		<div class="actions">
			<button class="primary small" type="button" onclick={turnOn} disabled={busy}>
				{busy ? 'Turning on…' : 'Turn on notifications'}
			</button>
			<button class="secondary small" type="button" onclick={notNow} disabled={busy}>
				Not now
			</button>
		</div>
		{#if platform.account}
			<p class="muted small">
				You can change this at any time under <a href={platform.account.href}>your accounts</a>.
			</p>
		{/if}
	</section>
{:else if answered === 'on'}
	<div class="notice ok offer" role="status">
		<p>
			Push notifications are on for this phone.
			{#if platform.account}
				You can turn them off under <a href={platform.account.href}>your accounts</a>.
			{/if}
		</p>
	</div>
{/if}

<style>
	.offer {
		margin-bottom: 1rem;
	}

	.offer .actions + p {
		margin-top: 0.6rem;
	}
</style>
