// The state behind "Confirm it's you" (reauth.ts): one copy for the
// settings card and the admin's People page, so both read the window
// against a clock that is current when it matters.

import { api } from './api.ts';
import { signInIsFresh } from './reauth.ts';
import { saveReturnTo, type ReturnTo } from './return-to.ts';
import { session } from './session.svelte.ts';
import type { MagicLinkResponse } from './types.ts';

export class Reauth {
	/** The time `fresh` is read at: every 15 s while `watch` runs, and now on `tick`. */
	now = $state(Date.now());
	/** When the last sign-in link was sent (0: none yet). */
	linkSentAt = $state(0);
	/** The sign-in is recent enough to delete an account. */
	fresh = $derived(signInIsFresh(session.startedAt, this.now));

	/** Bring `now` up to date (before showing the choice, on focus). */
	tick(): void {
		this.now = Date.now();
	}

	/** Keep `now` current; call from an `$effect` and return what it returns. */
	watch(): () => void {
		const t = setInterval(() => this.tick(), 15_000);
		return () => clearInterval(t);
	}

	/** On focus: after signing in again in another tab, this one learns it. */
	recheck(): void {
		this.tick();
		if (!this.fresh && this.linkSentAt) void session.refresh().catch(() => {});
	}

	/** Email a sign-in link to `email` that brings the person back to `to`. */
	async sendLink(email: string, to: ReturnTo): Promise<void> {
		saveReturnTo(to);
		await api.post<MagicLinkResponse>('/v1/auth/magic-link', { email });
		this.linkSentAt = Date.now();
	}
}
