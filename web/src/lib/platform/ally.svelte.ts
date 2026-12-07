// What the app's core last said about its accounts, kept current by its
// events (`accounts-changed`, `summary-changed`) so the header and the
// accounts page follow without asking again. App build only.

import type { AccountList, AccountSummary, AppAccount, AppInfo } from './types.ts';

class Ally {
	info = $state<AppInfo | null>(null);
	list = $state<AccountList | null>(null);
	summaries = $state<AccountSummary[]>([]);

	/** The account the core has active, if any. */
	get active(): AppAccount | null {
		const l = this.list;
		return l?.accounts.find((a) => a.id === l.active) ?? null;
	}

	summaryFor(account: string): AccountSummary | null {
		return this.summaries.find((s) => s.account === account) ?? null;
	}
}

export const ally = new Ally();
