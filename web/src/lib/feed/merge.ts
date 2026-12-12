// Several people's feeds as one list (FeedView), and its filters.
import type { FeedEntry } from '../types.ts';

/** What the Everything / Urgent / Reports buttons pick. */
export type Only = 'all' | 'urgent' | 'reports';

/** One person's items, as far as merging needs. */
export interface Listed {
	memberId: string;
	items: FeedEntry[] | null;
}

/** An item and whose feed it is in, with a key unique across feeds. */
export interface Row<F extends Listed> {
	feed: F;
	e: FeedEntry;
	key: string;
}

export const isUrgent = (e: FeedEntry) => e.type !== 'report' && e.urgency === 'urgent';
export const isReport = (e: FeedEntry) => e.type === 'report';

/**
 * Everyone's items in one list, newest first. `person` keeps one member's
 * (`all` keeps everyone's). Items received at the same moment keep the
 * order of `feeds`, then their feed's own order. `keyOf` is an item's key
 * within its feed (`feed.ts` `entryKey`).
 */
export function mergeFeeds<F extends Listed>(
	feeds: F[],
	person: string,
	keyOf: (e: FeedEntry) => string
): Row<F>[] {
	const out: Row<F>[] = [];
	for (const f of feeds) {
		if (person !== 'all' && f.memberId !== person) continue;
		for (const e of f.items ?? []) out.push({ feed: f, e, key: `${f.memberId}|${keyOf(e)}` });
	}
	// Array.prototype.sort is stable.
	return out.sort((a, b) => b.e.received_at_ms - a.e.received_at_ms);
}

/** The rows the Everything / Urgent / Reports buttons show. */
export function onlyRows<F extends Listed>(rows: Row<F>[], only: Only): Row<F>[] {
	if (only === 'urgent') return rows.filter((r) => isUrgent(r.e));
	if (only === 'reports') return rows.filter((r) => isReport(r.e));
	return rows;
}

/** A row of the list, or one person's daily reports of one day together. */
export type Item<F extends Listed> =
	{ kind: 'row'; row: Row<F> } | { kind: 'reports'; key: string; feed: F; rows: Row<F>[] };

/**
 * One day's rows (`day` names it), with each person's daily reports, when
 * there are two or more, as one item where the newest of them was. Each
 * computer and phone sends one a day, so without this a few devices fill
 * the list. A report `alone` picks (one that failed its checks, say) keeps
 * its own row.
 */
export function bundleReports<F extends Listed>(
	rows: Row<F>[],
	day: string,
	alone: (r: Row<F>) => boolean = () => false
): Item<F>[] {
	const bundled = (r: Row<F>) => isReport(r.e) && !alone(r);
	const count = new Map<string, number>();
	for (const r of rows)
		if (bundled(r)) count.set(r.feed.memberId, (count.get(r.feed.memberId) ?? 0) + 1);
	const bundles = new Map<string, Extract<Item<F>, { kind: 'reports' }>>();
	const out: Item<F>[] = [];
	for (const r of rows) {
		const m = r.feed.memberId;
		if (!bundled(r) || (count.get(m) ?? 0) < 2) {
			out.push({ kind: 'row', row: r });
			continue;
		}
		let b = bundles.get(m);
		if (!b) {
			b = { kind: 'reports', key: `reports|${day}|${m}`, feed: r.feed, rows: [] };
			bundles.set(m, b);
			out.push(b);
		}
		b.rows.push(r);
	}
	return out;
}
