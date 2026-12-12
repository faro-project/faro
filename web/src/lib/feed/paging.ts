// Paging through `GET /v1/ally/feed`, apart from `feed.ts` so it can be
// tested without the API client: `get` is the request.

import type { DeviceEndorsement, DeviceName, Signed } from '../crypto/proto.ts';
import type { BlockListStatus, FeedEntry, FeedNote, FeedResponse, Platform } from '../types.ts';

export const PAGE = 500;
/** Pages fetched for one view at most (5,000 items). */
export const MAX_PAGES = 10;

export interface Loaded {
	/** Newest first. */
	items: FeedEntry[];
	/**
	 * True if the window holds more than MAX_PAGES pages: `items` are then
	 * the newest MAX_PAGES pages, and older ones in the window are left out.
	 */
	truncated: boolean;
	/** What the instance says each device in `items` is (older instances: none). */
	platforms: Record<string, Platform>;
	/** The member-signed endorsement of each device in `items`. */
	endorsements: Record<string, Signed<DeviceEndorsement>>;
	/** The member-signed name of each device in `items` that has one; not yet checked. */
	names: Record<string, Signed<DeviceName>>;
	/** Which block list each device has, for the lag warning; absent until there is a list. */
	blockLists?: BlockListStatus;
	/** The member's notes on items in `items`, by `entryKey`; explanations not yet checked. */
	notes: Record<string, FeedNote>;
}

/**
 * Everything received since `sinceMs`, newest first. The instance pages
 * newest first too (`order=desc`, `since_ms` on every page), so if the
 * window is longer than MAX_PAGES pages it is the oldest items that are
 * left out, never the newest: a flood of everyday events can't push a newer
 * alert off the page.
 */
export async function pageFeed(
	get: (path: string) => Promise<FeedResponse>,
	memberId: string,
	sinceMs: number
): Promise<Loaded> {
	const items: FeedEntry[] = [];
	const platforms: Record<string, Platform> = {};
	const endorsements: Record<string, Signed<DeviceEndorsement>> = {};
	const names: Record<string, Signed<DeviceName>> = {};
	const notes: Record<string, FeedNote> = {};
	let blockLists: BlockListStatus | undefined;
	let cursor: string | null = null;
	for (let page = 0; page < MAX_PAGES; page++) {
		const q = new URLSearchParams({
			member_id: memberId,
			limit: String(PAGE),
			order: 'desc',
			since_ms: String(sinceMs)
		});
		if (cursor) q.set('cursor', cursor);
		const r = await get(`/v1/ally/feed?${q}`);
		items.push(...r.items);
		Object.assign(platforms, r.device_platforms);
		Object.assign(endorsements, r.device_endorsements);
		Object.assign(names, r.device_names);
		Object.assign(notes, r.notes);
		// The status is the same on every page; keep the first (the newest).
		blockLists ??= r.block_lists;
		if (!r.has_more || !r.next_cursor)
			return { items, truncated: false, platforms, endorsements, names, blockLists, notes };
		cursor = r.next_cursor;
	}
	return { items, truncated: true, platforms, endorsements, names, blockLists, notes };
}
