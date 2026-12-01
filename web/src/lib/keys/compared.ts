// A "they match" tick, tied to the key it was given for (#226).
//
// Approving a computer or an ally starts with the member comparing a
// fingerprint or a safety code computed from a key the instance lists. The
// list is fetched again while the member looks (the Computers page polls),
// so the key can change under the tick. A tick here records the key whose
// fingerprint or code was on screen, counts only while that is still the key
// listed, and is what gets signed; and a review remembers the key it started
// with, so the page can say when the instance changed it.
//
// Keys are compared as the base64 strings the instance sends.

export interface KeyReview {
	/** Who is being reviewed (a device id or an ally id). */
	id: string;
	/** The key listed when the review started. */
	started: string | null;
	/** The key the member ticked for, if they did. */
	ticked: string | null;
}

export function beginReview(id: string, listed: string | null | undefined): KeyReview {
	return { id, started: listed ?? null, ticked: null };
}

/** The member ticked (or unticked) the box while `shown` was on screen. */
export function setTick(
	r: KeyReview,
	checked: boolean,
	shown: string | null | undefined
): KeyReview {
	return { ...r, ticked: checked && shown ? shown : null };
}

/** Whether the box shows as ticked: only for the key on screen now. */
export function isTicked(r: KeyReview | null, shown: string | null | undefined): boolean {
	return !!r && !!shown && r.ticked === shown;
}

/** Whether the instance lists a different key than when the review started. */
export function keyChanged(r: KeyReview | null, listed: string | null | undefined): boolean {
	return !!r && r.started !== (listed ?? null);
}

/**
 * The key to sign: the one the member ticked for, and only while it is
 * still the one listed (and so the one on screen). Otherwise null.
 */
export function keyToApprove(
	r: KeyReview | null,
	listed: string | null | undefined
): string | null {
	return isTicked(r, listed) ? r!.ticked : null;
}
