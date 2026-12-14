// Pull down to refresh (ui/PullRefresh.svelte): how far the ring comes down
// for a drag, and how far it must come before letting go refreshes.
//
// No DOM and no SvelteKit imports, so plain-Node tests can load it.

/** Px the ring must have come down for letting go to refresh. */
export const PULL_ARM = 64;

/** Px the ring comes down at most, however far the finger goes. */
export const PULL_MAX = 96;

/**
 * How far the ring comes down for a finger dragged `dy` px from where it
 * touched: half the drag, so it feels held back, and never past `PULL_MAX`.
 * A drag upwards brings nothing down.
 */
export function pullOf(dy: number): number {
	if (!(dy > 0)) return 0;
	return Math.min(PULL_MAX, dy / 2);
}

/**
 * Whether a drag that has gone `dx` across and `dy` down is a pull at all:
 * a swipe that goes more sideways than down is something else (a carousel,
 * the system's back gesture) and is left alone.
 */
export function isPull(dx: number, dy: number): boolean {
	return dy > 0 && Math.abs(dx) <= dy;
}
