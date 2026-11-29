// "Confirm it's you" before deleting an account: the server wants a
// sign-in within the last 10 minutes (ARCHITECTURE.md §12). The rule and
// the hold, for the settings card and the admin's People page; the state
// they keep is `Reauth` in reauth.svelte.ts.

/** Must match `REAUTH_WINDOW_MS` in server/src/api/account.rs. */
export const REAUTH_MS = 10 * 60 * 1000;
/** Must match `HOLD_MS` in server/src/api/account.rs. */
export const HOLD_MS = 7 * 24 * 3600 * 1000;

/** Whether a sign-in at `startedAt` (0: unknown) is recent enough at `now`. */
export function signInIsFresh(startedAt: number, now: number): boolean {
	return startedAt > 0 && now - startedAt < REAUTH_MS;
}
