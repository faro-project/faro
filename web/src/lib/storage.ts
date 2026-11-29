// This browser's localStorage, for what the web app remembers between
// visits (manifest checkpoints, roster checkpoints, check-in prompts).

/**
 * `localStorage`, or `null` where there is none or reading it throws (a
 * private window that blocks it, a sandboxed frame, or Node in tests).
 */
export function localStore(): Storage | null {
	try {
		return globalThis.localStorage ?? null;
	} catch {
		return null;
	}
}
