// What the pages remember between visits (manifest checkpoints, roster
// checkpoints, verified marks, a pending invitation, check-in prompts).
// Every page and module reads and writes it through `localStore()`, never
// `localStorage` directly: in a browser it is this browser's localStorage,
// and in Faro Ally it is the open account's store in the app's core, which
// the app's platform module installs as it loads (platform/app.ts).
//
// No SvelteKit imports, so plain-Node tests can load it.

let installed: (() => Storage | null) | null = null;

/** Use `store` instead of localStorage, for good. The app does this as it loads. */
export function installStore(store: () => Storage | null) {
	installed = store;
}

/**
 * `localStorage`, or `null` where there is none or reading it throws (a
 * private window that blocks it, a sandboxed frame, or Node in tests).
 */
export function browserStore(): Storage | null {
	try {
		return globalThis.localStorage ?? null;
	} catch {
		return null;
	}
}

/** Where pages keep things, or null where nothing can be kept. */
export function localStore(): Storage | null {
	return installed ? installed() : browserStore();
}
