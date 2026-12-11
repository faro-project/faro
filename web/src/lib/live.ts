// The pages' live hints: one connection for the window, opened while some
// page listens (feeds, reach outs) and closed a little after the last one
// stops, so moving between pages doesn't reconnect.

import { platform } from '#platform';
import type { LiveHint } from './live-hint.ts';

const handlers = new Set<(h: LiveHint) => void>();
let stopLive: (() => void) | null = null;
let idle: ReturnType<typeof setTimeout> | null = null;

/** How long the connection stays open with nothing listening. */
const IDLE_MS = 15_000;

function emit(h: LiveHint) {
	for (const f of handlers) f(h);
}

/** Call `f` with each hint until the returned function is called. */
export function onLive(f: (h: LiveHint) => void): () => void {
	handlers.add(f);
	if (idle !== null) clearTimeout(idle);
	idle = null;
	stopLive ??= platform.live(emit);
	return () => {
		handlers.delete(f);
		if (handlers.size > 0 || idle !== null) return;
		idle = setTimeout(() => {
			idle = null;
			if (handlers.size === 0) {
				stopLive?.();
				stopLive = null;
			}
		}, IDLE_MS);
	};
}
