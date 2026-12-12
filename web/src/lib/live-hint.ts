// Live hints (PROTOCOL.md §9): the instance says when something a page
// shows has changed, so the page reloads it now instead of at its next
// refresh. A hint carries no data; what is reloaded is checked as always.

/** What changed. */
export type LiveHint =
	/** A member's activity: their feed. */
	| { kind: 'feed'; memberId: string }
	/** Reach outs to the person signed in. */
	| { kind: 'inbox' }
	/** Hints may have been missed: reload everything. */
	| { kind: 'resync' };

/**
 * A message from `/v1/live`: a hint, `ready` when the connection opens, or
 * null for anything else (a newer instance's hint this page doesn't know).
 */
export function parseLive(text: string): LiveHint | 'ready' | null {
	let m: unknown;
	try {
		m = JSON.parse(text);
	} catch {
		return null;
	}
	if (typeof m !== 'object' || m === null) return null;
	const o = m as { type?: unknown; member_id?: unknown };
	switch (o.type) {
		case 'ready':
			return 'ready';
		case 'inbox':
			return { kind: 'inbox' };
		case 'resync':
			return { kind: 'resync' };
		case 'feed':
			return typeof o.member_id === 'string' ? { kind: 'feed', memberId: o.member_id } : null;
		default:
			return null;
	}
}

/** Whether `h` is news for the feed of `memberId`. */
export function touchesFeed(h: LiveHint, memberId: string): boolean {
	return h.kind === 'resync' || (h.kind === 'feed' && h.memberId === memberId);
}

/** Whether `h` is news for the person's reach outs. */
export function touchesInbox(h: LiveHint): boolean {
	return h.kind === 'resync' || h.kind === 'inbox';
}

/** The smallest wait before connecting again after a failure. */
export const RETRY_MIN_MS = 2_000;
/** The largest. */
export const RETRY_MAX_MS = 5 * 60_000;
/** A connection open this long ended normally (the instance ends each after ten minutes). */
export const LASTED_MS = 60_000;

/**
 * How long to wait before connecting again, after `failures` connections
 * in a row that ended early (0 after one that lasted). `random` is in [0, 1).
 */
export function retryDelay(failures: number, random: number): number {
	if (failures === 0) return 1_000;
	const cap = Math.min(RETRY_MAX_MS, RETRY_MIN_MS * 2 ** Math.min(failures - 1, 16));
	return Math.round(cap / 2 + (cap / 2) * random);
}

/** What a socket needs of a WebSocket, so it can be tested without one. */
export interface SocketLike {
	onmessage: ((e: { data: unknown }) => void) | null;
	onclose: (() => void) | null;
	close(): void;
}

export interface LiveSocketDeps {
	open: () => SocketLike;
	now: () => number;
	random: () => number;
	setTimer: (f: () => void, ms: number) => unknown;
	clearTimer: (t: unknown) => void;
}

/**
 * One live connection, opened again whenever it ends, that hands hints to
 * `emit`. After the first connection, each `ready` is a `resync`: hints may
 * have been missed while it was closed.
 */
export class LiveSocket {
	#deps: LiveSocketDeps;
	#emit: (h: LiveHint) => void;
	#socket: SocketLike | null = null;
	#timer: unknown = null;
	#first = true;
	#failures = 0;
	#running = false;

	constructor(deps: LiveSocketDeps, emit: (h: LiveHint) => void) {
		this.#deps = deps;
		this.#emit = emit;
	}

	start() {
		if (this.#running) return;
		this.#running = true;
		this.#first = true;
		this.#connect();
	}

	stop() {
		this.#running = false;
		if (this.#timer !== null) this.#deps.clearTimer(this.#timer);
		this.#timer = null;
		const s = this.#socket;
		this.#socket = null;
		if (s) {
			s.onclose = null;
			s.onmessage = null;
			s.close();
		}
	}

	#connect() {
		this.#timer = null;
		if (!this.#running) return;
		const opened = this.#deps.now();
		let s: SocketLike;
		try {
			s = this.#deps.open();
		} catch {
			this.#failures += 1;
			this.#later();
			return;
		}
		this.#socket = s;
		s.onmessage = (e) => {
			if (typeof e.data !== 'string') return;
			const h = parseLive(e.data);
			if (h === 'ready') {
				if (!this.#first) this.#emit({ kind: 'resync' });
				this.#first = false;
			} else if (h) this.#emit(h);
		};
		s.onclose = () => {
			if (this.#socket !== s) return;
			this.#socket = null;
			this.#failures = this.#deps.now() - opened >= LASTED_MS ? 0 : this.#failures + 1;
			this.#later();
		};
	}

	#later() {
		if (!this.#running) return;
		const wait = retryDelay(this.#failures, this.#deps.random());
		this.#timer = this.#deps.setTimer(() => this.#connect(), wait);
	}
}
