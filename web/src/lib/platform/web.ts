// The platform in a browser: the instance serves the pages, so everything is
// on the page's own origin and the session is the browser's cookie.

import { resolve } from '$app/paths';
import { apiRequest } from '../api-core.ts';
import { saveReturnTo } from '../return-to.ts';
import { browserStore } from '../storage.ts';
import { LiveSocket, type SocketLike } from '../live-hint.ts';
import { fetchRequest } from './fetch.ts';
import type { Platform, Transport } from './types.ts';

/** The app's base path without a trailing slash ('' at the origin's root). */
function base(): string {
	return resolve('/').replace(/\/$/, '');
}

const request: Transport = (method, path, body, opts) =>
	fetchRequest(base(), method, path, body, opts);

export const platform: Platform = {
	isApp: false,
	ready: () => Promise.resolve(),
	request,
	store: browserStore,
	async signOut() {
		await apiRequest<void>(request, 'POST', '/v1/auth/logout');
	},
	async openExternal(url) {
		window.open(url, '_blank', 'noopener,noreferrer');
	},
	async confirmSignIn(email, to) {
		// The link opens /auth/verify, which goes back to `to`.
		saveReturnTo(to);
		await apiRequest<unknown>(request, 'POST', '/v1/auth/magic-link', { email });
	},
	async openOnWeb(path) {
		location.assign(resolve(path));
	},
	imageUrl: (path) => Promise.resolve(`${base()}${path}`),
	instanceOrigin: () => location.origin,
	redirect: () => null,
	account: null,
	biometric: null,
	secrets: null,
	push: null,
	live(emit) {
		const scheme = location.protocol === 'https:' ? 'wss:' : 'ws:';
		const url = `${scheme}//${location.host}${base()}/v1/live`;
		const socket = new LiveSocket(
			{
				open: () => {
					const ws = new WebSocket(url);
					const s: SocketLike = { onmessage: null, onclose: null, close: () => ws.close() };
					ws.onmessage = (e) => s.onmessage?.(e);
					ws.onclose = () => s.onclose?.();
					return s;
				},
				now: () => Date.now(),
				random: Math.random,
				setTimer: (f, ms) => setTimeout(f, ms),
				clearTimer: (t) => clearTimeout(t as ReturnType<typeof setTimeout>)
			},
			emit
		);
		socket.start();
		return () => socket.stop();
	}
};
