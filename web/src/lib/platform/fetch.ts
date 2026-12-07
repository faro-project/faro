// The browser's transport: `fetch` to the page's own origin, with the
// session cookie. Kept apart from web.ts (which reads SvelteKit's base path)
// so plain-Node tests can load it.

import { networkError, tooLargeError } from '../api-core.ts';
import type { RequestOptions, TransportResponse } from './types.ts';

function retryAfter(res: Response): number | null {
	const h = res.headers.get('retry-after');
	return h === null ? null : Number(h);
}

/** One request to `base + path`; `base` is the app's path without a trailing slash. */
export async function fetchRequest(
	base: string,
	method: string,
	path: string,
	body?: string,
	opts?: RequestOptions,
	fetchImpl: typeof fetch = fetch
): Promise<TransportResponse> {
	if (opts?.maxBytes !== undefined) return fetchCapped(base, path, opts.maxBytes, fetchImpl);
	const headers: Record<string, string> = {};
	let init: BodyInit | undefined;
	if (opts?.raw) {
		headers['content-type'] = opts.raw.contentType;
		init = opts.raw.data;
	} else if (body !== undefined) {
		headers['content-type'] = 'application/json';
		init = body;
	}
	let res: Response;
	try {
		res = await fetchImpl(`${base}${path}`, {
			method,
			credentials: 'same-origin',
			headers,
			body: init
		});
	} catch {
		throw networkError();
	}
	const text = await res.text();
	return { status: res.status, statusText: res.statusText, retryAfterSecs: retryAfter(res), text };
}

/** A GET whose answer is refused past `maxBytes`, before the whole of it is read. */
async function fetchCapped(
	base: string,
	path: string,
	maxBytes: number,
	fetchImpl: typeof fetch
): Promise<TransportResponse> {
	let res: Response;
	try {
		res = await fetchImpl(`${base}${path}`, { credentials: 'same-origin' });
	} catch {
		throw networkError();
	}
	const declared = Number(res.headers.get('content-length'));
	if (Number.isFinite(declared) && declared > maxBytes) {
		await res.body?.cancel();
		throw tooLargeError(res.status);
	}
	const chunks: Uint8Array[] = [];
	let total = 0;
	const reader = res.body?.getReader();
	if (reader) {
		for (;;) {
			const { done, value } = await reader.read();
			if (done) break;
			total += value.length;
			if (total > maxBytes) {
				await reader.cancel();
				throw tooLargeError(res.status);
			}
			chunks.push(value);
		}
	}
	const bytes = new Uint8Array(total);
	let o = 0;
	for (const c of chunks) {
		bytes.set(c, o);
		o += c.length;
	}
	return {
		status: res.status,
		statusText: res.statusText,
		retryAfterSecs: null,
		text: new TextDecoder().decode(bytes)
	};
}
