// The instance's JSON API, read the same way whichever way the request went:
// `fetch` in a browser, the Faro Ally core in the app (platform/types.ts).
// Every rule about answers is here, so an error reads the same in both.
//
// No SvelteKit imports, so plain-Node tests can load it.

import { ApiError } from './api-error.ts';
import type { RequestOptions, Transport, TransportResponse } from './platform/types.ts';
import type { ApiErrorBody } from './types.ts';

export type { Transport } from './platform/types.ts';

export const NETWORK_MESSAGE = 'Could not reach the Faro server.';
export const TOO_LARGE_MESSAGE = 'The server sent more than this page accepts.';

/** No answer at all: the server, or the network, is down. */
export function networkError(): ApiError {
	return new ApiError(0, 'network', NETWORK_MESSAGE);
}

/** An answer larger than the caller accepts. */
export function tooLargeError(status: number): ApiError {
	return new ApiError(status, 'too_large', TOO_LARGE_MESSAGE);
}

/** A raw request body with its own content type (a file upload). */
export class RawBody {
	readonly data: Blob;
	readonly contentType: string;
	constructor(data: Blob, contentType: string) {
		this.data = data;
		this.contentType = contentType;
	}
}

function encodeBody(body: unknown): { body?: string; opts?: RequestOptions } {
	if (body === undefined) return {};
	if (body instanceof RawBody) return { opts: { raw: body } };
	return { body: JSON.stringify(body) };
}

/** The JSON of an answer, or null for an empty or non-JSON one. */
function parse(text: string): unknown {
	if (!text) return null;
	try {
		return JSON.parse(text);
	} catch {
		// Not JSON: a proxy in front of Faro answered. The caller decides.
		return null;
	}
}

function ok(res: TransportResponse): boolean {
	return res.status >= 200 && res.status < 300;
}

function httpError(res: TransportResponse, data: unknown, withRetry: boolean): ApiError {
	const err = data as Partial<ApiErrorBody> | null;
	const retry = res.retryAfterSecs;
	return new ApiError(
		res.status,
		err?.error ?? `http_${res.status}`,
		err?.message ?? (res.statusText || `HTTP ${res.status}`),
		withRetry && typeof retry === 'number' && Number.isFinite(retry) && retry > 0
			? retry
			: undefined,
		data ?? undefined
	);
}

/** One API call: the answer's JSON, `undefined` for a 204, or an `ApiError`. */
export async function apiRequest<T>(
	transport: Transport,
	method: string,
	path: string,
	body?: unknown
): Promise<T> {
	const enc = encodeBody(body);
	const res = await transport(method, path, enc.body, enc.opts);
	const data = parse(res.text);
	if (!ok(res)) throw httpError(res, data, true);
	if (res.status === 204) return undefined as T;
	if (data === null) {
		throw new ApiError(res.status, 'bad_response', 'The server sent an unexpected response.');
	}
	return data as T;
}

/**
 * GET a JSON response, refusing to read more than `maxBytes` of it: for
 * documents a hostile instance could make arbitrarily large (a group's
 * roster snapshot), the cap applies before parsing.
 */
export async function apiGetCapped<T>(
	transport: Transport,
	path: string,
	maxBytes: number
): Promise<T> {
	const res = await transport('GET', path, undefined, { maxBytes });
	const data = parse(res.text);
	if (!ok(res)) throw httpError(res, data, false);
	if (data === null) {
		throw new ApiError(res.status, 'bad_response', 'The server sent an unexpected response.');
	}
	return data as T;
}
