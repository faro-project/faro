// The instance's JSON API.
//
// In a browser, requests go to the same origin as the page (the session
// cookie is HttpOnly and SameSite=Strict), prefixed with the base path so
// the app also works when the instance's public URL has a path. In Faro Ally
// they go through the app's core, which holds the session token. Either way
// the answer is read by api-core.ts, so errors mean the same.

import { platform } from '#platform';
import { apiGetCapped, apiRequest, RawBody, type Transport } from './api-core.ts';
import { ApiError } from './api-error.ts';

export { ApiError, nullOn404 } from './api-error.ts';

// `platform` is read per call, never while modules load: the app's platform
// module and the modules that use this one can import each other.
const transport: Transport = (method, path, body, opts) =>
	platform.request(method, path, body, opts);

export const api = {
	getCapped: <T>(path: string, maxBytes: number) => apiGetCapped<T>(transport, path, maxBytes),
	get: <T>(path: string) => apiRequest<T>(transport, 'GET', path),
	/** For a `204 No Content` answer, use `T = void`. */
	post: <T>(path: string, body?: unknown) => apiRequest<T>(transport, 'POST', path, body),
	patch: <T>(path: string, body: unknown) => apiRequest<T>(transport, 'PATCH', path, body),
	put: <T>(path: string, body: unknown) => apiRequest<T>(transport, 'PUT', path, body),
	/** `PUT` a file as the raw body, with its own `Content-Type`. Not in the app. */
	putFile: <T>(path: string, data: Blob, contentType: string) =>
		apiRequest<T>(transport, 'PUT', path, new RawBody(data, contentType)),
	/** For a `204 No Content` answer, use `T = void`. */
	delete: <T>(path: string, body?: unknown) => apiRequest<T>(transport, 'DELETE', path, body)
};

/** `encodeURIComponent` for one path segment. */
export const seg = encodeURIComponent;

/** A sentence for an error the page has no specific wording for. */
export function describeError(e: unknown): string {
	if (e instanceof ApiError) {
		if (e.code === 'network') return e.message;
		if (e.code === 'rate_limited') {
			return e.retryAfterSecs
				? `Too many attempts. Wait ${e.retryAfterSecs} seconds and try again.`
				: 'Too many attempts. Wait a minute and try again.';
		}
		if (e.code === 'internal') return 'The server hit an error. Its log has the details.';
		return `${e.message} (${e.code})`;
	}
	return 'Something went wrong.';
}
