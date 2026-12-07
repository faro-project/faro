// The app's transport: the core's `api` command (apps/ally/README.md),
// which adds the session token, keeps requests to the account's own
// instance and its allowlist of paths, and caps the answer. The window
// itself reaches no network (docs/ALLY-APP.md §6.2).
//
// Kept apart from app.ts (which imports Tauri) so plain-Node tests can load
// it with a fake `invoke`.

import { networkError, tooLargeError } from '../api-core.ts';
import { ApiError } from '../api-error.ts';
import type { ApiResponse, CommandError, RequestOptions, TransportResponse } from './types.ts';

export type Invoke = <T>(cmd: string, args?: Record<string, unknown>) => Promise<T>;

/** A command's rejection as `{ code, message }`, whatever shape it came in. */
export function commandError(e: unknown): CommandError {
	if (e && typeof e === 'object' && typeof (e as { code?: unknown }).code === 'string') {
		const m = (e as { message?: unknown }).message;
		return { code: (e as { code: string }).code, message: typeof m === 'string' ? m : '' };
	}
	// Tauri itself rejects with a string, e.g. for a command it doesn't know.
	return { code: 'app_error', message: typeof e === 'string' ? e : 'Faro Ally could not do that.' };
}

/**
 * The core's refusals as the API errors pages already handle: `network`
 * and `too_large` read exactly as in a browser, and "not signed in" is the
 * 401 a browser gets, so pages offer to sign in.
 */
export function apiErrorFromCommand(e: unknown): ApiError {
	const { code, message } = commandError(e);
	switch (code) {
		case 'network':
			return networkError();
		case 'too_large':
			// The core doesn't say what status came with it.
			return tooLargeError(0);
		case 'not_signed_in':
			return new ApiError(401, 'not_signed_in', message || 'Not signed in.');
		default:
			return new ApiError(0, code, message || code);
	}
}

/** One request through the core, for `account`. */
export async function appRequest(
	invoke: Invoke,
	account: string | null,
	method: string,
	path: string,
	body?: string,
	opts?: RequestOptions
): Promise<TransportResponse> {
	if (opts?.raw) {
		// Only the admin console uploads files, and the app has none.
		throw new ApiError(0, 'not_in_app', 'Faro Ally does not upload files. Use the web app.');
	}
	if (account === null) throw new ApiError(401, 'not_signed_in', 'No account is open.');
	const args: Record<string, unknown> = { account, method, path };
	if (body !== undefined) args.body = body;
	if (opts?.maxBytes !== undefined) args.max_bytes = opts.maxBytes;
	let res: ApiResponse;
	try {
		res = await invoke<ApiResponse>('api', args);
	} catch (e) {
		throw apiErrorFromCommand(e);
	}
	return { status: res.status, retryAfterSecs: res.retry_after_secs, text: res.body };
}
