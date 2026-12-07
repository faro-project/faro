// The API's error, and reading a 404 as "there is none". Kept apart from
// api.ts (which imports SvelteKit's paths) so plain-Node tests can load it.

export class ApiError extends Error {
	/** HTTP status, or 0 when the server could not be reached. */
	readonly status: number;
	/** The API's machine-readable code, e.g. `invalid_setup_token`. */
	readonly code: string;
	/** Seconds to wait, from `Retry-After` on a 429. */
	readonly retryAfterSecs?: number;
	/**
	 * The error answer's JSON, for the few codes that carry more than
	 * `error` and `message` (`app_sign_in` carries the app's `label`).
	 */
	readonly body?: unknown;

	constructor(
		status: number,
		code: string,
		message: string,
		retryAfterSecs?: number,
		body?: unknown
	) {
		super(message);
		this.name = 'ApiError';
		this.status = status;
		this.code = code;
		this.retryAfterSecs = retryAfterSecs;
		this.body = body;
	}
}

/**
 * `request`'s answer, or `null` when the server answers 404: for the reads
 * where "not found" means there is none yet (no keys, no block list, no
 * manifest). Every other failure is thrown as it was.
 */
export async function nullOn404<T>(request: Promise<T>): Promise<T | null> {
	try {
		return await request;
	} catch (e) {
		if (e instanceof ApiError && e.status === 404) return null;
		throw e;
	}
}
