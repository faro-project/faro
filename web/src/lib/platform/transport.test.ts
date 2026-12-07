// The API read the same way over both transports: the browser's `fetch`
// (platform/fetch.ts, what web.ts uses) and Faro Ally's `api` command
// (platform/app-transport.ts, with a fake `invoke`). Run with `npm test`.

import assert from 'node:assert/strict';
import { test } from 'node:test';
import { apiGetCapped, apiRequest, NETWORK_MESSAGE, RawBody, type Transport } from '../api-core.ts';
import { ApiError } from '../api-error.ts';
import { appRequest, type Invoke } from './app-transport.ts';
import { fetchRequest } from './fetch.ts';
import type { ApiResponse } from './types.ts';

/** One HTTP answer, as either transport would carry it. */
type Answer = { status: number; body?: string; retryAfter?: string; contentLength?: number };

type Call = { url: string; init: RequestInit | undefined };

function viaFetch(answer: Answer | 'offline', base = '/faro') {
	const calls: Call[] = [];
	const fake = (async (url: string, init?: RequestInit) => {
		calls.push({ url, init });
		if (answer === 'offline') throw new TypeError('Failed to fetch');
		const headers = new Headers();
		if (answer.retryAfter !== undefined) headers.set('retry-after', answer.retryAfter);
		if (answer.contentLength !== undefined) {
			headers.set('content-length', String(answer.contentLength));
		}
		return new Response(answer.body ?? null, { status: answer.status, headers });
	}) as typeof fetch;
	const transport: Transport = (method, path, body, opts) =>
		fetchRequest(base, method, path, body, opts, fake);
	return { transport, calls };
}

type InvokeCall = { cmd: string; args: Record<string, unknown> | undefined };

function viaApp(
	answer: Answer | { reject: unknown },
	account: string | null = 'acct_0123456789abcdef'
) {
	const calls: InvokeCall[] = [];
	const invoke = (async (cmd: string, args?: Record<string, unknown>) => {
		calls.push({ cmd, args });
		if ('reject' in answer) throw answer.reject;
		const n = answer.retryAfter === undefined ? null : Number(answer.retryAfter);
		const res: ApiResponse = {
			status: answer.status,
			retry_after_secs: n,
			body: answer.body ?? ''
		};
		return res;
	}) as Invoke;
	const transport: Transport = (method, path, body, opts) =>
		appRequest(invoke, account, method, path, body, opts);
	return { transport, calls };
}

/** What a call came to: its value, or the error's fields. */
async function outcome(p: Promise<unknown>) {
	try {
		return { value: await p };
	} catch (e) {
		assert.ok(e instanceof ApiError, `not an ApiError: ${e}`);
		return {
			error: { status: e.status, code: e.code, message: e.message, retry: e.retryAfterSecs }
		};
	}
}

const json = (v: unknown) => JSON.stringify(v);

const CASES: { name: string; answer: Answer; expect: unknown }[] = [
	{ name: '200 JSON', answer: { status: 200, body: json({ a: 1 }) }, expect: { value: { a: 1 } } },
	{ name: '204', answer: { status: 204 }, expect: { value: undefined } },
	{
		name: '401',
		answer: {
			status: 401,
			body: json({ error: 'unauthorized', message: 'authentication required' })
		},
		expect: {
			error: {
				status: 401,
				code: 'unauthorized',
				message: 'authentication required',
				retry: undefined
			}
		}
	},
	{
		name: '404',
		answer: { status: 404, body: json({ error: 'not_found', message: 'not found' }) },
		expect: { error: { status: 404, code: 'not_found', message: 'not found', retry: undefined } }
	},
	{
		name: '429 with Retry-After',
		answer: {
			status: 429,
			body: json({ error: 'rate_limited', message: 'slow down' }),
			retryAfter: '30'
		},
		expect: { error: { status: 429, code: 'rate_limited', message: 'slow down', retry: 30 } }
	},
	{
		name: '429 with a useless Retry-After',
		answer: {
			status: 429,
			body: json({ error: 'rate_limited', message: 'slow down' }),
			retryAfter: '0'
		},
		expect: {
			error: { status: 429, code: 'rate_limited', message: 'slow down', retry: undefined }
		}
	},
	{
		name: '200 that is not JSON',
		answer: { status: 200, body: '<html>proxy</html>' },
		expect: {
			error: {
				status: 200,
				code: 'bad_response',
				message: 'The server sent an unexpected response.',
				retry: undefined
			}
		}
	},
	{
		name: '502 that is not JSON',
		answer: { status: 502, body: '<html>Bad gateway</html>' },
		expect: { error: { status: 502, code: 'http_502', message: 'HTTP 502', retry: undefined } }
	}
];

for (const c of CASES) {
	test(`${c.name}: the same in a browser and in the app`, async () => {
		const web = await outcome(apiRequest(viaFetch(c.answer).transport, 'GET', '/v1/me'));
		const app = await outcome(apiRequest(viaApp(c.answer).transport, 'GET', '/v1/me'));
		assert.deepEqual(web, c.expect);
		assert.deepEqual(app, c.expect);
	});
}

test('no answer at all is `network`, in a browser and in the app', async () => {
	const expect = {
		error: { status: 0, code: 'network', message: NETWORK_MESSAGE, retry: undefined }
	};
	assert.deepEqual(
		await outcome(apiRequest(viaFetch('offline').transport, 'GET', '/v1/me')),
		expect
	);
	const app = viaApp({ reject: { code: 'network', message: 'connection refused' } });
	assert.deepEqual(await outcome(apiRequest(app.transport, 'GET', '/v1/me')), expect);
});

test('an error answer keeps its body, for codes that carry more', async () => {
	const answer = {
		status: 409,
		body: json({ error: 'app_sign_in', message: 'app link', label: "Faro Ally on Sam's Mac" })
	};
	for (const t of [viaFetch(answer).transport, viaApp(answer).transport]) {
		await assert.rejects(
			apiRequest(t, 'POST', '/v1/auth/magic-link/verify', { token: 't' }),
			(e) => {
				assert.ok(e instanceof ApiError);
				assert.equal(e.code, 'app_sign_in');
				assert.equal((e.body as { label: string }).label, "Faro Ally on Sam's Mac");
				return true;
			}
		);
	}
});

test('the browser: same origin, base path, cookie, JSON body (unchanged)', async () => {
	const { transport, calls } = viaFetch({ status: 200, body: json({ ok: true }) });
	await apiRequest(transport, 'POST', '/v1/things', { a: 1 });
	await apiRequest(transport, 'GET', '/v1/things');
	assert.equal(calls[0].url, '/faro/v1/things');
	assert.equal(calls[0].init?.method, 'POST');
	assert.equal(calls[0].init?.credentials, 'same-origin');
	assert.deepEqual(calls[0].init?.headers, { 'content-type': 'application/json' });
	assert.equal(calls[0].init?.body, '{"a":1}');
	assert.equal(calls[1].init?.method, 'GET');
	assert.deepEqual(calls[1].init?.headers, {});
	assert.equal(calls[1].init?.body, undefined);
});

test('the browser: a file upload goes as its own body and type (unchanged)', async () => {
	const { transport, calls } = viaFetch({ status: 204 });
	const data = new Blob(['png']);
	await apiRequest(transport, 'PUT', '/admin/api/branding/logo', new RawBody(data, 'image/png'));
	assert.deepEqual(calls[0].init?.headers, { 'content-type': 'image/png' });
	assert.equal(calls[0].init?.body, data);
});

test('the browser: a capped GET refuses a large answer before reading it (unchanged)', async () => {
	const big = json({ x: 'y'.repeat(100) });
	// Declared too large: refused before any of it is read.
	const declared = viaFetch({ status: 200, body: big, contentLength: big.length });
	assert.deepEqual(await outcome(apiGetCapped(declared.transport, '/v1/groups/g/roster', 10)), {
		error: {
			status: 200,
			code: 'too_large',
			message: 'The server sent more than this page accepts.',
			retry: undefined
		}
	});
	assert.equal(declared.calls[0].init?.method, undefined);
	assert.equal(declared.calls[0].init?.credentials, 'same-origin');
	// Within the cap.
	const small = viaFetch({ status: 200, body: big });
	assert.deepEqual(await outcome(apiGetCapped(small.transport, '/v1/g', 1000)), {
		value: JSON.parse(big)
	});
	// An error answer has no retry hint here, as before.
	const limited = viaFetch({
		status: 429,
		body: json({ error: 'rate_limited', message: 'slow down' }),
		retryAfter: '5'
	});
	assert.deepEqual(await outcome(apiGetCapped(limited.transport, '/v1/g', 1000)), {
		error: { status: 429, code: 'rate_limited', message: 'slow down', retry: undefined }
	});
});

test('the browser: a capped GET stops reading past the cap when no length is declared', async () => {
	const fake = (async () =>
		new Response(
			new ReadableStream({
				start(c) {
					c.enqueue(new TextEncoder().encode('"' + 'a'.repeat(50)));
					c.enqueue(new TextEncoder().encode('a'.repeat(50) + '"'));
					c.close();
				}
			}),
			{ status: 200 }
		)) as unknown as typeof fetch;
	const t: Transport = (m, p, b, o) => fetchRequest('', m, p, b, o, fake);
	assert.equal((await outcome(apiGetCapped(t, '/v1/g', 60))).error?.code, 'too_large');
});

test('the app: the account, method, path and body go to the core as given', async () => {
	const { transport, calls } = viaApp({ status: 200, body: json({ ok: true }) });
	await apiRequest(transport, 'POST', '/v1/ally/members/usr_1/prefs', { a: 1 });
	await apiGetCapped(transport, '/v1/groups/g/roster', 4096);
	await apiRequest(transport, 'GET', '/v1/me');
	assert.deepEqual(calls, [
		{
			cmd: 'api',
			args: {
				account: 'acct_0123456789abcdef',
				method: 'POST',
				path: '/v1/ally/members/usr_1/prefs',
				body: '{"a":1}'
			}
		},
		{
			cmd: 'api',
			args: {
				account: 'acct_0123456789abcdef',
				method: 'GET',
				path: '/v1/groups/g/roster',
				max_bytes: 4096
			}
		},
		{ cmd: 'api', args: { account: 'acct_0123456789abcdef', method: 'GET', path: '/v1/me' } }
	]);
});

test("the app: the core's refusals read as the browser's errors", async () => {
	const cases: [unknown, { status: number; code: string }][] = [
		[
			{ code: 'not_signed_in', message: 'no token' },
			{ status: 401, code: 'not_signed_in' }
		],
		[
			{ code: 'too_large', message: 'big' },
			{ status: 0, code: 'too_large' }
		],
		[
			{ code: 'path_not_allowed', message: 'no' },
			{ status: 0, code: 'path_not_allowed' }
		],
		[
			{ code: 'identity_changed', message: 'key' },
			{ status: 0, code: 'identity_changed' }
		],
		['command api not found', { status: 0, code: 'app_error' }]
	];
	for (const [reject, want] of cases) {
		const r = await outcome(apiRequest(viaApp({ reject }).transport, 'GET', '/v1/me'));
		assert.equal(r.error?.status, want.status, JSON.stringify(reject));
		assert.equal(r.error?.code, want.code, JSON.stringify(reject));
	}
	const big = await outcome(
		apiGetCapped(viaApp({ reject: { code: 'too_large', message: 'x' } }).transport, '/v1/g', 1)
	);
	assert.equal(big.error?.message, 'The server sent more than this page accepts.');
});

test('the app: no open account is "not signed in", and asks the core nothing', async () => {
	const { transport, calls } = viaApp({ status: 200, body: '{}' }, null);
	const r = await outcome(apiRequest(transport, 'GET', '/v1/me'));
	assert.equal(r.error?.status, 401);
	assert.equal(calls.length, 0);
});

test('the app: no file uploads (only the admin console has them)', async () => {
	const { transport, calls } = viaApp({ status: 204 });
	const r = await outcome(
		apiRequest(
			transport,
			'PUT',
			'/admin/api/branding/logo',
			new RawBody(new Blob(['x']), 'image/png')
		)
	);
	assert.equal(r.error?.code, 'not_in_app');
	assert.equal(calls.length, 0);
});
