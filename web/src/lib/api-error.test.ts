// Run with `npm test`.

import assert from 'node:assert/strict';
import { test } from 'node:test';
import { ApiError, nullOn404 } from './api-error.ts';

test('a 404 reads as none, and nothing else does', async () => {
	assert.equal(await nullOn404(Promise.resolve(7)), 7);
	assert.equal(await nullOn404(Promise.reject(new ApiError(404, 'not_found', 'gone'))), null);
	for (const err of [
		new ApiError(403, 'forbidden', 'no'),
		new ApiError(0, 'network', 'offline'),
		new Error('404')
	]) {
		await assert.rejects(nullOn404(Promise.reject(err)), (e) => e === err);
	}
});
