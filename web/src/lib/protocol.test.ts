// An instance that speaks another protocol version is refused (protocol.ts,
// PROTOCOL.md §15.11). Run with `npm test`.

import assert from 'node:assert/strict';
import { test } from 'node:test';
import {
	checkProtocol,
	PROTOCOL_VERSION,
	ProtocolMismatchError,
	protocolProblem
} from './protocol.ts';

test('only protocol 2 is used', () => {
	assert.equal(PROTOCOL_VERSION, 2);
	const w = { name: 'Faro', protocol: 2 };
	assert.equal(checkProtocol(w), w);
	assert.equal(protocolProblem(2), null);
	assert.match(protocolProblem(1) ?? '', /older version .*protocol 1/);
	assert.match(protocolProblem(3) ?? '', /newer version .*protocol 3/);
	for (const p of [undefined, null, '2', 2.5, NaN]) {
		assert.match(protocolProblem(p) ?? '', /didn't say/, String(p));
	}
	for (const bad of [{ protocol: 1 }, { protocol: '2' }, {}]) {
		assert.throws(
			() => checkProtocol(bad),
			(e: unknown) => e instanceof ProtocolMismatchError && e.protocol === bad.protocol
		);
	}
});
