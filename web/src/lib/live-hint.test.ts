import assert from 'node:assert/strict';
import { test } from 'node:test';
import {
	LASTED_MS,
	LiveSocket,
	parseLive,
	retryDelay,
	RETRY_MAX_MS,
	touchesFeed,
	touchesInbox,
	type LiveHint,
	type SocketLike
} from './live-hint.ts';

test('reads the hints it knows and skips the rest', () => {
	assert.equal(parseLive('{"type":"ready"}'), 'ready');
	assert.deepEqual(parseLive('{"type":"feed","member_id":"usr_m"}'), {
		kind: 'feed',
		memberId: 'usr_m'
	});
	assert.deepEqual(parseLive('{"type":"inbox"}'), { kind: 'inbox' });
	assert.deepEqual(parseLive('{"type":"resync"}'), { kind: 'resync' });
	assert.equal(parseLive('{"type":"feed"}'), null);
	assert.equal(parseLive('{"type":"block_list"}'), null);
	assert.equal(parseLive('nope'), null);
	assert.equal(parseLive('null'), null);
});

test('a feed hint is news only for its member; resync for everything', () => {
	assert.ok(touchesFeed({ kind: 'feed', memberId: 'a' }, 'a'));
	assert.ok(!touchesFeed({ kind: 'feed', memberId: 'b' }, 'a'));
	assert.ok(touchesFeed({ kind: 'resync' }, 'a'));
	assert.ok(!touchesFeed({ kind: 'inbox' }, 'a'));
	assert.ok(touchesInbox({ kind: 'inbox' }));
	assert.ok(touchesInbox({ kind: 'resync' }));
	assert.ok(!touchesInbox({ kind: 'feed', memberId: 'a' }));
});

test('waits grow after failures and stay under the ceiling', () => {
	assert.equal(retryDelay(0, 0.5), 1_000);
	assert.equal(retryDelay(1, 0), 1_000);
	assert.ok(retryDelay(1, 0.999) > 1_990 && retryDelay(1, 0.999) <= 2_000);
	assert.ok(retryDelay(3, 0.999) <= 8_000);
	assert.ok(retryDelay(40, 0.999) <= RETRY_MAX_MS);
	assert.ok(retryDelay(40, 0) >= RETRY_MAX_MS / 2);
});

function harness() {
	let now = 0;
	const sockets: (SocketLike & { closed: boolean })[] = [];
	const timers: { f: () => void; ms: number }[] = [];
	const got: LiveHint[] = [];
	const live = new LiveSocket(
		{
			open: () => {
				const s = {
					onmessage: null,
					onclose: null,
					closed: false,
					close() {
						this.closed = true;
					}
				};
				sockets.push(s);
				return s;
			},
			now: () => now,
			random: () => 0,
			setTimer: (f, ms) => {
				const t = { f, ms };
				timers.push(t);
				return t;
			},
			clearTimer: (t) => {
				const i = timers.indexOf(t as (typeof timers)[number]);
				if (i >= 0) timers.splice(i, 1);
			}
		},
		(h) => got.push(h)
	);
	const say = (i: number, data: string) => sockets[i].onmessage?.({ data });
	const advance = (ms: number) => (now += ms);
	const fire = () => timers.shift()!.f();
	return { live, sockets, timers, got, say, advance, fire };
}

test('hands on hints, and after a reconnect says to look again', () => {
	const h = harness();
	h.live.start();
	assert.equal(h.sockets.length, 1);
	h.say(0, '{"type":"ready"}');
	assert.deepEqual(h.got, [], 'the first ready is not news');
	h.say(0, '{"type":"inbox"}');
	assert.deepEqual(h.got, [{ kind: 'inbox' }]);

	// It lasted: connect again in a second, and resync once open.
	h.advance(LASTED_MS);
	h.sockets[0].onclose?.();
	assert.equal(h.timers[0].ms, 1_000);
	h.fire();
	assert.equal(h.sockets.length, 2);
	h.say(1, '{"type":"ready"}');
	assert.deepEqual(h.got.at(-1), { kind: 'resync' });

	// Ended at once: back off.
	h.sockets[1].onclose?.();
	assert.equal(h.timers[0].ms, 1_000);
	h.fire();
	h.sockets[2].onclose?.();
	assert.equal(h.timers[0].ms, 2_000);

	// Stopped: nothing more opens, and the open one is closed.
	h.fire();
	h.live.stop();
	assert.ok(h.sockets[3].closed);
	assert.equal(h.timers.length, 0);
});
