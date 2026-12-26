// Wording for the Linux tamper signals (docs/LINUX.md §8.1). Run with
// `npm test`.

import assert from 'node:assert/strict';
import { test } from 'node:test';
import { bodyTitle, describeBody, describeTamper } from './describe.ts';
import type { EventBody } from '../types.ts';

const LAPTOP = 'Laptop-X';

const tamper = (signal: Extract<EventBody, { type: 'tamper' }>['signal']): EventBody => ({
	type: 'tamper',
	signal
});

test('a declined screen share says Faro cannot see the screen', () => {
	const off = tamper({ signal: 'permission_revoked', permission: 'screen_cast' });
	assert.equal(bodyTitle(off, LAPTOP), 'Screen sharing is off on Laptop-X');
	assert.match(describeBody(off)[0], /declined or stopped, so it can't see the screen/);
	const never = tamper({
		signal: 'permission_revoked',
		permission: 'screen_cast',
		never_granted: true
	});
	assert.match(describeBody(never)[0], /hasn't been allowed on this computer/);
});

test('screen sharing coming back has its own title', () => {
	const back: EventBody = {
		type: 'restored',
		signal: 'permission_revoked',
		permission: 'screen_cast'
	};
	assert.equal(bodyTitle(back, LAPTOP), 'Laptop-X: screen sharing is back on');
});

test("the GNOME Shell extension turned off says what Faro can't do", () => {
	const off = tamper({ signal: 'permission_revoked', permission: 'gnome_shell_extension' });
	assert.equal(bodyTitle(off, LAPTOP), "Faro's GNOME Shell extension is off on Laptop-X");
	assert.match(describeBody(off)[0], /can't see which app is in front or block websites there/);
	const back: EventBody = {
		type: 'restored',
		signal: 'permission_revoked',
		permission: 'gnome_shell_extension'
	};
	assert.equal(bodyTitle(back, LAPTOP), "Laptop-X: Faro's GNOME Shell extension is back on");
});

test("the GNOME Shell extension that can't run blames nobody", () => {
	const permission = 'gnome_shell_extension_unavailable';
	const off = tamper({ signal: 'permission_revoked', permission });
	assert.equal(bodyTitle(off, LAPTOP), "Faro's GNOME Shell extension can't run on Laptop-X");
	assert.match(describeBody(off)[0], /can't run on this computer, so Faro can't see which app/);
	assert.doesNotMatch(describeBody(off)[0], /turned off/);
	const back: EventBody = { type: 'restored', signal: 'permission_revoked', permission };
	assert.equal(bodyTitle(back, LAPTOP), "Laptop-X: Faro's GNOME Shell extension is running again");
});

test('a lost restore token says the screen needs approving again', () => {
	assert.equal(
		describeTamper({ signal: 'wayland_token_lost' }),
		'Screen access was lost and needs approving again.'
	);
});
