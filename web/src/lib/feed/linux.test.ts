// Wording for the Linux tamper signals (docs/LINUX.md §8.1). Run with
// `npm test`.

import assert from 'node:assert/strict';
import { test } from 'node:test';
import {
	ACCESSIBILITY_FIX,
	accountSessions,
	BROWSER_FIX,
	bodyTitle,
	describeBody,
	describeSession,
	describeTamper,
	GNOME_EXTENSION_FIX,
	HIDDEN_WINDOW_CONTEXT_KDE,
	KDE_SCREENSHOT_FIX,
	KDE_SCRIPT_FIX,
	SCREEN_SHARE_FIX
} from './describe.ts';
import type { DailyReport, EventBody, TamperSignal } from '../types.ts';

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
	// What the member can do about it.
	assert.deepEqual(describeBody(off).slice(1), [SCREEN_SHARE_FIX]);
	assert.match(SCREEN_SHARE_FIX, /choose every screen/);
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
	const [said, fix] = describeBody(off);
	assert.match(said, /can't see which app is in front there\.$/);
	// Faro doesn't block websites on Linux yet, with or without it.
	assert.doesNotMatch(said, /block/);
	assert.equal(fix, GNOME_EXTENSION_FIX);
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

test('what a member can take away on KDE is worded as such', () => {
	const words = (permission: string) => {
		const off = tamper({ signal: 'permission_revoked', permission });
		const back: EventBody = { type: 'restored', signal: 'permission_revoked', permission };
		return [bodyTitle(off, LAPTOP), ...describeBody(off), bodyTitle(back, LAPTOP)];
	};
	assert.deepEqual(words('kwin_script'), [
		"Faro's script in KDE is off on Laptop-X",
		"Faro's script in KDE keeps being stopped or doesn't run, so Faro can't always see which app is in front there.",
		KDE_SCRIPT_FIX,
		"Laptop-X: Faro's script in KDE is back on"
	]);
	assert.deepEqual(words('kwin_screenshot'), [
		"KDE's permission for Faro to see the screen is off on Laptop-X",
		"KDE's permission for Faro to see the screen was taken away in this account, so Faro has to ask to share the screen.",
		KDE_SCREENSHOT_FIX,
		'Laptop-X: KDE lets Faro see the screen again'
	]);
});

test('a window hidden on KDE may be the doing of anyone at the computer', () => {
	const hidden = tamper({ signal: 'window_hidden_from_capture', app: 'Viewer' });
	assert.deepEqual(describeBody(hidden, LAPTOP, 0, 'linux'), [
		"A window of “Viewer” was hidden from Faro's screen captures, so Faro couldn't see what it showed.",
		HIDDEN_WINDOW_CONTEXT_KDE
	]);
});

test('a lost restore token says the screen needs approving again', () => {
	assert.equal(
		describeTamper({ signal: 'wayland_token_lost' }),
		'Screen access was lost and needs approving again.'
	);
	const lost = tamper({ signal: 'wayland_token_lost' });
	assert.equal(bodyTitle(lost, LAPTOP), 'Faro lost its access to the screen on Laptop-X');
	assert.deepEqual(describeBody(lost).slice(1), [SCREEN_SHARE_FIX]);
	const back: EventBody = { type: 'restored', signal: 'wayland_token_lost' };
	assert.equal(bodyTitle(back, LAPTOP), 'Laptop-X: Faro can see the screen again');
});

test('one monitor is not the whole screen', () => {
	const one = tamper({ signal: 'capture_failing', consecutive_failures: 3, one_display: true });
	assert.equal(bodyTitle(one, LAPTOP), "Faro can't see one of the monitors on Laptop-X");
	assert.deepEqual(describeBody(one, LAPTOP, 0, 'windows'), [
		"Faro couldn't see one of the monitors 3 times in a row. It saw the others."
	]);
	// On Linux a desktop can be asked to share it.
	assert.match(describeBody(one, LAPTOP, 0, 'linux')[1], /chooses every screen/);
	const back: EventBody = { type: 'restored', signal: 'capture_failing', one_display: true };
	assert.equal(bodyTitle(back, LAPTOP), 'Laptop-X: Faro can see every monitor again');
	// What older devices send still means the screen.
	const whole = tamper({ signal: 'capture_failing', consecutive_failures: 5 });
	assert.equal(describeBody(whole)[0], "Faro couldn't see the screen 5 times in a row.");
});

test("a desktop Faro can't see is named", () => {
	const on = (desktop: string) => tamper({ signal: 'unsupported_desktop', desktop });
	assert.equal(
		bodyTitle(on('Hyprland'), LAPTOP),
		"Faro can't see the screen in this kind of desktop session on Laptop-X"
	);
	const [said, fix] = describeBody(on('Hyprland'));
	assert.match(said, /^This kind of desktop session \(Hyprland\) gives Faro no way/);
	assert.match(fix, /GNOME, KDE, or any session on X11/);
	assert.match(describeBody(on('unknown'))[0], /^This kind of desktop session gives Faro/);
	// GNOME without its screen sharing: logging in to GNOME is no help.
	const [gnome, sharing] = describeBody(on('gnome'));
	assert.match(gnome, /\(GNOME\)/);
	assert.match(sharing, /isn't installed or was switched off/);
	const back: EventBody = { type: 'restored', signal: 'unsupported_desktop' };
	assert.equal(bodyTitle(back, LAPTOP), 'Laptop-X: Faro can see the screen again');
});

test("accessibility on Linux is what reads the browser's address", () => {
	const off = tamper({ signal: 'permission_revoked', permission: 'accessibility' });
	assert.equal(
		bodyTitle(off, LAPTOP, 'linux'),
		"Faro can't read the browser's address on Laptop-X"
	);
	const [said, fix] = describeBody(off, LAPTOP, 0, 'linux');
	assert.match(said, /^Accessibility is off .* can't read the browser's address/);
	assert.equal(fix, ACCESSIBILITY_FIX);
	assert.equal(bodyTitle(off, LAPTOP, 'macos'), undefined);
	assert.match(describeBody(off, LAPTOP, 0, 'macos')[0], /A permission Faro needs/);
	const back: EventBody = {
		type: 'restored',
		signal: 'permission_revoked',
		permission: 'accessibility'
	};
	assert.equal(
		bodyTitle(back, LAPTOP, 'linux'),
		"Laptop-X: Faro can read the browser's address again"
	);
	assert.equal(bodyTitle(back, LAPTOP, 'macos'), 'Laptop-X: Accessibility is back on');
});

test("a browser that can't be read is not one without an extension on Linux", () => {
	const unread: TamperSignal = { signal: 'browser_without_extension', browser: 'Opera' };
	assert.match(
		describeTamper(unread, 'linux'),
		/^Faro can't read the address in Opera on this computer/
	);
	assert.match(describeTamper(unread, 'windows'), /without the Faro extension/);
	assert.equal(describeBody(tamper(unread), LAPTOP, 0, 'linux')[1], BROWSER_FIX);
});

test("a signal the page doesn't know still says something", () => {
	const later = { signal: 'made_up_later', detail: 'x' } as unknown as TamperSignal;
	assert.match(describeTamper(later), /doesn't know yet \(made up later\)/);
	assert.match(describeBody(tamper(later))[0], /made up later/);
	assert.match(describeTamper({} as unknown as TamperSignal), /\(no name\)/);
});

test('the kind of session is named beside the account', () => {
	const wayland = (desktop?: string) => describeSession({ type: 'wayland', desktop });
	assert.equal(wayland('gnome'), 'GNOME on Wayland');
	assert.equal(wayland('kde'), 'KDE on Wayland');
	assert.equal(wayland('Hyprland'), 'Hyprland on Wayland');
	assert.equal(wayland(), 'Wayland');
	assert.equal(describeSession({ type: 'x11', desktop: 'gnome' }), 'X11');
	assert.equal(describeSession({ type: 'later' }), 'later');
	const span = { start_ms: 0, end_ms: 1, state: 'active' as const };
	const gnome = { type: 'wayland', desktop: 'gnome' };
	const timeline = [
		{ ...span, state: 'off' as const },
		{ ...span, account: 'alex', session: gnome },
		{ ...span, account: 'alex', state: 'locked' as const, session: gnome },
		{ ...span, account: 'sam', session: { type: 'x11' } },
		{ ...span, account: 'alex', session: { type: 'x11' } },
		// A report from before, or of a Mac.
		{ ...span, account: 'kim' }
	];
	assert.deepEqual(accountSessions({ timeline } as unknown as DailyReport), [
		{ account: 'alex', kinds: ['GNOME on Wayland', 'X11'] },
		{ account: 'sam', kinds: ['X11'] }
	]);
});

test('a program in the place of the desktop’s own is named', () => {
	const says = (component: string) =>
		describeBody(tamper({ signal: 'integrity_failure', component }))[0];
	const program = (how: string, what: string) => says(`screen sharing service (${how}): ${what}`);
	assert.match(
		program("not the system's", 'PipeWire'),
		/^Another program took the place of PipeWire on this computer, so what Faro sees/
	);
	assert.match(
		program('started with LD_PRELOAD', 'desktop portal'),
		/^Desktop portal was started with LD_PRELOAD, which can put other code into it/
	);
	assert.match(program('being debugged', 'GNOME Shell'), /could change GNOME Shell while it ran/);
	assert.match(
		program("won't say who provides it", 'D-Bus'),
		/^D-Bus was set on this computer not to say which programs/
	);
	assert.match(says("GNOME Shell extension (not Faro's copy)"), /changed copy of Faro's extension/);
	// Faro's own parts, and a component this page doesn't know.
	assert.equal(
		says('agent (being debugged)'),
		'A part of Faro was changed or damaged (agent (being debugged)).'
	);
	assert.match(says('screen sharing service (new)'), /A part of Faro was changed/);
});

test('a filter that went quiet is worded for the device', () => {
	const quiet: TamperSignal = { signal: 'filter_off', cause: 'unknown' };
	const says = (platform?: 'linux' | 'windows' | 'android' | 'ios') =>
		describeBody(tamper(quiet), LAPTOP, 0, platform)[0];
	assert.match(says('linux'), /and the computer doesn't say why\.$/);
	assert.match(says('windows'), /and the computer doesn't say why\.$/);
	assert.match(says('android'), /and the phone doesn't say why\.$/);
	assert.match(says('ios'), /and the iPhone doesn't say why\.$/);
	assert.match(says(), /and the device doesn't say why\.$/);
});
