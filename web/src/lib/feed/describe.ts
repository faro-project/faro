// Plain-language wording for feed items and decrypted bodies.
//
// The feed itself is metadata (kinds, urgency, times); the details are only
// known after decrypting. Wording aims at an honest conversation between a
// member and their allies (ARCHITECTURE.md §6), not at alarm.

import type {
	BlockedHost,
	DailyReport,
	DesktopSession,
	EventBody,
	EventKind,
	FilterOffCause,
	FeedEntry,
	Platform,
	Rating,
	Reason,
	ServerAlertKind,
	TamperSignal
} from '../types.ts';
import { date, dateTime, dayDiff, time } from '../format.ts';
import { describeBlockSetting, unblockTitle } from './block-settings.ts';
import { describeIosSetting, type Tense } from './ios-settings.ts';

export type Tone = 'urgent' | 'normal' | 'info' | 'good';

export const RATING_LABEL: Record<Rating, string> = {
	clean: 'Clean',
	low: 'Low',
	medium: 'Medium',
	high: 'High'
};

const EVENT_TITLE: Record<EventKind, string> = {
	capture: 'Screen checked',
	flag: 'Something was flagged',
	tamper: 'Possible tampering',
	settings_change: 'Faro settings changed',
	agent_restarted: 'Faro kept restarting',
	paused: 'Monitoring paused',
	resumed: 'Monitoring resumed',
	goodbye: 'Faro stopped on a computer',
	boot: 'Computer started',
	shutdown: 'Computer shut down'
};

function kv(detail: string | null): Record<string, string> {
	const out: Record<string, string> = {};
	for (const part of (detail ?? '').split(';')) {
		const i = part.indexOf('=');
		if (i > 0) out[part.slice(0, i)] = part.slice(i + 1);
		else if (part) out[part] = '';
	}
	return out;
}

function duration(ms: number): string {
	const m = Math.round(ms / 60000);
	if (m < 60) return `${m} minute${m === 1 ? '' : 's'}`;
	const h = Math.round(m / 60);
	if (h < 48) return `${h} hour${h === 1 ? '' : 's'}`;
	const d = Math.round(h / 24);
	return `${d} day${d === 1 ? '' : 's'}`;
}

const STATE_TEXT: Record<string, string> = {
	active: 'in use',
	idle: 'idle',
	locked: 'locked',
	paused: 'paused',
	sleeping: 'going to sleep',
	shutting_down: 'shutting down',
	unknown: 'unknown'
};

/** Who an id in an alert's detail is, if the page knows. */
export type NameOf = (userId: string) => string | undefined;

export interface Described {
	title: string;
	text?: string;
	tone: Tone;
}

/** A one-line description of a feed entry from its metadata alone. */
export function describeEntry(
	e: FeedEntry,
	nameOf: NameOf,
	device: string,
	platform?: Platform
): Described {
	const d = describeMeta(e, nameOf, device, platform);
	// "iPhone-X" keeps its small i.
	const title = /^i[A-Z]/.test(d.title)
		? d.title
		: d.title.charAt(0).toUpperCase() + d.title.slice(1);
	return { ...d, title };
}

function describeMeta(
	e: FeedEntry,
	nameOf: NameOf,
	device: string,
	platform: Platform | undefined
): Described {
	const tone: Tone = e.type !== 'report' && e.urgency === 'urgent' ? 'urgent' : 'normal';
	if (e.type === 'report') {
		return { title: 'Daily report', text: device, tone: 'info' };
	}
	if (e.type === 'event') {
		const title =
			platform === 'ios' && e.kind === 'goodbye'
				? 'Faro stopped on an iPhone'
				: (EVENT_TITLE[e.kind] ?? e.kind);
		return { title, text: device, tone };
	}
	return describeAlert(e, e.kind, e.detail, nameOf, device, tone, platform);
}

/** The first platform any of the maps knows for a device, in order of trust. */
export function platformOf(
	id: string | null,
	...maps: (Record<string, Platform> | undefined)[]
): Platform | undefined {
	if (!id) return undefined;
	for (const m of maps) if (m && Object.hasOwn(m, id)) return m[id];
	return undefined;
}

/**
 * Whether a decrypted body can only come from an iPhone. The instance can't
 * say what kind of device a feed entry is about (and an ally has no device
 * list), so the page learns it from what it has decrypted.
 */
export function isIosBody(b: EventBody): boolean {
	if (b.type === 'blocked_summary' || b.type === 'shield_summary') return true;
	if (b.type === 'tamper') {
		const s = b.signal;
		return (
			s.signal === 'screen_time_revoked' ||
			// Computers and Android turn their filters off too, with causes
			// of their own (docs/BLOCKING.md §10, §11).
			(s.signal === 'filter_off' && !NOT_IPHONE_CAUSES.has(s.cause)) ||
			s.signal === 'settings_cleared' ||
			s.signal === 'jailbreak_suspected'
		);
	}
	return false;
}

/** The `filter_off` causes an iPhone never sends. */
const NOT_IPHONE_CAUSES: ReadonlySet<string> = new Set([
	'dns_changed',
	'encrypted_dns',
	'resolver_down'
]);

function describeAlert(
	e: Extract<FeedEntry, { type: 'alert' }>,
	kind: ServerAlertKind,
	detail: string | null,
	nameOf: NameOf,
	device: string,
	tone: Tone,
	platform: Platform | undefined
): Described {
	const d = kv(detail);
	const who = (id: string | undefined) => (id ? nameOf(id) : undefined);
	const after = (prefix: string) =>
		detail?.startsWith(prefix) ? detail.slice(prefix.length) : undefined;
	switch (kind) {
		case 'missed_checkin':
			if ('back_online' in d) {
				return {
					title: `${device} is back online`,
					text: d.silent_ms ? `It was silent for ${duration(Number(d.silent_ms))}.` : undefined,
					tone: 'good'
				};
			}
			if (platform === 'ios') {
				// `since_ms` is when the silence began: the alert comes after the grace period.
				const since = Number(d.since_ms);
				const silent = since > 0 && e.ts_ms > since ? e.ts_ms - since : 0;
				return {
					title: silent
						? `${device} hasn't checked in for ${duration(silent)}`
						: `${device} hasn't checked in`,
					text: `Its last report said it was ${STATE_TEXT[d.last_state] ?? 'in an unknown state'}. The phone may be switched off or out of signal, or Faro may have been removed.`,
					tone
				};
			}
			return {
				title: `${device} stopped checking in`,
				text: `Its last report said it was ${STATE_TEXT[d.last_state] ?? 'in an unknown state'}. Faro may have been stopped, or the computer is offline.`,
				tone
			};
		case 'upload_stalled':
			if ('reports_lapsed' in d) {
				// It checks in but its daily report stopped arriving.
				return {
					title: `${device} isn't sending its reports`,
					text: 'It is online, but no daily report has arrived for more than a day. Something may be blocking Faro.',
					tone
				};
			}
			return {
				title: `${device} isn't sending what it records`,
				text: 'It is online but holding back events. Something may be blocking Faro.',
				tone
			};
		case 'alerts_coalesced':
			return {
				title: `${device} sent a flood of alerts`,
				text: d.folded
					? `${d.folded} more alerts were combined into this one. Faro limits how many alerts one computer can raise at once.`
					: 'Faro limits how many alerts one computer can raise at once.',
				tone
			};
		case 'storage_quota':
			return {
				title: `${device} is over its storage limit`,
				text: 'Faro has stopped storing new pictures and reports from it. Something may be sending far more than normal.',
				tone
			};
		case 'chain_gap':
			return {
				title: `Events from ${device} are missing`,
				text:
					detail === 'heartbeat_fork'
						? "Its history doesn't match what it sent before."
						: 'Some events never arrived, or were removed.',
				tone
			};
		case 'invalid_signature':
			return {
				title: `${device} sent something that didn't verify`,
				text:
					detail === 'bad_report_signature'
						? 'A daily report had an invalid signature.'
						: 'An event had an invalid signature.',
				tone
			};
		case 'clock_skew':
			return {
				title: `${device}'s clock is wrong`,
				text: 'Its time differs a lot from the server.',
				tone
			};
		case 'device_removed':
			return {
				title: `${device} was removed`,
				text:
					detail === 'removed_by_member'
						? 'The member removed it, so it no longer reports.'
						: 'It no longer reports.',
				tone
			};
		case 'ally_added': {
			const n = who(after('added:'));
			return { title: n ? `${n} became an ally` : 'A new ally was approved', tone: 'info' };
		}
		case 'ally_removed': {
			const left = after('left:');
			if (left) {
				const n = who(left);
				return { title: n ? `${n} stopped being an ally` : 'An ally left', tone: 'info' };
			}
			const rekeyed = after('rekeyed:');
			if (rekeyed) {
				const n = who(rekeyed);
				// The member replaced their own keys: one entry for all of
				// their allies, whose links ended together (PROTOCOL.md §4.3).
				if (rekeyed === e.member_id) {
					return {
						title: n ? `${n} replaced their keys` : 'The member replaced their keys',
						text: 'All of their allies stay off the ally list until the member compares the new safety code with each of them and approves them again. Their computers and phones were removed and have to be enrolled again.',
						tone: 'info'
					};
				}
				return {
					title: n ? `${n} replaced their keys` : 'An ally replaced their keys',
					text: 'They stay off the ally list until the member compares the new safety code with them and approves them again.',
					tone: 'info'
				};
			}
			const n = who(after('removed:'));
			return { title: n ? `${n} was removed as an ally` : 'An ally was removed', tone: 'info' };
		}
		case 'member_settings_changed': {
			const instance = after('instance_weakened:');
			if (instance) {
				const parts = instance
					.split(',')
					.map((w) =>
						w === 'liveness_grace_longer'
							? 'the missed check-in grace period is longer'
							: `${RETENTION_NAME[w] ?? w} are kept for less time`
					);
				return {
					title: 'An admin weakened monitoring for everyone',
					text: `An instance admin changed a setting for all members: ${parts.join('; ')}.`,
					tone: 'normal'
				};
			}
			const which = after('retention_shortened:');
			return {
				title: 'History is kept for less time',
				text: which
					? `The member shortened how long ${which
							.split(',')
							.map((w) => RETENTION_NAME[w] ?? w)
							.join(', ')} are kept.`
					: 'The member changed a setting.',
				tone: 'normal'
			};
		}
		case 'account_disabled':
			return {
				title: 'The account was disabled by an admin',
				text: "They can't sign in. Their computers keep reporting.",
				tone
			};
		case 'account_enabled':
			return { title: 'The account was re-enabled by an admin', tone: 'info' };
		case 'ally_disabled': {
			const n = who(after('ally:'));
			return {
				title: n
					? `${n}'s account was disabled by an admin`
					: "An ally's account was disabled by an admin",
				text: "That ally can't sign in to see alerts.",
				tone
			};
		}
		case 'ally_enabled': {
			const n = who(after('ally:'));
			return {
				title: n ? `${n}'s account was re-enabled` : "An ally's account was re-enabled",
				tone: 'info'
			};
		}
		// `requested_by=admin`: the instance administrator asked, not the
		// person; `cancelled_by=admin`: an admin cancelled.
		case 'account_deleted': {
			const when = Number(d.purge_after);
			return {
				title:
					d.requested_by === 'admin'
						? 'The account is being deleted by the instance administrator'
						: 'The account is being deleted',
				text: when
					? `Until ${date(when)} nothing changes, and the deletion can be cancelled. Then everything about the account is removed from this server.`
					: 'After 7 days everything about the account is removed from this server.',
				tone
			};
		}
		case 'ally_deleted': {
			const n = who(d.ally);
			const when = Number(d.purge_after);
			if (d.requested_by === 'admin') {
				return {
					title: n
						? `${n}'s account is being deleted by the instance administrator`
						: "An ally's account is being deleted by the instance administrator",
					text: when
						? `They stop being an ally on ${date(when)}, unless the deletion is cancelled.`
						: 'They stop being an ally after 7 days, unless the deletion is cancelled.',
					tone
				};
			}
			return {
				title: n ? `${n} is deleting their account` : 'An ally is deleting their account',
				text: when
					? `They stop being an ally on ${date(when)}, unless they cancel.`
					: 'They stop being an ally after 7 days, unless they cancel.',
				tone
			};
		}
		case 'account_deletion_cancelled': {
			const n = who(d.ally);
			const asked = Number(d.requested);
			if (d.requested_by === 'admin') {
				const by =
					d.cancelled_by === 'admin'
						? 'The instance administrator'
						: d.ally
							? (n ?? 'The ally')
							: 'The member';
				return {
					title: d.ally
						? `The deletion of ${n ? `${n}'s` : "an ally's"} account was cancelled`
						: 'The account deletion was cancelled',
					text: asked
						? `The instance administrator asked for it on ${date(asked)}. ${by} cancelled it. Nothing will be deleted.`
						: `${by} cancelled it. Nothing will be deleted.`,
					tone: 'info'
				};
			}
			return {
				title: d.ally
					? `${n ?? 'An ally'} cancelled deleting their account`
					: 'The account deletion was cancelled',
				text: asked
					? `The deletion was asked for on ${date(asked)}. Nothing will be deleted.`
					: undefined,
				tone: 'info'
			};
		}
	}
	return { title: kind, tone };
}

const RETENTION_NAME: Record<string, string> = {
	event_header_days: 'activity records',
	blob_days: 'reports and details',
	alert_days: 'alerts'
};

/** What the member does when Screen Recording is off for Faro. */
export const SCREEN_RECORDING_FIX =
	'To fix it, the member opens System Settings → Privacy & Security → Screen & System Audio Recording on that computer and turns on Faro Agent. If it is already on (after Faro was reinstalled, for example), they remove it with the − button and add it again.';

/**
 * What the member does when a Wayland desktop no longer shares its screen with
 * Faro: declined, stopped, or forgotten (docs/LINUX.md §6.5). The desktop asks,
 * and Faro has it ask again by itself.
 */
export const SCREEN_SHARE_FIX =
	'To fix it, the member answers yes when that computer asks whether to share the screen: they choose every screen and let the desktop remember it. Faro has it ask again after a while, and at the next login.';

/** The same for one monitor there: the dialog lets them be chosen one by one. */
export const ONE_MONITOR_FIX =
	'If that computer asks whether to share the screen, the member chooses every screen.';

/** What the member does when Faro's GNOME Shell extension was turned off. */
export const GNOME_EXTENSION_FIX =
	'To fix it, the member opens the Extensions app on that computer and turns on Faro.';

/** And when it can't run: nobody turned it off. */
export const GNOME_EXTENSION_UNAVAILABLE_FIX =
	'Updating Faro, or logging out and in on that computer, may bring it back.';

/** What helps when Faro's script in KDE keeps being stopped. */
export const KDE_SCRIPT_FIX =
	'Faro starts it again each time. If it stays off, logging out and in on that computer may bring it back.';

/** What the member does when a desktop file or a link of their own took KDE's permission from Faro. */
export const KDE_SCREENSHOT_FIX =
	'To fix it, the member deletes the desktop file for Faro in their own folder on that computer (usually in ~/.local/share/applications), or any link to Faro there, then logs out and in. If there is neither, a file or folder there may be too large for Faro to look through. Until then Faro asks to share the screen instead.';

/** What the member does about a Linux desktop Faro can't see. */
const UNSUPPORTED_DESKTOP_FIX =
	'To fix it, the member logs in to a desktop that Faro can see: GNOME, KDE, or any session on X11.';

/** The same where Faro can see that desktop, on other computers. */
const DESKTOP_WITHOUT_SHARING_FIX =
	"Faro can usually see this desktop. On that computer the desktop's screen sharing isn't installed or was switched off.";

/** Linux: accessibility is off, so no browser's address is read. The agent
 * switches it on when it starts, and browsers look at it when they start. */
export const ACCESSIBILITY_FIX =
	'Faro turns accessibility on when it starts: log out and in again, and then start the browser again.';

/** Linux: a browser that gives no address, or was started too early. */
export const BROWSER_FIX =
	"Quitting the browser and starting it again can help. Some browsers can't be read at all.";

/** What the member can do about `s`, for the signals that have such a thing. */
function fixFor(s: TamperSignal, platform?: Platform): string | undefined {
	if (platform === 'linux') {
		if (s.signal === 'permission_revoked' && s.permission === 'accessibility')
			return ACCESSIBILITY_FIX;
		if (s.signal === 'browser_without_extension') return BROWSER_FIX;
	}
	switch (s.signal) {
		case 'permission_revoked':
			if (s.permission === 'screen_recording') return SCREEN_RECORDING_FIX;
			if (s.permission === 'screen_cast') return SCREEN_SHARE_FIX;
			if (s.permission === 'gnome_shell_extension') return GNOME_EXTENSION_FIX;
			if (s.permission === 'gnome_shell_extension_unavailable')
				return GNOME_EXTENSION_UNAVAILABLE_FIX;
			if (s.permission === 'kwin_script') return KDE_SCRIPT_FIX;
			if (s.permission === 'kwin_screenshot') return KDE_SCREENSHOT_FIX;
			return undefined;
		case 'wayland_token_lost':
			return SCREEN_SHARE_FIX;
		case 'capture_failing':
			return s.one_display && platform === 'linux' ? ONE_MONITOR_FIX : undefined;
		case 'unsupported_desktop':
			return s.desktop === 'gnome' || s.desktop === 'kde'
				? DESKTOP_WITHOUT_SHARING_FIX
				: UNSUPPORTED_DESKTOP_FIX;
	}
	return undefined;
}

/** A Linux desktop's name for people; undefined when the computer has none. */
function desktopName(desktop: string | undefined): string | undefined {
	if (desktop === 'gnome') return 'GNOME';
	if (desktop === 'kde') return 'KDE';
	return desktop && desktop !== 'unknown' ? desktop : undefined;
}

/**
 * The kind of a Linux desktop session: "GNOME on Wayland", "X11"
 * (docs/LINUX.md §8.4). On X11 the desktop makes no difference to what Faro
 * sees.
 */
export function describeSession(s: DesktopSession): string {
	if (s.type === 'x11') return 'X11';
	if (s.type !== 'wayland') return s.type;
	const desktop = desktopName(s.desktop);
	return desktop ? `${desktop} on Wayland` : 'Wayland';
}

/** The accounts of a report's timeline and the kinds of session each was in. */
export function accountSessions(r: DailyReport): { account: string; kinds: string[] }[] {
	const out = new Map<string, Set<string>>();
	for (const t of r.timeline) {
		if (!t.account || !t.session) continue;
		const kinds = out.get(t.account) ?? new Set();
		out.set(t.account, kinds.add(describeSession(t.session)));
	}
	return [...out].map(([account, kinds]) => ({ account, kinds: [...kinds] }));
}

/** Why an app might hide a window, so allies can judge a hidden-window alert. */
export const HIDDEN_WINDOW_CONTEXT =
	'Screenshots and screen recordings show whatever is behind such a window. Some apps do this on purpose, such as password managers, video players with copy protection and screen-sharing tools, but any app can, so it is also a way to get around Faro. The member was told on the computer too.';

/** On KDE it takes no app: the window menu and a window rule do it (docs/LINUX.md §8.1). */
export const HIDDEN_WINDOW_CONTEXT_KDE =
	"KDE lets anyone at the computer hide a window from screenshots and screen recordings, from the window's own menu. They then show whatever is behind it. Some people do this for private things such as a password manager, but it is also a way to get around Faro.";

function screenRecordingOff(s: TamperSignal): boolean {
	return s.signal === 'permission_revoked' && s.permission === 'screen_recording';
}

/**
 * A title for a decrypted event that says more than its kind's, or
 * `undefined` to keep the kind's ("Possible tampering").
 */
export function bodyTitle(b: EventBody, device: string, platform?: Platform): string | undefined {
	if (b.type === 'goodbye' && b.reason === 'uninstalled' && platform === 'ios')
		return `Faro was removed from ${device}`;
	if (b.type === 'tamper') {
		const s = b.signal;
		if (s.signal === 'screen_time_revoked') return `Screen Time protection is off on ${device}`;
		if (s.signal === 'filter_off') return `Faro's web filter is off on ${device}`;
		if (s.signal === 'settings_cleared')
			return `Faro's Screen Time settings were changed on ${device}`;
		if (s.signal === 'filter_bypassed')
			return `A blocked site was opened on ${device} without going through Faro's web filter`;
		if (s.signal === 'wayland_token_lost') return `Faro lost its access to the screen on ${device}`;
		if (s.signal === 'unsupported_desktop')
			return `Faro can't see the screen in this kind of desktop session on ${device}`;
		if (s.signal === 'capture_failing' && s.one_display)
			return `Faro can't see one of the monitors on ${device}`;
	}
	if (b.type === 'restored') return restoredTitle(b, device, platform);
	if (b.type === 'blocked_summary') return `Websites were blocked on ${device}`;
	if (b.type === 'shield_summary') return `Blocked apps were opened on ${device}`;
	if (b.type === 'block_screen_summary') return `Blocked sites were opened on ${device}`;
	const unblock = unblockTitle(b, device);
	if (unblock) return unblock;
	if (b.type === 'settings_change' && b.requested_at !== undefined)
		return b.cancelled_at !== undefined
			? `A change to ${device} was cancelled`
			: `Protection on ${device} is being loosened`;
	if (b.type === 'tamper' && screenRecordingOff(b.signal))
		return `Screen Recording is off on ${device}`;
	if (b.type === 'tamper' && b.signal.signal === 'window_hidden_from_capture')
		return `A window was hidden from Faro on ${device}`;
	if (b.type === 'tamper' && b.signal.signal === 'permission_revoked') {
		if (b.signal.permission === 'accessibility_service') return `Accessibility is off on ${device}`;
		// Linux on Wayland (docs/LINUX.md §8.1).
		if (b.signal.permission === 'screen_cast') return `Screen sharing is off on ${device}`;
		if (b.signal.permission === 'gnome_shell_extension')
			return `Faro's GNOME Shell extension is off on ${device}`;
		if (b.signal.permission === 'gnome_shell_extension_unavailable')
			return `Faro's GNOME Shell extension can't run on ${device}`;
		if (b.signal.permission === 'kwin_script') return `Faro's script in KDE is off on ${device}`;
		if (b.signal.permission === 'kwin_screenshot')
			return `KDE's permission for Faro to see the screen is off on ${device}`;
		// What reads the browser's address there (docs/LINUX.md §8.2).
		if (b.signal.permission === 'accessibility' && platform === 'linux')
			return `Faro can't read the browser's address on ${device}`;
		if (b.signal.permission === 'device_admin')
			return `Faro's uninstall protection is being turned off on ${device}`;
	}
	return undefined;
}

/** What a `restored` body says is back, as a title. */
function restoredTitle(
	b: Extract<EventBody, { type: 'restored' }>,
	device: string,
	platform?: Platform
): string {
	if (b.signal === 'filter_off') return `${device}: Faro's web filter is back on`;
	if (b.signal === 'capture_failing')
		return b.one_display
			? `${device}: Faro can see every monitor again`
			: `${device}: Faro can see the screen again`;
	if (b.signal === 'wayland_token_lost' || b.signal === 'unsupported_desktop')
		return `${device}: Faro can see the screen again`;
	if (b.signal === 'screen_time_revoked') return `${device}: Screen Time protection is back on`;
	if (b.signal === 'permission_revoked') {
		if (b.permission === 'screen_recording') return `${device}: Screen Recording is back on`;
		if (b.permission === 'accessibility_service') return `${device}: Accessibility is back on`;
		if (b.permission === 'screen_cast') return `${device}: screen sharing is back on`;
		if (b.permission === 'gnome_shell_extension')
			return `${device}: Faro's GNOME Shell extension is back on`;
		if (b.permission === 'gnome_shell_extension_unavailable')
			return `${device}: Faro's GNOME Shell extension is running again`;
		if (b.permission === 'kwin_script') return `${device}: Faro's script in KDE is back on`;
		if (b.permission === 'kwin_screenshot') return `${device}: KDE lets Faro see the screen again`;
		if (b.permission === 'accessibility' && platform === 'linux')
			return `${device}: Faro can read the browser's address again`;
		if (b.permission === 'accessibility') return `${device}: Accessibility is back on`;
		if (b.permission === 'device_admin') return `${device}: Faro's uninstall protection is back on`;
	}
	return `${device}: monitoring resumed`;
}

/** A tamper or context signal in a sentence. `platform` is the device's. */
export function describeTamper(s: TamperSignal, platform?: Platform): string {
	switch (s.signal) {
		case 'permission_revoked':
			if (screenRecordingOff(s))
				return s.never_granted
					? "Faro doesn't have Screen Recording permission on this computer, so it can't see the screen."
					: "Screen Recording was turned off for Faro, so it can't see the screen.";
			// Android (docs/ANDROID.md §8).
			if (s.permission === 'accessibility_service')
				return s.never_granted
					? "Faro's accessibility service isn't on on this phone, so it can't see the screen."
					: "Faro's accessibility service was turned off, so it can't see the screen.";
			// Linux on Wayland, where the desktop asks whether Faro may be
			// shown the screen (docs/LINUX.md §8.1).
			if (s.permission === 'screen_cast')
				return s.never_granted
					? "Sharing the screen with Faro hasn't been allowed on this computer, so it can't see the screen."
					: "Sharing the screen with Faro was declined or stopped, so it can't see the screen.";
			// Linux on GNOME's Wayland session (docs/LINUX.md §7.1, §8.2).
			if (s.permission === 'gnome_shell_extension')
				return "Faro's GNOME Shell extension was turned off, so Faro can't see which app is in front there.";
			// Nobody turned it off: it is out of date for the computer's GNOME,
			// failed, or can't tell that it is Faro asking.
			if (s.permission === 'gnome_shell_extension_unavailable')
				return "Faro's GNOME Shell extension can't run on this computer, so Faro can't see which app is in front.";
			// Linux on KDE's Wayland session (docs/LINUX.md §6.3, §7.1).
			if (s.permission === 'kwin_script')
				return "Faro's script in KDE keeps being stopped or doesn't run, so Faro can't always see which app is in front there.";
			if (s.permission === 'kwin_screenshot')
				return "KDE's permission for Faro to see the screen was taken away in this account, so Faro has to ask to share the screen.";
			// Linux: what a browser says of its own window (docs/LINUX.md §7.2).
			if (s.permission === 'accessibility' && platform === 'linux')
				return "Accessibility is off on this computer, so Faro can't read the browser's address.";
			if (s.permission === 'device_admin')
				return "Someone asked to turn off Faro's uninstall protection, so the app can now be removed from the phone.";
			return `A permission Faro needs was turned off (${s.permission.replaceAll('_', ' ')}).`;
		case 'agent_killed_repeatedly':
			return `Faro was stopped ${s.count} times in ${duration(s.window_secs * 1000)}.`;
		case 'integrity_failure':
			// Linux: the programs a session is seen through (docs/LINUX.md §5.4).
			{
				const [, how, what] = /^screen sharing service \((.+?)\): (.+)$/.exec(s.component) ?? [];
				const so = 'so what Faro sees of the screen may not be what is on it';
				if (how === "not the system's")
					return `Another program took the place of ${what} on this computer, ${so}.`;
				if (how === 'being debugged')
					return `Another program could change ${what} while it ran on this computer, ${so}.`;
				if (how === "won't say who provides it")
					return `${what} was set on this computer not to say which programs Faro sees the screen through, ${so}.`;
				if (how?.startsWith('started with '))
					return `${what[0].toUpperCase()}${what.slice(1)} was ${how}, which can put other code into it, ${so}.`;
			}
			if (s.component === "GNOME Shell extension (not Faro's copy)")
				return "GNOME runs a changed copy of Faro's extension, so the app in front may not be the one Faro is told.";
			return `A part of Faro was changed or damaged (${s.component}).`;
		case 'clock_manipulation':
			return "The computer's clock was changed.";
		case 'wayland_token_lost':
			return 'Screen access was lost and needs approving again.';
		case 'capture_failing':
			if (s.one_display)
				return `Faro couldn't see one of the monitors ${s.consecutive_failures} times in a row. It saw the others.`;
			return `Faro couldn't see the screen ${s.consecutive_failures} times in a row.`;
		case 'unsupported_desktop': {
			const desktop = desktopName(s.desktop);
			return `This kind of desktop session${desktop ? ` (${desktop})` : ''} gives Faro no way to see the screen, so nothing shown there is checked.`;
		}
		case 'unmonitored_user_session':
			return `Someone used the account “${s.user}” while Faro wasn't running in it.`;
		case 'window_hidden_from_capture':
			return platform === 'linux'
				? `A window of “${s.app}” was hidden from Faro's screen captures, so Faro couldn't see what it showed.`
				: `“${s.app}” kept a window out of Faro's screen captures, so Faro couldn't see what it showed.`;
		case 'browser_without_extension':
			// Linux has no extension: the address comes from accessibility there.
			return platform === 'linux'
				? `Faro can't read the address in ${s.browser} on this computer, so it doesn't know which websites were open there.`
				: `${s.browser} was used without the Faro extension.`;
		case 'vpn_active':
			return 'A VPN was on.';
		case 'virtual_machine':
			return 'A virtual machine was running.';
		case 'remote_desktop':
			return 'The computer was used over remote desktop.';
		case 'screen_time_revoked':
			return 'Screen Time access was turned off for Faro. The app blocks and shields are gone, and Faro can now be deleted from the iPhone.';
		case 'filter_off':
			// The device's own kind, where the page knows it.
			if (s.cause === 'unknown' && platform)
				return `Faro's web filter is off. The filter stopped reporting, and the ${DEVICE_WORD[platform]} doesn't say why.`;
			return `Faro's web filter is off. ${FILTER_OFF_CAUSE[s.cause] ?? "The device doesn't say why."}`;
		case 'settings_cleared':
			return "Faro's Screen Time settings were cleared or changed, though Screen Time access is still on.";
		case 'doh_dropped':
			return 'Faro dropped connections to private DNS services that could get around the web filter.';
		case 'other_vpn':
			return 'Another VPN was connected.';
		case 'jailbreak_suspected':
			return 'The iPhone looks jailbroken, so Faro may not be able to protect it.';
		case 'battery_optimization_on':
			return 'Battery optimisation was on for Faro, so the phone could stop it in the background.';
		case 'usb_debugging_on':
			return 'USB debugging was on.';
		case 'filter_bypassed':
			return "A blocked site was opened without going through Faro's web filter. Something got around it, such as a browser's own secure DNS, an address the computer remembered or a proxy.";
		case 'hosts_override':
			return "The computer's hosts file had an entry for a blocked site, which can take it around Faro's web filter.";
		default:
			// A device can be newer than this page. Say so, rather than nothing.
			return `Faro reported something this page doesn't know yet (${unknownName(s)}). Reloading the page or updating the app may explain it.`;
	}
}

/** The name of a signal the page has no words for. */
function unknownName(s: never): string {
	const name = (s as { signal?: unknown }).signal;
	return typeof name === 'string' ? name.replaceAll('_', ' ') : 'no name';
}

/** A device in the middle of a sentence. */
const DEVICE_WORD: Record<Platform, string> = {
	macos: 'computer',
	windows: 'computer',
	linux: 'computer',
	ios: 'iPhone',
	android: 'phone'
};

const FILTER_OFF_CAUSE: Record<FilterOffCause, string> = {
	vpn_disconnected: 'The VPN was switched off.',
	on_demand_off: 'Connect On Demand was turned off.',
	other_vpn: 'Another VPN took over.',
	profile_removed: 'The Faro VPN profile was deleted.',
	unknown: "The filter stopped reporting, and the device doesn't say why.",
	dns_changed: "The computer's DNS settings no longer point at Faro.",
	encrypted_dns:
		'Encrypted DNS was turned on for the whole device, so lookups go around the filter.',
	resolver_down: 'Another program took the network port the filter needs.'
};

/** Said in every iPhone report (docs/IOS.md §11). */
export const IOS_LIMITS_NOTICE =
	"Faro on iPhone blocks; it doesn't see the screen. It can't block sites reached through some private DNS services or apps.";

const CATEGORY_NAME: Record<string, string> = { adult: 'Adult', gambling: 'Gambling' };

export function categoryName(c: string): string {
	return CATEGORY_NAME[c] ?? c.replaceAll('_', ' ').replace(/^./, (m) => m.toUpperCase());
}

/** "adult 10, gambling 2", largest first. */
export function categoryCounts(by: Record<string, number>): string {
	return Object.entries(by)
		.sort((a, b) => b[1] - a[1])
		.map(([c, n]) => `${categoryName(c).toLowerCase()} ${n}`)
		.join(', ');
}

/** Hosts grouped by category, for a list: the host and how often it was blocked. */
export function hostsByCategory(
	hosts: BlockedHost[]
): { category: string; hosts: BlockedHost[] }[] {
	const out = new Map<string, BlockedHost[]>();
	for (const h of hosts) out.set(h.category, [...(out.get(h.category) ?? []), h]);
	return [...out].map(([category, hs]) => ({
		category,
		hosts: hs.sort((a, b) => b.count - a.count)
	}));
}

/** "today at 21:04", "tomorrow at 21:04", or a date and time. */
export function whenText(ms: number, now: number): string {
	const t = time(ms);
	const dayShift = dayDiff(ms, now);
	if (dayShift === 0) return `today at ${t}`;
	if (dayShift === 1) return `tomorrow at ${t}`;
	if (dayShift === -1) return `yesterday at ${t}`;
	return `${date(ms)} at ${t}`;
}

/** An iPhone's or a computer's setting change in words, if the key is one of theirs. */
function wordsFor(
	c: { key: string; old?: string; new?: string },
	device: string,
	t: Tense = { when: 'done' }
): string | undefined {
	return describeIosSetting(c, device, t) ?? describeBlockSetting(c, device, t);
}

function settingChange(c: { key: string; old?: string; new?: string }): string {
	return `${c.key.replaceAll('_', ' ')}: ${c.old ?? 'unset'} → ${c.new ?? 'unset'}`;
}

export function describeReason(r: Reason): string {
	const label = r.label.replaceAll('_', ' ');
	const src: Record<Reason['source'], string> = {
		image: 'what was on screen',
		domain: 'the website',
		title: 'the window title',
		app: 'the app',
		ocr: 'text on screen',
		context: 'context',
		dns: 'blocked lookups'
	};
	return `${label} (from ${src[r.source] ?? r.source})`;
}

/** Sentences for a decrypted event body. */
export function describeBody(
	b: EventBody,
	device = 'this device',
	now = Date.now(),
	platform?: Platform
): string[] {
	switch (b.type) {
		case 'flag': {
			const out = [
				`Rated ${RATING_LABEL[b.rating].toLowerCase()}: ${b.reasons.map(describeReason).join('; ') || 'no reason given'}.`
			];
			const where = b.app?.name ?? b.app?.id;
			if (where) out.push(`In ${where}${b.window_title ? `, “${b.window_title}”` : ''}.`);
			if (b.browser?.url)
				out.push(`Address: ${b.browser.url}${b.browser.incognito ? ' (private window)' : ''}`);
			if (b.burst) out.push('Part of a burst of similar moments.');
			if (b.account) out.push(`In the account “${b.account}”.`);
			return out;
		}
		case 'tamper': {
			const fix = fixFor(b.signal, platform);
			return [
				describeTamper(b.signal, platform),
				...(b.account ? [`In the account “${b.account}”.`] : []),
				...(fix ? [fix] : []),
				...(b.signal.signal === 'window_hidden_from_capture'
					? [platform === 'linux' ? HIDDEN_WINDOW_CONTEXT_KDE : HIDDEN_WINDOW_CONTEXT]
					: [])
			];
		}
		case 'settings_change': {
			const words = (tense: Tense) =>
				b.changes.map((c) => wordsFor(c, device, tense) ?? settingChange(c));
			if (b.requested_at === undefined && b.takes_effect_at === undefined)
				return words({ when: 'done' });
			const asked =
				b.requested_at !== undefined ? ` (asked for ${whenText(b.requested_at, now)})` : '';
			// iPhone settings read as sentences with the time in them; the
			// plain "key: old → new" lines still need a sentence to say when.
			const allWords = b.changes.every((c) => wordsFor(c, device) !== undefined);
			if (b.cancelled_at !== undefined) {
				const lead = `The member cancelled this before it took effect, on ${whenText(b.cancelled_at, now)}. Nothing changed on ${device}.${asked}`;
				return [lead, ...words({ when: 'cancelled' })];
			}
			if (b.takes_effect_at === undefined) return words({ when: 'done' });
			const delay = b.delay_secs
				? ` after the member's ${duration(b.delay_secs * 1000)} delay`
				: '';
			const future = b.takes_effect_at > now;
			const at = whenText(b.takes_effect_at, now);
			if (allWords)
				return [
					...words({ when: future ? 'future' : 'past', at }),
					future
						? `${delay ? `That is${delay}. ` : ''}The member can still cancel it.${asked}`
						: `${delay ? `That was${delay}.` : ''}${asked}`.trim()
				].filter(Boolean);
			return [
				future
					? `This will take effect on ${device} ${at}${delay}. The member can still cancel it.${asked}`
					: `This took effect on ${device} ${at}${delay}.${asked}`,
				...words({ when: 'done' })
			];
		}
		case 'blocked_summary': {
			const total = Object.values(b.by_category).reduce((a, n) => a + n, 0);
			const lines = [
				`${total} blocked lookup${total === 1 ? '' : 's'} in ${duration(b.bucket_secs * 1000)}${total ? `: ${categoryCounts(b.by_category)}` : ''}.`
			];
			for (const g of hostsByCategory(b.hosts))
				lines.push(
					`${categoryName(g.category)}: ${g.hosts.map((h) => `${h.host} (${h.count})`).join(', ')}.`
				);
			if (b.other_hosts) lines.push(`${b.other_hosts} more lookups of other sites, not listed.`);
			return lines;
		}
		case 'shield_summary':
			return [
				`A blocked app was opened ${b.shown} time${b.shown === 1 ? '' : 's'} and the block screen was closed ${b.closed} time${b.closed === 1 ? '' : 's'}. Which apps is never recorded.`
			];
		case 'block_screen_summary':
			return [
				`Faro's block screen was shown ${b.shown} time${b.shown === 1 ? '' : 's'}, and Go back was used ${b.went_back} time${b.went_back === 1 ? '' : 's'}. Which sites is never recorded.`
			];
		case 'agent_restarted':
			return [`Faro restarted ${b.count_last_hour} times in the last hour.`];
		case 'paused':
			return [
				b.reason ? `Reason given: ${b.reason}` : 'No reason given.',
				...(b.until_ms ? [`Until ${dateTime(b.until_ms)}.`] : [])
			];
		case 'resumed':
			return ['Monitoring is running again.'];
		case 'restored':
			return [
				`${device === 'this device' ? 'The device' : device} reported this back to normal. It ends an earlier alert, which now says so too.`,
				...(b.account ? [`In the account “${b.account}”.`] : [])
			];
		case 'goodbye':
			if (b.reason === 'uninstalled')
				return [
					platform === 'ios'
						? `Faro was removed from ${device}.`
						: 'Faro was uninstalled from this computer.'
				];
			if (b.reason === 'account_deleted') return ['The member deleted their account.'];
			return [`Faro moved to another instance (${b.reason.moved_instance.new_instance_host}).`];
		case 'boot':
			return [`${b.os}, Faro ${b.client_version}.`];
		case 'capture':
			return [`${b.count} screen check${b.count === 1 ? '' : 's'}, rated ${b.rating}.`];
		case 'shutdown':
			return ['The computer shut down normally.'];
	}
}

/** Highlights of a daily report for its summary line. */
export function reportSummary(r: DailyReport): string {
	const parts: string[] = [];
	if (r.ios) {
		// An iPhone blocks; it has no screen checks to count.
		const blocked = r.ios.blocked.reduce(
			(n, d) => n + Object.values(d.by_category).reduce((a, b) => a + b, 0),
			0
		);
		const opened = r.ios.shields.reduce((n, d) => n + d.shown, 0);
		parts.push(`${blocked} blocked lookup${blocked === 1 ? '' : 's'}`);
		parts.push(`${opened} blocked app${opened === 1 ? '' : 's'} opened`);
		const bursts = r.flagged.length;
		parts.push(bursts ? `${bursts} burst${bursts === 1 ? '' : 's'} flagged` : 'nothing flagged');
	} else {
		const total = r.counts.clean + r.counts.low + r.counts.medium + r.counts.high;
		parts.push(`${total} screen check${total === 1 ? '' : 's'}`);
		const flagged = r.counts.medium + r.counts.high;
		parts.push(flagged ? `${flagged} flagged` : 'nothing flagged');
		const opened = (r.block_screens ?? []).reduce((n, d) => n + d.shown, 0);
		if (opened) parts.push(`${opened} blocked site${opened === 1 ? '' : 's'} opened`);
	}
	if (r.health.tamper.length)
		parts.push(`${r.health.tamper.length} tamper signal${r.health.tamper.length === 1 ? '' : 's'}`);
	return parts.join(' · ');
}
