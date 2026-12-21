// The Notifications page (/notifications): how a person hears about the
// people they hear about (ARCHITECTURE.md §5.4). One default, for each
// urgency an email mode and a push switch; one set of quiet hours; and an
// exception for any one person, themself included.
//
// What the page edits is a draft; saving sends only what changed
// (`settingsPatch`), patch-style, to `PUT /v1/me/notification-settings`.
//
// No SvelteKit imports, so plain-Node tests can load it.

import type {
	DeliveryMode,
	NotificationChoices,
	NotificationSettings,
	NotificationSettingsPatch,
	NotificationUrgency,
	PushPhone,
	QuietHours
} from './types.ts';

/** The three rows, in order, with the hints the earlier form had. */
/** `spoken` names the row in a screen reader's label for its controls. */
export const URGENCY_ROWS: {
	id: NotificationUrgency;
	label: string;
	hint: string;
	spoken: string;
}[] = [
	{
		id: 'urgent',
		label: 'Urgent',
		hint: 'Tamper, missed check-ins, high flags, medium flags by default',
		spoken: 'urgent alerts'
	},
	{
		id: 'normal',
		label: 'Normal',
		hint: 'Settings and ally changes, medium flags if the member chose normal',
		spoken: 'normal alerts'
	},
	{ id: 'none', label: 'Everything else', hint: 'Low-rated items', spoken: 'everything else' }
];

export const EMAIL_MODES: { v: DeliveryMode; label: string }[] = [
	{ v: 'immediate', label: 'Email right away' },
	{ v: 'digest', label: 'Hourly digest' },
	{ v: 'off', label: 'No email' }
];

/** What can't be switched off, said where an email is set to off. */
export const TAMPER_NOTE =
	"Some alerts can't be switched off: Faro being stopped, removed or interfered with, a computer that stops checking in or isn't sending what it records, missing or unverified records, a computer being removed, an ally being removed or leaving, an account being disabled by an admin, and an account being deleted or its deletion cancelled. With No email, they still arrive in the hourly digest, whether push is on or off.";

/** Whether `TAMPER_NOTE` applies: an urgent or normal email is off. */
export function showsTamperNote(c: NotificationChoices): boolean {
	return c.urgent.email === 'off' || c.normal.email === 'off';
}

const URGENCIES: NotificationUrgency[] = ['urgent', 'normal', 'none'];

export function sameChoices(a: NotificationChoices, b: NotificationChoices): boolean {
	return URGENCIES.every((u) => a[u].email === b[u].email && a[u].push === b[u].push);
}

/** A copy that edits nothing it was made from. */
export function copyChoices(c: NotificationChoices): NotificationChoices {
	return { urgent: { ...c.urgent }, normal: { ...c.normal }, none: { ...c.none } };
}

/**
 * The id of a person's block on the page, for `/notifications#…` links.
 * Account ids are `usr_` and letters and digits; anything else is dropped.
 */
export function personAnchor(id: string): string {
	return `person-${id.replace(/[^A-Za-z0-9_-]/g, '')}`;
}

/** The section about phones, for the link from Faro Ally's accounts page. */
export const PUSH_ANCHOR = 'push';

/** The exception for `personId`, if there is one. */
export function exceptionFor(
	s: NotificationSettings,
	personId: string
): NotificationChoices | null {
	const e = s.exceptions.find((x) => x.member_id === personId);
	return e ? { urgent: e.urgent, normal: e.normal, none: e.none } : null;
}

/** The one line a member's page shows about how the viewer hears about them. */
export function exceptionLine(s: NotificationSettings, personId: string, name: string): string {
	return exceptionFor(s, personId)
		? `You have an exception for ${name}: alerts about them don't follow your default.`
		: `Alerts about ${name} follow your default.`;
}

/** What the page edits. Quiet hours are wall-clock times as shown (`HH:MM`). */
export interface Draft {
	default: NotificationChoices;
	quiet: { on: boolean; start: string; end: string };
	/** By person id; a person who follows the default has none. */
	exceptions: Record<string, NotificationChoices>;
}

export const toTime = (min: number) =>
	`${String(Math.floor(min / 60)).padStart(2, '0')}:${String(min % 60).padStart(2, '0')}`;

export const toMin = (t: string) => {
	const [h, m] = t.split(':').map(Number);
	return (h || 0) * 60 + (m || 0);
};

/**
 * The draft for what is stored. `shown` is the stored quiet hours as
 * minutes in the person's own time zone (`quiet-hours.ts`), or null.
 */
export function draftFrom(
	s: NotificationSettings,
	shown: { start_min: number; end_min: number } | null
): Draft {
	const exceptions: Record<string, NotificationChoices> = {};
	for (const p of s.people) {
		const e = exceptionFor(s, p.id);
		if (e) exceptions[p.id] = copyChoices(e);
	}
	return {
		default: copyChoices(s.default),
		quiet: shown
			? { on: true, start: toTime(shown.start_min), end: toTime(shown.end_min) }
			: { on: false, start: '22:00', end: '07:00' },
		exceptions
	};
}

/**
 * The request that stores `draft` over `saved`: each urgency of the default
 * that changed, the quiet hours (always, so saving keeps them in this
 * zone, as the earlier form did), and each exception made, changed or
 * removed. `zone` is where the times are meant.
 */
export function settingsPatch(
	saved: NotificationSettings,
	draft: Draft,
	zone: { tz_offset_min: number; time_zone?: string }
): NotificationSettingsPatch {
	const patch: NotificationSettingsPatch = {};
	const changed = URGENCIES.filter(
		(u) =>
			draft.default[u].email !== saved.default[u].email ||
			draft.default[u].push !== saved.default[u].push
	);
	if (changed.length) {
		patch.default = Object.fromEntries(changed.map((u) => [u, { ...draft.default[u] }]));
	}
	const quiet: QuietHours | null = draft.quiet.on
		? {
				start_min: toMin(draft.quiet.start),
				end_min: toMin(draft.quiet.end),
				tz_offset_min: zone.tz_offset_min,
				...(zone.time_zone ? { time_zone: zone.time_zone } : {})
			}
		: null;
	patch.quiet_hours = quiet;
	const exceptions: NonNullable<NotificationSettingsPatch['exceptions']> = {};
	for (const p of saved.people) {
		const was = exceptionFor(saved, p.id);
		const now = draft.exceptions[p.id];
		if (now && !(was && sameChoices(was, now))) {
			exceptions[p.id] = {
				urgent: { ...now.urgent },
				normal: { ...now.normal },
				none: { ...now.none }
			};
		} else if (!now && was) {
			exceptions[p.id] = null;
		}
	}
	if (Object.keys(exceptions).length) patch.exceptions = exceptions;
	return patch;
}

/**
 * Where push stands: the instance has no relay, it has one but none of the
 * person's phones has push on, or some do.
 */
export function pushSituation(s: NotificationSettings): 'no_relay' | 'no_phones' | 'phones' {
	if (!s.push.available) return 'no_relay';
	return s.push.phones.length ? 'phones' : 'no_phones';
}

/** A phone as its owner would recognise it: the app's own name for itself. */
export function phoneName(p: PushPhone): string {
	if (p.label) return p.label;
	return p.platform === 'apns' ? 'Faro Ally on an iPhone or iPad' : 'Faro Ally on an Android phone';
}
