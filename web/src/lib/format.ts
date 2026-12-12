// Display formatting shared by the pages.

const nf = new Intl.NumberFormat();

export function count(n: number): string {
	return nf.format(n);
}

/** `plural(1, 'member')` → "1 member", `plural(3, 'ally', 'allies')` → "3 allies". */
export function plural(n: number, one: string, many = `${one}s`): string {
	return `${nf.format(n)} ${n === 1 ? one : many}`;
}

/** 1536 → "1.5 KB" (decimal units, as disks and hosts report them). */
export function bytes(n: number): string {
	if (n < 1000) return `${nf.format(n)} B`;
	const units = ['KB', 'MB', 'GB', 'TB'];
	let v = n;
	let u = -1;
	do {
		v /= 1000;
		u++;
	} while (v >= 1000 && u < units.length - 1);
	return `${v >= 100 ? Math.round(v) : v.toFixed(1)} ${units[u]}`;
}

// ---- Dates and times, in the person's time zone ----------------------------
//
// Shown in the zone `/v1/me` names (the person's own, else the instance's),
// not the browser's: a browser that hides its zone (LibreWolf says UTC)
// would otherwise show every time hours off, and days split at the wrong
// midnight. Until it is known (signed out), the browser's.

let zone: string | undefined;

function knownZone(name: string): boolean {
	try {
		new Intl.DateTimeFormat('en-US', { timeZone: name });
		return true;
	} catch {
		return false;
	}
}

/** Show times in `name` (an IANA zone); undefined or unknown: the browser's. */
export function setTimeZone(name: string | undefined) {
	zone = name && knownZone(name) ? name : undefined;
}

/** The zone times are shown in, if not the browser's. */
export function timeZone(): string | undefined {
	return zone;
}

/** A calendar date in the reader's locale, e.g. "24 Nov 2026". */
export function date(ms: number): string {
	return new Date(ms).toLocaleDateString(undefined, {
		day: 'numeric',
		month: 'short',
		year: 'numeric',
		timeZone: zone
	});
}

/** Date and time, for tooltips. */
export function dateTime(ms: number): string {
	return new Date(ms).toLocaleString(undefined, {
		dateStyle: 'medium',
		timeStyle: 'short',
		timeZone: zone
	});
}

/** The time of day, e.g. "9:04 PM" or "21:04". */
export function time(ms: number): string {
	return new Date(ms).toLocaleTimeString(undefined, {
		hour: 'numeric',
		minute: '2-digit',
		timeZone: zone
	});
}

/** A day with its weekday, e.g. "Thursday 10 December". */
export function weekdayDate(ms: number): string {
	return new Date(ms).toLocaleDateString(undefined, {
		weekday: 'long',
		day: 'numeric',
		month: 'long',
		timeZone: zone
	});
}

/** The calendar day `ms` falls on, as `YYYY-MM-DD`. */
export function dayKey(ms: number): string {
	return new Intl.DateTimeFormat('en-CA', {
		year: 'numeric',
		month: '2-digit',
		day: '2-digit',
		timeZone: zone
	}).format(new Date(ms));
}

/**
 * The wall clock at `ms` in the shown zone: weekday (0 = Monday), day of the
 * month, month (0 = January), and minutes after midnight.
 */
export function wallClock(ms: number): {
	weekday: number;
	day: number;
	month: number;
	minute: number;
} {
	const parts = new Intl.DateTimeFormat('en-US', {
		weekday: 'short',
		day: 'numeric',
		month: 'numeric',
		hour: 'numeric',
		minute: 'numeric',
		hourCycle: 'h23',
		timeZone: zone
	}).formatToParts(new Date(ms));
	const get = (t: string) => parts.find((p) => p.type === t)?.value ?? '';
	const weekdays = ['Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat', 'Sun'];
	return {
		weekday: Math.max(0, weekdays.indexOf(get('weekday'))),
		day: Number(get('day')),
		month: Number(get('month')) - 1,
		minute: (Number(get('hour')) % 24) * 60 + Number(get('minute'))
	};
}

/** Calendar days from the day of `from` to the day of `ms` (1: the next day). */
export function dayDiff(ms: number, from: number): number {
	const utc = (k: string) => {
		const [y, m, d] = k.split('-').map(Number);
		return Date.UTC(y, m - 1, d);
	};
	return Math.round((utc(dayKey(ms)) - utc(dayKey(from))) / 86400_000);
}

const rtf = new Intl.RelativeTimeFormat(undefined, { numeric: 'auto' });

/** "5 minutes ago", "yesterday", "3 weeks ago". */
export function ago(ms: number, now = Date.now()): string {
	const s = Math.round((ms - now) / 1000);
	const abs = Math.abs(s);
	if (abs < 60) return rtf.format(0, 'second').replace(/^in /, '');
	if (abs < 3600) return rtf.format(Math.round(s / 60), 'minute');
	if (abs < 86400) return rtf.format(Math.round(s / 3600), 'hour');
	if (abs < 7 * 86400) return rtf.format(Math.round(s / 86400), 'day');
	if (abs < 60 * 86400) return rtf.format(Math.round(s / (7 * 86400)), 'week');
	if (abs < 365 * 86400) return rtf.format(Math.round(s / (30 * 86400)), 'month');
	return rtf.format(Math.round(s / (365 * 86400)), 'year');
}
