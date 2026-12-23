// The platform in Faro Ally (docs/ALLY-APP.md §6): the same pages, in the
// app's window. The window reaches no network: every request, the session
// token and what the pages remember go through the app's core, by Tauri
// command, for the one account the window shows (ALLY-APP-PLAN.md D5). The
// commands and events are apps/ally/README.md's.
//
// This is the only module that imports @tauri-apps/api, and only the app
// build resolves `#platform` to it, so the browser bundle never contains it.

import { invoke as tauriInvoke } from '@tauri-apps/api/core';
import { listen } from '@tauri-apps/api/event';
import { goto } from '$app/navigation';
import { resolve } from '$app/paths';
import { ApiError } from '../api-error.ts';
import { b64, unb64 } from '../crypto/bytes.ts';
import { keyring } from '../keys/keyring.svelte.ts';
import { savePendingInvite } from '../keys/pending-invite.ts';
import { installStore } from '../storage.ts';
import { ally } from './ally.svelte.ts';
import { apiErrorFromCommand, appRequest, type Invoke } from './app-transport.ts';
import { MemoryStore } from './memory-store.ts';
import type {
	AccountList,
	AccountSummary,
	ApiBytes,
	AppAccount,
	AppEvents,
	AppInfo,
	Biometric,
	BioStatus,
	Secrets,
	SecretsStatus,
	InstanceProbe,
	PendingLink,
	PageUrl,
	PendingSignIn,
	Platform
} from './types.ts';
import './app.css';

export { ally } from './ally.svelte.ts';

const invoke: Invoke = (cmd, args) => tauriInvoke(cmd, args);

/** A command, failing with an `ApiError` whose `code` is the core's. */
async function call<T>(cmd: string, args?: Record<string, unknown>): Promise<T> {
	try {
		return await invoke<T>(cmd, args);
	} catch (e) {
		throw apiErrorFromCommand(e);
	}
}

/** The app's base path ('' : Tauri serves the pages at the root). */
function base(): string {
	return resolve('/').replace(/\/$/, '');
}

/** A page only the app has. Its routes aren't in the browser's route types. */
export function appHref(path: '/app' | '/app/add' | '/app/open'): string {
	return `${base()}${path}`;
}

// What pages remember, for the account the window shows. Installed before
// any page runs, so nothing is ever kept in the web view's own storage;
// until an account is loaded there is no store at all.
const store = new MemoryStore((account, key, value) =>
	invoke('store_set', { account, key, value })
);
installStore(() => (store.account === null ? null : store));

/** The account whose pages and store the window has: loaded once, at start. */
function shownAccount(): AppAccount | null {
	return ally.list?.accounts.find((a) => a.id === store.account) ?? null;
}

/** Set while this window switches accounts itself, so its own events don't undo it. */
let switching = false;

function accountsChanged(list: AccountList) {
	ally.list = list;
	// The core shows another account now (this one was removed, or another
	// was picked): its keys must not stay unlocked. `redirect` sends every
	// page to the accounts list until one is opened.
	if (!switching && store.account !== null && list.active !== store.account) keyring.lock();
}

/** Put an account the core answered with into the list. */
export function updateAccount(a: AppAccount) {
	const l = ally.list;
	if (!l) return;
	const i = l.accounts.findIndex((x) => x.id === a.id);
	ally.list = {
		...l,
		accounts: i < 0 ? [...l.accounts, a] : l.accounts.map((x) => (x.id === a.id ? a : x))
	};
}

/**
 * Show `account` in the window: lock the keys, make it the core's active
 * account, load its store, then reload at `to`. Never resolves: the page is
 * replaced.
 */
export async function openAccount(
	account: string,
	to: '/' | '/invite' | '/settings' | '/supporting/member' | '/notifications' = '/',
	opts: {
		seen?: boolean;
		before?: () => void;
		/** The query string, with its `?`: the member's feed is `?id=usr_…`. */
		query?: `?${string}`;
		hash?: `#${string}`;
	} = {}
): Promise<never> {
	switching = true;
	keyring.lock();
	try {
		if (store.account !== account) {
			await call<null>('account_select', { account });
			store.load(account, await call<Record<string, unknown>>('store_load', { account }));
		}
		if (opts.seen) {
			await call<null>('summary_seen', { account }).catch((e) =>
				console.error('Faro Ally could not mark the summary seen', e)
			);
		}
		opts.before?.();
		await store.flush();
	} catch (e) {
		switching = false;
		throw e;
	}
	location.assign(`${resolve(to)}${opts.query ?? ''}${opts.hash ?? ''}`);
	return new Promise<never>(() => {});
}

/** A member's feed, in the account that has them (`/supporting/member?id=`). */
export function openMember(account: string, memberId: string): Promise<never> {
	return openAccount(account, '/supporting/member', {
		seen: true,
		query: `?id=${encodeURIComponent(memberId)}`
	});
}

/**
 * A link the app was opened with. An invitation opens its account at
 * /invite. A click on a notification opens the member's feed: at once if it
 * is this run's own notification for the account that is open, otherwise
 * after the person says yes (/app/open), since opening another account's
 * feed locks the keys of this one (ALLY-APP.md §12).
 */
async function takeLink() {
	const link = await call<PendingLink | null>('take_pending_link');
	if (link?.kind === 'open') {
		if (!link.confirm) {
			await openMember(link.account, link.member_id);
			return;
		}
		const q = new URLSearchParams({ account: link.account, member: link.member_id });
		location.assign(`${appHref('/app/open')}?${q}`);
		return;
	}
	if (link?.kind !== 'invite') return;
	if (link.account === null) {
		// An instance the app doesn't have. The person adds it first, seeing
		// its name and address; the core offers the invitation again, with
		// its account, once that is done.
		const q = new URLSearchParams({ instance: link.instance_url });
		location.assign(`${appHref('/app/add')}?${q}`);
		return;
	}
	// Kept as /invite keeps one across a sign-in (pending-invite.ts), in that
	// account's store; the page reads it from there.
	await openAccount(link.account, '/invite', {
		before: () => savePendingInvite(link.token, null, 'ally', link.own)
	});
}

/**
 * Links that leave the pages open in the system's browser or mail app,
 * never in this window (ALLY-APP.md §4 principle 1, §6.2): another origin,
 * `mailto:`, `target="_blank"` or a download. Only `https:` and `mailto:`
 * are opened; anything else is dropped. (An enrollment link is opened by
 * its own button, through `openExternal`, so a failure can be shown.)
 */
function externalLinks(e: MouseEvent) {
	const a = (e.target as Element | null)?.closest?.('a[href]');
	if (!(a instanceof HTMLAnchorElement)) return;
	let url: URL;
	try {
		url = new URL(a.href, location.href);
	} catch {
		e.preventDefault();
		return;
	}
	const leaves =
		url.origin !== location.origin || a.target === '_blank' || a.hasAttribute('download');
	if (!leaves) return;
	e.preventDefault();
	if (url.protocol === 'https:' || url.protocol === 'mailto:') {
		void call<null>('open_external', { url: url.href }).catch((err) =>
			console.error('Faro Ally could not open a link', err)
		);
	}
}

/** Listen to one of the shell's events. */
export function on<E extends keyof AppEvents>(
	event: E,
	handler: (payload: AppEvents[E]) => void
): Promise<() => void> {
	return listen<AppEvents[E]>(event, (e) => handler(e.payload));
}

let started: Promise<void> | null = null;

async function start() {
	const [info, list] = await Promise.all([
		call<AppInfo>('app_info'),
		call<AccountList>('accounts_list')
	]);
	ally.info = info;
	// The store first, then the list: what is drawn from the list (the
	// header's account switcher) asks which account the store holds, and is
	// drawn again only when the list changes.
	if (list.active) {
		store.load(
			list.active,
			await call<Record<string, unknown>>('store_load', { account: list.active })
		);
	}
	ally.list = list;
	ally.summaries = await call<AccountSummary[]>('summary').catch(() => []);
	document.addEventListener('click', externalLinks, true);
	document.addEventListener('auxclick', externalLinks, true);
	await Promise.all([
		on('accounts-changed', accountsChanged),
		on('summary-changed', (s) => (ally.summaries = s)),
		on('link-received', () => {
			takeLink().catch((e) => console.error('Faro Ally could not open a link', e));
		})
	]);
	await takeLink().catch((e) => console.error('Faro Ally could not open a link', e));
}

// The instance's logo, as an object URL: the window may show `blob:` images
// but load nothing from an instance. A logo's path names its content, so
// one fetch per account and logo is enough.
const LOGO_MAX_BYTES = 2 * 1024 * 1024;
const images = new Map<string, Promise<string>>();

async function fetchImage(account: string | null, path: string): Promise<string> {
	if (account === null) throw new ApiError(401, 'not_signed_in', 'No account is open.');
	const res = await call<ApiBytes>('api_bytes', { account, path, max_bytes: LOGO_MAX_BYTES });
	if (res.status !== 200 || res.content_type?.split(';')[0].trim() !== 'image/png') {
		throw new ApiError(res.status, 'bad_response', 'The server sent an unexpected response.');
	}
	const bin = atob(res.body_b64);
	const bytes = new Uint8Array(bin.length);
	for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
	return URL.createObjectURL(new Blob([bytes], { type: 'image/png' }));
}

function redirect(url: PageUrl): string | null {
	const path = url.pathname.slice(base().length) || '/';
	if (path === '/app' || path.startsWith('/app/')) return null;
	const a = ally.active;
	// Nothing to show, an account the core refuses, or one this window
	// hasn't loaded: choose on the accounts list.
	if (!a || a.problem || a.id !== store.account) return appHref('/app');
	if (path === '/signin' || !a.signed_in) {
		const q = new URLSearchParams({ account: a.id });
		const email = path === '/signin' ? url.searchParams.get('email') : null;
		if (email) q.set('email', email);
		return `${appHref('/app/add')}?${q}`;
	}
	return null;
}

/** The account the window shows, for a command about its keys. */
function keyAccount(): string {
	if (store.account === null) throw new ApiError(401, 'not_signed_in', 'No account is open.');
	return store.account;
}

// The copy crosses to the core as text (a command's arguments are JSON), so
// for a moment it is a string this code can't wipe, as a typed passphrase
// is. The bytes it came from and goes to are the caller's to wipe. An
// account has one key set (PROTOCOL.md §15), so there is one copy for each
// account and no `kind`.
const biometric: Biometric = {
	status: () => call<BioStatus>('bio_status', { account: keyAccount() }),
	enable: (copy) => call<BioStatus>('bio_enable', { account: keyAccount(), secret: b64(copy) }),
	async unlock() {
		const r = await call<{ secret: string }>('bio_unlock', { account: keyAccount() });
		return unb64(r.secret);
	},
	disable: () => call<BioStatus>('bio_disable', { account: keyAccount() })
};

const secrets: Secrets = {
	status: () => call<SecretsStatus>('secrets_status'),
	moveToKeyring: () => call<SecretsStatus>('secrets_move_to_keyring')
};

export const platform: Platform = {
	isApp: true,
	ready: () => (started ??= start()),
	request: (method, path, body, opts) =>
		appRequest(invoke, store.account, method, path, body, opts),
	store: () => (store.account === null ? null : store),
	async signOut() {
		if (store.account !== null) await call<null>('account_sign_out', { account: store.account });
	},
	async openExternal(url) {
		await call<null>('open_external', { url });
	},
	async confirmSignIn(email, to) {
		// The app's own sign-in, again, for the account that is open: the
		// pages may not ask for a browser's link (`/v1/auth/` is the core's).
		// Its page waits for the link, or takes a pasted one, then reopens
		// the account at `to`.
		const account = store.account;
		if (account === null) throw new ApiError(401, 'not_signed_in', 'No account is open.');
		await call<PendingSignIn>('signin_start', { account, email });
		await goto(`${appHref('/app/add')}?${new URLSearchParams({ account, then: to })}`);
	},
	async openOnWeb(path) {
		const a = shownAccount();
		if (a) await call<null>('open_external', { url: `${a.instance_url}${path}` });
	},
	imageUrl(path) {
		const key = `${store.account}\n${path}`;
		let p = images.get(key);
		if (!p) {
			p = fetchImage(store.account, path);
			images.set(key, p);
			p.catch(() => images.delete(key));
		}
		return p;
	},
	instanceOrigin() {
		const a = shownAccount();
		return a ? new URL(a.instance_url).origin : '';
	},
	redirect,
	get account() {
		const a = shownAccount();
		return a ? { name: a.instance_name, href: appHref('/app') } : null;
	},
	biometric,
	secrets,
	get push() {
		const a = shownAccount();
		if (!a || !a.signed_in || a.problem || a.push === 'unavailable') return null;
		return {
			on: a.push === 'on',
			enable: async () => updateAccount(await commands.pushEnable(a.id)),
			disable: async () => updateAccount(await commands.pushDisable(a.id))
		};
	},
	// The core keeps the connection (on a computer; a phone is told by push)
	// and sends every account's hints: only the shown account's are this
	// window's.
	live(emit) {
		let unlisten: (() => void) | null = null;
		let stopped = false;
		void on('live-hint', (h) => {
			if (h.account !== store.account) return;
			if (h.kind === 'feed') {
				emit(h.member_id ? { kind: 'feed', memberId: h.member_id } : { kind: 'resync' });
			} else emit({ kind: h.kind });
		}).then((u) => {
			if (stopped) u();
			else unlisten = u;
		});
		return () => {
			stopped = true;
			unlisten?.();
		};
	}
};

/** The app's own commands, for its accounts pages. */
export const commands = {
	instanceProbe: (url: string) => call<InstanceProbe>('instance_probe', { url }),
	accountAdd: (url: string, instanceId: string) =>
		call<AppAccount>('account_add', { url, instance_id: instanceId }),
	accountRemove: (account: string) => call<null>('account_remove', { account }),
	accountSignOut: (account: string) => call<null>('account_sign_out', { account }),
	accountSetNotifications: (account: string, on: boolean) =>
		call<AppAccount>('account_set_notifications', { account, on }),
	signinStart: (account: string, email: string) =>
		call<PendingSignIn>('signin_start', { account, email }),
	signinPending: () => call<PendingSignIn[]>('signin_pending'),
	signinFinish: (link: string) => call<AppAccount>('signin_finish', { link }),
	signinCancel: (account: string) => call<null>('signin_cancel', { account }),
	summaryRefresh: () => call<AccountSummary[]>('summary_refresh'),
	pushEnable: (account: string) => call<AppAccount>('push_enable', { account }),
	pushDisable: (account: string) => call<AppAccount>('push_disable', { account }),
	settingsGet: () => call<{ open_at_login: boolean | null }>('settings_get'),
	settingsSet: (openAtLogin: boolean) =>
		call<{ open_at_login: boolean | null }>('settings_set', { open_at_login: openAtLogin })
};
