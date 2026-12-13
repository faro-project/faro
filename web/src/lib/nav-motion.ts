// Page changes as view transitions: which way one goes, and running it.
// The movement itself is CSS (app.css, "Page changes"), keyed on `data-nav`
// on <html>, which is set here for the length of one transition.
//
// `navMotion` is plain TypeScript, so Node tests can load it.

/**
 * `fade`: to another section. `forward`: into something below the page.
 * `back`: out of it again, or back in history.
 */
export type NavMotion = 'fade' | 'forward' | 'back';

/** What `navMotion` reads of a page's address. */
export interface NavUrl {
	pathname: string;
	search: string;
}

export interface NavChange {
	from: NavUrl | null;
	to: NavUrl | null;
	/** SvelteKit's navigation type: `link`, `goto`, `popstate`, `form`, … */
	type: string;
	/** For `popstate`: how many entries, negative for back. */
	delta?: number;
}

/** A path below the app's base, without a trailing slash (`/` stays). */
function below(base: string, pathname: string): string {
	const p = pathname.startsWith(base) ? pathname.slice(base.length) : pathname;
	return p.replace(/\/+$/, '') || '/';
}

/** Whether `child` is a page under `parent`. Home is nobody's parent: it is a section like the rest. */
function under(parent: string, child: string): boolean {
	return parent !== '/' && child.startsWith(`${parent}/`);
}

/**
 * How the change from one page to another moves, or null for none: the
 * first page, a page that is left for another site, and a change within one
 * page (its `#` part, or the same address again).
 *
 * `base` is the app's base path without a trailing slash ('' at the root).
 */
export function navMotion(change: NavChange, base = ''): NavMotion | null {
	if (!change.from || !change.to) return null;
	const from = below(base, change.from.pathname);
	const to = below(base, change.to.pathname);
	if (from === to && change.from.search === change.to.search) return null;
	// The system's back (a gesture, a button) always reads as going back,
	// wherever it lands; forward in history as going forward.
	if (change.type === 'popstate' && change.delta) return change.delta < 0 ? 'back' : 'forward';
	if (under(from, to)) return 'forward';
	if (under(to, from)) return 'back';
	return 'fade';
}

/** Whether the person asked their system for less movement. */
export function reducedMotion(): boolean {
	return typeof matchMedia === 'function' && matchMedia('(prefers-reduced-motion: reduce)').matches;
}

let running: ViewTransition | null = null;

/**
 * Run a page change as a view transition. `update` changes the page and
 * resolves when the new one is drawn. Resolves when the old page has been
 * captured and `update` may start, which is at once where there are no
 * view transitions or the person asked for less movement: the page then
 * changes as it always did.
 */
export function withNavMotion(
	motion: NavMotion | null,
	update: () => Promise<void>
): Promise<void> {
	if (!motion || typeof document.startViewTransition !== 'function' || reducedMotion()) {
		return Promise.resolve();
	}
	const root = document.documentElement;
	return new Promise((captured) => {
		root.dataset.nav = motion;
		const transition = document.startViewTransition(async () => {
			captured();
			await update();
		});
		running = transition;
		const done = () => {
			// A newer change has taken over: `data-nav` is its to remove.
			if (running !== transition) return;
			running = null;
			delete root.dataset.nav;
		};
		// A transition that is skipped (a newer one started, the window is
		// hidden) rejects `ready`; the page has changed all the same.
		transition.ready.catch(() => {});
		transition.finished.then(done, done);
	});
}
