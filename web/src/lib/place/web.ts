// What the pages call the place they run in. On the web that is a browser
// and one of its tabs. In Faro Ally (the Mac, Windows and phone app) it is
// the app: the same pages, but nothing there is a browser, a tab or a web
// app, and the text must not say so. Sentences about where keys are made,
// kept, unlocked or checked take their noun from here.
//
// Pages and modules import `#place`: this file in the browser build and in
// the unit tests (package.json), `app.ts` in the app build (the alias is in
// vite.config.ts, next to `#platform`'s). It imports nothing, so the
// modules the unit tests load can use it.

export interface Place {
	/** "this browser", or "this app". */
	here: string;
	/** The same, starting a sentence. */
	Here: string;
	/** "your browser", or "the app". */
	yours: string;
	/** Where unlocked keys stay: "this tab", or "this app". */
	tab: string;
	/** Whether the place is the app (and so can be quit, not just closed). */
	isApp: boolean;
}

export const place: Place = {
	here: 'this browser',
	Here: 'This browser',
	yours: 'your browser',
	tab: 'this tab',
	isApp: false
};
