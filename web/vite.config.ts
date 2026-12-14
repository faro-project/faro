import adapter from '@sveltejs/adapter-static';
import { sveltekit } from '@sveltejs/kit/vite';
import {
	existsSync,
	lstatSync,
	mkdirSync,
	readdirSync,
	rmdirSync,
	statSync,
	symlinkSync,
	unlinkSync
} from 'node:fs';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { defineConfig, searchForWorkspaceRoot } from 'vite';
import { thirdPartyNotices } from './scripts/third-party.ts';

// The Faro web app: a static SvelteKit build that faro-server embeds and
// serves from the instance's own origin (docs/ARCHITECTURE.md §4.5). There is
// no Node server in production; every page is prerendered and talks to the
// JSON API with fetch.
//
// `npm run dev` proxies the API to a local `faro-server serve --dev` on
// :8080, so pages and API share one origin as they do in production (the
// session cookie is SameSite=Strict).
//
// `FARO_TARGET=app` (`npm run build:app`) builds the same pages for the Faro
// Ally app instead, into build-app (docs/ALLY-APP.md §6.3): see `APP` below.
const API = process.env.FARO_DEV_API ?? 'http://127.0.0.1:8080';

// The logo files live once, in assets/brand at the repository root, and
// are imported from there (`$brand/faro-icon.svg`), never copied or redrawn.
const BRAND = fileURLToPath(new URL('../assets/brand', import.meta.url));

// The Scripture texts and the pictures likewise (assets/scripture, assets/art),
// imported through `$scripture` and `$art` (src/lib/scripture, src/lib/art).
const SCRIPTURE = fileURLToPath(new URL('../assets/scripture', import.meta.url));
const ART = fileURLToPath(new URL('../assets/art', import.meta.url));

const here = (p: string) => fileURLToPath(new URL(p, import.meta.url));

// ---- The app build ---------------------------------------------------------
//
// What differs between a browser and the app is behind one module, imported
// as `#platform`: package.json maps it to platform/web.ts (so TypeScript,
// svelte-check and Node see the browser's), and the app build aliases it to
// platform/app.ts, the only module that imports @tauri-apps/api.
// `#place` (place/web.ts, place/app.ts) is swapped the same way: the words
// the pages use for where they run, so the app never calls itself a browser.
//
// Routes. The browser build uses src/routes as it is. The app build uses a
// routes tree made here, in .svelte-kit, of links into the real one: every
// route except the browser-only ones below, then src/routes-app on top (the
// app's own pages, /app and /app/add, and the root files it replaces). So a
// page is in a build or not at all: no dead pages, no runtime checks, and
// the browser build doesn't change. SvelteKit follows the links (and maps
// what Vite resolves back to them), and editing a page edits it for both.
//
// Pages, not prerendered. The app's root +layout.ts (src/routes-app) turns
// off prerendering and SSR, and the adapter writes one index.html that
// renders every route in the window. Tauri's asset resolver answers any path
// without a file of its own with index.html, so a deep link or a reload of
// /supporting/member?id=… works. Prerendering would buy nothing: no page can
// render before the app's core says which account is open (platform.ready),
// and HTML rendered at build time would carry `style` attributes the app's
// CSP (style-src 'self') refuses, where client rendering sets styles through
// the CSSOM, which it allows. One inline script remains, SvelteKit's
// bootstrap, which Tauri hashes into the CSP when it builds.
const APP = process.env.FARO_TARGET === 'app';

/** Routes only an instance's own website has (setup, the admin console, browser sign-in). */
const BROWSER_ONLY = ['setup', 'admin', 'auth/verify'];

/** Remove a tree of links and directories without following any link. */
function removeLinks(dir: string) {
	if (!existsSync(dir)) return;
	for (const name of readdirSync(dir)) {
		const p = join(dir, name);
		if (isLink(p) || !lstatSync(p).isDirectory()) unlinkSync(p);
		else removeLinks(p);
	}
	rmdirSync(dir);
}

function isLink(p: string): boolean {
	try {
		return lstatSync(p).isSymbolicLink();
	} catch {
		return false;
	}
}

/** A link at `path` to `target`: a junction for a directory, so Windows needs no privilege. */
function link(target: string, path: string) {
	symlinkSync(target, path, statSync(target).isDirectory() ? 'junction' : 'file');
}

/** Link `from`'s entries into `to`, leaving out BROWSER_ONLY routes. */
function mirror(from: string, to: string, rel: string) {
	mkdirSync(to, { recursive: true });
	for (const name of readdirSync(from)) {
		const r = rel ? `${rel}/${name}` : name;
		if (BROWSER_ONLY.includes(r)) continue;
		if (BROWSER_ONLY.some((b) => b.startsWith(`${r}/`)))
			mirror(join(from, name), join(to, name), r);
		else link(join(from, name), join(to, name));
	}
	// A directory left with nothing in it (auth/, once verify is out) is no route.
	if (rel && readdirSync(to).length === 0) rmdirSync(to);
}

/** The app build's routes directory, made afresh. */
function appRoutes(): string {
	const out = here('./.svelte-kit/faro-app-routes');
	removeLinks(out);
	mirror(here('./src/routes'), out, '');
	const own = here('./src/routes-app');
	for (const name of readdirSync(own)) {
		const p = join(out, name);
		if (existsSync(p) || isLink(p)) {
			if (!isLink(p)) throw new Error(`src/routes-app/${name} would replace a directory`);
			unlinkSync(p);
		}
		link(join(own, name), p);
	}
	return out;
}

export default defineConfig({
	plugins: [
		sveltekit({
			compilerOptions: {
				// Force runes mode for the project, except for libraries. Can be removed in svelte 6.
				runes: ({ filename }) =>
					filename.split(/[/\\]/).includes('node_modules') ? undefined : true
			},
			adapter: APP
				? adapter({ pages: 'build-app', assets: 'build-app', fallback: 'index.html' })
				: adapter({
						// Served by faro-server, with status 404, for paths that are
						// neither a page nor a file.
						fallback: '404.html'
					}),
			// Leave `inlineStyleThreshold` at its default of 0: the server's
			// CSP allows stylesheets from 'self' only, never inline <style>.
			...(APP && {
				files: { routes: appRoutes(), appTemplate: here('./src/app.ally.html') },
				// The window may fetch nothing (connect-src is the app's IPC
				// only), so don't poll for a new version: the app updates as a whole.
				version: { pollInterval: 0 }
			})
		}),
		// third-party-licenses.txt: the npm packages in the browser bundle,
		// their licences checked against deny.toml (scripts/third-party.ts).
		thirdPartyNotices(APP ? 'app' : 'web')
	],
	resolve: {
		alias: {
			$brand: BRAND,
			$scripture: SCRIPTURE,
			$art: ART,
			...(APP && {
				'#platform': here('./src/lib/platform/app.ts'),
				'#place': here('./src/lib/place/app.ts')
			})
		}
	},
	build: {
		// Emit every asset as a file under _app/immutable (cached for a year by
		// hash) rather than inlining small ones into the JavaScript.
		assetsInlineLimit: 0
	},
	server: {
		fs: { allow: [searchForWorkspaceRoot(process.cwd()), BRAND, SCRIPTURE, ART] },
		proxy: {
			// `ws`: live hints (`/v1/live`) are a WebSocket.
			'/v1': { target: API, ws: true },
			'/admin/api': API,
			'/.well-known': API
		}
	}
});
