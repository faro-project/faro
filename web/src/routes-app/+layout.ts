// The app build's page options, in place of src/routes/+layout.ts (the
// routes tree is made in vite.config.ts; keep the two files in step). No
// page is prerendered: the adapter writes one index.html, and every route
// renders in Faro Ally's window once the app's core has said which account
// is open.
export const prerender = false;
export const ssr = false;
export const trailingSlash = 'never';
