// The link that hands a sign-in to Faro Ally (docs/ALLY-APP.md §8.1).
//
// A sign-in link the app asked for opens /auth/verify in a browser like any
// other, and the instance refuses it there (`409 app_sign_in`) without using
// it up. The page then offers this link, which the app's `faro-ally://`
// handler receives. The app only accepts it for a sign-in it started, to the
// same instance: `i` says which, and finishing needs the app's own verifier.

/**
 * `faro-ally://signin?i=<instance>#t=<token>`. `instanceUrl` is the
 * instance's origin plus its base path, without a trailing slash, as the app
 * records it. The token stays in the fragment, as in the email's link.
 */
export function allySignInLink(instanceUrl: string, token: string): string {
	return `faro-ally://signin?i=${encodeURIComponent(instanceUrl)}#t=${encodeURIComponent(token)}`;
}
