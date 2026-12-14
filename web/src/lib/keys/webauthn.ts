// The WebAuthn requests behind passkey copies (docs/PROTOCOL.md §4.3): a
// thin wrapper around `navigator.credentials`. The browser is reached only
// through `WebAuthnCalls`, which the tests replace with fake authenticators
// (webauthn.test.ts). What the answers say is read in passkey-answer.ts,
// and what is done with the PRF output is in passkey.ts and unlock.ts.
//
// * Making a copy: create a credential (relying party: the instance's
//   host, user verification required, `prf` asked for). If the answer says
//   `prf.enabled` is false, or it comes from a provider known to give no
//   PRF output, stop there. Otherwise ask that credential alone for an
//   assertion with a fresh salt, which gives the PRF output, or shows
//   that there is none. A passkey that ends up with no copy is reported
//   to the browser as unknown (`signalUnknownCredential`), so a provider
//   that listens can remove it, and the person is told to delete it.
// * Opening one: one assertion, with every copy's credential allowed and
//   each one's own salt.
//
// The challenge is made here and nothing checks it: the instance never
// sees the assertion. This unlocks keys for someone already signed in; it
// is not a sign-in.

import { b64, randomBytes, wipe, type Bytes } from '../crypto/bytes.ts';
import {
	credentialIdOf,
	knownNoPrfProvider,
	noPrfWhenMade,
	notKeptWhenMade,
	PasskeyError,
	prfAtCreation,
	prfOutputOf,
	type CredentialAnswer
} from './passkey-answer.ts';
import type { PasskeyAsk } from './passkey.ts';

export { PasskeyError } from './passkey-answer.ts';

/** The browser calls made here; the tests pass fakes. */
export interface WebAuthnCalls {
	create(options: CredentialCreationOptions): Promise<Credential | null>;
	get(options: CredentialRequestOptions): Promise<Credential | null>;
	/** Tell the browser and provider that Faro keeps nothing for this credential (base64url). */
	forget(rpId: string, credentialId: string): Promise<void>;
}

/** Whether this browser can make WebAuthn requests at all (it may still lack `prf`). */
export function passkeysAvailable(): boolean {
	return (
		typeof window !== 'undefined' &&
		window.isSecureContext &&
		typeof PublicKeyCredential !== 'undefined' &&
		!!navigator.credentials
	);
}

type SignalUnknown = (o: { rpId: string; credentialId: string }) => Promise<void>;

function browserCalls(): WebAuthnCalls {
	if (!passkeysAvailable()) {
		throw new PasskeyError('unsupported', "This browser can't use passkeys here.");
	}
	return {
		create: (o) => navigator.credentials.create(o),
		get: (o) => navigator.credentials.get(o),
		async forget(rpId, credentialId) {
			// WebAuthn Level 3; Chrome 132 and later. Best effort: a provider
			// that answers in the browser's place, as Bitwarden's extension
			// does, doesn't hear it, so the person is told as well.
			const signal = (PublicKeyCredential as unknown as { signalUnknownCredential?: SignalUnknown })
				.signalUnknownCredential;
			if (typeof signal !== 'function') return;
			await signal.call(PublicKeyCredential, { rpId, credentialId });
		}
	};
}

function fail(e: unknown): PasskeyError {
	if (e instanceof PasskeyError) return e;
	const name = e instanceof DOMException ? e.name : '';
	if (name === 'NotAllowedError' || name === 'AbortError') {
		return new PasskeyError('cancelled', 'The passkey request was cancelled or timed out.');
	}
	return new PasskeyError(
		'failed',
		`The passkey couldn't be used${e instanceof Error && e.message ? ` (${e.message})` : ''}.`
	);
}

async function forgetQuietly(calls: WebAuthnCalls, rpId: string, credentialId: string) {
	try {
		await calls.forget(rpId, credentialId);
	} catch {
		// The person is told to delete it either way.
	}
}

/** A passkey just made, and what its creation answer said about PRF. */
export interface Created {
	/** Raw credential id. */
	credentialId: Bytes;
	/** `yes`: `prf.enabled`. `unknown`: the answer didn't say. */
	prf: 'yes' | 'unknown';
	/** The provider's name when it was recognised (passkey-answer.ts). */
	provider: string | null;
}

/**
 * Create a passkey for the signed-in account. `rpId` is the instance's
 * host. Throws `PasskeyError('no_prf')` when the answer shows it can't
 * give a PRF output, after telling the browser to forget it.
 */
export async function createPasskey(
	rpId: string,
	user: { id: string; name: string; displayName: string },
	instanceName: string,
	calls: WebAuthnCalls = browserCalls()
): Promise<Created> {
	let cred: CredentialAnswer | null;
	try {
		cred = (await calls.create({
			publicKey: {
				rp: { id: rpId, name: instanceName },
				user: {
					id: new TextEncoder().encode(user.id),
					name: user.name,
					displayName: user.displayName
				},
				challenge: randomBytes(32),
				pubKeyCredParams: [
					{ type: 'public-key', alg: -7 },
					{ type: 'public-key', alg: -8 },
					{ type: 'public-key', alg: -257 }
				],
				authenticatorSelection: { userVerification: 'required', residentKey: 'preferred' },
				extensions: { prf: {} } as AuthenticationExtensionsClientInputs
			}
		})) as unknown as CredentialAnswer | null;
	} catch (e) {
		throw fail(e);
	}
	if (!cred) throw new PasskeyError('cancelled', 'No passkey was made.');
	const credentialId = new Uint8Array(cred.rawId.slice(0)) as Bytes;
	const prf = prfAtCreation(cred);
	const provider = knownNoPrfProvider(cred);
	if (prf === 'no' || (prf === 'unknown' && provider)) {
		await forgetQuietly(calls, rpId, credentialIdOf(cred));
		throw new PasskeyError('no_prf', noPrfWhenMade(provider));
	}
	return { credentialId, prf, provider };
}

/**
 * Ask the authenticators for one assertion (user verification required)
 * with the PRF salts in `ask`. Returns the credential that answered
 * (base64url) and its 32-byte PRF output, which the caller wipes. Throws
 * `PasskeyError('no_prf')` when it answered without one.
 */
export async function passkeyPrf(
	rpId: string,
	ask: PasskeyAsk,
	calls: WebAuthnCalls = browserCalls()
): Promise<{ credentialId: string; prfOutput: Bytes }> {
	let cred: CredentialAnswer | null;
	try {
		cred = (await calls.get({
			publicKey: {
				rpId,
				challenge: randomBytes(32),
				allowCredentials: ask.credentialIds.map((id) => ({ type: 'public-key', id })),
				userVerification: 'required',
				extensions: {
					prf: { evalByCredential: ask.evalByCredential }
				} as AuthenticationExtensionsClientInputs
			}
		})) as unknown as CredentialAnswer | null;
	} catch (e) {
		throw fail(e);
	}
	if (!cred) throw new PasskeyError('cancelled', 'No passkey answered.');
	const credentialId = credentialIdOf(cred);
	if (!Object.hasOwn(ask.evalByCredential, credentialId)) {
		throw new PasskeyError('failed', 'A passkey that has no copy of your keys answered.');
	}
	return { credentialId, prfOutput: prfOutputOf(cred) };
}

/**
 * Make a passkey and get its PRF output for `salt` (the first two steps of
 * making a copy, §4.3). Whatever stops it after the passkey was saved
 * (no PRF output, the second request cancelled, another passkey
 * answering), the browser is told to forget the passkey and the error says
 * where to delete it. The caller wipes `prfOutput`, and calls `forget` if
 * it doesn't keep the copy after all.
 */
export async function makePasskeyWithPrf(
	rpId: string,
	user: { id: string; name: string; displayName: string },
	instanceName: string,
	salt: Bytes,
	calls: WebAuthnCalls = browserCalls()
): Promise<{ credentialId: Bytes; prfOutput: Bytes; forget: () => Promise<void> }> {
	const made = await createPasskey(rpId, user, instanceName, calls);
	const id = b64(made.credentialId);
	const forget = () => forgetQuietly(calls, rpId, id);
	let prfOutput: Bytes | null = null;
	try {
		const answer = await passkeyPrf(
			rpId,
			{ credentialIds: [made.credentialId], evalByCredential: { [id]: { first: salt } } },
			calls
		);
		prfOutput = answer.prfOutput;
		return { credentialId: made.credentialId, prfOutput, forget };
	} catch (e) {
		wipe(prfOutput);
		await forget();
		if (e instanceof PasskeyError && e.code === 'no_prf') {
			throw new PasskeyError('no_prf', noPrfWhenMade(made.provider));
		}
		if (e instanceof PasskeyError && e.code === 'cancelled') {
			throw new PasskeyError('not_kept', notKeptWhenMade(made.provider));
		}
		throw e;
	}
}
