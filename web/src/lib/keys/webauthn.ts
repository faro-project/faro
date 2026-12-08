// The WebAuthn requests behind passkey copies (docs/PROTOCOL.md §15.9): a
// thin wrapper around `navigator.credentials`, kept apart so that nothing
// the tests import touches it. What is done with the answers is in
// passkey.ts and unlock.ts.
//
// * Making a copy: create a credential (relying party: the instance's
//   host, user verification required, `prf` asked for) and go on only if
//   the answer says `prf.enabled`; then ask that credential alone for an
//   assertion with a fresh salt, which gives the PRF output.
// * Opening one: one assertion, with every copy's credential allowed and
//   each one's own salt.
//
// The challenge is made here and nothing checks it: the instance never
// sees the assertion. This unlocks keys for someone already signed in; it
// is not a sign-in.

import { b64, randomBytes, type Bytes } from '../crypto/bytes.ts';
import type { PasskeyAsk } from './passkey.ts';

/** A passkey request that failed, with a sentence for the person. */
export class PasskeyError extends Error {
	/** `cancelled`: the person dismissed it. `no_prf`: the authenticator can't do this. */
	readonly code: 'unsupported' | 'cancelled' | 'no_prf' | 'failed';

	constructor(code: PasskeyError['code'], message: string) {
		super(message);
		this.name = 'PasskeyError';
		this.code = code;
	}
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

const NO_PRF =
	"This passkey can't keep a copy of your keys: its authenticator doesn't support the extension Faro needs. Try another one, such as your phone's or computer's own.";

interface PrfResults {
	enabled?: boolean;
	results?: { first?: ArrayBuffer | ArrayBufferView };
}

function prfOf(c: PublicKeyCredential): PrfResults | undefined {
	return (c.getClientExtensionResults() as { prf?: PrfResults }).prf;
}

function outputOf(c: PublicKeyCredential): Bytes {
	const first = prfOf(c)?.results?.first;
	const out = first
		? new Uint8Array(
				ArrayBuffer.isView(first)
					? first.buffer.slice(first.byteOffset, first.byteOffset + first.byteLength)
					: first.slice(0)
			)
		: null;
	if (!out || out.length !== 32) throw new PasskeyError('no_prf', NO_PRF);
	return out as Bytes;
}

/**
 * Create a passkey for the signed-in account. `rpId` is the instance's
 * host. Returns the raw credential id, once the browser said the `prf`
 * extension is enabled for it.
 */
export async function createPasskey(
	rpId: string,
	user: { id: string; name: string; displayName: string },
	instanceName: string
): Promise<Bytes> {
	if (!passkeysAvailable()) {
		throw new PasskeyError('unsupported', "This browser can't use passkeys here.");
	}
	let cred: PublicKeyCredential | null;
	try {
		cred = (await navigator.credentials.create({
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
		})) as PublicKeyCredential | null;
	} catch (e) {
		throw fail(e);
	}
	if (!cred) throw new PasskeyError('cancelled', 'No passkey was made.');
	if (prfOf(cred)?.enabled !== true) throw new PasskeyError('no_prf', NO_PRF);
	return new Uint8Array(cred.rawId) as Bytes;
}

/**
 * Ask the authenticators for one assertion (user verification required)
 * with the PRF salts in `ask`. Returns the credential that answered
 * (base64url) and its 32-byte PRF output, which the caller wipes.
 */
export async function passkeyPrf(
	rpId: string,
	ask: PasskeyAsk
): Promise<{ credentialId: string; prfOutput: Bytes }> {
	if (!passkeysAvailable()) {
		throw new PasskeyError('unsupported', "This browser can't use passkeys here.");
	}
	let cred: PublicKeyCredential | null;
	try {
		cred = (await navigator.credentials.get({
			publicKey: {
				rpId,
				challenge: randomBytes(32),
				allowCredentials: ask.credentialIds.map((id) => ({ type: 'public-key', id })),
				userVerification: 'required',
				extensions: {
					prf: { evalByCredential: ask.evalByCredential }
				} as AuthenticationExtensionsClientInputs
			}
		})) as PublicKeyCredential | null;
	} catch (e) {
		throw fail(e);
	}
	if (!cred) throw new PasskeyError('cancelled', 'No passkey answered.');
	const credentialId = b64(new Uint8Array(cred.rawId));
	if (!Object.hasOwn(ask.evalByCredential, credentialId)) {
		throw new PasskeyError('failed', 'A passkey that has no copy of your keys answered.');
	}
	return { credentialId, prfOutput: outputOf(cred) };
}
