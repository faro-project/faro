// Reading what an authenticator answered to the requests in webauthn.ts
// (docs/PROTOCOL.md §4.3), with no browser API, so `npm test` can check it
// against answers shaped like each provider's. A passkey copy needs the
// `prf` extension's output: a provider that saves passkeys but gives no
// PRF output (Bitwarden, in December 2026, in its browser extension and
// as Android's or iOS's passkey provider) can't keep a copy, and the person
// is told so in words, naming the provider where it can be recognised.

import { b64, type Bytes } from '../crypto/bytes.ts';

/** A passkey request that failed, with a sentence for the person. */
export class PasskeyError extends Error {
	/**
	 * `cancelled`: the person dismissed it and nothing was made.
	 * `no_prf`: the authenticator gave no PRF output.
	 * `not_kept`: a passkey was saved but Faro didn't keep a copy under it.
	 */
	readonly code: 'unsupported' | 'cancelled' | 'no_prf' | 'not_kept' | 'failed';

	constructor(code: PasskeyError['code'], message: string) {
		super(message);
		this.name = 'PasskeyError';
		this.code = code;
	}
}

/** The parts of a `PublicKeyCredential` read here. */
export interface CredentialAnswer {
	rawId: ArrayBuffer;
	getClientExtensionResults(): unknown;
	response?: { getAuthenticatorData?: () => ArrayBuffer };
}

interface PrfResults {
	enabled?: unknown;
	results?: { first?: unknown };
}

function prfOf(c: CredentialAnswer): PrfResults | undefined {
	const ext = c.getClientExtensionResults() as { prf?: PrfResults } | null | undefined;
	return ext && typeof ext === 'object' ? ext.prf : undefined;
}

/**
 * What a creation answer says about PRF. `yes`: `prf.enabled` is true.
 * `no`: it is false, so the client asked and the authenticator said no.
 * `unknown`: no `prf` at all, so nothing processed the extension: a
 * provider that answered in the browser's place (Bitwarden's extension
 * does), or a browser without it. Only the assertion can tell then.
 */
export function prfAtCreation(c: CredentialAnswer): 'yes' | 'no' | 'unknown' {
	const prf = prfOf(c);
	if (!prf || typeof prf !== 'object' || prf.enabled === undefined) return 'unknown';
	return prf.enabled === true ? 'yes' : 'no';
}

/**
 * Providers known to save passkeys without giving a PRF output, by AAGUID
 * (hex). Only used to name the provider and to skip a second request
 * that can't succeed; it never decides what is accepted, which is the PRF
 * output alone.
 *
 * Bitwarden: `AAGUID` in `libs/common/src/platform/services/fido2/
 * fido2-authenticator.service.ts` of bitwarden/clients. Its extension maps
 * only `credProps` from the request and answers with nothing else
 * (`apps/browser/src/autofill/fido2/utils/webauthn-utils.ts`), as of
 * 707d337 (11 December 2026). Remove it here when Bitwarden gives PRF
 * outputs.
 */
const NO_PRF_PROVIDERS: Record<string, string> = {
	d548826e79b4db40a3d811116f7e8349: 'Bitwarden'
};

/** The AAGUID in a creation answer's authenticator data, as hex, or null. */
export function aaguidOf(c: CredentialAnswer): string | null {
	let data: Uint8Array;
	try {
		const got = c.response?.getAuthenticatorData?.();
		if (!got) return null;
		data = new Uint8Array(got);
	} catch {
		return null;
	}
	// rpIdHash (32), flags (1), signCount (4), then attested credential data
	// when flag AT (0x40) is set: AAGUID (16) first.
	if (data.length < 53 || (data[32] & 0x40) === 0) return null;
	return Array.from(data.subarray(37, 53), (b) => b.toString(16).padStart(2, '0')).join('');
}

/** The name of a provider known to give no PRF output that made `c`, or null. */
export function knownNoPrfProvider(c: CredentialAnswer): string | null {
	const aaguid = aaguidOf(c);
	return aaguid ? (NO_PRF_PROVIDERS[aaguid] ?? null) : null;
}

/** Where a passkey a provider can't use for keys is kept, for a sentence. */
function where(provider: string | null): string {
	return provider ?? 'where it was saved';
}

/**
 * Said when a passkey was saved but gives no PRF output, so Faro kept no
 * copy under it. `provider` names it when it was recognised.
 */
export function noPrfWhenMade(provider: string | null): string {
	const who = provider
		? `${provider} saved the passkey, but it can't`
		: "The passkey was saved, but the app or device that keeps it can't";
	return (
		`${who} give Faro the secret that locks a copy of your keys (the passkey “PRF” extension). ` +
		`So the passkey doesn't open your keys, and Faro didn't keep it. You can delete it from ${where(provider)}. ` +
		"Some password managers, such as Bitwarden, can't do this yet. When you're asked where to save a passkey, choose your phone's or computer's own passkeys, or a security key."
	);
}

/** Said when a passkey was saved but the step that keeps the copy was cancelled. */
export function notKeptWhenMade(provider: string | null): string {
	return `Your passkey was saved, but it wasn't used to keep a copy of your keys, so it doesn't open them. You can delete it from ${where(provider)}, then try again.`;
}

/** Said when a passkey answered at unlock but gave no PRF output. */
export const NO_PRF_AT_USE =
	"That passkey didn't give Faro the secret that opens your keys. This happens when it's used from a password manager that can't do this, such as Bitwarden.";

/**
 * The PRF output of an assertion: `prf.results.first`, exactly 32 bytes.
 * Throws `PasskeyError('no_prf')` without one. The caller wipes it.
 */
export function prfOutputOf(c: CredentialAnswer): Bytes {
	const first = prfOf(c)?.results?.first;
	let out: Uint8Array | null = null;
	if (ArrayBuffer.isView(first)) {
		out = new Uint8Array(
			first.buffer.slice(first.byteOffset, first.byteOffset + first.byteLength) as ArrayBuffer
		);
	} else if (Object.prototype.toString.call(first) === '[object ArrayBuffer]') {
		// Not `instanceof`: an answer may come from another realm.
		out = new Uint8Array((first as ArrayBuffer).slice(0));
	}
	if (!out || out.length !== 32) throw new PasskeyError('no_prf', NO_PRF_AT_USE);
	return out as Bytes;
}

/** The credential id of an answer, base64url, as `prf.evalByCredential` keys it. */
export function credentialIdOf(c: CredentialAnswer): string {
	return b64(new Uint8Array(c.rawId));
}
