// The protocol version this web app speaks (docs/PROTOCOL.md §15.11):
// `faro_proto::api::PROTOCOL_VERSION`. An instance whose `/.well-known/faro`
// names another number stores keys this app can't use, or can't take the
// ones it makes, so the pages refuse it outright instead of failing later in
// some less clear way. Kept free of the API so `npm test` can cover it.

/** `faro_proto::api::PROTOCOL_VERSION`. */
export const PROTOCOL_VERSION = 2;

/** An instance that speaks another protocol version. */
export class ProtocolMismatchError extends Error {
	readonly protocol: unknown;

	constructor(protocol: unknown) {
		super(protocolProblem(protocol) ?? 'This server speaks another version of Faro.');
		this.name = 'ProtocolMismatchError';
		this.protocol = protocol;
	}
}

/** Why an instance answering `protocol` can't be used, or null if it can. */
export function protocolProblem(protocol: unknown): string | null {
	if (protocol === PROTOCOL_VERSION) return null;
	if (typeof protocol === 'number' && Number.isSafeInteger(protocol)) {
		return protocol < PROTOCOL_VERSION
			? `This server runs an older version of Faro (protocol ${protocol}) than this page (protocol ${PROTOCOL_VERSION}). It has to be updated before it can be used.`
			: `This server runs a newer version of Faro (protocol ${protocol}) than this page (protocol ${PROTOCOL_VERSION}). Reload the page; if this stays, this page is out of date.`;
	}
	return "This server didn't say which version of Faro it runs, so it can't be used.";
}

/** Throws a `ProtocolMismatchError` unless `w` names this app's protocol version. */
export function checkProtocol<T extends { protocol?: unknown }>(w: T): T {
	if (protocolProblem(w?.protocol) !== null) throw new ProtocolMismatchError(w?.protocol);
	return w;
}
