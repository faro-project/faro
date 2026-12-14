// Reach out and signed notes (docs/GROUPS.md §8.3, §10.2): the API's
// shapes, wording, and the two crypto steps the pages need, composing a
// message and reading one. Kept free of the DOM and Svelte so `npm test`
// can cover it; the requests are in `reach-out-api.ts`.
//
// Reading is strict: a message is shown only if its structure, its body and
// the author's signature all check out, and it is the message the server
// says it is. Anything else is refused without showing a word of it. A
// valid signature proves the author's key wrote it; whether that key is
// really the author's is what the reader's endorsements say (`verified`,
// PROTOCOL.md §5.2, §11).

import {
	personStatus,
	verifyAccountKeys,
	type AccountKeys,
	type AccountPublicKeys
} from './crypto/account.ts';
import { equal, unb64Fixed } from './crypto/bytes.ts';
import {
	MAX_MESSAGE_CHARS,
	MAX_MESSAGE_RECIPIENTS,
	messageText,
	newItemId,
	openGroupMessageBytes,
	openGroupMessageWithEpoch,
	sealGroupMessage,
	sealGroupMessageToEpoch,
	verifyGroupMessage,
	type GroupMessageKind,
	type SealedGroupMessage
} from './crypto/group.ts';
import type { PersonEndorsement, Signed } from './crypto/proto.ts';
import type { RosterState } from './crypto/roster.ts';
import { place } from '#place';
import { endorsementOf, verificationOf, type Verification } from './keys/person.ts';
import { localStore } from './storage.ts';

/** The longest note, in characters: a group message's limit. */
export const MAX_NOTE_CHARS = MAX_MESSAGE_CHARS;
/** The most people one message names: a group message's limit. */
export const MAX_NAMED = MAX_MESSAGE_RECIPIENTS;

export type Audience = 'allies' | 'facilitators' | 'people' | 'group';
export type Answer = 'call' | 'here';
export type ReachOutMode = 'immediate' | 'digest' | 'off';

/** `GET /v1/me/message-recipients`: one person to seal to. */
export interface RecipientKey {
	user_id: string;
	display_name: string;
	/**
	 * Their account keys (PROTOCOL.md §4.3); null: they have none yet, so
	 * they can't read a message.
	 */
	keys: AccountPublicKeys | null;
	/** Your active ally: their keys are in your own signed manifest. */
	sender_ally: boolean;
}

export interface Recipients {
	instance_id: string;
	recipients: RecipientKey[];
	/** You have keys, so you can sign a message. */
	can_sign: boolean;
}

export interface PersonRef {
	user_id: string;
	display_name: string;
}

export interface IncomingReachOut {
	id: string;
	from: PersonRef;
	group_id: string | null;
	group_name: string | null;
	audience: Audience;
	created_at_ms: number;
	/** false: "Sent through the server. Can't be verified." */
	signed: boolean;
	message_id: string | null;
	my_answer: Answer | null;
	my_answered_at_ms: number | null;
	others_answered: { call: number; here: number };
	quiet_hours_bypass: boolean;
}

export interface ReachOutRecipient {
	user_id: string;
	display_name: string;
	answer: Answer | null;
	answered_at_ms: number | null;
}

export interface OutgoingReachOut {
	id: string;
	group_id: string | null;
	group_name: string | null;
	audience: Audience;
	created_at_ms: number;
	signed: boolean;
	message_id: string | null;
	recipients: ReachOutRecipient[];
}

export interface MyReachOuts {
	incoming: IncomingReachOut[];
	outgoing: OutgoingReachOut[];
}

/** `GET /v1/group-messages/{id}`. */
export interface MessageView extends SealedGroupMessage {
	/** Set for a whole-group message (check-ins, group reach outs). */
	epoch?: number | null;
	parent_id?: string | null;
	id: string;
	kind: GroupMessageKind;
	/** The author's account keys as served (§4.3): the signature is checked with `sign_pubkey`. */
	author: { user_id: string; display_name: string; keys: AccountPublicKeys | null };
	created_at_ms: number;
}

/** `GET /v1/me/reach-out-settings`. */
export interface SenderSetting {
	user_id: string;
	display_name: string;
	mode: ReachOutMode;
	quiet_hours_bypass: boolean;
}

/** `POST /v1/me/reach-outs` body. */
export interface CreateReachOut {
	audience: Audience;
	group_id?: string | null;
	user_ids?: string[];
	message?: SealedGroupMessage;
}

// ---- Composing ---------------------------------------------------------------

/** Characters as the server counts them (Unicode scalar values). */
export function noteLength(text: string): number {
	return [...text].length;
}

/** The people in `r` who can read a message (they have keys). */
export function sealable<T extends RecipientKey>(r: { recipients: T[] }): T[] {
	return r.recipients.filter((p) => p.keys);
}

// ---- Checking who a message is sealed to ---------------------------------------
//
// The instance says who a message goes to and hands out their keys
// (`GET /v1/me/message-recipients`), and it could add a key of its own or
// swap one. So before anything is sealed, every recipient is checked here
// against what this browser verified itself (GROUPS.md §10.2, §10.3 item 6,
// PROTOCOL.md §11), in this order:
//
// * every recipient's served encryption key must be bound to the signing
//   key served with it (§4.3), or nothing is sent;
// * your own allies' keys, from your recipient manifest, which your key
//   signed after you compared safety codes (`ally`);
// * anyone you have verified: your endorsement of them names the signing
//   key served now (`verified`, §5.2), such as the member you support;
// * everyone else in a group, against the group's roster as this browser
//   verified it (`roster`);
// * outside a group, people you have a link with whom you haven't
//   verified, and the facilitators of a group you ask to join, can't be
//   checked: their keys are accepted but marked "not yet verified"
//   (`unverified`), as GROUPS.md §10.2 allows. Inside a group, an unchecked
//   key is refused.
//
// Anyone the sender didn't choose (not one of their allies, not a
// facilitator, not someone they named) is refused, as is a key that isn't
// the one checked: nothing is sealed, and the person sees why.

/** Who the sender chose, as the page asked for them. */
export type Chosen =
	/** Your allies (in a group: your allies who are in it). */
	| { audience: 'allies' }
	/** A group's facilitators, in the roster this browser verified. */
	| { audience: 'facilitators' }
	/** The people you named (a proposal note's or a reply's one person, too). */
	| { audience: 'people'; userIds: string[] }
	/** The facilitators of a group you aren't in: their keys can't be checked. */
	| { audience: 'join_request' };

/** What this browser checked itself, to check a recipient list against. */
export interface Trusted {
	/** Your allies and their keys, from your own verified recipient manifest. */
	allies: readonly { ally_id: string; sign_pubkey: string; enc_pubkey: string }[];
	/** Your own endorsements (`GET /v1/me/endorsements`): checked here against your key. */
	endorsements: readonly Signed<PersonEndorsement>[];
	/**
	 * The group's roster as this browser verified it, for a message in a
	 * group; null outside one (and for a join request's note).
	 */
	roster: RosterState | null;
}

/** How a recipient's key was checked: see the section comment. */
export type KeyTrust = 'ally' | 'verified' | 'roster' | 'unverified';

export interface CheckedRecipient extends RecipientKey {
	/** Null when they have no key (they can't read it). */
	trust: KeyTrust | null;
}

/** A recipient list that passed `checkRecipients`: the only kind that can be sealed to. */
export interface CheckedRecipients {
	instance_id: string;
	/** The group they were checked for (null outside one): the message must be for it. */
	group_id: string | null;
	recipients: CheckedRecipient[];
	can_sign: boolean;
	readonly checked: true;
}

/** A recipient the sender didn't choose, or a key that doesn't check out. */
export class RecipientError extends Error {
	constructor(message: string) {
		super(message);
		this.name = 'RecipientError';
	}
}

function sameKey(a: string, b: string): boolean {
	try {
		return equal(unb64Fixed(a, 32), unb64Fixed(b, 32));
	} catch {
		return false;
	}
}

/** The sender, as checking needs them (an `AccountKeys` fits). */
export type Sender = Pick<AccountKeys, 'userId' | 'signPk'>;

/**
 * Check what the instance says a message goes to against what the sender
 * chose and what this browser verified (the section comment). Throws a
 * `RecipientError` with a sentence for the person if anything is off.
 * `groupId` is the group the message is for (null outside one).
 */
export function checkRecipients(
	r: Recipients,
	sender: Sender,
	groupId: string | null,
	chosen: Chosen,
	trusted: Trusted
): CheckedRecipients {
	const me = sender.userId;
	const allies = new Map(trusted.allies.map((a) => [a.ally_id, a]));
	const inGroup = groupId !== null && chosen.audience !== 'join_request';
	const roster = inGroup ? trusted.roster : null;
	if (inGroup) {
		if (!roster || roster.next_seq === 0) {
			throw new RecipientError(
				"This group's member list hasn't been signed yet, so Faro can't check who would read this. It is signed when a facilitator opens the group."
			);
		}
		if (roster.group_id !== groupId || roster.instance_id !== r.instance_id) {
			throw new RecipientError(
				"The people the server named aren't from this group's member list. Nothing was sent."
			);
		}
	}
	const member = (id: string) =>
		roster && Object.hasOwn(roster.members, id) ? roster.members[id] : null;
	const named = chosen.audience === 'people' ? new Set(chosen.userIds) : null;
	const seen = new Set<string>();
	const out: CheckedRecipient[] = [];
	for (const p of r.recipients) {
		const name = p.display_name || 'Someone';
		if (seen.has(p.user_id)) {
			throw new RecipientError(`The server listed ${name} twice. Nothing was sent.`);
		}
		seen.add(p.user_id);
		if (p.user_id === me) continue;
		const allyKey = allies.get(p.user_id) ?? null;
		const m = member(p.user_id);
		const isChosen =
			chosen.audience === 'allies'
				? allyKey !== null && (!inGroup || m !== null)
				: chosen.audience === 'facilitators'
					? m?.role === 'facilitator'
					: chosen.audience === 'people'
						? named!.has(p.user_id)
						: true;
		if (!isChosen) {
			throw new RecipientError(
				`The server added ${name}, who isn't someone you chose. Nothing was sent. Tell the person who runs this instance.`
			);
		}
		let trust: KeyTrust | null = null;
		const k = p.keys;
		if (k) {
			if (verifyAccountKeys(r.instance_id, p.user_id, k) !== null) {
				throw new RecipientError(
					`The keys the server gave for ${name} don't check out. Nothing was sent. Tell the person who runs this instance.`
				);
			}
			const verified =
				personStatus(
					r.instance_id,
					me,
					sender.signPk,
					p.user_id,
					k,
					endorsementOf(trusted.endorsements, me, p.user_id)
				) === 'verified';
			if (
				allyKey !== null &&
				sameKey(k.sign_pubkey, allyKey.sign_pubkey) &&
				sameKey(k.enc_pubkey, allyKey.enc_pubkey)
			) {
				trust = 'ally';
			} else if (verified) {
				trust = 'verified';
			} else if (
				m &&
				m.sign_pubkey &&
				sameKey(k.enc_pubkey, m.enc_pubkey) &&
				sameKey(k.sign_pubkey, m.sign_pubkey)
			) {
				trust = 'roster';
			} else if (
				allyKey === null &&
				!inGroup &&
				(chosen.audience === 'people' || chosen.audience === 'join_request')
			) {
				trust = 'unverified';
			} else {
				throw new RecipientError(
					allyKey !== null
						? `The keys the server gave for ${name} aren't the ones in your ally list. Nothing was sent.`
						: m
							? `${name}'s keys aren't the ones in this group's member list yet. Nothing was sent. Try again after a facilitator has opened the group.`
							: `${name} isn't in this group's member list yet, so their keys can't be checked. Nothing was sent. Try again after a facilitator has opened the group.`
				);
			}
		}
		out.push({ ...p, sender_ally: allyKey !== null, trust });
	}
	return {
		instance_id: r.instance_id,
		group_id: groupId,
		recipients: out,
		can_sign: r.can_sign,
		checked: true
	};
}

/** The people whose keys couldn't be checked ("not yet verified"). */
export function unverifiedRecipients(r: CheckedRecipients | null): CheckedRecipient[] {
	return r ? r.recipients.filter((p) => p.trust === 'unverified') : [];
}

/** The line shown before sealing to keys that couldn't be checked, or null. */
export function unverifiedLine(r: CheckedRecipients | null): string | null {
	const u = unverifiedRecipients(r);
	if (!u.length) return null;
	const names = u.map((p) => p.display_name).join(', ');
	return `The keys of ${names} aren't from your own ally list, people you verified or a group member list ${place.here} checked, so they're not yet verified.`;
}

/**
 * Seal and sign a message (or, with `text` null, a signed content-free
 * reach out) to everyone in `recipients` who has a key, and to yourself.
 */
export function composeMessage(
	keys: Pick<AccountKeys, 'userId' | 'signSeed' | 'encPk'>,
	recipients: CheckedRecipients,
	kind: GroupMessageKind,
	groupId: string | null,
	text: string | null,
	now = Date.now(),
	/** A reply's check-in, or the feed item an explanation explains. */
	parentId?: string
): SealedGroupMessage {
	if (recipients.checked !== true || recipients.group_id !== groupId) {
		throw new RecipientError('The recipients were not checked for this message.');
	}
	const to = sealable(recipients).filter((p) => p.user_id !== keys.userId);
	if (to.length === 0) throw new Error('Nobody you chose can read a message yet.');
	return sealGroupMessage(
		keys.signSeed,
		keys.encPk,
		{
			instance_id: recipients.instance_id,
			group_id: groupId,
			item_id: newItemId(),
			kind,
			author_id: keys.userId,
			issued_at_ms: now,
			recipients: to.map((p) => ({ user_id: p.user_id, enc_pubkey: p.keys!.enc_pubkey })),
			...(parentId ? { parent_id: parentId } : {})
		},
		text
	);
}

/**
 * Seal and sign a reach out to the whole group with its current epoch key
 * (groups of 32 or fewer). It names nobody: whoever is in the group reads it.
 */
export function composeGroupReachOut(
	keys: Pick<AccountKeys, 'userId' | 'signSeed'>,
	instanceId: string,
	groupId: string,
	epoch: number,
	epochKey: Uint8Array,
	text: string | null,
	now = Date.now()
): SealedGroupMessage {
	if (text !== null && (!text.trim() || noteLength(text) > MAX_NOTE_CHARS)) {
		throw new Error(`A message is 1 to ${MAX_NOTE_CHARS} characters.`);
	}
	return sealGroupMessageToEpoch(
		keys.signSeed,
		epochKey,
		{
			instance_id: instanceId,
			group_id: groupId,
			item_id: newItemId(),
			kind: 'reach_out',
			author_id: keys.userId,
			issued_at_ms: now,
			recipients: [],
			epoch
		},
		text === null ? null : new TextEncoder().encode(JSON.stringify({ text }))
	);
}

// ---- Reading -------------------------------------------------------------------

export interface ReadResult {
	/**
	 * `ok`: checked (and opened, if it has text). `invalid`: it doesn't
	 * check out and isn't shown. `locked`: unlock your keys to read it.
	 * `unreadable`: it checks out but none of your keys opens it.
	 */
	status: 'ok' | 'invalid' | 'locked' | 'unreadable';
	text: string | null;
	/** Whether the author is verified for you (§5.2): `changed` if they replaced their keys since. */
	verified: Verification;
	/** Why it was refused, for the console. */
	reason?: string;
}

/** What is unlocked: your keys, and for a whole-group message the key of its epoch. */
export interface ReadKeys {
	keys?: AccountKeys | null;
	/** The group key of the message's epoch (`currentEpochKey`), once opened. */
	epochKey?: Uint8Array | null;
	/** Your endorsements (endorsements.svelte.ts), to say whether the author is verified. */
	endorsements?: readonly Signed<PersonEndorsement>[] | null;
}

export interface ReadBytes {
	status: ReadResult['status'];
	bytes: Uint8Array | null;
	verified: Verification;
	reason?: string;
}

/** `ReadResult.reason` when a group message's author isn't in the group's verified roster. */
export const NOT_IN_ROSTER = `the author isn't in the group's member list ${place.here} checked`;

/**
 * Check a served message and open its body as `me`, without parsing it:
 * the shared core of reach outs, notes, check-ins and replies. `instanceId`,
 * when known, must be the one it names; `groupId`, when known, the group.
 * A whole-group message (`epoch` set) is for anyone in the group, and opens
 * with `keys.epochKey`; without it the result is `locked`.
 *
 * The instance serves the author's signing key with the message. With
 * `roster` (the group's roster as this browser verified it), a message in
 * that group is accepted only if its author is in the roster with that
 * signing key, so the instance can't sign one in a participant's name with
 * a key of its own (GROUPS.md §10.3 item 6). A join request's note is the
 * exception: its author isn't in the group yet. Until a group's roster has
 * its first entry there is nothing to check against.
 */
export function readSealed(
	view: MessageView,
	me: string,
	keys: ReadKeys,
	instanceId?: string | null,
	/** Who the page says wrote it (the reach out's sender, the proposer). */
	expectedAuthor?: string | null,
	groupId?: string | null,
	roster?: RosterState | null
): ReadBytes {
	const refuse = (reason: string): ReadBytes => ({
		status: 'invalid',
		bytes: null,
		verified: 'unverified',
		reason
	});
	const m = view?.message;
	if (!m || !view.author) return refuse('no message');
	const authorKey = view.author.keys?.sign_pubkey;
	if (!authorKey) return refuse('the author has no signing key');
	let pk: Uint8Array;
	try {
		pk = unb64Fixed(authorKey, 32);
	} catch {
		return refuse('malformed signing key');
	}
	const bad = verifyGroupMessage(pk, { message: m, body: view.body ?? null });
	if (bad) return refuse(bad);
	if (m.item_id !== view.id) return refuse('it is not the message asked for');
	if (m.author_id !== view.author.user_id) return refuse('it names another author');
	if (expectedAuthor && m.author_id !== expectedAuthor) return refuse('it is from someone else');
	if (m.kind !== view.kind) return refuse('it is another kind of message');
	if (instanceId && m.instance_id !== instanceId) return refuse('it is for another instance');
	if (groupId && m.group_id !== groupId) return refuse('it is for another group');
	if (roster && m.group_id && m.kind !== 'join_request_note') {
		if (roster.group_id !== m.group_id || roster.instance_id !== m.instance_id) {
			return refuse("the member list is another group's");
		}
		if (roster.next_seq > 0) {
			const a = Object.hasOwn(roster.members, m.author_id) ? roster.members[m.author_id] : null;
			if (!a) return refuse(NOT_IN_ROSTER);
			if (!a.sign_pubkey || !sameKey(a.sign_pubkey, authorKey)) {
				return refuse("the author's signing key isn't the one in the group's member list");
			}
		}
	}
	const wholeGroup = m.epoch != null;
	if (!wholeGroup && m.author_id !== me && !m.recipients.some((r) => r.user_id === me)) {
		return refuse('it is not addressed to you');
	}
	const own = keys.keys && keys.keys.userId === me ? keys.keys : null;
	const verified: Verification = !own
		? 'unverified'
		: m.author_id === me
			? equal(own.signPk, pk)
				? 'verified'
				: 'unverified'
			: verificationOf(
					personStatus(
						m.instance_id,
						me,
						own.signPk,
						m.author_id,
						view.author.keys,
						endorsementOf(keys.endorsements, me, m.author_id)
					)
				);
	if (!view.body) return { status: 'ok', bytes: null, verified };
	const sealed = { message: m, body: view.body };
	if (wholeGroup) {
		if (!keys.epochKey) return { status: 'locked', bytes: null, verified };
		try {
			return { status: 'ok', bytes: openGroupMessageWithEpoch(sealed, keys.epochKey), verified };
		} catch {
			return { status: 'unreadable', bytes: null, verified };
		}
	}
	if (!own) return { status: 'locked', bytes: null, verified };
	try {
		return { status: 'ok', bytes: openGroupMessageBytes(sealed, me, own.encSecret), verified };
	} catch {
		// Not sealed to this key (a DecryptError).
		return { status: 'unreadable', bytes: null, verified };
	}
}

/** [`readSealed`] for a body that is a text (reach outs and notes). */
export function readMessage(
	view: MessageView,
	me: string,
	keys: ReadKeys,
	instanceId?: string | null,
	expectedAuthor?: string | null,
	groupId?: string | null,
	roster?: RosterState | null
): ReadResult {
	const r = readSealed(view, me, keys, instanceId, expectedAuthor, groupId, roster);
	if (r.status !== 'ok') {
		return { status: r.status, text: null, verified: r.verified, reason: r.reason };
	}
	try {
		return { status: 'ok', text: r.bytes ? messageText(r.bytes) : null, verified: r.verified };
	} catch {
		return { status: 'unreadable', text: null, verified: r.verified };
	}
}

// ---- The home page's list ---------------------------------------------------------

/**
 * What a signature says about a message's author, for the mark the pages
 * show: `own` is a message you signed yourself.
 */
export type SignatureMark = Verification | 'own';

/** How long a reach out stays on the home page: it asks to talk soon. */
export const REACH_OUT_SHOWN_MS = 7 * 24 * 3600 * 1000;

/**
 * Whether a reach out is still listed on the home page: until it is a week
 * old or the person dismisses it. The instance keeps it for as long as its
 * alerts (GROUPS.md §18), and "earlier reach outs" on the page shows the
 * rest.
 */
export function shownOnHome(
	r: { id: string; created_at_ms: number },
	now: number,
	dismissed: ReadonlySet<string>
): boolean {
	return !dismissed.has(r.id) && now - r.created_at_ms < REACH_OUT_SHOWN_MS;
}

const dismissedKey = (userId: string) => `faro.reach-outs-dismissed.v1.${userId}`;

/** The reach outs `userId` dismissed, in this browser (or this account in Faro Ally) only. */
export function loadDismissed(userId: string, store: Storage | null = localStore()): Set<string> {
	try {
		const v: unknown = JSON.parse(store?.getItem(dismissedKey(userId)) ?? 'null');
		return new Set(Array.isArray(v) ? v.filter((x): x is string => typeof x === 'string') : []);
	} catch {
		return new Set();
	}
}

/**
 * Remember what `userId` dismissed. Only ids the instance still `serves`
 * are kept, so the note never outlives the reach outs it is about.
 */
export function saveDismissed(
	userId: string,
	dismissed: ReadonlySet<string>,
	served: Iterable<string>,
	store: Storage | null = localStore()
) {
	const kept = [...new Set(served)].filter((id) => dismissed.has(id));
	try {
		store?.setItem(dismissedKey(userId), JSON.stringify(kept));
	} catch {
		// Storage is off: it is dismissed until the page is loaded again.
	}
}

// ---- Wording -------------------------------------------------------------------

export const UNVERIFIED_LINE = "Sent through the server. Can't be verified.";

/** "Jo and 2 others said they'll call." for the people a reach out went to. */
export function othersLine(counts: { call: number; here: number }): string | null {
	const parts: string[] = [];
	if (counts.call) {
		parts.push(
			`${counts.call} ${counts.call === 1 ? 'person said they' : 'people said they'}'ll call`
		);
	}
	if (counts.here) {
		parts.push(`${counts.here} ${counts.here === 1 ? 'person is' : 'people are'} there for them`);
	}
	return parts.length ? `Someone answered: ${parts.join(', and ')}.` : null;
}

export function answerLabel(a: Answer): string {
	return a === 'call' ? "I'll call" : "I'm here";
}

const MESSAGES: Record<string, string> = {
	no_recipients: 'There is nobody to send this to yet. Choose other people.',
	too_many_recipients: `A reach out can go to at most ${MAX_NAMED} people.`,
	invalid_recipients: `Choose 1 to ${MAX_NAMED} people.`,
	cannot_reach_self: "You can't reach out to yourself.",
	keys_required: 'Signing a message needs your keys. You can set them up under "Your keys".',
	bad_signature: "The message couldn't be signed with your key. Unlock your keys and try again.",
	stale_recipient_key: "Someone's key changed. Try again.",
	clock_skew: "Your computer's clock seems to be off. Check it and try again.",
	invalid_message: "The message couldn't be sent as written. Try again.",
	message_exists: 'That message was already sent.',
	group_archived: 'This group was closed.',
	group_too_large:
		'A reach out to the whole group is only for groups of 32 people or fewer. Choose your allies, the facilitators or people by name.',
	posting_paused: 'Waiting for a facilitator to update the group. Choose people by name for now.',
	group_key_missing:
		"This group's encryption isn't set up yet. It is set up when a facilitator opens the group.",
	stale_epoch: "The group's key changed while you were writing. Try again."
};

/** A sentence for a reach-out API error, or null when there is no special wording. */
export function reachOutErrorMessage(code: string, status: number): string | null {
	if (status === 429) return 'You can reach out 3 times an hour. Try again a little later.';
	return MESSAGES[code] ?? null;
}
