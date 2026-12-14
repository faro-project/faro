// The "Words for your block screen" card's logic (docs/BLOCKING.md §9.1).
// Run with `npm test`.

import assert from 'node:assert/strict';
import { test } from 'node:test';
import {
	attribution,
	cardShown,
	draftOf,
	ownWordsCount,
	screenFromDraft,
	type ScreenDraft
} from './block-screen.ts';
import { issueBlockList, choiceOf } from './blocking.ts';
import { fromUtf8 } from './crypto/bytes.ts';
import { encPublicKey, newEncryptionSecret, newSigningSeed, signPublicKey } from './crypto/keys.ts';
import { blockListAad, validateBlockScreen } from './crypto/proto.ts';
import { openItem } from './crypto/seal.ts';

const T = ['BSB', 'WEB', 'KJV', 'DRC'];
const FOUND = {
	reference: '1 Corinthians 10:13',
	source: 'BSB',
	text: 'No temptation has seized you except what is common to man.'
};

function draft(over: Partial<ScreenDraft>): ScreenDraft {
	return { ...draftOf(null, T), on: true, ...over };
}

test('off signs no screen at all', () => {
	const d = draftOf(null, T);
	assert.equal(d.on, false);
	assert.equal(d.translation, 'BSB');
	assert.deepEqual(screenFromDraft(d), { ok: true, screen: null });
	// Off wins over whatever is still typed in the card.
	assert.deepEqual(screenFromDraft({ ...draft({ found: FOUND, art: 'engravings' }), on: false }), {
		ok: true,
		screen: null
	});

	// And the list it issues has no `screen` member.
	const signSeed = newSigningSeed();
	const encSecret = newEncryptionSecret();
	const keys = {
		userId: 'usr_member01',
		signSeed,
		signPk: signPublicKey(signSeed),
		encPk: encPublicKey(encSecret)
	};
	const r = screenFromDraft(d);
	assert.ok(r.ok);
	const issued = issueBlockList({
		keys,
		instanceId: 'inst_0123456789abcdef',
		prev: null,
		contents: choiceOf(null),
		screen: r.screen,
		devices: []
	});
	const pt = openItem(
		issued.sealed.item,
		blockListAad('inst_0123456789abcdef', 'usr_member01', 1),
		'usr_member01',
		encSecret
	);
	assert.ok(!('screen' in JSON.parse(fromUtf8(pt))));
});

test('a passage of Scripture signs the words, reference and source the lookup found', () => {
	const r = screenFromDraft(
		draft({ words: 'scripture', referenceInput: '1 cor 10 13', found: FOUND, art: 'none' })
	);
	assert.deepEqual(r, {
		ok: true,
		screen: { passage: FOUND.text, reference: FOUND.reference, source: 'BSB', art: 'none' }
	});
	// Nothing looked up, or looked up in another translation than the one picked.
	assert.match(
		(screenFromDraft(draft({ words: 'scripture' })) as { message: string }).message,
		/Look up a passage/
	);
	assert.match(
		(
			screenFromDraft(draft({ words: 'scripture', found: FOUND, translation: 'KJV' })) as {
				message: string;
			}
		).message,
		/Look up a passage/
	);
});

test('own words are cleaned to one line, counted and bounded', () => {
	const r = screenFromDraft(
		draft({
			words: 'own',
			ownWords: '  I am not\n alone in this.​ ',
			ownFrom: ' Me, in March ',
			art: 'engravings_no_christ'
		})
	);
	assert.deepEqual(r, {
		ok: true,
		screen: {
			passage: 'I am not alone in this.',
			reference: 'Me, in March',
			source: '',
			art: 'engravings_no_christ'
		}
	});
	assert.equal(ownWordsCount({ ownWords: ' a\n\nb ' }), 3);
	const long = screenFromDraft(draft({ words: 'own', ownWords: 'é'.repeat(601) }));
	assert.deepEqual(long, {
		ok: false,
		message: 'Your words are 601 characters, and the block screen shows 600 at most.'
	});
	assert.ok(screenFromDraft(draft({ words: 'own', ownWords: 'é'.repeat(600) })).ok);
	assert.match(
		(screenFromDraft(draft({ words: 'own', ownWords: '  \n ' })) as { message: string }).message,
		/Type the words/
	);
	assert.match(
		(
			screenFromDraft(draft({ words: 'own', ownWords: 'x', ownFrom: 'y'.repeat(81) })) as {
				message: string;
			}
		).message,
		/80 characters at most/
	);
});

test('a picture alone is a screen; nothing at all is not', () => {
	assert.deepEqual(screenFromDraft(draft({ words: 'none', art: 'engravings' })), {
		ok: true,
		screen: { passage: '', reference: '', source: '', art: 'engravings' }
	});
	assert.match(
		(screenFromDraft(draft({ words: 'none', art: 'none' })) as { message: string }).message,
		/Choose words or a picture/
	);
});

test('what the card signs passes the device’s validation', () => {
	for (const d of [
		draft({ words: 'scripture', found: FOUND, art: 'engravings' }),
		draft({ words: 'own', ownWords: 'Be still.\tKnow.', ownFrom: '', art: 'none' }),
		draft({ words: 'none', art: 'engravings_no_christ' })
	]) {
		const r = screenFromDraft(d);
		assert.ok(r.ok && r.screen);
		assert.equal(
			validateBlockScreen({
				instance_id: 'inst_a',
				member_id: 'usr_m',
				list_version: 2,
				list_hash: 'b3:' + '00'.repeat(32),
				...r.screen
			}),
			null
		);
	}
});

test('the card reads back what the latest list carries', () => {
	assert.deepEqual(draftOf({ passage: '', reference: '', source: '', art: 'none' }, T).on, false);
	const scripture = draftOf(
		{ passage: FOUND.text, reference: FOUND.reference, source: 'KJV', art: 'engravings' },
		T
	);
	assert.equal(scripture.words, 'scripture');
	assert.equal(scripture.translation, 'KJV');
	assert.deepEqual(scripture.found, { ...FOUND, source: 'KJV' });
	// Saving it unchanged signs the same choice.
	assert.deepEqual(screenFromDraft(scripture), {
		ok: true,
		screen: { passage: FOUND.text, reference: FOUND.reference, source: 'KJV', art: 'engravings' }
	});
	const own = draftOf({ passage: 'Mine.', reference: 'Me', source: '', art: 'none' }, T);
	assert.deepEqual([own.words, own.ownWords, own.ownFrom], ['own', 'Mine.', 'Me']);
	const pic = draftOf({ passage: '', reference: '', source: '', art: 'engravings' }, T);
	assert.deepEqual([pic.on, pic.words, pic.art], [true, 'none', 'engravings']);
	// A set this build doesn't know is kept, so saving doesn't drop it.
	assert.equal(
		draftOf({ passage: 'x', reference: '', source: '', art: 'icons_2' }, T).art,
		'icons_2'
	);
});

test('the attribution line and when the card shows', () => {
	assert.equal(attribution('1 Corinthians 10:13', 'BSB'), '1 Corinthians 10:13 · BSB');
	assert.equal(attribution('', 'BSB'), 'BSB');
	assert.equal(attribution('Me', ''), 'Me');
	assert.equal(attribution('', ''), '');
	const words = { passage: 'x', reference: '', source: '', art: 'none' };
	assert.equal(cardShown(true, null), true);
	assert.equal(cardShown(false, null), false);
	assert.equal(cardShown(false, words), true);
});
