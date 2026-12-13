import assert from 'node:assert/strict';
import { test } from 'node:test';
import { navMotion, type NavChange } from './nav-motion.ts';

/** A change between two addresses (path and query), as a link makes it. */
function change(from: string | null, to: string | null, more: Partial<NavChange> = {}): NavChange {
	const url = (s: string | null) => {
		if (s === null) return null;
		const [pathname, search = ''] = s.split('?');
		return { pathname, search: search && `?${search}` };
	};
	return { from: url(from), to: url(to), type: 'link', ...more };
}

test('going to another section cross-fades', () => {
	assert.equal(navMotion(change('/', '/supporting')), 'fade');
	assert.equal(navMotion(change('/supporting', '/groups')), 'fade');
	assert.equal(navMotion(change('/groups', '/')), 'fade');
	// Home is a section, not the parent of every page.
	assert.equal(navMotion(change('/', '/supporting/member?id=usr_1')), 'fade');
	// Names that only start alike are not parent and child.
	assert.equal(navMotion(change('/group-invite', '/groups')), 'fade');
	assert.equal(navMotion(change('/app', '/approve')), 'fade');
});

test('going into a page moves forward, and out of it back', () => {
	assert.equal(navMotion(change('/supporting', '/supporting/member?id=usr_1')), 'forward');
	assert.equal(navMotion(change('/supporting/member?id=usr_1', '/supporting')), 'back');
	assert.equal(navMotion(change('/groups', '/groups/view?id=grp_1')), 'forward');
	assert.equal(navMotion(change('/app', '/app/add')), 'forward');
	assert.equal(navMotion(change('/app/add?account=acct_1', '/app')), 'back');
});

test('history decides for the back and forward buttons', () => {
	const back = { type: 'popstate', delta: -1 };
	const forward = { type: 'popstate', delta: 1 };
	assert.equal(navMotion(change('/groups', '/supporting', back)), 'back');
	assert.equal(navMotion(change('/supporting/member?id=usr_1', '/supporting', back)), 'back');
	assert.equal(navMotion(change('/supporting', '/supporting/member?id=usr_1', forward)), 'forward');
	// Further back than one step is still back.
	assert.equal(navMotion(change('/settings', '/', { type: 'popstate', delta: -3 })), 'back');
	// Without a direction, the addresses decide as for a link.
	assert.equal(
		navMotion(change('/supporting/member', '/supporting', { type: 'popstate' })),
		'back'
	);
});

test('nothing moves within one page, at the start or on the way out', () => {
	assert.equal(navMotion(change('/groups', '/groups')), null);
	assert.equal(
		navMotion(change('/supporting/member?id=usr_1', '/supporting/member?id=usr_1')),
		null
	);
	assert.equal(navMotion(change(null, '/')), null);
	assert.equal(navMotion(change('/', null)), null);
	// Another person's page is another page.
	assert.equal(
		navMotion(change('/supporting/member?id=usr_1', '/supporting/member?id=usr_2')),
		'fade'
	);
});

test('the base path and a trailing slash are not part of the page', () => {
	assert.equal(
		navMotion(change('/faro/supporting', '/faro/supporting/member'), '/faro'),
		'forward'
	);
	assert.equal(navMotion(change('/faro/', '/faro/supporting'), '/faro'), 'fade');
	assert.equal(navMotion(change('/faro', '/faro/supporting'), '/faro'), 'fade');
	assert.equal(navMotion(change('/supporting/', '/supporting')), null);
});
