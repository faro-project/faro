import assert from 'node:assert/strict';
import { test } from 'node:test';
import { adventSunday, churchDay, dayNumber, easter, localDay } from './church-year.ts';

const day = (year: number, month: number, d: number) => ({ year, month, day: d });
const label = (year: number, month: number, d: number) => churchDay(day(year, month, d)).label;

test('Easter Day falls where the almanacs put it', () => {
	const known: [number, number, number][] = [
		[1961, 4, 2],
		[2000, 4, 23],
		[2008, 3, 23],
		[2011, 4, 24],
		[2019, 4, 21],
		[2024, 3, 31],
		[2025, 4, 20],
		[2026, 4, 5],
		[2027, 3, 28],
		[2028, 4, 16],
		[2038, 4, 25]
	];
	for (const [y, m, d] of known) assert.deepEqual(easter(y), day(y, m, d), `${y}`);
});

test('Advent begins on the fourth Sunday before Christmas', () => {
	assert.deepEqual(adventSunday(2026), day(2026, 11, 29));
	assert.deepEqual(adventSunday(2027), day(2027, 11, 28));
	// The earliest and the latest it can be.
	assert.deepEqual(adventSunday(2022), day(2022, 11, 27));
	assert.deepEqual(adventSunday(2023), day(2023, 12, 3));
});

test('a day of Advent is named by its week', () => {
	assert.equal(label(2026, 11, 28), null);
	assert.equal(label(2026, 11, 29), 'First week of Advent');
	assert.equal(label(2026, 12, 5), 'First week of Advent');
	assert.equal(label(2026, 12, 13), 'Third week of Advent');
	assert.equal(label(2026, 12, 14), 'Third week of Advent');
	assert.equal(label(2026, 12, 23), 'Fourth week of Advent');
	assert.equal(label(2026, 12, 24), 'Christmas Eve');
	// In 2023 the fourth Sunday of Advent was Christmas Eve itself.
	assert.equal(label(2023, 12, 24), 'Christmas Eve');
});

test('Christmas runs for twelve days and ends at Epiphany', () => {
	assert.equal(label(2026, 12, 25), 'Christmas Day');
	assert.equal(label(2026, 12, 26), 'Christmas');
	assert.equal(label(2027, 1, 5), 'Christmas');
	assert.equal(label(2027, 1, 6), 'Epiphany');
	assert.equal(label(2027, 1, 7), null);
	// The days count on across the new year.
	assert.equal(churchDay(day(2026, 12, 31)).dayOfSeason, 6);
	assert.equal(churchDay(day(2027, 1, 1)).dayOfSeason, 7);
});

test('Lent, Holy Week and Easter hang on Easter Day', () => {
	// Easter 2026 is 5 April.
	assert.equal(label(2026, 2, 17), null);
	assert.equal(label(2026, 2, 18), 'Ash Wednesday');
	assert.equal(label(2026, 2, 19), 'Lent');
	assert.equal(label(2026, 2, 22), 'First week of Lent');
	assert.equal(label(2026, 3, 22), 'Fifth week of Lent');
	assert.equal(label(2026, 3, 28), 'Fifth week of Lent');
	assert.equal(label(2026, 3, 29), 'Palm Sunday');
	assert.equal(label(2026, 3, 30), 'Holy Week');
	assert.equal(label(2026, 4, 2), 'Maundy Thursday');
	assert.equal(label(2026, 4, 3), 'Good Friday');
	assert.equal(label(2026, 4, 4), 'Holy Saturday');
	assert.equal(label(2026, 4, 5), 'Easter Day');
	assert.equal(label(2026, 4, 6), 'Easter week');
	assert.equal(label(2026, 4, 12), 'Second week of Easter');
	assert.equal(label(2026, 5, 14), 'Ascension Day');
	assert.equal(label(2026, 5, 17), 'Seventh week of Easter');
	assert.equal(label(2026, 5, 24), 'Pentecost');
	assert.equal(label(2026, 5, 25), null);
});

test('every day of a year has a season, and the feasts fall once each', () => {
	for (const year of [2024, 2026, 2027, 2038]) {
		const feasts: string[] = [];
		const start = dayNumber(day(year, 1, 1));
		const end = dayNumber(day(year + 1, 1, 1));
		for (let n = start; n < end; n++) {
			const d = new Date(n * 86_400_000);
			const c = churchDay(day(year, d.getUTCMonth() + 1, d.getUTCDate()));
			assert.ok(c.dayOfSeason >= 0, `${year} ${n}`);
			assert.equal(c.label === null, c.season === 'ordinary');
			if (c.feast) feasts.push(c.feast);
		}
		assert.deepEqual(feasts, [
			'epiphany',
			'ash_wednesday',
			'palm_sunday',
			'maundy_thursday',
			'good_friday',
			'holy_saturday',
			'easter_day',
			'ascension_day',
			'pentecost',
			'christmas_eve',
			'christmas_day'
		]);
	}
});

test('the day is the one on the clock, whatever the hour', () => {
	assert.deepEqual(localDay(new Date(2026, 11, 14, 0, 0, 1)), day(2026, 12, 14));
	assert.deepEqual(localDay(new Date(2026, 11, 14, 23, 59, 59)), day(2026, 12, 14));
	assert.equal(dayNumber(day(1970, 1, 2)), 1);
	assert.equal(dayNumber(day(2026, 12, 15)) - dayNumber(day(2026, 12, 14)), 1);
});
