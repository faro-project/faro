// What the pages remember, in the app: one account's store, held in memory
// so pages can read it synchronously as they read localStorage, and written
// through to the core's file for that account (`store_set`). The core keeps
// it where clearing a web view's data can't reach it (docs/ALLY-APP.md
// §9.2), and nothing lands in the web view's own storage.
//
// Plain TypeScript, so Node tests can load it.

export type Persist = (account: string, key: string, value: string | null) => Promise<unknown>;

export class MemoryStore implements Storage {
	[name: string]: unknown;

	private data = new Map<string, string>();
	private current: string | null = null;
	private writes: Promise<void> = Promise.resolve();
	private readonly persist: Persist;

	constructor(persist: Persist) {
		this.persist = persist;
	}

	/** The account whose store this is, or null before one is loaded. */
	get account(): string | null {
		return this.current;
	}

	/** Show `account`'s store, as `store_load` answered; another account's is dropped. */
	load(account: string, entries: Record<string, unknown>) {
		this.current = account;
		this.data = new Map(
			Object.entries(entries).filter((e): e is [string, string] => typeof e[1] === 'string')
		);
	}

	/** Resolves once every write so far has reached the core (or failed). */
	flush(): Promise<void> {
		return this.writes;
	}

	private write(key: string, value: string | null) {
		const account = this.current;
		if (account === null) return;
		// One at a time, in order: two writes of one key must land as made.
		this.writes = this.writes
			.then(() => this.persist(account, key, value))
			.then(
				() => {},
				(e) => console.error('Faro Ally could not save a setting for this account', e)
			);
	}

	get length(): number {
		return this.data.size;
	}

	key(index: number): string | null {
		return [...this.data.keys()][index] ?? null;
	}

	getItem(key: string): string | null {
		return this.data.get(key) ?? null;
	}

	setItem(key: string, value: string) {
		const v = String(value);
		this.data.set(key, v);
		this.write(key, v);
	}

	removeItem(key: string) {
		if (!this.data.delete(key)) return;
		this.write(key, null);
	}

	clear() {
		for (const key of [...this.data.keys()]) this.removeItem(key);
	}
}
