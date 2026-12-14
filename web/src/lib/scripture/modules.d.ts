// The Scripture index as TypeScript sees it (`$scripture` is a Vite alias for
// assets/scripture, vite.config.ts).
declare module '$scripture/index.json' {
	const index: {
		books: { code: string; name: string }[];
		translations: {
			id: string;
			name: string;
			licence: string;
			chapters: Record<string, number>;
		}[];
	};
	export default index;
}

// The passages Home shows, one a day (src/lib/daily/passages.ts).
declare module '$scripture/daily.json' {
	const pack: unknown;
	export default pack;
}
