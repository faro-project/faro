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
