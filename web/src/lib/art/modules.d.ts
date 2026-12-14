// The picture manifest as TypeScript sees it (`$art` is a Vite alias for
// assets/art, vite.config.ts).
declare module '$art/engravings/manifest.json' {
	const manifest: {
		licence: string;
		licence_note: string;
		width: number;
		height: number;
		works: {
			id: string;
			file: string;
			title: string;
			artist: string;
			date: string;
			medium: string;
			collection: string;
			accession: string;
			credit_line: string;
			source: string;
			depicts_christ: boolean;
			alt: string;
		}[];
	};
	export default manifest;
}
