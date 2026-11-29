// The check a blurred thumbnail passes before the feed shows it: the same
// rules as `BlurredThumbnail::new` in `faro-proto` (crates/faro-proto/src/
// body.rs), which every device and the Rust side apply. The shared vectors
// (`thumbnails` in crates/faro-crypto/tests/data/web-vectors.json) keep the
// two in step. The blur itself can't be checked here, only the shape, so no
// full-size frame fits in one.

import { unb64 } from '../crypto/bytes.ts';
import type { BlurredThumbnail } from '../types.ts';

/** Longest side of a thumbnail, in pixels (`MAX_THUMBNAIL_SIDE`). */
export const MAX_THUMBNAIL_SIDE = 320;
/** Largest PNG a thumbnail carries, in bytes (`MAX_THUMBNAIL_PNG`). */
export const MAX_THUMBNAIL_PNG = 512 * 1024;
/** Longest transform marker, in bytes (`MAX_THUMBNAIL_TRANSFORM`). */
export const MAX_THUMBNAIL_TRANSFORM = 32;

/** The PNG signature, then the IHDR chunk's length (13) and type. */
const PNG_HEAD = [
	0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0x00, 0x00, 0x00, 0x0d, 0x49, 0x48, 0x44, 0x52
];

const side = (n: number) => Number.isInteger(n) && n >= 1 && n <= MAX_THUMBNAIL_SIDE;

/**
 * The thumbnail's PNG bytes if it has the shape `BlurredThumbnail::new`
 * accepts, else `null`: each side 1 to 320 px, a transform of 1 to 32
 * printable ASCII characters, at most 512 KiB of PNG, and a PNG whose IHDR
 * (the chunk PNG requires first) names the same width and height.
 */
export function thumbnailPng(t: BlurredThumbnail): Uint8Array | null {
	if (!side(t.width) || !side(t.height)) return null;
	const tr = t.transform;
	if (typeof tr !== 'string' || tr.length < 1 || tr.length > MAX_THUMBNAIL_TRANSFORM) return null;
	for (let i = 0; i < tr.length; i++) {
		const c = tr.charCodeAt(i);
		if (c < 0x21 || c > 0x7e) return null;
	}
	let png: Uint8Array;
	try {
		png = unb64(t.png);
	} catch {
		return null;
	}
	if (png.length > MAX_THUMBNAIL_PNG || png.length < PNG_HEAD.length + 8) return null;
	if (PNG_HEAD.some((b, i) => png[i] !== b)) return null;
	const view = new DataView(png.buffer, png.byteOffset, png.byteLength);
	const at = PNG_HEAD.length;
	if (view.getUint32(at) !== t.width || view.getUint32(at + 4) !== t.height) return null;
	return png;
}
