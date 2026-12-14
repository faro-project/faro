//! The day's picture for the block screen (docs/BLOCKING.md §9.1), decoded
//! from its bundled JPEG into the 32-bit BGRA rows a GDI device-independent
//! bitmap takes. Compiled on every OS, so its tests run anywhere.
//!
//! Decoded in Rust (`zune-jpeg`, which the server already uses for the
//! JPEGs it is sent), not with the Windows Imaging Component: WIC finds its
//! factory and its codecs by COM registration, which is looked up in the
//! member's own registry hive first, so it would load whatever DLL the
//! member registered there into the agent (`crate::harden`, "COM is the
//! main such way in"). The pictures are Faro's own, compiled in.

use zune_jpeg::zune_core::bytestream::ZCursor;
use zune_jpeg::zune_core::colorspace::ColorSpace;
use zune_jpeg::zune_core::options::DecoderOptions;
use zune_jpeg::JpegDecoder;

/// The largest picture decoded, a side. Every bundled picture is 720 by 960.
const MAX_SIDE: usize = 4096;

/// A decoded picture: `width` by `height`, top row first, 4 bytes a pixel
/// (blue, green, red, 255), as a top-down 32-bit DIB.
#[derive(Clone, PartialEq, Eq)]
pub struct Picture {
    pub width: usize,
    pub height: usize,
    pub bgra: Vec<u8>,
}

impl std::fmt::Debug for Picture {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Picture")
            .field("width", &self.width)
            .field("height", &self.height)
            .finish_non_exhaustive()
    }
}

/// `jpeg` decoded, or `None` when it isn't a JPEG this can read.
pub fn decode(jpeg: &[u8]) -> Option<Picture> {
    let options = DecoderOptions::default()
        .jpeg_set_out_colorspace(ColorSpace::BGRA)
        .set_max_width(MAX_SIDE)
        .set_max_height(MAX_SIDE);
    let mut decoder = JpegDecoder::new_with_options(ZCursor::new(jpeg), options);
    let bgra = decoder.decode().ok()?;
    let (width, height) = decoder.dimensions()?;
    (width > 0 && height > 0 && bgra.len() == width * height * 4).then_some(Picture {
        width,
        height,
        bgra,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Every bundled picture decodes at its size, opaque.
    #[test]
    fn every_bundled_picture_decodes() {
        let works = faro_art::works();
        assert!(!works.is_empty());
        for w in works {
            let p = decode(w.jpeg).unwrap_or_else(|| panic!("{} decodes", w.id));
            assert_eq!(
                (p.width, p.height),
                (faro_art::WIDTH as usize, faro_art::HEIGHT as usize),
                "{}",
                w.id
            );
            assert!(
                p.bgra.as_chunks::<4>().0.iter().all(|px| px[3] == 255),
                "{}",
                w.id
            );
        }
    }

    /// The pictures are amber on graphite: more red than blue, so the
    /// channels are in the order a DIB wants (blue first).
    #[test]
    fn the_channels_are_blue_green_red() {
        let w = &faro_art::works()[0];
        let p = decode(w.jpeg).unwrap();
        let (mut blue, mut red) = (0u64, 0u64);
        for px in p.bgra.as_chunks::<4>().0 {
            blue += u64::from(px[0]);
            red += u64::from(px[2]);
        }
        assert!(red > blue, "red {red}, blue {blue}");
    }

    #[test]
    fn what_isnt_a_jpeg_is_nothing() {
        assert_eq!(decode(b""), None);
        assert_eq!(decode(b"not a picture"), None);
        // Cut off before the frame header. (A JPEG cut short after it
        // decodes, grey where the data ran out: the pictures are bundled.)
        let w = &faro_art::works()[0];
        assert_eq!(decode(&w.jpeg[..20]), None);
    }
}
