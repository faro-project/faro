//! What is decided about a Wayland desktop without a backend of its own,
//! apart from asking it: which way to its screens there is, and what a
//! picture it announces may look like.

use crate::pixels::PixelLayout;

/// The largest picture read, on a side.
pub const MAX_SIDE: u32 = 16_384;
/// The most bytes of one picture: an 8K screen takes half of it.
pub const MAX_IMAGE_BYTES: usize = 256 * 1024 * 1024;

/// What of interest a compositor offers.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Offered {
    /// `wl_shm`: memory of the agent's to draw into. Without it neither way
    /// can be gone.
    pub memory: bool,
    /// `ext_image_copy_capture_manager_v1`.
    pub image_copy: bool,
    /// `ext_output_image_capture_source_manager_v1`, which the former needs
    /// to be told of a screen.
    pub output_source: bool,
    /// `zwlr_screencopy_manager_v1`.
    pub screencopy: bool,
}

/// How a compositor gives a program its screens.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Way {
    /// `ext-image-copy-capture-v1`, the newer one.
    ImageCopy,
    /// `wlr-screencopy-unstable-v1`.
    Screencopy,
}

impl Offered {
    /// The way to take. `None`: the compositor has none, and the desktop's
    /// screen-cast portal is what is left. The compositor's name has no part
    /// in it.
    pub fn way(self) -> Option<Way> {
        match self {
            Offered { memory: false, .. } => None,
            Offered {
                image_copy: true,
                output_source: true,
                ..
            } => Some(Way::ImageCopy),
            Offered {
                screencopy: true, ..
            } => Some(Way::Screencopy),
            _ => None,
        }
    }
}

/// The layout of a `wl_shm` format: 0 and 1, or a DRM format's four letters,
/// which give the channels from the highest bit down, in little-endian
/// words. `None` for one Faro doesn't read.
pub fn layout(format: u32) -> Option<PixelLayout> {
    const fn drm(letters: &[u8; 4]) -> u32 {
        u32::from_le_bytes(*letters)
    }
    const AR24: u32 = drm(b"AR24");
    const XR24: u32 = drm(b"XR24");
    const AB24: u32 = drm(b"AB24");
    const XB24: u32 = drm(b"XB24");
    const RA24: u32 = drm(b"RA24");
    const RX24: u32 = drm(b"RX24");
    const BA24: u32 = drm(b"BA24");
    const BX24: u32 = drm(b"BX24");
    const AR30: u32 = drm(b"AR30");
    const XR30: u32 = drm(b"XR30");
    const AB30: u32 = drm(b"AB30");
    const XB30: u32 = drm(b"XB30");
    const RG24: u32 = drm(b"RG24");
    const BG24: u32 = drm(b"BG24");
    const RG16: u32 = drm(b"RG16");
    let (bits, red, green, blue) = match format {
        0 | 1 | AR24 | XR24 => (32, 0x00ff_0000, 0x0000_ff00, 0x0000_00ff),
        AB24 | XB24 => (32, 0x0000_00ff, 0x0000_ff00, 0x00ff_0000),
        RA24 | RX24 => (32, 0xff00_0000, 0x00ff_0000, 0x0000_ff00),
        BA24 | BX24 => (32, 0x0000_ff00, 0x00ff_0000, 0xff00_0000),
        AR30 | XR30 => (32, 0x3ff0_0000, 0x000f_fc00, 0x0000_03ff),
        AB30 | XB30 => (32, 0x0000_03ff, 0x000f_fc00, 0x3ff0_0000),
        RG24 => (24, 0x00ff_0000, 0x0000_ff00, 0x0000_00ff),
        BG24 => (24, 0x0000_00ff, 0x0000_ff00, 0x00ff_0000),
        RG16 => (16, 0xf800, 0x07e0, 0x001f),
        _ => return None,
    };
    PixelLayout::new(bits, false, red, green, blue)
}

/// A picture as it is about to be drawn into the agent's memory.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Image {
    pub width: u32,
    pub height: u32,
    /// Bytes from one row to the next.
    pub stride: u32,
    /// A `wl_shm` format.
    pub format: u32,
}

impl Image {
    /// One with rows of the usual length, where the program may choose it.
    pub fn packed(width: u32, height: u32, format: u32) -> Option<Image> {
        let bytes = u32::try_from(layout(format)?.bytes_per_pixel()).ok()?;
        // Rows begin at a multiple of four bytes, as pixman wants them.
        let stride = width.checked_mul(bytes)?.checked_next_multiple_of(4)?;
        Some(Image {
            width,
            height,
            stride,
            format,
        })
    }

    /// Its layout and how much memory it needs, once its numbers have been
    /// checked: they are the compositor's.
    pub fn checked(&self) -> Result<(PixelLayout, usize), &'static str> {
        let sides = [self.width, self.height];
        if sides.contains(&0) || sides.iter().any(|s| *s > MAX_SIDE) {
            return Err("the picture's size is not one Faro reads");
        }
        let layout = layout(self.format).ok_or("the picture's format is not one Faro reads")?;
        let row = self.stride as usize;
        if row < self.width as usize * layout.bytes_per_pixel() {
            return Err("the picture's rows are shorter than the picture");
        }
        row.checked_mul(self.height as usize)
            .filter(|n| *n <= MAX_IMAGE_BYTES)
            .map(|n| (layout, n))
            .ok_or("the picture is too large")
    }
}

/// A display id for each position, in order: the same as the portal's
/// ([`crate::portal::proto::position_id`]), so that a screen keeps its id for
/// as long as it stays where it is. Never 0, no two the same.
pub fn display_ids(positions: &[(i32, i32)]) -> Vec<u32> {
    let mut ids: Vec<u32> = Vec::with_capacity(positions.len());
    for p in positions {
        let mut id = crate::portal::proto::position_id(*p);
        while ids.contains(&id) {
            id = id.wrapping_add(1).max(1);
        }
        ids.push(id);
    }
    ids
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_way_is_what_is_offered() {
        let all = Offered {
            memory: true,
            image_copy: true,
            output_source: true,
            screencopy: true,
        };
        assert_eq!(all.way(), Some(Way::ImageCopy));
        // Windows alone can be captured, not screens.
        let no_source = Offered {
            output_source: false,
            ..all
        };
        assert_eq!(no_source.way(), Some(Way::Screencopy));
        let old = Offered {
            image_copy: false,
            ..all
        };
        assert_eq!(old.way(), Some(Way::Screencopy));
        let none = Offered {
            screencopy: false,
            ..no_source
        };
        assert_eq!(none.way(), None);
        let no_memory = Offered {
            memory: false,
            ..all
        };
        assert_eq!(no_memory.way(), None);
        assert_eq!(Offered::default().way(), None);
    }

    #[test]
    fn a_pictures_numbers_are_checked() {
        let ok = Image::packed(1366, 768, 1).unwrap();
        assert_eq!(ok.stride, 5464);
        assert_eq!(ok.checked().unwrap().1, 5464 * 768);
        for bad in [
            Image { width: 0, ..ok },
            Image { height: 0, ..ok },
            Image {
                width: 20_000,
                ..ok
            },
            Image { stride: 5463, ..ok },
            Image {
                stride: u32::MAX,
                ..ok
            },
            Image { format: 7, ..ok },
        ] {
            assert!(bad.checked().is_err(), "{bad:?}");
        }
        let three = Image::packed(5, 2, u32::from_le_bytes(*b"RG24")).unwrap();
        assert_eq!(three.stride, 16);
        assert_eq!(Image::packed(5, 2, u32::from_le_bytes(*b"NV12")), None);
    }

    /// One red pixel in each format, as a graphics card writes it.
    #[test]
    fn formats_are_read_as_drm_names_them() {
        let red = |f: &[u8; 4], px: &[u8]| {
            let format = u32::from_le_bytes(*f);
            let s = crate::pixels::downscale(px, px.len(), 1, 1, &layout(format).unwrap(), 8);
            assert_eq!(&s.unwrap().rgba[..], [255, 0, 0, 255], "{f:?}");
        };
        red(b"XR24", &[0, 0, 255, 0]);
        red(b"XB24", &[255, 0, 0, 0]);
        red(b"RX24", &[0, 0, 0, 255]);
        red(b"BX24", &[0, 255, 0, 0]);
        red(b"RG24", &[0, 0, 255]);
        red(b"BG24", &[255, 0, 0]);
        red(b"RG16", &[0, 0xf8]);
        red(b"XR30", &(0x3ffu32 << 20).to_le_bytes());
        red(b"XB30", &0x3ffu32.to_le_bytes());
    }

    #[test]
    fn mirrored_screens_have_two_ids() {
        let ids = display_ids(&[(0, 0), (0, 0), (1920, 0)]);
        assert_eq!(ids[0], crate::portal::proto::position_id((0, 0)));
        assert_ne!(ids[0], ids[1]);
        assert_eq!(ids[2], crate::portal::proto::position_id((1920, 0)));
    }
}
