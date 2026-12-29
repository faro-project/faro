//! From a screen's image bytes to a frame's pixels, for the backends that
//! read packed RGB: the X server's images ([`crate::x11`]) and the
//! compositor's PipeWire buffers ([`crate::pipewire`]).
//!
//! An X server returns the screen in its own layout (`ZPixmap`): a number
//! of bits for each pixel, a byte order, a padded row length, and three
//! masks that say where red, green and blue sit in a pixel. Nearly every
//! desktop is 32 bits a pixel, least significant byte first, with eight
//! bits a channel (blue, green, red, one unused byte), and that case is
//! read byte by byte. Anything else the masks can describe (16-bit 5-6-5,
//! 30-bit deep colour, a most-significant byte first server) goes through
//! the masks. PipeWire's packed formats (`BGRx`, `RGBx` and the like) are
//! the same thing with the masks known from the format's name.
//!
//! [`downscale`] reads those bytes once and writes the frame at its final
//! size, at most `max_side` on its longest side, as RGBA. So the only full
//! size copy of the screen is the one the display server wrote: the X11
//! capture wipes its own, and a PipeWire buffer is the compositor's.
//!
//! A Wayland compositor gives the picture of a monitor that stands on its
//! side as it sends it to the monitor, so lying down. [`Turn`] sets it
//! upright, after the scaling.

use faro_platform::fit_within;
use zeroize::Zeroizing;

/// Where one colour sits in a pixel.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Channel {
    shift: u32,
    bits: u32,
}

impl Channel {
    /// From the visual's mask, which must be one run of set bits, at most
    /// 16 of them.
    fn from_mask(mask: u32) -> Option<Channel> {
        if mask == 0 {
            return None;
        }
        let shift = mask.trailing_zeros();
        let bits = mask.count_ones();
        let run = (mask >> shift).wrapping_add(1).is_power_of_two();
        (run && bits <= 16).then_some(Channel { shift, bits })
    }

    /// The channel of `pixel`, as eight bits.
    fn get(self, pixel: u32) -> u8 {
        let max = (1u32 << self.bits) - 1;
        let v = (pixel >> self.shift) & max;
        if self.bits == 8 {
            v as u8
        } else {
            ((v * 255 + max / 2) / max) as u8
        }
    }
}

/// How the server lays out a pixel of the root window.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PixelLayout {
    bytes_per_pixel: usize,
    msb_first: bool,
    red: Channel,
    green: Channel,
    blue: Channel,
    /// The byte of each colour in a pixel, when every channel is one whole
    /// byte (the usual case).
    bytes: Option<[usize; 3]>,
}

impl PixelLayout {
    /// From the format of the root window's depth (`bits_per_pixel`), the
    /// server's image byte order and the root visual's masks. `None` for a
    /// layout Faro doesn't read: fewer than 16 or more than 32 bits a
    /// pixel, or masks that aren't runs of bits inside the pixel.
    pub fn new(
        bits_per_pixel: u8,
        msb_first: bool,
        red_mask: u32,
        green_mask: u32,
        blue_mask: u32,
    ) -> Option<PixelLayout> {
        let bytes_per_pixel = match bits_per_pixel {
            16 => 2,
            24 => 3,
            32 => 4,
            _ => return None,
        };
        let red = Channel::from_mask(red_mask)?;
        let green = Channel::from_mask(green_mask)?;
        let blue = Channel::from_mask(blue_mask)?;
        let channels = [red, green, blue];
        if channels
            .iter()
            .any(|c| c.shift + c.bits > u32::from(bits_per_pixel))
        {
            return None;
        }
        let whole_bytes = channels.iter().all(|c| c.bits == 8 && c.shift % 8 == 0);
        let bytes = whole_bytes.then(|| {
            channels.map(|c| {
                let from_low = (c.shift / 8) as usize;
                if msb_first {
                    bytes_per_pixel - 1 - from_low
                } else {
                    from_low
                }
            })
        });
        Some(PixelLayout {
            bytes_per_pixel,
            msb_first,
            red,
            green,
            blue,
            bytes,
        })
    }

    /// Bytes one pixel takes in a row.
    pub fn bytes_per_pixel(&self) -> usize {
        self.bytes_per_pixel
    }

    /// Red, green and blue of the pixel at the start of `px`, which holds
    /// at least [`Self::bytes_per_pixel`] bytes.
    #[inline]
    fn rgb(&self, px: &[u8]) -> [u8; 3] {
        if let Some([r, g, b]) = self.bytes {
            return [px[r], px[g], px[b]];
        }
        let mut pixel = 0u32;
        for (i, byte) in px.iter().take(self.bytes_per_pixel).enumerate() {
            let byte = u32::from(*byte);
            if self.msb_first {
                pixel = (pixel << 8) | byte;
            } else {
                pixel |= byte << (8 * i);
            }
        }
        [
            self.red.get(pixel),
            self.green.get(pixel),
            self.blue.get(pixel),
        ]
    }
}

/// Bytes in one row of an image `width` pixels wide: the pixels, padded to
/// a multiple of `scanline_pad` bits (8, 16 or 32), as the X protocol lays
/// out a `ZPixmap`. `None` for values the protocol doesn't allow.
pub fn row_bytes(width: u32, bits_per_pixel: u8, scanline_pad: u8) -> Option<usize> {
    if width == 0 || !matches!(scanline_pad, 8 | 16 | 32) || bits_per_pixel == 0 {
        return None;
    }
    let pad = u64::from(scanline_pad);
    let bits = u64::from(width) * u64::from(bits_per_pixel);
    let padded = bits.div_ceil(pad) * pad;
    usize::try_from(padded / 8).ok()
}

/// A frame's worth of pixels at its final size: RGBA, four bytes a pixel,
/// rows packed. Wiped when dropped.
pub struct Scaled {
    pub width: u32,
    pub height: u32,
    pub rgba: Zeroizing<Vec<u8>>,
}

/// How a picture was turned before it was handed over: a value of Wayland's
/// `wl_output.transform`, which PipeWire's `SPA_META_VideoTransform` repeats.
/// First flipped about its vertical axis, or not, then turned by quarters
/// against the clock.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Turn {
    quarters: u8,
    flipped: bool,
}

impl Turn {
    /// From the number the protocols use. `None`: not one of theirs.
    pub fn from_number(n: u32) -> Option<Turn> {
        (n < 8).then_some(Turn {
            quarters: (n % 4) as u8,
            flipped: n >= 4,
        })
    }
}

impl Scaled {
    /// The picture as someone in front of the monitor sees it, from one that
    /// was turned by `turn`. `bottom_up`: its rows also come last one first.
    /// The turned one is wiped.
    pub fn upright(self, turn: Turn, bottom_up: bool) -> Scaled {
        if turn == Turn::default() && !bottom_up {
            return self;
        }
        let (turned_w, turned_h) = (self.width as usize, self.height as usize);
        let (w, h) = if turn.quarters % 2 == 1 {
            (turned_h, turned_w)
        } else {
            (turned_w, turned_h)
        };
        let mut out = Zeroizing::new(vec![0u8; self.rgba.len()]);
        for (to, px) in out.as_chunks_mut::<4>().0.iter_mut().enumerate() {
            let (x, y) = (to % w, to / w);
            let x = if turn.flipped { w - 1 - x } else { x };
            // Where that point went.
            let (tx, ty) = match turn.quarters {
                0 => (x, y),
                1 => (y, w - 1 - x),
                2 => (w - 1 - x, h - 1 - y),
                _ => (h - 1 - y, x),
            };
            let ty = if bottom_up { turned_h - 1 - ty } else { ty };
            let from = (ty * turned_w + tx) * 4;
            px.copy_from_slice(&self.rgba[from..from + 4]);
        }
        Scaled {
            width: w as u32,
            height: h as u32,
            rgba: out,
        }
    }
}

/// Box-filters a server image down so that its longest side is at most
/// `max_side`, converting to RGBA (alpha always 255: the screen has none)
/// on the way. An image already small enough is only converted.
///
/// `src` holds `height` rows of `row` bytes (the last one may stop after
/// its pixels). `None` when `src` is too short for that, or a size is zero:
/// the caller treats it as a failed capture, never as a picture.
pub fn downscale(
    src: &[u8],
    row: usize,
    width: u32,
    height: u32,
    layout: &PixelLayout,
    max_side: u32,
) -> Option<Scaled> {
    let (sw, sh) = (width as usize, height as usize);
    let bpp = layout.bytes_per_pixel;
    if sw == 0 || sh == 0 || row < sw.checked_mul(bpp)? {
        return None;
    }
    let needed = row.checked_mul(sh - 1)?.checked_add(sw * bpp)?;
    if src.len() < needed {
        return None;
    }
    let (nw, nh) = fit_within(width, height, max_side);
    let (dw, dh) = (nw as usize, nh as usize);
    let mut out = Zeroizing::new(vec![0u8; dw * dh * 4]);
    for y in 0..dh {
        let y0 = y * sh / dh;
        let y1 = ((y + 1) * sh / dh).max(y0 + 1);
        for x in 0..dw {
            let x0 = x * sw / dw;
            let x1 = ((x + 1) * sw / dw).max(x0 + 1);
            let mut acc = [0u32; 3];
            for sy in y0..y1 {
                let start = sy * row + x0 * bpp;
                let line = &src[start..start + (x1 - x0) * bpp];
                for px in line.chunks_exact(bpp) {
                    let rgb = layout.rgb(px);
                    acc[0] += u32::from(rgb[0]);
                    acc[1] += u32::from(rgb[1]);
                    acc[2] += u32::from(rgb[2]);
                }
            }
            let n = ((y1 - y0) * (x1 - x0)) as u32;
            let o = (y * dw + x) * 4;
            out[o] = (acc[0] / n) as u8;
            out[o + 1] = (acc[1] / n) as u8;
            out[o + 2] = (acc[2] / n) as u8;
            out[o + 3] = 255;
        }
    }
    Some(Scaled {
        width: nw,
        height: nh,
        rgba: out,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The usual desktop: 32 bits, least significant byte first, 8-8-8.
    fn bgrx() -> PixelLayout {
        PixelLayout::new(32, false, 0x00ff_0000, 0x0000_ff00, 0x0000_00ff).unwrap()
    }

    #[test]
    fn the_usual_layout_reads_blue_green_red_bytes() {
        let l = bgrx();
        assert_eq!(l.bytes, Some([2, 1, 0]));
        assert_eq!(l.rgb(&[10, 20, 30, 99]), [30, 20, 10]);
        // The same masks on a server that sends the high byte first.
        let m = PixelLayout::new(32, true, 0x00ff_0000, 0x0000_ff00, 0x0000_00ff).unwrap();
        assert_eq!(m.rgb(&[99, 30, 20, 10]), [30, 20, 10]);
        // Red in the low byte (some VNC servers).
        let rgbx = PixelLayout::new(32, false, 0xff, 0xff00, 0xff_0000).unwrap();
        assert_eq!(rgbx.rgb(&[30, 20, 10, 0]), [30, 20, 10]);
        // 24 bits a pixel, three bytes.
        let packed = PixelLayout::new(24, false, 0xff_0000, 0xff00, 0xff).unwrap();
        assert_eq!(packed.bytes_per_pixel(), 3);
        assert_eq!(packed.rgb(&[10, 20, 30]), [30, 20, 10]);
    }

    #[test]
    fn other_layouts_go_through_the_masks() {
        // 16 bits, 5-6-5.
        let l = PixelLayout::new(16, false, 0xf800, 0x07e0, 0x001f).unwrap();
        assert_eq!(l.bytes, None);
        assert_eq!(l.rgb(&[0xff, 0xff]), [255, 255, 255]);
        assert_eq!(l.rgb(&[0x00, 0xf8]), [255, 0, 0]);
        assert_eq!(l.rgb(&[0xe0, 0x07]), [0, 255, 0]);
        assert_eq!(l.rgb(&[0x1f, 0x00]), [0, 0, 255]);
        let msb = PixelLayout::new(16, true, 0xf800, 0x07e0, 0x001f).unwrap();
        assert_eq!(msb.rgb(&[0xf8, 0x00]), [255, 0, 0]);
        // 30-bit deep colour in 32 bits: ten bits a channel.
        let deep = PixelLayout::new(32, false, 0x3ff0_0000, 0x000f_fc00, 0x0000_03ff).unwrap();
        assert_eq!(deep.bytes, None);
        let white = 0x3fff_ffffu32.to_le_bytes();
        assert_eq!(deep.rgb(&white), [255, 255, 255]);
        let half_red = (0x200u32 << 20).to_le_bytes();
        assert_eq!(deep.rgb(&half_red), [128, 0, 0]);
    }

    #[test]
    fn layouts_faro_does_not_read_are_refused() {
        assert!(PixelLayout::new(8, false, 0xe0, 0x1c, 0x03).is_none());
        assert!(PixelLayout::new(32, false, 0, 0xff00, 0xff).is_none());
        // Not one run of bits.
        assert!(PixelLayout::new(32, false, 0x00f0_f000, 0xff00, 0xff).is_none());
        // A mask outside the pixel.
        assert!(PixelLayout::new(16, false, 0xff_0000, 0x07e0, 0x001f).is_none());
    }

    #[test]
    fn rows_are_padded_as_the_protocol_says() {
        assert_eq!(row_bytes(1920, 32, 32), Some(7680));
        assert_eq!(row_bytes(3, 24, 32), Some(12));
        assert_eq!(row_bytes(3, 24, 8), Some(9));
        assert_eq!(row_bytes(5, 16, 32), Some(12));
        assert_eq!(row_bytes(0, 32, 32), None);
        assert_eq!(row_bytes(10, 32, 7), None);
    }

    /// A `w`×`h` image in the usual layout where `colour(x, y)` gives each
    /// pixel's red, green and blue, with `extra` unused bytes ending each row.
    fn image(
        w: usize,
        h: usize,
        extra: usize,
        colour: impl Fn(usize, usize) -> [u8; 3],
    ) -> Vec<u8> {
        let mut v = Vec::new();
        for y in 0..h {
            for x in 0..w {
                let [r, g, b] = colour(x, y);
                v.extend_from_slice(&[b, g, r, 0x5a]);
            }
            v.extend(std::iter::repeat_n(0xee, extra));
        }
        v
    }

    #[test]
    fn a_small_image_is_only_converted() {
        let src = image(3, 2, 0, |x, y| [x as u8 * 10, y as u8 * 10, 7]);
        let s = downscale(&src, 12, 3, 2, &bgrx(), 768).unwrap();
        assert_eq!((s.width, s.height), (3, 2));
        assert_eq!(&s.rgba[..8], &[0, 0, 7, 255, 10, 0, 7, 255]);
        assert_eq!(&s.rgba[20..24], &[20, 10, 7, 255]);
    }

    #[test]
    fn a_large_image_keeps_its_shape_and_colours() {
        // Left half red, right half blue, 1600×900, rows padded by 8 bytes
        // that must never be read as pixels.
        let src = image(1600, 900, 8, |x, _| {
            if x < 800 {
                [200, 0, 0]
            } else {
                [0, 0, 200]
            }
        });
        let s = downscale(&src, 1600 * 4 + 8, 1600, 900, &bgrx(), 768).unwrap();
        assert_eq!((s.width, s.height), (768, 432));
        let at = |x: usize, y: usize| {
            let o = (y * 768 + x) * 4;
            [s.rgba[o], s.rgba[o + 1], s.rgba[o + 2], s.rgba[o + 3]]
        };
        assert_eq!(at(10, 10), [200, 0, 0, 255]);
        assert_eq!(at(383, 431), [200, 0, 0, 255]);
        assert_eq!(at(384, 0), [0, 0, 200, 255]);
        assert_eq!(at(767, 431), [0, 0, 200, 255]);
    }

    #[test]
    fn a_box_is_the_mean_of_its_pixels() {
        // 4×4 down to 2×2: each output pixel is the mean of a 2×2 box.
        let src = image(4, 4, 0, |x, y| [(x * 40) as u8, (y * 40) as u8, 0]);
        let s = downscale(&src, 16, 4, 4, &bgrx(), 2).unwrap();
        assert_eq!((s.width, s.height), (2, 2));
        assert_eq!(&s.rgba[..4], &[20, 20, 0, 255]);
        assert_eq!(&s.rgba[12..16], &[100, 100, 0, 255]);
    }

    /// A picture whose pixels are letters, in their red channel.
    fn letters(rows: &[&str]) -> Scaled {
        let text: String = rows.concat();
        Scaled {
            width: rows[0].len() as u32,
            height: rows.len() as u32,
            rgba: Zeroizing::new(text.bytes().flat_map(|b| [b, 0, 0, 255]).collect()),
        }
    }

    #[test]
    fn every_turn_is_undone() {
        // What each of the protocol's numbers makes of the letter F's shape:
        //   ab
        //   cd
        //   ef
        let upright = ["ab", "cd", "ef"];
        let turned: [&[&str]; 8] = [
            &["ab", "cd", "ef"],
            &["bdf", "ace"],
            &["fe", "dc", "ba"],
            &["eca", "fdb"],
            &["ba", "dc", "fe"],
            &["ace", "bdf"],
            &["ef", "cd", "ab"],
            &["fdb", "eca"],
        ];
        for (n, turned) in turned.iter().enumerate() {
            let turn = Turn::from_number(n as u32).unwrap();
            let mut upside_down = turned.to_vec();
            upside_down.reverse();
            for (rows, bottom_up) in [(turned.to_vec(), false), (upside_down, true)] {
                let got = letters(&rows).upright(turn, bottom_up);
                let want = letters(&upright);
                assert_eq!((got.width, got.height), (2, 3), "{n}");
                assert_eq!(got.rgba, want.rgba, "{n}, bottom up: {bottom_up}");
            }
        }
        assert_eq!(Turn::from_number(8), None);
    }

    #[test]
    fn a_short_buffer_is_a_failure_not_a_picture() {
        let src = image(4, 4, 0, |_, _| [1, 2, 3]);
        assert!(downscale(&src[..src.len() - 1], 16, 4, 4, &bgrx(), 768).is_none());
        assert!(downscale(&src, 15, 4, 4, &bgrx(), 768).is_none());
        assert!(downscale(&src, 16, 0, 4, &bgrx(), 768).is_none());
        assert!(downscale(&src, 16, 4, 5, &bgrx(), 768).is_none());
        // The last row may stop after its pixels.
        let padded = image(4, 4, 4, |_, _| [1, 2, 3]);
        assert!(downscale(&padded[..padded.len() - 4], 20, 4, 4, &bgrx(), 768).is_some());
    }
}
