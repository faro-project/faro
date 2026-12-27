//! KWin's screenshot interface as data: its names, the list of screens in
//! its support text, what it says about a picture, and the bytes of that
//! picture to a frame. Nothing here talks to anything.
//!
//! What KWin says (sizes, row lengths, formats) and what arrives through
//! the pipe are checked against each other before a byte is read as a
//! pixel: a picture that is short, too large or not in a known format is
//! a failed capture, never a black frame and never read past its end.

use crate::pixels::{downscale, PixelLayout, Scaled};

/// KWin's name on the session bus, and the object and interface that
/// describe it.
pub const BUS_NAME: &str = "org.kde.KWin";
pub const KWIN_PATH: &str = "/KWin";
pub const KWIN_INTERFACE: &str = "org.kde.KWin";
/// The screenshot object and interface.
pub const SHOT_PATH: &str = "/org/kde/KWin/ScreenShot2";
pub const SHOT_INTERFACE: &str = "org.kde.KWin.ScreenShot2";
/// The desktop file key that lists the interfaces KWin lets its program
/// call.
pub const RESTRICTED_KEY: &str = "X-KDE-DBUS-Restricted-Interfaces";

/// The most screens read, as for an X11 session
/// ([`crate::x11::monitors::MAX_MONITORS`]).
pub const MAX_SCREENS: usize = 16;
/// The longest screen name taken from KWin (`eDP-1`, `HDMI-A-1`).
const MAX_NAME: usize = 128;
/// The largest picture read, on a side.
pub const MAX_SIDE: u32 = 16_384;
/// The most bytes read for one picture: an 8K screen takes half of it.
pub const MAX_IMAGE_BYTES: usize = 256 * 1024 * 1024;

/// One of the session's screens.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Screen {
    /// What KWin calls it, and `CaptureScreen` takes.
    pub name: String,
    /// Where it is in the desktop's layout, in the desktop's units.
    pub position: (i32, i32),
    /// Its size there.
    pub size: (i32, i32),
    /// Other names for the same picture: screens that mirror it. Of those
    /// KWin 6 captures only one, and its list doesn't say which.
    pub also: Vec<String>,
}

/// A few pixels somewhere on `screen`, as x, y, width and height: another
/// place for another `seed`, and never beyond the screen. The types are
/// `CaptureArea`'s.
pub fn spot(screen: &Screen, seed: u64) -> (i32, i32, u32, u32) {
    const SIDE: i32 = 8;
    let (width, height) = (screen.size.0.clamp(1, SIDE), screen.size.1.clamp(1, SIDE));
    let across = (screen.size.0 - width).max(0) as u64 + 1;
    let down = (screen.size.1 - height).max(0) as u64 + 1;
    let place = seed % (across * down);
    (
        screen.position.0.saturating_add((place % across) as i32),
        screen.position.1.saturating_add((place / across) as i32),
        width as u32,
        height as u32,
    )
}

/// `1280,0,1920x1080`: x, y, width and height, as KWin writes them. Both
/// sides are 0 for a screen that KWin 6 doesn't use for the desktop.
fn geometry(text: &str) -> Option<((i32, i32), (i32, i32))> {
    let mut parts = text.trim().splitn(3, ',');
    let x = parts.next()?.trim().parse().ok()?;
    let y = parts.next()?.trim().parse().ok()?;
    let (w, h) = parts.next()?.split_once('x')?;
    let (w, h) = (w.trim().parse().ok()?, h.trim().parse().ok()?);
    ((w > 0 && h > 0) || (w, h) == (0, 0)).then_some(((x, y), (w, h)))
}

/// The enabled screens in KWin's `supportInformation` text, which is the
/// one place KWin tells an ordinary program its screens' own names and
/// positions over D-Bus. The part read looks like this:
///
/// ```text
/// Screens
/// =======
/// Active screen follows mouse:  yes
/// Number of Screens: 2
///
/// Screen 0:
/// ---------
/// Name: eDP-1
/// Enabled: 1
/// Geometry: 0,0,1920x1080
/// ```
///
/// An error when the text isn't like that, or an enabled screen has no
/// usable name or position: a list with a screen missing would leave that
/// screen out of every capture without a word. Screens that show the same
/// part of the desktop (mirrored) are one entry.
///
/// Empty when no screen is enabled: every monitor is unplugged, or one that
/// was switched off has dropped off its connector. That is no fault of
/// KWin's, and nothing the portal could help with.
///
/// A headset for virtual reality is listed like a screen, although KWin
/// shows none of the desktop on it. KWin 6 gives it no size, and it is left
/// out here; KWin 5 gives it one, and refuses to capture it
/// ([`KwinError::NoSuchScreen`]).
pub fn screens(support: &str) -> Result<Vec<Screen>, &'static str> {
    #[derive(Default)]
    struct Entry<'a> {
        name: Option<&'a str>,
        enabled: Option<bool>,
        geometry: Option<&'a str>,
    }
    let underline = |l: &str| l.len() > 2 && l.bytes().all(|b| b == b'=');
    let mut lines = support.lines().map(str::trim).peekable();
    loop {
        match lines.next() {
            None => return Err("KWin's description has no list of screens"),
            Some("Screens") if lines.peek().is_some_and(|l| underline(l)) => break,
            Some(_) => {}
        }
    }
    lines.next();
    let mut entries: Vec<Entry<'_>> = Vec::new();
    for line in lines {
        if underline(line) {
            // The next section's title was the line before.
            break;
        }
        let Some((key, value)) = line.split_once(':') else {
            continue;
        };
        if value.is_empty() && key.starts_with("Screen ") {
            entries.push(Entry::default());
            continue;
        }
        let Some(entry) = entries.last_mut() else {
            continue;
        };
        let value = value.trim();
        match key {
            "Name" => entry.name = entry.name.or(Some(value)),
            "Enabled" => entry.enabled = entry.enabled.or(Some(value == "1" || value == "true")),
            "Geometry" => entry.geometry = entry.geometry.or(Some(value)),
            _ => {}
        }
    }
    let mut out: Vec<Screen> = Vec::new();
    for e in entries {
        if !e
            .enabled
            .ok_or("KWin doesn't say whether a screen is enabled")?
        {
            continue;
        }
        let name = e
            .name
            .filter(|n| !n.is_empty() && n.len() <= MAX_NAME && !n.chars().any(char::is_control))
            .ok_or("KWin gives a screen no usable name")?;
        let (position, size) = e
            .geometry
            .and_then(geometry)
            .ok_or("KWin gives a screen no usable position")?;
        if size == (0, 0) {
            continue;
        }
        let same = |s: &&mut Screen| s.position == position && s.size == size;
        if let Some(shown) = out.iter_mut().find(same) {
            shown.also.push(name.to_owned());
            continue;
        }
        if out.len() == MAX_SCREENS {
            return Err("KWin lists more screens than Faro reads");
        }
        out.push(Screen {
            name: name.to_owned(),
            position,
            size,
            also: Vec::new(),
        });
    }
    Ok(out)
}

/// A display id for each screen, in order: from its position, as the
/// screen-cast backend's are ([`crate::portal::proto::position_id`]), so
/// a screen keeps its id for as long as it stays where it is, also when
/// one backend takes over from the other. Never 0, no two the same.
pub fn display_ids(screens: &[Screen]) -> Vec<u32> {
    let mut ids: Vec<u32> = Vec::with_capacity(screens.len());
    for s in screens {
        let mut id = crate::portal::proto::position_id(s.position);
        while ids.contains(&id) {
            id = id.wrapping_add(1).max(1);
        }
        ids.push(id);
    }
    ids
}

/// What KWin says about a picture it is about to write.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Image {
    pub width: u32,
    pub height: u32,
    /// Bytes from one row to the next.
    pub stride: u32,
    /// Its format, as a number of Qt's `QImage::Format`.
    pub format: u32,
}

/// The layout of a `QImage::Format`, on a little-endian computer. KWin
/// 5.27 sends 5 (a screen) and 6 (the whole workspace); the others are
/// packed RGB formats of the same list. Alpha is never read: a screen has
/// none.
fn layout(format: u32) -> Option<PixelLayout> {
    let (bits, red, green, blue) = match format {
        // RGB32, ARGB32, ARGB32_Premultiplied: 0xAARRGGBB.
        4..=6 => (32, 0x00ff_0000, 0x0000_ff00, 0x0000_00ff),
        // RGBX8888, RGBA8888, RGBA8888_Premultiplied: red first in memory.
        16..=18 => (32, 0x0000_00ff, 0x0000_ff00, 0x00ff_0000),
        // BGR30, A2BGR30_Premultiplied.
        19 | 20 => (32, 0x0000_03ff, 0x000f_fc00, 0x3ff0_0000),
        // RGB30, A2RGB30_Premultiplied.
        21 | 22 => (32, 0x3ff0_0000, 0x000f_fc00, 0x0000_03ff),
        _ => return None,
    };
    PixelLayout::new(bits, false, red, green, blue)
}

impl Image {
    /// How many bytes KWin will write for this picture, once its numbers
    /// have been checked: a size, a format Faro reads, rows long enough
    /// for the picture, and no more than [`MAX_IMAGE_BYTES`] in all.
    pub fn bytes(&self) -> Result<usize, &'static str> {
        if self.width == 0 || self.height == 0 || self.width > MAX_SIDE || self.height > MAX_SIDE {
            return Err("KWin's picture has no usable size");
        }
        let layout =
            layout(self.format).ok_or("KWin's picture is in a format Faro doesn't read")?;
        let row = self.stride as usize;
        if row < self.width as usize * layout.bytes_per_pixel() {
            return Err("the rows of KWin's picture are shorter than the picture");
        }
        row.checked_mul(self.height as usize)
            .filter(|n| *n <= MAX_IMAGE_BYTES)
            .ok_or("KWin's picture is too large")
    }

    /// The frame, at most `max_side` on its longest side, from the bytes
    /// KWin wrote: exactly as many as it said.
    pub fn read(&self, data: &[u8], max_side: u32) -> Result<Scaled, &'static str> {
        if data.len() != self.bytes()? {
            return Err("KWin's picture is not the size KWin said");
        }
        let layout =
            layout(self.format).ok_or("KWin's picture is in a format Faro doesn't read")?;
        downscale(
            data,
            self.stride as usize,
            self.width,
            self.height,
            &layout,
            max_side,
        )
        .ok_or("KWin's picture could not be read")
    }
}

/// Why KWin gave no picture.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum KwinError {
    /// It won't, for as long as things stay as they are: it isn't there, or
    /// it has no such interface. What the fallback is for
    /// ([`super::rules::Fallback`]).
    #[error("KWin can't be asked for the screen: {0}")]
    Unusable(String),
    /// The same, because it doesn't let this program: no desktop file it
    /// goes by names it.
    #[error("KWin can't be asked for the screen: it refuses this program")]
    Refused,
    /// It has no screen of that name. The screen has just gone, or is one
    /// KWin lists and never captures.
    #[error("KWin gave no picture: it has no such screen")]
    NoSuchScreen,
    /// This time it didn't: no answer in time, or a picture that can't be
    /// read. A failed capture.
    #[error("KWin gave no picture: {0}")]
    Failed(String),
}

impl KwinError {
    /// KWin can't be asked at all: a round that ends so counts towards the
    /// fallback.
    pub fn turned_down(&self) -> bool {
        matches!(self, KwinError::Unusable(_) | KwinError::Refused)
    }
}

/// What an error KWin (or the bus, for it) answers a call with means.
pub fn call_error(what: &str, name: &str) -> KwinError {
    let ends = |all: &[&str]| all.iter().any(|end| name.ends_with(end));
    // `NoAuthorized` is how KWin spells it.
    if ends(&[".NoAuthorized", ".NotAuthorized", ".AccessDenied"]) {
        return KwinError::Refused;
    }
    if ends(&[".InvalidScreen"]) {
        return KwinError::NoSuchScreen;
    }
    if ends(&[
        ".ServiceUnknown",
        ".NameHasNoOwner",
        ".UnknownInterface",
        ".UnknownMethod",
        ".UnknownObject",
    ]) {
        return KwinError::Unusable(format!("{what}: {name}"));
    }
    KwinError::Failed(format!("{what}: {name}"))
}

/// The longest line the helper answers with.
pub const MAX_ANSWER: usize = 512;

/// The helper's answer (`super::helper`) as one line.
pub fn encode_answer(answer: &Result<Image, KwinError>) -> String {
    let words = |s: &str| -> String {
        s.chars()
            .map(|c| if c.is_control() { ' ' } else { c })
            .take(MAX_ANSWER / 5)
            .collect()
    };
    match answer {
        Ok(i) => format!("image {} {} {} {}\n", i.width, i.height, i.stride, i.format),
        Err(KwinError::Unusable(why)) => format!("unusable {}\n", words(why)),
        Err(KwinError::Refused) => "refused -\n".into(),
        Err(KwinError::NoSuchScreen) => "no-screen -\n".into(),
        Err(KwinError::Failed(why)) => format!("failed {}\n", words(why)),
    }
}

/// Reads [`encode_answer`]'s line. Anything else is a failed capture.
pub fn decode_answer(line: &str) -> Result<Image, KwinError> {
    let bad = || KwinError::Failed("the capture helper gave no answer".into());
    let line = line.strip_suffix('\n').ok_or_else(bad)?;
    let (kind, rest) = line.split_once(' ').ok_or_else(bad)?;
    match kind {
        "image" => {
            let numbers: Vec<u32> = rest
                .split(' ')
                .map(str::parse)
                .collect::<Result<_, _>>()
                .map_err(|_| bad())?;
            let [width, height, stride, format] = numbers[..] else {
                return Err(bad());
            };
            Ok(Image {
                width,
                height,
                stride,
                format,
            })
        }
        "unusable" => Err(KwinError::Unusable(rest.to_owned())),
        "refused" => Err(KwinError::Refused),
        "no-screen" => Err(KwinError::NoSuchScreen),
        "failed" => Err(KwinError::Failed(rest.to_owned())),
        _ => Err(bad()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// As KWin 5.27.11 wrote it, shortened around the part that is read.
    const SUPPORT: &str = "KWin Support Information:\n\nOptions\n=======\nfocusPolicy: 0\n\
        \nScreen Edges\n============\ndesktopSwitching: false\n\
        \nScreens\n=======\nActive screen follows mouse:  yes\nNumber of Screens: 3\n\n\
        Screen 0:\n---------\nName: Virtual-0\nEnabled: 1\nGeometry: 0,0,1280x720\nScale: 1\n\
        Refresh Rate: 60000\nAdaptive Sync: incapable\n\
        Screen 1:\n---------\nName: Virtual-1\nEnabled: 1\nGeometry: -1280,56,1280x1024\nScale: 1.5\n\
        Screen 2:\n---------\nName: HDMI-A-1\nEnabled: 0\n\
        \nCompositing\n===========\nCompositing is active\nName: not a screen\nGeometry: 9,9,9x9\n";

    #[test]
    fn the_enabled_screens_are_listed() {
        let got = screens(SUPPORT).unwrap();
        assert_eq!(
            got,
            vec![
                Screen {
                    name: "Virtual-0".into(),
                    position: (0, 0),
                    size: (1280, 720),
                    also: vec![],
                },
                Screen {
                    name: "Virtual-1".into(),
                    position: (-1280, 56),
                    size: (1280, 1024),
                    also: vec![],
                },
            ]
        );
    }

    #[test]
    fn a_spot_is_on_the_screen_and_another_each_time() {
        for (position, size) in [
            ((-1280, 56), (1280, 1024)),
            ((0, 0), (9, 8)),
            ((5, 5), (3, 1)),
        ] {
            let screen = Screen {
                position,
                size,
                ..Screen::default()
            };
            for seed in [0, 1, 1_273_000, u64::MAX] {
                let (x, y, w, h) = spot(&screen, seed);
                assert!(w > 0 && h > 0 && x >= position.0 && y >= position.1);
                assert!(x + w as i32 <= position.0 + size.0);
                assert!(y + h as i32 <= position.1 + size.1);
            }
            if size.0 > 8 {
                assert_ne!(spot(&screen, 8), spot(&screen, 9));
            }
        }
    }

    #[test]
    fn a_list_that_would_leave_a_screen_out_is_refused() {
        let with = |from: &str, to: &str| screens(&SUPPORT.replace(from, to));
        assert!(with("\nScreens\n", "\nMonitors\n").is_err());
        assert!(with("Name: Virtual-1\n", "").is_err());
        assert!(with("Name: Virtual-1\n", "Name:\n").is_err());
        assert!(with("Geometry: -1280,56,1280x1024\n", "").is_err());
        assert!(with("-1280,56,1280x1024", "-1280,56").is_err());
        assert!(with("-1280,56,1280x1024", "-1280,56,0x1024").is_err());
        assert!(with("Enabled: 1\nGeometry: 0,0", "Geometry: 0,0").is_err());
        assert!(screens("").is_err());
        assert!(screens("Screens").is_err());
        let many: String = (0..=MAX_SCREENS)
            .map(|i| format!("Screen {i}:\n---\nName: V-{i}\nEnabled: 1\nGeometry: {i},0,9x9\n"))
            .collect();
        assert!(screens(&format!("Screens\n=======\n{many}")).is_err());
    }

    #[test]
    fn no_screen_in_use_is_an_empty_list() {
        // Every monitor switched off or unplugged.
        let off = SUPPORT.replace("Enabled: 1", "Enabled: 0");
        assert_eq!(screens(&off), Ok(vec![]));
        assert_eq!(
            screens("Screens\n=======\nNumber of Screens: 0\n"),
            Ok(vec![])
        );
        // A headset beside a monitor, as KWin 6 writes it.
        let headset = SUPPORT.replace("-1280,56,1280x1024", "0,0,0x0");
        let got = screens(&headset).unwrap();
        assert_eq!(got.len(), 1);
        assert_eq!(got[0].name, "Virtual-0");
        assert_eq!(got[0].also, Vec::<String>::new());
    }

    #[test]
    fn mirrored_screens_are_one() {
        let same = SUPPORT.replace("-1280,56,1280x1024", "0,0,1280x720");
        let one = screens(&same).unwrap();
        assert_eq!(one.len(), 1);
        assert_eq!(one[0].also, ["Virtual-1"]);
        // The same corner but another size shows something else.
        let other = SUPPORT.replace("-1280,56,1280x1024", "0,0,1920x1080");
        let got = screens(&other).unwrap();
        let ids = display_ids(&got);
        assert_eq!(ids.len(), 2);
        assert_ne!(ids[0], ids[1]);
        assert_eq!(ids[0], crate::portal::proto::position_id((0, 0)));
    }

    fn image(width: u32, height: u32, stride: u32, format: u32) -> Image {
        Image {
            width,
            height,
            stride,
            format,
        }
    }

    #[test]
    fn a_picture_is_read_and_scaled() {
        // 1600×900 of ARGB32: blue 10, green 20, red 200.
        let i = image(1600, 900, 6400, 5);
        let data = [10u8, 20, 200, 255].repeat(1600 * 900);
        let s = i.read(&data, 768).unwrap();
        assert_eq!((s.width, s.height), (768, 432));
        assert_eq!(&s.rgba[..4], &[200, 20, 10, 255]);
        // Padded rows, and red first.
        let i = image(2, 2, 12, 17);
        let row = [200, 20, 10, 0, 200, 20, 10, 0, 9, 9, 9, 9];
        let s = i.read(&row.repeat(2), 768).unwrap();
        assert_eq!(&s.rgba[..], &[200, 20, 10, 255].repeat(4)[..]);
        // Ten bits a channel, all red.
        let red = (0x3ffu32 << 20).to_le_bytes();
        let s = image(1, 1, 4, 22).read(&red, 768).unwrap();
        assert_eq!(&s.rgba[..], &[255, 0, 0, 255]);
        let s = image(1, 1, 4, 20).read(&red, 768).unwrap();
        assert_eq!(&s.rgba[..], &[0, 0, 255, 255]);
    }

    #[test]
    fn a_picture_that_is_not_what_kwin_said_is_refused() {
        let i = image(4, 4, 16, 5);
        let data = vec![7u8; 64];
        assert!(i.read(&data, 768).is_ok());
        assert!(i.read(&data[..63], 768).is_err());
        assert!(i.read(&[7u8; 65], 768).is_err());
        assert!(i.read(&[], 768).is_err());
    }

    #[test]
    fn impossible_numbers_are_refused_before_anything_is_read() {
        for i in [
            image(0, 4, 16, 5),
            image(4, 0, 16, 5),
            image(4, 4, 15, 5),
            image(4, 4, 0, 5),
            image(MAX_SIDE + 1, 1, u32::MAX, 5),
            image(1, MAX_SIDE + 1, 4, 5),
            // Fits every other rule, and is a gigabyte.
            image(MAX_SIDE, MAX_SIDE, MAX_SIDE * 4, 5),
            image(4, MAX_SIDE, u32::MAX, 5),
            // Formats Faro doesn't read: none, indexed, 16 bits a channel.
            image(4, 4, 16, 0),
            image(4, 4, 16, 3),
            image(4, 4, 64, 26),
            image(4, 4, 16, u32::MAX),
        ] {
            assert!(i.bytes().is_err(), "{i:?}");
        }
        // An 8K screen fits.
        assert!(image(7680, 4320, 7680 * 4, 6).bytes().is_ok());
    }

    #[test]
    fn a_refusal_is_told_from_a_failure() {
        let unusable = |n| call_error("CaptureScreen", n).turned_down();
        assert!(unusable("org.kde.KWin.ScreenShot2.Error.NoAuthorized"));
        assert_eq!(
            call_error("", "org.kde.KWin.ScreenShot2.Error.NoAuthorized"),
            KwinError::Refused
        );
        assert_eq!(
            call_error("", "org.kde.KWin.ScreenShot2.Error.InvalidScreen"),
            KwinError::NoSuchScreen
        );
        assert!(unusable("org.freedesktop.DBus.Error.ServiceUnknown"));
        assert!(unusable("org.freedesktop.DBus.Error.UnknownObject"));
        assert!(!unusable("org.kde.KWin.ScreenShot2.Error.InvalidScreen"));
        assert!(!unusable("org.kde.KWin.ScreenShot2.Error.Cancelled"));
        assert!(!unusable("org.freedesktop.DBus.Error.NoReply"));
    }

    #[test]
    fn the_helpers_answer_survives_the_trip() {
        for a in [
            Ok(image(1280, 720, 5120, 5)),
            Err(KwinError::Unusable("it isn't there".into())),
            Err(KwinError::Refused),
            Err(KwinError::NoSuchScreen),
            Err(KwinError::Failed("no answer".into())),
        ] {
            let line = encode_answer(&a);
            assert!(line.len() <= MAX_ANSWER);
            assert_eq!(decode_answer(&line), a);
        }
        let long = encode_answer(&Err(KwinError::Failed("é\n".repeat(4000))));
        assert!(long.len() <= MAX_ANSWER, "{}", long.len());
        assert_eq!(long.matches('\n').count(), 1);
        for junk in [
            "",
            "\n",
            "image\n",
            "image 1 2 3\n",
            "image 1 2 3 4",
            "image 1 2 3 4 5\n",
            "image -1 2 3 4\n",
            "image 99999999999 2 3 4\n",
            "running 1 test\n",
        ] {
            assert!(
                matches!(decode_answer(junk), Err(KwinError::Failed(_))),
                "{junk:?}"
            );
        }
    }
}
