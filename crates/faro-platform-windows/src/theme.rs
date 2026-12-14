//! Faro's look in plain GDI, shared by the block screen, the tray panel and
//! the dialogs: the web app's colours (light, graphite, or the system's in a
//! high-contrast theme), its fonts (Segoe UI, and Fira Code where installed
//! for labels) and a few drawing helpers.

use faro_platform::block_screen::{Palette, Rgb};
use windows::core::{w, PCWSTR};
use windows::Win32::Foundation::{COLORREF, RECT};
use windows::Win32::Graphics::Gdi::{
    CreateFontW, CreatePen, CreateSolidBrush, DeleteObject, DrawTextW, FillRect, GetDC,
    GetSysColor, GetTextFaceW, ReleaseDC, RoundRect, SelectObject, CLEARTYPE_QUALITY,
    CLIP_DEFAULT_PRECIS, COLOR_BTNFACE, COLOR_HIGHLIGHT, COLOR_HIGHLIGHTTEXT, COLOR_WINDOW,
    COLOR_WINDOWTEXT, DEFAULT_CHARSET, DRAW_TEXT_FORMAT, DT_EDITCONTROL, DT_LEFT, DT_NOPREFIX,
    DT_WORDBREAK, FF_DONTCARE, FF_MODERN, FIXED_PITCH, FONT_WEIGHT, FW_NORMAL, HDC, HFONT, HGDIOBJ,
    OUT_DEFAULT_PRECIS, PS_SOLID, SYS_COLOR_INDEX, VARIABLE_PITCH,
};
use windows::Win32::System::Registry::{RegGetValueW, HKEY_CURRENT_USER, RRF_RT_REG_DWORD};
use windows::Win32::UI::Accessibility::{HCF_HIGHCONTRASTON, HIGHCONTRASTW};
use windows::Win32::UI::WindowsAndMessaging::{
    SystemParametersInfoW, SPI_GETHIGHCONTRAST, SYSTEM_PARAMETERS_INFO_UPDATE_FLAGS,
};

/// The monospaced faces, in the order they are wanted: Faro's own, then
/// what Windows ships.
pub(crate) const MONO_FACES: [&str; 3] = ["Fira Code", "Cascadia Mono", "Consolas"];

/// Sizes in this window's pixels.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Metrics {
    /// Pixels per 96-DPI pixel, in hundredths.
    pub(crate) scale: i32,
}

impl Metrics {
    /// For `dpi` dots per inch (96 is 100%); 100% when it is unknown (0).
    pub(crate) fn for_dpi(dpi: u32) -> Metrics {
        let dpi = i32::try_from(dpi).unwrap_or(0);
        Metrics {
            scale: if dpi > 0 { dpi * 100 / 96 } else { 100 },
        }
    }

    pub(crate) fn px(&self, v: i32) -> i32 {
        (v * self.scale + 50) / 100
    }
}

/// The colours to paint with.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Colours {
    pub(crate) bg: COLORREF,
    pub(crate) surface: COLORREF,
    pub(crate) border: COLORREF,
    pub(crate) border_strong: COLORREF,
    pub(crate) text: COLORREF,
    pub(crate) muted: COLORREF,
    pub(crate) accent: COLORREF,
    pub(crate) accent_hover: COLORREF,
    pub(crate) accent_text: COLORREF,
    pub(crate) surface_hover: COLORREF,
    pub(crate) brand: COLORREF,
}

pub(crate) fn rgb(c: Rgb) -> COLORREF {
    COLORREF(u32::from(c.0) | (u32::from(c.1) << 8) | (u32::from(c.2) << 16))
}

pub(crate) fn sys(i: SYS_COLOR_INDEX) -> COLORREF {
    // SAFETY: a plain read of a system colour.
    COLORREF(unsafe { GetSysColor(i) })
}

impl Colours {
    pub(crate) fn of(p: Palette) -> Colours {
        Colours {
            bg: rgb(p.bg),
            surface: rgb(p.surface),
            border: rgb(p.border),
            border_strong: rgb(p.border_strong),
            text: rgb(p.text),
            muted: rgb(p.muted),
            accent: rgb(p.accent),
            accent_hover: rgb(p.accent_hover),
            accent_text: rgb(p.accent_text),
            surface_hover: rgb(p.surface_hover),
            brand: rgb(p.brand),
        }
    }

    /// The system's, for a high-contrast theme: the person chose them.
    pub(crate) fn system() -> Colours {
        Colours {
            bg: sys(COLOR_WINDOW),
            surface: sys(COLOR_WINDOW),
            border: sys(COLOR_WINDOWTEXT),
            border_strong: sys(COLOR_WINDOWTEXT),
            text: sys(COLOR_WINDOWTEXT),
            muted: sys(COLOR_WINDOWTEXT),
            accent: sys(COLOR_HIGHLIGHT),
            accent_hover: sys(COLOR_HIGHLIGHT),
            accent_text: sys(COLOR_HIGHLIGHTTEXT),
            surface_hover: sys(COLOR_BTNFACE),
            brand: sys(COLOR_HIGHLIGHT),
        }
    }

    /// For how Windows is set now.
    pub(crate) fn now() -> Colours {
        if high_contrast() {
            Colours::system()
        } else {
            Colours::of(Palette::for_dark(dark_apps()))
        }
    }
}

pub(crate) fn high_contrast() -> bool {
    let mut hc = HIGHCONTRASTW {
        cbSize: size_of::<HIGHCONTRASTW>() as u32,
        ..Default::default()
    };
    // SAFETY: `hc` is a valid out-buffer with `cbSize` set.
    let ok = unsafe {
        SystemParametersInfoW(
            SPI_GETHIGHCONTRAST,
            hc.cbSize,
            Some((&mut hc as *mut HIGHCONTRASTW).cast()),
            SYSTEM_PARAMETERS_INFO_UPDATE_FLAGS(0),
        )
    };
    ok.is_ok() && hc.dwFlags.contains(HCF_HIGHCONTRASTON)
}

/// Whether Windows is set to dark apps (Settings > Personalization >
/// Colours). Light when it can't be read, as Windows itself defaults.
pub(crate) fn dark_apps() -> bool {
    let mut value: u32 = 1;
    let mut size = size_of::<u32>() as u32;
    // SAFETY: a DWORD out-buffer of the size passed.
    let r = unsafe {
        RegGetValueW(
            HKEY_CURRENT_USER,
            w!("Software\\Microsoft\\Windows\\CurrentVersion\\Themes\\Personalize"),
            w!("AppsUseLightTheme"),
            RRF_RT_REG_DWORD,
            None,
            Some((&mut value as *mut u32).cast()),
            Some(&mut size),
        )
    };
    r.is_ok() && value == 0
}

pub(crate) fn font(px: i32, weight: FONT_WEIGHT, face: &str, mono: bool) -> HFONT {
    let face = wide(face);
    let pitch = if mono {
        u32::from(FIXED_PITCH.0) | u32::from(FF_MODERN.0)
    } else {
        u32::from(VARIABLE_PITCH.0) | u32::from(FF_DONTCARE.0)
    };
    // SAFETY: plain GDI call; `face` outlives it.
    unsafe {
        CreateFontW(
            -px,
            0,
            0,
            0,
            weight.0 as i32,
            0,
            0,
            0,
            DEFAULT_CHARSET,
            OUT_DEFAULT_PRECIS,
            CLIP_DEFAULT_PRECIS,
            CLEARTYPE_QUALITY,
            pitch,
            PCWSTR(face.as_ptr()),
        )
    }
}

/// The first of [`MONO_FACES`] that is installed.
pub(crate) fn mono_face() -> String {
    MONO_FACES
        .into_iter()
        .find(|face| installed(face, true))
        .unwrap_or("Consolas")
        .to_owned()
}

/// The face for the member's own words on the block screen: Georgia, the
/// serif Windows ships, or Segoe UI, the interface face, if it is missing.
pub(crate) fn serif_face() -> String {
    if installed("Georgia", false) {
        "Georgia".to_owned()
    } else {
        "Segoe UI".to_owned()
    }
}

/// Whether `face` is installed. GDI quietly substitutes a missing face, so
/// it is made and asked what it really is.
fn installed(face: &str, mono: bool) -> bool {
    // SAFETY: the screen's DC, released below; the font is deselected and
    // deleted before it is released.
    unsafe {
        let dc = GetDC(None);
        let f = font(13, FW_NORMAL, face, mono);
        let old = SelectObject(dc, HGDIOBJ(f.0));
        let mut buf = [0u16; 64];
        let n = usize::try_from(GetTextFaceW(dc, Some(&mut buf))).unwrap_or(0);
        SelectObject(dc, old);
        let _ = DeleteObject(HGDIOBJ(f.0));
        ReleaseDC(None, dc);
        let got = String::from_utf16_lossy(&buf[..n.min(buf.len())]);
        got.trim_end_matches('\0').eq_ignore_ascii_case(face)
    }
}

pub(crate) const WRAP: DRAW_TEXT_FORMAT =
    DRAW_TEXT_FORMAT(DT_LEFT.0 | DT_WORDBREAK.0 | DT_EDITCONTROL.0 | DT_NOPREFIX.0);

pub(crate) fn draw_text(dc: HDC, font: HFONT, text: &str, r: &mut RECT, format: DRAW_TEXT_FORMAT) {
    let mut t: Vec<u16> = text.encode_utf16().collect();
    // SAFETY: a font of ours selected into a DC of ours, and restored.
    unsafe {
        let old = SelectObject(dc, HGDIOBJ(font.0));
        DrawTextW(dc, &mut t, r, format);
        SelectObject(dc, old);
    }
}

/// A filled rounded rectangle with a one-pixel border.
pub(crate) fn round_rect(dc: HDC, r: RECT, radius: i32, fill: COLORREF, border: COLORREF) {
    // SAFETY: a pen and a brush made here, selected, restored and deleted.
    unsafe {
        let pen = CreatePen(PS_SOLID, 1, border);
        let brush = CreateSolidBrush(fill);
        let old_pen = SelectObject(dc, HGDIOBJ(pen.0));
        let old_brush = SelectObject(dc, HGDIOBJ(brush.0));
        let _ = RoundRect(dc, r.left, r.top, r.right, r.bottom, 2 * radius, 2 * radius);
        SelectObject(dc, old_pen);
        SelectObject(dc, old_brush);
        let _ = DeleteObject(HGDIOBJ(pen.0));
        let _ = DeleteObject(HGDIOBJ(brush.0));
    }
}

pub(crate) fn fill(dc: HDC, r: &RECT, colour: COLORREF) {
    // SAFETY: a brush made here and deleted.
    unsafe {
        let brush = CreateSolidBrush(colour);
        FillRect(dc, r, brush);
        let _ = DeleteObject(HGDIOBJ(brush.0));
    }
}

pub(crate) fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(Some(0)).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn colours_are_in_windows_order() {
        assert_eq!(rgb(Rgb(0x11, 0x22, 0x33)), COLORREF(0x0033_2211));
    }
}
