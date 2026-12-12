//! The block screen on Windows (docs/BLOCKING.md §9): a borderless, opaque
//! Win32 window over the browser window's frame, in Faro's look (the web
//! app's `app.css`): a card with the lighthouse, "Blocked by Faro", "You
//! chose to block example.com.", a line about why it might matter, and two
//! buttons. **Go back** sends the browser its own Back shortcut (Alt+Left);
//! **Reach out to my allies…** has the agent ask, as the status menu does
//! ([`BlockScreen::take_reach_out`]).
//!
//! # Threads
//!
//! The window has a thread and a message loop of its own
//! (`faro-block-screen`), independent of the tray icon's, so a modal dialog
//! of the tray never holds it up. [`WinBlockScreen`] is `Send`: `show` and
//! `hide` leave the newest command in a slot and post a message to wake the
//! window, so calls from the agent's loop never wait for the UI and a slow
//! window only ever sees the latest command.
//!
//! # The window
//!
//! * `WS_POPUP` with `WS_EX_TOPMOST | WS_EX_TOOLWINDOW | WS_EX_NOACTIVATE`:
//!   above the browser, never in the taskbar, and never taking the
//!   foreground from the browser (the agent finds the browser by asking
//!   which window is in front). `WM_MOUSEACTIVATE` answers "don't activate",
//!   so clicking a button doesn't change it either. It exists only while a
//!   browser is in front on a blocked host, so a topmost window doesn't
//!   cover other apps for long.
//! * Opaque. Painted in Faro's colours ([`Palette`]): light, or graphite
//!   when Windows is set to dark apps; in a high-contrast theme, in the
//!   system's colours instead. Text in Segoe UI; the eyebrow and the
//!   buttons in Faro's monospaced face where it is installed (Fira Code,
//!   else Cascadia Mono, else Consolas). Drawn into a bitmap first, so
//!   moving doesn't flicker.
//! * The buttons are real `BUTTON` controls (`BS_OWNERDRAW`), so screen
//!   readers name them and clicks work as on any button; the window draws
//!   them (`WM_DRAWITEM`).
//! * **Shareable.** It never calls `SetWindowDisplayAffinity`, so there is no
//!   `WDA_EXCLUDEFROMCAPTURE` and the hidden-window check
//!   ([`crate::tamper`], ARCHITECTURE.md §3.7) doesn't report it; captures
//!   show the block screen, not the page.
//!
//! # Placement
//!
//! The browser window's frame is `DwmGetWindowAttribute` with
//! `DWMWA_EXTENDED_FRAME_BOUNDS` (the visible frame, without the invisible
//! resize border `GetWindowRect` includes). [`Placement::WholeScreen`]
//! (spike K6's fallback) covers the monitor the browser is on instead.
//!
//! Everything here is in physical pixels. `DWMWA_EXTENDED_FRAME_BOUNDS` is
//! never scaled for DPI, whatever the caller's DPI awareness, while a window
//! made by a thread that isn't DPI aware (the agent isn't) is placed in
//! scaled units: at 150% such a block screen came out half as big again as
//! the browser and ran off the screen. So the window's thread is per-monitor
//! DPI aware (v2) for its whole life ([`crate::capture::PhysicalPixels`]),
//! the frame and the window are in the same units, and the card is sized for
//! the DPI of the monitor the window is on, measured again on every show.
//!
//! # Go back
//!
//! Alt+Left through `SendInput`, after asking for the browser to be in front
//! (it already is). `SendInput` goes to the foreground window, which is the
//! browser because the block screen never activates.

use std::cell::{Cell, RefCell};
use std::ffi::c_void;
use std::sync::atomic::{AtomicIsize, AtomicU32, Ordering};
use std::sync::{mpsc, Arc, Mutex};

use faro_platform::block_screen::{headline, Palette, Rgb, BODY, EYEBROW, GO_BACK, REACH_OUT};
use faro_platform::{BlockScreen, BrowserWindow, Placement, PlatformError, Result, ScreenRect};
use windows::core::{w, PCWSTR};
use windows::Win32::Foundation::{GetLastError, COLORREF, HWND, LPARAM, LRESULT, RECT, WPARAM};
use windows::Win32::Graphics::Dwm::{DwmGetWindowAttribute, DWMWA_EXTENDED_FRAME_BOUNDS};
use windows::Win32::Graphics::Gdi::{
    BeginPaint, BitBlt, CreateCompatibleBitmap, CreateCompatibleDC, CreateFontW, CreatePen,
    CreateSolidBrush, DeleteDC, DeleteObject, DrawTextW, EndPaint, FillRect, GetDC,
    GetMonitorInfoW, GetSysColor, GetSysColorBrush, GetTextFaceW, InvalidateRect,
    MonitorFromWindow, ReleaseDC, RoundRect, SelectObject, SetBkMode, SetTextColor,
    CLEARTYPE_QUALITY, CLIP_DEFAULT_PRECIS, COLOR_BTNFACE, COLOR_HIGHLIGHT, COLOR_HIGHLIGHTTEXT,
    COLOR_WINDOW, COLOR_WINDOWTEXT, DEFAULT_CHARSET, DRAW_TEXT_FORMAT, DT_CALCRECT, DT_CENTER,
    DT_EDITCONTROL, DT_LEFT, DT_NOPREFIX, DT_SINGLELINE, DT_VCENTER, DT_WORDBREAK, FF_DONTCARE,
    FF_MODERN, FIXED_PITCH, FONT_WEIGHT, FW_MEDIUM, FW_NORMAL, FW_SEMIBOLD, HDC, HFONT, HGDIOBJ,
    MONITORINFO, MONITOR_DEFAULTTONEAREST, OUT_DEFAULT_PRECIS, PAINTSTRUCT, PS_SOLID, SRCCOPY,
    SYS_COLOR_INDEX, TRANSPARENT, VARIABLE_PITCH,
};
use windows::Win32::System::LibraryLoader::GetModuleHandleW;
use windows::Win32::System::Registry::{RegGetValueW, HKEY_CURRENT_USER, RRF_RT_REG_DWORD};
use windows::Win32::UI::Accessibility::{HCF_HIGHCONTRASTON, HIGHCONTRASTW};
use windows::Win32::UI::Controls::{DRAWITEMSTRUCT, ODS_SELECTED};
use windows::Win32::UI::HiDpi::{GetDpiForSystem, GetDpiForWindow};
use windows::Win32::UI::Input::KeyboardAndMouse::{
    SendInput, INPUT, INPUT_0, INPUT_KEYBOARD, KEYBDINPUT, KEYBD_EVENT_FLAGS,
    KEYEVENTF_EXTENDEDKEY, KEYEVENTF_KEYUP, VIRTUAL_KEY, VK_LEFT, VK_MENU,
};
use windows::Win32::UI::WindowsAndMessaging::{
    CreateWindowExW, DefWindowProcW, DestroyIcon, DestroyWindow, DispatchMessageW, DrawIconEx,
    GetClientRect, GetMessageW, GetWindowLongPtrW, LoadCursorW, MoveWindow, PostMessageW,
    PostQuitMessage, RegisterClassExW, SetCursor, SetForegroundWindow, SetWindowLongPtrW,
    SetWindowPos, ShowWindow, SystemParametersInfoW, TranslateMessage, BS_OWNERDRAW, CREATESTRUCTW,
    DI_NORMAL, GWLP_USERDATA, HICON, HMENU, HWND_TOPMOST, IDC_HAND, MSG, SPI_GETHIGHCONTRAST,
    SWP_NOACTIVATE, SWP_SHOWWINDOW, SW_HIDE, SYSTEM_PARAMETERS_INFO_UPDATE_FLAGS, WINDOW_EX_STYLE,
    WINDOW_STYLE, WM_APP, WM_CLOSE, WM_COMMAND, WM_CREATE, WM_DESTROY, WM_DRAWITEM, WM_ERASEBKGND,
    WM_MOUSEACTIVATE, WM_NCCREATE, WM_NCDESTROY, WM_PAINT, WM_SETCURSOR, WM_SETTINGCHANGE,
    WNDCLASSEXW, WS_CHILD, WS_EX_NOACTIVATE, WS_EX_TOOLWINDOW, WS_EX_TOPMOST, WS_POPUP, WS_TABSTOP,
    WS_VISIBLE,
};

/// Wakes the window: look in the command slot.
const WM_COMMAND_READY: u32 = WM_APP + 1;
/// The buttons' control ids.
const ID_GO_BACK: usize = 1;
const ID_REACH_OUT: usize = 2;
/// `MA_NOACTIVATE`.
const MA_NOACTIVATE: isize = 3;
/// `HTCLIENT`.
const HTCLIENT: usize = 1;

/// Longest host shown, so a hostile name can't fill the screen (a DNS name
/// is at most 253 bytes).
const MAX_HOST_CHARS: usize = 253;

/// The monospaced faces, in the order they are wanted: Faro's own, then
/// what Windows ships.
const MONO_FACES: [&str; 3] = ["Fira Code", "Cascadia Mono", "Consolas"];

// The layout, in pixels at 96 DPI (scaled by `Metrics::px`). The card
// follows the web app's: small radii, hairline borders, and a beam of Faro
// amber along its top edge.
const CARD_MAX_WIDTH: i32 = 520;
const OUTER_MARGIN: i32 = 24;
const PADDING: i32 = 32;
const RADIUS: i32 = 6;
const BUTTON_RADIUS: i32 = 4;
const BEAM: i32 = 3;
const ICON: i32 = 28;
const ICON_GAP: i32 = 10;
const AFTER_EYEBROW: i32 = 20;
const AFTER_HEADLINE: i32 = 10;
const AFTER_BODY: i32 = 28;
const BUTTON_HEIGHT: i32 = 38;
const BUTTON_PAD_X: i32 = 18;
const BUTTON_GAP: i32 = 10;
const SIZE_EYEBROW: i32 = 13;
const SIZE_HEADLINE: i32 = 24;
const SIZE_BODY: i32 = 15;
const SIZE_BUTTON: i32 = 14;

enum Cmd {
    Show {
        host: String,
        frame: ScreenRect,
        pid: u32,
        /// The browser's `HWND`.
        browser: isize,
    },
    Hide,
}

struct Shared {
    /// The newest command, not yet applied.
    cmd: Mutex<Option<Cmd>>,
    went_back: AtomicU32,
    reach_out: AtomicU32,
    hwnd: AtomicIsize,
    placement: Placement,
}

/// The block screen. See the module docs.
pub struct WinBlockScreen {
    shared: Arc<Shared>,
}

impl std::fmt::Debug for WinBlockScreen {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WinBlockScreen").finish_non_exhaustive()
    }
}

impl WinBlockScreen {
    /// Start the window's thread. The window stays hidden until `show`.
    pub fn new(placement: Placement) -> Result<Self> {
        let shared = Arc::new(Shared {
            cmd: Mutex::new(None),
            went_back: AtomicU32::new(0),
            reach_out: AtomicU32::new(0),
            hwnd: AtomicIsize::new(0),
            placement,
        });
        let (ready_tx, ready_rx) = mpsc::channel();
        let for_thread = shared.clone();
        std::thread::Builder::new()
            .name("faro-block-screen".into())
            .spawn(move || run(for_thread, ready_tx))
            .map_err(|e| PlatformError::Os(format!("block screen thread: {e}")))?;
        match ready_rx.recv() {
            Ok(Ok(())) => Ok(WinBlockScreen { shared }),
            Ok(Err(e)) => Err(PlatformError::Os(format!("block screen window: {e}"))),
            Err(_) => Err(PlatformError::Os("the block screen thread ended".into())),
        }
    }

    fn post(&self, cmd: Cmd) -> Result<()> {
        let hwnd = self.shared.hwnd.load(Ordering::SeqCst);
        if hwnd == 0 {
            return Err(PlatformError::Unavailable("no block screen window".into()));
        }
        *self.shared.cmd.lock().unwrap_or_else(|e| e.into_inner()) = Some(cmd);
        // SAFETY: a plain post to a window of ours; a destroyed window just
        // fails.
        unsafe {
            PostMessageW(
                Some(HWND(hwnd as *mut c_void)),
                WM_COMMAND_READY,
                WPARAM(0),
                LPARAM(0),
            )
        }
        .map_err(|e| PlatformError::Os(format!("waking the block screen: {e}")))
    }
}

impl Drop for WinBlockScreen {
    fn drop(&mut self) {
        let hwnd = self.shared.hwnd.swap(0, Ordering::SeqCst);
        if hwnd != 0 {
            // SAFETY: a plain post; the window closes itself and ends its
            // thread.
            let _ = unsafe {
                PostMessageW(
                    Some(HWND(hwnd as *mut c_void)),
                    WM_CLOSE,
                    WPARAM(0),
                    LPARAM(0),
                )
            };
        }
    }
}

impl BlockScreen for WinBlockScreen {
    fn show(&mut self, host: &str, over: &BrowserWindow) -> Result<()> {
        if !over.frame.is_usable() {
            return Err(PlatformError::Unavailable(
                "the browser window has no usable frame".into(),
            ));
        }
        self.post(Cmd::Show {
            host: host.chars().take(MAX_HOST_CHARS).collect(),
            frame: over.frame,
            pid: over.pid,
            browser: over.handle as isize,
        })
    }

    fn hide(&mut self) {
        let _ = self.post(Cmd::Hide);
    }

    fn take_went_back(&mut self) -> u32 {
        self.shared.went_back.swap(0, Ordering::SeqCst)
    }

    fn take_reach_out(&mut self) -> u32 {
        self.shared.reach_out.swap(0, Ordering::SeqCst)
    }
}

/// Sizes in this window's pixels.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Metrics {
    /// Pixels per 96-DPI pixel, in hundredths.
    scale: i32,
}

impl Metrics {
    /// For `dpi` dots per inch (96 is 100%); 100% when it is unknown (0).
    fn for_dpi(dpi: u32) -> Metrics {
        let dpi = i32::try_from(dpi).unwrap_or(0);
        Metrics {
            scale: if dpi > 0 { dpi * 100 / 96 } else { 100 },
        }
    }

    fn px(&self, v: i32) -> i32 {
        (v * self.scale + 50) / 100
    }
}

/// The colours to paint with.
#[derive(Debug, Clone, Copy)]
struct Colours {
    bg: COLORREF,
    surface: COLORREF,
    border: COLORREF,
    border_strong: COLORREF,
    text: COLORREF,
    muted: COLORREF,
    accent: COLORREF,
    accent_hover: COLORREF,
    accent_text: COLORREF,
    surface_hover: COLORREF,
    brand: COLORREF,
}

fn rgb(c: Rgb) -> COLORREF {
    COLORREF(u32::from(c.0) | (u32::from(c.1) << 8) | (u32::from(c.2) << 16))
}

fn sys(i: SYS_COLOR_INDEX) -> COLORREF {
    // SAFETY: a plain read of a system colour.
    COLORREF(unsafe { GetSysColor(i) })
}

impl Colours {
    fn of(p: Palette) -> Colours {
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
    fn system() -> Colours {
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
    fn now() -> Colours {
        if high_contrast() {
            Colours::system()
        } else {
            Colours::of(Palette::for_dark(dark_apps()))
        }
    }
}

fn high_contrast() -> bool {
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
fn dark_apps() -> bool {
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

/// The fonts, made for one DPI.
struct Fonts {
    eyebrow: HFONT,
    headline: HFONT,
    body: HFONT,
    button: HFONT,
}

impl Fonts {
    fn new(m: Metrics) -> Fonts {
        let mono = mono_face();
        Fonts {
            eyebrow: font(m.px(SIZE_EYEBROW), FW_MEDIUM, &mono, true),
            headline: font(m.px(SIZE_HEADLINE), FW_SEMIBOLD, "Segoe UI", false),
            body: font(m.px(SIZE_BODY), FW_NORMAL, "Segoe UI", false),
            button: font(m.px(SIZE_BUTTON), FW_MEDIUM, &mono, true),
        }
    }
}

impl Drop for Fonts {
    fn drop(&mut self) {
        for f in [self.eyebrow, self.headline, self.body, self.button] {
            // SAFETY: made by `CreateFontW`, deleted once, never selected
            // into a DC by then.
            let _ = unsafe { DeleteObject(HGDIOBJ(f.0)) };
        }
    }
}

fn font(px: i32, weight: FONT_WEIGHT, face: &str, mono: bool) -> HFONT {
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

/// The first of [`MONO_FACES`] that is installed. GDI quietly substitutes a
/// missing face, so each is made and asked what it really is.
fn mono_face() -> String {
    let mut found = None;
    // SAFETY: the screen's DC, released below; each font is deselected and
    // deleted before the next.
    unsafe {
        let dc = GetDC(None);
        for face in MONO_FACES {
            let f = font(13, FW_NORMAL, face, true);
            let old = SelectObject(dc, HGDIOBJ(f.0));
            let mut buf = [0u16; 64];
            let n = usize::try_from(GetTextFaceW(dc, Some(&mut buf))).unwrap_or(0);
            SelectObject(dc, old);
            let _ = DeleteObject(HGDIOBJ(f.0));
            let got = String::from_utf16_lossy(&buf[..n.min(buf.len())]);
            if got.trim_end_matches('\0').eq_ignore_ascii_case(face) {
                found = Some(face);
                break;
            }
        }
        ReleaseDC(None, dc);
    }
    found.unwrap_or("Consolas").to_owned()
}

/// What the window procedure keeps, on the window's thread only.
struct Window {
    shared: Arc<Shared>,
    go_back: Cell<isize>,
    reach_out: Cell<isize>,
    host: RefCell<String>,
    browser: Cell<isize>,
    pid: Cell<u32>,
    /// For the DPI of the monitor the window was last shown on.
    metrics: Cell<Metrics>,
    fonts: RefCell<Fonts>,
    icon: Cell<Option<HICON>>,
    colours: Cell<Colours>,
}

const CLASS: PCWSTR = w!("FaroBlockScreen");

fn run(shared: Arc<Shared>, ready: mpsc::Sender<std::result::Result<(), String>>) {
    // Before the window is made: a window keeps the awareness of the thread
    // that made it (see "Placement").
    let _physical = crate::capture::PhysicalPixels::enter();
    // SAFETY: no arguments. Replaced on the first show by the DPI of the
    // monitor the window is on.
    let metrics = Metrics::for_dpi(unsafe { GetDpiForSystem() });
    // The window owns this reference; `WM_NCDESTROY` takes it back.
    let data = Box::into_raw(Box::new(Window {
        shared: shared.clone(),
        go_back: Cell::new(0),
        reach_out: Cell::new(0),
        host: RefCell::new(String::new()),
        browser: Cell::new(0),
        pid: Cell::new(0),
        metrics: Cell::new(metrics),
        fonts: RefCell::new(Fonts::new(metrics)),
        icon: Cell::new(crate::ui::icon::faro_icon(metrics.px(ICON))),
        colours: Cell::new(Colours::now()),
    }));
    // SAFETY: plain Win32 calls; every pointer passed outlives its call and
    // `wndproc` matches WNDPROC. `data` is owned by the window from
    // `WM_NCCREATE` on.
    let hwnd = unsafe {
        let instance = match GetModuleHandleW(None) {
            Ok(i) => i,
            Err(e) => {
                drop(Box::from_raw(data));
                let _ = ready.send(Err(e.to_string()));
                return;
            }
        };
        let class = WNDCLASSEXW {
            cbSize: size_of::<WNDCLASSEXW>() as u32,
            lpfnWndProc: Some(wndproc),
            hInstance: instance.into(),
            lpszClassName: CLASS,
            hbrBackground: GetSysColorBrush(COLOR_WINDOW),
            ..Default::default()
        };
        // Registered again (another instance in this process) is fine: the
        // second call fails, and the class is already there.
        let _ = RegisterClassExW(&class);
        CreateWindowExW(
            WS_EX_TOPMOST | WS_EX_TOOLWINDOW | WS_EX_NOACTIVATE,
            CLASS,
            w!("Faro"),
            WS_POPUP,
            0,
            0,
            0,
            0,
            None,
            None,
            Some(instance.into()),
            Some(data as *const c_void),
        )
    };
    let hwnd = match hwnd {
        Ok(h) => h,
        Err(e) => {
            let _ = ready.send(Err(e.to_string()));
            return;
        }
    };
    shared.hwnd.store(hwnd.0 as isize, Ordering::SeqCst);
    let _ = ready.send(Ok(()));
    let mut msg = MSG::default();
    // SAFETY: a standard message loop on this thread.
    unsafe {
        while GetMessageW(&mut msg, None, 0, 0).as_bool() {
            let _ = TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
    }
}

fn window_of(hwnd: HWND) -> Option<&'static Window> {
    // SAFETY: the pointer was stored at `WM_NCCREATE` and is cleared at
    // `WM_NCDESTROY`, both on this thread; it is only used between.
    let p = unsafe { GetWindowLongPtrW(hwnd, GWLP_USERDATA) } as *const Window;
    unsafe { p.as_ref() }
}

unsafe extern "system" fn wndproc(hwnd: HWND, msg: u32, wp: WPARAM, lp: LPARAM) -> LRESULT {
    match msg {
        WM_NCCREATE => {
            // SAFETY: for this message `lp` is a `CREATESTRUCTW`, whose
            // `lpCreateParams` is the `Window` passed to `CreateWindowExW`.
            let cs = unsafe { &*(lp.0 as *const CREATESTRUCTW) };
            unsafe { SetWindowLongPtrW(hwnd, GWLP_USERDATA, cs.lpCreateParams as isize) };
        }
        WM_CREATE => {
            if let Some(win) = window_of(hwnd) {
                win.create_buttons(hwnd);
            }
        }
        WM_COMMAND_READY => {
            if let Some(win) = window_of(hwnd) {
                win.apply(hwnd);
            }
            return LRESULT(0);
        }
        WM_COMMAND => {
            if let Some(win) = window_of(hwnd) {
                match wp.0 & 0xFFFF {
                    ID_GO_BACK => win.go_back(),
                    ID_REACH_OUT => {
                        win.shared.reach_out.fetch_add(1, Ordering::SeqCst);
                    }
                    _ => {}
                }
            }
            return LRESULT(0);
        }
        WM_DRAWITEM => {
            if let Some(win) = window_of(hwnd) {
                // SAFETY: for this message `lp` is a `DRAWITEMSTRUCT`.
                let item = unsafe { &*(lp.0 as *const DRAWITEMSTRUCT) };
                win.draw_button(item);
                return LRESULT(1);
            }
        }
        WM_SETCURSOR => {
            // A hand over the buttons, as buttons have in the web app.
            let over = wp.0 as isize;
            if let Some(win) = window_of(hwnd) {
                if (lp.0 as usize) & 0xFFFF == HTCLIENT
                    && over != 0
                    && (over == win.go_back.get() || over == win.reach_out.get())
                {
                    // SAFETY: a stock cursor.
                    if let Ok(hand) = unsafe { LoadCursorW(None, IDC_HAND) } {
                        unsafe { SetCursor(Some(hand)) };
                        return LRESULT(1);
                    }
                }
            }
        }
        WM_SETTINGCHANGE => {
            // Dark, light or high contrast may have changed: repaint.
            if let Some(win) = window_of(hwnd) {
                win.colours.set(Colours::now());
                win.repaint(hwnd);
            }
        }
        WM_MOUSEACTIVATE => return LRESULT(MA_NOACTIVATE),
        WM_ERASEBKGND => return LRESULT(1),
        WM_PAINT => {
            if let Some(win) = window_of(hwnd) {
                win.paint(hwnd);
                return LRESULT(0);
            }
        }
        WM_CLOSE => {
            // SAFETY: our own window, on its thread.
            let _ = unsafe { DestroyWindow(hwnd) };
            return LRESULT(0);
        }
        WM_DESTROY => {
            // SAFETY: ends this thread's message loop.
            unsafe { PostQuitMessage(0) };
            return LRESULT(0);
        }
        WM_NCDESTROY => {
            // SAFETY: the box made in `run`, taken back exactly once.
            let p = unsafe { SetWindowLongPtrW(hwnd, GWLP_USERDATA, 0) } as *mut Window;
            if !p.is_null() {
                let win = unsafe { Box::from_raw(p) };
                if let Some(icon) = win.icon.get() {
                    // SAFETY: made by `CreateIconFromResourceEx`, destroyed once.
                    let _ = unsafe { DestroyIcon(icon) };
                }
            }
        }
        _ => {}
    }
    // SAFETY: forwarding the message as received.
    unsafe { DefWindowProcW(hwnd, msg, wp, lp) }
}

/// Where everything goes in a client area.
#[derive(Debug, Clone, Copy, PartialEq)]
struct Layout {
    card: RECT,
    icon: RECT,
    eyebrow: RECT,
    headline: RECT,
    body: RECT,
    go_back: RECT,
    reach_out: RECT,
}

/// What [`Layout::new`] needs measured: the height of the headline and the
/// body at a width, and the width of a button's label.
trait Measure {
    fn headline_height(&self, width: i32) -> i32;
    fn body_height(&self, width: i32) -> i32;
    fn label_width(&self, label: &str) -> i32;
}

fn rect(left: i32, top: i32, width: i32, height: i32) -> RECT {
    RECT {
        left,
        top,
        right: left + width,
        bottom: top + height,
    }
}

impl Layout {
    /// The card centred in a `w` by `h` client area. The buttons sit side
    /// by side, or stacked at full width when they don't fit.
    fn new(w: i32, h: i32, m: Metrics, measure: &impl Measure) -> Layout {
        let card_w = m.px(CARD_MAX_WIDTH).min(w - 2 * m.px(OUTER_MARGIN)).max(1);
        let inner = (card_w - 2 * m.px(PADDING)).max(1);
        let headline_h = measure.headline_height(inner);
        let body_h = measure.body_height(inner);
        let back_w = measure.label_width(GO_BACK) + 2 * m.px(BUTTON_PAD_X);
        let reach_w = measure.label_width(REACH_OUT) + 2 * m.px(BUTTON_PAD_X);
        let bh = m.px(BUTTON_HEIGHT);
        let gap = m.px(BUTTON_GAP);
        let side_by_side = back_w + gap + reach_w <= inner;
        let buttons_h = if side_by_side { bh } else { 2 * bh + gap };
        let card_h = m.px(BEAM)
            + 2 * m.px(PADDING)
            + m.px(ICON)
            + m.px(AFTER_EYEBROW)
            + headline_h
            + m.px(AFTER_HEADLINE)
            + body_h
            + m.px(AFTER_BODY)
            + buttons_h;
        let left = (w - card_w) / 2;
        let top = ((h - card_h) / 2).max(0);
        let card = rect(left, top, card_w, card_h);
        let x = left + m.px(PADDING);
        let mut y = top + m.px(BEAM) + m.px(PADDING);
        let icon = rect(x, y, m.px(ICON), m.px(ICON));
        let eyebrow_x = icon.right + m.px(ICON_GAP);
        let eyebrow = rect(eyebrow_x, y, (x + inner - eyebrow_x).max(1), m.px(ICON));
        y += m.px(ICON) + m.px(AFTER_EYEBROW);
        let headline = rect(x, y, inner, headline_h);
        y += headline_h + m.px(AFTER_HEADLINE);
        let body = rect(x, y, inner, body_h);
        y += body_h + m.px(AFTER_BODY);
        let (go_back, reach_out) = if side_by_side {
            let a = rect(x, y, back_w, bh);
            (a, rect(a.right + gap, y, reach_w, bh))
        } else {
            (rect(x, y, inner, bh), rect(x, y + bh + gap, inner, bh))
        };
        Layout {
            card,
            icon,
            eyebrow,
            headline,
            body,
            go_back,
            reach_out,
        }
    }
}

/// Measures with a DC and this window's fonts.
struct DcMeasure<'a> {
    dc: HDC,
    fonts: &'a Fonts,
    host: &'a str,
}

impl DcMeasure<'_> {
    fn height(&self, font: HFONT, text: &str, width: i32) -> i32 {
        let mut r = rect(0, 0, width, 0);
        draw_text(self.dc, font, text, &mut r, WRAP | DT_CALCRECT);
        r.bottom - r.top
    }
}

impl Measure for DcMeasure<'_> {
    fn headline_height(&self, width: i32) -> i32 {
        self.height(self.fonts.headline, &headline(self.host), width)
    }
    fn body_height(&self, width: i32) -> i32 {
        self.height(self.fonts.body, BODY, width)
    }
    fn label_width(&self, label: &str) -> i32 {
        let mut r = RECT::default();
        draw_text(
            self.dc,
            self.fonts.button,
            label,
            &mut r,
            DT_SINGLELINE | DT_NOPREFIX | DT_CALCRECT,
        );
        r.right - r.left
    }
}

/// Wrapped like an edit control, so a long host without spaces breaks too.
const WRAP: DRAW_TEXT_FORMAT =
    DRAW_TEXT_FORMAT(DT_LEFT.0 | DT_WORDBREAK.0 | DT_EDITCONTROL.0 | DT_NOPREFIX.0);

fn draw_text(dc: HDC, font: HFONT, text: &str, r: &mut RECT, format: DRAW_TEXT_FORMAT) {
    let mut t: Vec<u16> = text.encode_utf16().collect();
    // SAFETY: a font of ours selected into a DC of ours, and restored.
    unsafe {
        let old = SelectObject(dc, HGDIOBJ(font.0));
        DrawTextW(dc, &mut t, r, format);
        SelectObject(dc, old);
    }
}

/// A filled rounded rectangle with a one-pixel border.
fn round_rect(dc: HDC, r: RECT, radius: i32, fill: COLORREF, border: COLORREF) {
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

fn fill(dc: HDC, r: &RECT, colour: COLORREF) {
    // SAFETY: a brush made here and deleted.
    unsafe {
        let brush = CreateSolidBrush(colour);
        FillRect(dc, r, brush);
        let _ = DeleteObject(HGDIOBJ(brush.0));
    }
}

impl Window {
    fn create_buttons(&self, parent: HWND) {
        for (id, label, slot) in [
            (ID_GO_BACK, GO_BACK, &self.go_back),
            (ID_REACH_OUT, REACH_OUT, &self.reach_out),
        ] {
            let title = wide(label);
            // SAFETY: a child control of this window, with a static class;
            // `title` outlives the call (the control copies it).
            let button = unsafe {
                CreateWindowExW(
                    WINDOW_EX_STYLE(0),
                    w!("BUTTON"),
                    PCWSTR(title.as_ptr()),
                    WS_CHILD | WS_VISIBLE | WS_TABSTOP | WINDOW_STYLE(BS_OWNERDRAW as u32),
                    0,
                    0,
                    1,
                    1,
                    Some(parent),
                    Some(HMENU(id as *mut c_void)),
                    None,
                    None,
                )
            };
            if let Ok(button) = button {
                slot.set(button.0 as isize);
            }
        }
    }

    /// Apply the newest command.
    fn apply(&self, hwnd: HWND) {
        let cmd = self
            .shared
            .cmd
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take();
        match cmd {
            None => {}
            Some(Cmd::Hide) => {
                // SAFETY: our own window.
                let _ = unsafe { ShowWindow(hwnd, SW_HIDE) };
            }
            Some(Cmd::Show {
                host,
                frame,
                pid,
                browser,
            }) => {
                self.pid.set(pid);
                self.browser.set(browser);
                let changed = *self.host.borrow() != host;
                if changed {
                    *self.host.borrow_mut() = host;
                }
                let r = match self.shared.placement {
                    Placement::FollowWindow => rect_of(frame),
                    Placement::WholeScreen => {
                        monitor_rect(HWND(browser as *mut c_void)).unwrap_or_else(|| rect_of(frame))
                    }
                };
                let (w, h) = (r.right - r.left, r.bottom - r.top);
                // SAFETY: our own window; topmost without activating.
                let _ = unsafe {
                    SetWindowPos(
                        hwnd,
                        Some(HWND_TOPMOST),
                        r.left,
                        r.top,
                        w,
                        h,
                        SWP_NOACTIVATE | SWP_SHOWWINDOW,
                    )
                };
                // SAFETY: our own window. Its DPI is that of the monitor it
                // is now on.
                let rescaled = self.rescale(Metrics::for_dpi(unsafe { GetDpiForWindow(hwnd) }));
                if changed || rescaled {
                    self.repaint(hwnd);
                } else {
                    self.place_buttons(hwnd);
                }
            }
        }
    }

    /// Make the fonts and the icon again for `m`, if it is new. Whether it
    /// was.
    fn rescale(&self, m: Metrics) -> bool {
        if m == self.metrics.get() {
            return false;
        }
        self.metrics.set(m);
        *self.fonts.borrow_mut() = Fonts::new(m);
        if let Some(old) = self.icon.replace(crate::ui::icon::faro_icon(m.px(ICON))) {
            // SAFETY: made by `CreateIconFromResourceEx`, destroyed once,
            // and no longer drawn.
            let _ = unsafe { DestroyIcon(old) };
        }
        true
    }

    fn repaint(&self, hwnd: HWND) {
        self.place_buttons(hwnd);
        // SAFETY: our own window and its children.
        unsafe {
            let _ = InvalidateRect(Some(hwnd), None, false);
            for b in [self.go_back.get(), self.reach_out.get()] {
                if b != 0 {
                    let _ = InvalidateRect(Some(HWND(b as *mut c_void)), None, false);
                }
            }
        }
    }

    /// The layout for the window's client area now.
    fn layout(&self, hwnd: HWND, dc: HDC) -> Layout {
        let mut client = RECT::default();
        // SAFETY: our own window, a valid out-buffer.
        let _ = unsafe { GetClientRect(hwnd, &mut client) };
        let host = self.host.borrow();
        let fonts = self.fonts.borrow();
        let measure = DcMeasure {
            dc,
            fonts: &fonts,
            host: &host,
        };
        Layout::new(
            client.right - client.left,
            client.bottom - client.top,
            self.metrics.get(),
            &measure,
        )
    }

    /// Move the buttons to where the layout puts them.
    fn place_buttons(&self, hwnd: HWND) {
        // SAFETY: the window's DC, released below.
        let dc = unsafe { GetDC(Some(hwnd)) };
        let l = self.layout(hwnd, dc);
        // SAFETY: released once.
        unsafe { ReleaseDC(Some(hwnd), dc) };
        for (b, r) in [
            (self.go_back.get(), l.go_back),
            (self.reach_out.get(), l.reach_out),
        ] {
            if b != 0 {
                // SAFETY: our own child window.
                let _ = unsafe {
                    MoveWindow(
                        HWND(b as *mut c_void),
                        r.left,
                        r.top,
                        r.right - r.left,
                        r.bottom - r.top,
                        true,
                    )
                };
            }
        }
    }

    fn paint(&self, hwnd: HWND) {
        let c = self.colours.get();
        let m = self.metrics.get();
        let fonts = self.fonts.borrow();
        let mut ps = PAINTSTRUCT::default();
        // SAFETY: the standard paint sequence on our own window, drawn into
        // a bitmap of the client's size and copied in one go; every object
        // selected is restored and everything made here is deleted.
        unsafe {
            let hdc = BeginPaint(hwnd, &mut ps);
            let mut client = RECT::default();
            let _ = GetClientRect(hwnd, &mut client);
            let (w, h) = (client.right.max(1), client.bottom.max(1));
            let mem = CreateCompatibleDC(Some(hdc));
            let bmp = CreateCompatibleBitmap(hdc, w, h);
            let old_bmp = SelectObject(mem, HGDIOBJ(bmp.0));
            let l = self.layout(hwnd, mem);

            fill(mem, &client, c.bg);
            // The card, with the beam showing along its top edge.
            round_rect(mem, l.card, m.px(RADIUS), c.brand, c.brand);
            let body = RECT {
                top: l.card.top + m.px(BEAM),
                ..l.card
            };
            round_rect(mem, body, m.px(RADIUS), c.surface, c.border);

            if let Some(icon) = self.icon.get() {
                let _ = DrawIconEx(
                    mem,
                    l.icon.left,
                    l.icon.top,
                    icon,
                    m.px(ICON),
                    m.px(ICON),
                    0,
                    None,
                    DI_NORMAL,
                );
            }
            SetBkMode(mem, TRANSPARENT);
            SetTextColor(mem, c.muted);
            let mut r = l.eyebrow;
            draw_text(
                mem,
                fonts.eyebrow,
                EYEBROW,
                &mut r,
                DT_LEFT | DT_SINGLELINE | DT_VCENTER | DT_NOPREFIX,
            );
            SetTextColor(mem, c.text);
            let mut r = l.headline;
            let words = headline(&self.host.borrow());
            draw_text(mem, fonts.headline, &words, &mut r, WRAP);
            SetTextColor(mem, c.muted);
            let mut r = l.body;
            draw_text(mem, fonts.body, BODY, &mut r, WRAP);

            let _ = BitBlt(hdc, 0, 0, w, h, Some(mem), 0, 0, SRCCOPY);
            SelectObject(mem, old_bmp);
            let _ = DeleteObject(HGDIOBJ(bmp.0));
            let _ = DeleteDC(mem);
            let _ = EndPaint(hwnd, &ps);
        }
    }

    /// A button: Go back filled with the accent and Reach out outlined, as
    /// the web app's primary and secondary buttons; darker while pressed.
    fn draw_button(&self, item: &DRAWITEMSTRUCT) {
        let c = self.colours.get();
        let m = self.metrics.get();
        let fonts = self.fonts.borrow();
        let pressed = item.itemState.0 & ODS_SELECTED.0 != 0;
        let primary = item.CtlID as usize == ID_GO_BACK;
        let (fill_c, border_c, text_c) = match (primary, pressed) {
            (true, false) => (c.accent, c.accent, c.accent_text),
            (true, true) => (c.accent_hover, c.accent_hover, c.accent_text),
            (false, false) => (c.surface, c.border_strong, c.text),
            (false, true) => (c.surface_hover, c.border_strong, c.text),
        };
        let dc = item.hDC;
        let r = item.rcItem;
        // The card shows in the corners the rounding leaves.
        fill(dc, &r, c.surface);
        round_rect(dc, r, m.px(BUTTON_RADIUS), fill_c, border_c);
        let label = if primary { GO_BACK } else { REACH_OUT };
        // SAFETY: the DC the system lent for this message.
        unsafe {
            SetBkMode(dc, TRANSPARENT);
            SetTextColor(dc, text_c);
        }
        let mut t = r;
        draw_text(
            dc,
            fonts.button,
            label,
            &mut t,
            DT_CENTER | DT_SINGLELINE | DT_VCENTER | DT_NOPREFIX,
        );
    }

    /// Alt+Left to the browser.
    fn go_back(&self) {
        self.shared.went_back.fetch_add(1, Ordering::SeqCst);
        let browser = self.browser.get();
        if browser != 0 {
            // The block screen never activates, so the browser still is in
            // front; asking again costs nothing and may be refused.
            // SAFETY: a plain call with a window handle; a stale one fails.
            let _ = unsafe { SetForegroundWindow(HWND(browser as *mut c_void)) };
        }
        send_back();
    }
}

fn key(vk: VIRTUAL_KEY, flags: KEYBD_EVENT_FLAGS) -> INPUT {
    INPUT {
        r#type: INPUT_KEYBOARD,
        Anonymous: INPUT_0 {
            ki: KEYBDINPUT {
                wVk: vk,
                wScan: 0,
                dwFlags: flags,
                time: 0,
                dwExtraInfo: 0,
            },
        },
    }
}

/// Alt+Left, to whichever window is in front.
fn send_back() {
    let inputs = [
        key(VK_MENU, KEYBD_EVENT_FLAGS(0)),
        key(VK_LEFT, KEYEVENTF_EXTENDEDKEY),
        key(VK_LEFT, KEYEVENTF_EXTENDEDKEY | KEYEVENTF_KEYUP),
        key(VK_MENU, KEYEVENTF_KEYUP),
    ];
    // SAFETY: an array of valid `INPUT`s and their size.
    let sent = unsafe { SendInput(&inputs, size_of::<INPUT>() as i32) };
    if sent as usize != inputs.len() {
        // SAFETY: reads the thread's last error.
        let e = unsafe { GetLastError() };
        tracing::warn!(?e, sent, "the Back shortcut was not fully sent");
    }
}

fn rect_of(f: ScreenRect) -> RECT {
    RECT {
        left: f.x.round() as i32,
        top: f.y.round() as i32,
        right: (f.x + f.width).round() as i32,
        bottom: (f.y + f.height).round() as i32,
    }
}

/// The monitor `hwnd` is on, in screen coordinates.
fn monitor_rect(hwnd: HWND) -> Option<RECT> {
    // SAFETY: plain calls; `info` is a valid out-buffer with `cbSize` set.
    unsafe {
        let m = MonitorFromWindow(hwnd, MONITOR_DEFAULTTONEAREST);
        let mut info = MONITORINFO {
            cbSize: size_of::<MONITORINFO>() as u32,
            ..Default::default()
        };
        GetMonitorInfoW(m, &mut info)
            .as_bool()
            .then_some(info.rcMonitor)
    }
}

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

/// The visible frame of `hwnd` (without the invisible resize border), for
/// the block screen. `None` when it can't be read or is empty.
pub fn visible_frame(hwnd: HWND) -> Option<ScreenRect> {
    let mut r = RECT::default();
    // SAFETY: a `RECT` out-buffer of the size passed.
    unsafe {
        DwmGetWindowAttribute(
            hwnd,
            DWMWA_EXTENDED_FRAME_BOUNDS,
            (&mut r as *mut RECT).cast(),
            size_of::<RECT>() as u32,
        )
    }
    .ok()?;
    let f = ScreenRect::new(
        f64::from(r.left),
        f64::from(r.top),
        f64::from(r.right - r.left),
        f64::from(r.bottom - r.top),
    );
    f.is_usable().then_some(f)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Measures as if every character were 8 by 20 pixels (30 for the
    /// headline).
    struct Fixed {
        host: &'static str,
    }

    fn lines(text: &str, width: i32) -> i32 {
        let per_line = usize::try_from(width / 8).unwrap_or(1).max(1);
        i32::try_from(text.chars().count().div_ceil(per_line).max(1)).unwrap_or(1)
    }

    impl Measure for Fixed {
        fn headline_height(&self, width: i32) -> i32 {
            30 * lines(&headline(self.host), width)
        }
        fn body_height(&self, width: i32) -> i32 {
            20 * lines(BODY, width)
        }
        fn label_width(&self, label: &str) -> i32 {
            8 * i32::try_from(label.chars().count()).unwrap_or(0)
        }
    }

    const AT_96: Metrics = Metrics { scale: 100 };

    fn inside(inner: RECT, outer: RECT) -> bool {
        inner.left >= outer.left
            && inner.right <= outer.right
            && inner.top >= outer.top
            && inner.bottom <= outer.bottom
    }

    #[test]
    fn the_card_is_centred_with_everything_inside_it() {
        let l = Layout::new(
            1200,
            800,
            AT_96,
            &Fixed {
                host: "example.com",
            },
        );
        assert_eq!(l.card.right - l.card.left, CARD_MAX_WIDTH);
        assert_eq!((l.card.left + l.card.right) / 2, 600);
        assert!(((l.card.top + l.card.bottom) / 2 - 400).abs() <= 1);
        for part in [
            l.icon,
            l.eyebrow,
            l.headline,
            l.body,
            l.go_back,
            l.reach_out,
        ] {
            assert!(inside(part, l.card), "{part:?} outside {:?}", l.card);
        }
        // Top to bottom, and the buttons side by side, Go back first.
        assert!(l.headline.top >= l.icon.bottom);
        assert!(l.body.top >= l.headline.bottom);
        assert!(l.go_back.top >= l.body.bottom);
        assert_eq!(l.go_back.top, l.reach_out.top);
        assert!(l.reach_out.left > l.go_back.right);
        assert_eq!(l.go_back.bottom - l.go_back.top, BUTTON_HEIGHT);
    }

    #[test]
    fn a_narrow_window_stacks_the_buttons_and_a_long_host_grows_the_card() {
        let short = Layout::new(1200, 800, AT_96, &Fixed { host: "a.example" });
        let long = Layout::new(
            1200,
            800,
            AT_96,
            &Fixed {
                host: "a-very-long-name-that-goes-on-and-on-and-on.example.com",
            },
        );
        assert!(long.card.bottom - long.card.top > short.card.bottom - short.card.top);

        let l = Layout::new(
            300,
            800,
            AT_96,
            &Fixed {
                host: "example.com",
            },
        );
        assert_eq!(l.card.right - l.card.left, 300 - 2 * OUTER_MARGIN);
        assert!(l.reach_out.top > l.go_back.bottom, "stacked");
        assert_eq!(l.go_back.left, l.reach_out.left);
        assert!(inside(l.reach_out, l.card));
        // Tiny: never negative sizes.
        let l = Layout::new(
            10,
            10,
            AT_96,
            &Fixed {
                host: "example.com",
            },
        );
        assert!(l.card.right > l.card.left);
        assert!(l.card.top >= 0);
    }

    #[test]
    fn sizes_follow_the_dpi() {
        let m = Metrics { scale: 150 };
        assert_eq!(m.px(BUTTON_HEIGHT), 57);
        let l = Layout::new(
            2400,
            1600,
            m,
            &Fixed {
                host: "example.com",
            },
        );
        assert_eq!(l.card.right - l.card.left, m.px(CARD_MAX_WIDTH));
    }

    #[test]
    fn colours_are_in_windows_order() {
        assert_eq!(rgb(Rgb(0x11, 0x22, 0x33)), COLORREF(0x0033_2211));
    }

    #[test]
    fn frames_round_to_pixels() {
        let r = rect_of(ScreenRect::new(-1200.4, 30.5, 800.0, 600.0));
        assert_eq!((r.left, r.top, r.right, r.bottom), (-1200, 31, -400, 631));
    }

    #[test]
    fn an_unusable_frame_is_refused_before_any_window_is_needed() {
        let mut s = WinBlockScreen {
            shared: Arc::new(Shared {
                cmd: Mutex::new(None),
                went_back: AtomicU32::new(0),
                reach_out: AtomicU32::new(0),
                hwnd: AtomicIsize::new(0),
                placement: Placement::FollowWindow,
            }),
        };
        let w = BrowserWindow {
            pid: 1,
            handle: 0,
            frame: ScreenRect::new(0.0, 0.0, 0.0, 0.0),
        };
        assert!(s.show("example.com", &w).is_err());
        assert_eq!(s.take_went_back(), 0);
        assert_eq!(s.take_reach_out(), 0);
    }

    /// The window can be made and told to show and hide (a desktop session
    /// is needed to see it; CI's has one, and it only has to not fail).
    #[test]
    fn the_window_takes_commands() {
        let Ok(mut s) = WinBlockScreen::new(Placement::FollowWindow) else {
            return;
        };
        let w = BrowserWindow {
            pid: std::process::id(),
            handle: 0,
            frame: ScreenRect::new(50.0, 50.0, 400.0, 300.0),
        };
        s.show("example.com", &w).unwrap();
        s.show("example.org", &w).unwrap();
        s.hide();
        std::thread::sleep(std::time::Duration::from_millis(50));
        assert_eq!(s.take_went_back(), 0);
        assert_eq!(s.take_reach_out(), 0);
    }

    /// The window covers the frame it was given, read back the way the
    /// agent reads the browser's. The test process isn't DPI aware, like
    /// the agent: at 150% the window used to come out half as big again.
    #[test]
    fn the_window_lands_exactly_on_the_frame() {
        let Ok(mut s) = WinBlockScreen::new(Placement::FollowWindow) else {
            return;
        };
        let frame = ScreenRect::new(100.0, 120.0, 800.0, 600.0);
        let w = BrowserWindow {
            pid: std::process::id(),
            handle: 0,
            frame,
        };
        s.show("example.com", &w).unwrap();
        let hwnd = HWND(s.shared.hwnd.load(Ordering::SeqCst) as *mut c_void);
        let mut got = None;
        for _ in 0..40 {
            std::thread::sleep(std::time::Duration::from_millis(50));
            got = visible_frame(hwnd);
            if got == Some(frame) {
                break;
            }
        }
        s.hide();
        // No desktop composition (some CI sessions): nothing to compare.
        if let Some(got) = got {
            assert_eq!(got, frame);
        }
    }
}
