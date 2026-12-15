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
//! * **The member's words and picture** (docs/BLOCKING.md §9.1, [`Chosen`]),
//!   when they chose them: under the body, "Words you chose for this
//!   moment", the passage in Georgia (Segoe UI where Georgia is missing),
//!   wrapping to the card's width, and the reference and source, all drawn
//!   with `DrawTextW` and `DT_NOPREFIX`, so an `&` in them is shown, and
//!   measured with `DT_CALCRECT`. The card grows to hold them; a passage
//!   that would push it past the window steps down in size until it fits
//!   (13 pixels at 96 DPI at the least). The day's picture, decoded from
//!   its bundled JPEG ([`crate::picture`]), stands beside the card on a
//!   graphite plate with its caption under it, when the window is wide and
//!   tall enough for both ([`show_art`]), and never in a high-contrast
//!   theme, where the words take the system's colours. Over the plate is an
//!   owner-drawn `STATIC` control whose text is the picture's description,
//!   so screen readers name it. Without a choice the block screen is as it
//!   always was.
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
//!
//! A tab another app opened has nothing to go back to. The agent sees that
//! the tab stayed where it was and asks for [`BlockScreen::close_tab`]:
//! Ctrl+W, sent the same way, and only while the browser the screen covers
//! is the foreground window.

use std::cell::{Cell, RefCell};
use std::ffi::c_void;
use std::sync::atomic::{AtomicIsize, AtomicU32, Ordering};
use std::sync::{mpsc, Arc, Mutex};

use crate::picture::{self, Picture};
use crate::theme::{
    draw_text, fill, font, mono_face, rgb, round_rect, serif_face, Colours, Metrics, WRAP,
};
use faro_platform::block_screen::{
    self as bs, headline, passage_size, show_art, BODY, CAPTION, EYEBROW, GO_BACK, PASSAGE_SIZES,
    PLATE, REACH_OUT, WORDS_LABEL,
};
use faro_platform::{
    BlockScreen, BrowserWindow, Chosen, Placement, PlatformError, Result, ScreenRect,
};
use windows::core::{w, PCWSTR};
use windows::Win32::Foundation::{GetLastError, HWND, LPARAM, LRESULT, RECT, WPARAM};
use windows::Win32::Graphics::Dwm::{DwmGetWindowAttribute, DWMWA_EXTENDED_FRAME_BOUNDS};
use windows::Win32::Graphics::Gdi::{
    BeginPaint, BitBlt, CreateCompatibleBitmap, CreateCompatibleDC, DeleteDC, DeleteObject,
    EndPaint, GetDC, GetMonitorInfoW, GetSysColorBrush, InvalidateRect, MonitorFromWindow,
    ReleaseDC, SelectObject, SetBkMode, SetBrushOrgEx, SetStretchBltMode, SetTextColor,
    StretchDIBits, BITMAPINFO, BITMAPINFOHEADER, BI_RGB, COLOR_WINDOW, DIB_RGB_COLORS, DT_CALCRECT,
    DT_CENTER, DT_LEFT, DT_NOPREFIX, DT_SINGLELINE, DT_VCENTER, FW_MEDIUM, FW_NORMAL, FW_SEMIBOLD,
    HALFTONE, HDC, HFONT, HGDIOBJ, MONITORINFO, MONITOR_DEFAULTTONEAREST, PAINTSTRUCT, SRCCOPY,
    STRETCH_BLT_MODE, TRANSPARENT,
};
use windows::Win32::System::LibraryLoader::GetModuleHandleW;
use windows::Win32::System::SystemServices::SS_OWNERDRAW;
use windows::Win32::UI::Controls::{DRAWITEMSTRUCT, ODS_SELECTED};
use windows::Win32::UI::HiDpi::{GetDpiForSystem, GetDpiForWindow};
use windows::Win32::UI::Input::KeyboardAndMouse::{
    SendInput, INPUT, INPUT_0, INPUT_KEYBOARD, KEYBDINPUT, KEYBD_EVENT_FLAGS,
    KEYEVENTF_EXTENDEDKEY, KEYEVENTF_KEYUP, VIRTUAL_KEY, VK_CONTROL, VK_LEFT, VK_MENU, VK_W,
};
use windows::Win32::UI::WindowsAndMessaging::{
    CreateWindowExW, DefWindowProcW, DestroyIcon, DestroyWindow, DispatchMessageW, DrawIconEx,
    GetClientRect, GetForegroundWindow, GetMessageW, GetWindowLongPtrW, LoadCursorW, MoveWindow,
    PostMessageW, PostQuitMessage, RegisterClassExW, SetCursor, SetForegroundWindow,
    SetWindowLongPtrW, SetWindowPos, SetWindowTextW, ShowWindow, TranslateMessage, BS_OWNERDRAW,
    CREATESTRUCTW, DI_NORMAL, GWLP_USERDATA, HICON, HMENU, HWND_TOPMOST, IDC_HAND, MSG,
    SWP_NOACTIVATE, SWP_SHOWWINDOW, SW_HIDE, SW_SHOWNA, WINDOW_EX_STYLE, WINDOW_STYLE, WM_APP,
    WM_CLOSE, WM_COMMAND, WM_CREATE, WM_DESTROY, WM_DRAWITEM, WM_ERASEBKGND, WM_MOUSEACTIVATE,
    WM_NCCREATE, WM_NCDESTROY, WM_PAINT, WM_SETCURSOR, WM_SETTINGCHANGE, WNDCLASSEXW, WS_CHILD,
    WS_EX_NOACTIVATE, WS_EX_TOOLWINDOW, WS_EX_TOPMOST, WS_POPUP, WS_TABSTOP, WS_VISIBLE,
};

/// Wakes the window: look in the command slot.
const WM_COMMAND_READY: u32 = WM_APP + 1;
/// The buttons' control ids.
const ID_GO_BACK: usize = 1;
const ID_REACH_OUT: usize = 2;
/// The picture's control, there for screen readers.
const ID_ART: usize = 3;
/// `MA_NOACTIVATE`.
const MA_NOACTIVATE: isize = 3;
/// `HTCLIENT`.
const HTCLIENT: usize = 1;

/// Longest host shown, so a hostile name can't fill the screen (a DNS name
/// is at most 253 bytes).
const MAX_HOST_CHARS: usize = 253;

// The layout, in pixels at 96 DPI (scaled by `Metrics::px`). The card
// follows the web app's: small radii, hairline borders, and a beam of Faro
// amber along its top edge.
const CARD_MAX_WIDTH: i32 = bs::CARD_MAX_WIDTH as i32;
const OUTER_MARGIN: i32 = bs::OUTER_MARGIN as i32;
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
// The member's words and the picture: `faro_platform::block_screen`'s, as
// the Mac's.
const BEFORE_WORDS: i32 = bs::BEFORE_WORDS as i32;
const WORDS_GAP: i32 = bs::WORDS_GAP as i32;
const SIZE_WORDS_LABEL: i32 = bs::SIZE_WORDS_LABEL as i32;
const SIZE_ATTRIBUTION: i32 = bs::SIZE_ATTRIBUTION as i32;
const SIZE_CAPTION: i32 = bs::SIZE_CAPTION as i32;
const ART_WIDTH: i32 = bs::ART_WIDTH as i32;
const ART_HEIGHT: i32 = bs::ART_HEIGHT as i32;
const PLATE_PADDING: i32 = bs::PLATE_PADDING as i32;
const AFTER_ART: i32 = bs::AFTER_ART as i32;
const ART_GAP: i32 = bs::ART_GAP as i32;
const PLATE_RADIUS: i32 = bs::PLATE_RADIUS as i32;

enum Cmd {
    Show {
        host: String,
        frame: ScreenRect,
        pid: u32,
        /// The browser's `HWND`.
        browser: isize,
        /// Boxed, so the command slot stays small.
        chosen: Box<Chosen>,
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
    fn show(&mut self, host: &str, over: &BrowserWindow, chosen: &Chosen) -> Result<()> {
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
            chosen: Box::new(chosen.clone()),
        })
    }

    fn hide(&mut self) {
        let _ = self.post(Cmd::Hide);
    }

    fn take_went_back(&mut self) -> u32 {
        self.shared.went_back.swap(0, Ordering::SeqCst)
    }

    fn close_tab(&mut self, over: &BrowserWindow) {
        // `SendInput` types into whichever window is in front. The block
        // screen never activates, so that is still the browser it covers;
        // if anything else got in front since the agent's last sample,
        // nothing is sent, and the next **Go back** tries again.
        // SAFETY: a plain call that reads the foreground window.
        let front = unsafe { GetForegroundWindow() };
        if over.handle == 0 || front.0 as usize as u64 != over.handle {
            tracing::warn!("the browser is no longer in front: its tab is not closed");
            return;
        }
        send_close_tab();
    }

    fn take_reach_out(&mut self) -> u32 {
        self.shared.reach_out.swap(0, Ordering::SeqCst)
    }
}

/// The fonts, made for one DPI.
struct Fonts {
    eyebrow: HFONT,
    headline: HFONT,
    body: HFONT,
    button: HFONT,
    words_label: HFONT,
    attribution: HFONT,
    caption: HFONT,
    /// The passage in the serif face, one for each of [`PASSAGE_SIZES`].
    passage: Vec<(f64, HFONT)>,
}

impl Fonts {
    fn new(m: Metrics) -> Fonts {
        let mono = mono_face();
        let serif = serif_face();
        Fonts {
            eyebrow: font(m.px(SIZE_EYEBROW), FW_MEDIUM, &mono, true),
            headline: font(m.px(SIZE_HEADLINE), FW_SEMIBOLD, "Segoe UI", false),
            body: font(m.px(SIZE_BODY), FW_NORMAL, "Segoe UI", false),
            button: font(m.px(SIZE_BUTTON), FW_MEDIUM, &mono, true),
            words_label: font(m.px(SIZE_WORDS_LABEL), FW_NORMAL, "Segoe UI", false),
            attribution: font(m.px(SIZE_ATTRIBUTION), FW_NORMAL, "Segoe UI", false),
            caption: font(m.px(SIZE_CAPTION), FW_NORMAL, "Segoe UI", false),
            passage: PASSAGE_SIZES
                .iter()
                .map(|&size| (size, font(m.px(size as i32), FW_NORMAL, &serif, false)))
                .collect(),
        }
    }

    /// The passage's font at `size` (one of [`PASSAGE_SIZES`]).
    fn passage(&self, size: f64) -> HFONT {
        self.passage
            .iter()
            .find(|(s, _)| *s == size)
            .or(self.passage.last())
            .map_or(self.body, |(_, f)| *f)
    }
}

impl Drop for Fonts {
    fn drop(&mut self) {
        let passage = self.passage.iter().map(|(_, f)| *f);
        for f in [
            self.eyebrow,
            self.headline,
            self.body,
            self.button,
            self.words_label,
            self.attribution,
            self.caption,
        ]
        .into_iter()
        .chain(passage)
        {
            // SAFETY: made by `CreateFontW`, deleted once, never selected
            // into a DC by then.
            let _ = unsafe { DeleteObject(HGDIOBJ(f.0)) };
        }
    }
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
    /// A high-contrast theme is on: the words in the system's colours, and
    /// no picture.
    high_contrast: Cell<bool>,
    /// The picture's control (`ID_ART`).
    art: Cell<isize>,
    /// What the member chose, as last applied.
    chosen: RefCell<Chosen>,
    /// `chosen`'s picture, decoded.
    picture: RefCell<Option<Picture>>,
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
        high_contrast: Cell::new(crate::theme::high_contrast()),
        art: Cell::new(0),
        chosen: RefCell::new(Chosen::default()),
        picture: RefCell::new(None),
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
                if item.CtlID as usize == ID_ART {
                    win.draw_art_item(item);
                } else {
                    win.draw_button(item);
                }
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
                win.high_contrast.set(crate::theme::high_contrast());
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
    words: Option<WordsLayout>,
    art: Option<ArtLayout>,
    go_back: RECT,
    reach_out: RECT,
}

/// What a layout holds besides the card's own parts.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct Parts {
    /// The member's words, and the line under them.
    words: bool,
    attribution: bool,
    /// The picture, beside the card (only when [`show_art`] says so).
    art: bool,
}

/// Where the member's words go on the card, and the passage's size (one
/// of [`PASSAGE_SIZES`], at 96 DPI).
#[derive(Debug, Clone, Copy, PartialEq)]
struct WordsLayout {
    label: RECT,
    passage: RECT,
    attribution: Option<RECT>,
    size: f64,
}

/// Where the picture's plate, the picture and its caption go.
#[derive(Debug, Clone, Copy, PartialEq)]
struct ArtLayout {
    plate: RECT,
    picture: RECT,
    caption: RECT,
}

impl ArtLayout {
    /// The picture and its caption on a plate at `plate`.
    fn on(plate: RECT, m: Metrics) -> ArtLayout {
        let pad = m.px(PLATE_PADDING);
        let picture = rect(
            plate.left + pad,
            plate.top + pad,
            m.px(ART_WIDTH),
            m.px(ART_HEIGHT),
        );
        let top = picture.bottom + m.px(AFTER_ART);
        let caption = rect(
            picture.left,
            top,
            m.px(ART_WIDTH),
            (plate.bottom - pad - top).max(0),
        );
        ArtLayout {
            plate,
            picture,
            caption,
        }
    }
}

/// What [`Layout::new`] needs measured: the height of the headline and the
/// body at a width, the width of a button's label, and the heights of the
/// member's words and the picture's caption.
trait Measure {
    fn headline_height(&self, width: i32) -> i32;
    fn body_height(&self, width: i32) -> i32;
    fn label_width(&self, label: &str) -> i32;
    fn words_label_height(&self, width: i32) -> i32;
    /// The passage at a width in the serif face of `size` (at 96 DPI).
    fn passage_height(&self, width: i32, size: f64) -> i32;
    fn attribution_height(&self, width: i32) -> i32;
    fn caption_height(&self, width: i32) -> i32;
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
    /// by side, or stacked at full width when they don't fit. With the
    /// member's words, they go between the body and the buttons and the
    /// card grows to hold them, the passage stepping down in size until the
    /// card fits the window (or is at the smallest). With the picture, the
    /// card and the plate are centred side by side, each centred top to
    /// bottom.
    fn new(w: i32, h: i32, m: Metrics, parts: Parts, measure: &impl Measure) -> Layout {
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
        let plain_h = m.px(BEAM)
            + 2 * m.px(PADDING)
            + m.px(ICON)
            + m.px(AFTER_EYEBROW)
            + headline_h
            + m.px(AFTER_HEADLINE)
            + body_h
            + m.px(AFTER_BODY)
            + buttons_h;
        // The member's words: (label, passage size, passage, attribution)
        // heights, and all they add to the card.
        let words = parts.words.then(|| {
            let label_h = measure.words_label_height(inner);
            let attribution_h = if parts.attribution {
                m.px(WORDS_GAP) + measure.attribution_height(inner)
            } else {
                0
            };
            let around = m.px(BEFORE_WORDS) + label_h + m.px(WORDS_GAP) + attribution_h;
            let room = h - 2 * m.px(OUTER_MARGIN);
            let size =
                passage_size(|size| plain_h + around + measure.passage_height(inner, size) <= room);
            let passage_h = measure.passage_height(inner, size);
            (label_h, size, passage_h, attribution_h, around + passage_h)
        });
        let card_h = plain_h + words.map_or(0, |w| w.4);
        let plate_w = m.px(ART_WIDTH) + 2 * m.px(PLATE_PADDING);
        let group_w = if parts.art {
            card_w + m.px(ART_GAP) + plate_w
        } else {
            card_w
        };
        let left = (w - group_w) / 2;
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
        y += body_h;
        let words = words.map(|(label_h, size, passage_h, attribution_h, _)| {
            y += m.px(BEFORE_WORDS);
            let label = rect(x, y, inner, label_h);
            y += label_h + m.px(WORDS_GAP);
            let passage = rect(x, y, inner, passage_h);
            y += passage_h;
            let attribution = parts.attribution.then(|| {
                let r = rect(
                    x,
                    y + m.px(WORDS_GAP),
                    inner,
                    attribution_h - m.px(WORDS_GAP),
                );
                y += attribution_h;
                r
            });
            WordsLayout {
                label,
                passage,
                attribution,
                size,
            }
        });
        y += m.px(AFTER_BODY);
        let (go_back, reach_out) = if side_by_side {
            let a = rect(x, y, back_w, bh);
            (a, rect(a.right + gap, y, reach_w, bh))
        } else {
            (rect(x, y, inner, bh), rect(x, y + bh + gap, inner, bh))
        };
        let art = parts.art.then(|| {
            let caption_h = measure.caption_height(m.px(ART_WIDTH));
            let plate_h = 2 * m.px(PLATE_PADDING) + m.px(ART_HEIGHT) + m.px(AFTER_ART) + caption_h;
            let plate = rect(
                card.right + m.px(ART_GAP),
                ((h - plate_h) / 2).max(0),
                plate_w,
                plate_h,
            );
            ArtLayout::on(plate, m)
        });
        Layout {
            card,
            icon,
            eyebrow,
            headline,
            body,
            words,
            art,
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
    chosen: &'a Chosen,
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
    fn words_label_height(&self, width: i32) -> i32 {
        self.height(self.fonts.words_label, WORDS_LABEL, width)
    }
    fn passage_height(&self, width: i32, size: f64) -> i32 {
        let passage = self
            .chosen
            .words
            .as_ref()
            .map_or("", |w| w.passage.as_str());
        self.height(self.fonts.passage(size), passage, width)
    }
    fn attribution_height(&self, width: i32) -> i32 {
        let line = self.chosen.words.as_ref().and_then(|w| w.attribution());
        self.height(self.fonts.attribution, line.as_deref().unwrap_or(""), width)
    }
    fn caption_height(&self, width: i32) -> i32 {
        let caption = self.chosen.art.as_ref().map_or("", |a| a.caption.as_str());
        self.height(self.fonts.caption, caption, width)
    }
}

/// Wrapped like an edit control, so a long host without spaces breaks too.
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
        // The picture, for screen readers: an owner-drawn static whose text
        // is the picture's description. Hidden until there is a picture.
        // SAFETY: a child control of this window, with a static class.
        let art = unsafe {
            CreateWindowExW(
                WINDOW_EX_STYLE(0),
                w!("STATIC"),
                w!(""),
                WS_CHILD | WINDOW_STYLE(SS_OWNERDRAW.0),
                0,
                0,
                1,
                1,
                Some(parent),
                Some(HMENU(ID_ART as *mut c_void)),
                None,
                None,
            )
        };
        if let Ok(art) = art {
            self.art.set(art.0 as isize);
        }
    }

    /// Take what the member chose: decode a new picture, and name it for
    /// screen readers. Whether each is shown is the layout's to say.
    fn choose(&self, chosen: Chosen) {
        if self.chosen.borrow().art != chosen.art {
            *self.picture.borrow_mut() = chosen.art.as_ref().and_then(|a| picture::decode(a.jpeg));
            let art = self.art.get();
            if art != 0 {
                let alt = wide(chosen.art.as_ref().map_or("", |a| a.alt.as_str()));
                // SAFETY: our own child window; `alt` outlives the call (the
                // control copies it).
                let _ = unsafe { SetWindowTextW(HWND(art as *mut c_void), PCWSTR(alt.as_ptr())) };
            }
        }
        *self.chosen.borrow_mut() = chosen;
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
                chosen,
            }) => {
                self.pid.set(pid);
                self.browser.set(browser);
                let mut changed = *self.host.borrow() != host;
                if changed {
                    *self.host.borrow_mut() = host;
                }
                if *self.chosen.borrow() != *chosen {
                    self.choose(*chosen);
                    changed = true;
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
            for b in [self.go_back.get(), self.reach_out.get(), self.art.get()] {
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
        let chosen = self.chosen.borrow();
        let m = self.metrics.get();
        let (w, h) = (client.right - client.left, client.bottom - client.top);
        // `show_art` is in 96-DPI pixels.
        let unscaled = |v: i32| f64::from(v) * 100.0 / f64::from(m.scale.max(1));
        let parts = Parts {
            words: chosen.words.is_some(),
            attribution: chosen
                .words
                .as_ref()
                .is_some_and(|w| w.attribution().is_some()),
            art: chosen.art.is_some()
                && self.picture.borrow().is_some()
                && !self.high_contrast.get()
                && show_art(unscaled(w), unscaled(h)),
        };
        let measure = DcMeasure {
            dc,
            fonts: &fonts,
            host: &host,
            chosen: &chosen,
        };
        Layout::new(w, h, m, parts, &measure)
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
        let art = self.art.get();
        if art != 0 {
            let art = HWND(art as *mut c_void);
            // SAFETY: our own child window; shown without activating.
            unsafe {
                match l.art {
                    Some(a) => {
                        let r = a.plate;
                        let _ = MoveWindow(
                            art,
                            r.left,
                            r.top,
                            r.right - r.left,
                            r.bottom - r.top,
                            true,
                        );
                        let _ = ShowWindow(art, SW_SHOWNA);
                    }
                    None => {
                        let _ = ShowWindow(art, SW_HIDE);
                    }
                }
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
            let chosen = self.chosen.borrow();
            if let (Some(wl), Some(words)) = (l.words, &chosen.words) {
                // Plain text, with `DT_NOPREFIX` (in `WRAP`): an `&` in the
                // member's words is shown, not taken for a mnemonic.
                let mut r = wl.label;
                draw_text(mem, fonts.words_label, WORDS_LABEL, &mut r, WRAP);
                SetTextColor(mem, c.text);
                let mut r = wl.passage;
                draw_text(mem, fonts.passage(wl.size), &words.passage, &mut r, WRAP);
                if let (Some(mut r), Some(line)) = (wl.attribution, words.attribution()) {
                    SetTextColor(mem, c.muted);
                    draw_text(mem, fonts.attribution, &line, &mut r, WRAP);
                }
            }
            if let Some(a) = l.art {
                // Under the picture's control, which draws the same.
                self.draw_art(mem, a, c.bg);
            }

            let _ = BitBlt(hdc, 0, 0, w, h, Some(mem), 0, 0, SRCCOPY);
            SelectObject(mem, old_bmp);
            let _ = DeleteObject(HGDIOBJ(bmp.0));
            let _ = DeleteDC(mem);
            let _ = EndPaint(hwnd, &ps);
        }
    }

    /// The picture's control: the plate, the picture and the caption, as
    /// the window draws them under it.
    fn draw_art_item(&self, item: &DRAWITEMSTRUCT) {
        let a = ArtLayout::on(item.rcItem, self.metrics.get());
        self.draw_art(item.hDC, a, self.colours.get().bg);
    }

    /// The plate, graphite in either theme, with the picture and its
    /// caption; `bg` shows in the corners the rounding leaves.
    fn draw_art(&self, dc: HDC, a: ArtLayout, bg: windows::Win32::Foundation::COLORREF) {
        let m = self.metrics.get();
        fill(dc, &a.plate, bg);
        round_rect(dc, a.plate, m.px(PLATE_RADIUS), rgb(PLATE), rgb(PLATE));
        if let Some(p) = self.picture.borrow().as_ref() {
            draw_picture(dc, a.picture, p);
        }
        let chosen = self.chosen.borrow();
        let caption = chosen.art.as_ref().map_or("", |a| a.caption.as_str());
        let fonts = self.fonts.borrow();
        // SAFETY: a DC of ours, or the one the system lent for this message.
        unsafe {
            SetBkMode(dc, TRANSPARENT);
            SetTextColor(dc, rgb(CAPTION));
        }
        let mut r = a.caption;
        draw_text(dc, fonts.caption, caption, &mut r, WRAP);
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

/// `p` scaled into `r`, smoothly.
fn draw_picture(dc: HDC, r: RECT, p: &Picture) {
    let (Ok(width), Ok(height)) = (i32::try_from(p.width), i32::try_from(p.height)) else {
        return;
    };
    let bmi = BITMAPINFO {
        bmiHeader: BITMAPINFOHEADER {
            biSize: size_of::<BITMAPINFOHEADER>() as u32,
            biWidth: width,
            // Negative: top-down rows, as decoded.
            biHeight: -height,
            biPlanes: 1,
            biBitCount: 32,
            biCompression: BI_RGB.0,
            ..Default::default()
        },
        ..Default::default()
    };
    // SAFETY: a valid BITMAPINFO for a 32-bpp top-down DIB whose
    // `width * height * 4` bytes `p.bgra` holds (`picture::decode` checks
    // the length), read only during the call; the stretch mode is restored.
    unsafe {
        let old = SetStretchBltMode(dc, HALFTONE);
        // `HALFTONE` needs the brush origin set again.
        let _ = SetBrushOrgEx(dc, 0, 0, None);
        StretchDIBits(
            dc,
            r.left,
            r.top,
            r.right - r.left,
            r.bottom - r.top,
            0,
            0,
            width,
            height,
            Some(p.bgra.as_ptr().cast()),
            &bmi,
            DIB_RGB_COLORS,
            SRCCOPY,
        );
        SetStretchBltMode(dc, STRETCH_BLT_MODE(old));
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
    send_keys(
        &[
            key(VK_MENU, KEYBD_EVENT_FLAGS(0)),
            key(VK_LEFT, KEYEVENTF_EXTENDEDKEY),
            key(VK_LEFT, KEYEVENTF_EXTENDEDKEY | KEYEVENTF_KEYUP),
            key(VK_MENU, KEYEVENTF_KEYUP),
        ],
        "Back",
    );
}

/// Ctrl+W, to whichever window is in front. A virtual key, so it is the W
/// of whatever keyboard layout is in use.
fn send_close_tab() {
    send_keys(
        &[
            key(VK_CONTROL, KEYBD_EVENT_FLAGS(0)),
            key(VK_W, KEYBD_EVENT_FLAGS(0)),
            key(VK_W, KEYEVENTF_KEYUP),
            key(VK_CONTROL, KEYEVENTF_KEYUP),
        ],
        "Close Tab",
    );
}

fn send_keys(inputs: &[INPUT], shortcut: &str) {
    // SAFETY: an array of valid `INPUT`s and their size.
    let sent = unsafe { SendInput(inputs, size_of::<INPUT>() as i32) };
    if sent as usize != inputs.len() {
        // SAFETY: reads the thread's last error.
        let e = unsafe { GetLastError() };
        tracing::warn!(?e, sent, shortcut, "the shortcut was not fully sent");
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
        fn words_label_height(&self, width: i32) -> i32 {
            20 * lines(WORDS_LABEL, width)
        }
        /// A 600-character passage, each character `size` * 0.4 wide and
        /// each line `size` * 1.5 high.
        fn passage_height(&self, width: i32, size: f64) -> i32 {
            let per_line = (f64::from(width) / (size * 0.4)).floor().max(1.0);
            ((600.0 / per_line).ceil() * (size * 1.5).ceil()) as i32
        }
        fn attribution_height(&self, width: i32) -> i32 {
            20 * lines("1 Corinthians 10:13 \u{b7} BSB", width)
        }
        fn caption_height(&self, width: i32) -> i32 {
            16 * lines(
                "Knight, Death, and the Devil \u{b7} Albrecht D\u{fc}rer, 1513",
                width,
            )
        }
    }

    const PLAIN: Parts = Parts {
        words: false,
        attribution: false,
        art: false,
    };
    const WORDS: Parts = Parts {
        words: true,
        attribution: true,
        art: false,
    };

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
            PLAIN,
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
        let short = Layout::new(1200, 800, AT_96, PLAIN, &Fixed { host: "a.example" });
        let long = Layout::new(
            1200,
            800,
            AT_96,
            PLAIN,
            &Fixed {
                host: "a-very-long-name-that-goes-on-and-on-and-on.example.com",
            },
        );
        assert!(long.card.bottom - long.card.top > short.card.bottom - short.card.top);

        let l = Layout::new(
            300,
            800,
            AT_96,
            PLAIN,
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
            PLAIN,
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
            PLAIN,
            &Fixed {
                host: "example.com",
            },
        );
        assert_eq!(l.card.right - l.card.left, m.px(CARD_MAX_WIDTH));
    }

    const HOST: Fixed = Fixed {
        host: "example.com",
    };

    /// The member's words go between the body and the buttons, inside the
    /// card, and the card grows to hold them.
    #[test]
    fn the_words_grow_the_card_between_the_body_and_the_buttons() {
        let plain = Layout::new(1200, 1400, AT_96, PLAIN, &HOST);
        let l = Layout::new(1200, 1400, AT_96, WORDS, &HOST);
        assert!(plain.words.is_none() && plain.art.is_none());
        let w = l.words.expect("the words");
        assert_eq!(w.size, PASSAGE_SIZES[0], "room for the largest size");
        let attribution = w.attribution.expect("the attribution");
        for part in [w.label, w.passage, attribution, l.go_back, l.reach_out] {
            assert!(inside(part, l.card), "{part:?} outside {:?}", l.card);
        }
        assert!(w.label.top >= l.body.bottom + BEFORE_WORDS);
        assert!(w.passage.top >= w.label.bottom);
        assert!(attribution.top >= w.passage.bottom);
        assert!(l.go_back.top >= attribution.bottom + AFTER_BODY);
        assert_eq!(
            (l.card.bottom - l.card.top) - (plain.card.bottom - plain.card.top),
            BEFORE_WORDS
                + (w.label.bottom - w.label.top)
                + WORDS_GAP
                + (w.passage.bottom - w.passage.top)
                + WORDS_GAP
                + (attribution.bottom - attribution.top)
        );
        let l = Layout::new(
            1200,
            1400,
            AT_96,
            Parts {
                attribution: false,
                ..WORDS
            },
            &HOST,
        );
        assert_eq!(l.words.unwrap().attribution, None);
    }

    /// A long passage in a short window steps down until the card fits,
    /// and is never cut off: at worst the smallest size, from the top.
    #[test]
    fn a_long_passage_steps_down_to_fit_the_window() {
        let roomy = Layout::new(1200, 1400, AT_96, WORDS, &HOST);
        let short = Layout::new(1200, 640, AT_96, WORDS, &HOST);
        let (roomy_w, short_w) = (roomy.words.unwrap(), short.words.unwrap());
        assert!(short_w.size < roomy_w.size, "{short_w:?}");
        assert!(short.card.bottom - short.card.top <= 640 - 2 * OUTER_MARGIN);
        assert!(inside(short_w.passage, short.card));
        let tiny = Layout::new(1200, 300, AT_96, WORDS, &HOST);
        assert_eq!(tiny.words.unwrap().size, 13.0);
        assert_eq!(tiny.card.top, 0);
    }

    /// The picture's plate stands beside the card, the two centred
    /// together, at any DPI.
    #[test]
    fn the_picture_stands_beside_the_card() {
        for m in [AT_96, Metrics { scale: 150 }] {
            let l = Layout::new(
                m.px(1200),
                m.px(800),
                m,
                Parts { art: true, ..WORDS },
                &HOST,
            );
            let a = l.art.expect("the picture");
            assert_eq!(l.card.right - l.card.left, m.px(CARD_MAX_WIDTH));
            assert_eq!(a.plate.left, l.card.right + m.px(ART_GAP));
            let right = m.px(1200) - a.plate.right;
            assert!((l.card.left - right).abs() <= 1, "centred together");
            assert!(inside(a.picture, a.plate) && inside(a.caption, a.plate));
            assert_eq!(a.picture.right - a.picture.left, m.px(ART_WIDTH));
            assert_eq!(a.picture.bottom - a.picture.top, m.px(ART_HEIGHT));
            assert!(a.caption.top >= a.picture.bottom);
            // The control over the plate lays the same out in its own
            // coordinates.
            let own = ArtLayout::on(
                rect(
                    0,
                    0,
                    a.plate.right - a.plate.left,
                    a.plate.bottom - a.plate.top,
                ),
                m,
            );
            assert_eq!(own.picture.left, a.picture.left - a.plate.left);
            assert_eq!(own.caption.bottom, a.caption.bottom - a.plate.top);
        }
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
        assert!(s.show("example.com", &w, &Chosen::default()).is_err());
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
        s.show("example.com", &w, &Chosen::default()).unwrap();
        s.show("example.org", &w, &Chosen::default()).unwrap();
        // With the member's words (an `&` among them) and a picture, in a
        // window wide enough for both, and then without again.
        let work = &faro_art::works()[0];
        let chosen = Chosen {
            words: faro_platform::Words::new("Mine & nobody else's.", "Ps 46:10", "BSB"),
            art: Some(faro_platform::Art {
                jpeg: work.jpeg,
                caption: work.caption(),
                alt: work.alt.clone(),
            }),
        };
        let wide = BrowserWindow {
            frame: ScreenRect::new(50.0, 50.0, 1000.0, 700.0),
            ..w
        };
        s.show("example.org", &wide, &chosen).unwrap();
        std::thread::sleep(std::time::Duration::from_millis(50));
        s.show("example.org", &wide, &Chosen::default()).unwrap();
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
        s.show("example.com", &w, &Chosen::default()).unwrap();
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
