//! The block screen on Windows (docs/BLOCKING.md §9): a borderless, opaque
//! Win32 window over the browser window's frame, with "Blocked by Faro. You
//! chose to block example.com." and one button, **Go back**, which sends the
//! browser its own Back shortcut (Alt+Left).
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
//!   so clicking **Go back** doesn't change it either. It exists only while
//!   a browser is in front on a blocked host, so a topmost window doesn't
//!   cover other apps for long.
//! * Opaque, painted in the system's window colors (so high-contrast themes
//!   work), in Segoe UI.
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
//! The agent is not per-monitor DPI aware, so coordinates are in the units
//! Windows gives a system-DPI-aware process; the browser frame and the block
//! screen are read and set in the same units, so they match.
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

use faro_platform::block_screen::{headline, GO_BACK};
use faro_platform::{BlockScreen, BrowserWindow, Placement, PlatformError, Result, ScreenRect};
use windows::core::{w, PCWSTR};
use windows::Win32::Foundation::{GetLastError, HWND, LPARAM, LRESULT, RECT, WPARAM};
use windows::Win32::Graphics::Dwm::{DwmGetWindowAttribute, DWMWA_EXTENDED_FRAME_BOUNDS};
use windows::Win32::Graphics::Gdi::{
    BeginPaint, CreateFontW, DeleteObject, DrawTextW, EndPaint, FillRect, GetMonitorInfoW,
    GetStockObject, GetSysColor, GetSysColorBrush, InvalidateRect, MonitorFromWindow, SelectObject,
    SetBkMode, SetTextColor, CLIP_DEFAULT_PRECIS, COLOR_WINDOW, COLOR_WINDOWTEXT, DEFAULT_CHARSET,
    DEFAULT_GUI_FONT, DEFAULT_QUALITY, DT_CENTER, DT_NOPREFIX, DT_WORDBREAK, FF_DONTCARE,
    FW_SEMIBOLD, HFONT, HGDIOBJ, MONITORINFO, MONITOR_DEFAULTTONEAREST, OUT_DEFAULT_PRECIS,
    PAINTSTRUCT, TRANSPARENT, VARIABLE_PITCH,
};
use windows::Win32::System::LibraryLoader::GetModuleHandleW;
use windows::Win32::UI::Input::KeyboardAndMouse::{
    SendInput, INPUT, INPUT_0, INPUT_KEYBOARD, KEYBDINPUT, KEYBD_EVENT_FLAGS,
    KEYEVENTF_EXTENDEDKEY, KEYEVENTF_KEYUP, VIRTUAL_KEY, VK_LEFT, VK_MENU,
};
use windows::Win32::UI::WindowsAndMessaging::{
    CreateWindowExW, DefWindowProcW, DestroyWindow, DispatchMessageW, GetMessageW,
    GetWindowLongPtrW, MoveWindow, PostMessageW, PostQuitMessage, RegisterClassExW, SendMessageW,
    SetForegroundWindow, SetWindowLongPtrW, SetWindowPos, ShowWindow, TranslateMessage,
    BS_PUSHBUTTON, CREATESTRUCTW, GWLP_USERDATA, HMENU, HWND_TOPMOST, MSG, SWP_NOACTIVATE,
    SWP_SHOWWINDOW, SW_HIDE, WINDOW_EX_STYLE, WINDOW_STYLE, WM_APP, WM_CLOSE, WM_COMMAND,
    WM_CREATE, WM_DESTROY, WM_ERASEBKGND, WM_MOUSEACTIVATE, WM_NCCREATE, WM_NCDESTROY, WM_PAINT,
    WM_SETFONT, WNDCLASSEXW, WS_CHILD, WS_EX_NOACTIVATE, WS_EX_TOOLWINDOW, WS_EX_TOPMOST, WS_POPUP,
    WS_TABSTOP, WS_VISIBLE,
};

/// Wakes the window: look in the command slot.
const WM_COMMAND_READY: u32 = WM_APP + 1;
/// The button's control id.
const ID_GO_BACK: usize = 1;
/// `MA_NOACTIVATE`.
const MA_NOACTIVATE: isize = 3;

/// Longest host shown, so a hostile name can't fill the screen (a DNS name
/// is at most 253 bytes).
const MAX_HOST_CHARS: usize = 253;

const LABEL_WIDTH: i32 = 640;
const LABEL_HEIGHT: i32 = 96;
const BUTTON_WIDTH: i32 = 120;
const BUTTON_HEIGHT: i32 = 34;
const GAP: i32 = 20;
const MARGIN: i32 = 24;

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
}

/// What the window procedure keeps, on the window's thread only.
struct Window {
    shared: Arc<Shared>,
    button: Cell<isize>,
    host: RefCell<String>,
    browser: Cell<isize>,
    pid: Cell<u32>,
    font: HFONT,
}

const CLASS: PCWSTR = w!("FaroBlockScreen");

fn run(shared: Arc<Shared>, ready: mpsc::Sender<std::result::Result<(), String>>) {
    // The window owns this reference; `WM_NCDESTROY` takes it back.
    let data = Box::into_raw(Box::new(Window {
        shared: shared.clone(),
        button: Cell::new(0),
        host: RefCell::new(String::new()),
        browser: Cell::new(0),
        pid: Cell::new(0),
        font: make_font(),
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

fn make_font() -> HFONT {
    // SAFETY: plain GDI call with a static face name.
    unsafe {
        CreateFontW(
            -28,
            0,
            0,
            0,
            FW_SEMIBOLD.0 as i32,
            0,
            0,
            0,
            DEFAULT_CHARSET,
            OUT_DEFAULT_PRECIS,
            CLIP_DEFAULT_PRECIS,
            DEFAULT_QUALITY,
            (VARIABLE_PITCH.0 | FF_DONTCARE.0) as u32,
            w!("Segoe UI"),
        )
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
                win.create_button(hwnd);
            }
        }
        WM_COMMAND_READY => {
            if let Some(win) = window_of(hwnd) {
                win.apply(hwnd);
            }
            return LRESULT(0);
        }
        WM_COMMAND => {
            if wp.0 & 0xFFFF == ID_GO_BACK {
                if let Some(win) = window_of(hwnd) {
                    win.go_back();
                }
            }
            return LRESULT(0);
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
                // SAFETY: made by `CreateFontW`, deleted once.
                let _ = unsafe { DeleteObject(HGDIOBJ(win.font.0)) };
            }
        }
        _ => {}
    }
    // SAFETY: forwarding the message as received.
    unsafe { DefWindowProcW(hwnd, msg, wp, lp) }
}

impl Window {
    fn create_button(&self, parent: HWND) {
        // SAFETY: a child control of this window, with a static class and a
        // static title.
        let button = unsafe {
            CreateWindowExW(
                WINDOW_EX_STYLE(0),
                w!("BUTTON"),
                PCWSTR(wide(GO_BACK).as_ptr()),
                WS_CHILD | WS_VISIBLE | WS_TABSTOP | WINDOW_STYLE(BS_PUSHBUTTON as u32),
                0,
                0,
                BUTTON_WIDTH,
                BUTTON_HEIGHT,
                Some(parent),
                Some(HMENU(ID_GO_BACK as *mut c_void)),
                None,
                None,
            )
        };
        if let Ok(button) = button {
            // SAFETY: the system's stock UI font is never deleted.
            unsafe {
                SendMessageW(
                    button,
                    WM_SETFONT,
                    Some(WPARAM(GetStockObject(DEFAULT_GUI_FONT).0 as usize)),
                    Some(LPARAM(1)),
                );
            }
            self.button.set(button.0 as isize);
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
                if *self.host.borrow() != host {
                    *self.host.borrow_mut() = host;
                    // SAFETY: our own window; repaint with the new text.
                    let _ = unsafe { InvalidateRect(Some(hwnd), None, true) };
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
                self.layout(w, h);
            }
        }
    }

    /// The button, centered under the headline.
    fn layout(&self, w: i32, h: i32) {
        let (_, button) = parts(w, h);
        let b = self.button.get();
        if b != 0 {
            // SAFETY: our own child window.
            let _ = unsafe {
                MoveWindow(
                    HWND(b as *mut c_void),
                    button.left,
                    button.top,
                    BUTTON_WIDTH,
                    BUTTON_HEIGHT,
                    true,
                )
            };
        }
    }

    fn paint(&self, hwnd: HWND) {
        let mut ps = PAINTSTRUCT::default();
        // SAFETY: the standard paint sequence on our own window; every
        // object selected is restored and the font is ours.
        unsafe {
            let hdc = BeginPaint(hwnd, &mut ps);
            let mut client = RECT::default();
            let _ = windows::Win32::UI::WindowsAndMessaging::GetClientRect(hwnd, &mut client);
            FillRect(hdc, &client, GetSysColorBrush(COLOR_WINDOW));
            SetBkMode(hdc, TRANSPARENT);
            SetTextColor(
                hdc,
                windows::Win32::Foundation::COLORREF(GetSysColor(COLOR_WINDOWTEXT)),
            );
            let old = SelectObject(hdc, HGDIOBJ(self.font.0));
            let (mut label, _) = parts(client.right - client.left, client.bottom - client.top);
            let mut text: Vec<u16> = headline(&self.host.borrow()).encode_utf16().collect();
            DrawTextW(
                hdc,
                &mut text,
                &mut label,
                DT_CENTER | DT_WORDBREAK | DT_NOPREFIX,
            );
            SelectObject(hdc, old);
            let _ = EndPaint(hwnd, &ps);
        }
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

/// The headline's rectangle and the button's, in a client area `w` by `h`.
fn parts(w: i32, h: i32) -> (RECT, RECT) {
    let lw = LABEL_WIDTH.min((w - 2 * MARGIN).max(1));
    let total = LABEL_HEIGHT + GAP + BUTTON_HEIGHT;
    let top = (h - total) / 2;
    let label = RECT {
        left: (w - lw) / 2,
        top,
        right: (w - lw) / 2 + lw,
        bottom: top + LABEL_HEIGHT,
    };
    let button = RECT {
        left: (w - BUTTON_WIDTH) / 2,
        top: top + LABEL_HEIGHT + GAP,
        right: (w - BUTTON_WIDTH) / 2 + BUTTON_WIDTH,
        bottom: top + LABEL_HEIGHT + GAP + BUTTON_HEIGHT,
    };
    (label, button)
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

    #[test]
    fn the_headline_and_button_are_centered() {
        let (label, button) = parts(1000, 600);
        assert_eq!(label.right - label.left, LABEL_WIDTH);
        assert_eq!((label.left + label.right) / 2, 500);
        assert_eq!((button.left + button.right) / 2, 500);
        assert!(button.top > label.bottom);
        assert!(button.bottom <= 600);
        // A narrow window shrinks the headline, never below a pixel.
        let (label, _) = parts(100, 600);
        assert_eq!(label.right - label.left, 100 - 2 * MARGIN);
        let (label, _) = parts(10, 600);
        assert_eq!(label.right - label.left, 1);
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
    }
}
