//! The status panel: what a click on the tray icon opens, in Faro's look
//! ([`crate::theme`]) instead of a plain Win32 menu. The same items as the
//! menu it replaces, in the same order, with the same commands.
//!
//! It is a borderless topmost popup by the icon, in physical pixels and
//! sized for the DPI of the monitor it is on, and it works like a menu:
//! [`show`] runs its own message loop and returns the chosen command, or
//! `None` when it closes another way (Esc, a click elsewhere, the panel
//! losing the focus). Up and Down move between the enabled items, Enter
//! and Space choose one. Everything else the thread's windows receive
//! meanwhile is still dispatched by that loop.

use std::cell::{Cell, RefCell};
use std::ffi::c_void;

use windows::core::{w, PCWSTR};
use windows::Win32::Foundation::{HWND, LPARAM, LRESULT, POINT, RECT, WPARAM};
use windows::Win32::Graphics::Dwm::{
    DwmSetWindowAttribute, DWMWA_BORDER_COLOR, DWMWA_WINDOW_CORNER_PREFERENCE, DWMWCP_ROUND,
};
use windows::Win32::Graphics::Gdi::{
    BeginPaint, BitBlt, CreateCompatibleBitmap, CreateCompatibleDC, DeleteDC, DeleteObject,
    DrawTextW, EndPaint, GetDC, GetMonitorInfoW, InvalidateRect, MonitorFromPoint, ReleaseDC,
    SelectObject, SetBkMode, SetTextColor, DT_CALCRECT, DT_END_ELLIPSIS, DT_LEFT, DT_NOPREFIX,
    DT_SINGLELINE, DT_VCENTER, FW_MEDIUM, FW_NORMAL, FW_SEMIBOLD, HDC, HFONT, HGDIOBJ, MONITORINFO,
    MONITOR_DEFAULTTONEAREST, PAINTSTRUCT, SRCCOPY, TRANSPARENT,
};
use windows::Win32::System::LibraryLoader::GetModuleHandleW;
use windows::Win32::UI::HiDpi::GetDpiForWindow;
use windows::Win32::UI::Input::KeyboardAndMouse::{
    SetFocus, TrackMouseEvent, TME_LEAVE, TRACKMOUSEEVENT, VK_DOWN, VK_ESCAPE, VK_RETURN, VK_SPACE,
    VK_UP,
};
use windows::Win32::UI::Shell::{Shell_NotifyIconGetRect, NOTIFYICONIDENTIFIER};
use windows::Win32::UI::WindowsAndMessaging::{
    CreateWindowExW, DefWindowProcW, DestroyIcon, DestroyWindow, DispatchMessageW, DrawIconEx,
    GetClientRect, GetCursorPos, GetMessageW, GetWindowLongPtrW, IsWindow, LoadCursorW,
    PostQuitMessage, RegisterClassExW, SetCursor, SetForegroundWindow, SetWindowLongPtrW,
    SetWindowPos, TranslateMessage, CREATESTRUCTW, CS_DROPSHADOW, DI_NORMAL, GWLP_USERDATA, HICON,
    HTCLIENT, HWND_TOPMOST, IDC_ARROW, IDC_HAND, MSG, SWP_SHOWWINDOW, WA_INACTIVE, WM_ACTIVATE,
    WM_CLOSE, WM_ERASEBKGND, WM_KEYDOWN, WM_LBUTTONUP, WM_MOUSEMOVE, WM_NCCREATE, WM_NCDESTROY,
    WM_PAINT, WM_QUIT, WM_SETCURSOR, WNDCLASSEXW, WS_EX_TOOLWINDOW, WS_EX_TOPMOST, WS_POPUP,
};

use crate::theme::{draw_text, fill, font, mono_face, round_rect, Colours, Metrics};

/// One line of the panel.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum Entry {
    /// A command. `status` draws it as the status line, with a dot that is
    /// amber for a problem and green otherwise.
    Item {
        id: u32,
        label: String,
        enabled: bool,
        status: bool,
        problem: bool,
    },
    Separator,
}

impl Entry {
    fn id(&self) -> Option<u32> {
        match self {
            Entry::Item {
                id, enabled: true, ..
            } => Some(*id),
            _ => None,
        }
    }
}

/// What the panel shows.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Spec {
    /// The line under the label: [`super::MONITORED`].
    pub header: String,
    pub entries: Vec<Entry>,
}

// Sizes at 100%, in pixels.
const WIDTH: i32 = 320;
const PAD: i32 = 14;
const BEAM: i32 = 3;
const ICON: i32 = 24;
const ICON_GAP: i32 = 10;
const ROW: i32 = 34;
const SEP: i32 = 9;
const ROW_RADIUS: i32 = 4;
const DOT: i32 = 8;
const SIZE_LABEL: i32 = 11;
const SIZE_HEADER: i32 = 12;
const SIZE_ITEM: i32 = 14;
/// The gap between the panel and the taskbar or the icon.
const OFFSET: i32 = 8;
/// The status dot when all is well.
const OK_DOT: (u8, u8, u8) = (0x2f, 0x9e, 0x6a);

/// `WM_MOUSELEAVE` (not in the bindings' WindowsAndMessaging module).
const WM_MOUSELEAVE: u32 = 0x02A3;
const CLASS: PCWSTR = w!("FaroTrayPanel");
const LABEL: &str = "FARO";

struct Fonts {
    label: HFONT,
    header: HFONT,
    item: HFONT,
    status: HFONT,
}

impl Fonts {
    fn new(m: Metrics) -> Fonts {
        let mono = mono_face();
        Fonts {
            label: font(m.px(SIZE_LABEL), FW_MEDIUM, &mono, true),
            header: font(m.px(SIZE_HEADER), FW_NORMAL, "Segoe UI", false),
            item: font(m.px(SIZE_ITEM), FW_NORMAL, "Segoe UI", false),
            status: font(m.px(SIZE_ITEM), FW_SEMIBOLD, "Segoe UI", false),
        }
    }
}

impl Drop for Fonts {
    fn drop(&mut self) {
        for f in [self.label, self.header, self.item, self.status] {
            // SAFETY: made by `font`, deleted once, not selected by then.
            let _ = unsafe { DeleteObject(HGDIOBJ(f.0)) };
        }
    }
}

/// The panel while it is open, owned by its window.
struct Panel {
    spec: Spec,
    metrics: Metrics,
    fonts: Fonts,
    colours: Colours,
    icon: Option<HICON>,
    /// The header's wrapped height.
    header_h: Cell<i32>,
    /// The item under the pointer or chosen with the keyboard.
    hot: Cell<Option<usize>>,
    tracking: Cell<bool>,
    /// What was chosen; set before the window is destroyed.
    chosen: Cell<Option<u32>>,
    done: Cell<bool>,
    rows: RefCell<Vec<(usize, RECT)>>,
}

/// Show the panel by the tray icon `(tray, id)` and return the command
/// chosen. Blocks, running the thread's messages, until it closes.
pub(super) fn show(spec: Spec, tray: HWND, id: u32) -> Option<u32> {
    // Physical pixels while the panel is made and shown: it then keeps
    // per-monitor awareness, so it is sharp and placed exactly.
    let _physical = crate::capture::PhysicalPixels::enter();
    let anchor = tray_rect(tray, id);
    let metrics = Metrics::for_dpi(96);
    let panel = Box::into_raw(Box::new(Panel {
        spec,
        metrics,
        fonts: Fonts::new(metrics),
        colours: Colours::now(),
        icon: None,
        header_h: Cell::new(0),
        hot: Cell::new(None),
        tracking: Cell::new(false),
        chosen: Cell::new(None),
        done: Cell::new(false),
        rows: RefCell::new(Vec::new()),
    }));
    // SAFETY: plain Win32 calls; `panel` is owned by the window from
    // WM_NCCREATE until WM_NCDESTROY, and only read on this thread.
    unsafe {
        let Ok(instance) = GetModuleHandleW(None) else {
            drop(Box::from_raw(panel));
            return None;
        };
        let class = WNDCLASSEXW {
            cbSize: size_of::<WNDCLASSEXW>() as u32,
            style: CS_DROPSHADOW,
            lpfnWndProc: Some(wndproc),
            hInstance: instance.into(),
            lpszClassName: CLASS,
            ..Default::default()
        };
        // Already registered on a later show: that is fine.
        let _ = RegisterClassExW(&class);
        let hwnd = match CreateWindowExW(
            WS_EX_TOPMOST | WS_EX_TOOLWINDOW,
            CLASS,
            w!("Faro"),
            WS_POPUP,
            anchor.left,
            anchor.top,
            1,
            1,
            None,
            None,
            Some(instance.into()),
            Some(panel as *const c_void),
        ) {
            Ok(h) => h,
            Err(e) => {
                tracing::warn!(error = %e, "could not open the tray panel");
                drop(Box::from_raw(panel));
                return None;
            }
        };
        // Now on the icon's monitor: size everything for its DPI.
        let m = Metrics::for_dpi(GetDpiForWindow(hwnd));
        (*panel).metrics = m;
        (*panel).fonts = Fonts::new(m);
        (*panel).icon = crate::ui::icon::faro_icon(m.px(ICON));
        let p = &*panel;
        let (w, h) = p.size(hwnd);
        let r = place(anchor, w, h, m.px(OFFSET));
        let corner: i32 = DWMWCP_ROUND.0;
        let _ = DwmSetWindowAttribute(
            hwnd,
            DWMWA_WINDOW_CORNER_PREFERENCE,
            (&corner as *const i32).cast(),
            size_of_val(&corner) as u32,
        );
        let border = p.colours.border;
        let _ = DwmSetWindowAttribute(
            hwnd,
            DWMWA_BORDER_COLOR,
            (&border as *const windows::Win32::Foundation::COLORREF).cast(),
            size_of_val(&border) as u32,
        );
        let _ = SetWindowPos(
            hwnd,
            Some(HWND_TOPMOST),
            r.left,
            r.top,
            w,
            h,
            SWP_SHOWWINDOW,
        );
        let _ = SetForegroundWindow(hwnd);
        let _ = SetFocus(Some(hwnd));

        let mut chosen = None;
        let mut msg = MSG::default();
        while IsWindow(Some(hwnd)).as_bool() {
            let r = GetMessageW(&mut msg, None, 0, 0);
            if r.0 == 0 || r.0 == -1 {
                // WM_QUIT: close, and leave it for the outer loop.
                if r.0 == 0 {
                    PostQuitMessage(msg.wParam.0 as i32);
                }
                let _ = DestroyWindow(hwnd);
                break;
            }
            let _ = TranslateMessage(&msg);
            DispatchMessageW(&msg);
            if let Some(p) = panel_of(hwnd) {
                if p.done.get() {
                    chosen = p.chosen.get();
                    let _ = DestroyWindow(hwnd);
                    break;
                }
            }
        }
        if msg.message == WM_QUIT {
            return None;
        }
        chosen
    }
}

/// The tray icon's rectangle, or a point at the cursor if the shell won't
/// say (an icon in the overflow area that is closed, say).
fn tray_rect(tray: HWND, id: u32) -> RECT {
    let ident = NOTIFYICONIDENTIFIER {
        cbSize: size_of::<NOTIFYICONIDENTIFIER>() as u32,
        hWnd: tray,
        uID: id,
        ..Default::default()
    };
    // SAFETY: a valid identifier; the out-pointers are ours.
    unsafe {
        if let Ok(r) = Shell_NotifyIconGetRect(&ident) {
            if r.right > r.left {
                return r;
            }
        }
        let mut p = POINT::default();
        let _ = GetCursorPos(&mut p);
        RECT {
            left: p.x,
            top: p.y,
            right: p.x,
            bottom: p.y,
        }
    }
}

/// Where a `w` x `h` panel goes for an icon at `anchor`: above it (below
/// when the taskbar is at the top), right edges aligned, inside the work
/// area of the icon's monitor.
fn place(anchor: RECT, w: i32, h: i32, offset: i32) -> RECT {
    let centre = POINT {
        x: (anchor.left + anchor.right) / 2,
        y: (anchor.top + anchor.bottom) / 2,
    };
    let mut info = MONITORINFO {
        cbSize: size_of::<MONITORINFO>() as u32,
        ..Default::default()
    };
    // SAFETY: plain calls with our own out-buffer.
    let ok = unsafe {
        GetMonitorInfoW(
            MonitorFromPoint(centre, MONITOR_DEFAULTTONEAREST),
            &mut info,
        )
        .as_bool()
    };
    let work = if ok {
        info.rcWork
    } else {
        RECT {
            left: anchor.right - w,
            top: anchor.top - h,
            right: anchor.right,
            bottom: anchor.bottom,
        }
    };
    place_in(anchor, w, h, offset, work)
}

fn place_in(anchor: RECT, w: i32, h: i32, offset: i32, work: RECT) -> RECT {
    // The taskbar is where the icon is outside the work area.
    let left_side = anchor.right <= work.left;
    let top_side = anchor.bottom <= work.top;
    let right_side = anchor.left >= work.right;
    let mut x = if left_side {
        work.left + offset
    } else if right_side {
        work.right - offset - w
    } else {
        anchor.right - w
    };
    let mut y = if top_side {
        work.top + offset
    } else if left_side || right_side {
        anchor.top
    } else {
        work.bottom.min(anchor.top) - offset - h
    };
    x = x.clamp(work.left + offset, (work.right - offset - w).max(work.left));
    y = y.clamp(work.top + offset, (work.bottom - offset - h).max(work.top));
    RECT {
        left: x,
        top: y,
        right: x + w,
        bottom: y + h,
    }
}

fn panel_of(hwnd: HWND) -> Option<&'static Panel> {
    // SAFETY: set at WM_NCCREATE and cleared at WM_NCDESTROY, on this thread.
    let p = unsafe { GetWindowLongPtrW(hwnd, GWLP_USERDATA) } as *const Panel;
    unsafe { p.as_ref() }
}

impl Panel {
    fn m(&self, v: i32) -> i32 {
        self.metrics.px(v)
    }

    /// The panel's size, and where each row goes.
    fn size(&self, hwnd: HWND) -> (i32, i32) {
        let w = self.m(WIDTH);
        let text_w = w - 2 * self.m(PAD) - self.m(ICON) - self.m(ICON_GAP);
        // SAFETY: the window's DC, released below.
        let header_h = unsafe {
            let dc = GetDC(Some(hwnd));
            let h = text_height(dc, self.fonts.header, &self.spec.header, text_w);
            ReleaseDC(Some(hwnd), dc);
            h
        };
        self.header_h.set(header_h);
        let label_h = self.m(SIZE_LABEL + 4);
        let top = self.m(BEAM) + self.m(PAD);
        let mut y = top + (label_h + header_h).max(self.m(ICON)) + self.m(PAD) / 2 + self.m(SEP);
        let mut rows = Vec::new();
        for (i, e) in self.spec.entries.iter().enumerate() {
            match e {
                Entry::Item { .. } => {
                    rows.push((
                        i,
                        RECT {
                            left: self.m(PAD) / 2,
                            top: y,
                            right: w - self.m(PAD) / 2,
                            bottom: y + self.m(ROW),
                        },
                    ));
                    y += self.m(ROW);
                }
                Entry::Separator => y += self.m(SEP),
            }
        }
        *self.rows.borrow_mut() = rows;
        (w, y + self.m(PAD) / 2)
    }

    fn row_at(&self, x: i32, y: i32) -> Option<usize> {
        self.rows
            .borrow()
            .iter()
            .find(|(_, r)| x >= r.left && x < r.right && y >= r.top && y < r.bottom)
            .map(|(i, _)| *i)
    }

    fn enabled(&self, i: usize) -> bool {
        self.spec.entries.get(i).and_then(Entry::id).is_some()
    }

    fn choose(&self, i: usize) {
        if let Some(id) = self.spec.entries.get(i).and_then(Entry::id) {
            self.chosen.set(Some(id));
            self.done.set(true);
        }
    }

    /// Move the keyboard selection by `step` among the enabled items.
    fn step(&self, step: i32) {
        let n = self.spec.entries.len() as i32;
        if n == 0 {
            return;
        }
        let mut i = self
            .hot
            .get()
            .map_or(if step > 0 { -1 } else { n }, |i| i as i32);
        for _ in 0..n {
            i = (i + step).rem_euclid(n);
            if self.enabled(i as usize) {
                self.hot.set(Some(i as usize));
                return;
            }
        }
    }

    fn paint(&self, hwnd: HWND) {
        let c = self.colours;
        let mut ps = PAINTSTRUCT::default();
        // SAFETY: Begin/EndPaint pair; the memory DC, bitmap and the
        // objects selected into it are restored and freed here.
        unsafe {
            let screen = BeginPaint(hwnd, &mut ps);
            let mut client = RECT::default();
            let _ = GetClientRect(hwnd, &mut client);
            let (w, h) = (client.right, client.bottom);
            let dc = CreateCompatibleDC(Some(screen));
            let bmp = CreateCompatibleBitmap(screen, w, h);
            let old = SelectObject(dc, HGDIOBJ(bmp.0));
            SetBkMode(dc, TRANSPARENT);

            fill(dc, &client, c.surface);
            let beam = RECT {
                bottom: self.m(BEAM),
                ..client
            };
            fill(dc, &beam, c.brand);

            // The lighthouse, the label and what this computer is.
            let pad = self.m(PAD);
            let top = self.m(BEAM) + pad;
            if let Some(icon) = self.icon {
                let _ = DrawIconEx(
                    dc,
                    pad,
                    top,
                    icon,
                    self.m(ICON),
                    self.m(ICON),
                    0,
                    None,
                    DI_NORMAL,
                );
            }
            let x = pad + self.m(ICON) + self.m(ICON_GAP);
            SetTextColor(dc, c.muted);
            let label_h = self.m(SIZE_LABEL + 4);
            let mut r = RECT {
                left: x,
                top,
                right: w - pad,
                bottom: top + label_h,
            };
            draw_text(
                dc,
                self.fonts.label,
                LABEL,
                &mut r,
                DT_LEFT | DT_SINGLELINE | DT_NOPREFIX,
            );
            SetTextColor(dc, c.text);
            let mut r = RECT {
                left: x,
                top: top + label_h,
                right: w - pad,
                bottom: top + label_h + self.header_h.get(),
            };
            draw_text(
                dc,
                self.fonts.header,
                &self.spec.header,
                &mut r,
                crate::theme::WRAP,
            );

            // The items.
            let rows = self.rows.borrow();
            let mut sep_y = top + (label_h + self.header_h.get()).max(self.m(ICON)) + pad / 2;
            let mut last_bottom = sep_y + self.m(SEP);
            let line = |dc: HDC, y: i32| {
                let r = RECT {
                    left: pad,
                    top: y,
                    right: w - pad,
                    bottom: y + 1,
                };
                fill(dc, &r, c.border);
            };
            line(dc, sep_y + self.m(SEP) / 2);
            for (i, e) in self.spec.entries.iter().enumerate() {
                match e {
                    Entry::Separator => {
                        sep_y = last_bottom;
                        line(dc, sep_y + self.m(SEP) / 2);
                        last_bottom = sep_y + self.m(SEP);
                    }
                    Entry::Item {
                        label,
                        enabled,
                        status,
                        problem,
                        ..
                    } => {
                        let Some((_, rr)) = rows.iter().find(|(j, _)| *j == i) else {
                            continue;
                        };
                        last_bottom = rr.bottom;
                        if *enabled && self.hot.get() == Some(i) {
                            round_rect(
                                dc,
                                *rr,
                                self.m(ROW_RADIUS),
                                c.surface_hover,
                                c.surface_hover,
                            );
                        }
                        let mut tx = rr.left + pad / 2;
                        if *status {
                            let d = self.m(DOT);
                            let dot = RECT {
                                left: tx,
                                top: (rr.top + rr.bottom - d) / 2,
                                right: tx + d,
                                bottom: (rr.top + rr.bottom + d) / 2,
                            };
                            let colour = if *problem {
                                c.brand
                            } else {
                                crate::theme::rgb(faro_platform::block_screen::Rgb(
                                    OK_DOT.0, OK_DOT.1, OK_DOT.2,
                                ))
                            };
                            round_rect(dc, dot, d / 2, colour, colour);
                            tx += d + self.m(8);
                        }
                        SetTextColor(dc, if *enabled { c.text } else { c.muted });
                        let mut t = RECT {
                            left: tx,
                            right: rr.right - pad / 2,
                            ..*rr
                        };
                        draw_text(
                            dc,
                            if *status {
                                self.fonts.status
                            } else {
                                self.fonts.item
                            },
                            label,
                            &mut t,
                            DT_LEFT | DT_SINGLELINE | DT_VCENTER | DT_NOPREFIX | DT_END_ELLIPSIS,
                        );
                    }
                }
            }

            let _ = BitBlt(screen, 0, 0, w, h, Some(dc), 0, 0, SRCCOPY);
            SelectObject(dc, old);
            let _ = DeleteObject(HGDIOBJ(bmp.0));
            let _ = DeleteDC(dc);
            let _ = EndPaint(hwnd, &ps);
        }
    }
}

/// `text`'s height in `font`, wrapped at `width`.
///
/// # Safety
///
/// `dc` must be a live DC.
unsafe fn text_height(dc: HDC, font: HFONT, text: &str, width: i32) -> i32 {
    let mut t: Vec<u16> = text.encode_utf16().collect();
    let mut r = RECT {
        left: 0,
        top: 0,
        right: width,
        bottom: 0,
    };
    // SAFETY: the caller's contract; the font is restored.
    unsafe {
        let old = SelectObject(dc, HGDIOBJ(font.0));
        DrawTextW(dc, &mut t, &mut r, crate::theme::WRAP | DT_CALCRECT);
        SelectObject(dc, old);
    }
    r.bottom - r.top
}

unsafe extern "system" fn wndproc(hwnd: HWND, msg: u32, wp: WPARAM, lp: LPARAM) -> LRESULT {
    match msg {
        WM_NCCREATE => {
            // SAFETY: for this message `lp` is a CREATESTRUCTW whose
            // `lpCreateParams` is the panel passed to CreateWindowExW.
            let cs = unsafe { &*(lp.0 as *const CREATESTRUCTW) };
            unsafe { SetWindowLongPtrW(hwnd, GWLP_USERDATA, cs.lpCreateParams as isize) };
        }
        WM_ERASEBKGND => return LRESULT(1),
        WM_PAINT => {
            if let Some(p) = panel_of(hwnd) {
                p.paint(hwnd);
                return LRESULT(0);
            }
        }
        WM_MOUSEMOVE => {
            if let Some(p) = panel_of(hwnd) {
                let x = (lp.0 & 0xffff) as u16 as i16 as i32;
                let y = ((lp.0 >> 16) & 0xffff) as u16 as i16 as i32;
                let hot = p.row_at(x, y).filter(|&i| p.enabled(i));
                if hot != p.hot.get() {
                    p.hot.set(hot);
                    // SAFETY: our own window.
                    let _ = unsafe { InvalidateRect(Some(hwnd), None, false) };
                }
                if !p.tracking.replace(true) {
                    let mut t = TRACKMOUSEEVENT {
                        cbSize: size_of::<TRACKMOUSEEVENT>() as u32,
                        dwFlags: TME_LEAVE,
                        hwndTrack: hwnd,
                        dwHoverTime: 0,
                    };
                    // SAFETY: a valid TRACKMOUSEEVENT for our window.
                    let _ = unsafe { TrackMouseEvent(&mut t) };
                }
            }
            return LRESULT(0);
        }
        WM_MOUSELEAVE => {
            if let Some(p) = panel_of(hwnd) {
                p.tracking.set(false);
                p.hot.set(None);
                // SAFETY: our own window.
                let _ = unsafe { InvalidateRect(Some(hwnd), None, false) };
            }
            return LRESULT(0);
        }
        WM_SETCURSOR => {
            if let Some(p) = panel_of(hwnd) {
                if (lp.0 as usize) & 0xffff == HTCLIENT as usize {
                    let over = p.hot.get().is_some();
                    // SAFETY: stock cursors.
                    if let Ok(c) =
                        unsafe { LoadCursorW(None, if over { IDC_HAND } else { IDC_ARROW }) }
                    {
                        unsafe { SetCursor(Some(c)) };
                        return LRESULT(1);
                    }
                }
            }
        }
        WM_LBUTTONUP => {
            if let Some(p) = panel_of(hwnd) {
                let x = (lp.0 & 0xffff) as u16 as i16 as i32;
                let y = ((lp.0 >> 16) & 0xffff) as u16 as i16 as i32;
                if let Some(i) = p.row_at(x, y) {
                    p.choose(i);
                }
            }
            return LRESULT(0);
        }
        WM_KEYDOWN => {
            if let Some(p) = panel_of(hwnd) {
                let k = wp.0 as u16;
                if k == VK_ESCAPE.0 {
                    p.done.set(true);
                } else if k == VK_DOWN.0 || k == VK_UP.0 {
                    p.step(if k == VK_DOWN.0 { 1 } else { -1 });
                    // SAFETY: our own window.
                    let _ = unsafe { InvalidateRect(Some(hwnd), None, false) };
                } else if k == VK_RETURN.0 || k == VK_SPACE.0 {
                    if let Some(i) = p.hot.get() {
                        p.choose(i);
                    }
                }
            }
            return LRESULT(0);
        }
        WM_ACTIVATE => {
            // Clicked elsewhere, or another window came forward: close.
            if (wp.0 & 0xffff) as u32 == WA_INACTIVE {
                if let Some(p) = panel_of(hwnd) {
                    p.done.set(true);
                }
            }
        }
        WM_CLOSE => {
            if let Some(p) = panel_of(hwnd) {
                p.done.set(true);
            }
            return LRESULT(0);
        }
        WM_NCDESTROY => {
            // SAFETY: the box made in `show`, taken back exactly once.
            let p = unsafe { SetWindowLongPtrW(hwnd, GWLP_USERDATA, 0) } as *mut Panel;
            if !p.is_null() {
                let panel = unsafe { Box::from_raw(p) };
                if let Some(i) = panel.icon {
                    // SAFETY: made by `faro_icon`, destroyed once.
                    let _ = unsafe { DestroyIcon(i) };
                }
            }
        }
        _ => {}
    }
    // SAFETY: forwarding the message as received.
    unsafe { DefWindowProcW(hwnd, msg, wp, lp) }
}

#[cfg(test)]
mod tests {
    use super::*;

    const WORK: RECT = RECT {
        left: 0,
        top: 0,
        right: 1920,
        bottom: 1040,
    };

    fn icon_at(x: i32, y: i32) -> RECT {
        RECT {
            left: x,
            top: y,
            right: x + 24,
            bottom: y + 24,
        }
    }

    #[test]
    fn above_a_bottom_taskbar_with_right_edges_aligned() {
        let r = place_in(icon_at(1800, 1048), 320, 400, 8, WORK);
        assert_eq!((r.right, r.bottom), (1824, 1032));
        // Near the screen's edge it stays inside.
        let r = place_in(icon_at(1900, 1048), 320, 400, 8, WORK);
        assert_eq!(r.right, 1912);
    }

    #[test]
    fn below_a_top_taskbar_and_beside_a_side_one() {
        let work = RECT { top: 40, ..WORK };
        let r = place_in(icon_at(1800, 8), 320, 400, 8, work);
        assert_eq!(r.top, 48);
        let work = RECT { left: 60, ..WORK };
        let r = place_in(icon_at(18, 900), 320, 400, 8, work);
        assert_eq!(r.left, 68);
        assert!(r.bottom <= 1032);
    }

    #[test]
    fn the_keyboard_skips_what_cant_be_chosen() {
        let item = |id, enabled| Entry::Item {
            id,
            label: String::new(),
            enabled,
            status: false,
            problem: false,
        };
        let m = Metrics::for_dpi(96);
        let p = Panel {
            spec: Spec {
                header: String::new(),
                entries: vec![
                    item(1, true),
                    Entry::Separator,
                    item(2, false),
                    item(3, true),
                ],
            },
            metrics: m,
            fonts: Fonts::new(m),
            colours: Colours::now(),
            icon: None,
            header_h: Cell::new(0),
            hot: Cell::new(None),
            tracking: Cell::new(false),
            chosen: Cell::new(None),
            done: Cell::new(false),
            rows: RefCell::new(Vec::new()),
        };
        p.step(1);
        assert_eq!(p.hot.get(), Some(0));
        p.step(1);
        assert_eq!(p.hot.get(), Some(3));
        p.step(1);
        assert_eq!(p.hot.get(), Some(0));
        p.step(-1);
        assert_eq!(p.hot.get(), Some(3));
        p.choose(2);
        assert_eq!(p.chosen.get(), None);
        p.choose(3);
        assert_eq!(p.chosen.get(), Some(3));
    }
}
