//! Deterministic, OS-free implementations for tests and the headless E2E
//! client ("synthetic-capture mode", ARCHITECTURE.md §10).
//!
//! A [`Script`] is shared between the pieces so a test can change what the
//! "screen" shows, which app is frontmost, lock state, and inject tamper
//! signals, all from one handle.

use crate::{
    AgentPlatform, AppInfo, BootClock, BootClockReading, BrowserContext, ForegroundInfo, Frame,
    PermissionState, PixelFormat, PlatformError, Result, ScreenCapture, SessionChange,
    SessionState, TamperSignal, TamperSignals,
};
use std::sync::{Arc, Mutex};

/// What the synthetic screen currently shows.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Scene {
    /// A flat colour.
    Solid([u8; 4]),
    /// A deterministic pattern seeded by the value; different seeds give
    /// different perceptual hashes.
    Pattern(u32),
}

#[derive(Debug)]
pub struct ScriptState {
    pub scene: Scene,
    pub width: u32,
    pub height: u32,
    pub displays: u32,
    pub permission: PermissionState,
    pub fail_capture: bool,
    pub app: Option<AppInfo>,
    pub title: Option<String>,
    /// What [`ForegroundInfo::browser`] returns. `None` by default.
    pub browser: Option<BrowserContext>,
    /// What [`ForegroundInfo::browser_window`] returns. `None` by default.
    pub browser_window: Option<crate::BrowserWindow>,
    pub idle_secs: u64,
    pub locked: bool,
    pub display_asleep: bool,
    pub changes: Vec<SessionChange>,
    pub tamper: Vec<TamperSignal>,
    /// What [`TamperSignals::poll_restored`] returns next.
    pub restored: Vec<TamperSignal>,
}

impl Default for ScriptState {
    fn default() -> Self {
        ScriptState {
            scene: Scene::Solid([240, 240, 240, 255]),
            width: 1280,
            height: 800,
            displays: 1,
            permission: PermissionState::Granted,
            fail_capture: false,
            app: Some(AppInfo {
                id: "com.example.editor".into(),
                name: Some("Editor".into()),
            }),
            title: Some("Untitled".into()),
            browser: None,
            browser_window: None,
            idle_secs: 0,
            locked: false,
            display_asleep: false,
            changes: Vec::new(),
            tamper: Vec::new(),
            restored: Vec::new(),
        }
    }
}

/// Shared, mutable script driving all synthetic components.
#[derive(Debug, Clone, Default)]
pub struct Script(pub Arc<Mutex<ScriptState>>);

impl Script {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with<R>(&self, f: impl FnOnce(&mut ScriptState) -> R) -> R {
        f(&mut self.0.lock().expect("synthetic script poisoned"))
    }

    /// Build a full [`AgentPlatform`] backed by this script.
    pub fn platform(&self) -> AgentPlatform {
        AgentPlatform {
            capture: Box::new(SyntheticCapture(self.clone())),
            foreground: Box::new(SyntheticForeground(self.clone())),
            session: Box::new(SyntheticSession(self.clone())),
            tamper: Box::new(SyntheticTamper(self.clone())),
        }
    }
}

fn render(scene: Scene, w: u32, h: u32, display: u32) -> Vec<u8> {
    let mut px = Vec::with_capacity(w as usize * h as usize * 4);
    match scene {
        Scene::Solid(c) => {
            for _ in 0..w * h {
                px.extend_from_slice(&c);
            }
        }
        Scene::Pattern(seed) => {
            for y in 0..h {
                for x in 0..w {
                    // Cheap integer hash → blocky pattern with structure at dHash scale.
                    let bx = x * 9 / w.max(1);
                    let by = y * 8 / h.max(1);
                    let mut v = seed
                        ^ (bx.wrapping_mul(0x9E37_79B9))
                        ^ (by.wrapping_mul(0x85EB_CA6B))
                        ^ display;
                    v ^= v >> 13;
                    v = v.wrapping_mul(0xC2B2_AE35);
                    v ^= v >> 16;
                    let g = (v & 0xFF) as u8;
                    px.extend_from_slice(&[g, g.wrapping_add(40), g.wrapping_add(80), 255]);
                }
            }
        }
    }
    px
}

pub struct SyntheticCapture(pub Script);

impl ScreenCapture for SyntheticCapture {
    fn capture_all_displays(&mut self) -> Result<Vec<Frame>> {
        let (scene, w, h, n, perm, fail) = self.0.with(|s| {
            (
                s.scene,
                s.width,
                s.height,
                s.displays,
                s.permission,
                s.fail_capture,
            )
        });
        if perm == PermissionState::Denied {
            return Err(PlatformError::PermissionDenied("synthetic".into()));
        }
        if fail {
            return Err(PlatformError::Os("synthetic capture failure".into()));
        }
        (0..n)
            .map(|d| {
                Frame::new(w, h, PixelFormat::Rgba8, d, render(scene, w, h, d))
                    .map(|f| f.downscale_to_max(crate::MAX_FRAME_SIDE))
                    .map_err(|e| PlatformError::Os(e.to_string()))
            })
            .collect()
    }

    fn permission_state(&self) -> PermissionState {
        self.0.with(|s| s.permission)
    }
}

pub struct SyntheticForeground(pub Script);

impl ForegroundInfo for SyntheticForeground {
    fn active_app(&self) -> Option<AppInfo> {
        self.0.with(|s| s.app.clone())
    }

    fn window_title(&self) -> Option<String> {
        self.0.with(|s| s.title.clone())
    }

    fn browser(&self) -> Option<BrowserContext> {
        self.0.with(|s| s.browser.clone())
    }
    fn browser_window(&self) -> Option<crate::BrowserWindow> {
        self.0.with(|s| s.browser_window)
    }
}

pub struct SyntheticSession(pub Script);

impl SessionState for SyntheticSession {
    fn idle_secs(&self) -> u64 {
        self.0.with(|s| s.idle_secs)
    }

    fn is_locked(&self) -> bool {
        self.0.with(|s| s.locked)
    }

    fn display_asleep(&self) -> bool {
        self.0.with(|s| s.display_asleep)
    }

    fn poll_changes(&mut self) -> Vec<SessionChange> {
        self.0.with(|s| std::mem::take(&mut s.changes))
    }
}

pub struct SyntheticTamper(pub Script);

impl TamperSignals for SyntheticTamper {
    fn poll(&mut self) -> Vec<TamperSignal> {
        self.0.with(|s| std::mem::take(&mut s.tamper))
    }

    fn poll_restored(&mut self) -> Vec<TamperSignal> {
        self.0.with(|s| std::mem::take(&mut s.restored))
    }
}

/// A hand-driven [`BootClock`]. Clones share state.
#[derive(Debug, Clone)]
pub struct ManualBootClock(Arc<Mutex<BootClockReading>>);

impl ManualBootClock {
    /// Boot `boot-0`, `boot_ms` since it started.
    pub fn new(boot_ms: u64) -> ManualBootClock {
        ManualBootClock(Arc::new(Mutex::new(BootClockReading {
            boot_id: Some("boot-0".into()),
            boot_ms,
        })))
    }

    fn with<T>(&self, f: impl FnOnce(&mut BootClockReading) -> T) -> T {
        let mut g = self.0.lock().unwrap_or_else(|e| e.into_inner());
        f(&mut g)
    }

    /// Lets `ms` pass, asleep or awake.
    pub fn advance(&self, ms: u64) {
        self.with(|r| r.boot_ms = r.boot_ms.saturating_add(ms));
    }

    /// A new boot, with that id, `boot_ms` since it started.
    pub fn reboot(&self, boot_id: Option<String>, boot_ms: u64) {
        self.with(|r| *r = BootClockReading { boot_id, boot_ms });
    }
}

impl BootClock for ManualBootClock {
    fn read(&self) -> BootClockReading {
        self.with(|r| r.clone())
    }
}

/// What a [`SyntheticBlockScreen`] was asked to show.
#[derive(Debug, Default, Clone, PartialEq)]
pub struct BlockScreenLog {
    /// The host and window it covers now; `None` when hidden.
    pub shown: Option<(String, crate::BrowserWindow)>,
    /// How many times it went from hidden to shown.
    pub times_shown: u32,
    /// "Go back" presses the test makes, taken by `take_went_back`.
    pub went_back: u32,
    /// "Reach out" presses the test makes, taken by `take_reach_out`.
    pub reach_out: u32,
    /// What the member chose, as the last `show` was given it.
    pub chosen: crate::Chosen,
    /// The windows whose front tab it was asked to close, oldest first.
    pub closed: Vec<crate::BrowserWindow>,
}

/// A [`crate::BlockScreen`] that only records, for tests of the agent.
#[derive(Debug, Clone, Default)]
pub struct SyntheticBlockScreen(pub Arc<Mutex<BlockScreenLog>>);

impl SyntheticBlockScreen {
    pub fn log(&self) -> BlockScreenLog {
        self.0
            .lock()
            .expect("synthetic block screen poisoned")
            .clone()
    }

    /// The person pressed Reach out.
    pub fn press_reach_out(&self) {
        self.0
            .lock()
            .expect("synthetic block screen poisoned")
            .reach_out += 1;
    }

    /// The person pressed Go back `n` times.
    pub fn press_go_back(&self, n: u32) {
        self.0
            .lock()
            .expect("synthetic block screen poisoned")
            .went_back += n;
    }
}

impl crate::BlockScreen for SyntheticBlockScreen {
    fn show(
        &mut self,
        host: &str,
        over: &crate::BrowserWindow,
        chosen: &crate::Chosen,
    ) -> Result<()> {
        let mut l = self.0.lock().expect("synthetic block screen poisoned");
        if l.shown.is_none() {
            l.times_shown += 1;
        }
        l.shown = Some((host.to_owned(), *over));
        l.chosen = chosen.clone();
        Ok(())
    }
    fn hide(&mut self) {
        self.0
            .lock()
            .expect("synthetic block screen poisoned")
            .shown = None;
    }
    fn take_went_back(&mut self) -> u32 {
        std::mem::take(
            &mut self
                .0
                .lock()
                .expect("synthetic block screen poisoned")
                .went_back,
        )
    }
    fn close_tab(&mut self, over: &crate::BrowserWindow) {
        self.0
            .lock()
            .expect("synthetic block screen poisoned")
            .closed
            .push(*over);
    }
    fn take_reach_out(&mut self) -> u32 {
        std::mem::take(
            &mut self
                .0
                .lock()
                .expect("synthetic block screen poisoned")
                .reach_out,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_manual_boot_clock_advances_and_reboots() {
        let c = ManualBootClock::new(5);
        let shared = c.clone();
        shared.advance(10);
        assert_eq!(
            c.read(),
            BootClockReading {
                boot_id: Some("boot-0".into()),
                boot_ms: 15
            }
        );
        shared.reboot(None, 1);
        assert_eq!(c.read().boot_id, None);
        assert_eq!(c.read().boot_ms, 1);
    }

    #[test]
    fn script_drives_capture() {
        let script = Script::new();
        let mut p = script.platform();
        let frames = p.capture.capture_all_displays().unwrap();
        assert_eq!(frames.len(), 1);
        assert_eq!(frames[0].width(), 768);
        script.with(|s| s.permission = PermissionState::Denied);
        assert!(matches!(
            p.capture.capture_all_displays(),
            Err(PlatformError::PermissionDenied(_))
        ));
        assert_eq!(p.capture.permission_state(), PermissionState::Denied);
    }

    #[test]
    fn patterns_differ() {
        let a = render(Scene::Pattern(1), 64, 64, 0);
        let b = render(Scene::Pattern(2), 64, 64, 0);
        assert_ne!(a, b);
    }

    #[test]
    fn tamper_and_changes_drain() {
        let script = Script::new();
        let mut p = script.platform();
        script.with(|s| {
            s.tamper.push(TamperSignal::VpnActive);
            s.changes.push(SessionChange::Locked);
        });
        assert_eq!(p.tamper.poll(), vec![TamperSignal::VpnActive]);
        assert!(p.tamper.poll().is_empty());
        assert_eq!(p.session.poll_changes(), vec![SessionChange::Locked]);
    }
}
